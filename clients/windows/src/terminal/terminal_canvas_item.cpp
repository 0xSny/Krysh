#include "terminal/terminal_canvas_item.hpp"
#include "controller/keybinding_manager.hpp"
#include "terminal/session_manager.hpp"

#include <QDesktopServices>
#include <QElapsedTimer>
#include <QRegularExpression>
#include <QUrl>
#include <QClipboard>
#include <QFontDatabase>
#include <QFontMetricsF>
#include <QGuiApplication>
#include <QInputMethodEvent>
#include <QKeyEvent>
#include <QMetaObject>
#include <QMouseEvent>
#include <QPainter>
#include <QQuickWindow>
#include <QScreen>
#include <QTextLayout>
#include <QThreadPool>
#include <QWheelEvent>
#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <optional>
#include <string_view>

namespace krysh::win {
namespace {

QFont build_terminal_font(int pointSize) {
    const QStringList candidates = {
        QStringLiteral("Cascadia Code"),
        QStringLiteral("Cascadia Mono"),
        QStringLiteral("Consolas"),
    };
    QString chosen = QStringLiteral("Consolas");
    for (const auto& family : candidates) {
        if (QFontDatabase::hasFamily(family)) {
            chosen = family;
            break;
        }
    }
    QFont f(chosen, pointSize);
    f.setStyleHint(QFont::Monospace);
    f.setFixedPitch(true);
    return f;
}

terminal::KeyCode qt_key_to_krysh(int key) {
    switch (key) {
        case Qt::Key_Return:
        case Qt::Key_Enter: return terminal::KeyCode::Enter;
        case Qt::Key_Tab:
        case Qt::Key_Backtab: return terminal::KeyCode::Tab;
        case Qt::Key_Backspace: return terminal::KeyCode::Backspace;
        case Qt::Key_Escape: return terminal::KeyCode::Escape;
        case Qt::Key_Up: return terminal::KeyCode::Up;
        case Qt::Key_Down: return terminal::KeyCode::Down;
        case Qt::Key_Left: return terminal::KeyCode::Left;
        case Qt::Key_Right: return terminal::KeyCode::Right;
        case Qt::Key_Insert: return terminal::KeyCode::Insert;
        case Qt::Key_Delete: return terminal::KeyCode::Delete;
        case Qt::Key_Home: return terminal::KeyCode::Home;
        case Qt::Key_End: return terminal::KeyCode::End;
        case Qt::Key_PageUp: return terminal::KeyCode::PageUp;
        case Qt::Key_PageDown: return terminal::KeyCode::PageDown;
        case Qt::Key_F1: return terminal::KeyCode::F1;
        case Qt::Key_F2: return terminal::KeyCode::F2;
        case Qt::Key_F3: return terminal::KeyCode::F3;
        case Qt::Key_F4: return terminal::KeyCode::F4;
        case Qt::Key_F5: return terminal::KeyCode::F5;
        case Qt::Key_F6: return terminal::KeyCode::F6;
        case Qt::Key_F7: return terminal::KeyCode::F7;
        case Qt::Key_F8: return terminal::KeyCode::F8;
        case Qt::Key_F9: return terminal::KeyCode::F9;
        case Qt::Key_F10: return terminal::KeyCode::F10;
        case Qt::Key_F11: return terminal::KeyCode::F11;
        case Qt::Key_F12: return terminal::KeyCode::F12;
        default: return terminal::KeyCode::None;
    }
}

bool is_blank_cell(const terminal::TerminalCell& cell) {
    return cell.utf8.empty() || (cell.utf8.size() == 1 && cell.utf8[0] == ' ');
}

bool is_word_cell(const terminal::TerminalCell& cell) {
    if (is_blank_cell(cell)) {
        return false;
    }
    if (cell.utf8.size() == 1) {
        static constexpr std::string_view kDelims = " \t()[]{}<>'\"`,;|&";
        return kDelims.find(cell.utf8[0]) == std::string_view::npos;
    }
    return true;
}

}  // namespace

void TerminalCanvasItem::prewarmFontFallback() {
    // The first character missing from the terminal font (typically the first Chinese
    // character) makes Qt/DirectWrite build its system fallback tables, which blocks for a few
    // hundred milliseconds. Do that once in the background at startup instead of on the GUI
    // thread in the middle of rendering output.
    static std::once_flag once;
    std::call_once(once, [] {
        QThreadPool::globalInstance()->start([] {
            QTextLayout layout(QStringLiteral("中文字体、（┃━▶✓♥"),
                               build_terminal_font(10));
            layout.beginLayout();
            layout.createLine();
            layout.endLayout();
            (void)layout.glyphRuns();
        });
    });
}

TerminalCanvasItem::TerminalCanvasItem(QQuickItem* parent) : QQuickPaintedItem(parent) {
    prewarmFontFallback();
    setFlag(ItemHasContents, true);
    setFlag(ItemAcceptsInputMethod, true);
    setAcceptedMouseButtons(Qt::LeftButton | Qt::RightButton);
    setAcceptHoverEvents(true);
    setFocus(true);

    rebuildFonts();
    updateMetrics();

    flush_timer_.setSingleShot(true);
    flush_timer_.setTimerType(Qt::PreciseTimer);
    connect(&flush_timer_, &QTimer::timeout, this, &TerminalCanvasItem::flushDirtyRows);

    // New output can add or shift matches; refresh lazily instead of on every damaged row.
    search_refresh_timer_.setSingleShot(true);
    search_refresh_timer_.setInterval(250);
    connect(&search_refresh_timer_, &QTimer::timeout, this, [this]() { recomputeSearch(true); });
}

TerminalCanvasItem::~TerminalCanvasItem() {
    if (tab_ && tab_->screen()) {
        tab_->screen()->remove_renderer(this);
    }
}

void TerminalCanvasItem::setTab(QObject* tabObj) {
    auto* nextTab = qobject_cast<TerminalTab*>(tabObj);
    if (tab_ == nextTab) {
        return;
    }
    if (tab_ && tab_->screen()) {
        tab_->screen()->remove_renderer(this);
    }
    tab_ = nextTab;
    scroll_offset_ = 0;
    has_selection_ = false;
    matches_.clear();
    current_match_ = -1;
    preedit_text_.clear();

    if (tab_ && tab_->screen()) {
        tab_->screen()->add_renderer(this);
        syncGridSizeToTerminal(true);
    }
    full_repaint_pending_ = true;
    repaintAllBackbuffer();
    requestFullPaint();
    emit tabChanged();
    emit scrollChanged();
    if (!search_query_.isEmpty()) {
        recomputeSearch(false);
    }
}

QObject* TerminalCanvasItem::sessionManager() const noexcept {
    return session_mgr_;
}

void TerminalCanvasItem::setSessionManager(QObject* mgr) {
    if (session_mgr_ != mgr) {
        session_mgr_ = mgr;
        emit sessionManagerChanged();
    }
}

void TerminalCanvasItem::setPaneIndex(int idx) {
    if (pane_index_ != idx) {
        pane_index_ = idx;
        emit paneIndexChanged();
    }
}

void TerminalCanvasItem::setThemeId(const QString& id) {
    if (theme_.id == id) {
        return;
    }
    theme_ = TerminalTheme::byId(id);
    invalidateTiles();
    full_repaint_pending_ = true;
    repaintAllBackbuffer();
    requestFullPaint();
    emit themeChanged();
}

void TerminalCanvasItem::setFontSize(int size) {
    const int clamped = std::clamp(size, 8, 28);
    if (font_size_ == clamped) {
        return;
    }
    font_size_ = clamped;
    rebuildFonts();
    updateMetrics();
    syncGridSizeToTerminal();
    full_repaint_pending_ = true;
    repaintAllBackbuffer();
    requestFullPaint();
    emit fontSizeChanged();
}

int TerminalCanvasItem::maxScrollOffset() const noexcept {
    if (!tab_ || !tab_->screen()) {
        return 0;
    }
    return tab_->screen()->scrollback_size();
}

void TerminalCanvasItem::rebuildFonts() {
    font_ = build_terminal_font(font_size_);
    font_bold_ = font_;
    font_bold_.setBold(true);
    font_italic_ = font_;
    font_italic_.setItalic(true);
    font_bold_italic_ = font_bold_;
    font_bold_italic_.setItalic(true);
    raw_fonts_.clear();
    primary_raw_font_.fill(-1);
    glyph_cache_.clear();
    invalidateTiles();
}

void TerminalCanvasItem::clearSelection() {
    if (!has_selection_ && !selecting_) {
        return;
    }
    has_selection_ = false;
    selecting_ = false;
    full_repaint_pending_ = true;
    repaintAllBackbuffer();
    requestFullPaint();
}

void TerminalCanvasItem::sendInput(std::span<const std::uint8_t> bytes) {
    if (!tab_ || bytes.empty()) {
        return;
    }
    if (auto* mgr = qobject_cast<SessionManager*>(session_mgr_)) {
        mgr->dispatchInput(tab_, bytes);
    } else {
        tab_->sendBytes(bytes);
    }
}

void TerminalCanvasItem::updateMetrics() {
    // Row height, padding and baseline are snapped to whole device pixels so rows sit on
    // pixel boundaries: glyphs stay crisp and a scroll can be a plain pixel move.
    QFontMetricsF fm(font_);
    const qreal dpr = dpr_ > 0 ? dpr_ : 1.0;
    cell_w_dev_ = static_cast<int>(std::max(std::ceil(6.0 * dpr),
                                            std::ceil(fm.horizontalAdvance(QLatin1Char('M')) * dpr)));
    cell_h_dev_ = static_cast<int>(std::max(std::ceil(12.0 * dpr), std::ceil((fm.height() + 2.0) * dpr)));
    pad_x_dev_ = static_cast<int>(std::lround(12.0 * dpr));
    pad_y_dev_ = static_cast<int>(std::lround(10.0 * dpr));
    cell_w_ = cell_w_dev_ / dpr;
    cell_h_ = cell_h_dev_ / dpr;
    pad_x_ = pad_x_dev_ / dpr;
    pad_y_ = pad_y_dev_ / dpr;
    baseline_ = std::ceil((fm.ascent() + 1.0) * dpr) / dpr;
    invalidateTiles();
}


void TerminalCanvasItem::invalidateTiles() {
    tiles_.clear();
}

const QImage& TerminalCanvasItem::tileFor(const GlyphRef& g, int variant, int width, const QColor& fg,
                                          const QColor& bg) {
    TileKey key;
    key.glyph = (static_cast<std::uint64_t>(g.font + 1) << 40) | (static_cast<std::uint64_t>(g.glyph) << 8) |
                (static_cast<std::uint64_t>(variant) << 2) | static_cast<std::uint64_t>(width);
    key.colors = (static_cast<std::uint64_t>(fg.rgba()) << 32) | bg.rgba();
    if (auto it = tiles_.find(key); it != tiles_.end()) {
        return it->second;
    }
    if (tiles_.size() > 6000) {
        tiles_.clear();  // pathological colour churn (e.g. true-colour gradients): start over
    }
    QImage tile(cell_w_dev_ * width, cell_h_dev_, QImage::Format_ARGB32_Premultiplied);
    tile.setDevicePixelRatio(dpr_);
    {
        QPainter p(&tile);
        p.setCompositionMode(QPainter::CompositionMode_Source);
        p.fillRect(QRectF(0.0, 0.0, cell_w_ * width, cell_h_), theme_.background);
        p.setCompositionMode(QPainter::CompositionMode_SourceOver);
        if (bg.alpha() > 0) {
            p.fillRect(QRectF(0.0, 0.0, cell_w_ * width, cell_h_), bg);
        }
        if (g.font >= 0) {
            QGlyphRun run;
            run.setRawFont(raw_fonts_[static_cast<std::size_t>(g.font)]);
            run.setGlyphIndexes({g.glyph});
            run.setPositions({QPointF(0.0, 0.0)});
            p.setPen(fg);
            p.drawGlyphRun(QPointF(0.0, baseline_), run);
        }
    }
    return tiles_.emplace(key, std::move(tile)).first->second;
}

void TerminalCanvasItem::blitTile(const QImage& tile, int xDev, int yDev) {
    const int w = std::min(tile.width(), backbuffer_.width() - xDev);
    const int h = std::min(tile.height(), backbuffer_.height() - yDev);
    if (w <= 0 || h <= 0 || xDev < 0 || yDev < 0) {
        return;
    }
    const std::size_t bytes = static_cast<std::size_t>(w) * 4U;
    const qsizetype dstBpl = backbuffer_.bytesPerLine();
    uchar* dst = backbuffer_.bits() + static_cast<qsizetype>(yDev) * dstBpl + static_cast<qsizetype>(xDev) * 4;
    for (int line = 0; line < h; ++line) {
        std::memcpy(dst, tile.constScanLine(line), bytes);
        dst += dstBpl;
    }
}

void TerminalCanvasItem::ensureBackbuffer() {
    if (resize_deferred_ && !backbuffer_.isNull()) {
        return;  // keep drawing into the current frame until the animation settles
    }
    const qreal dpr = window() ? window()->effectiveDevicePixelRatio() : 1.0;
    if (!qFuzzyCompare(dpr, dpr_)) {
        dpr_ = dpr;
        updateMetrics();
        syncGridSizeToTerminal();
        full_repaint_pending_ = true;
    }
    const int pw = std::max(1, static_cast<int>(std::ceil(width() * dpr)));
    const int ph = std::max(1, static_cast<int>(std::ceil(height() * dpr)));
    if (backbuffer_.width() != pw || backbuffer_.height() != ph ||
        !qFuzzyCompare(backbuffer_.devicePixelRatio(), dpr)) {
        backbuffer_ = QImage(pw, ph, QImage::Format_ARGB32_Premultiplied);
        backbuffer_.setDevicePixelRatio(dpr);
        full_repaint_pending_ = true;
    }
}

void TerminalCanvasItem::syncGridSizeToTerminal(bool force) {
    if (width() <= 0 || height() <= 0) {
        return;
    }
    const int cols = std::max(10, static_cast<int>((width() - 2.0 * pad_x_) / cell_w_));
    const int rows = std::max(4, static_cast<int>((height() - 2.0 * pad_y_) / cell_h_));
    if (force || cols != grid_cols_ || rows != grid_rows_) {
        grid_cols_ = cols;
        grid_rows_ = rows;
        if (tab_ && tab_->screen() &&
            (tab_->screen()->cols() != grid_cols_ || tab_->screen()->rows() != grid_rows_)) {
            tab_->resizeTerminal(grid_cols_, grid_rows_);
        }
    }
}

const QFont& TerminalCanvasItem::fontForVariant(int variant) const {
    switch (variant) {
        case 1: return font_bold_;
        case 2: return font_italic_;
        case 3: return font_bold_italic_;
        default: return font_;
    }
}

TerminalCanvasItem::GlyphRef TerminalCanvasItem::glyphFor(int variant, char32_t cp) {
    const std::uint64_t key = (static_cast<std::uint64_t>(variant) << 32) | cp;
    if (auto it = glyph_cache_.find(key); it != glyph_cache_.end()) {
        return it->second;
    }
    auto slotFor = [this](const QRawFont& raw) {
        for (std::size_t i = 0; i < raw_fonts_.size(); ++i) {
            if (raw_fonts_[i] == raw) return static_cast<int>(i);
        }
        raw_fonts_.push_back(raw);
        return static_cast<int>(raw_fonts_.size()) - 1;
    };
    GlyphRef ref;
    const QString text = QString::fromUcs4(&cp, 1);
    if (primary_raw_font_[static_cast<std::size_t>(variant)] < 0) {
        primary_raw_font_[static_cast<std::size_t>(variant)] =
            slotFor(QRawFont::fromFont(fontForVariant(variant)));
    }
    const QRawFont& primary = raw_fonts_[static_cast<std::size_t>(primary_raw_font_[static_cast<std::size_t>(variant)])];
    const QList<quint32> direct = primary.isValid() ? primary.glyphIndexesForString(text) : QList<quint32>{};
    if (direct.size() == 1 && direct.front() != 0) {
        ref = {primary_raw_font_[static_cast<std::size_t>(variant)], direct.front()};
    } else {
        // Not in the terminal font (CJK, symbols, emoji): let Qt's font merging pick the
        // fallback once, then reuse that face directly.
        QTextLayout layout(text, fontForVariant(variant));
        layout.beginLayout();
        layout.createLine();
        layout.endLayout();
        const QList<QGlyphRun> runs = layout.glyphRuns();
        if (runs.size() == 1 && runs.front().glyphIndexes().size() == 1 &&
            runs.front().glyphIndexes().front() != 0) {
            ref = {slotFor(runs.front().rawFont()), runs.front().glyphIndexes().front()};
        }
    }
    glyph_cache_.emplace(key, ref);
    return ref;
}

QRectF TerminalCanvasItem::rowRect(int row) const {
    return QRectF(0.0, pad_y_ + static_cast<qreal>(row) * cell_h_, width(), cell_h_);
}

QRectF TerminalCanvasItem::cursorRect(const terminal::CursorState& cur) const {
    if (scroll_offset_ != 0 || cur.row < 0 || cur.row >= grid_rows_ || cur.col < 0 ||
        cur.col >= grid_cols_) {
        return {};
    }
    const QPointF pt = cellToPoint(cur.row, cur.col);
    // Two cells wide so a wide character under the cursor is covered, plus a pixel of slack.
    return QRectF(pt.x() - 1.0, pt.y() - 1.0, 2.0 * cell_w_ + 2.0, cell_h_ + 2.0);
}

void TerminalCanvasItem::requestPaint(const QRectF& r) {
    if (r.isEmpty()) {
        return;
    }
    paint_dirty_ = paint_dirty_.isNull() ? r : paint_dirty_.united(r);
    update(r.toAlignedRect());
}

void TerminalCanvasItem::requestFullPaint() {
    paint_dirty_ = QRectF(0.0, 0.0, width(), height());
    update();
}

bool TerminalCanvasItem::scrollBackbuffer(int lines) {
    if (backbuffer_.isNull() || lines <= 0 || lines >= grid_rows_) {
        return false;
    }
    const qreal dev_cell_h = cell_h_ * dpr_;
    const int shift = static_cast<int>(std::lround(lines * dev_cell_h));
    const int top = static_cast<int>(std::lround(pad_y_ * dpr_));
    const int bottom = std::min(backbuffer_.height(),
                                static_cast<int>(std::lround(pad_y_ * dpr_ + grid_rows_ * dev_cell_h)));
    if (std::abs(lines * dev_cell_h - shift) > 0.01 || bottom - top <= shift) {
        return false;  // rows are not pixel aligned: caller repaints instead
    }
    const qsizetype bpl = backbuffer_.bytesPerLine();
    uchar* bits = backbuffer_.bits();
    std::memmove(bits + top * bpl, bits + (top + shift) * bpl,
                 static_cast<std::size_t>(bottom - top - shift) * static_cast<std::size_t>(bpl));
    return true;
}

void TerminalCanvasItem::renderRows(const std::vector<terminal::RenderRow>& rows, int scrollback) {
    ensureBackbuffer();
    if (backbuffer_.isNull()) {
        return;
    }
    QPainter p(&backbuffer_);
    if (!tab_ || !tab_->screen()) {
        p.setCompositionMode(QPainter::CompositionMode_Source);
        p.fillRect(QRectF(0.0, 0.0, width(), height()), theme_.background);
        return;
    }

    const QColor hitColor = theme_.isLight ? QColor(245, 190, 40, 120) : QColor(230, 180, 60, 110);
    const QColor currentHitColor = theme_.isLight ? QColor(240, 128, 30, 190) : QColor(255, 150, 50, 190);
    const int clamped_offset = std::clamp(scroll_offset_, 0, scrollback);
    QGlyphRun glyphRun;

    for (const terminal::RenderRow& row : rows) {
        const int r = row.row;
        if (r < 0 || r >= grid_rows_) {
            continue;
        }
        const qreal y = pad_y_ + static_cast<qreal>(r) * cell_h_;
        p.setCompositionMode(QPainter::CompositionMode_Source);
        p.fillRect(QRectF(0.0, y, width(), cell_h_), theme_.background);
        p.setCompositionMode(QPainter::CompositionMode_SourceOver);

        const int logicalLine = scrollback - clamped_offset + r;
        const int maxCols = std::min<int>(grid_cols_, static_cast<int>(row.cells.size()));
        if (maxCols <= 0) {
            continue;
        }
        const auto cellX = [this](int c) { return pad_x_ + static_cast<qreal>(c) * cell_w_; };

        // Resolve colours once per cell.
        row_bg_.resize(static_cast<std::size_t>(maxCols));
        row_fg_.resize(static_cast<std::size_t>(maxCols));
        for (int c = 0; c < maxCols; ++c) {
            const terminal::RenderCell& cell = row.cells[static_cast<std::size_t>(c)];
            QColor fg = theme_.resolveColor(cell.fg, true);
            QColor bg = theme_.resolveColor(cell.bg, false);
            if (cell.attrs.reverse) {
                std::swap(fg, bg);
                if (fg.alpha() == 0) {
                    fg = theme_.background;
                    fg.setAlpha(255);
                }
                if (bg.alpha() == 0) {
                    bg = theme_.foreground;
                }
            }
            row_fg_[static_cast<std::size_t>(c)] = fg;
            row_bg_[static_cast<std::size_t>(c)] = bg;
        }

        // 0 = none, 1 = search hit, 2 = current search hit
        match_state_.assign(static_cast<std::size_t>(maxCols), 0);
        if (!matches_.empty()) {
            auto it = std::lower_bound(
                matches_.begin(), matches_.end(), logicalLine,
                [](const terminal::TerminalScreen::SearchMatch& m, int ln) { return m.line < ln; });
            for (; it != matches_.end() && it->line == logicalLine; ++it) {
                const bool isCurrent = current_match_ >= 0 && (it - matches_.begin()) == current_match_;
                for (int c = std::max(0, it->start_col); c < std::min(maxCols, it->end_col); ++c) {
                    auto& st = match_state_[static_cast<std::size_t>(c)];
                    st = std::max<std::uint8_t>(st, isCurrent ? 2 : 1);
                }
            }
        }

        // Fast path: cells that look exactly like a cached tile are copied, not drawn.
        tiled_.assign(static_cast<std::size_t>(maxCols), 0);
        const int yDev = pad_y_dev_ + r * cell_h_dev_;
        for (int c = 0; c < maxCols; ++c) {
            const terminal::RenderCell& cell = row.cells[static_cast<std::size_t>(c)];
            if (cell.width == 0 || cell.attrs.italic || match_state_[static_cast<std::size_t>(c)] != 0 ||
                (has_selection_ && isCellSelected(logicalLine, c))) {
                continue;
            }
            const QColor& bg = row_bg_[static_cast<std::size_t>(c)];
            const int variant = cell.attrs.bold ? 1 : 0;
            GlyphRef g;
            if (!cell.blank()) {
                if (cell.chars[1] != 0) continue;  // combining sequence: shape it properly
                g = glyphFor(variant, cell.chars[0]);
                if (g.font < 0) continue;
            } else if (bg.alpha() == 0) {
                tiled_[static_cast<std::size_t>(c)] = 1;  // the row fill already drew it
                continue;
            }
            const int w = std::clamp<int>(cell.width, 1, 2);
            blitTile(tileFor(g, variant, w, row_fg_[static_cast<std::size_t>(c)], bg),
                     pad_x_dev_ + c * cell_w_dev_, yDev);
            tiled_[static_cast<std::size_t>(c)] = 1;
            if (w == 2 && c + 1 < maxCols) {
                tiled_[static_cast<std::size_t>(c + 1)] = 1;
            }
        }

        // Backgrounds, search hits and selection: one fillRect per run of equal colour.
        auto fillRuns = [&](auto colorAt) {
            int c = 0;
            while (c < maxCols) {
                const QColor col = colorAt(c);
                int e = c + 1;
                while (e < maxCols && colorAt(e) == col) ++e;
                if (col.alpha() > 0) {
                    p.fillRect(QRectF(cellX(c), y, static_cast<qreal>(e - c) * cell_w_, cell_h_), col);
                }
                c = e;
            }
        };
        const QColor none(0, 0, 0, 0);
        fillRuns([&](int c) {
            // Tiled cells already contain their background. A wide character's trailing cell
            // carries the lead cell's colours.
            return tiled_[static_cast<std::size_t>(c)] ? none : row_bg_[static_cast<std::size_t>(c)];
        });
        if (!matches_.empty()) {
            fillRuns([&](int c) {
                const auto st = match_state_[static_cast<std::size_t>(c)];
                return st == 0 ? none : (st == 2 ? currentHitColor : hitColor);
            });
        }
        if (has_selection_) {
            fillRuns([&](int c) { return isCellSelected(logicalLine, c) ? theme_.selection : none; });
        }

        // Glyphs: batch consecutive cells sharing font face and colour into one glyph run.
        int runFont = -1;
        QColor runColor;
        const auto flushRun = [&]() {
            if (runFont >= 0 && !run_glyphs_.isEmpty()) {
                glyphRun.setRawFont(raw_fonts_[static_cast<std::size_t>(runFont)]);
                glyphRun.setGlyphIndexes(run_glyphs_);
                glyphRun.setPositions(run_positions_);
                p.setPen(runColor);
                p.drawGlyphRun(QPointF(0.0, y + baseline_), glyphRun);
            }
            run_glyphs_.clear();
            run_positions_.clear();
            runFont = -1;
        };
        for (int c = 0; c < maxCols; ++c) {
            const terminal::RenderCell& cell = row.cells[static_cast<std::size_t>(c)];
            if (cell.width == 0 || cell.blank() || tiled_[static_cast<std::size_t>(c)]) {
                continue;
            }
            const int variant = (cell.attrs.bold ? 1 : 0) | (cell.attrs.italic ? 2 : 0);
            const QColor& fg = row_fg_[static_cast<std::size_t>(c)];
            const GlyphRef g = cell.chars[1] == 0 ? glyphFor(variant, cell.chars[0]) : GlyphRef{};
            if (g.font < 0) {
                // Combining sequences and anything without a single glyph: shape with drawText.
                flushRun();
                std::array<char32_t, terminal::RenderCell::kMaxChars> cps{};
                qsizetype n = 0;
                while (n < static_cast<qsizetype>(cps.size()) && cell.chars[static_cast<std::size_t>(n)] != 0) {
                    cps[static_cast<std::size_t>(n)] = cell.chars[static_cast<std::size_t>(n)];
                    ++n;
                }
                p.setFont(fontForVariant(variant));
                p.setPen(fg);
                p.drawText(QPointF(cellX(c), y + baseline_), QString::fromUcs4(cps.data(), n));
                continue;
            }
            if (g.font != runFont || fg != runColor) {
                flushRun();
                runFont = g.font;
                runColor = fg;
            }
            run_glyphs_.append(g.glyph);
            run_positions_.append(QPointF(cellX(c), 0.0));
        }
        flushRun();

        // Decorations.
        for (int c = 0; c < maxCols; ++c) {
            const terminal::RenderCell& cell = row.cells[static_cast<std::size_t>(c)];
            if (cell.width == 0) {
                continue;
            }
            bool inLink = false;
            for (const auto& seg : hover_link_segs_) {
                if (seg.line == logicalLine && c >= seg.start_col && c < seg.end_col) {
                    inLink = true;
                    break;
                }
            }
            if (!cell.attrs.underline && !cell.attrs.strike && !inLink) {
                continue;
            }
            const qreal spanW = static_cast<qreal>(std::max<int>(1, cell.width)) * cell_w_;
            const QColor& fg = row_fg_[static_cast<std::size_t>(c)];
            if (cell.attrs.underline || inLink) {
                p.fillRect(QRectF(cellX(c), y + baseline_ + 1.0, spanW, 1.0), fg);
            }
            if (cell.attrs.strike) {
                p.fillRect(QRectF(cellX(c), y + std::floor(cell_h_ / 2.0), spanW, 1.0), fg);
            }
        }
    }
}

void TerminalCanvasItem::repaintAllBackbuffer() {
    ensureBackbuffer();
    if (backbuffer_.isNull()) {
        return;
    }
    {
        QPainter p(&backbuffer_);
        p.setCompositionMode(QPainter::CompositionMode_Source);
        p.fillRect(QRectF(0.0, 0.0, width(), height()), theme_.background);
    }
    if (tab_ && tab_->screen()) {
        const auto up = tab_->screen()->take_render_update(this, scroll_offset_, true);
        renderRows(up.lines, up.scrollback);
    }
    full_repaint_pending_ = false;
}

void TerminalCanvasItem::paint(QPainter* painter) {
    if (!painter) {
        return;
    }
    ensureBackbuffer();
    if (backbuffer_.isNull() || full_repaint_pending_) {
        repaintAllBackbuffer();
    }
    // Copy only what QQuickPaintedItem asked for (it clips to the requested update region).
    const QRectF target = painter->hasClipping()
                              ? painter->clipBoundingRect().intersected(boundingRect())
                              : boundingRect();
    paint_dirty_ = QRectF();
    if (target.isEmpty()) {
        return;
    }
    const QRectF source(target.x() * dpr_, target.y() * dpr_, target.width() * dpr_,
                        target.height() * dpr_);
    const auto oldMode = painter->compositionMode();
    painter->setCompositionMode(QPainter::CompositionMode_Source);
    if (resize_deferred_) {
        // The item may be larger than the frozen frame: give the uncovered strip the theme color.
        painter->fillRect(target, theme_.background);
    }
    painter->drawImage(target, backbuffer_, source);
    painter->setCompositionMode(oldMode);

    if (!tab_ || !tab_->screen()) {
        return;
    }

    // Draw cursor and Windows Chinese IME inline preedit string when viewing live bottom
    if (scroll_offset_ == 0) {
        const auto cur = tab_->screen()->cursor();
        last_cursor_rect_ = cur.visible ? cursorRect(cur) : QRectF();
        if (cur.visible && cur.row >= 0 && cur.row < grid_rows_ && cur.col >= 0 &&
            cur.col < grid_cols_) {
            const QPointF pt = cellToPoint(cur.row, cur.col);
            QColor curColor = theme_.cursor;
            if (!hasActiveFocus()) {
                // Hollow block when the pane is not focused, so it is obvious where typing goes.
                painter->setPen(QPen(curColor, 1.0));
                painter->setBrush(Qt::NoBrush);
                painter->drawRect(QRectF(pt.x() + 0.5, pt.y() + 0.5, cell_w_ - 1.0, cell_h_ - 1.0));
            } else if (cur.shape == terminal::CursorShape::Underline) {
                painter->fillRect(QRectF(pt.x(), pt.y() + cell_h_ - 2.5, cell_w_, 2.5), curColor);
            } else if (cur.shape == terminal::CursorShape::BarLeft) {
                painter->fillRect(QRectF(pt.x(), pt.y() + 1.0, 2.2, cell_h_ - 2.0), curColor);
            } else {
                curColor.setAlpha(170);
                painter->fillRect(QRectF(pt.x(), pt.y(), cell_w_, cell_h_), curColor);
            }
        }

        if (!preedit_text_.isEmpty()) {
            const int preRow = std::clamp(cur.row, 0, std::max(0, grid_rows_ - 1));
            const int preCol = std::clamp(cur.col, 0, std::max(0, grid_cols_ - 1));
            const QPointF pt = cellToPoint(preRow, preCol);
            painter->setFont(font_);
            QFontMetricsF fm(font_);
            const qreal pw = std::max(cell_w_, fm.horizontalAdvance(preedit_text_) + 4.0);
            const qreal preX = std::max(2.0, std::min(pt.x(), width() - pw - 2.0));
            const QRectF preRect(preX, pt.y(), pw, cell_h_);
            QColor pillBg = theme_.isLight ? QColor(255, 255, 255, 235) : QColor(30, 41, 59, 235);
            painter->fillRect(preRect, pillBg);
            painter->setPen(theme_.cursor);
            painter->drawLine(QPointF(preRect.left(), preRect.bottom() - 1.0),
                              QPointF(preRect.right(), preRect.bottom() - 1.0));
            painter->setPen(theme_.foreground);
            painter->drawText(QPointF(preX + 2.0, pt.y() + baseline_), preedit_text_);
        }
    } else {
        last_cursor_rect_ = QRectF();
    }
}

void TerminalCanvasItem::scheduleFlush() {
    if (flush_scheduled_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    QMetaObject::invokeMethod(
        this,
        [this]() {
            if (flush_timer_.isActive()) {
                return;
            }
            // Interactive output (an echoed keystroke) renders on the very next event-loop pass;
            // a flood of output is coalesced to at most one render per display refresh.
            qreal hz = 60.0;
            if (window() && window()->screen()) {
                hz = std::max<qreal>(30.0, window()->screen()->refreshRate());
            }
            const qint64 frameMs = std::clamp<qint64>(static_cast<qint64>(1000.0 / hz), 4, 33);
            const qint64 since = last_flush_.isValid() ? last_flush_.elapsed() : frameMs;
            flush_timer_.start(static_cast<int>(std::max<qint64>(0, frameMs - since)));
        },
        Qt::QueuedConnection);
}

void TerminalCanvasItem::flushDirtyRows() {
    flush_scheduled_.store(false, std::memory_order_release);
    last_flush_.restart();
    if (!tab_ || !tab_->screen()) {
        return;
    }
    if (!search_query_.isEmpty() && !search_refresh_timer_.isActive()) {
        search_refresh_timer_.start();
    }
    ensureBackbuffer();
    auto up = tab_->screen()->take_render_update(this, scroll_offset_, full_repaint_pending_);
    if (!up.full && up.rows != grid_rows_) {
        // Screen and grid disagree (resize in flight): partial damage cannot be trusted.
        full_repaint_pending_ = true;
        repaintAllBackbuffer();
        requestFullPaint();
        return;
    }
    if (up.full) {
        {
            // Rows repaint themselves edge to edge; only the strips around them need clearing
            // (everything, while the screen and the grid disagree during a resize).
            QPainter p(&backbuffer_);
            p.setCompositionMode(QPainter::CompositionMode_Source);
            if (up.rows != grid_rows_ || static_cast<int>(up.lines.size()) != up.rows) {
                p.fillRect(QRectF(0.0, 0.0, width(), height()), theme_.background);
            } else {
                p.fillRect(QRectF(0.0, 0.0, width(), pad_y_), theme_.background);
                const qreal bottom = pad_y_ + static_cast<qreal>(grid_rows_) * cell_h_;
                p.fillRect(QRectF(0.0, bottom, width(), std::max(0.0, height() - bottom)), theme_.background);
            }
        }
        renderRows(up.lines, up.scrollback);
        full_repaint_pending_ = false;
        requestFullPaint();
    } else {
        if (up.scroll_up > 0) {
            if (scrollBackbuffer(up.scroll_up)) {
                requestPaint(QRectF(0.0, pad_y_, width(), static_cast<qreal>(grid_rows_) * cell_h_));
            } else {
                full_repaint_pending_ = true;
                repaintAllBackbuffer();
                requestFullPaint();
                return;
            }
        }
        if (!up.lines.empty()) {
            renderRows(up.lines, up.scrollback);
            for (const auto& row : up.lines) {
                requestPaint(rowRect(row.row));
            }
        }
    }
    // The cursor is drawn in paint(): repaint where it was and where it is now.
    const QRectF cur = up.cursor.visible ? cursorRect(up.cursor) : QRectF();
    if (cur != last_cursor_rect_) {
        requestPaint(last_cursor_rect_);
        requestPaint(cur);
    }
}

void TerminalCanvasItem::on_screen_damaged(std::span<const int> /*dirty_rows*/) {
    // Damage itself is tracked per renderer inside TerminalScreen; just schedule a frame.
    scheduleFlush();
}

void TerminalCanvasItem::setSearch(const QString& query, bool caseSensitive) {
    const bool changed = query != search_query_ || caseSensitive != search_case_sensitive_;
    search_query_ = query;
    search_case_sensitive_ = caseSensitive;
    if (changed) {
        recomputeSearch(false);
    }
}

void TerminalCanvasItem::clearSearch() {
    search_refresh_timer_.stop();
    const bool had = !search_query_.isEmpty() || !matches_.empty();
    search_query_.clear();
    matches_.clear();
    current_match_ = -1;
    if (had) {
        full_repaint_pending_ = true;
        repaintAllBackbuffer();
        requestFullPaint();
        emit searchChanged();
    }
}

void TerminalCanvasItem::recomputeSearch(bool keepPosition) {
    std::optional<terminal::TerminalScreen::SearchMatch> anchor;
    if (keepPosition && current_match_ >= 0 && current_match_ < static_cast<int>(matches_.size())) {
        anchor = matches_[static_cast<std::size_t>(current_match_)];
    }
    matches_.clear();
    current_match_ = -1;
    if (tab_ && tab_->screen() && !search_query_.isEmpty()) {
        const QByteArray u8 = search_query_.toUtf8();
        matches_ = tab_->screen()->find_all(
            std::string_view(u8.constData(), static_cast<std::size_t>(u8.size())),
            search_case_sensitive_);
    }
    if (!matches_.empty()) {
        current_match_ = static_cast<int>(matches_.size()) - 1;  // newest hit first
        if (anchor) {
            for (std::size_t i = 0; i < matches_.size(); ++i) {
                if (matches_[i].line == anchor->line && matches_[i].start_col == anchor->start_col) {
                    current_match_ = static_cast<int>(i);
                    break;
                }
            }
        }
    }
    if (!keepPosition) {
        revealCurrentMatch();
    }
    full_repaint_pending_ = true;
    repaintAllBackbuffer();
    requestFullPaint();
    emit searchChanged();
}

void TerminalCanvasItem::revealCurrentMatch() {
    if (!tab_ || !tab_->screen() || current_match_ < 0 ||
        current_match_ >= static_cast<int>(matches_.size())) {
        return;
    }
    const int sb = tab_->screen()->scrollback_size();
    const int line = matches_[static_cast<std::size_t>(current_match_)].line;
    const int top = sb - scroll_offset_;
    if (line >= top && line < top + grid_rows_) {
        return;  // already on screen
    }
    // Centre the hit vertically.
    const int next = std::clamp(sb - line + grid_rows_ / 2, 0, sb);
    if (next != scroll_offset_) {
        scroll_offset_ = next;
        emit scrollChanged();
    }
}

void TerminalCanvasItem::searchStep(int delta) {
    if (matches_.empty()) {
        return;
    }
    const int n = static_cast<int>(matches_.size());
    current_match_ = ((current_match_ < 0 ? n : current_match_) + delta % n + n) % n;
    revealCurrentMatch();
    full_repaint_pending_ = true;
    repaintAllBackbuffer();
    requestFullPaint();
    emit searchChanged();
}

void TerminalCanvasItem::searchNext() {
    searchStep(1);
}

void TerminalCanvasItem::searchPrevious() {
    searchStep(-1);
}

void TerminalCanvasItem::on_scrollback_changed(int total_scrollback_lines) {
    QMetaObject::invokeMethod(
        this,
        [this, total_scrollback_lines]() {
            if (scroll_offset_ > 0 && total_scrollback_lines > last_scrollback_size_) {
                const int delta = total_scrollback_lines - last_scrollback_size_;
                scroll_offset_ = std::min(total_scrollback_lines, scroll_offset_ + delta);
            } else if (scroll_offset_ > total_scrollback_lines) {
                scroll_offset_ = total_scrollback_lines;
            }
            if (total_scrollback_lines == last_scrollback_size_ && has_selection_ &&
                total_scrollback_lines >= 10000) {
                has_selection_ = false;
            }
            last_scrollback_size_ = total_scrollback_lines;
            emit scrollChanged();
        },
        Qt::QueuedConnection);
}

void TerminalCanvasItem::on_cursor_changed(const terminal::CursorState& /*cursor*/) {
    QMetaObject::invokeMethod(
        this,
        [this]() {
            if (QGuiApplication::inputMethod()) {
                QGuiApplication::inputMethod()->update(Qt::ImCursorRectangle);
            }
            scheduleFlush();
        },
        Qt::QueuedConnection);
}

void TerminalCanvasItem::on_title_changed(std::string_view title) {
    const QString qtitle =
        QString::fromUtf8(title.data(), static_cast<qsizetype>(title.size()));
    const QPointer<TerminalTab> originTab = tab_;
    QMetaObject::invokeMethod(
        this,
        [originTab, qtitle]() {
            if (originTab) {
                originTab->updateTitleFromTerminal(qtitle);
            }
        },
        Qt::QueuedConnection);
}

void TerminalCanvasItem::on_bell() {}

void TerminalCanvasItem::request_full_repaint() {
    QMetaObject::invokeMethod(
        this,
        [this]() {
            full_repaint_pending_ = true;
            repaintAllBackbuffer();
            requestFullPaint();
        },
        Qt::QueuedConnection);
}

void TerminalCanvasItem::setResizeDeferred(bool deferred) {
    if (resize_deferred_ == deferred) {
        return;
    }
    resize_deferred_ = deferred;
    if (!deferred) {
        syncGridSizeToTerminal();
        full_repaint_pending_ = true;
        repaintAllBackbuffer();
        requestFullPaint();
    }
    emit resizeDeferredChanged();
}

void TerminalCanvasItem::geometryChange(const QRectF& newGeometry, const QRectF& oldGeometry) {
    QQuickPaintedItem::geometryChange(newGeometry, oldGeometry);
    if (resize_deferred_) {
        update();
        return;
    }
    if (newGeometry.size() != oldGeometry.size()) {
        syncGridSizeToTerminal();
        full_repaint_pending_ = true;
        repaintAllBackbuffer();
        requestFullPaint();
    }
}

void TerminalCanvasItem::keyPressEvent(QKeyEvent* event) {
    if (!tab_ || !tab_->screen()) {
        QQuickPaintedItem::keyPressEvent(event);
        return;
    }

    const auto mods = event->modifiers();
    const bool shift = mods.testFlag(Qt::ShiftModifier);
    const bool ctrl = mods.testFlag(Qt::ControlModifier);
    const bool alt = mods.testFlag(Qt::AltModifier);

    // Copy / paste chords are user-configurable (设置 → 快捷键).
    const KeybindingManager* keys = KeybindingManager::instance();
    if (keys && keys->matches(QStringLiteral("terminal.copy"), event)) {
        // A binding that is also a control character (say plain Ctrl+C) only copies while there is
        // a selection; otherwise the key still reaches the shell.
        const QKeySequence seq = keys->primary(QStringLiteral("terminal.copy"));
        const bool shadows = !seq.isEmpty() &&
                             keys->shadowsTerminalKey(seq.toString(QKeySequence::PortableText));
        if (has_selection_ || !shadows) {
            copySelection();
            if (shadows) clearSelection();
            event->accept();
            return;
        }
    }
    // Windows Terminal convention: Ctrl+C copies when there is a selection, otherwise it is SIGINT.
    if ((!keys || keys->ctrlCCopiesSelection()) && ctrl && !shift && !alt &&
        event->key() == Qt::Key_C && has_selection_) {
        copySelection();
        clearSelection();
        event->accept();
        return;
    }
    if (keys && keys->matches(QStringLiteral("terminal.paste"), event)) {
        pasteClipboard();
        event->accept();
        return;
    }
    // Windows Terminal convention: plain Ctrl+V pastes directly (also enables Win+V clipboard
    // history and prevents sending stray ^V / readline quoted-insert before a paste).
    if ((!keys || keys->ctrlVPastes()) && ctrl && !shift && !alt &&
        event->key() == Qt::Key_V) {
        pasteClipboard();
        event->accept();
        return;
    }

    // Ignore pure modifier presses so Ctrl+Shift+C works while scrolled back in history.
    const int k = event->key();
    if (k == Qt::Key_Control || k == Qt::Key_Shift || k == Qt::Key_Alt || k == Qt::Key_Meta ||
        k == Qt::Key_AltGr) {
        if (k == Qt::Key_Control) {
            applyLinkCursor(true);
        }
        QQuickPaintedItem::keyPressEvent(event);
        return;
    }

    scrollToBottom();

    const bool isAltGr = ctrl && alt && !event->text().isEmpty();
    const terminal::KeyModifiers kmods{shift, isAltGr ? false : alt, isAltGr ? false : ctrl};
    const terminal::KeyCode kcode = qt_key_to_krysh(k);
    std::vector<std::uint8_t> encoded;

    if (kcode != terminal::KeyCode::None) {
        encoded = tab_->screen()->encode_key(kcode, kmods);
    } else if (!isAltGr && ctrl && k == Qt::Key_Space) {
        if (alt) encoded.push_back(0x1B);
        encoded.push_back(0x00);
    } else if (!isAltGr && !ctrl && !alt && shift && k == Qt::Key_Space) {
        encoded.push_back(' ');
    } else if (!isAltGr && ctrl && k >= Qt::Key_A && k <= Qt::Key_Z) {
        if (alt) encoded.push_back(0x1B);
        encoded.push_back(static_cast<std::uint8_t>(k - Qt::Key_A + 1));
    } else if (!isAltGr && ctrl &&
               (k == Qt::Key_At || k == Qt::Key_BracketLeft || k == Qt::Key_Backslash ||
                k == Qt::Key_BracketRight || k == Qt::Key_AsciiCircum || k == Qt::Key_Underscore ||
                k == Qt::Key_2 || k == Qt::Key_6 || k == Qt::Key_Minus)) {
        std::uint8_t c = 0;
        bool matched = true;
        if (k == Qt::Key_At || k == Qt::Key_2) c = 0x00;
        else if (k == Qt::Key_BracketLeft) c = 0x1B;
        else if (k == Qt::Key_Backslash) c = 0x1C;
        else if (k == Qt::Key_BracketRight) c = 0x1D;
        else if (k == Qt::Key_AsciiCircum || k == Qt::Key_6) c = 0x1E;
        else if (k == Qt::Key_Underscore || k == Qt::Key_Minus) c = 0x1F;
        else matched = false;
        if (matched) {
            if (alt) encoded.push_back(0x1B);
            encoded.push_back(c);
        }
    } else if (!isAltGr && alt && !ctrl && k >= Qt::Key_Space && k <= Qt::Key_AsciiTilde) {
        encoded.push_back(0x1B);
        if (k >= Qt::Key_A && k <= Qt::Key_Z) {
            const char base = shift ? 'A' : 'a';
            encoded.push_back(static_cast<std::uint8_t>(base + (k - Qt::Key_A)));
        } else if (!event->text().isEmpty()) {
            const QByteArray u8 = event->text().toUtf8();
            encoded.insert(encoded.end(), u8.begin(), u8.end());
        } else {
            encoded.push_back(static_cast<std::uint8_t>(k));
        }
    } else if (!event->text().isEmpty()) {
        const QByteArray u8 = event->text().toUtf8();
        encoded = tab_->screen()->encode_key(
            terminal::KeyCode::None, kmods,
            std::string_view(u8.constData(), static_cast<std::size_t>(u8.size())));
    }

    if (!encoded.empty()) {
        clearSelection();
        sendInput(encoded);
        event->accept();
    } else {
        QQuickPaintedItem::keyPressEvent(event);
    }
}

void TerminalCanvasItem::focusInEvent(QFocusEvent* event) {
    QQuickPaintedItem::focusInEvent(event);
    if (auto* mgr = qobject_cast<SessionManager*>(session_mgr_)) {
        mgr->setFocusedPane(pane_index_);
    }
    requestFullPaint();
}

void TerminalCanvasItem::focusOutEvent(QFocusEvent* event) {
    preedit_text_.clear();
    requestFullPaint();
    QQuickPaintedItem::focusOutEvent(event);
}

void TerminalCanvasItem::inputMethodEvent(QInputMethodEvent* event) {
    if (!event) {
        return;
    }
    preedit_text_ = event->preeditString();
    if (!event->commitString().isEmpty() && tab_) {
        scrollToBottom();
        const QByteArray u8 = event->commitString().toUtf8();
        clearSelection();
        sendInput(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(u8.constData()),
            static_cast<std::size_t>(u8.size())));
    }
    if (QGuiApplication::inputMethod()) {
        QGuiApplication::inputMethod()->update(Qt::ImCursorRectangle);
    }
    requestFullPaint();
    event->accept();
}

QVariant TerminalCanvasItem::inputMethodQuery(Qt::InputMethodQuery query) const {
    if (query == Qt::ImEnabled) {
        return true;
    }
    if (query == Qt::ImFont) {
        return font_;
    }
    if (query == Qt::ImHints) {
        return static_cast<int>(Qt::ImhNoAutoUppercase | Qt::ImhNoPredictiveText);
    }
    if (query == Qt::ImCursorRectangle) {
        int r = 0;
        int c = 0;
        if (tab_ && tab_->screen()) {
            const auto cur = tab_->screen()->cursor();
            r = cur.row;
            c = cur.col;
        }
        const QPointF pt = cellToPoint(r, c);
        return QRectF(pt.x(), pt.y(), cell_w_, cell_h_);
    }
    return QQuickPaintedItem::inputMethodQuery(query);
}

QPointF TerminalCanvasItem::cellToPoint(int row, int col) const {
    return QPointF(pad_x_ + static_cast<qreal>(col) * cell_w_,
                   pad_y_ + static_cast<qreal>(row) * cell_h_);
}

std::pair<int, int> TerminalCanvasItem::pointToCell(const QPointF& pt) const {
    const int col = std::clamp(static_cast<int>(std::floor((pt.x() - pad_x_) / cell_w_)), 0,
                               std::max(0, grid_cols_));
    const int row = std::clamp(static_cast<int>(std::floor((pt.y() - pad_y_) / cell_h_)), 0,
                               std::max(0, grid_rows_ - 1));
    return {row, col};
}

bool TerminalCanvasItem::isCellSelected(int logicalLine, int col) const {
    if (!has_selection_) {
        return false;
    }
    int sl = sel_start_line_;
    int sc = sel_start_col_;
    int el = sel_end_line_;
    int ec = sel_end_col_;
    if (sl > el || (sl == el && sc > ec)) {
        std::swap(sl, el);
        std::swap(sc, ec);
    }
    if (logicalLine < sl || logicalLine > el) {
        return false;
    }
    if (sl == el) {
        return col >= sc && col < ec;
    }
    if (logicalLine == sl) {
        return col >= sc;
    }
    if (logicalLine == el) {
        return col < ec;
    }
    return true;
}

void TerminalCanvasItem::mousePressEvent(QMouseEvent* event) {
    forceActiveFocus();
    if (auto* mgr = qobject_cast<SessionManager*>(session_mgr_)) {
        mgr->setFocusedPane(pane_index_);
    }
    if (event->button() == Qt::RightButton) {
        const KeybindingManager* keys = KeybindingManager::instance();
        if (keys && !keys->rightClickCopyPaste()) {
            event->accept();
            return;
        }
        if (has_selection_) {
            copySelection();
            has_selection_ = false;
            full_repaint_pending_ = true;
            repaintAllBackbuffer();
            requestFullPaint();
        } else {
            pasteClipboard();
        }
        event->accept();
        return;
    }

    if (event->button() == Qt::LeftButton && event->modifiers().testFlag(Qt::ControlModifier) &&
        tab_ && tab_->screen()) {
        updateHoverLink(event->position(), true);
        if (!hover_link_url_.isEmpty()) {
            const QUrl url(hover_link_url_, QUrl::StrictMode);
            if (url.isValid() && (url.scheme() == QLatin1String("http") ||
                                  url.scheme() == QLatin1String("https") ||
                                  url.scheme() == QLatin1String("ftp"))) {
                QDesktopServices::openUrl(url);
            }
            event->accept();
            return;
        }
    }

    if (event->button() == Qt::LeftButton && tab_ && tab_->screen()) {
        const bool hadSelection = has_selection_;
        const auto [row, col] = pointToCell(event->position());
        const int sb_count = tab_->screen()->scrollback_size();
        const int logicalLine = sb_count - scroll_offset_ + row;
        selecting_ = true;
        has_selection_ = false;
        sel_start_line_ = logicalLine;
        sel_start_col_ = col;
        sel_end_line_ = logicalLine;
        sel_end_col_ = col;
        if (hadSelection) {
            full_repaint_pending_ = true;
            repaintAllBackbuffer();
            requestFullPaint();
        }
        event->accept();
    }
}

void TerminalCanvasItem::mouseMoveEvent(QMouseEvent* event) {
    if (!selecting_ || !tab_ || !tab_->screen()) {
        return;
    }
    const auto [row, col] = pointToCell(event->position());
    const int sb_count = tab_->screen()->scrollback_size();
    const int logicalLine = sb_count - scroll_offset_ + row;
    if (logicalLine != sel_end_line_ || col != sel_end_col_) {
        sel_end_line_ = logicalLine;
        sel_end_col_ = col;
        has_selection_ = (sel_start_line_ != sel_end_line_ || sel_start_col_ != sel_end_col_);
        full_repaint_pending_ = true;
        repaintAllBackbuffer();
        requestFullPaint();
    }
    event->accept();
}

void TerminalCanvasItem::mouseReleaseEvent(QMouseEvent* event) {
    if (event->button() == Qt::LeftButton && selecting_) {
        selecting_ = false;
        event->accept();
    }
}

void TerminalCanvasItem::hoverMoveEvent(QHoverEvent* event) {
    updateHoverLink(event->position(), event->modifiers().testFlag(Qt::ControlModifier));
    QQuickPaintedItem::hoverMoveEvent(event);
}

void TerminalCanvasItem::hoverLeaveEvent(QHoverEvent* event) {
    clearHoverLink();
    QQuickPaintedItem::hoverLeaveEvent(event);
}

void TerminalCanvasItem::keyReleaseEvent(QKeyEvent* event) {
    if (event->key() == Qt::Key_Control) {
        applyLinkCursor(false);
    }
    QQuickPaintedItem::keyReleaseEvent(event);
}

void TerminalCanvasItem::applyLinkCursor(bool ctrlDown) {
    if (!hover_link_url_.isEmpty() && ctrlDown) {
        setCursor(Qt::PointingHandCursor);
    } else {
        setCursor(Qt::IBeamCursor);
    }
}

void TerminalCanvasItem::clearHoverLink() {
    hover_cell_row_ = -1;
    hover_cell_col_ = -1;
    if (hover_link_url_.isEmpty()) {
        return;
    }
    hover_link_url_.clear();
    hover_link_segs_.clear();
    applyLinkCursor(false);
    emit hoveredLinkChanged();
    full_repaint_pending_ = true;
    repaintAllBackbuffer();
    requestFullPaint();
}

void TerminalCanvasItem::updateHoverLink(const QPointF& pos, bool ctrlDown) {
    if (!tab_ || !tab_->screen()) {
        return;
    }
    const auto [row, col] = pointToCell(pos);
    if (row == hover_cell_row_ && col == hover_cell_col_) {
        applyLinkCursor(ctrlDown);
        return;
    }
    hover_cell_row_ = row;
    hover_cell_col_ = col;

    const auto snap = tab_->screen()->snapshot(scroll_offset_);
    const int nrows = static_cast<int>(snap.lines.size());
    QString found;
    std::vector<LinkSegment> segs;
    if (row >= 0 && row < nrows) {
        // Join soft-wrapped rows: `wrapped` marks a row that continues the one above it.
        int first = row;
        while (first > 0 && snap.lines[static_cast<std::size_t>(first)].wrapped) --first;
        int last = row;
        while (last + 1 < nrows && snap.lines[static_cast<std::size_t>(last + 1)].wrapped) ++last;

        QString text;
        std::vector<std::pair<int, int>> pos_of;  // per UTF-16 unit: (row, col)
        for (int r = first; r <= last; ++r) {
            const auto& cells = snap.lines[static_cast<std::size_t>(r)].cells;
            const int n = std::min<int>(grid_cols_, static_cast<int>(cells.size()));
            for (int c = 0; c < n; ++c) {
                const auto& cell = cells[static_cast<std::size_t>(c)];
                if (cell.width == 0) continue;
                const QString piece = cell.utf8.empty()
                                          ? QStringLiteral(" ")
                                          : QString::fromUtf8(cell.utf8.data(),
                                                              static_cast<qsizetype>(cell.utf8.size()));
                for (qsizetype k = 0; k < piece.size(); ++k) {
                    text.append(piece[k]);
                    pos_of.emplace_back(r, c);
                }
            }
        }

        static const QRegularExpression kUrl(
            QStringLiteral(R"((?:https?|ftp)://[A-Za-z0-9\-._~:/?#\[\]@!$&()*+,;=%']+)"),
            QRegularExpression::CaseInsensitiveOption);
        auto it = kUrl.globalMatch(text);
        while (it.hasNext()) {
            const auto m = it.next();
            qsizetype start = m.capturedStart();
            qsizetype end = m.capturedEnd();
            // Trim trailing punctuation that is almost always prose, and unbalanced closers.
            while (end > start) {
                const QChar ch = text[end - 1];
                const QStringView body = QStringView(text).mid(start, end - start);
                if (QStringLiteral(".,;:!?'").contains(ch) ||
                    (ch == QLatin1Char(')') && body.count(QLatin1Char('(')) < body.count(QLatin1Char(')'))) ||
                    (ch == QLatin1Char(']') && body.count(QLatin1Char('[')) < body.count(QLatin1Char(']')))) {
                    --end;
                } else {
                    break;
                }
            }
            if (end - start < 10) continue;
            bool hit = false;
            for (qsizetype i = start; i < end; ++i) {
                if (pos_of[static_cast<std::size_t>(i)].first == row &&
                    pos_of[static_cast<std::size_t>(i)].second == col) {
                    hit = true;
                    break;
                }
            }
            if (!hit) continue;
            found = text.mid(start, end - start);
            const int base = snap.scrollback - std::clamp(scroll_offset_, 0, snap.scrollback);
            for (qsizetype i = start; i < end; ++i) {
                const auto [r, c] = pos_of[static_cast<std::size_t>(i)];
                if (!segs.empty() && segs.back().line == base + r && segs.back().end_col >= c) {
                    segs.back().end_col = std::max(segs.back().end_col, c + 1);
                } else {
                    segs.push_back(LinkSegment{base + r, c, c + 1});
                }
            }
            // Wide cells span two columns.
            for (auto& sgm : segs) {
                const auto& cells = snap.lines[static_cast<std::size_t>(sgm.line - base)].cells;
                if (sgm.end_col < static_cast<int>(cells.size()) &&
                    cells[static_cast<std::size_t>(sgm.end_col)].width == 0) {
                    ++sgm.end_col;
                }
            }
            break;
        }
    }

    const bool changed = found != hover_link_url_;
    hover_link_url_ = found;
    hover_link_segs_ = std::move(segs);
    applyLinkCursor(ctrlDown);
    if (changed) {
        emit hoveredLinkChanged();
        full_repaint_pending_ = true;
        repaintAllBackbuffer();
        requestFullPaint();
    }
}

void TerminalCanvasItem::mouseDoubleClickEvent(QMouseEvent* event) {
    if (event->button() != Qt::LeftButton || !tab_ || !tab_->screen()) {
        QQuickPaintedItem::mouseDoubleClickEvent(event);
        return;
    }
    // Double-click selects the word under the cursor (paths, hostnames and IPs stay whole).
    const auto [row, col] = pointToCell(event->position());
    const terminal::TerminalLine line = tab_->screen()->snapshot_row(row, scroll_offset_);
    const int n = std::min<int>(grid_cols_, static_cast<int>(line.cells.size()));
    if (col < 0 || col >= n || !is_word_cell(line.cells[static_cast<std::size_t>(col)])) {
        event->accept();
        return;
    }
    int start = col;
    while (start > 0) {
        const auto& prev = line.cells[static_cast<std::size_t>(start - 1)];
        if (prev.width != 0 && !is_word_cell(prev)) break;
        --start;
    }
    int end = col + 1;
    while (end < n) {
        const auto& next = line.cells[static_cast<std::size_t>(end)];
        if (next.width != 0 && !is_word_cell(next)) break;
        ++end;
    }
    const int logicalLine = tab_->screen()->scrollback_size() - scroll_offset_ + row;
    selecting_ = false;
    has_selection_ = true;
    sel_start_line_ = logicalLine;
    sel_start_col_ = start;
    sel_end_line_ = logicalLine;
    sel_end_col_ = end;
    full_repaint_pending_ = true;
    repaintAllBackbuffer();
    requestFullPaint();
    event->accept();
}

void TerminalCanvasItem::wheelEvent(QWheelEvent* event) {
    if (!tab_ || !tab_->screen()) {
        return;
    }
    clearHoverLink();
    const int delta = event->angleDelta().y();
    if (delta == 0) {
        event->accept();
        return;
    }
    // Accumulate high-resolution (touchpad / smooth wheel) deltas: one notch = 120 units = 3 lines.
    if ((wheel_accum_ > 0) != (delta > 0)) {
        wheel_accum_ = 0;
    }
    wheel_accum_ += delta;
    const int lines = (wheel_accum_ / 40);
    if (lines == 0) {
        event->accept();
        return;
    }
    wheel_accum_ -= lines * 40;

    if (tab_->screen()->is_alt_screen()) {
        const auto seq = tab_->screen()->encode_key(
            lines > 0 ? terminal::KeyCode::Up : terminal::KeyCode::Down, {});
        for (int i = 0; i < std::abs(lines) && !seq.empty(); ++i) {
            tab_->sendBytes(seq);
        }
        event->accept();
        return;
    }
    const int maxOff = tab_->screen()->scrollback_size();
    const int next = std::clamp(scroll_offset_ + lines, 0, maxOff);
    if (next != scroll_offset_) {
        scroll_offset_ = next;
        full_repaint_pending_ = true;
        repaintAllBackbuffer();
        requestFullPaint();
        emit scrollChanged();
    }
    event->accept();
}

void TerminalCanvasItem::copySelection() {
    if (!has_selection_ || !tab_ || !tab_->screen()) {
        return;
    }
    const std::string text =
        tab_->screen()->extract_text(sel_start_line_, sel_start_col_, sel_end_line_, sel_end_col_);
    if (!text.empty() && QGuiApplication::clipboard()) {
        QGuiApplication::clipboard()->setText(
            QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size())));
    }
}

void TerminalCanvasItem::pasteClipboard() {
    if (!tab_ || !tab_->screen() || !QGuiApplication::clipboard()) {
        return;
    }
    QString text = QGuiApplication::clipboard()->text();
    if (text.isEmpty()) {
        return;
    }
    // A terminal "Enter" is CR. Windows clipboard text uses CRLF, which would send two line
    // breaks per line (blank lines in vim / heredocs), so normalise every newline to CR.
    text.replace(QStringLiteral("\r\n"), QStringLiteral("\r"));
    text.replace(QLatin1Char('\n'), QLatin1Char('\r'));
    scrollToBottom();
    const QByteArray u8 = text.toUtf8();
    const std::string_view view(u8.constData(), static_cast<std::size_t>(u8.size()));
    if (auto* mgr = qobject_cast<SessionManager*>(session_mgr_)) {
        mgr->dispatchPaste(tab_, view);
    } else {
        const auto bytes = tab_->screen()->encode_paste(view);
        sendInput(bytes);
    }
}

void TerminalCanvasItem::scrollToBottom() {
    if (scroll_offset_ != 0) {
        scroll_offset_ = 0;
        full_repaint_pending_ = true;
        repaintAllBackbuffer();
        requestFullPaint();
        emit scrollChanged();
    }
}

}  // namespace krysh::win
