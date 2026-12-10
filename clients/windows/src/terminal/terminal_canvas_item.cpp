#include "terminal/terminal_canvas_item.hpp"
#include "controller/keybinding_manager.hpp"
#include "terminal/session_manager.hpp"

#include <QDesktopServices>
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
#include <QWheelEvent>
#include <algorithm>
#include <cmath>
#include <cstdlib>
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

TerminalCanvasItem::TerminalCanvasItem(QQuickItem* parent) : QQuickPaintedItem(parent) {
    setFlag(ItemHasContents, true);
    setFlag(ItemAcceptsInputMethod, true);
    setAcceptedMouseButtons(Qt::LeftButton | Qt::RightButton);
    setAcceptHoverEvents(true);
    setFocus(true);

    rebuildFonts();
    updateMetrics();

    flush_timer_.setSingleShot(true);
    flush_timer_.setInterval(8);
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
    {
        std::lock_guard lock(pending_dirty_mutex_);
        pending_dirty_rows_.clear();
    }

    if (tab_ && tab_->screen()) {
        tab_->screen()->add_renderer(this);
        syncGridSizeToTerminal(true);
    }
    full_repaint_pending_ = true;
    repaintAllBackbuffer();
    update();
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
    full_repaint_pending_ = true;
    repaintAllBackbuffer();
    update();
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
    update();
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
}

void TerminalCanvasItem::clearSelection() {
    if (!has_selection_ && !selecting_) {
        return;
    }
    has_selection_ = false;
    selecting_ = false;
    full_repaint_pending_ = true;
    repaintAllBackbuffer();
    update();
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
    QFontMetricsF fm(font_);
    cell_w_ = std::max<qreal>(6.0, std::ceil(fm.horizontalAdvance(QLatin1Char('M'))));
    cell_h_ = std::max<qreal>(12.0, std::ceil(fm.height() + 2.0));
    baseline_ = std::ceil(fm.ascent() + 1.0);
}

void TerminalCanvasItem::ensureBackbuffer() {
    const qreal dpr = window() ? window()->effectiveDevicePixelRatio() : 1.0;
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

void TerminalCanvasItem::renderRowsToBackbuffer(const std::vector<int>& rows) {
    ensureBackbuffer();
    if (backbuffer_.isNull()) {
        return;
    }
    if (!tab_ || !tab_->screen()) {
        backbuffer_.fill(theme_.background);
        return;
    }

    QPainter p(&backbuffer_);
    p.setCompositionMode(QPainter::CompositionMode_Source);
    p.setFont(font_);

    auto* screen = tab_->screen();
    const auto snap = screen->snapshot(scroll_offset_);
    std::vector<std::uint8_t> match_state;
    const QColor hitColor = theme_.isLight ? QColor(245, 190, 40, 120) : QColor(230, 180, 60, 110);
    const QColor currentHitColor = theme_.isLight ? QColor(240, 128, 30, 190) : QColor(255, 150, 50, 190);
    const int sb_count = snap.scrollback;
    const int clamped_offset = std::clamp(scroll_offset_, 0, sb_count);

    for (int r : rows) {
        if (r < 0 || r >= grid_rows_ || r >= static_cast<int>(snap.lines.size())) {
            continue;
        }
        const qreal y = pad_y_ + static_cast<qreal>(r) * cell_h_;
        const QRectF rowRect(0.0, y, width(), cell_h_);
        p.fillRect(rowRect, theme_.background);

        const terminal::TerminalLine& line = snap.lines[static_cast<std::size_t>(r)];
        const int logicalLine = sb_count - clamped_offset + r;
        const int maxCols = std::min<int>(grid_cols_, static_cast<int>(line.cells.size()));

        // 0 = none, 1 = search hit, 2 = current search hit
        match_state.assign(static_cast<std::size_t>(std::max(0, maxCols)), 0);
        if (!matches_.empty()) {
            auto it = std::lower_bound(
                matches_.begin(), matches_.end(), logicalLine,
                [](const terminal::TerminalScreen::SearchMatch& m, int ln) { return m.line < ln; });
            for (; it != matches_.end() && it->line == logicalLine; ++it) {
                const bool isCurrent =
                    current_match_ >= 0 && (it - matches_.begin()) == current_match_;
                for (int c = std::max(0, it->start_col); c < std::min(maxCols, it->end_col); ++c) {
                    auto& st = match_state[static_cast<std::size_t>(c)];
                    st = std::max<std::uint8_t>(st, isCurrent ? 2 : 1);
                }
            }
        }

        p.setCompositionMode(QPainter::CompositionMode_SourceOver);
        const QFont* activeFont = nullptr;
        QColor activePen;

        for (int c = 0; c < maxCols; ++c) {
            const auto& cell = line.cells[static_cast<std::size_t>(c)];
            if (cell.width == 0) {
                continue;
            }
            const qreal x = pad_x_ + static_cast<qreal>(c) * cell_w_;
            const qreal spanW = static_cast<qreal>(std::max<int>(1, cell.width)) * cell_w_;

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

            if (bg.alpha() > 0) {
                p.fillRect(QRectF(x, y, spanW, cell_h_), bg);
            }
            if (const auto st = match_state[static_cast<std::size_t>(c)]; st != 0) {
                p.fillRect(QRectF(x, y, spanW, cell_h_), st == 2 ? currentHitColor : hitColor);
            }
            if (isCellSelected(logicalLine, c)) {
                p.fillRect(QRectF(x, y, spanW, cell_h_), theme_.selection);
            }

            // Blank cells only need their background: skipping glyph shaping for them is the
            // single largest win for full-screen repaints (most of a terminal is whitespace).
            if (!is_blank_cell(cell)) {
                const QFont* wanted = cell.attrs.bold
                                          ? (cell.attrs.italic ? &font_bold_italic_ : &font_bold_)
                                          : (cell.attrs.italic ? &font_italic_ : &font_);
                if (wanted != activeFont) {
                    p.setFont(*wanted);
                    activeFont = wanted;
                }
                if (fg != activePen) {
                    p.setPen(fg);
                    activePen = fg;
                }
                p.drawText(QPointF(x, y + baseline_),
                           QString::fromUtf8(cell.utf8.data(),
                                             static_cast<qsizetype>(cell.utf8.size())));
            }
            bool inLink = false;
            for (const auto& seg : hover_link_segs_) {
                if (seg.line == logicalLine && c >= seg.start_col && c < seg.end_col) {
                    inLink = true;
                    break;
                }
            }
            if (cell.attrs.underline || inLink) {
                p.fillRect(QRectF(x, y + baseline_ + 1.0, spanW, 1.0), fg);
            }
            if (cell.attrs.strike) {
                p.fillRect(QRectF(x, y + std::floor(cell_h_ / 2.0), spanW, 1.0), fg);
            }
        }
        p.setCompositionMode(QPainter::CompositionMode_Source);
    }

    // Clear top/bottom padding strips on full repaint
    if (static_cast<int>(rows.size()) == grid_rows_) {
        p.fillRect(QRectF(0.0, 0.0, width(), pad_y_), theme_.background);
        const qreal bottomY = pad_y_ + static_cast<qreal>(grid_rows_) * cell_h_;
        if (bottomY < height()) {
            p.fillRect(QRectF(0.0, bottomY, width(), height() - bottomY), theme_.background);
        }
    }
}

void TerminalCanvasItem::repaintAllBackbuffer() {
    std::vector<int> allRows;
    allRows.reserve(static_cast<std::size_t>(grid_rows_));
    for (int r = 0; r < grid_rows_; ++r) {
        allRows.push_back(r);
    }
    if (tab_ && tab_->screen()) {
        (void)tab_->screen()->take_dirty_rows();
    }
    renderRowsToBackbuffer(allRows);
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
    painter->drawImage(QPointF(0.0, 0.0), backbuffer_);

    if (!tab_ || !tab_->screen()) {
        return;
    }

    // Draw cursor and Windows Chinese IME inline preedit string when viewing live bottom
    if (scroll_offset_ == 0) {
        const auto cur = tab_->screen()->cursor();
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
    }
}

void TerminalCanvasItem::scheduleFlush() {
    if (flush_scheduled_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    QMetaObject::invokeMethod(
        this,
        [this]() {
            if (!flush_timer_.isActive()) {
                flush_timer_.start();
            }
        },
        Qt::QueuedConnection);
}

void TerminalCanvasItem::flushDirtyRows() {
    flush_scheduled_.store(false, std::memory_order_release);
    if (!tab_ || !tab_->screen()) {
        return;
    }
    if (!search_query_.isEmpty() && !search_refresh_timer_.isActive()) {
        search_refresh_timer_.start();
    }
    std::vector<int> dirty;
    {
        std::lock_guard lock(pending_dirty_mutex_);
        dirty.swap(pending_dirty_rows_);
    }
    if (full_repaint_pending_ || (scroll_offset_ > 0 && !dirty.empty())) {
        repaintAllBackbuffer();
        update();
        return;
    }
    if (!dirty.empty()) {
        (void)tab_->screen()->take_dirty_rows();
        std::sort(dirty.begin(), dirty.end());
        dirty.erase(std::unique(dirty.begin(), dirty.end()), dirty.end());
        renderRowsToBackbuffer(dirty);
        update();
    }
}

void TerminalCanvasItem::on_screen_damaged(std::span<const int> dirty_rows) {
    {
        std::lock_guard lock(pending_dirty_mutex_);
        pending_dirty_rows_.insert(pending_dirty_rows_.end(), dirty_rows.begin(), dirty_rows.end());
    }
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
        update();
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
    update();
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
    update();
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
            update();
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
            update();
        },
        Qt::QueuedConnection);
}

void TerminalCanvasItem::geometryChange(const QRectF& newGeometry, const QRectF& oldGeometry) {
    QQuickPaintedItem::geometryChange(newGeometry, oldGeometry);
    if (newGeometry.size() != oldGeometry.size()) {
        syncGridSizeToTerminal();
        full_repaint_pending_ = true;
        repaintAllBackbuffer();
        update();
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
    update();
}

void TerminalCanvasItem::focusOutEvent(QFocusEvent* event) {
    preedit_text_.clear();
    update();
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
    update();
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
            update();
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
            update();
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
        update();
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
    update();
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
        update();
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
    update();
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
        update();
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
        update();
        emit scrollChanged();
    }
}

}  // namespace krysh::win
