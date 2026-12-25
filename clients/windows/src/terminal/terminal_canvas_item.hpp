#pragma once

#include "krysh/terminal/terminal_renderer.hpp"
#include "terminal/terminal_tab.hpp"
#include "terminal/terminal_theme.hpp"

#include <QElapsedTimer>
#include <QFont>
#include <QGlyphRun>
#include <QImage>
#include <QRawFont>
#include <QPointer>
#include <QQuickPaintedItem>
#include <QTimer>
#include <QVariant>
#include <array>
#include <atomic>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace krysh::win {

class TerminalCanvasItem : public QQuickPaintedItem, public terminal::ITerminalRenderer {
    Q_OBJECT
    Q_PROPERTY(QObject* tab READ tab WRITE setTab NOTIFY tabChanged)
    Q_PROPERTY(QObject* sessionManager READ sessionManager WRITE setSessionManager NOTIFY sessionManagerChanged)
    Q_PROPERTY(int paneIndex READ paneIndex WRITE setPaneIndex NOTIFY paneIndexChanged)
    Q_PROPERTY(QString themeId READ themeId WRITE setThemeId NOTIFY themeChanged)
    Q_PROPERTY(int fontSize READ fontSize WRITE setFontSize NOTIFY fontSizeChanged)
    Q_PROPERTY(int scrollOffset READ scrollOffset NOTIFY scrollChanged)
    Q_PROPERTY(int maxScrollOffset READ maxScrollOffset NOTIFY scrollChanged)
    Q_PROPERTY(int searchMatchCount READ searchMatchCount NOTIFY searchChanged)
    Q_PROPERTY(int searchCurrentIndex READ searchCurrentIndex NOTIFY searchChanged)
    Q_PROPERTY(bool searchActive READ searchActive NOTIFY searchChanged)
    Q_PROPERTY(QString hoveredLink READ hoveredLink NOTIFY hoveredLinkChanged)
    // While true (a UI animation is resizing the pane) the grid and the remote PTY keep their
    // size and the existing frame is reused; the real resize happens once when it turns false.
    Q_PROPERTY(bool resizeDeferred READ resizeDeferred WRITE setResizeDeferred NOTIFY resizeDeferredChanged)

public:
    explicit TerminalCanvasItem(QQuickItem* parent = nullptr);

    /// Starts (once) a background warm-up of the system font fallback; call early at startup.
    static void prewarmFontFallback();
    ~TerminalCanvasItem() override;

    [[nodiscard]] QObject* tab() const noexcept { return tab_.data(); }
    void setTab(QObject* tabObj);

    [[nodiscard]] QObject* sessionManager() const noexcept;
    void setSessionManager(QObject* mgr);

    [[nodiscard]] int paneIndex() const noexcept { return pane_index_; }
    void setPaneIndex(int idx);

    [[nodiscard]] QString themeId() const { return theme_.id; }
    void setThemeId(const QString& id);

    [[nodiscard]] int fontSize() const noexcept { return font_size_; }
    void setFontSize(int size);

    [[nodiscard]] int scrollOffset() const noexcept { return scroll_offset_; }
    [[nodiscard]] int maxScrollOffset() const noexcept;

    void paint(QPainter* painter) override;

    Q_INVOKABLE void copySelection();
    Q_INVOKABLE void pasteClipboard();
    Q_INVOKABLE void scrollToBottom();

    // Scrollback search. `searchPrevious` walks towards older output, `searchNext` towards newer.
    Q_INVOKABLE void setSearch(const QString& query, bool caseSensitive);
    Q_INVOKABLE void searchNext();
    Q_INVOKABLE void searchPrevious();
    Q_INVOKABLE void clearSearch();
    [[nodiscard]] int searchMatchCount() const noexcept { return static_cast<int>(matches_.size()); }
    [[nodiscard]] int searchCurrentIndex() const noexcept { return current_match_; }
    [[nodiscard]] bool searchActive() const noexcept { return !search_query_.isEmpty(); }

    // ITerminalRenderer (called from SSH worker thread via TerminalScreen::feed)
    void on_screen_damaged(std::span<const int> dirty_rows) override;
    void on_scrollback_changed(int total_scrollback_lines) override;
    void on_cursor_changed(const terminal::CursorState& cursor) override;
    void on_title_changed(std::string_view title) override;
    void on_bell() override;
    void request_full_repaint() override;

    [[nodiscard]] QString hoveredLink() const { return hover_link_url_; }

    [[nodiscard]] bool resizeDeferred() const noexcept { return resize_deferred_; }
    void setResizeDeferred(bool deferred);

signals:
    void hoveredLinkChanged();
    void resizeDeferredChanged();
    void tabChanged();
    void sessionManagerChanged();
    void paneIndexChanged();
    void themeChanged();
    void fontSizeChanged();
    void scrollChanged();
    void searchChanged();

protected:
    void geometryChange(const QRectF& newGeometry, const QRectF& oldGeometry) override;
    void keyPressEvent(QKeyEvent* event) override;
    void focusInEvent(QFocusEvent* event) override;
    void focusOutEvent(QFocusEvent* event) override;
    void inputMethodEvent(QInputMethodEvent* event) override;
    [[nodiscard]] QVariant inputMethodQuery(Qt::InputMethodQuery query) const override;
    void mousePressEvent(QMouseEvent* event) override;
    void mouseMoveEvent(QMouseEvent* event) override;
    void mouseReleaseEvent(QMouseEvent* event) override;
    void mouseDoubleClickEvent(QMouseEvent* event) override;
    void hoverMoveEvent(QHoverEvent* event) override;
    void hoverLeaveEvent(QHoverEvent* event) override;
    void keyReleaseEvent(QKeyEvent* event) override;
    void wheelEvent(QWheelEvent* event) override;

private:
    friend struct TerminalCanvasBenchAccess;  // bench/terminal_render_bench.cpp

    void scheduleFlush();
    void flushDirtyRows();
    void updateMetrics();
    void rebuildFonts();
    void clearSelection();
    void sendInput(std::span<const std::uint8_t> bytes);
    void recomputeSearch(bool keepPosition);
    void revealCurrentMatch();
    void searchStep(int delta);
    void ensureBackbuffer();
    /// Draws the given rows into the backbuffer (rows replace whatever was there).
    void renderRows(const std::vector<terminal::RenderRow>& rows, int scrollback);
    /// Shifts the drawn rows up by `lines` (a full-screen scroll), leaving the vacated rows stale.
    bool scrollBackbuffer(int lines);
    void repaintAllBackbuffer();
    /// Schedules a repaint of `r` only (QQuickPaintedItem uploads just that region).
    void requestPaint(const QRectF& r);
    void requestFullPaint();
    [[nodiscard]] QRectF rowRect(int row) const;
    [[nodiscard]] QRectF cursorRect(const terminal::CursorState& cur) const;

    // Glyph lookup: code point -> (raw font, glyph index), including fallback fonts for CJK,
    // so runs of cells can be drawn with one drawGlyphRun instead of one drawText per cell.
    struct GlyphRef {
        int font = -1;  // index into raw_fonts_, -1 = not drawable as a glyph run
        quint32 glyph = 0;
    };
    GlyphRef glyphFor(int variant, char32_t cp);
    [[nodiscard]] const QFont& fontForVariant(int variant) const;

    // Cell tile cache: a cell's final pixels (theme background + cell background + glyph),
    // rendered once per distinct look and then copied scanline by scanline. Copying avoids
    // re-blending glyph coverage on every frame, which dominated full-screen redraws.
    struct TileKey {
        std::uint64_t glyph = 0;  // font slot, glyph index, variant, width
        std::uint64_t colors = 0; // fg rgba, bg rgba
        bool operator==(const TileKey&) const noexcept = default;
    };
    struct TileKeyHash {
        std::size_t operator()(const TileKey& k) const noexcept {
            return std::hash<std::uint64_t>{}(k.glyph * 0x9E3779B97F4A7C15ULL ^ k.colors);
        }
    };
    const QImage& tileFor(const GlyphRef& g, int variant, int width, const QColor& fg, const QColor& bg);
    void blitTile(const QImage& tile, int xDev, int yDev);
    void invalidateTiles();
    void syncGridSizeToTerminal(bool force = false);
    [[nodiscard]] QPointF cellToPoint(int row, int col) const;
    [[nodiscard]] std::pair<int, int> pointToCell(const QPointF& pt) const;
    [[nodiscard]] bool isCellSelected(int logicalLine, int col) const;

    QPointer<TerminalTab> tab_;
    QObject* session_mgr_ = nullptr;
    int pane_index_ = 0;
    TerminalTheme theme_ = TerminalTheme::byId(QStringLiteral("liquid_glass_light"));
    QFont font_;
    QFont font_bold_;
    QFont font_italic_;
    QFont font_bold_italic_;
    int font_size_ = 10;
    int wheel_accum_ = 0;

    qreal cell_w_ = 9.0;
    qreal cell_h_ = 20.0;
    qreal baseline_ = 15.0;
    qreal pad_x_ = 12.0;
    qreal pad_y_ = 10.0;

    int grid_cols_ = 80;
    int grid_rows_ = 24;
    int scroll_offset_ = 0;
    int last_scrollback_size_ = 0;

    QImage backbuffer_;
    qreal dpr_ = 1.0;
    bool full_repaint_pending_ = true;
    bool resize_deferred_ = false;
    std::atomic<bool> flush_scheduled_{false};
    QTimer flush_timer_;
    QElapsedTimer last_flush_;  // paces flushes to the display refresh under heavy output
    QRectF paint_dirty_;        // union of regions requested since the last paint()
    QRectF last_cursor_rect_;   // where paint() last drew the cursor

    std::vector<QRawFont> raw_fonts_;
    std::array<int, 4> primary_raw_font_{-1, -1, -1, -1};
    std::unordered_map<std::uint64_t, GlyphRef> glyph_cache_;
    QList<quint32> run_glyphs_;
    QList<QPointF> run_positions_;
    std::vector<std::uint8_t> match_state_;
    std::vector<std::uint8_t> tiled_;
    std::unordered_map<TileKey, QImage, TileKeyHash> tiles_;
    int cell_w_dev_ = 9;
    int cell_h_dev_ = 20;
    int pad_x_dev_ = 12;
    int pad_y_dev_ = 10;
    std::vector<QColor> row_bg_;
    std::vector<QColor> row_fg_;

    QString preedit_text_;

    QString search_query_;
    bool search_case_sensitive_ = false;
    std::vector<terminal::TerminalScreen::SearchMatch> matches_;
    int current_match_ = -1;  // index into matches_, -1 when none
    QTimer search_refresh_timer_;

    bool selecting_ = false;
    bool has_selection_ = false;

    // URL under the mouse (visible rows only, soft-wrapped rows joined).
    struct LinkSegment {
        int line = 0;  // logical line
        int start_col = 0;
        int end_col = 0;  // exclusive
    };
    void updateHoverLink(const QPointF& pos, bool ctrlDown);
    void clearHoverLink();
    void applyLinkCursor(bool ctrlDown);
    std::vector<LinkSegment> hover_link_segs_;
    QString hover_link_url_;
    int hover_cell_row_ = -1;
    int hover_cell_col_ = -1;
    int sel_start_line_ = 0;
    int sel_start_col_ = 0;
    int sel_end_line_ = 0;
    int sel_end_col_ = 0;
};

}  // namespace krysh::win
