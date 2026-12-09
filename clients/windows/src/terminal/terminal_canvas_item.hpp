#pragma once

#include "krysh/terminal/terminal_renderer.hpp"
#include "terminal/terminal_tab.hpp"
#include "terminal/terminal_theme.hpp"

#include <QFont>
#include <QImage>
#include <QPointer>
#include <QQuickPaintedItem>
#include <QTimer>
#include <QVariant>
#include <atomic>
#include <mutex>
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

public:
    explicit TerminalCanvasItem(QQuickItem* parent = nullptr);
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

signals:
    void hoveredLinkChanged();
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
    void renderRowsToBackbuffer(const std::vector<int>& rows);
    void repaintAllBackbuffer();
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
    bool full_repaint_pending_ = true;
    std::atomic<bool> flush_scheduled_{false};
    std::mutex pending_dirty_mutex_;
    std::vector<int> pending_dirty_rows_;
    QTimer flush_timer_;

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
