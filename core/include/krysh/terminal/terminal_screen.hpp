#pragma once

#include "krysh/terminal/terminal_renderer.hpp"
#include "krysh/terminal/terminal_types.hpp"

#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

struct VTerm;
struct VTermScreen;

namespace krysh::terminal {

class TerminalScreen {
public:
    struct ScreenSnapshot {
        int cols = 0;
        int rows = 0;
        int scrollback = 0;
        bool bracketed_paste = false;
        std::string title;
        CursorState cursor{};
        std::vector<TerminalLine> lines;
    };

    /// Everything a renderer has not drawn yet, captured atomically with the row contents.
    struct RenderUpdate {
        int cols = 0;
        int rows = 0;
        int scrollback = 0;
        /// `lines` holds every visible row; redraw from scratch.
        bool full = false;
        /// When !full: the live view moved up by this many rows since the last update (shift the
        /// previous frame up before drawing `lines`). Always < rows.
        int scroll_up = 0;
        CursorState cursor{};
        std::vector<RenderRow> lines;  // rows to redraw, ascending by row index
    };

    /// One search hit: logical line (0 = oldest scrollback line) and cell columns [start_col, end_col).
    struct SearchMatch {
        int line = 0;
        int start_col = 0;
        int end_col = 0;
    };

    using OutputCallback = std::function<void(std::span<const std::uint8_t>)>;

    explicit TerminalScreen(int cols = 80,
                            int rows = 24,
                            int max_scrollback = 10000);
    ~TerminalScreen();

    TerminalScreen(const TerminalScreen&) = delete;
    TerminalScreen& operator=(const TerminalScreen&) = delete;
    TerminalScreen(TerminalScreen&&) = delete;
    TerminalScreen& operator=(TerminalScreen&&) = delete;

    void set_renderer(ITerminalRenderer* renderer);
    void add_renderer(ITerminalRenderer* renderer);
    void remove_renderer(ITerminalRenderer* renderer);
    void set_output_callback(OutputCallback cb);

    /// Feeds raw bytes from SSH stdout/stderr into the VT state machine.
    void feed(std::span<const std::uint8_t> bytes);
    void feed(std::string_view text);

    /// Resizes the VT screen; marks all rows dirty and notifies renderer.
    void resize(int cols, int rows);

    /// Returns and clears the list of damaged screen row indices [0, rows).
    [[nodiscard]] std::vector<int> take_dirty_rows();

    /// Snapshots a single visible line.
    /// scroll_offset = 0 shows live screen; scroll_offset > 0 scrolls up into scrollback.
    [[nodiscard]] TerminalLine snapshot_row(int row, int scroll_offset = 0) const;

    /// Atomically snapshots the entire visible screen under a single lock acquisition.
    [[nodiscard]] ScreenSnapshot snapshot(int scroll_offset = 0) const;

    /// Takes the damage accumulated for `renderer` (registered with add_renderer) since its
    /// previous call, together with the contents of exactly the rows it must redraw, under one
    /// lock. A full update is returned on first use, after resizes and mode switches, when
    /// `force_full` is set, or whenever the view is scrolled into history (scroll_offset > 0)
    /// and anything changed.
    [[nodiscard]] RenderUpdate take_render_update(const ITerminalRenderer* renderer,
                                                  int scroll_offset,
                                                  bool force_full);

    /// Extracts plain UTF-8 text between two logical lines in [0, total_lines),
    /// where line 0 is the oldest scrollback line and total_lines - 1 is the bottom live row.
    [[nodiscard]] std::string extract_text(int start_line,
                                           int start_col,
                                           int end_line,
                                           int end_col) const;

    /// Finds every occurrence of `needle` across scrollback and the live screen, oldest first.
    /// Matching is per physical line; case folding applies to ASCII only. At most `max_matches`.
    [[nodiscard]] std::vector<SearchMatch> find_all(std::string_view needle,
                                                    bool case_sensitive,
                                                    std::size_t max_matches = 5000) const;

    /// Encodes a key press or UTF-8 text input into VT escape bytes for SSH stdin.
    [[nodiscard]] std::vector<std::uint8_t> encode_key(KeyCode key,
                                                       KeyModifiers mods,
                                                       std::string_view utf8_text = {}) const;

    /// Encodes pasted UTF-8 text, wrapping with bracketed paste markers when enabled.
    [[nodiscard]] std::vector<std::uint8_t> encode_paste(std::string_view utf8_text) const;

    [[nodiscard]] int cols() const noexcept;
    [[nodiscard]] int rows() const noexcept;
    [[nodiscard]] int scrollback_size() const noexcept;
    [[nodiscard]] CursorState cursor() const noexcept;
    [[nodiscard]] std::string title() const;
    [[nodiscard]] bool is_alt_screen() const noexcept;
    [[nodiscard]] bool is_bracketed_paste() const noexcept;

private:
    struct PendingEvents {
        std::vector<int> dirty_rows;
        bool full_repaint = false;
        bool scrollback_changed = false;
        int scrollback_count = 0;
        bool cursor_changed = false;
        CursorState cursor{};
        bool title_changed = false;
        std::string title;
        bool bell = false;
        std::vector<std::uint8_t> output_bytes;
    };

    struct StoredLine {
        std::vector<RenderCell> cells;
        bool wrapped = false;
    };

    /// Per-renderer damage since that renderer's last take_render_update().
    struct RendererDamage {
        const ITerminalRenderer* renderer = nullptr;
        std::vector<bool> dirty;
        int scroll_up = 0;
        bool full = true;
    };

    void mark_row_dirty_locked(int row);
    void mark_all_dirty_locked();
    void scroll_up_locked(int lines);
    void dispatch_events(PendingEvents& events, const OutputCallback& out_cb) const;
    TerminalLine read_live_row_locked(int row) const;
    void read_live_render_row_locked(int row, std::vector<RenderCell>& out, bool& wrapped) const;
    void read_visible_render_row_locked(int row, int scroll_offset, RenderRow& out) const;
    [[nodiscard]] static TerminalLine to_terminal_line(const StoredLine& line);
    [[nodiscard]] bool query_vterm_bracketed_paste_locked() const;

    friend struct VTermBridge;

    mutable std::mutex mutex_;
    mutable std::recursive_mutex renderer_mutex_;
    VTerm* vt_ = nullptr;
    VTermScreen* screen_ = nullptr;
    int cols_ = 80;
    int rows_ = 24;
    int max_scrollback_ = 10000;

    std::deque<StoredLine> scrollback_;
    std::vector<bool> dirty_rows_;
    std::vector<RendererDamage> damage_;  // guarded by mutex_
    CursorState cursor_{};
    std::string title_;
    bool alt_screen_ = false;
    bool bracketed_paste_ = false;

    std::vector<ITerminalRenderer*> renderers_;
    OutputCallback output_cb_;

    // Temporary collector active only while mutex_ is held inside feed()/resize()/encode_*.
    PendingEvents* active_events_ = nullptr;
    mutable std::vector<std::uint8_t>* active_encode_buf_ = nullptr;
};

}  // namespace krysh::terminal
