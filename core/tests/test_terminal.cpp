#include <catch2/catch_test_macros.hpp>

#include "krysh/terminal/terminal_renderer.hpp"
#include "krysh/terminal/terminal_screen.hpp"

#include <algorithm>
#include <iterator>
#include <random>
#include <string>
#include <vector>

namespace {

class MockRenderer final : public krysh::terminal::ITerminalRenderer {
public:
    void on_screen_damaged(std::span<const int> dirty_rows) override {
        damaged_calls++;
        last_dirty_rows.assign(dirty_rows.begin(), dirty_rows.end());
    }
    void on_scrollback_changed(int total_scrollback_lines) override {
        last_scrollback_count = total_scrollback_lines;
    }
    void on_cursor_changed(const krysh::terminal::CursorState& cursor) override {
        last_cursor = cursor;
    }
    void on_title_changed(std::string_view title) override {
        last_title = std::string(title);
    }
    void on_bell() override { bell_count++; }
    void request_full_repaint() override { full_repaint_count++; }

    int damaged_calls = 0;
    std::vector<int> last_dirty_rows;
    int last_scrollback_count = 0;
    krysh::terminal::CursorState last_cursor{};
    std::string last_title;
    int bell_count = 0;
    int full_repaint_count = 0;
};

}  // namespace

TEST_CASE("TerminalScreen handles ASCII, CJK wide chars, Emoji, and TrueColor SGR", "[terminal]") {
    krysh::terminal::TerminalScreen screen(40, 10, 100);
    MockRenderer renderer;
    screen.set_renderer(&renderer);
    (void)screen.take_dirty_rows();

    // TrueColor RGB foreground + bold + CJK + ASCII
    screen.feed("\x1b[1;38;2;20;120;240mHi中文🚀\x1b[0m");

    REQUIRE(renderer.damaged_calls >= 1);
    auto dirty = screen.take_dirty_rows();
    REQUIRE(std::find(dirty.begin(), dirty.end(), 0) != dirty.end());
    // Taking dirty rows clears them
    REQUIRE(screen.take_dirty_rows().empty());

    auto row0 = screen.snapshot_row(0);
    REQUIRE(row0.cells.size() == 40);
    REQUIRE(row0.cells[0].utf8 == "H");
    REQUIRE(row0.cells[0].width == 1);
    REQUIRE(row0.cells[0].attrs.bold);
    REQUIRE(row0.cells[0].fg.kind == krysh::terminal::TerminalColor::Kind::Rgb);
    REQUIRE(row0.cells[0].fg.r == 20);
    REQUIRE(row0.cells[0].fg.g == 120);
    REQUIRE(row0.cells[0].fg.b == 240);

    // Wide CJK characters occupy 2 columns (width=2 followed by width=0)
    REQUIRE(row0.cells[2].utf8 == "中");
    REQUIRE(row0.cells[2].width == 2);
    REQUIRE(row0.cells[3].width == 0);
    REQUIRE(row0.cells[4].utf8 == "文");
    REQUIRE(row0.cells[4].width == 2);
    REQUIRE(row0.cells[5].width == 0);
    REQUIRE(row0.cells[6].utf8 == "🚀");
    REQUIRE(row0.cells[6].width == 2);
    REQUIRE(row0.cells[7].width == 0);

    REQUIRE(screen.extract_text(0, 0, 0, 10) == "Hi中文🚀");
}

TEST_CASE("TerminalScreen scrollback, title, altscreen, and DSR response", "[terminal]") {
    krysh::terminal::TerminalScreen screen(20, 4, 50);
    MockRenderer renderer;
    std::string output_captured;
    screen.set_renderer(&renderer);
    screen.set_output_callback([&](std::span<const std::uint8_t> data) {
        output_captured.append(reinterpret_cast<const char*>(data.data()), data.size());
    });

    // OSC 2 window title + bell
    screen.feed("\x1b]2;prod-gateway\x07\x07");
    REQUIRE(screen.title() == "prod-gateway");
    REQUIRE(renderer.last_title == "prod-gateway");
    REQUIRE(renderer.bell_count == 1);

    // Emit 6 lines into a 4-row screen -> at least 2 lines pushed to scrollback
    screen.feed("L1\r\nL2\r\nL3\r\nL4\r\nL5\r\nL6");
    REQUIRE(screen.scrollback_size() >= 2);
    REQUIRE(renderer.last_scrollback_count == screen.scrollback_size());
    REQUIRE(screen.snapshot_row(0, screen.scrollback_size()).cells[0].utf8 == "L");
    REQUIRE(screen.snapshot_row(0, screen.scrollback_size()).cells[1].utf8 == "1");

    // Device Status Report (DSR) triggers output callback
    screen.feed("\x1b[6n");
    REQUIRE(output_captured.find("\x1b[") != std::string::npos);

    // AltScreen switch
    screen.feed("\x1b[?1049h");
    REQUIRE(screen.is_alt_screen());
    screen.feed("\x1b[?1049l");
    REQUIRE_FALSE(screen.is_alt_screen());
}

TEST_CASE("TerminalScreen encodes keys and bracketed paste", "[terminal]") {
    krysh::terminal::TerminalScreen screen(80, 24);

    auto up = screen.encode_key(krysh::terminal::KeyCode::Up, {});
    REQUIRE(std::string(up.begin(), up.end()) == "\x1b[A");

    auto ctrl_c = screen.encode_key(krysh::terminal::KeyCode::None, {.ctrl = true}, "c");
    REQUIRE(ctrl_c.size() == 1);
    REQUIRE(ctrl_c[0] == 0x03);

    auto plain_paste = screen.encode_paste("echo hi");
    REQUIRE(std::string(plain_paste.begin(), plain_paste.end()) == "echo hi");

    screen.feed("\x1b[?2004h");
    REQUIRE(screen.is_bracketed_paste());
    auto bracketed = screen.encode_paste("echo hi");
    REQUIRE(std::string(bracketed.begin(), bracketed.end()) == "\x1b[200~echo hi\x1b[201~");

    // Split packet bracketed paste disable + same-packet enable/disable ordering
    screen.feed("\x1b[?20");
    screen.feed("04l");
    REQUIRE_FALSE(screen.is_bracketed_paste());
    screen.feed("\x1b[?2004h...\x1b[?2004l");
    REQUIRE_FALSE(screen.is_bracketed_paste());

    // Multi-parameter DECSET/DECRST
    screen.feed("\x1b[?1004;2004h");
    REQUIRE(screen.is_bracketed_paste());
    screen.feed("\x1b[?1004;2004l");
    REQUIRE_FALSE(screen.is_bracketed_paste());

    // DECSTR soft reset disables bracketed paste and subsequent feeds stay disabled
    screen.feed("\x1b[?2004h");
    REQUIRE(screen.is_bracketed_paste());
    screen.feed("\x1b[!p");
    REQUIRE_FALSE(screen.is_bracketed_paste());
    screen.feed("ok");
    REQUIRE_FALSE(screen.is_bracketed_paste());

    // RIS full reset disables bracketed paste
    screen.feed("\x1b[?2004h");
    REQUIRE(screen.is_bracketed_paste());
    screen.feed("\x1b" "c");
    REQUIRE_FALSE(screen.is_bracketed_paste());
}

TEST_CASE("TerminalScreen clamps huge dimensions, prevents reentrant renderer deadlock, takes atomic snapshots, and sanitizes bracketed paste",
          "[terminal]") {
    // Huge dimensions must be safely clamped without integer overflow or crash
    krysh::terminal::TerminalScreen screen(999999, 999999, 100);
    REQUIRE(screen.cols() == 1000);
    REQUIRE(screen.rows() == 500);
    screen.resize(80, 24);
    REQUIRE(screen.cols() == 80);
    REQUIRE(screen.rows() == 24);

    // Reentrant remove_renderer from inside callback must not deadlock
    struct ReentrantRenderer final : krysh::terminal::ITerminalRenderer {
        krysh::terminal::TerminalScreen* target = nullptr;
        int calls = 0;
        void on_screen_damaged(std::span<const int>) override {
            ++calls;
            target->remove_renderer(this);
        }
        void on_scrollback_changed(int) override {}
        void on_cursor_changed(const krysh::terminal::CursorState&) override {}
        void on_title_changed(std::string_view) override {}
        void on_bell() override {}
        void request_full_repaint() override {}
    };
    ReentrantRenderer rr;
    rr.target = &screen;
    screen.add_renderer(&rr);
    screen.feed("hello");
    REQUIRE(rr.calls == 1);

    // Atomic snapshot consistency
    auto snap = screen.snapshot(0);
    REQUIRE(snap.cols == 80);
    REQUIRE(snap.rows == 24);
    REQUIRE(snap.lines.size() == 24);
    REQUIRE(snap.lines[0].cells.size() == 80);
    REQUIRE(snap.lines[0].cells[0].utf8 == "h");

    // Bracketed paste sanitization strips embedded end-paste sequences (7-bit and 8-bit C1)
    screen.feed("\x1b[?2004h");
    auto pasted = screen.encode_paste("safe\x1b[201~;rm -rf /");
    const std::string pasted_str(pasted.begin(), pasted.end());
    REQUIRE(pasted_str == "\x1b[200~safe;rm -rf /\x1b[201~");

    // C1 CSI in UTF-8 is U+009B = C2 9B
    auto pasted_c1 = screen.encode_paste("safe\xc2\x9b" "201~;rm -rf /");
    const std::string pasted_c1_str(pasted_c1.begin(), pasted_c1.end());
    REQUIRE(pasted_c1_str == "\x1b[200~safe;rm -rf /\x1b[201~");

    // A 0x9B continuation byte inside a normal character must be preserved ("Û" = C3 9B)
    auto pasted_u = screen.encode_paste("\xc3\x9b" "201~");
    const std::string pasted_u_str(pasted_u.begin(), pasted_u.end());
    REQUIRE(pasted_u_str == "\x1b[200~\xc3\x9b" "201~\x1b[201~");

    // Removing a C1 marker must not splice its neighbours into a 7-bit one, and vice versa
    for (const std::string payload : {std::string("a\x1b[20\xc2\x9b" "201~1~b"),
                                      std::string("a\xc2\x9b" "20\x1b[201~1~b")}) {
        auto mixed = screen.encode_paste(payload);
        const std::string mixed_str(mixed.begin(), mixed.end());
        const std::string inner = mixed_str.substr(6, mixed_str.size() - 12);
        CHECK(inner.find("\x1b[201~") == std::string::npos);
        CHECK(inner.find("\xc2\x9b" "201~") == std::string::npos);
    }

    // Removing one end marker must not splice its neighbours into a new one
    // ("\x1b[20" + "\x1b[201~" + "1~" collapses to "\x1b[201~"), including nested layers.
    for (const std::string payload : {std::string("a\x1b[20\x1b[201~1~b"),
                                      std::string("a\x1b[20\x1b[20\x1b[201~1~1~b"),
                                      std::string("\x1b[201~\x1b[201~b")}) {
        auto spliced = screen.encode_paste(payload);
        const std::string spliced_str(spliced.begin(), spliced.end());
        const std::string inner = spliced_str.substr(6, spliced_str.size() - 12);
        CHECK(inner.find("\x1b[201~") == std::string::npos);
        CHECK(spliced_str.rfind("\x1b[201~") == spliced_str.size() - 6);
    }
}

TEST_CASE("TerminalScreen find_all searches scrollback and live rows with column mapping", "[terminal]") {
    krysh::terminal::TerminalScreen screen(40, 4, 100);
    screen.feed("alpha ERROR one\r\n");
    screen.feed("beta\r\n");
    screen.feed("\xe4\xb8\xad\xe6\x96\x87 error two error\r\n");  // two wide CJK chars, then text
    screen.feed("gamma\r\n");
    screen.feed("delta");
    REQUIRE(screen.scrollback_size() >= 1);

    const auto insensitive = screen.find_all("error", false);
    REQUIRE(insensitive.size() == 3);
    // Oldest first: the scrolled-off "alpha ERROR one" line comes before the live rows.
    CHECK(insensitive[0].line == 0);
    CHECK(insensitive[0].start_col == 6);
    CHECK(insensitive[0].end_col == 11);
    // Two wide CJK cells (4 columns) + one space precede the first match on that line.
    CHECK(insensitive[1].start_col == 5);
    CHECK(insensitive[1].end_col == 10);
    CHECK(insensitive[2].line == insensitive[1].line);
    CHECK(insensitive[2].start_col == 15);

    const auto sensitive = screen.find_all("ERROR", true);
    REQUIRE(sensitive.size() == 1);
    CHECK(sensitive[0].line == 0);

    const auto cjk = screen.find_all("\xe6\x96\x87", true);  // second CJK char
    REQUIRE(cjk.size() == 1);
    CHECK(cjk[0].start_col == 2);
    CHECK(cjk[0].end_col == 4);

    CHECK(screen.find_all("", false).empty());
    CHECK(screen.find_all("nomatch", false).empty());
    CHECK(screen.find_all("error", false, 2).size() == 2);
}


namespace {

struct NullRenderer final : krysh::terminal::ITerminalRenderer {
    void on_screen_damaged(std::span<const int>) override {}
    void on_scrollback_changed(int) override {}
    void on_cursor_changed(const krysh::terminal::CursorState&) override {}
    void on_title_changed(std::string_view) override {}
    void on_bell() override {}
    void request_full_repaint() override {}
};

std::string render_row_text(const krysh::terminal::RenderRow& row) {
    std::string out;
    for (const auto& cell : row.cells) {
        for (std::uint32_t cp : cell.chars) {
            if (cp == 0) break;
            if (cp < 0x80) out.push_back(static_cast<char>(cp));
            else out += "\xEF\xBF\xBD";  // stand-in; only equality matters
        }
        out.push_back(cell.chars[0] == 0 ? '.' : '|');
        out.push_back(static_cast<char>('0' + static_cast<int>(cell.fg.kind)));
    }
    return out;
}

}  // namespace

TEST_CASE("take_render_update replays to the same frame as a full snapshot", "[terminal]") {
    krysh::terminal::TerminalScreen screen(24, 6, 50);
    NullRenderer renderer;
    screen.add_renderer(&renderer);

    // A renderer-side model of the drawn frame, updated only from take_render_update.
    std::vector<std::string> frame;
    int scroll_frames = 0;
    auto apply = [&](const krysh::terminal::TerminalScreen::RenderUpdate& up) {
        if (up.full) {
            REQUIRE(static_cast<int>(up.lines.size()) == up.rows);
            frame.assign(static_cast<std::size_t>(up.rows), {});
        } else if (up.scroll_up > 0) {
            REQUIRE(up.scroll_up < up.rows);
            ++scroll_frames;
            frame.erase(frame.begin(), frame.begin() + up.scroll_up);
            frame.resize(static_cast<std::size_t>(up.rows));
        }
        for (const auto& line : up.lines) {
            frame[static_cast<std::size_t>(line.row)] = render_row_text(line);
        }
    };
    auto expected = [&]() {
        NullRenderer probe;
        screen.add_renderer(&probe);
        auto full = screen.take_render_update(&probe, 0, true);
        screen.remove_renderer(&probe);
        std::vector<std::string> rows;
        for (const auto& line : full.lines) rows.push_back(render_row_text(line));
        return rows;
    };

    auto first = screen.take_render_update(&renderer, 0, false);
    REQUIRE(first.full);
    apply(first);

    // Nothing happened: nothing to draw.
    REQUIRE(screen.take_render_update(&renderer, 0, false).lines.empty());

    // Typing one character touches one row.
    screen.feed("x");
    auto typed = screen.take_render_update(&renderer, 0, false);
    REQUIRE_FALSE(typed.full);
    REQUIRE(typed.lines.size() == 1);
    apply(typed);
    REQUIRE(frame == expected());

    std::mt19937 rng(1234);
    const char* pieces[] = {"hello ", "\r\n", "\x1b[31mred\x1b[0m", "\x1b[2K", "\x1b[H", "\x1b[3;1H",
                            "\x1b[2J", "tab\there", "\x1b[1;4r", "\x1b[r", "\x1b[5S", "\x1b[2T",
                            "\x1b[?1049h", "\x1b[?1049l", "\xe4\xb8\xad\xe6\x96\x87", "\x1b[L", "\x1b[M"};
    for (int step = 0; step < 600; ++step) {
        std::string chunk;
        const int n = 1 + static_cast<int>(rng() % 6);
        for (int i = 0; i < n; ++i) {
            chunk += pieces[rng() % std::size(pieces)];
            chunk += "line" + std::to_string(step) + "\r\n";
        }
        screen.feed(chunk);
        if (step % 97 == 0) {
            screen.resize(20 + static_cast<int>(rng() % 10), 4 + static_cast<int>(rng() % 4));
        }
        apply(screen.take_render_update(&renderer, 0, false));
        INFO("step " << step);
        REQUIRE(frame == expected());
    }
    // Many steps scroll by less than a screen: the cheap shift path must have been exercised
    // (larger scrolls legitimately fall back to full updates on this small screen).
    REQUIRE(scroll_frames > 50);
}

TEST_CASE("Scrollback keeps content and wide characters after compact storage", "[terminal]") {
    krysh::terminal::TerminalScreen screen(10, 3, 5);
    for (int i = 0; i < 12; ++i) {
        screen.feed("L" + std::to_string(i) + " \xe4\xb8\xad\r\n");
    }
    REQUIRE(screen.scrollback_size() == 5);  // capped, oldest evicted
    const std::string all = screen.extract_text(0, 0, screen.scrollback_size() + 2, 10);
    REQUIRE(all.find("L5 \xe4\xb8\xad") != std::string::npos);
    REQUIRE(all.find("L4 ") == std::string::npos);
    const auto hits = screen.find_all("\xe4\xb8\xad", true);
    REQUIRE(hits.size() == 7);  // 5 in scrollback + 2 on screen
    REQUIRE(hits.front().start_col == 3);
    REQUIRE(hits.front().end_col == 5);  // wide char spans two cells
    // Scrolled-back snapshot rows come from compact storage.
    const auto snap = screen.snapshot(5);
    REQUIRE(snap.lines[0].cells[0].utf8 == "L");
    REQUIRE(snap.lines[0].cells[3].utf8 == "\xe4\xb8\xad");
    REQUIRE(snap.lines[0].cells[4].width == 0);
}
