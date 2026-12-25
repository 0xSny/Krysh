// Terminal rendering benchmark: drives the real TerminalTab + TerminalCanvasItem pipeline
// (VT parsing, damage tracking, backbuffer rendering and the final paint copy) with
// representative workloads and reports per-frame cost on the GUI thread.
//
//   krysh_terminal_bench [--frames-scale N]
//
// Build in Release for meaningful numbers.

#include "terminal/terminal_canvas_item.hpp"
#include "terminal/terminal_tab.hpp"

#include <QElapsedTimer>
#include <QGuiApplication>
#include <QImage>
#include <QPainter>
#include <QThreadPool>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace krysh::win {
struct TerminalCanvasBenchAccess {
    static void flush(TerminalCanvasItem& canvas) { canvas.flushDirtyRows(); }
    static QRectF dirtyRegion(const TerminalCanvasItem& canvas) { return canvas.paint_dirty_; }
    static void clearDirtyRegion(TerminalCanvasItem& canvas) { canvas.paint_dirty_ = QRectF(); }
    static std::pair<int, unsigned> glyph(TerminalCanvasItem& canvas, char32_t cp) {
        const auto g = canvas.glyphFor(0, cp);
        return {g.font, g.glyph};
    }
    static void renderRows(TerminalCanvasItem& canvas, const std::vector<krysh::terminal::RenderRow>& rows, int sb) {
        canvas.renderRows(rows, sb);
    }
};
}  // namespace krysh::win

namespace {

using krysh::win::TerminalCanvasBenchAccess;
using krysh::win::TerminalCanvasItem;
using krysh::win::TerminalTab;

std::vector<double> g_frame_ms;  // per-frame render times of the running scenario

double record_frame(double ms) {
    g_frame_ms.push_back(ms);
    return ms;
}

struct Result {
    const char* name;
    int frames;
    double feed_ms;    // VT parse (worker thread in the app)
    double render_ms;  // damage -> backbuffer -> paint copy (GUI thread)
    std::size_t bytes;
};

struct Harness {
    TerminalTab tab{QStringLiteral("bench"), QStringLiteral("bench"),
                    krysh::win::LocalShellKind::PowerShell};
    TerminalCanvasItem canvas;
    QImage target;

    explicit Harness(QSizeF size) {
        canvas.setSize(size);
        canvas.setTab(&tab);
        target = QImage(static_cast<int>(size.width()), static_cast<int>(size.height()),
                        QImage::Format_ARGB32_Premultiplied);
        frame();
    }

    void dump(const char* name) {
        if (const char* dir = std::getenv("KRYSH_BENCH_DUMP")) {
            // Composite over white like the window would, then save what the user would see.
            QImage shown(target.size(), QImage::Format_ARGB32_Premultiplied);
            shown.fill(Qt::white);
            QPainter p(&shown);
            p.drawImage(0, 0, target);
            p.end();
            shown.save(QString::fromUtf8(dir) + QStringLiteral("/") + QString::fromUtf8(name) + QStringLiteral(".png"));
        }
    }

    void feed(const std::string& s) {
        tab.screen()->feed(std::string_view(s));
    }

    // One GUI frame: render pending damage into the backbuffer, then paint it like
    // QQuickPaintedItem does: into its own image, clipped to the region update() asked for
    // (nothing at all when no update was requested).
    void frame() {
        TerminalCanvasBenchAccess::flush(canvas);
        const QRectF dirty = TerminalCanvasBenchAccess::dirtyRegion(canvas);
        if (dirty.isNull()) {
            return;
        }
        QPainter p(&target);
        p.setClipRect(dirty);
        canvas.paint(&p);
    }
};

std::string sgr(int code) {
    return "\x1b[" + std::to_string(code) + "m";
}

Result run_stream(int frames, int lines_per_frame) {
    Harness h(QSizeF(1400, 900));
    std::mt19937 rng(42);
    const char* levels[] = {"INFO", "WARN", "DEBUG", "ERROR"};
    const int level_colors[] = {32, 33, 90, 31};
    double feed_ms = 0.0;
    double render_ms = 0.0;
    std::size_t bytes = 0;
    QElapsedTimer t;
    int seq = 0;
    for (int f = 0; f < frames; ++f) {
        std::string chunk;
        for (int i = 0; i < lines_per_frame; ++i, ++seq) {
            const int lv = static_cast<int>(rng() % 4);
            chunk += "2026-12-09 12:00:" + std::to_string(10 + seq % 50) + "." +
                     std::to_string(100 + seq % 900) + " " + sgr(level_colors[lv]) + levels[lv] +
                     sgr(0) + " worker-" + std::to_string(rng() % 32) +
                     " processed request id=" + std::to_string(rng()) +
                     " path=/api/v1/hosts/" + std::to_string(seq) + " latency=" +
                     std::to_string(rng() % 900) + "ms bytes=" + std::to_string(rng() % 65536) +
                     "\r\n";
        }
        bytes += chunk.size();
        t.start();
        h.feed(chunk);
        feed_ms += static_cast<double>(t.nsecsElapsed()) / 1e6;
        t.start();
        h.frame();
        render_ms += record_frame(static_cast<double>(t.nsecsElapsed()) / 1e6);
    }
    h.dump("stream");
    return {"stream (log tail, scrolling)", frames, feed_ms, render_ms, bytes};
}

Result run_fullscreen(int frames) {
    Harness h(QSizeF(1400, 900));
    const int rows = h.tab.screen()->rows();
    const int cols = h.tab.screen()->cols();
    std::mt19937 rng(7);
    double feed_ms = 0.0;
    double render_ms = 0.0;
    std::size_t bytes = 0;
    QElapsedTimer t;
    for (int f = 0; f < frames; ++f) {
        // htop/vim style: home the cursor and rewrite every row with colored segments.
        std::string chunk = "\x1b[H";
        for (int r = 0; r < rows; ++r) {
            std::string line;
            int used = 0;
            while (used < cols - 12) {
                const int color = 31 + static_cast<int>(rng() % 7);
                std::string word = "cpu" + std::to_string(rng() % 1000) + "%";
                line += sgr(color) + word + sgr(0) + " ";
                used += static_cast<int>(word.size()) + 1;
            }
            chunk += line + "\x1b[K";
            if (r + 1 < rows) chunk += "\r\n";
        }
        bytes += chunk.size();
        t.start();
        h.feed(chunk);
        feed_ms += static_cast<double>(t.nsecsElapsed()) / 1e6;
        t.start();
        h.frame();
        render_ms += record_frame(static_cast<double>(t.nsecsElapsed()) / 1e6);
    }
    h.dump("fullscreen");
    return {"fullscreen (htop-style redraw)", frames, feed_ms, render_ms, bytes};
}

// Keystroke echo latency on the GUI side: echoed bytes arrive on a worker thread (like the SSH
// reader) while the event loop runs; measure until the canvas has rendered them.
void run_echo_latency(int keys) {
    Harness h(QSizeF(1400, 900));
    h.feed("user@host:~$ ");
    QCoreApplication::processEvents();
    h.frame();
    std::vector<double> lat;
    for (int i = 0; i < keys; ++i) {
        // Typing cadence: idle a little between keystrokes, letting any pending work settle.
        QElapsedTimer idle;
        idle.start();
        while (idle.elapsed() < 40) QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
        TerminalCanvasBenchAccess::clearDirtyRegion(h.canvas);

        QElapsedTimer t;
        t.start();
        std::thread reader([&h] { h.feed("a"); });
        reader.join();
        while (TerminalCanvasBenchAccess::dirtyRegion(h.canvas).isNull() && t.elapsed() < 200) {
            QCoreApplication::processEvents(QEventLoop::AllEvents);
        }
        lat.push_back(static_cast<double>(t.nsecsElapsed()) / 1e6);
    }
    std::sort(lat.begin(), lat.end());
    std::printf("%-32s keys=%5d  echo->rendered p50 %7.3f  p99 %7.3f  max %7.3f ms\n",
                "echo latency (GUI side)", keys, lat[lat.size() / 2],
                lat[std::min(lat.size() - 1, lat.size() * 99 / 100)], lat.back());
}

Result run_typing(int frames) {
    Harness h(QSizeF(1400, 900));
    // Fill the screen first so the prompt line sits at the bottom like a real session.
    std::string fill;
    for (int i = 0; i < 200; ++i) fill += "previous output line " + std::to_string(i) + "\r\n";
    fill += "user@host:~$ ";
    h.feed(fill);
    h.frame();
    double feed_ms = 0.0;
    double render_ms = 0.0;
    QElapsedTimer t;
    const char* text = "ls -la /var/log && grep -R error . | tail -n 50 ";
    const std::size_t n = std::strlen(text);
    for (int f = 0; f < frames; ++f) {
        const std::string ch(1, text[static_cast<std::size_t>(f) % n]);
        t.start();
        h.feed(ch);
        feed_ms += static_cast<double>(t.nsecsElapsed()) / 1e6;
        t.start();
        h.frame();
        render_ms += record_frame(static_cast<double>(t.nsecsElapsed()) / 1e6);
    }
    return {"typing (single-char echo)", frames, feed_ms, render_ms, static_cast<std::size_t>(frames)};
}

Result run_cjk_stream(int frames, int lines_per_frame) {
    Harness h(QSizeF(1400, 900));
    double flush_ms = 0.0;
    double feed_ms = 0.0;
    double render_ms = 0.0;
    std::size_t bytes = 0;
    QElapsedTimer t;
    int seq = 0;
    for (int f = 0; f < frames; ++f) {
        std::string chunk;
        for (int i = 0; i < lines_per_frame; ++i, ++seq) {
            chunk += "[" + std::to_string(seq) +
                     "] \xe6\x9c\x8d\xe5\x8a\xa1\xe5\x99\xa8\xe8\xbf\x9e\xe6\x8e\xa5\xe6\x88\x90"
                     "\xe5\x8a\x9f host=10.0.0." + std::to_string(seq % 255) +
                     " \xe7\x8a\xb6\xe6\x80\x81=\xe6\xad\xa3\xe5\xb8\xb8 \xe2\x94\x82 \xe2\x94\x80\xe2\x94\x80 ok\r\n";
        }
        bytes += chunk.size();
        t.start();
        h.feed(chunk);
        feed_ms += static_cast<double>(t.nsecsElapsed()) / 1e6;
        t.start();
        TerminalCanvasBenchAccess::flush(h.canvas);
        flush_ms += static_cast<double>(t.nsecsElapsed()) / 1e6;
        const QRectF dirty = TerminalCanvasBenchAccess::dirtyRegion(h.canvas);
        if (!dirty.isNull()) {
            QPainter p(&h.target);
            p.setClipRect(dirty);
            h.canvas.paint(&p);
        }
        render_ms += record_frame(static_cast<double>(t.nsecsElapsed()) / 1e6);
    }
    if (std::getenv("KRYSH_BENCH_BREAKDOWN")) {
        std::printf("[cjk stream] flush %.3f ms/frame of render %.3f\n", flush_ms / frames, render_ms / frames);
    }
    h.dump("cjk");
    return {"stream (CJK + box drawing)", frames, feed_ms, render_ms, bytes};
}

// Where does one full-screen frame go? (take rows / draw rows / paint copy)
void run_breakdown(bool cjk) {
    Harness h(QSizeF(1400, 900));
    std::mt19937 rng(3);
    std::string fill;
    for (int i = 0; i < 300 && cjk; ++i) {
        fill += "[" + std::to_string(i) + "] \xe6\x9c\x8d\xe5\x8a\xa1\xe5\x99\xa8\xe8\xbf\x9e\xe6\x8e\xa5\xe6\x88\x90" "\xe5\x8a\x9f host=10.0.0." + std::to_string(i % 255) +
                " \xe7\x8a\xb6\xe6\x80\x81=\xe6\xad\xa3\xe5\xb8\xb8 \xe2\x94\x82 \xe2\x94\x80\xe2\x94\x80 ok\r\n";
    }
    for (int i = 0; i < 300 && !cjk; ++i) {
        fill += "2026-12-09 12:00:00.123 \x1b[32mINFO\x1b[0m worker-" + std::to_string(rng() % 32) +
                " processed request id=" + std::to_string(rng()) + " latency=" + std::to_string(rng() % 900) + "ms\r\n";
    }
    h.feed(fill);
    h.frame();
    const int n = 200;
    QElapsedTimer t;
    double take = 0, draw = 0, copy = 0;
    for (int i = 0; i < n; ++i) {
        t.start();
        auto up = h.tab.screen()->take_render_update(&h.canvas, 0, true);
        take += static_cast<double>(t.nsecsElapsed()) / 1e6;
        t.start();
        TerminalCanvasBenchAccess::renderRows(h.canvas, up.lines, up.scrollback);
        draw += static_cast<double>(t.nsecsElapsed()) / 1e6;
        t.start();
        QPainter p(&h.target);
        h.canvas.paint(&p);
        copy += static_cast<double>(t.nsecsElapsed()) / 1e6;
    }
    std::printf(cjk ? "[cjk] " : "[ascii] ");
    std::printf("breakdown (full frame): take rows %.3f ms, draw rows %.3f ms, paint copy %.3f ms\n",
                take / n, draw / n, copy / n);
    // Same rows with every cell blank: background fills only.
    auto blank = h.tab.screen()->take_render_update(&h.canvas, 0, true);
    for (auto& row : blank.lines) for (auto& c : row.cells) c.chars.fill(0);
    double fills = 0;
    for (int i = 0; i < n; ++i) {
        t.start();
        TerminalCanvasBenchAccess::renderRows(h.canvas, blank.lines, blank.scrollback);
        fills += static_cast<double>(t.nsecsElapsed()) / 1e6;
    }
    std::printf("breakdown: blank rows (fills only) %.3f ms -> glyphs ~%.3f ms\n", fills / n,
                draw / n - fills / n);
}


// Raw VT parse throughput without any renderer, with and without scrollback capture.
void run_parse_only() {
    std::mt19937 rng(9);
    std::string chunk;
    for (int i = 0; i < 2000; ++i) {
        chunk += "2026-12-09 12:00:00.123 \x1b[32mINFO\x1b[0m worker-" + std::to_string(rng() % 32) +
                 " processed request id=" + std::to_string(rng()) + " latency=" + std::to_string(rng() % 900) + "ms\r\n";
    }
    for (int sb : {0, 10000}) {
        krysh::terminal::TerminalScreen screen(150, 45, sb);
        QElapsedTimer t;
        t.start();
        std::size_t bytes = 0;
        for (int rep = 0; rep < 20; ++rep) {
            screen.feed(std::string_view(chunk));
            bytes += chunk.size();
        }
        const double ms = static_cast<double>(t.nsecsElapsed()) / 1e6;
        std::printf("parse only (scrollback=%5d): %.1f MB/s\n", sb, (static_cast<double>(bytes) / 1048576.0) / (ms / 1000.0));
    }
}

void print(const Result& r) {
    std::vector<double> f = g_frame_ms;
    g_frame_ms.clear();
    std::sort(f.begin(), f.end());
    const double p50 = f.empty() ? 0.0 : f[f.size() / 2];
    const double p99 = f.empty() ? 0.0 : f[std::min(f.size() - 1, f.size() * 99 / 100)];
    const double worst = f.empty() ? 0.0 : f.back();
    const double mbps = (r.feed_ms > 0) ? (static_cast<double>(r.bytes) / 1048576.0) / (r.feed_ms / 1000.0) : 0.0;
    std::printf("%-32s frames=%5d  render mean %7.3f  p50 %7.3f  p99 %7.3f  max %8.3f ms   parse %7.1f MB/s\n",
                r.name, r.frames, r.render_ms / r.frames, p50, p99, worst, mbps);
}

}  // namespace

int main(int argc, char** argv) {
    QGuiApplication app(argc, argv);
    // Like the app: start the font-fallback warm-up at launch. Scenarios start a moment later,
    // as a terminal's first output would; KRYSH_BENCH_COLD=1 measures without the head start.
    TerminalCanvasItem::prewarmFontFallback();
    if (!std::getenv("KRYSH_BENCH_COLD")) {
        QThreadPool::globalInstance()->waitForDone(2000);
    }
    int scale = 1;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::strcmp(argv[i], "--frames-scale") == 0) scale = std::max(1, std::atoi(argv[i + 1]));
    }
    std::printf("Krysh terminal render benchmark (1400x900 canvas)\n");
    if (const char* only = std::getenv("KRYSH_BENCH_ONLY"); only && std::strcmp(only, "cjk") == 0) {
        print(run_cjk_stream(200, 48));
        return 0;
    }
    if (const char* only = std::getenv("KRYSH_BENCH_ONLY"); only && std::strcmp(only, "ascii") == 0) {
        print(run_stream(300, 64));
        return 0;
    }
    print(run_stream(300 * scale, 64));
    print(run_cjk_stream(200 * scale, 48));
    print(run_fullscreen(200 * scale));
    print(run_typing(1000 * scale));
    run_echo_latency(100);
    if (std::getenv("KRYSH_BENCH_BREAKDOWN")) {
        run_parse_only();
        run_breakdown(false);
        run_breakdown(true);
        Harness h(QSizeF(400, 300));
        for (char32_t cp : {U'A', U'中', U'│', U'─', U'状', U'成', U'功', U'态', U'正', U'常', U'服', U'务', U'=', U'.'}) {
            const auto g = TerminalCanvasBenchAccess::glyph(h.canvas, cp);
            std::printf("glyph U+%04X -> font %d glyph %u\n", static_cast<unsigned>(cp), g.first, g.second);
        }
    }
    return 0;
}
