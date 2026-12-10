#include "krysh/terminal/terminal_screen.hpp"

extern "C" {
#include <vterm.h>
}

#include <algorithm>
#include <cstring>
#include <functional>
#include <iterator>

namespace krysh::terminal {
namespace {

void append_utf8(std::uint32_t cp, std::string& out) {
    if (cp == 0) {
        return;
    }
    if (cp <= 0x7FU) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFU) {
        out.push_back(static_cast<char>(0xC0U | ((cp >> 6) & 0x1FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0xFFFFU) {
        out.push_back(static_cast<char>(0xE0U | ((cp >> 12) & 0x0FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0x10FFFFU) {
        out.push_back(static_cast<char>(0xF0U | ((cp >> 18) & 0x07U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 12) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
}

std::string cell_chars_to_utf8(const std::uint32_t* chars, std::size_t max_chars) {
    std::string out;
    for (std::size_t i = 0; i < max_chars; ++i) {
        if (chars[i] == 0) {
            break;
        }
        append_utf8(chars[i], out);
    }
    return out;
}

VTermColor to_vterm_default_color(bool is_fg) {
    VTermColor c{};
    if (is_fg) {
        vterm_color_rgb(&c, 22, 24, 29);
    } else {
        vterm_color_rgb(&c, 248, 250, 252);
    }
    return c;
}

TerminalColor convert_vterm_color(const VTermScreen* screen, VTermColor col, bool is_fg) {
    if (VTERM_COLOR_IS_DEFAULT_FG(&col)) {
        return TerminalColor{TerminalColor::Kind::DefaultFg};
    }
    if (VTERM_COLOR_IS_DEFAULT_BG(&col)) {
        return TerminalColor{TerminalColor::Kind::DefaultBg};
    }
    if (VTERM_COLOR_IS_INDEXED(&col)) {
        if (col.indexed.idx < 16) {
            return TerminalColor{TerminalColor::Kind::Indexed, col.indexed.idx, 0, 0, 0};
        }
        vterm_screen_convert_color_to_rgb(screen, &col);
        return TerminalColor{TerminalColor::Kind::Rgb, 0, col.rgb.red, col.rgb.green, col.rgb.blue};
    }
    if (VTERM_COLOR_IS_RGB(&col)) {
        return TerminalColor{TerminalColor::Kind::Rgb, 0, col.rgb.red, col.rgb.green, col.rgb.blue};
    }
    return TerminalColor{is_fg ? TerminalColor::Kind::DefaultFg : TerminalColor::Kind::DefaultBg};
}

VTermColor to_vterm_color(const TerminalColor& col, bool is_fg) {
    VTermColor c{};
    switch (col.kind) {
        case TerminalColor::Kind::DefaultFg:
            vterm_color_rgb(&c, 0, 0, 0);
            c.type = VTERM_COLOR_DEFAULT_FG;
            return c;
        case TerminalColor::Kind::DefaultBg:
            vterm_color_rgb(&c, 0, 0, 0);
            c.type = VTERM_COLOR_DEFAULT_BG;
            return c;
        case TerminalColor::Kind::Indexed:
            vterm_color_indexed(&c, col.index);
            return c;
        case TerminalColor::Kind::Rgb:
            vterm_color_rgb(&c, col.r, col.g, col.b);
            return c;
    }
    c.type = static_cast<std::uint8_t>(is_fg ? VTERM_COLOR_DEFAULT_FG : VTERM_COLOR_DEFAULT_BG);
    return c;
}

VTermModifier to_vterm_mods(const KeyModifiers& mods) {
    int m = VTERM_MOD_NONE;
    if (mods.shift) m |= VTERM_MOD_SHIFT;
    if (mods.alt) m |= VTERM_MOD_ALT;
    if (mods.ctrl) m |= VTERM_MOD_CTRL;
    return static_cast<VTermModifier>(m);
}

VTermKey to_vterm_key(KeyCode key) {
    switch (key) {
        case KeyCode::None: return VTERM_KEY_NONE;
        case KeyCode::Enter: return VTERM_KEY_ENTER;
        case KeyCode::Tab: return VTERM_KEY_TAB;
        case KeyCode::Backspace: return VTERM_KEY_BACKSPACE;
        case KeyCode::Escape: return VTERM_KEY_ESCAPE;
        case KeyCode::Up: return VTERM_KEY_UP;
        case KeyCode::Down: return VTERM_KEY_DOWN;
        case KeyCode::Left: return VTERM_KEY_LEFT;
        case KeyCode::Right: return VTERM_KEY_RIGHT;
        case KeyCode::Insert: return VTERM_KEY_INS;
        case KeyCode::Delete: return VTERM_KEY_DEL;
        case KeyCode::Home: return VTERM_KEY_HOME;
        case KeyCode::End: return VTERM_KEY_END;
        case KeyCode::PageUp: return VTERM_KEY_PAGEUP;
        case KeyCode::PageDown: return VTERM_KEY_PAGEDOWN;
        case KeyCode::F1: return static_cast<VTermKey>(VTERM_KEY_FUNCTION(1));
        case KeyCode::F2: return static_cast<VTermKey>(VTERM_KEY_FUNCTION(2));
        case KeyCode::F3: return static_cast<VTermKey>(VTERM_KEY_FUNCTION(3));
        case KeyCode::F4: return static_cast<VTermKey>(VTERM_KEY_FUNCTION(4));
        case KeyCode::F5: return static_cast<VTermKey>(VTERM_KEY_FUNCTION(5));
        case KeyCode::F6: return static_cast<VTermKey>(VTERM_KEY_FUNCTION(6));
        case KeyCode::F7: return static_cast<VTermKey>(VTERM_KEY_FUNCTION(7));
        case KeyCode::F8: return static_cast<VTermKey>(VTERM_KEY_FUNCTION(8));
        case KeyCode::F9: return static_cast<VTermKey>(VTERM_KEY_FUNCTION(9));
        case KeyCode::F10: return static_cast<VTermKey>(VTERM_KEY_FUNCTION(10));
        case KeyCode::F11: return static_cast<VTermKey>(VTERM_KEY_FUNCTION(11));
        case KeyCode::F12: return static_cast<VTermKey>(VTERM_KEY_FUNCTION(12));
    }
    return VTERM_KEY_NONE;
}

std::vector<std::uint32_t> decode_utf8_codepoints(std::string_view text) {
    std::vector<std::uint32_t> cps;
    std::size_t i = 0;
    while (i < text.size()) {
        const auto c0 = static_cast<std::uint8_t>(text[i]);
        if (c0 < 0x80U) {
            cps.push_back(c0);
            ++i;
        } else if ((c0 & 0xE0U) == 0xC0U && i + 1 < text.size()) {
            const auto c1 = static_cast<std::uint8_t>(text[i + 1]);
            cps.push_back(((c0 & 0x1FU) << 6) | (c1 & 0x3FU));
            i += 2;
        } else if ((c0 & 0xF0U) == 0xE0U && i + 2 < text.size()) {
            const auto c1 = static_cast<std::uint8_t>(text[i + 1]);
            const auto c2 = static_cast<std::uint8_t>(text[i + 2]);
            cps.push_back(((c0 & 0x0FU) << 12) | ((c1 & 0x3FU) << 6) | (c2 & 0x3FU));
            i += 3;
        } else if ((c0 & 0xF8U) == 0xF0U && i + 3 < text.size()) {
            const auto c1 = static_cast<std::uint8_t>(text[i + 1]);
            const auto c2 = static_cast<std::uint8_t>(text[i + 2]);
            const auto c3 = static_cast<std::uint8_t>(text[i + 3]);
            cps.push_back(((c0 & 0x07U) << 18) | ((c1 & 0x3FU) << 12) | ((c2 & 0x3FU) << 6) |
                          (c3 & 0x3FU));
            i += 4;
        } else {
            cps.push_back(0xFFFD);
            ++i;
        }
    }
    return cps;
}

void to_render_cell(const VTermScreen* screen, const VTermScreenCell& src, RenderCell& dst) {
    static_assert(RenderCell::kMaxChars == VTERM_MAX_CHARS_PER_CELL);
    std::copy(std::begin(src.chars), std::end(src.chars), dst.chars.begin());
    dst.width = static_cast<std::uint8_t>(std::max(1, static_cast<int>(src.width)));
    dst.fg = convert_vterm_color(screen, src.fg, true);
    dst.bg = convert_vterm_color(screen, src.bg, false);
    dst.attrs.bold = (src.attrs.bold != 0);
    dst.attrs.italic = (src.attrs.italic != 0);
    dst.attrs.underline = (src.attrs.underline != 0);
    dst.attrs.reverse = (src.attrs.reverse != 0);
    dst.attrs.strike = (src.attrs.strike != 0);
    dst.attrs.blink = (src.attrs.blink != 0);
}

// Converts a row of libvterm cells, marking the trailing halves of wide characters.
template <typename CellAt>
void fill_render_cells(const VTermScreen* screen, int cols, CellAt&& cell_at, std::vector<RenderCell>& out) {
    out.resize(static_cast<std::size_t>(cols));
    VTermScreenCell prev{};
    bool have_prev = false;
    for (int c = 0; c < cols;) {
        RenderCell& dst = out[static_cast<std::size_t>(c)];
        const VTermScreenCell& src = cell_at(c);
        // Rows are mostly runs of identical cells (trailing blanks): reuse the last conversion.
        if (have_prev && src.width == 1 && std::memcmp(&src, &prev, sizeof(VTermScreenCell)) == 0) {
            dst = out[static_cast<std::size_t>(c - 1)];
            ++c;
            continue;
        }
        prev = src;
        have_prev = true;
        to_render_cell(screen, src, dst);
        const int w = dst.width;
        for (int k = 1; k < w && (c + k) < cols; ++k) {
            RenderCell& cont = out[static_cast<std::size_t>(c + k)];
            cont.chars.fill(0);
            cont.width = 0;
            cont.fg = dst.fg;
            cont.bg = dst.bg;
            cont.attrs = dst.attrs;
        }
        c += w;
    }
}

void append_cell_utf8(const RenderCell& cell, std::string& out) {
    for (std::uint32_t cp : cell.chars) {
        if (cp == 0) {
            break;
        }
        append_utf8(cp, out);
    }
}

template <typename Ptr>
struct ScopedPointerReset {
    Ptr*& slot;
    explicit ScopedPointerReset(Ptr*& s, Ptr* val) noexcept : slot(s) { slot = val; }
    ~ScopedPointerReset() noexcept { slot = nullptr; }
    ScopedPointerReset(const ScopedPointerReset&) = delete;
    ScopedPointerReset& operator=(const ScopedPointerReset&) = delete;
};

}  // namespace

struct VTermBridge {
    static int damage(VTermRect rect, void* user) {
        try {
            auto* self = static_cast<TerminalScreen*>(user);
            for (int r = rect.start_row; r < rect.end_row; ++r) {
                self->mark_row_dirty_locked(r);
            }
            return 1;
        } catch (...) {
            return 0;
        }
    }

    static int moverect(VTermRect dest, VTermRect src, void* user) {
        try {
            auto* self = static_cast<TerminalScreen*>(user);
            const int lines = src.start_row - dest.start_row;
            const bool full_width = dest.start_col == 0 && src.start_col == 0 &&
                                    dest.end_col >= self->cols_ && src.end_col >= self->cols_;
            if (full_width && lines > 0 && dest.start_row == 0 && src.end_row == self->rows_) {
                // Whole screen scrolled up: renderers can shift their previous frame.
                self->scroll_up_locked(lines);
                return 1;
            }
            const int min_row = std::min(dest.start_row, src.start_row);
            const int max_row = std::max(dest.end_row, src.end_row);
            for (int r = min_row; r < max_row; ++r) {
                self->mark_row_dirty_locked(r);
            }
            return 1;
        } catch (...) {
            return 0;
        }
    }

    static int movecursor(VTermPos pos, VTermPos /*oldpos*/, int visible, void* user) {
        try {
            auto* self = static_cast<TerminalScreen*>(user);
            self->cursor_.row = pos.row;
            self->cursor_.col = pos.col;
            self->cursor_.visible = (visible != 0);
            if (self->active_events_) {
                self->active_events_->cursor_changed = true;
                self->active_events_->cursor = self->cursor_;
            }
            return 1;
        } catch (...) {
            return 0;
        }
    }

    static int settermprop(VTermProp prop, VTermValue* val, void* user) {
        try {
            auto* self = static_cast<TerminalScreen*>(user);
            switch (prop) {
                case VTERM_PROP_CURSORVISIBLE:
                    self->cursor_.visible = (val->boolean != 0);
                    if (self->active_events_) {
                        self->active_events_->cursor_changed = true;
                        self->active_events_->cursor = self->cursor_;
                    }
                    break;
                case VTERM_PROP_CURSORBLINK:
                    self->cursor_.blink = (val->boolean != 0);
                    if (self->active_events_) {
                        self->active_events_->cursor_changed = true;
                        self->active_events_->cursor = self->cursor_;
                    }
                    break;
                case VTERM_PROP_CURSORSHAPE:
                    if (val->number == VTERM_PROP_CURSORSHAPE_UNDERLINE) {
                        self->cursor_.shape = CursorShape::Underline;
                    } else if (val->number == VTERM_PROP_CURSORSHAPE_BAR_LEFT) {
                        self->cursor_.shape = CursorShape::BarLeft;
                    } else {
                        self->cursor_.shape = CursorShape::Block;
                    }
                    if (self->active_events_) {
                        self->active_events_->cursor_changed = true;
                        self->active_events_->cursor = self->cursor_;
                    }
                    break;
                case VTERM_PROP_TITLE:
                    if (val->string.initial) {
                        self->title_.clear();
                    }
                    if (val->string.str && val->string.len > 0) {
                        self->title_.append(val->string.str, val->string.len);
                    }
                    if (val->string.final && self->active_events_) {
                        self->active_events_->title_changed = true;
                        self->active_events_->title = self->title_;
                    }
                    break;
                case VTERM_PROP_ALTSCREEN:
                    self->alt_screen_ = (val->boolean != 0);
                    self->mark_all_dirty_locked();
                    if (self->active_events_) {
                        self->active_events_->full_repaint = true;
                    }
                    break;
                case VTERM_PROP_MOUSE:
                case VTERM_PROP_ICONNAME:
                case VTERM_PROP_REVERSE:
                    break;
                case VTERM_N_PROPS:
                    break;
            }
            return 1;
        } catch (...) {
            return 0;
        }
    }

    static int bell(void* user) {
        try {
            auto* self = static_cast<TerminalScreen*>(user);
            if (self->active_events_) {
                self->active_events_->bell = true;
            }
            return 1;
        } catch (...) {
            return 0;
        }
    }

    static int sb_pushline(int cols, const VTermScreenCell* cells, void* user) {
        try {
            auto* self = static_cast<TerminalScreen*>(user);
            if (self->max_scrollback_ <= 0) {
                return 1;
            }
            TerminalScreen::StoredLine line;
            if (static_cast<int>(self->scrollback_.size()) >= self->max_scrollback_) {
                line = std::move(self->scrollback_.front());  // reuse its cell storage
                self->scrollback_.pop_front();
            }
            line.wrapped = false;
            fill_render_cells(
                self->screen_, cols,
                [cells](int c) -> const VTermScreenCell& { return cells[c]; }, line.cells);
            self->scrollback_.push_back(std::move(line));
            if (self->active_events_) {
                self->active_events_->scrollback_changed = true;
                self->active_events_->scrollback_count = static_cast<int>(self->scrollback_.size());
            }
            return 1;
        } catch (...) {
            return 0;
        }
    }

    static int sb_popline(int cols, VTermScreenCell* cells, void* user) {
        try {
            auto* self = static_cast<TerminalScreen*>(user);
            if (self->scrollback_.empty()) {
                return 0;
            }
            TerminalScreen::StoredLine line = std::move(self->scrollback_.back());
            self->scrollback_.pop_back();
            const int copy_cols = std::min(cols, static_cast<int>(line.cells.size()));
            for (int c = 0; c < cols; ++c) {
                std::memset(&cells[c], 0, sizeof(VTermScreenCell));
                cells[c].width = 1;
                cells[c].fg = to_vterm_default_color(true);
                cells[c].bg = to_vterm_default_color(false);
                cells[c].fg.type = VTERM_COLOR_DEFAULT_FG;
                cells[c].bg.type = VTERM_COLOR_DEFAULT_BG;
                if (c < copy_cols) {
                    const RenderCell& src = line.cells[static_cast<std::size_t>(c)];
                    std::copy(src.chars.begin(), src.chars.end(), std::begin(cells[c].chars));
                    cells[c].width = src.width;
                    cells[c].fg = to_vterm_color(src.fg, true);
                    cells[c].bg = to_vterm_color(src.bg, false);
                    cells[c].attrs.bold = src.attrs.bold ? 1U : 0U;
                    cells[c].attrs.italic = src.attrs.italic ? 1U : 0U;
                    cells[c].attrs.underline = src.attrs.underline ? 1U : 0U;
                    cells[c].attrs.reverse = src.attrs.reverse ? 1U : 0U;
                    cells[c].attrs.strike = src.attrs.strike ? 1U : 0U;
                    cells[c].attrs.blink = src.attrs.blink ? 1U : 0U;
                }
            }
            if (self->active_events_) {
                self->active_events_->scrollback_changed = true;
                self->active_events_->scrollback_count = static_cast<int>(self->scrollback_.size());
            }
            return 1;
        } catch (...) {
            return 0;
        }
    }

    static void vterm_output(const char* s, std::size_t len, void* user) {
        try {
            auto* self = static_cast<TerminalScreen*>(user);
            const auto* bytes = reinterpret_cast<const std::uint8_t*>(s);
            if (self->active_encode_buf_) {
                self->active_encode_buf_->insert(self->active_encode_buf_->end(), bytes, bytes + len);
            } else if (self->active_events_) {
                self->active_events_->output_bytes.insert(self->active_events_->output_bytes.end(),
                                                          bytes, bytes + len);
            }
        } catch (...) {
        }
    }
};

static const VTermScreenCallbacks kScreenCallbacks = {
    &VTermBridge::damage,
    &VTermBridge::moverect,
    &VTermBridge::movecursor,
    &VTermBridge::settermprop,
    &VTermBridge::bell,
    nullptr,  // resize
    &VTermBridge::sb_pushline,
    &VTermBridge::sb_popline,
};

TerminalScreen::TerminalScreen(int cols, int rows, int max_scrollback)
    : cols_(std::clamp(cols, 1, 1000)),
      rows_(std::clamp(rows, 1, 500)),
      max_scrollback_(std::clamp(max_scrollback, 0, 200000)),
      dirty_rows_(static_cast<std::size_t>(rows_), true) {
    vt_ = vterm_new(rows_, cols_);
    if (!vt_) {
        return;
    }
    vterm_set_utf8(vt_, 1);
    vterm_output_set_callback(vt_, &VTermBridge::vterm_output, this);

    screen_ = vterm_obtain_screen(vt_);
    if (screen_) {
        vterm_screen_set_callbacks(screen_, &kScreenCallbacks, this);
        vterm_screen_enable_altscreen(screen_, 1);
        vterm_screen_set_damage_merge(screen_, VTERM_DAMAGE_ROW);
        vterm_screen_reset(screen_, 1);
    }
}

TerminalScreen::~TerminalScreen() {
    if (vt_) {
        vterm_free(vt_);
        vt_ = nullptr;
        screen_ = nullptr;
    }
}

void TerminalScreen::set_renderer(ITerminalRenderer* renderer) {
    {
        std::lock_guard lock(renderer_mutex_);
        renderers_.clear();
        if (renderer) {
            renderers_.push_back(renderer);
        }
    }
    std::lock_guard lock(mutex_);
    damage_.clear();
    if (renderer) {
        damage_.push_back(RendererDamage{renderer, std::vector<bool>(static_cast<std::size_t>(rows_)), 0, true});
    }
}

void TerminalScreen::add_renderer(ITerminalRenderer* renderer) {
    if (!renderer) return;
    {
        std::lock_guard lock(renderer_mutex_);
        if (std::find(renderers_.begin(), renderers_.end(), renderer) == renderers_.end()) {
            renderers_.push_back(renderer);
        }
    }
    std::lock_guard lock(mutex_);
    const bool known = std::any_of(damage_.begin(), damage_.end(),
                                   [renderer](const RendererDamage& d) { return d.renderer == renderer; });
    if (!known) {
        damage_.push_back(RendererDamage{renderer, std::vector<bool>(static_cast<std::size_t>(rows_)), 0, true});
    }
}

void TerminalScreen::remove_renderer(ITerminalRenderer* renderer) {
    if (!renderer) return;
    {
        std::lock_guard lock(renderer_mutex_);
        renderers_.erase(std::remove(renderers_.begin(), renderers_.end(), renderer), renderers_.end());
    }
    std::lock_guard lock(mutex_);
    damage_.erase(std::remove_if(damage_.begin(), damage_.end(),
                                 [renderer](const RendererDamage& d) { return d.renderer == renderer; }),
                  damage_.end());
}

void TerminalScreen::set_output_callback(OutputCallback cb) {
    std::lock_guard lock(mutex_);
    output_cb_ = std::move(cb);
}

void TerminalScreen::mark_row_dirty_locked(int row) {
    if (row >= 0 && row < rows_) {
        dirty_rows_[static_cast<std::size_t>(row)] = true;
        for (RendererDamage& d : damage_) {
            if (!d.full) {
                d.dirty[static_cast<std::size_t>(row)] = true;
            }
        }
    }
}

void TerminalScreen::mark_all_dirty_locked() {
    std::fill(dirty_rows_.begin(), dirty_rows_.end(), true);
    for (RendererDamage& d : damage_) {
        d.full = true;
    }
}

void TerminalScreen::scroll_up_locked(int lines) {
    // Legacy row list (take_dirty_rows / on_screen_damaged) keeps its "everything moved" meaning.
    std::fill(dirty_rows_.begin(), dirty_rows_.end(), true);
    for (RendererDamage& d : damage_) {
        if (d.full) {
            continue;
        }
        if (d.scroll_up + lines >= rows_) {
            d.full = true;
            continue;
        }
        // Rows already damaged move up with their content; the vacated bottom rows are new.
        std::move(d.dirty.begin() + lines, d.dirty.end(), d.dirty.begin());
        std::fill(d.dirty.end() - lines, d.dirty.end(), true);
        d.scroll_up += lines;
    }
}

void TerminalScreen::dispatch_events(PendingEvents& events, const OutputCallback& out_cb) const {
    if (out_cb && !events.output_bytes.empty()) {
        out_cb(events.output_bytes);
    }
    std::lock_guard lock(renderer_mutex_);
    const auto snapshot_renderers = renderers_;
    for (ITerminalRenderer* renderer : snapshot_renderers) {
        if (!renderer ||
            std::find(renderers_.begin(), renderers_.end(), renderer) == renderers_.end()) {
            continue;
        }
        if (events.scrollback_changed) {
            renderer->on_scrollback_changed(events.scrollback_count);
        }
        if (events.title_changed) {
            if (std::find(renderers_.begin(), renderers_.end(), renderer) == renderers_.end()) continue;
            renderer->on_title_changed(events.title);
        }
        if (events.cursor_changed) {
            if (std::find(renderers_.begin(), renderers_.end(), renderer) == renderers_.end()) continue;
            renderer->on_cursor_changed(events.cursor);
        }
        if (events.bell) {
            if (std::find(renderers_.begin(), renderers_.end(), renderer) == renderers_.end()) continue;
            renderer->on_bell();
        }
        if (events.full_repaint) {
            if (std::find(renderers_.begin(), renderers_.end(), renderer) == renderers_.end()) continue;
            renderer->request_full_repaint();
        } else if (!events.dirty_rows.empty()) {
            if (std::find(renderers_.begin(), renderers_.end(), renderer) == renderers_.end()) continue;
            renderer->on_screen_damaged(events.dirty_rows);
        }
    }
}

void TerminalScreen::feed(std::span<const std::uint8_t> bytes) {
    if (bytes.empty()) {
        return;
    }

    PendingEvents events;
    OutputCallback out_cb;
    {
        std::lock_guard lock(mutex_);
        if (!vt_ || !screen_) {
            return;
        }
        {
            ScopedPointerReset<PendingEvents> guard(active_events_, &events);
            vterm_input_write(vt_, reinterpret_cast<const char*>(bytes.data()), bytes.size());
            vterm_screen_flush_damage(screen_);
        }
        bracketed_paste_ = query_vterm_bracketed_paste_locked();

        for (int r = 0; r < rows_; ++r) {
            if (dirty_rows_[static_cast<std::size_t>(r)]) {
                events.dirty_rows.push_back(r);
            }
        }
        out_cb = output_cb_;
    }

    dispatch_events(events, out_cb);
}

void TerminalScreen::feed(std::string_view text) {
    feed(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()),
                                       text.size()));
}

void TerminalScreen::resize(int cols, int rows) {
    const int new_cols = std::clamp(cols, 1, 1000);
    const int new_rows = std::clamp(rows, 1, 500);

    PendingEvents events;
    OutputCallback out_cb;
    {
        std::lock_guard lock(mutex_);
        if (!vt_ || !screen_ || (new_cols == cols_ && new_rows == rows_)) {
            return;
        }
        cols_ = new_cols;
        rows_ = new_rows;
        dirty_rows_.assign(static_cast<std::size_t>(rows_), true);
        for (RendererDamage& d : damage_) {
            d.dirty.assign(static_cast<std::size_t>(rows_), false);
            d.scroll_up = 0;
            d.full = true;
        }

        {
            ScopedPointerReset<PendingEvents> guard(active_events_, &events);
            vterm_set_size(vt_, rows_, cols_);
            vterm_screen_flush_damage(screen_);
        }

        events.full_repaint = true;
        out_cb = output_cb_;
    }

    dispatch_events(events, out_cb);
}

std::vector<int> TerminalScreen::take_dirty_rows() {
    std::lock_guard lock(mutex_);
    std::vector<int> out;
    for (int r = 0; r < rows_; ++r) {
        if (dirty_rows_[static_cast<std::size_t>(r)]) {
            out.push_back(r);
            dirty_rows_[static_cast<std::size_t>(r)] = false;
        }
    }
    return out;
}

TerminalLine TerminalScreen::read_live_row_locked(int row) const {
    TerminalLine line;
    if (row < 0 || row >= rows_) {
        return line;
    }
    line.cells.resize(static_cast<std::size_t>(cols_));

    VTermPos pos{};
    pos.row = row;
    for (int c = 0; c < cols_;) {
        pos.col = c;
        VTermScreenCell vcell{};
        vterm_screen_get_cell(screen_, pos, &vcell);

        const int w = std::max(1, static_cast<int>(vcell.width));
        TerminalCell& dst = line.cells[static_cast<std::size_t>(c)];
        dst.utf8 = cell_chars_to_utf8(vcell.chars, VTERM_MAX_CHARS_PER_CELL);
        dst.width = static_cast<std::uint8_t>(w);
        dst.fg = convert_vterm_color(screen_, vcell.fg, true);
        dst.bg = convert_vterm_color(screen_, vcell.bg, false);
        dst.attrs.bold = (vcell.attrs.bold != 0);
        dst.attrs.italic = (vcell.attrs.italic != 0);
        dst.attrs.underline = (vcell.attrs.underline != 0);
        dst.attrs.reverse = (vcell.attrs.reverse != 0);
        dst.attrs.strike = (vcell.attrs.strike != 0);
        dst.attrs.blink = (vcell.attrs.blink != 0);

        // Mark trailing half of wide characters as width=0 continuation cell
        for (int k = 1; k < w && (c + k) < cols_; ++k) {
            TerminalCell& cont = line.cells[static_cast<std::size_t>(c + k)];
            cont.utf8.clear();
            cont.width = 0;
            cont.fg = dst.fg;
            cont.bg = dst.bg;
            cont.attrs = dst.attrs;
        }
        c += w;
    }

    const VTermLineInfo* linfo = vterm_state_get_lineinfo(vterm_obtain_state(vt_), row);
    line.wrapped = (linfo != nullptr && linfo->continuation != 0);
    return line;
}

void TerminalScreen::read_live_render_row_locked(int row,
                                                 std::vector<RenderCell>& out,
                                                 bool& wrapped) const {
    VTermPos pos{};
    pos.row = row;
    VTermScreenCell vcell{};
    fill_render_cells(
        screen_, cols_,
        [&](int c) -> const VTermScreenCell& {
            pos.col = c;
            vterm_screen_get_cell(screen_, pos, &vcell);
            return vcell;
        },
        out);
    const VTermLineInfo* linfo = vterm_state_get_lineinfo(vterm_obtain_state(vt_), row);
    wrapped = (linfo != nullptr && linfo->continuation != 0);
}

void TerminalScreen::read_visible_render_row_locked(int row, int scroll_offset, RenderRow& out) const {
    out.row = row;
    out.wrapped = false;
    const int sb_count = static_cast<int>(scrollback_.size());
    const int logical_index = sb_count - std::clamp(scroll_offset, 0, sb_count) + row;
    if (logical_index < 0) {
        out.cells.clear();
    } else if (logical_index < sb_count) {
        const StoredLine& line = scrollback_[static_cast<std::size_t>(logical_index)];
        out.cells = line.cells;
        out.wrapped = line.wrapped;
    } else {
        read_live_render_row_locked(logical_index - sb_count, out.cells, out.wrapped);
    }
}

TerminalScreen::RenderUpdate TerminalScreen::take_render_update(const ITerminalRenderer* renderer,
                                                                int scroll_offset,
                                                                bool force_full) {
    std::lock_guard lock(mutex_);
    RenderUpdate up;
    up.cols = cols_;
    up.rows = rows_;
    up.scrollback = static_cast<int>(scrollback_.size());
    up.cursor = cursor_;
    if (!vt_ || !screen_) {
        return up;
    }

    auto it = std::find_if(damage_.begin(), damage_.end(),
                           [renderer](const RendererDamage& d) { return d.renderer == renderer; });
    bool any_change = force_full || it == damage_.end() || it->full || it->scroll_up > 0;
    if (!any_change) {
        any_change = std::find(it->dirty.begin(), it->dirty.end(), true) != it->dirty.end();
    }
    up.full = force_full || it == damage_.end() || it->full || (scroll_offset > 0 && any_change);

    if (up.full) {
        up.lines.resize(static_cast<std::size_t>(rows_));
        for (int r = 0; r < rows_; ++r) {
            read_visible_render_row_locked(r, scroll_offset, up.lines[static_cast<std::size_t>(r)]);
        }
    } else if (any_change) {
        up.scroll_up = it->scroll_up;
        for (int r = 0; r < rows_; ++r) {
            if (it->dirty[static_cast<std::size_t>(r)]) {
                read_visible_render_row_locked(r, scroll_offset, up.lines.emplace_back());
            }
        }
    }
    if (it != damage_.end()) {
        std::fill(it->dirty.begin(), it->dirty.end(), false);
        it->scroll_up = 0;
        it->full = false;
    }
    return up;
}

TerminalLine TerminalScreen::to_terminal_line(const StoredLine& stored) {
    TerminalLine line;
    line.wrapped = stored.wrapped;
    line.cells.resize(stored.cells.size());
    for (std::size_t i = 0; i < stored.cells.size(); ++i) {
        const RenderCell& src = stored.cells[i];
        TerminalCell& dst = line.cells[i];
        append_cell_utf8(src, dst.utf8);
        dst.width = src.width;
        dst.fg = src.fg;
        dst.bg = src.bg;
        dst.attrs = src.attrs;
    }
    return line;
}

TerminalLine TerminalScreen::snapshot_row(int row, int scroll_offset) const {
    std::lock_guard lock(mutex_);
    if (row < 0 || row >= rows_) {
        return {};
    }
    const int sb_count = static_cast<int>(scrollback_.size());
    const int clamped_offset = std::clamp(scroll_offset, 0, sb_count);
    const int logical_index = sb_count - clamped_offset + row;
    if (logical_index < 0) {
        return {};
    }
    if (logical_index < sb_count) {
        return to_terminal_line(scrollback_[static_cast<std::size_t>(logical_index)]);
    }
    return read_live_row_locked(logical_index - sb_count);
}

TerminalScreen::ScreenSnapshot TerminalScreen::snapshot(int scroll_offset) const {
    std::lock_guard lock(mutex_);
    ScreenSnapshot snap;
    snap.cols = cols_;
    snap.rows = rows_;
    snap.scrollback = static_cast<int>(scrollback_.size());
    snap.bracketed_paste = bracketed_paste_;
    snap.title = title_;
    snap.cursor = cursor_;
    snap.lines.reserve(static_cast<std::size_t>(rows_));

    const int sb_count = static_cast<int>(scrollback_.size());
    const int clamped_offset = std::clamp(scroll_offset, 0, sb_count);
    for (int row = 0; row < rows_; ++row) {
        const int logical_index = sb_count - clamped_offset + row;
        if (logical_index < 0) {
            snap.lines.emplace_back();
        } else if (logical_index < sb_count) {
            snap.lines.push_back(to_terminal_line(scrollback_[static_cast<std::size_t>(logical_index)]));
        } else {
            snap.lines.push_back(read_live_row_locked(logical_index - sb_count));
        }
    }
    return snap;
}

std::string TerminalScreen::extract_text(int start_line,
                                         int start_col,
                                         int end_line,
                                         int end_col) const {
    std::lock_guard lock(mutex_);
    const int sb_count = static_cast<int>(scrollback_.size());
    const int total_lines = sb_count + rows_;
    if (total_lines == 0) {
        return {};
    }

    int sl = std::clamp(start_line, 0, total_lines - 1);
    int el = std::clamp(end_line, 0, total_lines - 1);
    int sc = std::max(0, start_col);
    int ec = std::max(0, end_col);
    if (sl > el || (sl == el && sc > ec)) {
        std::swap(sl, el);
        std::swap(sc, ec);
    }

    std::string out;
    std::vector<RenderCell> live_cells;
    std::string row_text;
    for (int line_idx = sl; line_idx <= el; ++line_idx) {
        const std::vector<RenderCell>* cells = nullptr;
        bool wrapped = false;
        if (line_idx < sb_count) {
            const StoredLine& stored = scrollback_[static_cast<std::size_t>(line_idx)];
            cells = &stored.cells;
            wrapped = stored.wrapped;
        } else {
            read_live_render_row_locked(line_idx - sb_count, live_cells, wrapped);
            cells = &live_cells;
        }
        const int line_cols = static_cast<int>(cells->size());
        const int from_col = (line_idx == sl) ? std::min(sc, line_cols) : 0;
        const int to_col = (line_idx == el) ? std::min(ec, line_cols) : line_cols;

        row_text.clear();
        for (int c = from_col; c < to_col; ++c) {
            const RenderCell& cell = (*cells)[static_cast<std::size_t>(c)];
            if (cell.width == 0) {
                continue;
            }
            if (cell.chars[0] == 0) {
                row_text.push_back(' ');
            } else {
                append_cell_utf8(cell, row_text);
            }
        }
        while (!row_text.empty() && row_text.back() == ' ') {
            row_text.pop_back();
        }
        out.append(row_text);
        if (line_idx < el && !wrapped) {
            out.push_back('\n');
        }
    }
    return out;
}

std::vector<TerminalScreen::SearchMatch> TerminalScreen::find_all(std::string_view needle,
                                                                 bool case_sensitive,
                                                                 std::size_t max_matches) const {
    std::vector<SearchMatch> out;
    if (needle.empty() || max_matches == 0) {
        return out;
    }
    auto fold = [case_sensitive](char ch) -> char {
        if (!case_sensitive && ch >= 'A' && ch <= 'Z') {
            return static_cast<char>(ch - 'A' + 'a');
        }
        return ch;
    };
    std::string pattern(needle);
    std::transform(pattern.begin(), pattern.end(), pattern.begin(), fold);

    std::lock_guard lock(mutex_);
    const int sb_count = static_cast<int>(scrollback_.size());
    const int total_lines = sb_count + rows_;

    std::string text;
    std::string cell_utf8;
    std::vector<int> byte_col;      // starting cell column of the cell each byte belongs to
    std::vector<int> byte_col_end;  // exclusive end column of that cell
    std::vector<RenderCell> live_cells;
    for (int line_idx = 0; line_idx < total_lines && out.size() < max_matches; ++line_idx) {
        const std::vector<RenderCell>* cells = nullptr;
        if (line_idx < sb_count) {
            cells = &scrollback_[static_cast<std::size_t>(line_idx)].cells;
        } else {
            bool wrapped = false;
            read_live_render_row_locked(line_idx - sb_count, live_cells, wrapped);
            cells = &live_cells;
        }

        text.clear();
        byte_col.clear();
        byte_col_end.clear();
        const int ncols = static_cast<int>(cells->size());
        for (int c = 0; c < ncols; ++c) {
            const RenderCell& cell = (*cells)[static_cast<std::size_t>(c)];
            if (cell.width == 0) {
                continue;
            }
            const int end = c + std::max<int>(1, cell.width);
            if (cell.chars[0] == 0) {
                text.push_back(' ');
                byte_col.push_back(c);
                byte_col_end.push_back(end);
            } else if (cell.chars[0] < 0x80U && cell.chars[1] == 0) {
                text.push_back(fold(static_cast<char>(cell.chars[0])));
                byte_col.push_back(c);
                byte_col_end.push_back(end);
            } else {
                cell_utf8.clear();
                append_cell_utf8(cell, cell_utf8);
                for (char ch : cell_utf8) {
                    text.push_back(fold(ch));
                    byte_col.push_back(c);
                    byte_col_end.push_back(end);
                }
            }
        }

        std::size_t pos = text.find(pattern);
        while (pos != std::string::npos && out.size() < max_matches) {
            const std::size_t last = pos + pattern.size() - 1;
            out.push_back(SearchMatch{line_idx, byte_col[pos], byte_col_end[last]});
            pos = text.find(pattern, pos + pattern.size());
        }
    }
    return out;
}

std::vector<std::uint8_t> TerminalScreen::encode_key(KeyCode key,
                                                     KeyModifiers mods,
                                                     std::string_view utf8_text) const {
    std::lock_guard lock(mutex_);
    std::vector<std::uint8_t> out;
    if (!vt_) {
        return out;
    }
    ScopedPointerReset<std::vector<std::uint8_t>> guard(active_encode_buf_, &out);

    const VTermModifier vmod = to_vterm_mods(mods);
    const VTermKey vkey = to_vterm_key(key);
    if (vkey != VTERM_KEY_NONE) {
        vterm_keyboard_key(vt_, vkey, vmod);
    } else if (!utf8_text.empty()) {
        const auto cps = decode_utf8_codepoints(utf8_text);
        for (std::uint32_t cp : cps) {
            vterm_keyboard_unichar(vt_, cp, vmod);
        }
    }
    return out;
}

bool TerminalScreen::query_vterm_bracketed_paste_locked() const {
    if (!vt_) {
        return false;
    }
    std::vector<std::uint8_t> probe;
    ScopedPointerReset<std::vector<std::uint8_t>> guard(active_encode_buf_, &probe);
    vterm_keyboard_start_paste(vt_);
    return !probe.empty();
}

std::vector<std::uint8_t> TerminalScreen::encode_paste(std::string_view utf8_text) const {
    std::lock_guard lock(mutex_);
    std::vector<std::uint8_t> out;
    if (!vt_) {
        return out;
    }
    if (bracketed_paste_) {
        {
            ScopedPointerReset<std::vector<std::uint8_t>> guard(active_encode_buf_, &out);
            vterm_keyboard_start_paste(vt_);
        }
        // Strip bracketed-paste end sequences to prevent command injection from clipboard text:
        // the 7-bit form ESC [ 201 ~ and the C1 CSI form, which in UTF-8 is U+009B (C2 9B).
        // A bare 0x9B byte is only ever a UTF-8 continuation byte here (e.g. "Û" = C3 9B), so
        // matching it alone would corrupt legitimate text. Erasing one occurrence can splice
        // its neighbours into a new one (of either form) that starts before `pos`, so resume
        // the search far enough back and repeat until neither form remains.
        std::string sanitized(utf8_text);
        auto strip_seq = [](std::string& s, std::string_view marker) {
            for (std::size_t pos = s.find(marker); pos != std::string::npos;
                 pos = s.find(marker, pos)) {
                s.erase(pos, marker.size());
                pos = pos >= marker.size() - 1 ? pos - (marker.size() - 1) : 0;
            }
        };
        for (std::size_t before = std::string::npos; before != sanitized.size();) {
            before = sanitized.size();
            strip_seq(sanitized, "\x1b[201~");
            strip_seq(sanitized, "\xc2\x9b" "201~");
        }
        out.insert(out.end(),
                   reinterpret_cast<const std::uint8_t*>(sanitized.data()),
                   reinterpret_cast<const std::uint8_t*>(sanitized.data() + sanitized.size()));
        {
            ScopedPointerReset<std::vector<std::uint8_t>> guard(active_encode_buf_, &out);
            vterm_keyboard_end_paste(vt_);
        }
        return out;
    }
    out.insert(out.end(),
               reinterpret_cast<const std::uint8_t*>(utf8_text.data()),
               reinterpret_cast<const std::uint8_t*>(utf8_text.data() + utf8_text.size()));
    return out;
}

int TerminalScreen::cols() const noexcept {
    std::lock_guard lock(mutex_);
    return cols_;
}

int TerminalScreen::rows() const noexcept {
    std::lock_guard lock(mutex_);
    return rows_;
}

int TerminalScreen::scrollback_size() const noexcept {
    std::lock_guard lock(mutex_);
    return static_cast<int>(scrollback_.size());
}

CursorState TerminalScreen::cursor() const noexcept {
    std::lock_guard lock(mutex_);
    return cursor_;
}

std::string TerminalScreen::title() const {
    std::lock_guard lock(mutex_);
    return title_;
}

bool TerminalScreen::is_alt_screen() const noexcept {
    std::lock_guard lock(mutex_);
    return alt_screen_;
}

bool TerminalScreen::is_bracketed_paste() const noexcept {
    std::lock_guard lock(mutex_);
    return bracketed_paste_;
}

}  // namespace krysh::terminal
