#pragma once

#include "krysh/terminal/terminal_types.hpp"

#include <span>
#include <string_view>

namespace krysh::terminal {

/// Abstract rendering sink implemented by native UI backends
/// (M1: Qt Quick native text + dirty-row cache; future: QRhi glyph atlas).
class ITerminalRenderer {
public:
    virtual ~ITerminalRenderer() = default;

    virtual void on_screen_damaged(std::span<const int> dirty_rows) = 0;
    virtual void on_scrollback_changed(int total_scrollback_lines) = 0;
    virtual void on_cursor_changed(const CursorState& cursor) = 0;
    virtual void on_title_changed(std::string_view title) = 0;
    virtual void on_bell() = 0;
    virtual void request_full_repaint() = 0;
};

}  // namespace krysh::terminal
