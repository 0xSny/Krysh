#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace krysh::terminal {

struct TerminalColor {
    enum class Kind : std::uint8_t {
        DefaultFg = 0,
        DefaultBg = 1,
        Indexed = 2,
        Rgb = 3,
    };

    Kind kind = Kind::DefaultFg;
    std::uint8_t index = 0;
    std::uint8_t r = 0;
    std::uint8_t g = 0;
    std::uint8_t b = 0;

    [[nodiscard]] bool operator==(const TerminalColor&) const noexcept = default;
};

struct CellAttrs {
    bool bold = false;
    bool italic = false;
    bool underline = false;
    bool reverse = false;
    bool strike = false;
    bool blink = false;

    [[nodiscard]] bool operator==(const CellAttrs&) const noexcept = default;
};

struct TerminalCell {
    std::string utf8;
    std::uint8_t width = 1;  // 0 = continuation cell of wide char, 1 = narrow, 2 = wide
    TerminalColor fg{TerminalColor::Kind::DefaultFg};
    TerminalColor bg{TerminalColor::Kind::DefaultBg};
    CellAttrs attrs{};
};

struct TerminalLine {
    std::vector<TerminalCell> cells;
    bool wrapped = false;
};

enum class CursorShape : std::uint8_t {
    Block = 1,
    Underline = 2,
    BarLeft = 3,
};

struct CursorState {
    int row = 0;
    int col = 0;
    bool visible = true;
    bool blink = true;
    CursorShape shape = CursorShape::Block;

    [[nodiscard]] bool operator==(const CursorState&) const noexcept = default;
};

enum class KeyCode {
    None = 0,
    Enter,
    Tab,
    Backspace,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Insert,
    Delete,
    Home,
    End,
    PageUp,
    PageDown,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
};

struct KeyModifiers {
    bool shift = false;
    bool alt = false;
    bool ctrl = false;
};

}  // namespace krysh::terminal
