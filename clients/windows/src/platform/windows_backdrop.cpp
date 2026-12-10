#include "platform/windows_backdrop.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <dwmapi.h>
#include <windows.h>
#endif

namespace krysh::win {

WindowsBackdrop::WindowsBackdrop(QObject* parent) : QObject(parent) {}

void WindowsBackdrop::applyToWindow(QWindow* window, bool useAcrylic) {
#ifdef _WIN32
    if (!window) {
        return;
    }
    HWND hwnd = reinterpret_cast<HWND>(window->winId());
    if (!hwnd) {
        return;
    }

    // Extend DWM glass frame across the entire client area so QML translucent layers blend cleanly.
    const MARGINS margins{-1, -1, -1, -1};
    DwmExtendFrameIntoClientArea(hwnd, &margins);

    // Explicit light mode so Windows 11 renders bright translucent Mica/Acrylic.
    constexpr DWORD kDwmwaUseImmersiveDarkMode = 20;
    BOOL dark_mode = FALSE;
    DwmSetWindowAttribute(hwnd, kDwmwaUseImmersiveDarkMode, &dark_mode, sizeof(dark_mode));

    // Rounded corners (DWMWCP_ROUND = 2)
    constexpr DWORD kDwmwaWindowCornerPreference = 33;
    constexpr DWORD kDwmwcpRound = 2;
    DwmSetWindowAttribute(hwnd, kDwmwaWindowCornerPreference, &kDwmwcpRound, sizeof(kDwmwcpRound));

    // System backdrop: DWMSBT_MAINWINDOW (2 = Mica) or DWMSBT_TRANSIENTWINDOW (3 = Acrylic)
    constexpr DWORD kDwmwaSystemBackdropType = 38;
    const DWORD backdrop_type = useAcrylic ? 3U : 2U;
    DwmSetWindowAttribute(hwnd, kDwmwaSystemBackdropType, &backdrop_type, sizeof(backdrop_type));
#else
    Q_UNUSED(window);
    Q_UNUSED(useAcrylic);
#endif
}

void WindowsBackdrop::startSystemMove(QWindow* window) {
    if (window) {
        window->startSystemMove();
    }
}

bool WindowsBackdrop::systemAnimationsEnabled() const {
#ifdef _WIN32
    BOOL enabled = TRUE;
    if (SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &enabled, 0)) {
        return enabled != FALSE;
    }
#endif
    return true;
}

}  // namespace krysh::win
