#pragma once

#include <QObject>
#include <QWindow>

namespace krysh::win {

class WindowsBackdrop final : public QObject {
    Q_OBJECT
public:
    explicit WindowsBackdrop(QObject* parent = nullptr);

    /// Applies Windows 11 light-mode DWM Mica/Acrylic backdrop and rounded corners.
    Q_INVOKABLE void applyToWindow(QWindow* window, bool useAcrylic = false);

    /// Native Win32 drag move fallback for frameless windows.
    Q_INVOKABLE void startSystemMove(QWindow* window);
};

}  // namespace krysh::win
