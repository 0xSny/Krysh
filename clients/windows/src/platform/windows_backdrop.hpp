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

    /// Whether Windows' "Animation effects" accessibility setting is on
    /// (SPI_GETCLIENTAREAANIMATION). UI motion is turned off when it is not.
    Q_INVOKABLE bool systemAnimationsEnabled() const;
};

}  // namespace krysh::win
