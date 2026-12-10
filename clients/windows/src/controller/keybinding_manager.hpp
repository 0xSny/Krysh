#pragma once

#include <QKeySequence>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QVariantList>
#include <QVariantMap>
#include <vector>

class QKeyEvent;

namespace krysh::win {

/// User-customisable keyboard shortcuts, persisted in QSettings under `keybindings/<actionId>`.
///
/// Each action has exactly one user-visible primary sequence (empty = disabled). While an action is
/// on its default binding, a few fixed aliases stay active too (Ctrl+PgDown for next tab,
/// Shift+Insert for paste, ...), so the defaults behave exactly like before customisation existed.
class KeybindingManager final : public QObject {
    Q_OBJECT
    /// [{id, title, category, sequence, display, defaultDisplay, isDefault}] in display order.
    Q_PROPERTY(QVariantList actions READ actions NOTIFY bindingsChanged)
    /// id -> QStringList of portable sequences, ready for a QML `Shortcut.sequences`.
    Q_PROPERTY(QVariantMap bindings READ bindings NOTIFY bindingsChanged)
    /// id -> human readable label ("Ctrl+Shift+C" or "未设置") for tooltips / hints.
    Q_PROPERTY(QVariantMap labels READ labels NOTIFY bindingsChanged)
    Q_PROPERTY(bool customized READ customized NOTIFY bindingsChanged)
    /// Windows Terminal convention: plain Ctrl+C copies when text is selected, otherwise SIGINT.
    Q_PROPERTY(bool ctrlCCopiesSelection READ ctrlCCopiesSelection WRITE setCtrlCCopiesSelection
                   NOTIFY behaviorChanged)
    /// Windows Terminal convention: plain Ctrl+V pastes directly (also enables Win+V clipboard
    /// history and avoids sending ^V / readline quoted-insert before a paste).
    Q_PROPERTY(bool ctrlVPastes READ ctrlVPastes WRITE setCtrlVPastes NOTIFY behaviorChanged)
    /// PuTTY convention: right click copies the selection, or pastes when nothing is selected.
    Q_PROPERTY(bool rightClickCopyPaste READ rightClickCopyPaste WRITE setRightClickCopyPaste
                   NOTIFY behaviorChanged)

public:
    explicit KeybindingManager(QObject* parent = nullptr);
    ~KeybindingManager() override;

    /// The process-wide instance (the terminal canvas reads it without a QML round-trip).
    [[nodiscard]] static KeybindingManager* instance() noexcept;

    [[nodiscard]] QVariantList actions() const;
    [[nodiscard]] QVariantMap bindings() const;
    [[nodiscard]] QVariantMap labels() const;
    [[nodiscard]] bool customized() const;

    [[nodiscard]] bool ctrlCCopiesSelection() const noexcept { return ctrl_c_copies_; }
    void setCtrlCCopiesSelection(bool on);
    [[nodiscard]] bool ctrlVPastes() const noexcept { return ctrl_v_pastes_; }
    void setCtrlVPastes(bool on);
    [[nodiscard]] bool rightClickCopyPaste() const noexcept { return right_click_copy_paste_; }
    void setRightClickCopyPaste(bool on);

    /// Convert a QML key event (key + modifiers) into a portable sequence string. Returns "" for
    /// bare modifier presses and keys that cannot be a shortcut on their own.
    Q_INVOKABLE QString sequenceFromKey(int key, int modifiers) const;
    Q_INVOKABLE QString displayText(const QString& portable) const;
    /// Id of another action already bound to `portable`, or "" when it is free.
    Q_INVOKABLE QString conflictFor(const QString& actionId, const QString& portable) const;
    /// True when the sequence is a bare Ctrl+letter / Ctrl+symbol that shells rely on (Ctrl+W, Ctrl+R...).
    Q_INVOKABLE bool shadowsTerminalKey(const QString& portable) const;

    Q_INVOKABLE void setSequence(const QString& actionId, const QString& portable);
    Q_INVOKABLE void resetSequence(const QString& actionId);
    Q_INVOKABLE void resetAll();

    /// Does this key event trigger `actionId` (primary sequence or, on default, its aliases)?
    [[nodiscard]] bool matches(const QString& actionId, const QKeyEvent* event) const;
    /// Primary sequence of the action (empty when disabled).
    [[nodiscard]] QKeySequence primary(const QString& actionId) const;

signals:
    void bindingsChanged();
    void behaviorChanged();

private:
    struct Action {
        QString id;
        QString title;
        QString category;
        QString defaultSequence;
        QStringList aliases;  // only active while the action is on its default binding
        QString current;      // portable text; empty = disabled
    };

    [[nodiscard]] const Action* find(const QString& id) const;
    [[nodiscard]] Action* find(const QString& id);
    [[nodiscard]] QStringList effectiveSequences(const Action& a) const;
    void save(const Action& a) const;

    std::vector<Action> actions_;
    bool ctrl_c_copies_ = true;
    bool ctrl_v_pastes_ = true;
    bool right_click_copy_paste_ = true;
};

}  // namespace krysh::win
