#include "controller/keybinding_manager.hpp"

#include <QKeyEvent>
#include <QSettings>

namespace krysh::win {

namespace {

KeybindingManager* g_instance = nullptr;

QSettings appSettings() { return QSettings(QStringLiteral("Krysh"), QStringLiteral("Krysh")); }

QString settingsKey(const QString& id) { return QStringLiteral("keybindings/") + id; }

/// Canonical form of a single chord: keypad flag dropped, Backtab folded into Shift+Tab, so the
/// same physical keys always compare equal no matter how Qt reported them.
QKeyCombination normalize(QKeyCombination combo) {
    Qt::KeyboardModifiers mods = combo.keyboardModifiers() & ~Qt::KeypadModifier;
    Qt::Key key = combo.key();
    if (key == Qt::Key_Backtab) {
        key = Qt::Key_Tab;
        mods |= Qt::ShiftModifier;
    }
    return QKeyCombination(mods, key);
}

QKeyCombination parseChord(const QString& portable) {
    const QKeySequence seq = QKeySequence::fromString(portable, QKeySequence::PortableText);
    if (seq.isEmpty()) return QKeyCombination(Qt::Key_unknown);
    return normalize(seq[0]);
}

QString canonical(const QString& portable) {
    if (portable.trimmed().isEmpty()) return {};
    const QKeyCombination c = parseChord(portable);
    if (c.key() == Qt::Key_unknown) return {};
    return QKeySequence(c).toString(QKeySequence::PortableText);
}

bool isModifierKey(int key) {
    return key == Qt::Key_Control || key == Qt::Key_Shift || key == Qt::Key_Alt ||
           key == Qt::Key_Meta || key == Qt::Key_AltGr || key == Qt::Key_CapsLock ||
           key == Qt::Key_NumLock || key == Qt::Key_ScrollLock || key == Qt::Key_unknown || key == 0;
}

}  // namespace

KeybindingManager::KeybindingManager(QObject* parent) : QObject(parent) {
    const QString term = QStringLiteral("终端");
    const QString tabs = QStringLiteral("标签页");
    const QString app = QStringLiteral("窗口与导航");

    // clang-format off
    actions_ = {
        {QStringLiteral("terminal.copy"),      QStringLiteral("复制选中文本"),     term, QStringLiteral("Ctrl+Shift+C"), {QStringLiteral("Ctrl+Ins")}, {}},
        {QStringLiteral("terminal.paste"),     QStringLiteral("粘贴"),             term, QStringLiteral("Ctrl+Shift+V"), {QStringLiteral("Shift+Ins")}, {}},
        {QStringLiteral("terminal.find"),      QStringLiteral("在终端输出中查找"), term, QStringLiteral("Ctrl+Shift+F"), {}, {}},
        {QStringLiteral("terminal.findNext"),  QStringLiteral("查找下一个"),       term, QStringLiteral("F3"), {QStringLiteral("Shift+F3")}, {}},
        {QStringLiteral("terminal.zoomIn"),    QStringLiteral("放大字号"),         term, QStringLiteral("Ctrl+="), {QStringLiteral("Ctrl++")}, {}},
        {QStringLiteral("terminal.zoomOut"),   QStringLiteral("缩小字号"),         term, QStringLiteral("Ctrl+-"), {}, {}},
        {QStringLiteral("terminal.zoomReset"), QStringLiteral("还原字号"),         term, QStringLiteral("Ctrl+0"), {}, {}},
        {QStringLiteral("tab.newLocal"),       QStringLiteral("新建本地终端"),     tabs, QStringLiteral("Ctrl+Shift+T"), {}, {}},
        {QStringLiteral("tab.close"),          QStringLiteral("关闭当前标签"),     tabs, QStringLiteral("Ctrl+Shift+W"), {}, {}},
        {QStringLiteral("tab.next"),           QStringLiteral("下一个标签"),       tabs, QStringLiteral("Ctrl+Tab"), {QStringLiteral("Ctrl+PgDown")}, {}},
        {QStringLiteral("tab.prev"),           QStringLiteral("上一个标签"),       tabs, QStringLiteral("Ctrl+Shift+Tab"), {QStringLiteral("Ctrl+PgUp")}, {}},
        {QStringLiteral("app.quickConnect"),   QStringLiteral("快速连接"),         app,  QStringLiteral("Ctrl+Shift+N"), {}, {}},
        {QStringLiteral("app.search"),         QStringLiteral("搜索主机与片段"),   app,  QStringLiteral("Ctrl+Shift+K"), {}, {}},
        {QStringLiteral("app.toggleSidebar"),  QStringLiteral("显示 / 隐藏列表"),  app,  QStringLiteral("Ctrl+Shift+B"), {}, {}},
        {QStringLiteral("app.settings"),       QStringLiteral("打开设置"),         app,  QStringLiteral("Ctrl+,"), {}, {}},
        {QStringLiteral("app.lockVault"),      QStringLiteral("锁定加密库"),       app,  QStringLiteral("Ctrl+Shift+L"), {}, {}},
    };
    // clang-format on

    QSettings s = appSettings();
    for (Action& a : actions_) {
        a.defaultSequence = canonical(a.defaultSequence);
        const QVariant stored = s.value(settingsKey(a.id));
        a.current = stored.isValid() ? canonical(stored.toString()) : a.defaultSequence;
    }
    ctrl_c_copies_ = s.value(QStringLiteral("terminal/ctrlCCopiesSelection"), true).toBool();
    ctrl_v_pastes_ = s.value(QStringLiteral("terminal/ctrlVPastes"), true).toBool();
    right_click_copy_paste_ = s.value(QStringLiteral("terminal/rightClickCopyPaste"), true).toBool();

    g_instance = this;
}

KeybindingManager::~KeybindingManager() {
    if (g_instance == this) g_instance = nullptr;
}

KeybindingManager* KeybindingManager::instance() noexcept { return g_instance; }

const KeybindingManager::Action* KeybindingManager::find(const QString& id) const {
    for (const Action& a : actions_) {
        if (a.id == id) return &a;
    }
    return nullptr;
}

KeybindingManager::Action* KeybindingManager::find(const QString& id) {
    for (Action& a : actions_) {
        if (a.id == id) return &a;
    }
    return nullptr;
}

QStringList KeybindingManager::effectiveSequences(const Action& a) const {
    QStringList out;
    if (a.current.isEmpty()) return out;
    out << a.current;
    if (a.current == a.defaultSequence) out << a.aliases;
    // Qt reports Shift+Tab as Backtab; register both spellings so QML Shortcut sees the chord.
    const int n = static_cast<int>(out.size());
    for (int i = 0; i < n; ++i) {
        if (out[i].contains(QStringLiteral("Shift+Tab"))) {
            QString alt = out[i];
            alt.replace(QStringLiteral("Shift+Tab"), QStringLiteral("Shift+Backtab"));
            out << alt;
        }
    }
    return out;
}

void KeybindingManager::save(const Action& a) const {
    QSettings s = appSettings();
    if (a.current == a.defaultSequence) {
        s.remove(settingsKey(a.id));
    } else {
        s.setValue(settingsKey(a.id), a.current);  // "" persists an explicit "disabled"
    }
}

QVariantList KeybindingManager::actions() const {
    QVariantList out;
    out.reserve(static_cast<qsizetype>(actions_.size()));
    for (const Action& a : actions_) {
        out << QVariantMap{
            {QStringLiteral("id"), a.id},
            {QStringLiteral("title"), a.title},
            {QStringLiteral("category"), a.category},
            {QStringLiteral("sequence"), a.current},
            {QStringLiteral("display"), displayText(a.current)},
            {QStringLiteral("defaultDisplay"), displayText(a.defaultSequence)},
            {QStringLiteral("isDefault"), a.current == a.defaultSequence},
        };
    }
    return out;
}

QVariantMap KeybindingManager::bindings() const {
    QVariantMap out;
    for (const Action& a : actions_) out.insert(a.id, effectiveSequences(a));
    return out;
}

QVariantMap KeybindingManager::labels() const {
    QVariantMap out;
    for (const Action& a : actions_) out.insert(a.id, displayText(a.current));
    return out;
}

bool KeybindingManager::customized() const {
    for (const Action& a : actions_) {
        if (a.current != a.defaultSequence) return true;
    }
    return false;
}

void KeybindingManager::setCtrlCCopiesSelection(bool on) {
    if (ctrl_c_copies_ == on) return;
    ctrl_c_copies_ = on;
    appSettings().setValue(QStringLiteral("terminal/ctrlCCopiesSelection"), on);
    emit behaviorChanged();
}

void KeybindingManager::setCtrlVPastes(bool on) {
    if (ctrl_v_pastes_ == on) return;
    ctrl_v_pastes_ = on;
    appSettings().setValue(QStringLiteral("terminal/ctrlVPastes"), on);
    emit behaviorChanged();
}

void KeybindingManager::setRightClickCopyPaste(bool on) {
    if (right_click_copy_paste_ == on) return;
    right_click_copy_paste_ = on;
    appSettings().setValue(QStringLiteral("terminal/rightClickCopyPaste"), on);
    emit behaviorChanged();
}

QString KeybindingManager::sequenceFromKey(int key, int modifiers) const {
    if (isModifierKey(key) || key == Qt::Key_Escape) return {};
    const QKeyCombination combo = normalize(
        QKeyCombination(Qt::KeyboardModifiers(modifiers), static_cast<Qt::Key>(key)));
    const auto mods = combo.keyboardModifiers();
    const bool hasChord = mods.testAnyFlags(Qt::ControlModifier | Qt::AltModifier | Qt::MetaModifier);
    const bool isFunctionKey = combo.key() >= Qt::Key_F1 && combo.key() <= Qt::Key_F24;
    // Plain / Shift-only keys are ordinary typing; only F-keys may stand alone.
    if (!hasChord && !isFunctionKey) return {};
    return QKeySequence(combo).toString(QKeySequence::PortableText);
}

QString KeybindingManager::displayText(const QString& portable) const {
    if (portable.isEmpty()) return QStringLiteral("未设置");
    return QKeySequence::fromString(portable, QKeySequence::PortableText)
        .toString(QKeySequence::NativeText);
}

QString KeybindingManager::conflictFor(const QString& actionId, const QString& portable) const {
    const QString want = canonical(portable);
    if (want.isEmpty()) return {};
    const QKeyCombination wantCombo = parseChord(want);
    for (const Action& a : actions_) {
        if (a.id == actionId) continue;
        for (const QString& s : effectiveSequences(a)) {
            if (parseChord(s) == wantCombo) return a.id;
        }
    }
    return {};
}

bool KeybindingManager::shadowsTerminalKey(const QString& portable) const {
    const QKeyCombination c = parseChord(portable);
    if (c.key() == Qt::Key_unknown) return false;
    const auto mods = c.keyboardModifiers();
    const bool ctrl = mods.testFlag(Qt::ControlModifier);
    const bool shift = mods.testFlag(Qt::ShiftModifier);
    const bool alt = mods.testFlag(Qt::AltModifier);
    const int k = c.key();
    // Alt+key is Meta for readline / emacs.
    if (alt && !ctrl) return true;
    if (!ctrl || shift) return false;
    // Ctrl+letter and the C0 symbol chords become control characters (Ctrl+W, Ctrl+R, Ctrl+[ ...).
    return (k >= Qt::Key_A && k <= Qt::Key_Z) || k == Qt::Key_At || k == Qt::Key_BracketLeft ||
           k == Qt::Key_Backslash || k == Qt::Key_BracketRight || k == Qt::Key_AsciiCircum ||
           k == Qt::Key_Underscore || k == Qt::Key_Space;
}

void KeybindingManager::setSequence(const QString& actionId, const QString& portable) {
    Action* a = find(actionId);
    if (!a) return;
    const QString next = canonical(portable);
    if (!portable.trimmed().isEmpty() && next.isEmpty()) return;  // unparsable input
    if (a->current == next) return;
    a->current = next;
    save(*a);
    emit bindingsChanged();
}

void KeybindingManager::resetSequence(const QString& actionId) {
    Action* a = find(actionId);
    if (!a || a->current == a->defaultSequence) return;
    a->current = a->defaultSequence;
    save(*a);
    emit bindingsChanged();
}

void KeybindingManager::resetAll() {
    bool changed = false;
    for (Action& a : actions_) {
        if (a.current != a.defaultSequence) {
            a.current = a.defaultSequence;
            save(a);
            changed = true;
        }
    }
    if (changed) emit bindingsChanged();
}

bool KeybindingManager::matches(const QString& actionId, const QKeyEvent* event) const {
    const Action* a = find(actionId);
    if (!a || !event) return false;
    const QKeyCombination got = normalize(event->keyCombination());
    // Shifted symbols ("+" is Shift+= on US layouts) arrive with Shift set; QShortcutMap retries
    // without it, so do the same to stay consistent with the QML shortcuts.
    const bool shiftedSymbol = got.keyboardModifiers().testFlag(Qt::ShiftModifier) &&
                               got.key() >= Qt::Key_Exclam && got.key() <= Qt::Key_AsciiTilde &&
                               !(got.key() >= Qt::Key_A && got.key() <= Qt::Key_Z) &&
                               !(got.key() >= Qt::Key_0 && got.key() <= Qt::Key_9);
    const QKeyCombination unshifted(got.keyboardModifiers() & ~Qt::ShiftModifier, got.key());
    for (const QString& s : effectiveSequences(*a)) {
        const QKeyCombination want = parseChord(s);
        if (want == got || (shiftedSymbol && want == unshifted)) return true;
    }
    return false;
}

QKeySequence KeybindingManager::primary(const QString& actionId) const {
    const Action* a = find(actionId);
    if (!a || a->current.isEmpty()) return {};
    return QKeySequence::fromString(a->current, QKeySequence::PortableText);
}

}  // namespace krysh::win
