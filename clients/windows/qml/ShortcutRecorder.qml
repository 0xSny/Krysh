import QtQuick
import QtQuick.Controls

// Click-to-record key chip. While recording it swallows every key (including ones bound to global
// Shortcuts, via ShortcutOverride) and reports the chord as a portable sequence string.
//   Esc        cancel
//   Backspace  clear (disable the shortcut)
Rectangle {
    id: root
    property string display: ""
    property bool recording: false
    property string liveText: ""
    property string errorText: ""

    signal captured(string sequence)
    signal cleared()

    readonly property bool unset: display === "未设置"

    implicitWidth: 160
    implicitHeight: 30
    radius: Theme.radiusSm
    color: recording ? "#FFFFFF" : (hover.containsMouse ? Theme.surfaceGlassStrong : Qt.rgba(1, 1, 1, 0.6))
    border.width: recording ? 1.5 : 1
    border.color: recording ? Theme.borderFocus : (hover.containsMouse ? Qt.rgba(0.08, 0.11, 0.16, 0.22) : Theme.borderSubtle)

    Behavior on color { ColorAnimation { duration: 100 } }

    function start() {
        liveText = ""
        errorText = ""
        recording = true
        forceActiveFocus()
    }
    function stop() {
        recording = false
        liveText = ""
        errorText = ""
    }

    function modifierText(mods) {
        const parts = []
        if (mods & Qt.ControlModifier) parts.push("Ctrl")
        if (mods & Qt.AltModifier) parts.push("Alt")
        if (mods & Qt.ShiftModifier) parts.push("Shift")
        if (mods & Qt.MetaModifier) parts.push("Win")
        return parts.join("+")
    }
    function isModifierKey(key) {
        return key === Qt.Key_Control || key === Qt.Key_Shift || key === Qt.Key_Alt ||
               key === Qt.Key_Meta || key === Qt.Key_AltGr
    }

    onActiveFocusChanged: if (!activeFocus && recording) stop()

    Text {
        anchors.fill: parent
        anchors.leftMargin: 10
        anchors.rightMargin: 10
        verticalAlignment: Text.AlignVCenter
        horizontalAlignment: Text.AlignHCenter
        elide: Text.ElideRight
        text: {
            if (!root.recording) return root.display
            if (root.errorText !== "") return root.errorText
            if (root.liveText !== "") return root.liveText + "+…"
            return "请按下组合键"
        }
        font.family: (root.recording || root.unset) ? Theme.fontSans : Theme.fontMono
        font.pixelSize: 12
        font.weight: (!root.recording && !root.unset) ? Font.DemiBold : Font.Normal
        color: {
            if (root.recording) return root.errorText !== "" ? Theme.warning : Theme.accent
            return root.unset ? Theme.textMuted : Theme.textPrimary
        }
    }

    MouseArea {
        id: hover
        anchors.fill: parent
        hoverEnabled: true
        cursorShape: Qt.PointingHandCursor
        onClicked: root.recording ? root.stop() : root.start()
    }

    ToolTip.visible: hover.containsMouse
    ToolTip.delay: 600
    ToolTip.text: root.recording ? "Esc 取消 · Backspace 清除" : "点击后按下新的组合键"

    Keys.onShortcutOverride: (event) => { if (root.recording) event.accepted = true }
    Keys.onPressed: (event) => {
        if (!root.recording) return
        event.accepted = true
        const mods = event.modifiers & ~Qt.KeypadModifier
        if (event.key === Qt.Key_Escape && mods === Qt.NoModifier) {
            root.stop()
            return
        }
        if ((event.key === Qt.Key_Backspace || event.key === Qt.Key_Delete) && mods === Qt.NoModifier) {
            root.stop()
            root.cleared()
            return
        }
        if (isModifierKey(event.key)) {
            root.errorText = ""
            root.liveText = modifierText(mods)
            return
        }
        const seq = keybindings.sequenceFromKey(event.key, mods)
        if (seq === "") {
            root.liveText = ""
            root.errorText = "需搭配 Ctrl / Alt"
            return
        }
        root.stop()
        root.captured(seq)
    }
    Keys.onReleased: (event) => {
        if (!root.recording) return
        event.accepted = true
        if (isModifierKey(event.key)) {
            let mods = event.modifiers
            if (event.key === Qt.Key_Control) mods &= ~Qt.ControlModifier
            else if (event.key === Qt.Key_Shift) mods &= ~Qt.ShiftModifier
            else if (event.key === Qt.Key_Alt) mods &= ~Qt.AltModifier
            else if (event.key === Qt.Key_Meta) mods &= ~Qt.MetaModifier
            root.liveText = modifierText(mods)
        }
    }
}
