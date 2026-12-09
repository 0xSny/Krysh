import QtQuick
import QtQuick.Controls

TextField {
    id: control

    implicitHeight: 36
    leftPadding: 11
    rightPadding: 11
    topPadding: 6
    bottomPadding: 6
    font.family: Theme.fontSans
    font.pixelSize: 13
    color: Theme.textPrimary
    placeholderTextColor: Theme.textMuted
    selectionColor: Theme.accentSoft
    selectedTextColor: Theme.textPrimary
    verticalAlignment: TextInput.AlignVCenter

    background: Rectangle {
        radius: Theme.radiusSm
        color: control.enabled ? "#FFFFFF" : "#F3F5F8"
        border.width: control.activeFocus ? 1.5 : 1
        border.color: control.activeFocus ? Theme.borderFocus : Theme.borderSubtle
    }
}
