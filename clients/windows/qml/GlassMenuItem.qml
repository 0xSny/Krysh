import QtQuick
import QtQuick.Controls

MenuItem {
    id: control
    property bool danger: false
    property string shortcutHint: ""

    implicitHeight: 30
    // Hidden entries collapse instead of leaving gaps in the menu.
    height: visible ? implicitHeight : 0
    padding: 0

    contentItem: Item {
        implicitWidth: label.implicitWidth + hint.implicitWidth + 36
        Text {
            id: label
            anchors.left: parent.left
            anchors.leftMargin: 10
            anchors.verticalCenter: parent.verticalCenter
            text: control.text
            font.family: Theme.fontSans
            font.pixelSize: 12
            color: !control.enabled ? Theme.textMuted : (control.danger ? Theme.danger : Theme.textPrimary)
        }
        Text {
            id: hint
            anchors.right: parent.right
            anchors.rightMargin: 10
            anchors.verticalCenter: parent.verticalCenter
            text: control.shortcutHint
            font.family: Theme.fontSans
            font.pixelSize: 11
            color: Theme.textMuted
        }
    }
    background: Rectangle {
        implicitWidth: 196
        radius: Theme.radiusSm
        color: control.highlighted ? (control.danger ? Theme.dangerSoft : Theme.surfaceHover) : "transparent"
        Behavior on color { ColorAnimation { duration: Theme.motionFast } }
    }
}
