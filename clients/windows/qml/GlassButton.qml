import QtQuick
import QtQuick.Controls

Rectangle {
    id: root
    property string text: ""
    property string variant: "secondary" // "primary" | "secondary" | "danger" | "softDanger" | "ghost" | "tab"
    property bool active: false
    property int fontSize: 12
    property string fontFamily: Theme.fontSans
    property string tooltip: ""
    signal clicked()

    implicitWidth: Math.max(64, labelItem.implicitWidth + 22)
    implicitHeight: 32
    radius: Theme.radiusSm
    opacity: enabled ? 1.0 : 0.45

    Behavior on color { ColorAnimation { duration: Theme.motionFast } }
    Behavior on border.color { ColorAnimation { duration: Theme.motionFast } }

    // Tactile press: dip slightly while held, spring back on release.
    scale: mouseArea.pressed ? 0.97 : 1.0
    Behavior on scale { NumberAnimation { duration: Theme.motionFast; easing.type: Easing.OutQuad } }

    color: {
        if (variant === "primary") {
            return mouseArea.containsMouse ? Theme.accentHover : Theme.accent
        }
        if (variant === "danger") {
            return mouseArea.containsMouse ? "#962E3B" : Theme.danger
        }
        if (variant === "softDanger") {
            return mouseArea.containsMouse ? Qt.rgba(0.70, 0.23, 0.28, 0.14) : Theme.dangerSoft
        }
        if (variant === "tab") {
            if (active) return Theme.surfaceGlassStrong
            return mouseArea.containsMouse ? Theme.surfaceHover : "transparent"
        }
        if (variant === "ghost") {
            return mouseArea.containsMouse ? Theme.surfaceHover : "transparent"
        }
        return mouseArea.containsMouse ? Theme.surfaceGlassStrong : Theme.surfaceGlass
    }

    border.width: (variant === "ghost" || (variant === "tab" && !active)) ? 0 : 1
    border.color: {
        if (variant === "primary" || variant === "danger") return "transparent"
        if (variant === "softDanger") return Qt.rgba(0.70, 0.23, 0.28, 0.28)
        if (variant === "tab" && active) return Theme.borderGlass
        return mouseArea.containsMouse ? Qt.rgba(0.08, 0.11, 0.16, 0.18) : Theme.borderSubtle
    }

    Text {
        id: labelItem
        anchors.centerIn: parent
        text: root.text
        font.family: root.fontFamily
        font.pixelSize: root.fontSize
        font.weight: (variant === "primary" || variant === "danger" || (variant === "tab" && active))
                     ? Font.DemiBold : Font.Normal
        color: {
            if (variant === "primary" || variant === "danger") return "#FFFFFF"
            if (variant === "softDanger") return Theme.danger
            if (variant === "tab" && !active) return Theme.textSecondary
            return Theme.textPrimary
        }
    }

    MouseArea {
        id: mouseArea
        anchors.fill: parent
        hoverEnabled: true
        enabled: root.enabled
        cursorShape: root.enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
        onClicked: root.clicked()
    }

    ToolTip.visible: tooltip !== "" && mouseArea.containsMouse
    ToolTip.text: tooltip
    ToolTip.delay: 500
}
