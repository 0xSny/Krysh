import QtQuick
import QtQuick.Controls

// Light context menu matching the glass theme. Use GlassMenuItem / GlassMenuSeparator inside.
Menu {
    padding: 4
    // Unfold from the corner it was opened at: quick fade + slight grow in, faster fade out.
    transformOrigin: Popup.TopLeft
    enter: Transition {
        ParallelAnimation {
            NumberAnimation { property: "opacity"; from: 0.0; to: 1.0; duration: Theme.motionFast; easing.type: Theme.easeEnter }
            NumberAnimation { property: "scale"; from: 0.95; to: 1.0; duration: Theme.motionNormal; easing.type: Theme.easeEnter }
        }
    }
    exit: Transition {
        NumberAnimation { property: "opacity"; to: 0.0; duration: Theme.motionFast; easing.type: Theme.easeExit }
    }
    background: Rectangle {
        implicitWidth: 196
        radius: Theme.radiusMd
        color: "#FFFFFF"
        border.width: 1
        border.color: Theme.borderGlass
    }
}
