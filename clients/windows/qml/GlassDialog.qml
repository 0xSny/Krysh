import QtQuick
import QtQuick.Controls

// Base for every modal glass dialog: centered, dimmed backdrop, and a short fade + scale in / out.
// Subclasses put "focus the first field" style work in onEntering rather than onOpened: opened only
// fires once the enter transition has finished, so keys typed during it would be lost.
Dialog {
    id: control

    // Emitted as the enter transition starts, when the dialog is already visible.
    signal entering()

    modal: true
    anchors.centerIn: Overlay.overlay

    // Popup writes the dimmer's opacity through QQmlProperty, so this Behavior fades it in and out.
    Overlay.modal: Rectangle {
        color: Qt.rgba(0.06, 0.09, 0.14, 0.24)
        Behavior on opacity {
            NumberAnimation { duration: Theme.motionNormal; easing.type: Theme.easeEnter }
        }
    }

    enter: Transition {
        ScriptAction { script: control.entering() }
        ParallelAnimation {
            NumberAnimation {
                property: "opacity"; from: 0.0; to: 1.0
                duration: Theme.motionNormal; easing.type: Theme.easeEnter
            }
            NumberAnimation {
                property: "scale"; from: 0.96; to: 1.0
                duration: Theme.motionNormal; easing.type: Theme.easeEnter
            }
        }
    }

    exit: Transition {
        ParallelAnimation {
            NumberAnimation {
                property: "opacity"; to: 0.0
                duration: Theme.motionFast; easing.type: Theme.easeExit
            }
            NumberAnimation {
                property: "scale"; to: 0.98
                duration: Theme.motionFast; easing.type: Theme.easeExit
            }
        }
    }
}
