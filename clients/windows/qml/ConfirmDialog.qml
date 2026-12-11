import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Single shared confirmation popup: ask(title, message, confirmText, callback[, danger]).
GlassDialog {
    id: root
    closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside
    width: 400
    padding: 22

    property string titleText: ""
    property string messageText: ""
    property string confirmText: "确认"
    property bool danger: true
    property var pendingAction: null

    function ask(title, message, confirmLabel, action, isDanger) {
        titleText = title
        messageText = message
        confirmText = confirmLabel || "确认"
        danger = isDanger === undefined ? true : !!isDanger
        pendingAction = action
        open()
    }

    onEntering: confirmBtn.forceActiveFocus()
    onClosed: pendingAction = null

    background: GlassCard {
        fillColor: Theme.surfaceGlassStrong
        radius: Theme.radiusLg
        showShadow: true
    }

    contentItem: ColumnLayout {
        spacing: 12
        Keys.onReturnPressed: confirmBtn.clicked()
        Keys.onEnterPressed: confirmBtn.clicked()

        Text {
            Layout.fillWidth: true
            text: root.titleText
            wrapMode: Text.WordWrap
            font.family: Theme.fontSans
            font.pixelSize: 16
            font.weight: Font.Bold
            color: Theme.textPrimary
        }

        Text {
            Layout.fillWidth: true
            visible: text !== ""
            text: root.messageText
            wrapMode: Text.WordWrap
            font.family: Theme.fontSans
            font.pixelSize: 12
            color: Theme.textSecondary
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.topMargin: 6
            spacing: 10
            Item { Layout.fillWidth: true }
            GlassButton {
                text: "取消"
                visible: root.pendingAction !== null
                onClicked: root.close()
            }
            GlassButton {
                id: confirmBtn
                focus: true
                text: root.confirmText
                variant: root.danger ? "danger" : "primary"
                onClicked: {
                    const action = root.pendingAction
                    root.close()
                    if (action) action()
                }
            }
        }
    }
}
