import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Change the vault master password. When the vault is linked to a cloud account the server is
// updated first and the local vault only after it accepted (see CloudSyncController).
GlassDialog {
    id: root
    required property var cloudSyncController
    closePolicy: busy ? Popup.NoAutoClose : Popup.CloseOnEscape
    width: 420
    padding: 24

    property bool busy: false
    property string errorText: ""
    property string doneText: ""

    readonly property bool mismatch: confirmField.text !== "" && newField.text !== confirmField.text
    readonly property bool canSubmit: !busy && doneText === "" && currentField.text !== ""
                                      && newField.text.length >= 4 && newField.text === confirmField.text

    function clearForm() {
        currentField.text = ""
        newField.text = ""
        confirmField.text = ""
        errorText = ""
        doneText = ""
        busy = false
    }

    function submit() {
        if (!canSubmit) return
        errorText = ""
        busy = true
        cloudSyncController.changeMasterPassword(currentField.text, newField.text)
    }

    onEntering: {
        clearForm()
        currentField.forceActiveFocus()
    }
    onClosed: clearForm()

    Connections {
        target: root.cloudSyncController
        function onPasswordChangeFinished(ok, message) {
            if (!root.visible) return
            root.busy = false
            if (ok) {
                currentField.text = ""
                newField.text = ""
                confirmField.text = ""
                root.doneText = message
            } else {
                root.errorText = message
            }
        }
    }

    background: GlassCard {
        fillColor: Theme.surfaceGlassStrong
        radius: Theme.radiusLg
        showShadow: true
    }

    contentItem: ColumnLayout {
        spacing: 12

        Text {
            text: "修改主密码"
            font.family: Theme.fontSans
            font.pixelSize: 16
            font.weight: Font.Bold
            color: Theme.textPrimary
        }

        Text {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: root.cloudSyncController.cloudLinked
                  ? "将同时更新云端账号的登录凭据：云端确认后才会修改本机，失败时本机主密码保持不变。修改后其他设备需输入新主密码才能继续同步。恢复密钥不受影响。"
                  : "仅修改本机加密库的主密码，已加密的数据无需重新加密。恢复密钥不受影响。"
            font.family: Theme.fontSans
            font.pixelSize: 12
            color: Theme.textSecondary
        }

        GlassTextField {
            id: currentField
            Layout.fillWidth: true
            placeholderText: "当前主密码"
            echoMode: TextInput.Password
            enabled: !root.busy && root.doneText === ""
            onAccepted: newField.forceActiveFocus()
        }
        GlassTextField {
            id: newField
            Layout.fillWidth: true
            placeholderText: "新主密码（至少 4 个字符）"
            echoMode: TextInput.Password
            enabled: !root.busy && root.doneText === ""
            onAccepted: confirmField.forceActiveFocus()
        }
        GlassTextField {
            id: confirmField
            Layout.fillWidth: true
            placeholderText: "再次输入新主密码"
            echoMode: TextInput.Password
            enabled: !root.busy && root.doneText === ""
            onAccepted: root.submit()
        }

        Text {
            visible: root.mismatch || root.errorText !== ""
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: root.errorText !== "" ? root.errorText : "两次输入的新主密码不一致"
            font.family: Theme.fontSans
            font.pixelSize: 12
            color: Theme.danger
        }
        Text {
            visible: root.doneText !== ""
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: root.doneText
            font.family: Theme.fontSans
            font.pixelSize: 12
            color: Theme.success
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            BusyIndicator {
                visible: root.busy
                running: root.busy
                implicitWidth: 22
                implicitHeight: 22
            }
            Text {
                visible: root.busy
                text: root.cloudSyncController.cloudLinked ? "正在更新云端与本机…" : "正在重新加密密钥…"
                font.family: Theme.fontSans
                font.pixelSize: 12
                color: Theme.textSecondary
            }
            Item { Layout.fillWidth: true }
            GlassButton {
                text: root.doneText !== "" ? "完成" : "取消"
                variant: root.doneText !== "" ? "primary" : "ghost"
                enabled: !root.busy
                onClicked: root.close()
            }
            GlassButton {
                visible: root.doneText === ""
                text: "修改"
                variant: "primary"
                enabled: root.canSubmit
                onClicked: root.submit()
            }
        }
    }
}
