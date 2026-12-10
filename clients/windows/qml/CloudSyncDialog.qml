import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

GlassDialog {
    id: root
    required property var cloudSyncController
    // Forms must not vanish (with their input) on a stray click outside the card.
    closePolicy: Popup.CloseOnEscape
    onEntering: if (urlField.visible && urlField.text === "") urlField.forceActiveFocus()
    width: 440
    padding: 24

    background: GlassCard {
        fillColor: Theme.surfaceGlassStrong
        radius: Theme.radiusLg
        showShadow: true
    }

    contentItem: ColumnLayout {
        spacing: 12

        Text {
            text: "自建 VPS 零知识云同步"
            font.family: Theme.fontSans
            font.pixelSize: 16
            font.weight: Font.Bold
            color: Theme.textPrimary
        }

        Text {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: "本地使用 Master Key 派生独立的同步鉴权哈希，所有主机、私钥与命令片段均以 XChaCha20-Poly1305 密文形态上传，服务端不接触明文与主密码。"
            font.family: Theme.fontSans
            font.pixelSize: 12
            color: Theme.textSecondary
        }

        GlassTextField {
            id: urlField
            Layout.fillWidth: true
            text: cloudSyncController.serverUrl
            placeholderText: "https://sync.example.com"
            font.family: Theme.fontMono
            enabled: !cloudSyncController.loggedIn
        }

        GlassTextField {
            id: userField
            Layout.fillWidth: true
            text: cloudSyncController.username
            placeholderText: "用户名"
            font.family: Theme.fontSans
            enabled: !cloudSyncController.loggedIn
        }

        Rectangle {
            Layout.fillWidth: true
            height: 32
            radius: Theme.radiusSm
            color: Theme.surfaceHover
            Text {
                anchors.centerIn: parent
                text: cloudSyncController.statusText
                font.family: Theme.fontSans
                font.pixelSize: 12
                color: Theme.textPrimary
            }
        }

        Text {
            visible: cloudSyncController.lastError !== ""
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: cloudSyncController.lastError
            font.family: Theme.fontSans
            font.pixelSize: 12
            color: Theme.danger
        }

        // The cloud header was re-keyed with a new master password on another device.
        ColumnLayout {
            Layout.fillWidth: true
            spacing: 8
            visible: cloudSyncController.remotePasswordChanged && !cloudSyncController.loggedIn

            GlassTextField {
                id: adoptField
                Layout.fillWidth: true
                placeholderText: "在其他设备上设置的新主密码"
                echoMode: TextInput.Password
                enabled: !cloudSyncController.syncing
                onAccepted: adoptButton.clicked()
            }
            GlassButton {
                id: adoptButton
                Layout.fillWidth: true
                text: "使用新主密码更新本机"
                variant: "primary"
                enabled: !cloudSyncController.syncing && adoptField.text !== ""
                onClicked: {
                    cloudSyncController.adoptRemotePassword(urlField.text, userField.text, adoptField.text)
                    adoptField.text = ""
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            visible: !cloudSyncController.loggedIn && !cloudSyncController.remotePasswordChanged

            GlassButton {
                text: "注册并同步"
                Layout.fillWidth: true
                enabled: !cloudSyncController.syncing
                onClicked: cloudSyncController.registerAndLogin(urlField.text, userField.text)
            }
            GlassButton {
                text: "登录并同步"
                variant: "primary"
                Layout.fillWidth: true
                enabled: !cloudSyncController.syncing
                onClicked: cloudSyncController.login(urlField.text, userField.text)
            }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            visible: cloudSyncController.loggedIn

            GlassButton {
                text: cloudSyncController.syncing ? "同步中..." : "立即增量同步"
                variant: "primary"
                Layout.fillWidth: true
                enabled: !cloudSyncController.syncing
                onClicked: cloudSyncController.syncNow()
            }
            GlassButton {
                text: "断开云端"
                variant: "softDanger"
                onClicked: cloudSyncController.logout()
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Item { Layout.fillWidth: true }
            GlassButton { text: "关闭"; variant: "ghost"; onClicked: root.close() }
        }
    }
}
