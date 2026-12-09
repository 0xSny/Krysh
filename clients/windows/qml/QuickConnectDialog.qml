import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Dialog {
    id: root
    required property var vaultController
    required property var sessionManager
    modal: true
    // Forms must not vanish (with their input) on a stray click outside the card.
    closePolicy: Popup.CloseOnEscape
    onOpened: hostField.forceActiveFocus()
    anchors.centerIn: Overlay.overlay
    width: 450
    padding: 24

    Overlay.modal: Rectangle {
        color: Qt.rgba(0.06, 0.09, 0.14, 0.24)
    }

    property string authMethodValue: "password"
    property string localError: ""

    function openClean() {
        authMethodValue = "password"
        hostField.text = ""
        portField.text = "22"
        userField.text = "root"
        passField.text = ""
        localError = ""
        open()
    }

    onClosed: {
        passField.text = ""
        localError = ""
    }

    background: GlassCard {
        fillColor: Theme.surfaceGlassStrong
        radius: Theme.radiusLg
        showShadow: true
    }

    contentItem: ColumnLayout {
        // Enter in any single-line field submits the form (TextField forwards Return after accepted()).
        Keys.onReturnPressed: submitBtn.clicked()
        Keys.onEnterPressed: submitBtn.clicked()

        spacing: 12

        Text {
            text: "快速直连 SSH"
            font.family: Theme.fontSans
            font.pixelSize: 17
            font.weight: Font.Bold
            color: Theme.textPrimary
        }

        GridLayout {
            Layout.fillWidth: true
            columns: 2
            columnSpacing: 12
            rowSpacing: 10

            Text { text: "主机 / IP"; Layout.preferredWidth: 72; Layout.alignment: Qt.AlignVCenter; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            GlassTextField { id: hostField; Layout.fillWidth: true; placeholderText: "192.168.1.10 或 user@host:port"; font.family: Theme.fontMono }

            Text { text: "端口"; Layout.preferredWidth: 72; Layout.alignment: Qt.AlignVCenter; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            GlassTextField {
                id: portField
                Layout.fillWidth: true
                text: "22"
                font.family: Theme.fontMono
                validator: IntValidator { bottom: 1; top: 65535 }
            }

            Text { text: "用户名"; Layout.preferredWidth: 72; Layout.alignment: Qt.AlignVCenter; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            GlassTextField { id: userField; Layout.fillWidth: true; text: "root"; font.family: Theme.fontMono }

            Text { text: "认证"; Layout.preferredWidth: 72; Layout.alignment: Qt.AlignVCenter; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            RowLayout {
                Layout.fillWidth: true
                spacing: 8
                GlassButton {
                    text: "密码"
                    variant: "tab"
                    active: authMethodValue === "password"
                    Layout.fillWidth: true
                    onClicked: authMethodValue = "password"
                }
                GlassButton {
                    text: "已有私钥"
                    variant: "tab"
                    active: authMethodValue === "public_key"
                    Layout.fillWidth: true
                    onClicked: authMethodValue = "public_key"
                }
            }

            Text { visible: authMethodValue === "password"; Layout.preferredWidth: 72; Layout.alignment: Qt.AlignVCenter; text: "密码"; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            GlassTextField { id: passField; visible: authMethodValue === "password"; Layout.fillWidth: true; echoMode: TextInput.Password; placeholderText: "输入 SSH 登录密码" }

            Text { visible: authMethodValue === "public_key"; Layout.preferredWidth: 72; Layout.alignment: Qt.AlignVCenter; text: "私钥"; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            GlassComboBox {
                id: keyCombo
                visible: authMethodValue === "public_key"
                Layout.fillWidth: true
                model: vaultController.sshKeys
                textRole: "label"
                valueRole: "id"
                placeholderText: "尚未导入私钥"
            }
        }

        Text {
            visible: root.localError !== ""
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: root.localError
            font.family: Theme.fontSans
            font.pixelSize: 12
            color: Theme.danger
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.topMargin: 6
            spacing: 10
            Item { Layout.fillWidth: true }
            GlassButton { text: "取消"; onClicked: root.close() }
            GlassButton {
                id: submitBtn
                text: "立即连接"
                variant: "primary"
                onClicked: {
                    // Accept pasted "user@host:port" / "user@[v6]:port" in the host field.
                    let hostText = hostField.text.trim()
                    let userText = userField.text
                    let portText = portField.text
                    const at = hostText.lastIndexOf("@")
                    if (at > 0) {
                        userText = hostText.slice(0, at)
                        hostText = hostText.slice(at + 1)
                    }
                    let m = hostText.match(/^\[(.+)\]:(\d+)$/) || hostText.match(/^([^:\[\]]+):(\d+)$/)
                    if (m) {
                        hostText = m[1]
                        portText = m[2]
                    } else {
                        m = hostText.match(/^\[(.+)\]$/)
                        if (m) hostText = m[1]
                    }
                    if (hostText === "") {
                        root.localError = "请输入主机地址"
                        hostField.forceActiveFocus()
                        return
                    }
                    const p = parseInt(portText, 10)
                    if (isNaN(p) || p < 1 || p > 65535) {
                        root.localError = "请输入 1 到 65535 之间的有效端口号"
                        return
                    }
                    root.localError = ""
                    const ok = sessionManager.quickConnect(
                        hostText,
                        p,
                        userText,
                        authMethodValue,
                        passField.text,
                        authMethodValue === "public_key" ? (keyCombo.currentValue || "") : ""
                    )
                    if (ok) {
                        root.close()
                    }
                }
            }
        }
    }

    Shortcut {
        sequences: ["Ctrl+Return", "Ctrl+Enter", "Ctrl+S"]
        enabled: root.opened
        onActivated: submitBtn.clicked()
    }
}
