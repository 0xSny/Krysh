import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Dialog {
    id: root
    required property var vaultController
    required property var remoteOpsController
    modal: true
    closePolicy: remoteOpsController.deploying ? Popup.NoAutoClose : (Popup.CloseOnEscape | Popup.CloseOnPressOutside)
    anchors.centerIn: Overlay.overlay
    width: 560
    padding: 24

    Overlay.modal: Rectangle {
        color: Qt.rgba(0.06, 0.09, 0.14, 0.24)
    }

    property string keyId: ""
    property string keyLabel: ""
    property string keyType: ""
    property string publicKeyText: ""
    property string fingerprintText: ""
    property string previewError: ""
    property string targetMode: "saved" // "saved" | "manual"
    property string manualAuthMethod: "password" // "password" | "public_key"
    property bool switchHostToPublicKey: true
    property bool copiedToast: false
    property string localStatusText: ""
    property bool localStatusIsError: false

    function openForKey(keyObj) {
        keyId = keyObj.id || ""
        keyLabel = keyObj.label || ""
        keyType = (keyObj.keyType || "").toUpperCase()
        copiedToast = false
        localStatusText = ""
        localStatusIsError = false
        overridePassField.text = ""
        manualHostField.text = ""
        manualPortField.text = "22"
        manualUserField.text = "root"
        manualPassField.text = ""
        manualAuthMethod = "password"
        switchHostToPublicKey = true

        const preview = remoteOpsController.previewSshKeyPublic(keyId)
        if (preview.ok) {
            publicKeyText = preview.publicKey || ""
            fingerprintText = preview.fingerprint || ""
            previewError = ""
        } else {
            publicKeyText = ""
            fingerprintText = ""
            previewError = preview.error || "无法从该密钥派生 OpenSSH 公钥"
        }

        targetMode = vaultController.hosts.length > 0 ? "saved" : "manual"
        if (vaultController.hosts.length > 0) {
            hostCombo.currentIndex = 0
        }
        if (vaultController.sshKeys.length > 0) {
            authKeyCombo.currentIndex = 0
        }
        open()
    }

    Connections {
        target: remoteOpsController
        function onDeployFinished(ok, message) {
            if (!root.opened) return
            root.localStatusText = message
            root.localStatusIsError = !ok
        }
    }

    TextEdit {
        id: copyHelper
        visible: false
    }

    background: GlassCard {
        fillColor: Theme.surfaceGlassStrong
        radius: Theme.radiusLg
        showShadow: true
    }

    contentItem: ColumnLayout {
        spacing: 12

        RowLayout {
            Layout.fillWidth: true
            ColumnLayout {
                spacing: 2
                Text {
                    text: "上传 SSH 公钥到 VPS"
                    font.family: Theme.fontSans
                    font.pixelSize: 17
                    font.weight: Font.Bold
                    color: Theme.textPrimary
                }
                Text {
                    text: keyLabel + (keyType !== "" ? (" · " + keyType) : "")
                    font.family: Theme.fontSans
                    font.pixelSize: 12
                    color: Theme.textSecondary
                }
            }
            Item { Layout.fillWidth: true }
            GlassButton {
                visible: publicKeyText !== ""
                text: copiedToast ? "已复制 ✓" : "复制公钥"
                variant: "secondary"
                implicitWidth: 82
                implicitHeight: 28
                fontSize: 11
                onClicked: {
                    copyHelper.text = publicKeyText
                    copyHelper.selectAll()
                    copyHelper.copy()
                    copiedToast = true
                }
            }
        }

        // Public key preview card
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: pkCol.implicitHeight + 16
            radius: Theme.radiusMd
            color: previewError !== "" ? Theme.dangerSoft : Theme.accentSoft
            border.width: 1
            border.color: previewError !== "" ? Qt.rgba(0.70, 0.23, 0.28, 0.30) : Theme.borderSubtle

            ColumnLayout {
                id: pkCol
                anchors.fill: parent
                anchors.margins: 8
                spacing: 4

                Text {
                    visible: previewError !== ""
                    text: previewError
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    font.family: Theme.fontSans
                    font.pixelSize: 12
                    color: Theme.danger
                }

                Text {
                    visible: previewError === "" && fingerprintText !== ""
                    text: "SHA256 指纹：" + fingerprintText
                    Layout.fillWidth: true
                    elide: Text.ElideRight
                    font.family: Theme.fontMono
                    font.pixelSize: 11
                    color: Theme.textSecondary
                }

                ScrollView {
                    visible: previewError === ""
                    Layout.fillWidth: true
                    Layout.preferredHeight: 58
                    clip: true
                    TextArea {
                        readOnly: true
                        selectByMouse: true
                        text: publicKeyText
                        wrapMode: TextArea.WrapAnywhere
                        font.family: Theme.fontMono
                        font.pixelSize: 11
                        color: Theme.textPrimary
                        padding: 0
                        background: null
                    }
                }
            }
        }

        // Target mode tabs
        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            GlassButton {
                text: "选择已有主机"
                variant: "tab"
                active: targetMode === "saved"
                Layout.fillWidth: true
                onClicked: targetMode = "saved"
            }
            GlassButton {
                text: "手动输入 VPS"
                variant: "tab"
                active: targetMode === "manual"
                Layout.fillWidth: true
                onClicked: targetMode = "manual"
            }
        }

        // Saved host panel
        ColumnLayout {
            visible: targetMode === "saved"
            Layout.fillWidth: true
            spacing: 8

            Text {
                visible: vaultController.hosts.length === 0
                text: "暂无已保存主机，请切换到「手动输入 VPS」"
                font.family: Theme.fontSans
                font.pixelSize: 12
                color: Theme.textMuted
            }

            GlassComboBox {
                id: hostCombo
                visible: vaultController.hosts.length > 0
                Layout.fillWidth: true
                model: vaultController.hosts
                textRole: "label"
                valueRole: "id"
            }

            GlassTextField {
                id: overridePassField
                visible: vaultController.hosts.length > 0
                Layout.fillWidth: true
                echoMode: TextInput.Password
                placeholderText: "临时登录密码（如果该主机已配置密码或可用旧私钥登录，可留空）"
                font.family: Theme.fontSans
            }

            // Custom clean checkbox
            RowLayout {
                visible: vaultController.hosts.length > 0
                Layout.fillWidth: true
                spacing: 8
                Rectangle {
                    width: 16
                    height: 16
                    radius: 4
                    color: switchHostToPublicKey ? Theme.accent : "#FFFFFF"
                    border.width: 1
                    border.color: switchHostToPublicKey ? Theme.accent : Theme.borderSubtle
                    Text {
                        anchors.centerIn: parent
                        visible: switchHostToPublicKey
                        text: "✓"
                        font.pixelSize: 11
                        color: "#FFFFFF"
                    }
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: switchHostToPublicKey = !switchHostToPublicKey
                    }
                }
                Text {
                    text: "上传成功后自动将该主机切换为公钥认证并绑定此密钥"
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    font.family: Theme.fontSans
                    font.pixelSize: 12
                    color: Theme.textSecondary
                    MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: switchHostToPublicKey = !switchHostToPublicKey
                    }
                }
            }
        }

        // Manual VPS panel
        ColumnLayout {
            visible: targetMode === "manual"
            Layout.fillWidth: true
            spacing: 8

            RowLayout {
                Layout.fillWidth: true
                spacing: 8
                GlassTextField {
                    id: manualHostField
                    Layout.fillWidth: true
                    placeholderText: "VPS IP 或域名（例如：1.2.3.4）"
                    font.family: Theme.fontMono
                }
                GlassTextField {
                    id: manualPortField
                    Layout.preferredWidth: 86
                    text: "22"
                    placeholderText: "端口"
                    validator: IntValidator { bottom: 1; top: 65535 }
                    font.family: Theme.fontMono
                }
            }

            GlassTextField {
                id: manualUserField
                Layout.fillWidth: true
                text: "root"
                placeholderText: "SSH 用户名（例如：root / ubuntu）"
                font.family: Theme.fontMono
            }

            RowLayout {
                Layout.fillWidth: true
                spacing: 8
                GlassButton {
                    text: "使用密码登录"
                    variant: "tab"
                    active: manualAuthMethod === "password"
                    Layout.fillWidth: true
                    onClicked: manualAuthMethod = "password"
                }
                GlassButton {
                    text: "使用已有私钥登录"
                    variant: "tab"
                    active: manualAuthMethod === "public_key"
                    Layout.fillWidth: true
                    onClicked: manualAuthMethod = "public_key"
                }
            }

            GlassTextField {
                id: manualPassField
                visible: manualAuthMethod === "password"
                Layout.fillWidth: true
                echoMode: TextInput.Password
                placeholderText: "当前 VPS SSH 密码"
                font.family: Theme.fontSans
            }

            GlassComboBox {
                id: authKeyCombo
                visible: manualAuthMethod === "public_key"
                Layout.fillWidth: true
                model: vaultController.sshKeys
                textRole: "label"
                valueRole: "id"
            }
        }

        // Status banner
        Rectangle {
            visible: remoteOpsController.deploying || localStatusText !== ""
            Layout.fillWidth: true
            implicitHeight: statusMsg.implicitHeight + 14
            radius: Theme.radiusSm
            color: remoteOpsController.deploying
                   ? Theme.accentSoft
                   : (localStatusIsError ? Theme.dangerSoft : Qt.rgba(0.18, 0.49, 0.39, 0.12))

            Text {
                id: statusMsg
                anchors.fill: parent
                anchors.margins: 7
                wrapMode: Text.WordWrap
                text: remoteOpsController.deploying
                      ? remoteOpsController.deployStatus
                      : localStatusText
                font.family: Theme.fontSans
                font.pixelSize: 12
                color: remoteOpsController.deploying
                       ? Theme.textPrimary
                       : (localStatusIsError ? Theme.danger : Theme.success)
            }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 10
            Item { Layout.fillWidth: true }
            GlassButton {
                text: remoteOpsController.deploying ? "取消上传" : "关闭"
                onClicked: {
                    if (remoteOpsController.deploying) {
                        remoteOpsController.cancelDeploy()
                    } else {
                        root.close()
                    }
                }
            }
            GlassButton {
                text: remoteOpsController.deploying ? "上传中..." : "上传公钥到 VPS"
                variant: "primary"
                enabled: !remoteOpsController.deploying && previewError === "" &&
                         (targetMode === "manual" || vaultController.hosts.length > 0)
                onClicked: {
                    localStatusText = ""
                    if (targetMode === "saved") {
                        const hid = hostCombo.currentValue || ""
                        if (!hid) {
                            localStatusText = "请选择目标主机"
                            localStatusIsError = true
                            return
                        }
                        remoteOpsController.deployKeyToHost(
                            keyId, hid, overridePassField.text, switchHostToPublicKey)
                    } else {
                        const portNum = parseInt(manualPortField.text, 10) || 22
                        const authKid = authKeyCombo.currentValue || ""
                        remoteOpsController.deployKeyDirect(
                            keyId, manualHostField.text, portNum, manualUserField.text,
                            manualAuthMethod, manualPassField.text, authKid)
                    }
                }
            }
        }
    }
}
