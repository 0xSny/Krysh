import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtQuick.Layouts

Dialog {
    id: root
    required property var vaultController
    required property var remoteOpsController
    modal: true
    // Forms must not vanish (with their input) on a stray click outside the card.
    closePolicy: Popup.CloseOnEscape
    onOpened: labelField.forceActiveFocus()
    anchors.centerIn: Overlay.overlay
    width: 560
    padding: 24

    Overlay.modal: Rectangle {
        color: Qt.rgba(0.06, 0.09, 0.14, 0.24)
    }

    property string editingId: ""
    property string dialogMode: "generate" // "generate" | "import" | "edit"
    property string keyTypeValue: "ed25519"
    property string derivedPubKey: ""
    property string derivedFingerprint: ""
    property string initialPubKey: ""
    property bool hadPassphrase: false
    property bool clearPassphraseChecked: false
    property bool copiedToast: false
    property string localError: ""

    function openForNew() {
        editingId = ""
        dialogMode = "generate"
        labelField.text = ""
        keyTypeValue = "ed25519"
        pemArea.text = ""
        pubArea.text = ""
        initialPubKey = ""
        passField.text = ""
        hadPassphrase = false
        clearPassphraseChecked = false
        derivedPubKey = ""
        derivedFingerprint = ""
        copiedToast = false
        localError = ""
        open()
    }

    function openForEdit(keyObj) {
        editingId = keyObj.id || ""
        dialogMode = "edit"
        labelField.text = keyObj.label || ""
        keyTypeValue = keyObj.keyType || "ed25519"
        pemArea.text = ""
        pubArea.text = keyObj.publicKeyOpenssh || ""
        passField.text = ""
        hadPassphrase = !!keyObj.hasPassphrase
        clearPassphraseChecked = false
        copiedToast = false
        localError = ""
        const preview = remoteOpsController.previewSshKeyPublic(editingId)
        if (preview.ok) {
            derivedPubKey = preview.publicKey || ""
            derivedFingerprint = preview.fingerprint || ""
            if (pubArea.text === "") {
                pubArea.text = derivedPubKey
            }
        } else {
            derivedPubKey = keyObj.publicKeyOpenssh || ""
            derivedFingerprint = keyObj.fingerprint || ""
        }
        initialPubKey = pubArea.text
        open()
    }

    function performGenerate() {
        localError = ""
        copiedToast = false
        const res = vaultController.generateSshKeypair(
            keyTypeValue, passField.text, labelField.text.trim())
        if (!res.ok) {
            localError = res.error || "生成 SSH 密钥失败"
            return false
        }
        pemArea.text = res.privateKeyPem || ""
        pubArea.text = res.publicKeyOpenssh || ""
        derivedPubKey = res.publicKeyOpenssh || ""
        derivedFingerprint = res.fingerprint || ""
        return true
    }

    TextEdit {
        id: clipboardHelper
        visible: false
    }

    FileDialog {
        id: fileDialog
        title: "选择 OpenSSH / PEM 私钥文件"
        onAccepted: {
            const content = vaultController.readKeyFileUtf8(selectedFile)
            if (content !== "") {
                pemArea.text = content
            }
        }
    }

    background: GlassCard {
        fillColor: Theme.surfaceGlassStrong
        radius: Theme.radiusLg
        showShadow: true
    }

    contentItem: ColumnLayout {
        spacing: 10

        RowLayout {
            Layout.fillWidth: true
            Text {
                text: editingId !== ""
                      ? "编辑 / 查看 SSH 密钥"
                      : (dialogMode === "generate" ? "生成新 SSH 密钥" : "导入 SSH 私钥")
                font.family: Theme.fontSans
                font.pixelSize: 17
                font.weight: Font.Bold
                color: Theme.textPrimary
            }
            Item { Layout.fillWidth: true }
            GlassButton {
                visible: dialogMode !== "generate"
                text: "从文件导入..."
                onClicked: fileDialog.open()
            }
        }

        // Mode switcher in new-key mode
        RowLayout {
            visible: editingId === ""
            Layout.fillWidth: true
            spacing: 8
            GlassButton {
                text: "生成新密钥"
                variant: "tab"
                active: dialogMode === "generate"
                Layout.fillWidth: true
                onClicked: {
                    dialogMode = "generate"
                    localError = ""
                }
            }
            GlassButton {
                text: "导入已有私钥"
                variant: "tab"
                active: dialogMode === "import"
                Layout.fillWidth: true
                onClicked: {
                    dialogMode = "import"
                    localError = ""
                }
            }
        }

        GlassTextField {
            id: labelField
            Layout.fillWidth: true
            placeholderText: "密钥名称（例如：My VPS Ed25519）"
            font.family: Theme.fontSans
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            Repeater {
                model: [
                    { id: "ed25519", label: "ED25519 (推荐)" },
                    { id: "ecdsa", label: "ECDSA" },
                    { id: "rsa", label: "RSA 2048" }
                ]
                delegate: GlassButton {
                    required property var modelData
                    text: modelData.label
                    variant: "tab"
                    active: keyTypeValue === modelData.id
                    Layout.fillWidth: true
                    onClicked: keyTypeValue = modelData.id
                }
            }
        }

        // Public key preview box (shown in edit mode or after generating a keypair)
        Rectangle {
            visible: derivedPubKey !== ""
            Layout.fillWidth: true
            implicitHeight: pubPreviewCol.implicitHeight + 16
            radius: Theme.radiusMd
            color: Theme.accentSoft
            border.width: 1
            border.color: Theme.borderSubtle

            ColumnLayout {
                id: pubPreviewCol
                anchors.fill: parent
                anchors.margins: 8
                spacing: 4

                RowLayout {
                    Layout.fillWidth: true
                    Text {
                        text: derivedFingerprint !== "" ? ("SHA256 指纹: " + derivedFingerprint) : "OpenSSH 公钥"
                        Layout.fillWidth: true
                        elide: Text.ElideRight
                        font.family: Theme.fontMono
                        font.pixelSize: 11
                        color: Theme.textSecondary
                    }
                    GlassButton {
                        text: copiedToast ? "已复制 ✓" : "复制公钥"
                        variant: "secondary"
                        implicitWidth: 74
                        implicitHeight: 24
                        fontSize: 11
                        onClicked: {
                            clipboardHelper.text = derivedPubKey
                            clipboardHelper.selectAll()
                            clipboardHelper.copy()
                            copiedToast = true
                        }
                    }
                }

                ScrollView {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 54
                    clip: true
                    TextArea {
                        readOnly: true
                        selectByMouse: true
                        text: derivedPubKey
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

        // Private key textarea (import / edit modes)
        ScrollView {
            visible: dialogMode !== "generate"
            Layout.fillWidth: true
            Layout.preferredHeight: 130
            TextArea {
                id: pemArea
                padding: 10
                placeholderText: editingId === ""
                                 ? "粘贴 -----BEGIN OPENSSH PRIVATE KEY----- 或 PEM 私钥内容"
                                 : "如需更换私钥请粘贴新内容；留空则保留现有加密私钥"
                placeholderTextColor: Theme.textMuted
                color: Theme.textPrimary
                selectionColor: Theme.accentSoft
                selectedTextColor: Theme.textPrimary
                font.family: Theme.fontMono
                font.pixelSize: 12
                wrapMode: TextArea.WrapAnywhere
                background: Rectangle {
                    radius: Theme.radiusSm
                    color: "#FFFFFF"
                    border.width: pemArea.activeFocus ? 1.5 : 1
                    border.color: pemArea.activeFocus ? Theme.borderFocus : Theme.borderSubtle
                }
            }
        }

        GlassTextField {
            id: pubArea
            visible: dialogMode !== "generate"
            Layout.fillWidth: true
            placeholderText: "OpenSSH 公钥 (.pub，可选，留空将自动从私钥派生)"
            font.family: Theme.fontMono
            font.pixelSize: 11
        }

        GlassTextField {
            id: passField
            Layout.fillWidth: true
            enabled: !clearPassphraseChecked
            echoMode: TextInput.Password
            placeholderText: editingId === ""
                             ? "私钥口令 Passphrase（可选，无口令可留空）"
                             : "私钥口令（留空则保留原口令）"
            font.family: Theme.fontSans
        }

        RowLayout {
            visible: dialogMode === "generate"
            Layout.fillWidth: true
            spacing: 8
            GlassButton {
                text: derivedPubKey === "" ? "预览生成密钥对" : "重新生成密钥对"
                variant: "secondary"
                Layout.fillWidth: true
                onClicked: performGenerate()
            }
        }

        RowLayout {
            visible: editingId !== "" && hadPassphrase
            Layout.fillWidth: true
            spacing: 8
            Rectangle {
                width: 16
                height: 16
                radius: 4
                color: clearPassphraseChecked ? Theme.accent : "#FFFFFF"
                border.width: 1
                border.color: clearPassphraseChecked ? Theme.accent : Theme.borderSubtle
                Text {
                    anchors.centerIn: parent
                    visible: clearPassphraseChecked
                    text: "✓"
                    font.pixelSize: 11
                    color: "#FFFFFF"
                }
                MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: clearPassphraseChecked = !clearPassphraseChecked
                }
            }
            Text {
                text: "清除现有私钥口令"
                font.family: Theme.fontSans
                font.pixelSize: 12
                color: Theme.textSecondary
                MouseArea {
                    anchors.fill: parent
                    cursorShape: Qt.PointingHandCursor
                    onClicked: clearPassphraseChecked = !clearPassphraseChecked
                }
            }
        }

        Text {
            visible: localError !== ""
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: localError
            font.family: Theme.fontSans
            font.pixelSize: 12
            color: Theme.danger
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 10
            Item { Layout.fillWidth: true }
            GlassButton { text: "取消"; onClicked: root.close() }
            GlassButton {
                text: dialogMode === "generate" ? "生成并保存到 Keychain" : "加密保存到 Keychain"
                variant: "primary"
                onClicked: {
                    localError = ""
                    if (labelField.text.trim() === "") {
                        localError = "请输入密钥名称"
                        return
                    }
                    if (dialogMode === "generate" && pemArea.text.trim() === "") {
                        if (!performGenerate()) {
                            return
                        }
                    }
                    const replacedPrivate = editingId !== "" && pemArea.text.trim() !== ""
                    const pubUnchanged = pubArea.text.trim() === initialPubKey.trim()
                    const submittedPub = (replacedPrivate && pubUnchanged) ? "" : pubArea.text
                    if (vaultController.saveSshKey({
                        id: editingId,
                        label: labelField.text,
                        keyType: keyTypeValue,
                        privateKeyPem: pemArea.text,
                        publicKeyOpenssh: submittedPub,
                        passphrase: passField.text,
                        clearPassphrase: clearPassphraseChecked
                    })) {
                        root.close()
                    }
                }
            }
        }
    }
}
