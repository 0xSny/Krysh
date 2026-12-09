import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Dialog {
    id: root
    required property var vaultController
    modal: true
    // Forms must not vanish (with their input) on a stray click outside the card.
    closePolicy: Popup.CloseOnEscape
    onOpened: labelField.forceActiveFocus()
    anchors.centerIn: Overlay.overlay
    width: 480
    padding: 24

    Overlay.modal: Rectangle {
        color: Qt.rgba(0.06, 0.09, 0.14, 0.24)
    }

    property string editingId: ""
    property alias labelText: labelField.text
    property alias hostnameText: hostField.text
    property int portValue: 22
    property alias usernameText: userField.text
    property string authMethodValue: "public_key"
    property string sshKeyIdValue: ""
    property string jumpHostIdValue: ""
    property alias passwordText: passField.text
    property alias notesText: notesField.text

    function rebuildJumpModel() {
        const arr = [{ label: "无跳板机（直连）", id: "" }]
        const list = vaultController.hosts
        for (let i = 0; i < list.length; ++i) {
            if (list[i].id !== editingId) {
                arr.push({ label: list[i].label + " (" + list[i].hostname + ")", id: list[i].id })
            }
        }
        jumpCombo.model = arr
        const idx = jumpCombo.indexOfValue(jumpHostIdValue)
        jumpCombo.currentIndex = idx >= 0 ? idx : 0
    }

    function openForNew() {
        editingId = ""
        labelField.text = ""
        hostField.text = ""
        portField.text = "22"
        userField.text = "root"
        authMethodValue = "public_key"
        sshKeyIdValue = vaultController.sshKeys.length > 0 ? vaultController.sshKeys[0].id : ""
        keyCombo.currentIndex = sshKeyIdValue !== "" ? keyCombo.indexOfValue(sshKeyIdValue) : -1
        jumpHostIdValue = ""
        passField.text = ""
        notesField.text = ""
        groupField.text = ""
        rebuildJumpModel()
        open()
    }

    function openForEdit(hostObj) {
        editingId = hostObj.id || ""
        labelField.text = hostObj.label || ""
        hostField.text = hostObj.hostname || ""
        portField.text = String(hostObj.port || 22)
        userField.text = hostObj.username || "root"
        authMethodValue = hostObj.authMethod || "public_key"
        sshKeyIdValue = hostObj.sshKeyId || ""
        const kIdx = sshKeyIdValue !== "" ? keyCombo.indexOfValue(sshKeyIdValue) : -1
        keyCombo.currentIndex = kIdx
        if (kIdx < 0) {
            sshKeyIdValue = ""
        }
        jumpHostIdValue = hostObj.jumpHostId || ""
        passField.text = ""
        notesField.text = hostObj.notes || ""
        groupField.text = hostObj.groupName || ""
        rebuildJumpModel()
        if (jumpCombo.currentIndex <= 0) {
            jumpHostIdValue = ""
        }
        open()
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

        spacing: 14

        Text {
            text: editingId === "" ? "新增 SSH 主机" : "编辑 SSH 主机"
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

            Text { text: "名称"; Layout.preferredWidth: 76; Layout.alignment: Qt.AlignVCenter; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            GlassTextField {
                id: labelField
                Layout.fillWidth: true
                placeholderText: "例如：东京生产节点（留空则使用主机地址）"
                font.family: Theme.fontSans
            }

            Text { text: "主机 / IP"; Layout.preferredWidth: 76; Layout.alignment: Qt.AlignVCenter; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            GlassTextField {
                id: hostField
                Layout.fillWidth: true
                placeholderText: "example.com 或 10.0.0.10"
                font.family: Theme.fontMono
            }

            Text { text: "端口"; Layout.preferredWidth: 76; Layout.alignment: Qt.AlignVCenter; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            GlassTextField {
                id: portField
                Layout.fillWidth: true
                text: "22"
                validator: IntValidator { bottom: 1; top: 65535 }
                font.family: Theme.fontMono
            }

            Text { text: "用户名"; Layout.preferredWidth: 76; Layout.alignment: Qt.AlignVCenter; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            GlassTextField {
                id: userField
                Layout.fillWidth: true
                text: "root"
                font.family: Theme.fontMono
            }

            Text { text: "认证方式"; Layout.preferredWidth: 76; Layout.alignment: Qt.AlignVCenter; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            RowLayout {
                Layout.fillWidth: true
                spacing: 8
                GlassButton {
                    text: "SSH 私钥"
                    variant: "tab"
                    active: authMethodValue === "public_key"
                    Layout.fillWidth: true
                    onClicked: {
                        authMethodValue = "public_key"
                        if (keyCombo.currentIndex < 0 && vaultController.sshKeys.length > 0) {
                            keyCombo.currentIndex = 0
                            sshKeyIdValue = keyCombo.currentValue || ""
                        }
                    }
                }
                GlassButton {
                    text: "密码"
                    variant: "tab"
                    active: authMethodValue === "password"
                    Layout.fillWidth: true
                    onClicked: authMethodValue = "password"
                }
            }

            Text {
                visible: authMethodValue === "public_key"
                Layout.preferredWidth: 76
                Layout.alignment: Qt.AlignVCenter
                text: "关联私钥"
                font.family: Theme.fontSans
                font.pixelSize: 13
                color: Theme.textSecondary
            }
            GlassComboBox {
                id: keyCombo
                visible: authMethodValue === "public_key"
                Layout.fillWidth: true
                model: vaultController.sshKeys
                textRole: "label"
                valueRole: "id"
                placeholderText: "尚未导入私钥（可在左侧密钥页添加）"
                onActivated: sshKeyIdValue = currentValue
                Component.onCompleted: {
                    if (sshKeyIdValue !== "") {
                        currentIndex = indexOfValue(sshKeyIdValue)
                    }
                }
            }

            Text {
                visible: authMethodValue === "password"
                Layout.preferredWidth: 76
                Layout.alignment: Qt.AlignVCenter
                text: "登录密码"
                font.family: Theme.fontSans
                font.pixelSize: 13
                color: Theme.textSecondary
            }
            GlassTextField {
                id: passField
                visible: authMethodValue === "password"
                Layout.fillWidth: true
                echoMode: TextInput.Password
                placeholderText: editingId !== "" ? "留空保持原密码或重新输入" : "输入 SSH 登录密码"
            }

            Text { text: "跳板机"; Layout.preferredWidth: 76; Layout.alignment: Qt.AlignVCenter; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            GlassComboBox {
                id: jumpCombo
                Layout.fillWidth: true
                textRole: "label"
                valueRole: "id"
                onActivated: jumpHostIdValue = currentValue
            }

            Text { text: "分组"; Layout.preferredWidth: 76; Layout.alignment: Qt.AlignTop; Layout.topMargin: 9; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 6
                GlassTextField {
                    id: groupField
                    Layout.fillWidth: true
                    placeholderText: "可选，例如：生产环境（不存在会自动创建）"
                    font.family: Theme.fontSans
                }
                Flow {
                    Layout.fillWidth: true
                    spacing: 6
                    visible: vaultController.groups.length > 0
                    Repeater {
                        model: vaultController.groups
                        delegate: Rectangle {
                            required property var modelData
                            readonly property bool chosen: groupField.text.trim().toLowerCase() === (modelData.name || "").toLowerCase()
                            width: chipText.implicitWidth + 16
                            height: 22
                            radius: 11
                            color: chosen ? Theme.accentSoft : (chipMouse.containsMouse ? Theme.surfaceHover : "transparent")
                            border.width: 1
                            border.color: chosen ? Theme.accent : Theme.borderSubtle
                            Text {
                                id: chipText
                                anchors.centerIn: parent
                                text: modelData.name
                                font.family: Theme.fontSans
                                font.pixelSize: 11
                                color: chosen ? Theme.accent : Theme.textSecondary
                            }
                            MouseArea {
                                id: chipMouse
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onClicked: groupField.text = parent.chosen ? "" : modelData.name
                            }
                        }
                    }
                }
            }

            Text { text: "备注"; Layout.preferredWidth: 76; Layout.alignment: Qt.AlignVCenter; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            GlassTextField {
                id: notesField
                Layout.fillWidth: true
                placeholderText: "可选备注"
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.topMargin: 6
            spacing: 10
            Item { Layout.fillWidth: true }
            GlassButton {
                text: "取消"
                onClicked: root.close()
            }
            GlassButton {
                id: submitBtn
                text: "保存主机"
                variant: "primary"
                onClicked: {
                    const selectedKeyId = authMethodValue === "public_key"
                        ? (keyCombo.currentIndex >= 0 ? (keyCombo.currentValue || "") : "")
                        : ""
                    const selectedJumpId = jumpCombo.currentIndex >= 0 ? (jumpCombo.currentValue || "") : ""
                    const ok = vaultController.saveHost({
                        id: editingId,
                        label: labelField.text,
                        hostname: hostField.text,
                        port: parseInt(portField.text || "22", 10),
                        username: userField.text,
                        authMethod: authMethodValue,
                        sshKeyId: selectedKeyId,
                        jumpHostId: selectedJumpId,
                        password: passField.text,
                        notes: notesField.text,
                        groupName: groupField.text
                    })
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
