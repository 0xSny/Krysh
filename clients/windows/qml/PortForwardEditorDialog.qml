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
    width: 500
    padding: 24

    Overlay.modal: Rectangle {
        color: Qt.rgba(0.06, 0.09, 0.14, 0.24)
    }

    property string editingId: ""
    property string directionValue: "local"
    property string selectedHostId: ""

    function openForNew() {
        editingId = ""
        directionValue = "local"
        labelField.text = ""
        bindAddrField.text = "127.0.0.1"
        bindPortField.text = "8080"
        targetHostField.text = "127.0.0.1"
        targetPortField.text = "80"
        selectedHostId = vaultController.hosts.length > 0 ? vaultController.hosts[0].id : ""
        hostCombo.currentIndex = hostCombo.indexOfValue(selectedHostId)
        open()
    }

    function openForEdit(pfObj) {
        editingId = pfObj.id || ""
        directionValue = pfObj.direction || "local"
        labelField.text = pfObj.label || ""
        bindAddrField.text = pfObj.bindAddress || "127.0.0.1"
        bindPortField.text = String(pfObj.bindPort || 8080)
        targetHostField.text = pfObj.targetHost || "127.0.0.1"
        targetPortField.text = String(pfObj.targetPort || 80)
        selectedHostId = pfObj.hostId || ""
        const hIdx = hostCombo.indexOfValue(selectedHostId)
        hostCombo.currentIndex = hIdx
        if (hIdx < 0) {
            selectedHostId = ""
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

        spacing: 12

        Text {
            text: editingId === "" ? "新建端口转发隧道" : "编辑端口转发隧道"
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

            Text { text: "规则名称"; Layout.preferredWidth: 86; Layout.alignment: Qt.AlignVCenter; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            GlassTextField {
                id: labelField
                Layout.fillWidth: true
                placeholderText: "例如：生产环境 Redis 隧道"
                font.family: Theme.fontSans
            }

            Text { text: "隧道类型"; Layout.preferredWidth: 86; Layout.alignment: Qt.AlignVCenter; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            RowLayout {
                Layout.fillWidth: true
                spacing: 8
                GlassButton {
                    text: "Local (-L)"
                    variant: "tab"
                    active: directionValue === "local"
                    Layout.fillWidth: true
                    onClicked: directionValue = "local"
                }
                GlassButton {
                    text: "SOCKS5 (-D)"
                    variant: "tab"
                    active: directionValue === "dynamic"
                    Layout.fillWidth: true
                    onClicked: directionValue = "dynamic"
                }
            }

            Text { text: "经由主机"; Layout.preferredWidth: 86; Layout.alignment: Qt.AlignVCenter; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            GlassComboBox {
                id: hostCombo
                Layout.fillWidth: true
                model: vaultController.hosts
                textRole: "label"
                valueRole: "id"
                placeholderText: "请先添加 SSH 主机"
                onActivated: selectedHostId = currentValue
            }

            Text { text: "本地监听地址"; Layout.preferredWidth: 86; Layout.alignment: Qt.AlignVCenter; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            GlassTextField {
                id: bindAddrField
                Layout.fillWidth: true
                text: "127.0.0.1"
                font.family: Theme.fontMono
            }

            Text { text: "本地监听端口"; Layout.preferredWidth: 86; Layout.alignment: Qt.AlignVCenter; font.family: Theme.fontSans; font.pixelSize: 13; color: Theme.textSecondary }
            GlassTextField {
                id: bindPortField
                Layout.fillWidth: true
                text: "8080"
                font.family: Theme.fontMono
                validator: IntValidator { bottom: 1; top: 65535 }
            }

            Text {
                visible: directionValue === "local"
                Layout.preferredWidth: 86
                Layout.alignment: Qt.AlignVCenter
                text: "远端目标地址"
                font.family: Theme.fontSans
                font.pixelSize: 13
                color: Theme.textSecondary
            }
            GlassTextField {
                id: targetHostField
                visible: directionValue === "local"
                Layout.fillWidth: true
                text: "127.0.0.1"
                font.family: Theme.fontMono
            }

            Text {
                visible: directionValue === "local"
                Layout.preferredWidth: 86
                Layout.alignment: Qt.AlignVCenter
                text: "远端目标端口"
                font.family: Theme.fontSans
                font.pixelSize: 13
                color: Theme.textSecondary
            }
            GlassTextField {
                id: targetPortField
                visible: directionValue === "local"
                Layout.fillWidth: true
                text: "80"
                font.family: Theme.fontMono
                validator: IntValidator { bottom: 1; top: 65535 }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.topMargin: 6
            spacing: 10
            Item { Layout.fillWidth: true }
            GlassButton { text: "取消"; onClicked: root.close() }
            GlassButton {
                id: submitBtn
                text: "保存规则"
                variant: "primary"
                onClicked: {
                    const hid = hostCombo.currentIndex >= 0 ? (hostCombo.currentValue || "") : ""
                    if (vaultController.savePortForward({
                        id: editingId,
                        label: labelField.text,
                        direction: directionValue,
                        hostId: hid,
                        bindAddress: bindAddrField.text,
                        bindPort: parseInt(bindPortField.text || "8080"),
                        targetHost: targetHostField.text,
                        targetPort: parseInt(targetPortField.text || "80")
                    })) {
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
