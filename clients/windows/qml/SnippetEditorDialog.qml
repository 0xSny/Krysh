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
    width: 460
    padding: 24

    Overlay.modal: Rectangle {
        color: Qt.rgba(0.06, 0.09, 0.14, 0.24)
    }

    property string editingId: ""

    function openForNew() {
        editingId = ""
        labelField.text = ""
        catField.text = "General"
        cmdArea.text = ""
        open()
    }

    function openForEdit(snipObj) {
        editingId = snipObj.id || ""
        labelField.text = snipObj.label || ""
        catField.text = snipObj.category || "General"
        cmdArea.text = snipObj.command || ""
        open()
    }

    background: GlassCard {
        fillColor: Theme.surfaceGlassStrong
        radius: Theme.radiusLg
        showShadow: true
    }

    contentItem: ColumnLayout {
        spacing: 12

        Text {
            text: editingId === "" ? "新增命令片段 (Snippet)" : "编辑命令片段"
            font.family: Theme.fontSans
            font.pixelSize: 17
            font.weight: Font.Bold
            color: Theme.textPrimary
        }

        GlassTextField {
            id: labelField
            Layout.fillWidth: true
            placeholderText: "名称（例如：查看 Docker 容器状态）"
            font.family: Theme.fontSans
        }

        GlassTextField {
            id: catField
            Layout.fillWidth: true
            placeholderText: "分类（例如：Docker / System / Nginx）"
            font.family: Theme.fontSans
        }

        ScrollView {
            Layout.fillWidth: true
            Layout.preferredHeight: 130
            TextArea {
                id: cmdArea
                padding: 10
                placeholderText: "输入要下发到终端的命令内容..."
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
                    border.width: cmdArea.activeFocus ? 1.5 : 1
                    border.color: cmdArea.activeFocus ? Theme.borderFocus : Theme.borderSubtle
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 10
            Item { Layout.fillWidth: true }
            GlassButton { text: "取消"; onClicked: root.close() }
            GlassButton {
                id: submitBtn
                text: "保存片段"
                variant: "primary"
                onClicked: {
                    if (vaultController.saveSnippet({
                        id: editingId,
                        label: labelField.text,
                        category: catField.text,
                        command: cmdArea.text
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
