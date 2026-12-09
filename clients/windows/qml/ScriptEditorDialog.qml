import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtQuick.Layouts

Dialog {
    id: root
    required property var vaultController
    modal: true
    // Forms must not vanish (with their input) on a stray click outside the card.
    closePolicy: Popup.CloseOnEscape
    onOpened: labelField.forceActiveFocus()
    anchors.centerIn: Overlay.overlay
    width: 620
    padding: 24

    Overlay.modal: Rectangle {
        color: Qt.rgba(0.06, 0.09, 0.14, 0.24)
    }

    property string editingId: ""
    readonly property var interpreterModel: [
        { text: "Bash (/bin/bash)", id: "/bin/bash" },
        { text: "POSIX sh (/bin/sh)", id: "/bin/sh" },
        { text: "Python 3 (/usr/bin/env python3)", id: "/usr/bin/env python3" },
        { text: "PowerShell", id: "powershell" },
        { text: "自动 (Shebang)", id: "auto" }
    ]

    function selectInterpreter(idVal) {
        for (let i = 0; i < interpreterModel.length; ++i) {
            if (interpreterModel[i].id === idVal) {
                interpreterCombo.currentIndex = i
                return
            }
        }
        interpreterCombo.currentIndex = 0
    }

    function openForNew() {
        editingId = ""
        labelField.text = ""
        catField.text = "General"
        descField.text = ""
        contentArea.text = "#!/usr/bin/env bash\nset -euo pipefail\n\n"
        selectInterpreter("/bin/bash")
        open()
    }

    function openForEdit(scriptObj) {
        editingId = scriptObj.id || ""
        labelField.text = scriptObj.label || ""
        catField.text = scriptObj.category || "General"
        descField.text = scriptObj.description || ""
        contentArea.text = scriptObj.content || ""
        selectInterpreter(scriptObj.interpreter || "/bin/bash")
        open()
    }

    FileDialog {
        id: importFileDialog
        title: "从本地导入脚本文件"
        nameFilters: ["Scripts (*.sh *.bash *.py *.ps1 *.txt)", "All Files (*)"]
        onAccepted: {
            const txt = vaultController.readTextFileUtf8(selectedFile)
            if (txt !== "") {
                contentArea.text = txt
                if (labelField.text.trim() === "") {
                    const p = selectedFile.toString()
                    const slash = Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\"))
                    if (slash >= 0) {
                        labelField.text = p.slice(slash + 1)
                    }
                }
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
                text: editingId === "" ? "新增脚本 (Script)" : "编辑脚本"
                font.family: Theme.fontSans
                font.pixelSize: 17
                font.weight: Font.Bold
                color: Theme.textPrimary
            }
            Item { Layout.fillWidth: true }
            GlassButton {
                text: "从文件导入..."
                onClicked: importFileDialog.open()
            }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            GlassTextField {
                id: labelField
                Layout.fillWidth: true
                placeholderText: "脚本名称（例如：系统资源巡检）"
                font.family: Theme.fontSans
            }
            GlassTextField {
                id: catField
                Layout.preferredWidth: 140
                placeholderText: "分类（General）"
                font.family: Theme.fontSans
            }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            GlassComboBox {
                id: interpreterCombo
                Layout.preferredWidth: 230
                model: root.interpreterModel
                textRole: "text"
                valueRole: "id"
            }
            GlassTextField {
                id: descField
                Layout.fillWidth: true
                placeholderText: "简短说明（可选）"
                font.family: Theme.fontSans
            }
        }

        ScrollView {
            Layout.fillWidth: true
            Layout.preferredHeight: 260
            TextArea {
                id: contentArea
                padding: 10
                placeholderText: "输入多行脚本内容..."
                placeholderTextColor: Theme.textMuted
                color: Theme.textPrimary
                selectionColor: Theme.accentSoft
                selectedTextColor: Theme.textPrimary
                font.family: Theme.fontMono
                font.pixelSize: 12
                wrapMode: TextArea.NoWrap
                background: Rectangle {
                    radius: Theme.radiusSm
                    color: "#FFFFFF"
                    border.width: contentArea.activeFocus ? 1.5 : 1
                    border.color: contentArea.activeFocus ? Theme.borderFocus : Theme.borderSubtle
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
                text: "保存脚本"
                variant: "primary"
                onClicked: {
                    if (vaultController.saveScript({
                        id: editingId,
                        label: labelField.text,
                        category: catField.text,
                        interpreter: interpreterCombo.currentValue || "/bin/bash",
                        description: descField.text,
                        content: contentArea.text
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
