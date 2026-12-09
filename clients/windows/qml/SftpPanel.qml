import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Item {
    id: root
    required property var vaultController
    required property var sftpController

    // Name prompt shared by rename / new folder.
    Dialog {
        id: nameDialog
        modal: true
        anchors.centerIn: Overlay.overlay
        width: 360
        padding: 20
        property var callback: null
        property string titleText: ""
        property string okText: "确定"
        function ask(title, initial, okLabel, cb) {
            titleText = title
            okText = okLabel
            callback = cb
            nameField.text = initial
            open()
        }
        function accept_() {
            const t = nameField.text.trim()
            if (t === "") return
            const cb = callback
            close()
            if (cb) cb(t)
        }
        onOpened: {
            nameField.forceActiveFocus()
            // Select the stem so typing replaces the name but keeps the extension.
            const dot = nameField.text.lastIndexOf(".")
            nameField.select(0, dot > 0 ? dot : nameField.text.length)
        }
        onClosed: callback = null
        Overlay.modal: Rectangle { color: Qt.rgba(0.06, 0.09, 0.14, 0.24) }
        background: GlassCard { fillColor: Theme.surfaceGlassStrong; radius: Theme.radiusLg; showShadow: true }
        contentItem: ColumnLayout {
            spacing: 12
            Text {
                text: nameDialog.titleText
                font.family: Theme.fontSans
                font.pixelSize: 15
                font.weight: Font.Bold
                color: Theme.textPrimary
            }
            GlassTextField {
                id: nameField
                Layout.fillWidth: true
                placeholderText: "名称"
                font.family: Theme.fontMono
                onAccepted: nameDialog.accept_()
            }
            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                GlassButton { text: "取消"; onClicked: nameDialog.close() }
                GlassButton {
                    text: nameDialog.okText
                    variant: "primary"
                    enabled: nameField.text.trim() !== ""
                    onClicked: nameDialog.accept_()
                }
            }
        }
    }

    ConfirmDialog { id: sftpConfirm }

    // Empty disconnected state
    ColumnLayout {
        anchors.centerIn: parent
        width: 440
        spacing: 16
        visible: !sftpController.connected

        Image {
            source: "qrc:/qt/qml/Krysh/assets/sftp_empty_art.png"
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: 150
            Layout.preferredHeight: 112
            fillMode: Image.PreserveAspectFit
            opacity: 0.85
        }

        Text {
            Layout.alignment: Qt.AlignHCenter
            text: "双栏 SFTP 文件管理器"
            font.family: Theme.fontSans
            font.pixelSize: 18
            font.weight: Font.Bold
            color: Theme.textPrimary
        }

        Text {
            Layout.alignment: Qt.AlignHCenter
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            text: "选择已保存主机开始安全文件传输：支持文件夹递归传输、多选与拖拽（可直接从资源管理器拖入）、传输队列与取消。"
            font.family: Theme.fontSans
            font.pixelSize: 13
            color: Theme.textSecondary
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 10
            GlassComboBox {
                id: hostPicker
                Layout.fillWidth: true
                model: vaultController.hosts
                textRole: "label"
                valueRole: "id"
                placeholderText: "请先在左侧添加 SSH 主机"
            }
            GlassButton {
                text: sftpController.busy ? "连接中..." : "连接 SFTP"
                variant: "primary"
                enabled: !sftpController.busy && vaultController.hosts.length > 0
                onClicked: {
                    if (hostPicker.currentValue) {
                        sftpController.connectHost(hostPicker.currentValue)
                    }
                }
            }
        }
    }

    // Connected dual-pane file browser
    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 12
        spacing: 10
        visible: sftpController.connected

        RowLayout {
            Layout.fillWidth: true
            spacing: 10

            Text {
                text: "SFTP · " + sftpController.currentHostLabel
                font.family: Theme.fontSans
                font.pixelSize: 14
                font.weight: Font.Bold
                color: Theme.textPrimary
            }

            Rectangle {
                implicitWidth: stText.implicitWidth + 14
                height: 24
                radius: 12
                color: Theme.accentSoft
                Text {
                    id: stText
                    anchors.centerIn: parent
                    text: sftpController.statusText
                    font.family: Theme.fontSans
                    font.pixelSize: 11
                    color: Theme.textPrimary
                }
            }

            Item { Layout.fillWidth: true }

            GlassButton {
                text: "断开 SFTP"
                variant: "danger"
                implicitHeight: 30
                fontSize: 12
                onClicked: sftpController.disconnect()
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 12

            SftpFilePane {
                Layout.fillWidth: true
                Layout.fillHeight: true
                sftpController: root.sftpController
                remote: false
                dragGhost: sftpDragGhost
                confirmDialog: sftpConfirm
                inputDialog: nameDialog
            }

            SftpFilePane {
                Layout.fillWidth: true
                Layout.fillHeight: true
                sftpController: root.sftpController
                remote: true
                dragGhost: sftpDragGhost
                confirmDialog: sftpConfirm
                inputDialog: nameDialog
            }
        }

        // Transfer queue bar
        RowLayout {
            Layout.fillWidth: true
            visible: sftpController.transferring || sftpController.transferText !== ""
            spacing: 10
            Text {
                Layout.maximumWidth: parent.width * 0.55
                elide: Text.ElideMiddle
                text: sftpController.transferText
                font.family: Theme.fontSans
                font.pixelSize: 12
                color: Theme.textSecondary
            }
            ProgressBar {
                id: transferBar
                Layout.fillWidth: true
                from: 0.0
                to: 1.0
                value: sftpController.transferProgress
                background: Rectangle {
                    implicitHeight: 6
                    radius: 3
                    color: Theme.surfaceHover
                }
                contentItem: Item {
                    implicitHeight: 6
                    Rectangle {
                        width: transferBar.visualPosition * parent.width
                        height: parent.height
                        radius: 3
                        color: Theme.accent
                        Behavior on width { NumberAnimation { duration: 120 } }
                    }
                }
            }
            Text {
                visible: sftpController.transferring && sftpController.queuedTransfers > 1
                text: "剩余 " + sftpController.queuedTransfers + " 个"
                font.family: Theme.fontSans
                font.pixelSize: 11
                color: Theme.textMuted
            }
            GlassButton {
                visible: sftpController.transferring
                text: "取消"
                variant: "ghost"
                implicitHeight: 26
                fontSize: 11
                tooltip: "取消所有排队与进行中的传输"
                onClicked: sftpController.cancelTransfers()
            }
        }
    }

    // Floating label that follows the mouse while dragging rows between panes.
    Item {
        id: sftpDragGhost
        property var items: []
        property bool fromRemote: false
        width: 1
        height: 1
        z: 1000
        visible: Drag.active
        Drag.keys: ["krysh-sftp"]
        Drag.hotSpot.x: 0
        Drag.hotSpot.y: 0
        Rectangle {
            x: 14
            y: 10
            width: ghostText.implicitWidth + 18
            height: 26
            radius: 13
            color: Theme.accent
            opacity: 0.92
            Text {
                id: ghostText
                anchors.centerIn: parent
                text: (sftpDragGhost.fromRemote ? "下载 " : "上传 ")
                      + (sftpDragGhost.items.length === 1 ? sftpDragGhost.items[0].name : sftpDragGhost.items.length + " 个项目")
                font.family: Theme.fontSans
                font.pixelSize: 11
                color: "#FFFFFF"
            }
        }
    }
}
