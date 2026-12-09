import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Item {
    id: root
    required property var vaultController
    required property var sftpController

    // New remote folder prompt dialog
    Dialog {
        id: mkdirDialog
        modal: true
        anchors.centerIn: Overlay.overlay
        width: 340
        padding: 20
        Overlay.modal: Rectangle {
            color: Qt.rgba(0.06, 0.09, 0.14, 0.24)
        }
        background: GlassCard { fillColor: Theme.surfaceGlassStrong; radius: Theme.radiusLg; showShadow: true }
        contentItem: ColumnLayout {
            spacing: 12
            Text {
                text: "新建远程目录"
                font.family: Theme.fontSans
                font.pixelSize: 15
                font.weight: Font.Bold
                color: Theme.textPrimary
            }
            GlassTextField {
                id: newDirField
                Layout.fillWidth: true
                placeholderText: "目录名称"
                font.family: Theme.fontMono
            }
            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                GlassButton { text: "取消"; onClicked: mkdirDialog.close() }
                GlassButton {
                    text: "创建"
                    variant: "primary"
                    onClicked: {
                        sftpController.makeRemoteDir(newDirField.text)
                        newDirField.text = ""
                        mkdirDialog.close()
                    }
                }
            }
        }
    }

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
            text: "选择已保存主机开启安全文件传输，支持 64KB 分块并发进度、目录管理与一键上传下载。"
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

        // Top SFTP toolbar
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

        // Dual panes
        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 12

            // Left Pane: Local File System
            GlassCard {
                Layout.fillWidth: true
                Layout.fillHeight: true
                fillColor: Theme.surfaceGlass
                showShadow: false

                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 10
                    spacing: 8

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 6
                        Text { text: "本地"; font.family: Theme.fontSans; font.pixelSize: 12; font.weight: Font.Bold; color: Theme.textPrimary }
                        GlassButton { text: "↑"; variant: "ghost"; implicitWidth: 28; implicitHeight: 28; onClicked: sftpController.localGoUp() }
                        GlassTextField {
                            id: localPathBox
                            Layout.fillWidth: true
                            implicitHeight: 30
                            font.family: Theme.fontMono
                            font.pixelSize: 11
                            Component.onCompleted: text = sftpController.localPath
                            onAccepted: sftpController.setLocalPath(text)
                            Connections {
                                target: sftpController
                                function onLocalChanged() { localPathBox.text = sftpController.localPath }
                            }
                        }
                        GlassButton { text: "↻"; variant: "ghost"; implicitWidth: 28; implicitHeight: 28; onClicked: sftpController.refreshLocal() }
                    }

                    ListView {
                        id: localList
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        spacing: 4
                        model: sftpController.localEntries
                        delegate: Rectangle {
                            required property var modelData
                            width: localList.width
                            height: 36
                            radius: 6
                            color: lHover.containsMouse ? Theme.surfaceHover : Qt.rgba(1.0, 1.0, 1.0, 0.45)

                            MouseArea {
                                id: lHover
                                anchors.fill: parent
                                hoverEnabled: true
                                onDoubleClicked: {
                                    if (modelData.isDir) {
                                        sftpController.setLocalPath(modelData.fullPath)
                                    }
                                }
                            }

                            RowLayout {
                                anchors.fill: parent
                                anchors.leftMargin: 8
                                anchors.rightMargin: 8
                                spacing: 8
                                Text {
                                    text: modelData.isDir ? "DIR" : "FILE"
                                    font.family: Theme.fontMono
                                    font.pixelSize: 10
                                    font.weight: Font.DemiBold
                                    color: modelData.isDir ? Theme.accent : Theme.textMuted
                                    Layout.preferredWidth: 30
                                }
                                Text {
                                    Layout.fillWidth: true
                                    elide: Text.ElideRight
                                    text: modelData.name
                                    font.family: Theme.fontSans
                                    font.pixelSize: 12
                                    color: Theme.textPrimary
                                }
                                Text {
                                    text: modelData.sizeText
                                    font.family: Theme.fontMono
                                    font.pixelSize: 11
                                    color: Theme.textSecondary
                                }
                                GlassButton {
                                    visible: !modelData.isDir
                                    text: "上传"
                                    variant: "ghost"
                                    implicitWidth: 46
                                    implicitHeight: 24
                                    fontSize: 11
                                    enabled: !sftpController.busy
                                    onClicked: sftpController.uploadLocalFile(modelData.fullPath, modelData.name)
                                }
                            }
                        }
                    }
                }
            }

            // Right Pane: Remote SFTP
            GlassCard {
                Layout.fillWidth: true
                Layout.fillHeight: true
                fillColor: Theme.surfaceGlass
                showShadow: false

                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 10
                    spacing: 8

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 6
                        Text { text: "远端"; font.family: Theme.fontSans; font.pixelSize: 12; font.weight: Font.Bold; color: Theme.accent }
                        GlassButton { text: "↑"; variant: "ghost"; implicitWidth: 28; implicitHeight: 28; onClicked: sftpController.remoteGoUp() }
                        GlassTextField {
                            id: remotePathBox
                            Layout.fillWidth: true
                            implicitHeight: 30
                            font.family: Theme.fontMono
                            font.pixelSize: 11
                            Component.onCompleted: text = sftpController.remotePath
                            onAccepted: sftpController.setRemotePath(text)
                            Connections {
                                target: sftpController
                                function onRemoteChanged() { remotePathBox.text = sftpController.remotePath }
                            }
                        }
                        GlassButton { text: "+目录"; variant: "ghost"; implicitWidth: 52; implicitHeight: 28; fontSize: 11; onClicked: mkdirDialog.open() }
                        GlassButton { text: "↻"; variant: "ghost"; implicitWidth: 28; implicitHeight: 28; onClicked: sftpController.refreshRemote() }
                    }

                    ListView {
                        id: remoteList
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        spacing: 4
                        model: sftpController.remoteEntries
                        delegate: Rectangle {
                            required property var modelData
                            width: remoteList.width
                            height: 36
                            radius: 6
                            color: rHover.containsMouse ? Theme.surfaceHover : Qt.rgba(1.0, 1.0, 1.0, 0.45)

                            MouseArea {
                                id: rHover
                                anchors.fill: parent
                                hoverEnabled: true
                                onDoubleClicked: {
                                    if (modelData.isDir) {
                                        sftpController.setRemotePath(modelData.fullPath)
                                    }
                                }
                            }

                            RowLayout {
                                anchors.fill: parent
                                anchors.leftMargin: 8
                                anchors.rightMargin: 8
                                spacing: 8
                                Text {
                                    text: modelData.isDir ? "DIR" : "FILE"
                                    font.family: Theme.fontMono
                                    font.pixelSize: 10
                                    font.weight: Font.DemiBold
                                    color: modelData.isDir ? Theme.accent : Theme.textMuted
                                    Layout.preferredWidth: 30
                                }
                                Text {
                                    Layout.fillWidth: true
                                    elide: Text.ElideRight
                                    text: modelData.name
                                    font.family: Theme.fontSans
                                    font.pixelSize: 12
                                    color: Theme.textPrimary
                                }
                                Text {
                                    text: modelData.sizeText
                                    font.family: Theme.fontMono
                                    font.pixelSize: 11
                                    color: Theme.textSecondary
                                }
                                GlassButton {
                                    visible: !modelData.isDir
                                    text: "下载"
                                    variant: "ghost"
                                    implicitWidth: 46
                                    implicitHeight: 24
                                    fontSize: 11
                                    enabled: !sftpController.busy
                                    onClicked: sftpController.downloadRemoteFile(modelData.fullPath, modelData.name)
                                }
                                GlassButton {
                                    text: "删除"
                                    variant: "ghost"
                                    implicitWidth: 42
                                    implicitHeight: 24
                                    fontSize: 11
                                    enabled: !sftpController.busy
                                    onClicked: {
                                        deleteConfirmDialog.targetPath = modelData.fullPath
                                        deleteConfirmDialog.targetName = modelData.name
                                        deleteConfirmDialog.targetIsDir = modelData.isDir
                                        deleteConfirmDialog.open()
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Bottom transfer progress bar
        RowLayout {
            Layout.fillWidth: true
            visible: sftpController.transferText !== ""
            spacing: 10
            Text {
                text: sftpController.transferText
                font.family: Theme.fontSans
                font.pixelSize: 12
                color: Theme.textSecondary
            }
            ProgressBar {
                Layout.fillWidth: true
                from: 0.0
                to: 1.0
                value: sftpController.transferProgress
            }
        }
    }

    Dialog {
        id: deleteConfirmDialog
        modal: true
        anchors.centerIn: Overlay.overlay
        width: 380
        padding: 20
        property string targetPath: ""
        property string targetName: ""
        property bool targetIsDir: false
        background: GlassCard {
            fillColor: Theme.surfaceGlassStrong
            radius: Theme.radiusLg
            showShadow: true
        }
        contentItem: ColumnLayout {
            spacing: 12
            Text {
                text: deleteConfirmDialog.targetIsDir ? "确认删除远端目录" : "确认删除远端文件"
                font.family: Theme.fontSans
                font.pixelSize: 15
                font.weight: Font.Bold
                color: Theme.textPrimary
            }
            Text {
                Layout.fillWidth: true
                wrapMode: Text.WrapAnywhere
                text: "将永久删除：" + deleteConfirmDialog.targetName
                font.family: Theme.fontSans
                font.pixelSize: 12
                color: Theme.textSecondary
            }
            RowLayout {
                Layout.fillWidth: true
                Item { Layout.fillWidth: true }
                GlassButton { text: "取消"; onClicked: deleteConfirmDialog.close() }
                GlassButton {
                    text: "确认删除"
                    variant: "danger"
                    onClicked: {
                        sftpController.deleteRemoteEntry(deleteConfirmDialog.targetPath, deleteConfirmDialog.targetIsDir)
                        deleteConfirmDialog.close()
                    }
                }
            }
        }
    }
}
