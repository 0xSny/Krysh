import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Dialog {
    id: root
    required property var vaultController
    required property var sessionManager
    required property var cloudSyncController
    modal: true
    anchors.centerIn: Overlay.overlay
    width: 520
    padding: 24

    signal requestOpenCloudSync()
    signal requestExportBundle()
    signal requestImportBundle()
    signal requestImportSsh()
    signal requestImportSshFrom()

    Overlay.modal: Rectangle {
        color: Qt.rgba(0.06, 0.09, 0.14, 0.24)
    }

    onOpened: {
        const idx = themeCombo.indexOfValue(sessionManager.themeId)
        if (idx >= 0) {
            themeCombo.currentIndex = idx
        }
    }

    background: GlassCard {
        fillColor: Theme.surfaceGlassStrong
        radius: Theme.radiusLg
        showShadow: true
    }

    contentItem: ColumnLayout {
        spacing: 14

        RowLayout {
            Layout.fillWidth: true
            Text {
                text: "软件设置"
                font.family: Theme.fontSans
                font.pixelSize: 18
                font.weight: Font.Bold
                color: Theme.textPrimary
            }
            Item { Layout.fillWidth: true }
            GlassButton {
                text: "关闭"
                variant: "ghost"
                implicitWidth: 56
                implicitHeight: 28
                onClicked: root.close()
            }
        }

        // Section 1: Terminal & Appearance
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: termCol.implicitHeight + 20
            radius: Theme.radiusMd
            color: Qt.rgba(1.0, 1.0, 1.0, 0.55)
            border.width: 1
            border.color: Theme.borderSubtle

            ColumnLayout {
                id: termCol
                anchors.fill: parent
                anchors.margins: 10
                spacing: 8

                Text {
                    text: "终端与外观"
                    font.family: Theme.fontSans
                    font.pixelSize: 13
                    font.weight: Font.DemiBold
                    color: Theme.textPrimary
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 10
                    Text {
                        text: "终端配色主题"
                        font.family: Theme.fontSans
                        font.pixelSize: 12
                        color: Theme.textSecondary
                    }
                    Item { Layout.fillWidth: true }
                    GlassComboBox {
                        id: themeCombo
                        implicitWidth: 150
                        implicitHeight: 30
                        model: [
                            { text: "素雅浅灰", id: "liquid_glass_light" },
                            { text: "珍珠白", id: "frost_pearl" },
                            { text: "Tokyo Night", id: "tokyo_night" },
                            { text: "Dracula", id: "dracula_glass" }
                        ]
                        textRole: "text"
                        valueRole: "id"
                        onActivated: sessionManager.themeId = currentValue
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    Text {
                        text: "默认终端字号"
                        font.family: Theme.fontSans
                        font.pixelSize: 12
                        color: Theme.textSecondary
                    }
                    Item { Layout.fillWidth: true }
                    GlassButton {
                        text: "A-"
                        implicitWidth: 34
                        implicitHeight: 28
                        onClicked: sessionManager.fontSize = sessionManager.fontSize - 1
                    }
                    Text {
                        text: sessionManager.fontSize + " pt"
                        font.family: Theme.fontMono
                        font.pixelSize: 12
                        color: Theme.textPrimary
                        horizontalAlignment: Text.AlignHCenter
                        Layout.preferredWidth: 46
                    }
                    GlassButton {
                        text: "A+"
                        implicitWidth: 34
                        implicitHeight: 28
                        onClicked: sessionManager.fontSize = sessionManager.fontSize + 1
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    Text {
                        text: "断线自动重连"
                        font.family: Theme.fontSans
                        font.pixelSize: 12
                        color: Theme.textSecondary
                    }
                    Text {
                        Layout.fillWidth: true
                        elide: Text.ElideRight
                        text: "网络中断后按 2/4/8/15/30 秒退避重试"
                        font.family: Theme.fontSans
                        font.pixelSize: 11
                        color: Theme.textMuted
                    }
                    Switch {
                        id: autoReconnectSwitch
                        checked: sessionManager.autoReconnect
                        onToggled: sessionManager.autoReconnect = checked
                        padding: 0
                        indicator: Rectangle {
                            implicitWidth: 36
                            implicitHeight: 20
                            radius: 10
                            color: autoReconnectSwitch.checked ? Theme.accent : Theme.surfaceHover
                            border.width: 1
                            border.color: autoReconnectSwitch.checked ? Theme.accent : Theme.borderGlass
                            Behavior on color { ColorAnimation { duration: 120 } }
                            Rectangle {
                                width: 16
                                height: 16
                                radius: 8
                                y: 2
                                x: autoReconnectSwitch.checked ? parent.width - width - 2 : 2
                                color: "#FFFFFF"
                                Behavior on x { NumberAnimation { duration: 120; easing.type: Easing.OutCubic } }
                            }
                        }
                        contentItem: Item {}
                    }
                }
            }
        }

        // Section 2: Cloud Sync
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: syncCol.implicitHeight + 20
            radius: Theme.radiusMd
            color: Qt.rgba(1.0, 1.0, 1.0, 0.55)
            border.width: 1
            border.color: Theme.borderSubtle

            RowLayout {
                id: syncCol
                anchors.fill: parent
                anchors.margins: 10
                spacing: 10

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 2
                    Text {
                        text: "端到端加密云同步"
                        font.family: Theme.fontSans
                        font.pixelSize: 13
                        font.weight: Font.DemiBold
                        color: Theme.textPrimary
                    }
                    Text {
                        text: cloudSyncController.loggedIn
                              ? ("已连接：" + cloudSyncController.username + " (" + cloudSyncController.statusText + ")")
                              : "未开启云同步（可选配置自建零知识同步服务）"
                        Layout.fillWidth: true
                        elide: Text.ElideRight
                        font.family: Theme.fontSans
                        font.pixelSize: 11
                        color: cloudSyncController.loggedIn ? Theme.success : Theme.textMuted
                    }
                }

                GlassButton {
                    text: cloudSyncController.loggedIn ? "管理同步" : "配置云同步"
                    variant: "secondary"
                    implicitWidth: 94
                    implicitHeight: 30
                    onClicked: {
                        root.close()
                        root.requestOpenCloudSync()
                    }
                }
            }
        }

        // Section 3: Offline Encrypted Backup & Migration
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: backupCol.implicitHeight + 20
            radius: Theme.radiusMd
            color: Qt.rgba(1.0, 1.0, 1.0, 0.55)
            border.width: 1
            border.color: Theme.borderSubtle

            ColumnLayout {
                id: backupCol
                anchors.fill: parent
                anchors.margins: 10
                spacing: 8

                Text {
                    text: "离线加密备份与迁移"
                    font.family: Theme.fontSans
                    font.pixelSize: 13
                    font.weight: Font.DemiBold
                    color: Theme.textPrimary
                }
                Text {
                    text: "将全部主机、SSH 密钥、命令片段与脚本打包为加密文件 (.kryshvault)，用于本地备份或迁移到其他设备。"
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    font.family: Theme.fontSans
                    font.pixelSize: 11
                    color: Theme.textSecondary
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    GlassButton {
                        text: "导出加密备份包"
                        Layout.fillWidth: true
                        implicitHeight: 30
                        onClicked: {
                            root.close()
                            root.requestExportBundle()
                        }
                    }
                    GlassButton {
                        text: "导入备份包"
                        Layout.fillWidth: true
                        implicitHeight: 30
                        onClicked: {
                            root.close()
                            root.requestImportBundle()
                        }
                    }
                }
            }
        }

        // Section: import an existing OpenSSH setup
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: importCol.implicitHeight + 20
            radius: Theme.radiusMd
            color: Qt.rgba(1.0, 1.0, 1.0, 0.55)
            border.width: 1
            border.color: Theme.borderSubtle

            ColumnLayout {
                id: importCol
                anchors.fill: parent
                anchors.margins: 10
                spacing: 8

                Text {
                    text: "导入现有 SSH 配置"
                    font.family: Theme.fontSans
                    font.pixelSize: 13
                    font.weight: Font.DemiBold
                    color: Theme.textPrimary
                }
                Text {
                    text: "读取 ~/.ssh 下的 config（主机、端口、用户、ProxyJump）、私钥和 known_hosts，已存在的条目会自动跳过。"
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    font.family: Theme.fontSans
                    font.pixelSize: 11
                    color: Theme.textSecondary
                }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8
                    GlassButton {
                        text: "从 ~/.ssh 导入"
                        Layout.fillWidth: true
                        implicitHeight: 30
                        onClicked: {
                            root.close()
                            root.requestImportSsh()
                        }
                    }
                    GlassButton {
                        text: "选择其他目录…"
                        Layout.fillWidth: true
                        implicitHeight: 30
                        onClicked: {
                            root.close()
                            root.requestImportSshFrom()
                        }
                    }
                }
            }
        }

        // Section 4: Security & Vault Lock
        Rectangle {
            Layout.fillWidth: true
            implicitHeight: secCol.implicitHeight + 20
            radius: Theme.radiusMd
            color: Qt.rgba(1.0, 1.0, 1.0, 0.55)
            border.width: 1
            border.color: Theme.borderSubtle

            ColumnLayout {
                id: secCol
                anchors.fill: parent
                anchors.margins: 10
                spacing: 8

                Text {
                    text: "安全与加密库"
                    font.family: Theme.fontSans
                    font.pixelSize: 13
                    font.weight: Font.DemiBold
                    color: Theme.textPrimary
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8

                    GlassButton {
                        visible: vaultController.hasDpapiCredential
                        text: "清除免密自动解锁凭据"
                        variant: "secondary"
                        Layout.fillWidth: true
                        implicitHeight: 30
                        onClicked: vaultController.clearDpapiCredential()
                    }

                    GlassButton {
                        text: "锁定加密库  Ctrl+Shift+L"
                        variant: "softDanger"
                        Layout.fillWidth: true
                        implicitHeight: 30
                        onClicked: {
                            root.close()
                            vaultController.lockVault()
                        }
                    }
                }

                Text {
                    text: "Krysh v0.1.0 · Vault ID: " + (vaultController.vaultId || "-")
                    Layout.fillWidth: true
                    elide: Text.ElideRight
                    font.family: Theme.fontMono
                    font.pixelSize: 10
                    color: Theme.textMuted
                }
            }
        }
    }
}
