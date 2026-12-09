import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Item {
    id: root
    required property var vaultController
    required property var portForwardController
    signal requestNewRule()
    signal requestEditRule(var pfObj)
    signal requestDeleteRule(var pfObj)

    function hostLabelById(hid) {
        const list = vaultController.hosts
        for (let i = 0; i < list.length; ++i) {
            if (list[i].id === hid) return list[i].label
        }
        return "未指定主机"
    }

    // Empty state with crisp vector liquid-glass tunnel artwork
    ColumnLayout {
        anchors.centerIn: parent
        width: 460
        spacing: 16
        visible: vaultController.portForwards.length === 0

        // Minimalist neutral wireframe topology illustration
        GlassCard {
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: 240
            Layout.preferredHeight: 100
            fillColor: Theme.surfaceGlassStrong

            RowLayout {
                anchors.centerIn: parent
                spacing: 14

                Rectangle {
                    width: 44; height: 44; radius: 8
                    color: Theme.surfaceGlassSubtle
                    border.width: 1; border.color: Theme.borderSubtle
                    Text { anchors.centerIn: parent; text: "LOCAL"; font.family: Theme.fontMono; font.pixelSize: 10; font.weight: Font.DemiBold; color: Theme.textSecondary }
                }

                Rectangle {
                    width: 68; height: 1
                    color: Theme.borderFocus
                }

                Rectangle {
                    width: 44; height: 44; radius: 8
                    color: Theme.surfaceGlassSubtle
                    border.width: 1; border.color: Theme.borderSubtle
                    Text { anchors.centerIn: parent; text: "VPS"; font.family: Theme.fontMono; font.pixelSize: 10; font.weight: Font.DemiBold; color: Theme.textPrimary }
                }
            }
        }

        Text {
            Layout.alignment: Qt.AlignHCenter
            text: "SSH 加密端口转发与 SOCKS5 隧道"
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
            text: "支持 Local (-L) 内网数据库/管理后台映射与 Dynamic SOCKS5 (-D) 加密代理，并自动复用多级跳板机链路。"
            font.family: Theme.fontSans
            font.pixelSize: 13
            color: Theme.textSecondary
        }

        GlassButton {
            Layout.alignment: Qt.AlignHCenter
            text: "+ 新建端口转发规则"
            variant: "primary"
            onClicked: root.requestNewRule()
        }
    }

    // Tunnel rules list
    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 16
        spacing: 12
        visible: vaultController.portForwards.length > 0

        RowLayout {
            Layout.fillWidth: true
            Text {
                text: "端口转发隧道"
                font.family: Theme.fontSans
                font.pixelSize: 16
                font.weight: Font.Bold
                color: Theme.textPrimary
            }
            Item { Layout.fillWidth: true }
            GlassButton {
                text: "+ 新建隧道"
                variant: "primary"
                implicitHeight: 32
                onClicked: root.requestNewRule()
            }
        }

        ListView {
            id: pfList
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            spacing: 10
            model: vaultController.portForwards

            delegate: GlassCard {
                required property var modelData
                readonly property var rt: portForwardController.runtimeStates[modelData.id] || null
                readonly property bool isRunning: rt ? !!rt.running : false
                readonly property bool isStarting: rt ? !!rt.starting : false

                width: pfList.width
                height: 80
                fillColor: Theme.surfaceGlassStrong
                borderColor: Theme.borderGlass
                showShadow: false

                RowLayout {
                    anchors.fill: parent
                    anchors.margins: 14
                    spacing: 12

                    Rectangle {
                        width: 10
                        height: 10
                        radius: 5
                        color: isRunning ? Theme.success : (isStarting ? Theme.warning : Theme.textMuted)
                    }

                    ColumnLayout {
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        spacing: 4

                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 8
                            Text {
                                Layout.fillWidth: true
                                elide: Text.ElideRight
                                text: modelData.label
                                font.family: Theme.fontSans
                                font.pixelSize: 14
                                font.weight: Font.Bold
                                color: Theme.textPrimary
                            }
                            Rectangle {
                                implicitWidth: dirTag.implicitWidth + 12
                                height: 20
                                radius: 10
                                color: Theme.accentSoft
                                Text {
                                    id: dirTag
                                    anchors.centerIn: parent
                                    text: modelData.direction === "dynamic" ? "SOCKS5 -D" : "LOCAL -L"
                                    font.family: Theme.fontMono
                                    font.pixelSize: 10
                                    font.weight: Font.DemiBold
                                    color: Theme.accent
                                }
                            }
                        }

                        Text {
                            Layout.fillWidth: true
                            elide: Text.ElideRight
                            text: {
                                const bindStr = modelData.bindAddress + ":" + modelData.bindPort
                                const hostStr = root.hostLabelById(modelData.hostId)
                                if (modelData.direction === "dynamic") {
                                    return bindStr + "  ──▶  [" + hostStr + "]  ──▶  动态代理"
                                }
                                return bindStr + "  ──▶  [" + hostStr + "]  ──▶  " + modelData.targetHost + ":" + modelData.targetPort
                            }
                            font.family: Theme.fontMono
                            font.pixelSize: 12
                            color: Theme.textSecondary
                        }
                    }

                    // Live traffic badge
                    Rectangle {
                        visible: isRunning
                        implicitWidth: statTxt.implicitWidth + 16
                        height: 26
                        radius: 13
                        color: Qt.rgba(0.06, 0.72, 0.50, 0.12)
                        Text {
                            id: statTxt
                            anchors.centerIn: parent
                            text: rt ? ("连接 " + rt.connections + " · ↑" + rt.tx + " ↓" + rt.rx) : ""
                            font.family: Theme.fontMono
                            font.pixelSize: 11
                            color: Theme.textPrimary
                        }
                    }

                    GlassButton {
                        text: isRunning ? "停止" : (isStarting ? "取消" : "启动")
                        variant: (isRunning || isStarting) ? "softDanger" : "primary"
                        enabled: true
                        implicitWidth: 68
                        implicitHeight: 30
                        onClicked: {
                            if (isRunning || isStarting) {
                                portForwardController.stopForward(modelData.id)
                            } else {
                                portForwardController.startForward(modelData.id)
                            }
                        }
                    }

                    GlassButton {
                        text: "编辑"
                        variant: "ghost"
                        enabled: !isRunning && !isStarting
                        implicitWidth: 42
                        implicitHeight: 30
                        fontSize: 11
                        onClicked: root.requestEditRule(modelData)
                    }

                    GlassButton {
                        text: "删除"
                        variant: "ghost"
                        enabled: !isRunning && !isStarting
                        implicitWidth: 42
                        implicitHeight: 30
                        fontSize: 11
                        onClicked: root.requestDeleteRule(modelData)
                    }
                }
            }
        }
    }
}
