import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Dialog {
    id: root
    required property var vaultController
    required property var sessionManager
    required property var remoteOpsController
    modal: true
    closePolicy: remoteOpsController.scriptRunning ? Popup.NoAutoClose : (Popup.CloseOnEscape | Popup.CloseOnPressOutside)
    anchors.centerIn: Overlay.overlay
    width: 780
    height: 560
    padding: 22

    Overlay.modal: Rectangle {
        color: Qt.rgba(0.06, 0.09, 0.14, 0.24)
    }

    property string scriptId: ""
    property string scriptLabel: ""
    property string scriptInterpreter: "/bin/bash"
    property string scriptContent: ""
    property var selectedHostMap: ({})
    property string activeLogHostId: ""
    property string activeLogText: ""

    function interpreterDisplay(interp) {
        if (interp === "/bin/sh") return "POSIX sh"
        if (interp === "/usr/bin/env python3" || interp === "python3") return "Python 3"
        if (interp === "powershell") return "PowerShell"
        if (interp === "auto") return "Auto (Shebang)"
        return "Bash"
    }

    function selectAllHosts(select) {
        const next = {}
        if (select) {
            const list = vaultController.hosts
            for (let i = 0; i < list.length; ++i) {
                next[list[i].id] = true
            }
        }
        selectedHostMap = next
    }

    function toggleHost(hid) {
        const next = Object.assign({}, selectedHostMap)
        if (next[hid]) {
            delete next[hid]
        } else {
            next[hid] = true
        }
        selectedHostMap = next
        activeLogHostId = hid
        refreshActiveOutput()
    }

    function selectedHostIds() {
        const ids = []
        const list = vaultController.hosts
        for (let i = 0; i < list.length; ++i) {
            if (selectedHostMap[list[i].id]) {
                ids.push(list[i].id)
            }
        }
        return ids
    }

    function resultForHost(hid) {
        const res = remoteOpsController.scriptResults
        for (let i = 0; i < res.length; ++i) {
            if (res[i].hostId === hid) return res[i]
        }
        return null
    }

    function refreshActiveOutput() {
        if (activeLogHostId === "") {
            activeLogText = ""
            return
        }
        activeLogText = remoteOpsController.scriptResultOutput(activeLogHostId)
        Qt.callLater(function() {
            logScroll.ScrollBar.vertical.position = Math.max(0, 1.0 - logScroll.ScrollBar.vertical.size)
        })
    }

    function openForScript(scriptObj) {
        scriptId = scriptObj.id || ""
        scriptLabel = scriptObj.label || ""
        scriptInterpreter = scriptObj.interpreter || "/bin/bash"
        scriptContent = scriptObj.content || ""
        remoteOpsController.clearScriptResults()
        selectAllHosts(vaultController.hosts.length === 1)
        activeLogHostId = vaultController.hosts.length > 0 ? vaultController.hosts[0].id : ""
        activeLogText = ""
        open()
    }

    Connections {
        target: remoteOpsController
        function onScriptOutputUpdated(hid) {
            if (hid === root.activeLogHostId) {
                root.refreshActiveOutput()
            }
        }
        function onScriptResultsChanged() {
            root.refreshActiveOutput()
        }
    }

    TextEdit {
        id: logCopyHelper
        visible: false
    }

    background: GlassCard {
        fillColor: Theme.surfaceGlassStrong
        radius: Theme.radiusLg
        showShadow: true
    }

    contentItem: ColumnLayout {
        spacing: 12

        // Header
        RowLayout {
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
                Layout.fillWidth: true
                spacing: 2
                Text {
                    text: "运行脚本：" + scriptLabel
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                    font.family: Theme.fontSans
                    font.pixelSize: 17
                    font.weight: Font.Bold
                    color: Theme.textPrimary
                }
                Text {
                    text: "解释器：" + interpreterDisplay(scriptInterpreter)
                    font.family: Theme.fontSans
                    font.pixelSize: 12
                    color: Theme.textSecondary
                }
            }

            GlassButton {
                text: "发送到当前终端"
                variant: "secondary"
                enabled: !remoteOpsController.scriptRunning && sessionManager.activeTab !== null
                onClicked: {
                    if (sessionManager.sendScriptToActiveTab(scriptContent)) {
                        root.close()
                    }
                }
            }
        }

        // Split body: Left hosts, Right console output
        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 10

            // Host checklist
            Rectangle {
                Layout.preferredWidth: 235
                Layout.fillHeight: true
                radius: Theme.radiusMd
                color: Qt.rgba(1.0, 1.0, 1.0, 0.55)
                border.width: 1
                border.color: Theme.borderSubtle

                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 8
                    spacing: 6

                    RowLayout {
                        Layout.fillWidth: true
                        Text {
                            text: "目标主机"
                            font.family: Theme.fontSans
                            font.pixelSize: 12
                            font.weight: Font.DemiBold
                            color: Theme.textPrimary
                        }
                        Item { Layout.fillWidth: true }
                        GlassButton {
                            text: "全选"
                            variant: "ghost"
                            implicitWidth: 38
                            implicitHeight: 22
                            fontSize: 11
                            enabled: !remoteOpsController.scriptRunning
                            onClicked: selectAllHosts(true)
                        }
                        GlassButton {
                            text: "清空"
                            variant: "ghost"
                            implicitWidth: 38
                            implicitHeight: 22
                            fontSize: 11
                            enabled: !remoteOpsController.scriptRunning
                            onClicked: selectAllHosts(false)
                        }
                    }

                    ListView {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        clip: true
                        spacing: 4
                        model: vaultController.hosts

                        delegate: Rectangle {
                            required property var modelData
                            readonly property bool isChecked: !!selectedHostMap[modelData.id]
                            readonly property bool isViewing: activeLogHostId === modelData.id
                            readonly property var hostRes: resultForHost(modelData.id)

                            width: ListView.view.width
                            height: 44
                            radius: Theme.radiusSm
                            color: isViewing ? Theme.surfaceSelected : (rowHover.containsMouse ? Theme.surfaceHover : "transparent")
                            border.width: isViewing ? 1 : 0
                            border.color: Theme.borderGlass

                            RowLayout {
                                anchors.fill: parent
                                anchors.leftMargin: 8
                                anchors.rightMargin: 8
                                spacing: 8

                                Rectangle {
                                    width: 16
                                    height: 16
                                    radius: 4
                                    color: isChecked ? Theme.accent : "#FFFFFF"
                                    border.width: 1
                                    border.color: isChecked ? Theme.accent : Theme.borderSubtle
                                    Text {
                                        anchors.centerIn: parent
                                        visible: isChecked
                                        text: "✓"
                                        font.pixelSize: 11
                                        color: "#FFFFFF"
                                    }
                                    MouseArea {
                                        anchors.fill: parent
                                        enabled: !remoteOpsController.scriptRunning
                                        cursorShape: Qt.PointingHandCursor
                                        onClicked: toggleHost(modelData.id)
                                    }
                                }

                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 1
                                    Text {
                                        text: modelData.label
                                        elide: Text.ElideRight
                                        Layout.fillWidth: true
                                        font.family: Theme.fontSans
                                        font.pixelSize: 12
                                        font.weight: Font.Medium
                                        color: Theme.textPrimary
                                    }
                                    Text {
                                        text: modelData.username + "@" + modelData.hostname
                                        elide: Text.ElideRight
                                        Layout.fillWidth: true
                                        font.family: Theme.fontMono
                                        font.pixelSize: 10
                                        color: Theme.textMuted
                                    }
                                }

                                Rectangle {
                                    visible: hostRes !== null
                                    width: 8
                                    height: 8
                                    radius: 4
                                    color: {
                                        if (!hostRes) return "transparent"
                                        if (hostRes.status === "success") return Theme.success
                                        if (hostRes.status === "failed") return Theme.danger
                                        if (hostRes.status === "running") return Theme.accent
                                        return Theme.warning
                                    }
                                }
                            }

                            MouseArea {
                                id: rowHover
                                anchors.fill: parent
                                anchors.leftMargin: 28
                                hoverEnabled: true
                                onClicked: {
                                    activeLogHostId = modelData.id
                                    refreshActiveOutput()
                                }
                            }
                        }
                    }
                }
            }

            // Right console output
            Rectangle {
                Layout.fillWidth: true
                Layout.fillHeight: true
                radius: Theme.radiusMd
                color: "#FFFFFF"
                border.width: 1
                border.color: Theme.borderSubtle

                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 10
                    spacing: 6

                    RowLayout {
                        Layout.fillWidth: true
                        readonly property var curRes: resultForHost(activeLogHostId)
                        Text {
                            text: {
                                if (!parent.curRes) return "输出日志"
                                const st = parent.curRes.status
                                const code = parent.curRes.exitCode
                                const ms = parent.curRes.durationMs
                                if (st === "running") return "执行中..."
                                if (st === "pending") return "等待执行..."
                                if (st === "success") return "完成 (退出码 0 · " + ms + " ms)"
                                if (st === "failed") return "失败 (退出码 " + code + " · " + ms + " ms)"
                                return "已取消"
                            }
                            font.family: Theme.fontSans
                            font.pixelSize: 12
                            font.weight: Font.DemiBold
                            color: {
                                if (!parent.curRes) return Theme.textSecondary
                                if (parent.curRes.status === "success") return Theme.success
                                if (parent.curRes.status === "failed") return Theme.danger
                                return Theme.textPrimary
                            }
                        }
                        Item { Layout.fillWidth: true }
                        GlassButton {
                            text: "复制输出"
                            variant: "ghost"
                            implicitWidth: 68
                            implicitHeight: 24
                            fontSize: 11
                            enabled: activeLogText !== ""
                            onClicked: {
                                logCopyHelper.text = activeLogText
                                logCopyHelper.selectAll()
                                logCopyHelper.copy()
                            }
                        }
                    }

                    ScrollView {
                        id: logScroll
                        Layout.fillWidth: true
                        Layout.fillHeight: true

                        TextArea {
                            readOnly: true
                            selectByMouse: true
                            text: activeLogText !== "" ? activeLogText : "选择左侧主机并点击「在选中主机执行」查看实时输出。"
                            font.family: Theme.fontMono
                            font.pixelSize: 12
                            color: activeLogText !== "" ? Theme.textPrimary : Theme.textMuted
                            wrapMode: TextArea.WrapAnywhere
                            padding: 6
                            background: Rectangle {
                                radius: Theme.radiusSm
                                color: "#F8FAFC"
                            }
                        }
                    }
                }
            }
        }

        // Bottom actions
        RowLayout {
            Layout.fillWidth: true
            spacing: 10
            Item { Layout.fillWidth: true }
            GlassButton {
                text: "关闭"
                enabled: !remoteOpsController.scriptRunning
                onClicked: root.close()
            }
            GlassButton {
                visible: remoteOpsController.scriptRunning
                text: "停止执行"
                variant: "danger"
                onClicked: remoteOpsController.cancelScriptRun()
            }
            GlassButton {
                visible: !remoteOpsController.scriptRunning
                text: "在选中主机执行"
                variant: "primary"
                enabled: selectedHostIds().length > 0
                onClicked: {
                    const ids = selectedHostIds()
                    if (ids.length > 0 && !selectedHostMap[activeLogHostId]) {
                        activeLogHostId = ids[0]
                    }
                    remoteOpsController.runScriptOnHosts(scriptId, ids)
                }
            }
        }
    }
}
