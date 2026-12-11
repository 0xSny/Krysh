import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtQuick.Layouts
import Krysh 1.0

ApplicationWindow {
    id: mainWindow
    width: 1280
    height: 820
    minimumWidth: 960
    minimumHeight: 620
    visible: true
    color: "transparent"
    flags: Qt.Window | Qt.FramelessWindowHint
    title: "Krysh"

    property string sidebarSection: "hosts" // "hosts" | "keys" | "snippets" | "scripts" | "known_hosts"
    property string workspaceMode: "terminal" // "terminal" | "sftp" | "tunnel"
    property string searchQuery: ""
    property bool sidebarVisible: true
    // True while the list panel slides; terminals hold their PTY size until it settles.
    readonly property bool sidebarAnimating: sidebarSlideAnim.running

    readonly property var appVault: vaultController
    readonly property var appSession: sessionManager
    readonly property var appSftp: sftpController
    readonly property var appPortForward: portForwardController
    readonly property var appCloudSync: cloudSyncController
    readonly property var appRemoteOps: remoteOpsController
    // Flat, search-filtered items of the current section (drives the count badge / empty hint).
    readonly property var sidebarSource: {
        let src = vaultController.knownHosts
        if (sidebarSection === "hosts") src = vaultController.hosts
        else if (sidebarSection === "keys") src = vaultController.sshKeys
        else if (sidebarSection === "snippets") src = vaultController.snippets
        else if (sidebarSection === "scripts") src = vaultController.scripts

        if (searchQuery === "") return src
        const q = searchQuery
        const out = []
        for (let i = 0; i < src.length; ++i) {
            const item = src[i]
            const hay = (
                (item.label || "") + " " +
                (item.hostname || "") + " " +
                (item.hostPattern || "") + " " +
                (item.command || "") + " " +
                (item.content || "") + " " +
                (item.interpreter || "") + " " +
                (item.category || "") + " " +
                (item.groupName || "") + " " +
                (item.username || "")
            ).toLowerCase()
            if (hay.indexOf(q) !== -1) {
                out.push(item)
            }
        }
        return out
    }
    // What the list actually shows: hosts get 置顶 / 最近连接 / group sections, others stay flat.
    readonly property var filteredSidebarModel: sidebarSection === "hosts" ? buildHostRows(sidebarSource) : sidebarSource
    property var collapsedSections: ({})

    function toggleSection(key) {
        const next = Object.assign({}, collapsedSections)
        next[key] = !next[key]
        collapsedSections = next
    }

    function buildHostRows(src) {
        const byLabel = function(a, b) { return (a.label || "").localeCompare(b.label || "", "zh") }
        if (searchQuery !== "") {
            // Searching: flat list, best candidates first so Enter connects to the likely target.
            const flat = src.slice()
            flat.sort(function(a, b) {
                return (Number(!!b.pinned) - Number(!!a.pinned)) || ((b.lastUsedMs || 0) - (a.lastUsedMs || 0)) || byLabel(a, b)
            })
            return flat
        }
        const pinned = src.filter(function(h) { return h.pinned }).sort(byLabel)
        const rest = src.filter(function(h) { return !h.pinned })
        // Recents only pay off once the list is long enough to scroll.
        const recent = src.length >= 6
            ? rest.filter(function(h) { return (h.lastUsedMs || 0) > 0 })
                  .sort(function(a, b) { return b.lastUsedMs - a.lastUsedMs }).slice(0, 5)
            : []
        const groups = {}
        const order = []
        const ungrouped = []
        for (let i = 0; i < rest.length; ++i) {
            const h = rest[i]
            if (h.groupId) {
                if (!groups[h.groupId]) {
                    groups[h.groupId] = { name: h.groupName || "", hosts: [] }
                    order.push(h.groupId)
                }
                groups[h.groupId].hosts.push(h)
            } else {
                ungrouped.push(h)
            }
        }
        ungrouped.sort(byLabel)
        if (pinned.length === 0 && recent.length === 0 && order.length === 0) {
            return ungrouped
        }
        order.sort(function(a, b) { return groups[a].name.localeCompare(groups[b].name, "zh") })
        const rows = []
        const pushSection = function(key, title, list) {
            if (list.length === 0) return
            rows.push({ isHeader: true, key: key, title: title, count: list.length })
            if (!collapsedSections[key]) {
                for (let j = 0; j < list.length; ++j) rows.push(list[j])
            }
        }
        pushSection("pinned", "置顶", pinned)
        pushSection("recent", "最近连接", recent)
        for (let k = 0; k < order.length; ++k) {
            pushSection("g:" + order[k], groups[order[k]].name, groups[order[k]].hosts.sort(byLabel))
        }
        pushSection("ungrouped", order.length > 0 ? "未分组" : "全部主机", ungrouped)
        return rows
    }

    function copyText(text) {
        clipboardHelper.text = text
        clipboardHelper.selectAll()
        clipboardHelper.copy()
        clipboardHelper.text = ""
    }

    TextEdit {
        id: clipboardHelper
        visible: false
    }

    // Right-click menu for sidebar items.
    GlassMenu {
        id: itemMenu
        property var item: null
        property string section: ""
        function openFor(obj, sec) {
            item = obj
            section = sec
            popup()
        }
        GlassMenuItem {
            text: "连接"
            visible: itemMenu.section === "hosts"
            onTriggered: mainWindow.runPrimaryAction(itemMenu.item)
        }
        GlassMenuItem {
            text: "在 SFTP 中打开"
            visible: itemMenu.section === "hosts"
            onTriggered: { workspaceMode = "sftp"; sftpController.connectHost(itemMenu.item.id) }
        }
        GlassMenuItem {
            text: itemMenu.item && itemMenu.item.pinned ? "取消置顶" : "置顶"
            visible: itemMenu.section === "hosts"
            onTriggered: vaultController.setHostPinned(itemMenu.item.id, !itemMenu.item.pinned)
        }
        GlassMenuItem {
            text: "复制 SSH 命令"
            visible: itemMenu.section === "hosts"
            onTriggered: {
                const h = itemMenu.item
                mainWindow.copyText("ssh " + (h.port && h.port !== 22 ? "-p " + h.port + " " : "") + h.username + "@" + h.hostname)
                toastBanner.show("已复制 SSH 命令", false)
            }
        }
        GlassMenuItem {
            text: "发送到当前终端"
            visible: itemMenu.section === "snippets"
            onTriggered: mainWindow.runPrimaryAction(itemMenu.item)
        }
        GlassMenuItem {
            text: "复制命令"
            visible: itemMenu.section === "snippets"
            onTriggered: { mainWindow.copyText(itemMenu.item.command || ""); toastBanner.show("已复制命令", false) }
        }
        GlassMenuItem {
            text: "运行…"
            visible: itemMenu.section === "scripts"
            onTriggered: scriptRunDialog.openForScript(itemMenu.item)
        }
        GlassMenuItem {
            text: "上传公钥到服务器…"
            visible: itemMenu.section === "keys"
            onTriggered: keyDeployDialog.openForKey(itemMenu.item)
        }
        GlassMenuItem {
            text: "复制指纹"
            visible: itemMenu.section === "known_hosts" || itemMenu.section === "keys"
            onTriggered: { mainWindow.copyText(itemMenu.item.fingerprint || ""); toastBanner.show("已复制指纹", false) }
        }
        GlassMenuItem {
            text: "编辑…"
            visible: itemMenu.section !== "known_hosts"
            onTriggered: {
                const s = itemMenu.section
                if (s === "hosts") hostEditorDialog.openForEdit(itemMenu.item)
                else if (s === "keys") keyEditorDialog.openForEdit(itemMenu.item)
                else if (s === "snippets") snippetEditorDialog.openForEdit(itemMenu.item)
                else if (s === "scripts") scriptEditorDialog.openForEdit(itemMenu.item)
            }
        }
        GlassMenuSeparator {}
        GlassMenuItem {
            text: "删除"
            danger: true
            onTriggered: mainWindow.confirmDelete(itemMenu.section, itemMenu.item)
        }
    }

    Component.onCompleted: {
        windowsBackdrop.applyToWindow(mainWindow, false)
        Theme.motionEnabled = windowsBackdrop.systemAnimationsEnabled()
    }
    // Re-read Windows' "Animation effects" switch whenever the user comes back to the window.
    onActiveChanged: if (active) Theme.motionEnabled = windowsBackdrop.systemAnimationsEnabled()

    readonly property bool workspaceReady: vaultController.unlocked && vaultController.pendingRecoveryKey === ""
    readonly property bool splitActive: sessionManager.splitMode !== "none"
    readonly property bool modalOpen: hostEditorDialog.visible || keyEditorDialog.visible || keyDeployDialog.visible ||
                                      snippetEditorDialog.visible || scriptEditorDialog.visible || scriptRunDialog.visible ||
                                      portForwardEditorDialog.visible || cloudSyncDialog.visible || settingsDialog.visible ||
                                      quickConnectDialog.visible || hostKeyVerifyDialog.visible || confirmDialog.visible ||
                                      localShellMenu.visible || itemMenu.visible

    function toggleMaximize() {
        if (mainWindow.visibility === Window.Maximized) {
            mainWindow.showNormal()
        } else {
            mainWindow.showMaximized()
        }
    }

    // Keyboard focus follows the terminal: after switching / opening / closing tabs or dialogs the
    // user can type immediately instead of having to click into the canvas first.
    function focusTerminal() {
        focusTimer.restart()
    }
    Timer {
        id: focusTimer
        interval: 30
        onTriggered: {
            if (mainWindow.modalOpen || workspaceMode !== "terminal" || !mainWindow.workspaceReady) return
            const canvas = (mainWindow.splitActive && sessionManager.focusedPane === 1) ? secondaryCanvas : terminalCanvas
            if (canvas.tab) canvas.forceActiveFocus()
        }
    }
    onWorkspaceModeChanged: if (workspaceMode === "terminal") focusTerminal()
    onModalOpenChanged: if (!modalOpen) focusTerminal()

    function currentTabIndex() {
        return (splitActive && sessionManager.focusedPane === 1) ? sessionManager.secondaryTabIndex
                                                                 : sessionManager.activeTabIndex
    }
    function selectTab(index) {
        workspaceMode = "terminal"
        if (splitActive && sessionManager.focusedPane === 1) {
            sessionManager.secondaryTabIndex = index
        } else {
            sessionManager.activeTabIndex = index
        }
        focusTerminal()
    }
    function cycleTab(step) {
        const n = sessionManager.tabs.length
        if (n === 0) return
        const cur = Math.max(0, currentTabIndex())
        selectTab(((cur + step) % n + n) % n)
    }
    function closeCurrentTab() {
        const idx = currentTabIndex()
        if (idx >= 0) sessionManager.closeTab(idx)
    }
    function openLocalShell(kind) {
        workspaceMode = "terminal"
        sessionManager.openLocalShell(kind)
    }

    function runningTunnelCount() {
        const st = portForwardController.runtimeStates
        let n = 0
        for (const k in st) {
            if (st[k] && (st[k].running || st[k].starting)) n++
        }
        return n
    }
    function requestQuit() {
        const tabs = sessionManager.tabs.length
        const tunnels = runningTunnelCount()
        if (tabs === 0 && tunnels === 0) {
            Qt.quit()
            return
        }
        const parts = []
        if (tabs > 0) parts.push(tabs + " 个终端会话")
        if (tunnels > 0) parts.push(tunnels + " 条隧道")
        confirmDialog.ask("退出 Krysh？", "当前还有 " + parts.join("、") + " 正在运行，退出后将全部断开。",
                          "退出", function() { Qt.quit() })
    }

    function confirmDelete(section, item) {
        const kinds = { hosts: "主机", keys: "SSH 密钥", snippets: "命令片段", scripts: "脚本", known_hosts: "主机指纹" }
        const name = section === "known_hosts" ? (item.hostPattern + ":" + item.port) : (item.label || "")
        let msg = "删除后会同步到你的其他设备。"
        if (section === "keys") msg = "引用此密钥的主机将无法再用它登录。" + msg
        if (section === "known_hosts") msg = "下次连接该主机时将重新要求确认指纹。"
        confirmDialog.ask("删除" + kinds[section] + "「" + name + "」？", msg, "删除", function() {
            if (section === "hosts") vaultController.deleteHost(item.id)
            else if (section === "keys") vaultController.deleteSshKey(item.id)
            else if (section === "snippets") vaultController.deleteSnippet(item.id)
            else if (section === "scripts") vaultController.deleteScript(item.id)
            else vaultController.deleteKnownHost(item.id)
        })
    }

    function runPrimaryAction(item) {
        if (sidebarSection === "hosts") {
            workspaceMode = "terminal"
            sessionManager.connectHost(item.id)
        } else if (sidebarSection === "keys") {
            keyEditorDialog.openForEdit(item)
        } else if (sidebarSection === "snippets") {
            workspaceMode = "terminal"
            if (sessionManager.sendSnippetToActiveTab(item.command, true)) focusTerminal()
        } else if (sidebarSection === "scripts") {
            scriptRunDialog.openForScript(item)
        }
    }

    // Current binding of a shortcut action, for tooltips / hints ("" when the user disabled it).
    function keyHint(actionId) {
        const seqs = keybindings.bindings[actionId]
        return seqs && seqs.length > 0 ? keybindings.labels[actionId] : ""
    }
    function keyParen(actionId) {
        const k = keyHint(actionId)
        return k !== "" ? " (" + k + ")" : ""
    }

    function focusSearch() {
        sidebarVisible = true
        searchBox.forceActiveFocus()
        searchBox.selectAll()
    }

    // ---------- Global keyboard shortcuts. Defaults are Windows Terminal-style Ctrl+Shift chords so
    // they never collide with shell / readline / tmux control keys; users rebind them in
    // 设置 → 快捷键 (KeybindingManager). Copy / paste are handled inside TerminalCanvasItem. ----------
    Shortcut {
        sequences: keybindings.bindings["app.quickConnect"]
        enabled: mainWindow.workspaceReady && !mainWindow.modalOpen
        onActivated: quickConnectDialog.openClean()
    }
    Shortcut {
        sequences: keybindings.bindings["tab.newLocal"]
        enabled: mainWindow.workspaceReady && !mainWindow.modalOpen
        onActivated: mainWindow.openLocalShell("powershell")
    }
    Shortcut {
        sequences: keybindings.bindings["tab.close"]
        enabled: mainWindow.workspaceReady && !mainWindow.modalOpen && sessionManager.tabs.length > 0
        onActivated: mainWindow.closeCurrentTab()
    }
    Shortcut {
        sequences: keybindings.bindings["tab.next"]
        enabled: mainWindow.workspaceReady && !mainWindow.modalOpen
        onActivated: mainWindow.cycleTab(1)
    }
    Shortcut {
        sequences: keybindings.bindings["tab.prev"]
        enabled: mainWindow.workspaceReady && !mainWindow.modalOpen
        onActivated: mainWindow.cycleTab(-1)
    }
    Shortcut {
        sequences: keybindings.bindings["terminal.zoomIn"]
        enabled: mainWindow.workspaceReady
        onActivated: sessionManager.fontSize = sessionManager.fontSize + 1
    }
    Shortcut {
        sequences: keybindings.bindings["terminal.zoomOut"]
        enabled: mainWindow.workspaceReady
        onActivated: sessionManager.fontSize = sessionManager.fontSize - 1
    }
    Shortcut {
        sequences: keybindings.bindings["terminal.zoomReset"]
        enabled: mainWindow.workspaceReady
        onActivated: sessionManager.fontSize = 10
    }
    Shortcut {
        sequences: keybindings.bindings["terminal.find"]
        enabled: mainWindow.workspaceReady && !mainWindow.modalOpen
        onActivated: {
            if (workspaceMode === "terminal" && sessionManager.activeTab !== null) findBar.show()
            else mainWindow.focusSearch()
        }
    }
    Shortcut {
        sequences: keybindings.bindings["app.search"]
        enabled: mainWindow.workspaceReady && !mainWindow.modalOpen
        onActivated: mainWindow.focusSearch()
    }
    Shortcut {
        sequences: keybindings.bindings["terminal.findNext"]
        enabled: mainWindow.workspaceReady && findBar.shown
        onActivated: findBar.target.searchPrevious()
    }
    Shortcut {
        sequences: keybindings.bindings["app.toggleSidebar"]
        enabled: mainWindow.workspaceReady && !mainWindow.modalOpen
        onActivated: sidebarVisible = !sidebarVisible
    }
    Shortcut {
        sequences: keybindings.bindings["app.settings"]
        enabled: mainWindow.workspaceReady && !mainWindow.modalOpen
        onActivated: settingsDialog.open()
    }
    Shortcut {
        sequences: keybindings.bindings["app.lockVault"]
        enabled: mainWindow.workspaceReady && !mainWindow.modalOpen
        onActivated: vaultController.lockVault()
    }

    Connections {
        target: sessionManager
        function onHostKeyVerificationRequested(tabId, status, host, port, algorithm, fingerprintSha256, publicKeyBase64, expectedFingerprintSha256) {
            hostKeyVerifyDialog.present(tabId, status, host, port, algorithm, fingerprintSha256, expectedFingerprintSha256, "ssh")
        }
        function onErrorOccurred(message) {
            toastBanner.show(message, true)
        }
        function onActiveTabChanged() {
            mainWindow.focusTerminal()
            tabStrip.ensureCurrentVisible()
        }
        function onSplitChanged() {
            mainWindow.focusTerminal()
        }
    }

    Connections {
        target: sftpController
        function onNotice(message) {
            toastBanner.show(message, false)
        }
        function onHostKeyVerificationNeeded(status, host, port, algorithm, fingerprintSha256, publicKeyBase64, expectedFingerprintSha256) {
            hostKeyVerifyDialog.present("", status, host, port, algorithm, fingerprintSha256, expectedFingerprintSha256, "sftp")
        }
        function onErrorOccurred(message) {
            toastBanner.show(message, true)
        }
    }

    Connections {
        target: portForwardController
        function onHostKeyVerificationNeeded(requestId, status, host, port, algorithm, fingerprintSha256, publicKeyBase64, expectedFingerprintSha256) {
            hostKeyVerifyDialog.present("", status, host, port, algorithm, fingerprintSha256, expectedFingerprintSha256, "tunnel", requestId)
        }
        function onHostKeyVerificationCancelled(requestId) {
            hostKeyVerifyDialog.dismissRequest("tunnel", requestId)
        }
        function onErrorOccurred(message) {
            toastBanner.show(message, true)
        }
    }

    Connections {
        target: remoteOpsController
        function onHostKeyVerificationNeeded(requestId, status, host, port, algorithm, fingerprintSha256, publicKeyBase64, expectedFingerprintSha256) {
            hostKeyVerifyDialog.present("", status, host, port, algorithm, fingerprintSha256, expectedFingerprintSha256, "remoteOps", requestId)
        }
        function onHostKeyVerificationCancelled(requestId) {
            hostKeyVerifyDialog.dismissRequest("remoteOps", requestId)
        }
        function onErrorOccurred(message) {
            toastBanner.show(message, true)
        }
        function onDeployFinished(ok, message) {
            toastBanner.show(message, !ok)
        }
    }

    Connections {
        target: vaultController
        function onStateChanged() {
            if (!vaultController.unlocked) {
                hostKeyVerifyDialog.clearQueue()
                sessionManager.closeAllTabs()
                sftpController.disconnect()
                portForwardController.stopAll()
                remoteOpsController.cancelAll()
                cloudSyncController.logout()
            }
        }
        function onLastErrorChanged() {
            if (vaultController.unlocked && vaultController.lastError !== "") {
                toastBanner.show(vaultController.lastError, true)
            }
        }
    }

    Connections {
        target: cloudSyncController
        function onSyncCompleted(summary) {
            toastBanner.show(summary, false)
        }
    }

    FolderDialog {
        id: sshDirDialog
        title: "选择包含 config / 私钥 / known_hosts 的目录"
        onAccepted: mainWindow.importSsh(selectedFolder.toString())
    }

    function importSsh(dir) {
        const res = vaultController.importFromSshDirectory(dir || "")
        if (!res.ok) {
            toastBanner.show(res.error || "导入失败", true)
            return
        }
        sidebarSection = "hosts"
        sidebarVisible = true
        const notes = res.notes || []
        if (notes.length > 0) {
            confirmDialog.ask(res.summary, "· " + notes.join("\n· "), "知道了", null, false)
        } else {
            toastBanner.show(res.summary, false)
        }
    }

    FileDialog {
        id: exportBundleDialog
        title: "导出零知识加密同步包 (.kryshvault)"
        fileMode: FileDialog.SaveFile
        nameFilters: ["Krysh Encrypted Vault (*.kryshvault)", "All Files (*)"]
        onAccepted: {
            const res = vaultController.exportVaultBundleToFile(selectedFile)
            if (res.ok) {
                toastBanner.show("已导出加密同步包", false)
            } else {
                toastBanner.show(res.error || "导出失败", true)
            }
        }
    }

    FileDialog {
        id: importBundleDialog
        title: "导入零知识加密同步包 (.kryshvault)"
        fileMode: FileDialog.OpenFile
        nameFilters: ["Krysh Encrypted Vault (*.kryshvault)", "All Files (*)"]
        onAccepted: {
            const res = vaultController.importVaultBundleFromFile(selectedFile)
            if (res.ok) {
                toastBanner.show("同步完成：新增 " + res.inserted + " · 更新 " + res.updated + " · 冲突 " + res.conflicts, false)
            } else {
                toastBanner.show(res.error || "导入失败", true)
            }
        }
    }

    GlassMenu {
        id: localShellMenu
        delegate: MenuItem {
            id: shellMenuItem
            implicitHeight: 32
            padding: 0
            contentItem: Text {
                leftPadding: 10
                rightPadding: 10
                text: shellMenuItem.text
                font.family: Theme.fontSans
                font.pixelSize: 12
                color: Theme.textPrimary
                verticalAlignment: Text.AlignVCenter
            }
            background: Rectangle {
                radius: Theme.radiusSm
                color: shellMenuItem.highlighted ? Theme.surfaceHover : "transparent"
                Behavior on color { ColorAnimation { duration: Theme.motionFast } }
            }
        }
        MenuItem { text: "PowerShell (本地 ConPTY)    " + mainWindow.keyHint("tab.newLocal"); onTriggered: mainWindow.openLocalShell("powershell") }
        MenuItem { text: "Command Prompt (CMD)"; onTriggered: mainWindow.openLocalShell("cmd") }
        MenuItem { text: "WSL2 Linux"; onTriggered: mainWindow.openLocalShell("wsl") }
    }

    // Outer translucent Mica-compatible window shell
    Rectangle {
        id: windowShell
        anchors.fill: parent
        radius: mainWindow.visibility === Window.Maximized ? 0 : 10
        color: Theme.windowTint
        border.width: mainWindow.visibility === Window.Maximized ? 0 : 1
        border.color: Theme.borderGlass
        clip: true

        // Top custom titlebar & integrated terminal tab bar
        Rectangle {
            id: titleBar
            anchors.top: parent.top
            anchors.left: parent.left
            anchors.right: parent.right
            height: 44
            color: Qt.rgba(1.0, 1.0, 1.0, 0.55)

            Rectangle {
                anchors.bottom: parent.bottom
                anchors.left: parent.left
                anchors.right: parent.right
                height: 1
                color: Theme.borderSubtle
            }

            // Start the native move only once the pointer actually drags: starting it on press
            // swallows the second click, which made double-click-to-maximize unreliable.
            MouseArea {
                anchors.fill: parent
                property point pressPos
                property bool armed: false
                onPressed: (mouse) => {
                    pressPos = Qt.point(mouse.x, mouse.y)
                    armed = true
                }
                onPositionChanged: (mouse) => {
                    if (armed && (Math.abs(mouse.x - pressPos.x) > 3 || Math.abs(mouse.y - pressPos.y) > 3)) {
                        armed = false
                        windowsBackdrop.startSystemMove(mainWindow)
                    }
                }
                onReleased: armed = false
                onCanceled: armed = false
                onDoubleClicked: mainWindow.toggleMaximize()
            }

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 12
                anchors.rightMargin: 8
                spacing: 8

                Image {
                    source: "qrc:/qt/qml/Krysh/assets/krysh_app_icon.png"
                    Layout.preferredWidth: 22
                    Layout.preferredHeight: 22
                    fillMode: Image.PreserveAspectFit
                }

                Text {
                    text: "Krysh"
                    font.family: Theme.fontSans
                    font.pixelSize: 13
                    font.weight: Font.DemiBold
                    color: Theme.textPrimary
                }

                Rectangle {
                    visible: vaultController.unlocked
                    width: 28
                    height: 28
                    radius: Theme.radiusSm
                    color: sidebarToggleHover.containsMouse ? Theme.surfaceHover : "transparent"

                    Rectangle {
                        anchors.centerIn: parent
                        width: 15
                        height: 12
                        radius: 2
                        color: "transparent"
                        border.width: 1.3
                        border.color: Theme.textSecondary

                        Rectangle {
                            x: sidebarVisible ? 4 : 9
                            y: 1.5
                            width: 1.3
                            height: 9
                            color: Theme.textSecondary
                        }
                    }

                    MouseArea {
                        id: sidebarToggleHover
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: sidebarVisible = !sidebarVisible
                    }
                    ToolTip.visible: sidebarToggleHover.containsMouse
                    ToolTip.text: (sidebarVisible ? "收起列表" : "展开列表") + mainWindow.keyParen("app.toggleSidebar")
                    ToolTip.delay: 500
                }

                // Segmented workspace mode switcher
                Rectangle {
                    visible: vaultController.unlocked
                    implicitWidth: modeRow.implicitWidth + 6
                    height: 30
                    radius: Theme.radiusSm
                    color: Theme.surfaceHover
                    border.width: 1
                    border.color: Theme.borderSubtle

                    Row {
                        id: modeRow
                        anchors.centerIn: parent
                        spacing: 2
                        GlassButton {
                            text: "终端"
                            variant: "tab"
                            active: workspaceMode === "terminal"
                            implicitWidth: 48
                            implicitHeight: 24
                            fontSize: 12
                            onClicked: workspaceMode = "terminal"
                        }
                        GlassButton {
                            text: "SFTP"
                            variant: "tab"
                            active: workspaceMode === "sftp"
                            implicitWidth: 48
                            implicitHeight: 24
                            fontSize: 12
                            onClicked: workspaceMode = "sftp"
                        }
                        GlassButton {
                            text: "隧道"
                            variant: "tab"
                            active: workspaceMode === "tunnel"
                            implicitWidth: 48
                            implicitHeight: 24
                            fontSize: 12
                            onClicked: workspaceMode = "tunnel"
                        }
                    }
                }

                // Multi-tab strip. Non-interactive Flickable: presses on its empty area fall through to
                // the title bar so the window can be dragged from there; the wheel scrolls overflowed tabs.
                Flickable {
                    id: tabStrip
                    visible: vaultController.unlocked
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    clip: true
                    interactive: false
                    contentWidth: tabRow.implicitWidth
                    contentHeight: height
                    boundsBehavior: Flickable.StopAtBounds
                    ScrollBar.horizontal: ScrollBar { policy: ScrollBar.AsNeeded; height: 4 }

                    function scrollTo(x) {
                        contentX = Math.max(0, Math.min(x, Math.max(0, contentWidth - width)))
                    }
                    function ensureCurrentVisible() {
                        Qt.callLater(function() {
                            const item = tabRepeater.itemAt(mainWindow.currentTabIndex())
                            if (!item) return
                            if (item.x < tabStrip.contentX) tabStrip.scrollTo(item.x - 8)
                            else if (item.x + item.width > tabStrip.contentX + tabStrip.width)
                                tabStrip.scrollTo(item.x + item.width - tabStrip.width + 8)
                        })
                    }

                    WheelHandler {
                        target: null
                        onWheel: (event) => {
                            const d = event.angleDelta.y !== 0 ? event.angleDelta.y : event.angleDelta.x
                            tabStrip.scrollTo(tabStrip.contentX - d / 2)
                        }
                    }

                    // Active-tab highlight, shared by all tabs so it can glide between them. The tab
                    // model is rebuilt on every title / status change, so it is positioned from the
                    // Row's settled layout rather than from delegates as they are created.
                    Rectangle {
                        id: tabPill
                        property bool placed: false
                        property bool awaitingLayout: false
                        visible: tabRepeater.count > 0
                        opacity: workspaceMode === "terminal" && sessionManager.activeTabIndex >= 0 ? 1.0 : 0.0
                        y: tabRow.y + tabRow.topPadding
                        height: 30
                        radius: Theme.radiusSm
                        color: Theme.surfaceGlassStrong
                        border.width: 1
                        border.color: Theme.borderGlass

                        Behavior on x {
                            enabled: tabPill.placed
                            NumberAnimation { duration: Theme.motionNormal; easing.type: Theme.easeMove }
                        }
                        Behavior on width {
                            enabled: tabPill.placed
                            NumberAnimation { duration: Theme.motionNormal; easing.type: Theme.easeMove }
                        }
                        Behavior on opacity { NumberAnimation { duration: Theme.motionFast } }

                        function sync() {
                            awaitingLayout = false
                            const item = tabRepeater.itemAt(sessionManager.activeTabIndex)
                            if (!item) return
                            x = tabRow.x + item.x
                            width = item.width
                            if (!placed) Qt.callLater(function() { tabPill.placed = true })
                        }

                        Connections {
                            target: sessionManager
                            // Delegates are recreated: wait for the Row to lay them out.
                            function onTabsChanged() { tabPill.awaitingLayout = true; tabPillFallback.restart() }
                            function onActiveTabChanged() { if (!tabPill.awaitingLayout) Qt.callLater(tabPill.sync) }
                        }
                        Timer { id: tabPillFallback; interval: 60; onTriggered: if (tabPill.awaitingLayout) tabPill.sync() }
                    }

                    Row {
                        id: tabRow
                        height: 44
                        spacing: 4
                        topPadding: 7
                        onPositioningComplete: tabPill.sync()

                        Repeater {
                            id: tabRepeater
                            model: sessionManager.tabs
                            delegate: Rectangle {
                                required property var modelData
                                readonly property bool isActive: workspaceMode === "terminal" && modelData.index === sessionManager.activeTabIndex
                                width: Math.min(190, Math.max(116, tabTitleText.implicitWidth + 50))
                                height: 30
                                radius: Theme.radiusSm
                                // The active background is tabPill, gliding underneath.
                                color: isActive ? "transparent" : Qt.rgba(1.0, 1.0, 1.0, 0.35)
                                Behavior on color { ColorAnimation { duration: Theme.motionNormal } }

                                RowLayout {
                                    anchors.fill: parent
                                    anchors.leftMargin: 9
                                    anchors.rightMargin: 6
                                    spacing: 6

                                    // Connection state: green ok, pulsing amber connecting / reconnecting,
                                    // red failed, grey ended.
                                    Rectangle {
                                        id: tabStateDot
                                        readonly property bool pulsing: modelData.busy || modelData.reconnecting
                                        Layout.preferredWidth: 8
                                        Layout.preferredHeight: 8
                                        Layout.alignment: Qt.AlignVCenter
                                        radius: 4
                                        color: modelData.connected ? Theme.success
                                             : pulsing ? Theme.warning
                                             : modelData.hasError ? Theme.danger
                                             : Theme.textMuted
                                        SequentialAnimation on opacity {
                                            running: tabStateDot.pulsing
                                            loops: Animation.Infinite
                                            NumberAnimation { to: 0.3; duration: 600; easing.type: Easing.InOutSine }
                                            NumberAnimation { to: 1.0; duration: 600; easing.type: Easing.InOutSine }
                                            onStopped: tabStateDot.opacity = 1
                                        }
                                        ToolTip.visible: tabDotHover.hovered
                                        ToolTip.delay: 400
                                        ToolTip.text: modelData.statusText
                                        HoverHandler { id: tabDotHover }
                                    }

                                    Text {
                                        id: tabTitleText
                                        Layout.fillWidth: true
                                        text: modelData.title
                                        elide: Text.ElideRight
                                        font.family: Theme.fontSans
                                        font.pixelSize: 12
                                        font.weight: (isActive || modelData.activity) ? Font.DemiBold : Font.Normal
                                        color: (isActive || modelData.activity) ? Theme.textPrimary : Theme.textSecondary
                                    }

                                    // Unseen output in a background tab.
                                    Rectangle {
                                        visible: modelData.activity
                                        Layout.preferredWidth: 6
                                        Layout.preferredHeight: 6
                                        Layout.alignment: Qt.AlignVCenter
                                        radius: 3
                                        color: Theme.accent
                                    }

                                    Rectangle {
                                        width: 16
                                        height: 16
                                        radius: 4
                                        color: closeHover.containsMouse ? Theme.surfaceHover : "transparent"
                                        Text {
                                            anchors.centerIn: parent
                                            text: "×"
                                            font.pixelSize: 12
                                            color: closeHover.containsMouse ? Theme.textPrimary : Theme.textMuted
                                        }
                                        MouseArea {
                                            id: closeHover
                                            anchors.fill: parent
                                            hoverEnabled: true
                                            onClicked: sessionManager.closeTab(modelData.index)
                                        }
                                        ToolTip.visible: closeHover.containsMouse
                                        ToolTip.text: "关闭 (" + (mainWindow.keyHint("tab.close") !== "" ? mainWindow.keyHint("tab.close") + " / " : "") + "中键)"
                                        ToolTip.delay: 600
                                    }
                                }

                                MouseArea {
                                    anchors.fill: parent
                                    anchors.rightMargin: 22
                                    acceptedButtons: Qt.LeftButton | Qt.MiddleButton
                                    onClicked: (mouse) => {
                                        if (mouse.button === Qt.MiddleButton) {
                                            sessionManager.closeTab(modelData.index)
                                        } else {
                                            mainWindow.selectTab(modelData.index)
                                        }
                                    }
                                }
                            }
                        }

                        GlassButton {
                            text: "+ SSH"
                            variant: "ghost"
                            implicitWidth: 56
                            implicitHeight: 30
                            fontSize: 12
                            tooltip: "快速连接 SSH" + mainWindow.keyParen("app.quickConnect")
                            onClicked: quickConnectDialog.openClean()
                        }

                        GlassButton {
                            text: "+ 本地 ▾"
                            variant: "ghost"
                            implicitWidth: 68
                            implicitHeight: 30
                            fontSize: 12
                            tooltip: "本地终端" + (mainWindow.keyHint("tab.newLocal") !== "" ? " (" + mainWindow.keyHint("tab.newLocal") + " 打开 PowerShell)" : "")
                            onClicked: localShellMenu.popup()
                        }
                    }
                }

                Item { visible: !vaultController.unlocked; Layout.fillWidth: true }

                // Terminal theme switcher
                GlassComboBox {
                    id: themeCombo
                    visible: vaultController.unlocked
                    implicitWidth: 118
                    implicitHeight: 28
                    model: [
                        { text: "素雅浅灰", id: "liquid_glass_light" },
                        { text: "珍珠白", id: "frost_pearl" },
                        { text: "Tokyo Night", id: "tokyo_night" },
                        { text: "Dracula", id: "dracula_glass" }
                    ]
                    textRole: "text"
                    valueRole: "id"
                    onActivated: sessionManager.themeId = currentValue
                    font.family: Theme.fontSans
                    font.pixelSize: 12
                    function syncTheme() {
                        const idx = indexOfValue(sessionManager.themeId)
                        if (idx >= 0) currentIndex = idx
                    }
                    Component.onCompleted: syncTheme()
                    Connections {
                        target: sessionManager
                        function onThemeChanged() { themeCombo.syncTheme() }
                    }
                }

                // Window buttons
                Row {
                    spacing: 2
                    GlassButton {
                        text: "─"
                        variant: "ghost"
                        implicitWidth: 32
                        implicitHeight: 28
                        onClicked: mainWindow.showMinimized()
                    }
                    GlassButton {
                        text: mainWindow.visibility === Window.Maximized ? "❐" : "□"
                        variant: "ghost"
                        implicitWidth: 32
                        implicitHeight: 28
                        onClicked: mainWindow.toggleMaximize()
                    }
                    GlassButton {
                        text: "✕"
                        variant: "ghost"
                        implicitWidth: 32
                        implicitHeight: 28
                        onClicked: mainWindow.requestQuit()
                    }
                }
            }
        }

        // Main body: Locked (or showing newly-created Recovery Key) vs Unlocked
        // Lock <-> unlock: the unlock screen fades out while growing slightly, as if stepping
        // through it, and the workspace fades in settling from a hair smaller (and back on lock).
        VaultUnlockView {
            id: unlockView
            anchors.top: titleBar.bottom
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            readonly property bool shown: !vaultController.unlocked || vaultController.pendingRecoveryKey !== ""
            visible: shown || opacity > 0
            opacity: shown ? 1.0 : 0.0
            scale: shown ? 1.0 : 1.03
            Behavior on opacity { NumberAnimation { duration: Theme.motionSlow; easing.type: Theme.easeEnter } }
            Behavior on scale { NumberAnimation { duration: Theme.motionSlow; easing.type: Theme.easeEnter } }
            vaultController: mainWindow.appVault
            cloudSyncController: mainWindow.appCloudSync
        }

        RowLayout {
            anchors.top: titleBar.bottom
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            anchors.margins: 10
            spacing: 0  // gaps are explicit so the sliding list panel can take its own with it
            readonly property bool shown: vaultController.unlocked && vaultController.pendingRecoveryKey === ""
            visible: shown || opacity > 0
            opacity: shown ? 1.0 : 0.0
            scale: shown ? 1.0 : 0.985
            Behavior on opacity { NumberAnimation { duration: Theme.motionSlow; easing.type: Theme.easeEnter } }
            Behavior on scale { NumberAnimation { duration: Theme.motionSlow; easing.type: Theme.easeEnter } }

            // Left vertical navigation rail
            GlassCard {
                Layout.preferredWidth: 68
                Layout.fillHeight: true
                fillColor: Theme.surfaceGlass

                // One shared selection highlight that glides to the active section instead of each
                // button switching its own background on and off. Sits below the buttons.
                Rectangle {
                    id: navIndicator
                    property Item target: null
                    // Glide only for a selection change; layout settling (e.g. the rail first
                    // appearing after unlock) moves it instantly.
                    property bool gliding: false
                    visible: target !== null
                    x: target ? navColumn.x + target.x : 0
                    y: target ? navColumn.y + target.y : 0
                    width: target ? target.width : 0
                    height: target ? target.height : 0
                    radius: Theme.radiusMd
                    color: Theme.surfaceGlassStrong
                    border.width: 1
                    border.color: Theme.borderGlass

                    function select(item) {
                        if (target === item) return
                        if (target !== null) { gliding = true; navGlideEnd.restart() }
                        target = item
                    }
                    Timer { id: navGlideEnd; interval: Theme.motionSlow + 60; onTriggered: navIndicator.gliding = false }
                    Behavior on y {
                        enabled: navIndicator.gliding
                        NumberAnimation { duration: Theme.motionSlow; easing.type: Theme.easeMove }
                    }

                    Rectangle {
                        width: 3
                        height: 22
                        radius: 2
                        anchors.left: parent.left
                        anchors.leftMargin: 2
                        anchors.verticalCenter: parent.verticalCenter
                        color: Theme.accent
                    }
                }

                ColumnLayout {
                    id: navColumn
                    anchors.fill: parent
                    anchors.topMargin: 10
                    anchors.bottomMargin: 10
                    anchors.leftMargin: 6
                    anchors.rightMargin: 6
                    spacing: 6

                    Repeater {
                        model: [
                            { id: "hosts", label: "主机", glyph: "\uE7F4" },
                            { id: "keys", label: "密钥", glyph: "\uE8D7" },
                            { id: "snippets", label: "片段", glyph: "\uE756" },
                            { id: "scripts", label: "脚本", glyph: "\uE943" },
                            { id: "known_hosts", label: "指纹", glyph: "\uEA18" }
                        ]
                        delegate: Rectangle {
                            id: navButton
                            required property var modelData
                            readonly property bool isActive: sidebarSection === modelData.id
                            Layout.fillWidth: true
                            height: 50
                            radius: Theme.radiusMd
                            // The active background is drawn by navIndicator; only hover tints here.
                            color: (!isActive && navHover.containsMouse) ? Theme.surfaceHover : "transparent"
                            Behavior on color { ColorAnimation { duration: Theme.motionFast } }

                            onIsActiveChanged: if (isActive) navIndicator.select(navButton)
                            Component.onCompleted: if (isActive) navIndicator.select(navButton)

                            ColumnLayout {
                                anchors.centerIn: parent
                                spacing: 3
                                Text {
                                    Layout.alignment: Qt.AlignHCenter
                                    text: modelData.glyph
                                    font.family: "Segoe MDL2 Assets"
                                    font.pixelSize: 16
                                    color: isActive ? Theme.accent : Theme.textSecondary
                                    Behavior on color { ColorAnimation { duration: Theme.motionNormal } }
                                }
                                Text {
                                    Layout.alignment: Qt.AlignHCenter
                                    text: modelData.label
                                    font.family: Theme.fontSans
                                    font.pixelSize: 11
                                    font.weight: isActive ? Font.DemiBold : Font.Normal
                                    color: isActive ? Theme.textPrimary : Theme.textSecondary
                                    Behavior on color { ColorAnimation { duration: Theme.motionNormal } }
                                }
                            }

                            MouseArea {
                                id: navHover
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onClicked: {
                                    // Re-clicking the active section collapses the list (VS Code style).
                                    if (sidebarSection === modelData.id && sidebarVisible) {
                                        sidebarVisible = false
                                        return
                                    }
                                    if (sidebarSection !== modelData.id) {
                                        searchBox.text = ""
                                        sidebarSection = modelData.id
                                    }
                                    sidebarVisible = true
                                }
                            }
                        }
                    }

                    Item { Layout.fillHeight: true }

                    // Settings button at bottom of vertical rail
                    Rectangle {
                        Layout.fillWidth: true
                        height: 50
                        radius: Theme.radiusMd
                        color: settingsHover.containsMouse ? Theme.surfaceHover : "transparent"
                        Behavior on color { ColorAnimation { duration: Theme.motionFast } }

                        Rectangle {
                            visible: cloudSyncController.loggedIn
                            width: 6
                            height: 6
                            radius: 3
                            anchors.top: parent.top
                            anchors.right: parent.right
                            anchors.topMargin: 8
                            anchors.rightMargin: 12
                            color: Theme.success
                        }

                        ColumnLayout {
                            anchors.centerIn: parent
                            spacing: 3
                            Text {
                                Layout.alignment: Qt.AlignHCenter
                                text: "\uE713"
                                font.family: "Segoe MDL2 Assets"
                                font.pixelSize: 16
                                color: Theme.textSecondary
                            }
                            Text {
                                Layout.alignment: Qt.AlignHCenter
                                text: "设置"
                                font.family: Theme.fontSans
                                font.pixelSize: 11
                                color: Theme.textSecondary
                            }
                        }

                        MouseArea {
                            id: settingsHover
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: settingsDialog.open()
                        }
                        ToolTip.visible: settingsHover.containsMouse
                        ToolTip.text: "设置" + mainWindow.keyParen("app.settings")
                        ToolTip.delay: 500
                    }
                }
            }

            // Left calm list panel. It lives in a clipping slot whose width animates, so the panel
            // slides in / out from under the rail. The slot also owns the gap before it (the row has
            // no spacing), so nothing jumps when it reaches zero width.
            Item {
                id: sidebarSlot
                property real progress: sidebarVisible ? 1.0 : 0.0
                Behavior on progress {
                    NumberAnimation { id: sidebarSlideAnim; duration: Theme.motionSlow; easing.type: Theme.easeMove }
                }
                // Visible as soon as it starts opening, so focusing the search box works at once.
                visible: sidebarVisible || progress > 0
                clip: true
                Layout.preferredWidth: 290 * progress
                Layout.fillHeight: true

                GlassCard {
                    anchors.top: parent.top
                    anchors.bottom: parent.bottom
                    anchors.right: parent.right
                    width: 280
                    opacity: Math.min(1.0, sidebarSlot.progress * 1.6)  // fade a bit ahead of the slide
                    fillColor: Theme.surfaceGlass

                    ColumnLayout {
                        anchors.fill: parent
                        anchors.margins: 12
                        spacing: 10

                        // Section header
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 6

                            Text {
                                text: {
                                    if (sidebarSection === "hosts") return "主机"
                                    if (sidebarSection === "keys") return "SSH 密钥"
                                    if (sidebarSection === "snippets") return "命令片段"
                                    if (sidebarSection === "scripts") return "脚本库"
                                    return "主机指纹"
                                }
                                font.family: Theme.fontSans
                                font.pixelSize: 14
                                font.weight: Font.DemiBold
                                color: Theme.textPrimary
                            }

                            Rectangle {
                                implicitWidth: countTxt.implicitWidth + 12
                                height: 20
                                radius: 10
                                color: Theme.surfaceHover
                                Text {
                                    id: countTxt
                                    anchors.centerIn: parent
                                    text: mainWindow.sidebarSource.length
                                    font.family: Theme.fontMono
                                    font.pixelSize: 11
                                    color: Theme.textSecondary
                                }
                            }

                            Item { Layout.fillWidth: true }
                        }

                        // Search + Add bar
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 6

                            GlassTextField {
                                id: searchBox
                                Layout.fillWidth: true
                                implicitHeight: 32
                                placeholderText: "搜索…  " + mainWindow.keyHint("app.search")
                                font.family: Theme.fontSans
                                font.pixelSize: 12
                                onTextChanged: searchQuery = text.trim().toLowerCase()
                                // Enter runs the first match (connect host / run snippet ...), Esc clears.
                                onAccepted: {
                                    const rows = mainWindow.filteredSidebarModel
                                    for (let i = 0; i < rows.length; ++i) {
                                        if (!rows[i].isHeader) {
                                            mainWindow.runPrimaryAction(rows[i])
                                            return
                                        }
                                    }
                                }
                                Keys.onEscapePressed: {
                                    if (text !== "") {
                                        text = ""
                                    } else {
                                        mainWindow.focusTerminal()
                                    }
                                }
                            }

                            GlassButton {
                                visible: sidebarSection !== "known_hosts"
                                text: "+"
                                variant: "secondary"
                                implicitWidth: 32
                                implicitHeight: 32
                                tooltip: sidebarSection === "hosts" ? "新增主机" : (sidebarSection === "keys" ? "新增 / 导入密钥"
                                         : (sidebarSection === "snippets" ? "新增命令片段" : "新增脚本"))
                                onClicked: {
                                    if (sidebarSection === "hosts") {
                                        hostEditorDialog.openForNew()
                                    } else if (sidebarSection === "keys") {
                                        keyEditorDialog.openForNew()
                                    } else if (sidebarSection === "snippets") {
                                        snippetEditorDialog.openForNew()
                                    } else if (sidebarSection === "scripts") {
                                        scriptEditorDialog.openForNew()
                                    }
                                }
                            }
                        }

                        // List area
                        ListView {
                            id: sidebarList
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            clip: true
                            spacing: 6
                            model: mainWindow.filteredSidebarModel

                            // Switching section: the new list fades in and settles up a few pixels.
                            // (Rows themselves are not animated: the model is rebuilt on every change.)
                            transform: Translate { id: sidebarListShift }
                            Connections {
                                target: mainWindow
                                function onSidebarSectionChanged() { sidebarListEnter.restart() }
                            }
                            ParallelAnimation {
                                id: sidebarListEnter
                                NumberAnimation { target: sidebarList; property: "opacity"; from: 0.0; to: 1.0; duration: Theme.motionNormal; easing.type: Theme.easeEnter }
                                NumberAnimation { target: sidebarListShift; property: "y"; from: 6; to: 0; duration: Theme.motionNormal; easing.type: Theme.easeEnter }
                            }

                            // Empty / no-match hint instead of a blank panel
                            GlassButton {
                                anchors.horizontalCenter: parent.horizontalCenter
                                anchors.top: emptyHint.bottom
                                anchors.topMargin: 12
                                visible: emptyHint.visible && searchQuery === "" && sidebarSection === "hosts"
                                text: "从 ~/.ssh 导入"
                                implicitHeight: 30
                                tooltip: "导入 ssh config 中的主机、私钥与 known_hosts"
                                onClicked: mainWindow.importSsh("")
                            }
                            Text {
                                id: emptyHint
                                anchors.centerIn: parent
                                width: parent.width - 24
                                visible: mainWindow.sidebarSource.length === 0
                                horizontalAlignment: Text.AlignHCenter
                                wrapMode: Text.WordWrap
                                lineHeight: 1.3
                                text: {
                                    if (searchQuery !== "") return "没有匹配「" + searchBox.text.trim() + "」的条目"
                                    if (sidebarSection === "hosts") return "还没有保存的主机\n点击右上角 + 添加" + (mainWindow.keyHint("app.quickConnect") !== "" ? "，或用 " + mainWindow.keyHint("app.quickConnect") + " 快速直连" : "")
                                    if (sidebarSection === "keys") return "还没有 SSH 密钥\n点击 + 生成新密钥或导入已有私钥"
                                    if (sidebarSection === "snippets") return "还没有命令片段\n把常用命令存成片段，一键发送到终端"
                                    if (sidebarSection === "scripts") return "还没有脚本\n脚本可批量在多台主机上执行"
                                    return "还没有受信任的主机指纹\n首次连接主机并确认后会出现在这里"
                                }
                                font.family: Theme.fontSans
                                font.pixelSize: 12
                                color: Theme.textMuted
                            }

                            delegate: Rectangle {
                                id: card
                                required property var modelData
                                // HoverHandler (unlike MouseArea.containsMouse) stays hovered over child buttons.
                                readonly property bool isHeader: modelData.isHeader === true
                                readonly property bool hovered: cardHoverHandler.hovered && !isHeader
                                width: sidebarList.width
                                height: isHeader ? 26 : 60
                                radius: Theme.radiusMd
                                color: isHeader ? "transparent" : (hovered ? Theme.surfaceGlassStrong : Qt.rgba(1.0, 1.0, 1.0, 0.52))
                                border.width: isHeader ? 0 : 1
                                border.color: hovered ? Theme.borderGlass : Theme.borderSubtle

                                HoverHandler { id: cardHoverHandler }

                                // Section header (置顶 / 最近连接 / 分组), click to collapse.
                                RowLayout {
                                    visible: card.isHeader
                                    anchors.fill: parent
                                    anchors.leftMargin: 4
                                    anchors.rightMargin: 4
                                    spacing: 6
                                    Text {
                                        text: card.isHeader && mainWindow.collapsedSections[modelData.key] ? "▸" : "▾"
                                        font.pixelSize: 11
                                        color: Theme.textMuted
                                    }
                                    Text {
                                        Layout.fillWidth: true
                                        elide: Text.ElideRight
                                        text: card.isHeader ? modelData.title : ""
                                        font.family: Theme.fontSans
                                        font.pixelSize: 11
                                        font.weight: Font.DemiBold
                                        color: Theme.textSecondary
                                    }
                                    Text {
                                        text: card.isHeader ? modelData.count : ""
                                        font.family: Theme.fontMono
                                        font.pixelSize: 10
                                        color: Theme.textMuted
                                    }
                                }

                                MouseArea {
                                    anchors.fill: parent
                                    acceptedButtons: Qt.LeftButton | Qt.RightButton
                                    cursorShape: card.isHeader ? Qt.PointingHandCursor : Qt.ArrowCursor
                                    onClicked: (mouse) => {
                                        if (card.isHeader) {
                                            mainWindow.toggleSection(modelData.key)
                                        } else if (mouse.button === Qt.RightButton) {
                                            itemMenu.openFor(modelData, sidebarSection)
                                        }
                                    }
                                    onDoubleClicked: (mouse) => {
                                        if (!card.isHeader && mouse.button === Qt.LeftButton) mainWindow.runPrimaryAction(modelData)
                                    }
                                }

                                RowLayout {
                                    visible: !card.isHeader
                                    anchors.fill: parent
                                    anchors.leftMargin: 10
                                    anchors.rightMargin: 8
                                    spacing: 4

                                    ColumnLayout {
                                        Layout.fillWidth: true
                                        spacing: 2

                                        Text {
                                            Layout.fillWidth: true
                                            elide: Text.ElideRight
                                            text: sidebarSection === "known_hosts"
                                                  ? (modelData.hostPattern + ":" + modelData.port)
                                                  : ((modelData.pinned ? "★ " : "") + (modelData.label || ""))
                                            font.family: Theme.fontSans
                                            font.pixelSize: 13
                                            font.weight: Font.Medium
                                            color: Theme.textPrimary
                                        }

                                        Text {
                                            Layout.fillWidth: true
                                            elide: Text.ElideRight
                                            text: {
                                                if (sidebarSection === "hosts") {
                                                    const jSuffix = modelData.jumpHostId ? " · 跳板" : ""
                                                    return modelData.username + "@" + modelData.hostname + ":" + modelData.port + jSuffix
                                                }
                                                if (sidebarSection === "keys") {
                                                    const fp = modelData.fingerprint ? (" · " + modelData.fingerprint) : ""
                                                    return (modelData.keyType || "").toUpperCase() + (modelData.hasPassphrase ? " · 口令" : "") + fp
                                                }
                                                if (sidebarSection === "snippets") {
                                                    return modelData.command || ""
                                                }
                                                if (sidebarSection === "scripts") {
                                                    const interp = modelData.interpreter === "/bin/sh" ? "sh"
                                                                 : (modelData.interpreter === "/usr/bin/env python3" ? "Python3"
                                                                 : (modelData.interpreter === "powershell" ? "PowerShell"
                                                                 : (modelData.interpreter === "auto" ? "Auto" : "Bash")))
                                                    return interp + " · " + (modelData.category || "General")
                                                }
                                                return modelData.fingerprint || ""
                                            }
                                            font.family: Theme.fontMono
                                            font.pixelSize: 11
                                            color: Theme.textSecondary
                                        }
                                    }

                                    GlassButton {
                                        visible: sidebarSection === "hosts"
                                        text: "连接"
                                        variant: "secondary"
                                        implicitWidth: 42
                                        implicitHeight: 26
                                        fontSize: 11
                                        onClicked: {
                                            workspaceMode = "terminal"
                                            sessionManager.connectHost(modelData.id)
                                        }
                                    }

                                    GlassButton {
                                        visible: sidebarSection === "keys"
                                        text: "上传"
                                        variant: "secondary"
                                        implicitWidth: 42
                                        implicitHeight: 26
                                        fontSize: 11
                                        onClicked: keyDeployDialog.openForKey(modelData)
                                    }

                                    GlassButton {
                                        visible: sidebarSection === "snippets"
                                        text: "执行"
                                        variant: "secondary"
                                        implicitWidth: 42
                                        implicitHeight: 26
                                        fontSize: 11
                                        tooltip: "发送到当前终端并回车"
                                        onClicked: mainWindow.runPrimaryAction(modelData)
                                    }

                                    GlassButton {
                                        visible: sidebarSection === "scripts"
                                        text: "运行"
                                        variant: "secondary"
                                        implicitWidth: 42
                                        implicitHeight: 26
                                        fontSize: 11
                                        onClicked: scriptRunDialog.openForScript(modelData)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Right workspace: Terminal vs SFTP vs Tunnel
            GlassCard {
                Layout.fillWidth: true
                Layout.fillHeight: true
                Layout.leftMargin: 10
                fillColor: Theme.surfaceGlassSubtle

                // Tunnel View
                PortForwardPanel {
                    anchors.fill: parent
                    id: tunnelView
                    // Cross-fade between workspace views, with the incoming one settling up a few pixels.
                    readonly property bool shown: workspaceMode === "tunnel"
                    visible: shown || opacity > 0
                    opacity: shown ? 1.0 : 0.0
                    Behavior on opacity { NumberAnimation { duration: Theme.motionNormal; easing.type: Theme.easeEnter } }
                    transform: Translate {
                        y: tunnelView.shown ? 0 : 8
                        Behavior on y { NumberAnimation { duration: Theme.motionNormal; easing.type: Theme.easeEnter } }
                    }
                    vaultController: mainWindow.appVault
                    portForwardController: mainWindow.appPortForward
                    onRequestNewRule: portForwardEditorDialog.openForNew()
                    onRequestEditRule: function(pfObj) { portForwardEditorDialog.openForEdit(pfObj) }
                    onRequestDeleteRule: function(pfObj) {
                        confirmDialog.ask("删除隧道规则「" + (pfObj.label || "") + "」？", "删除后会同步到你的其他设备。", "删除",
                                          function() { vaultController.deletePortForward(pfObj.id) })
                    }
                }

                // SFTP Dual-Pane View
                SftpPanel {
                    anchors.fill: parent
                    id: sftpView
                    // Cross-fade between workspace views, with the incoming one settling up a few pixels.
                    readonly property bool shown: workspaceMode === "sftp"
                    visible: shown || opacity > 0
                    opacity: shown ? 1.0 : 0.0
                    Behavior on opacity { NumberAnimation { duration: Theme.motionNormal; easing.type: Theme.easeEnter } }
                    transform: Translate {
                        y: sftpView.shown ? 0 : 8
                        Behavior on y { NumberAnimation { duration: Theme.motionNormal; easing.type: Theme.easeEnter } }
                    }
                    vaultController: mainWindow.appVault
                    sftpController: mainWindow.appSftp
                }

                // Terminal Empty State
                ColumnLayout {
                    anchors.centerIn: parent
                    width: 420
                    spacing: 14
                    id: emptyTerminalView
                    // Cross-fade between workspace views, with the incoming one settling up a few pixels.
                    readonly property bool shown: workspaceMode === "terminal" && sessionManager.activeTab === null
                    visible: shown || opacity > 0
                    opacity: shown ? 1.0 : 0.0
                    Behavior on opacity { NumberAnimation { duration: Theme.motionNormal; easing.type: Theme.easeEnter } }
                    transform: Translate {
                        y: emptyTerminalView.shown ? 0 : 8
                        Behavior on y { NumberAnimation { duration: Theme.motionNormal; easing.type: Theme.easeEnter } }
                    }

                    Image {
                        source: "qrc:/qt/qml/Krysh/assets/empty_terminal_art.png"
                        Layout.alignment: Qt.AlignHCenter
                        Layout.preferredWidth: 150
                        Layout.preferredHeight: 112
                        fillMode: Image.PreserveAspectFit
                        opacity: 0.85
                    }

                    Text {
                        Layout.alignment: Qt.AlignHCenter
                        text: "准备好连接你的服务器"
                        font.family: Theme.fontSans
                        font.pixelSize: 17
                        font.weight: Font.DemiBold
                        color: Theme.textPrimary
                    }

                    Text {
                        Layout.alignment: Qt.AlignHCenter
                        Layout.fillWidth: true
                        horizontalAlignment: Text.AlignHCenter
                        wrapMode: Text.WordWrap
                        text: "双击左侧主机开启 SSH 终端（支持多级跳板机），或启动本地 PowerShell / WSL2 终端。"
                        font.family: Theme.fontSans
                        font.pixelSize: 12
                        color: Theme.textSecondary
                    }

                    RowLayout {
                        Layout.alignment: Qt.AlignHCenter
                        spacing: 8
                        GlassButton {
                            text: "快速直连 SSH"
                            variant: "primary"
                            onClicked: quickConnectDialog.openClean()
                        }
                        GlassButton {
                            text: "本地 PowerShell"
                            onClicked: mainWindow.openLocalShell("powershell")
                        }
                        GlassButton {
                            text: "新增主机"
                            onClicked: hostEditorDialog.openForNew()
                        }
                    }

                    Text {
                        Layout.alignment: Qt.AlignHCenter
                        Layout.topMargin: 6
                        visible: text !== ""
                        text: {
                            const parts = []
                            const add = function(id, label) {
                                const k = mainWindow.keyHint(id)
                                if (k !== "") parts.push(k + " " + label)
                            }
                            add("app.quickConnect", "快速连接")
                            add("tab.newLocal", "本地终端")
                            add("tab.next", "切换标签")
                            add("app.search", "搜索主机")
                            return parts.join(" · ")
                        }
                        font.family: Theme.fontSans
                        font.pixelSize: 11
                        color: Theme.textMuted
                    }
                }

                // Active Terminal Workspace with Split Panes & Broadcast Input
                ColumnLayout {
                    anchors.fill: parent
                    spacing: 0
                    id: terminalView
                    // Cross-fade between workspace views, with the incoming one settling up a few pixels.
                    readonly property bool shown: workspaceMode === "terminal" && sessionManager.activeTab !== null
                    visible: shown || opacity > 0
                    opacity: shown ? 1.0 : 0.0
                    Behavior on opacity { NumberAnimation { duration: Theme.motionNormal; easing.type: Theme.easeEnter } }
                    transform: Translate {
                        y: terminalView.shown ? 0 : 8
                        Behavior on y { NumberAnimation { duration: Theme.motionNormal; easing.type: Theme.easeEnter } }
                    }

                    Rectangle {
                        Layout.fillWidth: true
                        height: 36
                        color: Qt.rgba(1.0, 1.0, 1.0, 0.50)

                        Rectangle {
                            anchors.bottom: parent.bottom
                            anchors.left: parent.left
                            anchors.right: parent.right
                            height: 1
                            color: Theme.borderSubtle
                        }

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 12
                            anchors.rightMargin: 12
                            spacing: 6

                            readonly property var focusedTabObj: sessionManager.focusedPane === 1 && sessionManager.secondaryTab
                                                                 ? sessionManager.secondaryTab
                                                                 : sessionManager.activeTab

                            Text {
                                text: parent.focusedTabObj ? parent.focusedTabObj.subtitle : ""
                                font.family: Theme.fontMono
                                font.pixelSize: 12
                                color: Theme.textPrimary
                            }

                            Rectangle {
                                implicitWidth: statusTxt.implicitWidth + 12
                                height: 20
                                radius: 10
                                color: Theme.surfaceHover

                                Text {
                                    id: statusTxt
                                    anchors.centerIn: parent
                                    text: parent.parent.focusedTabObj ? parent.parent.focusedTabObj.statusText : ""
                                    font.family: Theme.fontSans
                                    font.pixelSize: 11
                                    color: !parent.parent.focusedTabObj ? Theme.textSecondary
                                           : parent.parent.focusedTabObj.reconnecting ? Theme.warning
                                           : parent.parent.focusedTabObj.hasError ? Theme.danger
                                           : Theme.textSecondary
                                }
                            }

                            Text {
                                readonly property string link: terminalCanvas.hoveredLink || secondaryCanvas.hoveredLink
                                Layout.fillWidth: true
                                elide: Text.ElideMiddle
                                text: link !== "" ? ("Ctrl+单击打开  " + link)
                                      : (parent.focusedTabObj && parent.focusedTabObj.hasError)
                                        ? parent.focusedTabObj.errorMessage
                                        : ""
                                font.family: Theme.fontSans
                                font.pixelSize: 11
                                color: link !== "" ? Theme.accent : Theme.danger
                            }

                            // Split mode segmented control
                            Rectangle {
                                implicitWidth: splitRow.implicitWidth + 4
                                height: 26
                                radius: Theme.radiusSm
                                color: Theme.surfaceHover
                                Row {
                                    id: splitRow
                                    anchors.centerIn: parent
                                    spacing: 2
                                    GlassButton {
                                        text: "单窗"
                                        variant: "tab"
                                        active: sessionManager.splitMode === "none"
                                        implicitWidth: 40
                                        implicitHeight: 22
                                        fontSize: 11
                                        onClicked: sessionManager.splitMode = "none"
                                    }
                                    GlassButton {
                                        text: "左右"
                                        variant: "tab"
                                        active: sessionManager.splitMode === "horizontal"
                                        implicitWidth: 40
                                        implicitHeight: 22
                                        fontSize: 11
                                        onClicked: sessionManager.splitMode = "horizontal"
                                    }
                                    GlassButton {
                                        text: "上下"
                                        variant: "tab"
                                        active: sessionManager.splitMode === "vertical"
                                        implicitWidth: 40
                                        implicitHeight: 22
                                        fontSize: 11
                                        onClicked: sessionManager.splitMode = "vertical"
                                    }
                                }
                            }

                            GlassComboBox {
                                id: secondaryTabCombo
                                visible: sessionManager.splitMode !== "none"
                                implicitWidth: 110
                                implicitHeight: 26
                                model: sessionManager.tabs
                                textRole: "title"
                                valueRole: "index"
                                onActivated: sessionManager.secondaryTabIndex = currentValue
                                font.family: Theme.fontSans
                                font.pixelSize: 11
                                function syncSecondary() {
                                    const idx = indexOfValue(sessionManager.secondaryTabIndex)
                                    if (idx >= 0) currentIndex = idx
                                }
                                Component.onCompleted: syncSecondary()
                                Connections {
                                    target: sessionManager
                                    function onSplitChanged() { secondaryTabCombo.syncSecondary() }
                                    function onTabsChanged() { secondaryTabCombo.syncSecondary() }
                                }
                            }

                            GlassButton {
                                text: sessionManager.broadcastInput ? "● 广播中" : "广播"
                                tooltip: "把键盘输入同时发送到所有已连接的标签页"
                                variant: sessionManager.broadcastInput ? "softDanger" : "ghost"
                                implicitWidth: sessionManager.broadcastInput ? 74 : 46
                                implicitHeight: 26
                                fontSize: 11
                                onClicked: sessionManager.toggleBroadcastInput()
                            }

                            GlassButton {
                                text: "A-"
                                variant: "ghost"
                                implicitWidth: 28
                                implicitHeight: 26
                                tooltip: "缩小字号" + mainWindow.keyParen("terminal.zoomOut")
                                onClicked: sessionManager.fontSize = sessionManager.fontSize - 1
                            }
                            GlassButton {
                                text: "A+"
                                variant: "ghost"
                                implicitWidth: 28
                                implicitHeight: 26
                                tooltip: "放大字号" + mainWindow.keyParen("terminal.zoomIn")
                                onClicked: sessionManager.fontSize = sessionManager.fontSize + 1
                            }
                            GlassButton {
                                text: "查找"
                                variant: "ghost"
                                implicitWidth: 40
                                implicitHeight: 26
                                fontSize: 11
                                tooltip: "在终端输出中查找" + mainWindow.keyParen("terminal.find")
                                onClicked: findBar.show()
                            }
                            GlassButton {
                                text: "复制"
                                variant: "ghost"
                                implicitWidth: 40
                                implicitHeight: 26
                                fontSize: 11
                                tooltip: "复制选中内容" + mainWindow.keyParen("terminal.copy")
                                onClicked: {
                                    if (sessionManager.focusedPane === 1 && sessionManager.splitMode !== "none") {
                                        secondaryCanvas.copySelection()
                                    } else {
                                        terminalCanvas.copySelection()
                                    }
                                }
                            }
                            GlassButton {
                                text: "粘贴"
                                variant: "ghost"
                                implicitWidth: 40
                                implicitHeight: 26
                                fontSize: 11
                                tooltip: "粘贴" + mainWindow.keyParen("terminal.paste")
                                onClicked: {
                                    if (sessionManager.focusedPane === 1 && sessionManager.splitMode !== "none") {
                                        secondaryCanvas.pasteClipboard()
                                    } else {
                                        terminalCanvas.pasteClipboard()
                                    }
                                }
                            }
                            GlassButton {
                                text: "重连"
                                variant: "secondary"
                                implicitWidth: 46
                                implicitHeight: 26
                                fontSize: 11
                                onClicked: {
                                    const idx = (sessionManager.focusedPane === 1 && sessionManager.splitMode !== "none")
                                                ? sessionManager.secondaryTabIndex
                                                : sessionManager.activeTabIndex
                                    sessionManager.reconnectTab(idx)
                                }
                            }
                        }
                    }

                    SplitView {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        orientation: sessionManager.splitMode === "vertical" ? Qt.Vertical : Qt.Horizontal

                        Rectangle {
                            SplitView.fillWidth: true
                            SplitView.fillHeight: true
                            SplitView.minimumWidth: 220
                            SplitView.minimumHeight: 140
                            color: "transparent"
                            border.width: sessionManager.splitMode !== "none" && sessionManager.focusedPane === 0 ? 1.5 : 0
                            border.color: Theme.accent

                            TerminalCanvasItem {
                                id: terminalCanvas
                                anchors.fill: parent
                                resizeDeferred: mainWindow.sidebarAnimating
                                anchors.margins: mainWindow.appSession.splitMode !== "none" ? 2 : 0
                                tab: mainWindow.appSession.activeTab
                                sessionManager: mainWindow.appSession
                                paneIndex: 0
                                themeId: mainWindow.appSession.themeId
                                fontSize: mainWindow.appSession.fontSize
                                focus: true
                            }
                        }

                        Rectangle {
                            visible: sessionManager.splitMode !== "none"
                            SplitView.preferredWidth: 440
                            SplitView.preferredHeight: 300
                            SplitView.minimumWidth: 220
                            SplitView.minimumHeight: 140
                            color: "transparent"
                            border.width: sessionManager.focusedPane === 1 ? 1.5 : 0
                            border.color: Theme.accent

                            TerminalCanvasItem {
                                id: secondaryCanvas
                                anchors.fill: parent
                                resizeDeferred: mainWindow.sidebarAnimating
                                anchors.margins: 2
                                tab: mainWindow.appSession.secondaryTab
                                sessionManager: mainWindow.appSession
                                paneIndex: 1
                                themeId: mainWindow.appSession.themeId
                                fontSize: mainWindow.appSession.fontSize
                            }
                        }
                    }
                }

                // Find-in-terminal bar (Ctrl+Shift+F), VS Code style floating at the top-right.
                GlassCard {
                    id: findBar
                    property bool open: false
                    property var target: terminalCanvas
                    // Drops in from just above its spot while fading in; lifts back out on close.
                    readonly property bool shown: open && workspaceMode === "terminal" && sessionManager.activeTab !== null
                    visible: shown || opacity > 0
                    opacity: shown ? 1.0 : 0.0
                    Behavior on opacity { NumberAnimation { duration: findBar.shown ? Theme.motionNormal : Theme.motionFast; easing.type: Theme.easeEnter } }
                    transform: Translate {
                        y: findBar.shown ? 0 : -10
                        Behavior on y { NumberAnimation { duration: Theme.motionNormal; easing.type: Theme.easeEnter } }
                    }
                    z: 50
                    anchors.top: parent.top
                    anchors.topMargin: 44
                    anchors.right: parent.right
                    anchors.rightMargin: 16
                    width: 380
                    height: 40
                    fillColor: Theme.surfaceGlassStrong
                    showShadow: true

                    function show() {
                        target = (mainWindow.splitActive && sessionManager.focusedPane === 1) ? secondaryCanvas : terminalCanvas
                        open = true
                        findField.forceActiveFocus()
                        findField.selectAll()
                        if (findField.text !== "") target.setSearch(findField.text, caseBtn.active)
                    }
                    function hide() {
                        open = false
                        terminalCanvas.clearSearch()
                        secondaryCanvas.clearSearch()
                        mainWindow.focusTerminal()
                    }

                    Timer {
                        id: findDebounce
                        interval: 120
                        onTriggered: findBar.target.setSearch(findField.text, caseBtn.active)
                    }

                    RowLayout {
                        anchors.fill: parent
                        anchors.margins: 6
                        spacing: 4

                        GlassTextField {
                            id: findField
                            Layout.fillWidth: true
                            implicitHeight: 28
                            font.pixelSize: 12
                            placeholderText: "在终端输出中查找"
                            onTextChanged: findDebounce.restart()
                            // Enter = older hit (search runs upwards like most terminals), Shift+Enter = newer.
                            Keys.onReturnPressed: (event) => {
                                findDebounce.stop()
                                findBar.target.setSearch(text, caseBtn.active)
                                if (event.modifiers & Qt.ShiftModifier) findBar.target.searchNext()
                                else findBar.target.searchPrevious()
                            }
                            Keys.onEnterPressed: (event) => {
                                findDebounce.stop()
                                findBar.target.setSearch(text, caseBtn.active)
                                if (event.modifiers & Qt.ShiftModifier) findBar.target.searchNext()
                                else findBar.target.searchPrevious()
                            }
                            Keys.onEscapePressed: findBar.hide()
                        }

                        Text {
                            Layout.minimumWidth: 52
                            horizontalAlignment: Text.AlignHCenter
                            text: {
                                if (findField.text === "") return ""
                                const n = findBar.target ? findBar.target.searchMatchCount : 0
                                if (n === 0) return "无结果"
                                return (findBar.target.searchCurrentIndex + 1) + " / " + n
                            }
                            font.family: Theme.fontMono
                            font.pixelSize: 11
                            color: (findField.text !== "" && findBar.target && findBar.target.searchMatchCount === 0)
                                   ? Theme.danger : Theme.textSecondary
                        }

                        GlassButton {
                            id: caseBtn
                            text: "Aa"
                            variant: "tab"
                            implicitWidth: 30
                            implicitHeight: 26
                            fontSize: 11
                            tooltip: "区分大小写"
                            onClicked: {
                                active = !active
                                findBar.target.setSearch(findField.text, active)
                            }
                        }
                        GlassButton {
                            text: "↑"
                            variant: "ghost"
                            implicitWidth: 26
                            implicitHeight: 26
                            tooltip: "上一个（更早的输出）Enter"
                            onClicked: findBar.target.searchPrevious()
                        }
                        GlassButton {
                            text: "↓"
                            variant: "ghost"
                            implicitWidth: 26
                            implicitHeight: 26
                            tooltip: "下一个（更新的输出）Shift+Enter"
                            onClicked: findBar.target.searchNext()
                        }
                        GlassButton {
                            text: "✕"
                            variant: "ghost"
                            implicitWidth: 26
                            implicitHeight: 26
                            tooltip: "关闭 (Esc)"
                            onClicked: findBar.hide()
                        }
                    }
                }
            }
        }

        // Toast banner
        GlassCard {
            id: toastBanner
            z: 100
            visible: opacity > 0
            opacity: shown ? 1.0 : 0.0
            width: toastLabel.width + 44
            height: toastLabel.height + 22
            anchors.horizontalCenter: parent.horizontalCenter
            anchors.bottom: parent.bottom
            anchors.bottomMargin: shown ? 20 : 8
            fillColor: Theme.surfaceGlassStrong
            borderColor: toastError ? Theme.danger : Theme.borderGlass
            showShadow: true
            property bool toastError: true
            property bool shown: false

            Behavior on opacity { NumberAnimation { duration: 160; easing.type: Easing.OutCubic } }
            Behavior on anchors.bottomMargin { NumberAnimation { duration: 160; easing.type: Easing.OutCubic } }

            function show(msg, isError) {
                if (!msg) return
                toastError = !!isError
                toastLabel.text = msg
                shown = true
                // Errors need longer to read; hovering keeps the toast up, clicking dismisses it.
                toastTimer.interval = toastError ? 6500 : 3500
                toastTimer.restart()
            }

            Timer {
                id: toastTimer
                interval: 3500
                onTriggered: {
                    if (toastMouse.containsMouse) restart()
                    else toastBanner.shown = false
                }
            }

            Text {
                id: toastLabel
                width: Math.max(176, Math.min(implicitWidth, windowShell.width - 124))
                wrapMode: Text.Wrap
                maximumLineCount: 4
                elide: Text.ElideRight
                horizontalAlignment: Text.AlignHCenter
                anchors.centerIn: parent
                font.family: Theme.fontSans
                font.pixelSize: 12
                color: toastBanner.toastError ? Theme.danger : Theme.textPrimary
            }

            MouseArea {
                id: toastMouse
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: Qt.PointingHandCursor
                onClicked: toastBanner.shown = false
            }
        }

        // Resize from every edge and corner of the frameless window (was bottom-right corner only).
        Repeater {
            model: (mainWindow.visibility === Window.Maximized || mainWindow.visibility === Window.FullScreen) ? [] : [
                { e: Qt.LeftEdge, c: Qt.SizeHorCursor },
                { e: Qt.RightEdge, c: Qt.SizeHorCursor },
                { e: Qt.TopEdge, c: Qt.SizeVerCursor },
                { e: Qt.BottomEdge, c: Qt.SizeVerCursor },
                { e: Qt.LeftEdge | Qt.TopEdge, c: Qt.SizeFDiagCursor },
                { e: Qt.RightEdge | Qt.BottomEdge, c: Qt.SizeFDiagCursor },
                { e: Qt.RightEdge | Qt.TopEdge, c: Qt.SizeBDiagCursor },
                { e: Qt.LeftEdge | Qt.BottomEdge, c: Qt.SizeBDiagCursor }
            ]
            delegate: MouseArea {
                required property var modelData
                readonly property bool isL: (modelData.e & Qt.LeftEdge) !== 0
                readonly property bool isR: (modelData.e & Qt.RightEdge) !== 0
                readonly property bool isT: (modelData.e & Qt.TopEdge) !== 0
                readonly property bool isB: (modelData.e & Qt.BottomEdge) !== 0
                readonly property bool isCorner: (isL || isR) && (isT || isB)
                z: isCorner ? 201 : 200
                x: isR ? windowShell.width - width : 0
                y: isB ? windowShell.height - height : 0
                width: isCorner ? 12 : ((isL || isR) ? 5 : windowShell.width)
                height: isCorner ? 12 : ((isT || isB) ? 5 : windowShell.height)
                cursorShape: modelData.c
                onPressed: mainWindow.startSystemResize(modelData.e)
            }
        }
    }

    HostEditorDialog {
        id: hostEditorDialog
        vaultController: mainWindow.appVault
    }

    KeyEditorDialog {
        id: keyEditorDialog
        vaultController: mainWindow.appVault
        remoteOpsController: mainWindow.appRemoteOps
    }

    KeyDeployDialog {
        id: keyDeployDialog
        vaultController: mainWindow.appVault
        remoteOpsController: mainWindow.appRemoteOps
    }

    SnippetEditorDialog {
        id: snippetEditorDialog
        vaultController: mainWindow.appVault
    }

    ScriptEditorDialog {
        id: scriptEditorDialog
        vaultController: mainWindow.appVault
    }

    ScriptRunDialog {
        id: scriptRunDialog
        vaultController: mainWindow.appVault
        sessionManager: mainWindow.appSession
        remoteOpsController: mainWindow.appRemoteOps
    }

    PortForwardEditorDialog {
        id: portForwardEditorDialog
        vaultController: mainWindow.appVault
    }

    CloudSyncDialog {
        id: cloudSyncDialog
        cloudSyncController: mainWindow.appCloudSync
    }

    SettingsDialog {
        id: settingsDialog
        vaultController: mainWindow.appVault
        sessionManager: mainWindow.appSession
        cloudSyncController: mainWindow.appCloudSync
        onRequestOpenCloudSync: cloudSyncDialog.open()
        onRequestExportBundle: exportBundleDialog.open()
        onRequestImportBundle: importBundleDialog.open()
        onRequestImportSsh: mainWindow.importSsh("")
        onRequestImportSshFrom: sshDirDialog.open()
        onRequestChangePassword: changePasswordDialog.open()
    }

    ChangePasswordDialog {
        id: changePasswordDialog
        cloudSyncController: mainWindow.appCloudSync
    }

    QuickConnectDialog {
        id: quickConnectDialog
        vaultController: mainWindow.appVault
        sessionManager: mainWindow.appSession
    }

    ConfirmDialog {
        id: confirmDialog
    }

    HostKeyVerifyDialog {
        id: hostKeyVerifyDialog
        sessionManager: mainWindow.appSession
        sftpController: mainWindow.appSftp
        portForwardController: mainWindow.appPortForward
        remoteOpsController: mainWindow.appRemoteOps
    }
}
