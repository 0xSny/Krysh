import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// One side of the SFTP browser (local or remote): multi-select, keyboard, context menu,
// filter / hidden toggle, and drag & drop (Explorer -> remote, local <-> remote).
GlassCard {
    id: pane
    required property var sftpController
    required property bool remote
    required property Item dragGhost
    required property var confirmDialog
    required property var inputDialog
    property string hostLabel: ""

    fillColor: Theme.surfaceGlass
    showShadow: false

    readonly property var entries: remote ? sftpController.remoteEntries : sftpController.localEntries
    readonly property string path: remote ? sftpController.remotePath : sftpController.localPath
    property string filterText: ""
    property bool showHidden: false
    property var selected: ({})
    property int selectionCount: 0
    property int anchorIndex: -1
    property string lastPath: ""

    readonly property var rows: {
        const f = filterText.trim().toLowerCase()
        const out = []
        for (let i = 0; i < entries.length; ++i) {
            const e = entries[i]
            if (!showHidden && e.hidden) continue
            if (f !== "" && e.name.toLowerCase().indexOf(f) === -1) continue
            out.push(e)
        }
        return out
    }

    Component.onCompleted: {
        lastPath = path
        pathBox.text = path
    }

    // Navigating somewhere else resets selection and filter; a refresh of the same folder keeps
    // whatever is still there selected.
    onEntriesChanged: {
        if (path !== lastPath) {
            lastPath = path
            pathBox.text = path
            filterBox.text = ""
            clearSelection()
            list.currentIndex = -1
        } else {
            const next = {}
            for (let i = 0; i < entries.length; ++i) {
                if (selected[entries[i].fullPath]) next[entries[i].fullPath] = true
            }
            setSelection(next)
        }
    }

    // ---------------- selection ----------------
    function setSelection(map) {
        selected = map
        selectionCount = Object.keys(map).length
    }
    function clearSelection() { setSelection({}); anchorIndex = -1 }
    function selectOnly(i) {
        if (i < 0 || i >= rows.length) return
        const m = {}
        m[rows[i].fullPath] = true
        setSelection(m)
        anchorIndex = i
        list.currentIndex = i
    }
    function toggleAt(i) {
        const m = Object.assign({}, selected)
        const k = rows[i].fullPath
        if (m[k]) delete m[k]; else m[k] = true
        setSelection(m)
        anchorIndex = i
        list.currentIndex = i
    }
    function selectRange(i) {
        const a = anchorIndex < 0 ? i : anchorIndex
        const m = {}
        for (let k = Math.min(a, i); k <= Math.max(a, i); ++k) m[rows[k].fullPath] = true
        setSelection(m)
        list.currentIndex = i
    }
    function selectAll() {
        const m = {}
        for (let i = 0; i < rows.length; ++i) m[rows[i].fullPath] = true
        setSelection(m)
    }
    function selectedItems() {
        return rows.filter(function(e) { return selected[e.fullPath] === true })
    }
    function itemsFor(e) {
        return (e && selected[e.fullPath]) ? selectedItems() : (e ? [e] : [])
    }

    // ---------------- actions ----------------
    function openItem(e) {
        if (!e) return
        if (e.isDir) {
            if (remote) sftpController.setRemotePath(e.fullPath)
            else sftpController.setLocalPath(e.fullPath)
        } else if (remote) {
            sftpController.openRemoteFile(e)
        } else {
            sftpController.openLocal(e.fullPath)
        }
    }
    function transfer(items) {
        if (items.length === 0) return
        if (remote) sftpController.downloadItems(items)
        else sftpController.uploadPaths(items.map(function(e) { return e.fullPath }))
    }
    function renameItem(e) {
        if (!e) return
        inputDialog.ask("重命名", e.name, "重命名", function(text) {
            if (remote) sftpController.renameRemote(e.fullPath, text)
            else sftpController.renameLocal(e.fullPath, text)
        })
    }
    function newFolder() {
        inputDialog.ask(remote ? "新建远程目录" : "新建本地目录", "", "创建", function(text) {
            if (remote) sftpController.makeRemoteDir(text)
            else sftpController.makeLocalDir(text)
        })
    }
    function deleteItems(items) {
        if (items.length === 0) return
        const what = items.length === 1 ? ("“" + items[0].name + "”") : (items.length + " 个项目")
        const anyDir = items.some(function(e) { return e.isDir && !e.isSymlink })
        if (remote) {
            confirmDialog.ask("永久删除远端项目",
                              "将从服务器永久删除 " + what + (anyDir ? "，目录会连同其中所有内容一起删除" : "") + "。此操作无法撤销。",
                              "永久删除",
                              function() { sftpController.deleteRemoteItems(items) },
                              true)
        } else {
            confirmDialog.ask("移到回收站",
                              "将 " + what + " 移到 Windows 回收站，可随时从回收站恢复。",
                              "移到回收站",
                              function() { sftpController.trashLocalItems(items.map(function(e) { return e.fullPath })) },
                              false)
        }
    }
    function goUp() { if (remote) sftpController.remoteGoUp(); else sftpController.localGoUp() }
    function refresh() { if (remote) sftpController.refreshRemote(); else sftpController.refreshLocal() }
    function copyText(t) {
        clip.text = t
        clip.selectAll()
        clip.copy()
        clip.text = ""
    }

    TextEdit { id: clip; visible: false }

    // ---------------- context menu ----------------
    GlassMenu {
        id: ctxMenu
        property var targets: []
        readonly property var first: targets.length > 0 ? targets[0] : null
        readonly property bool single: targets.length === 1

        GlassMenuItem {
            text: ctxMenu.first && ctxMenu.first.isDir ? "打开文件夹" : "打开"
            visible: ctxMenu.single
            shortcutHint: "Enter"
            onTriggered: pane.openItem(ctxMenu.first)
        }
        GlassMenuItem {
            text: pane.remote ? ("下载到本地" + (ctxMenu.targets.length > 1 ? "（" + ctxMenu.targets.length + " 项）" : ""))
                              : ("上传到远端" + (ctxMenu.targets.length > 1 ? "（" + ctxMenu.targets.length + " 项）" : ""))
            visible: ctxMenu.targets.length > 0
            enabled: pane.sftpController.connected
            onTriggered: pane.transfer(ctxMenu.targets)
        }
        GlassMenuItem {
            text: "重命名"
            visible: ctxMenu.single
            shortcutHint: "F2"
            onTriggered: pane.renameItem(ctxMenu.first)
        }
        GlassMenuItem {
            text: "复制路径"
            visible: ctxMenu.targets.length > 0
            onTriggered: pane.copyText(ctxMenu.targets.map(function(e) { return e.fullPath }).join("\n"))
        }
        GlassMenuItem {
            text: "在资源管理器中显示"
            visible: !pane.remote && ctxMenu.single
            onTriggered: pane.sftpController.revealLocal(ctxMenu.first.fullPath)
        }
        GlassMenuSeparator { visible: ctxMenu.targets.length > 0 }
        GlassMenuItem {
            text: "新建文件夹…"
            onTriggered: pane.newFolder()
        }
        GlassMenuItem {
            text: "刷新"
            shortcutHint: "F5"
            onTriggered: pane.refresh()
        }
        GlassMenuItem {
            text: "全选"
            shortcutHint: "Ctrl+A"
            visible: pane.rows.length > 0
            onTriggered: pane.selectAll()
        }
        GlassMenuSeparator { visible: ctxMenu.targets.length > 0 }
        GlassMenuItem {
            text: pane.remote ? "永久删除…" : "移到回收站"
            danger: true
            visible: ctxMenu.targets.length > 0
            shortcutHint: "Del"
            onTriggered: pane.deleteItems(ctxMenu.targets)
        }
    }

    // ---------------- layout ----------------
    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 10
        spacing: 6

        RowLayout {
            Layout.fillWidth: true
            spacing: 6
            Text {
                text: pane.remote ? "远端" : "本地"
                font.family: Theme.fontSans
                font.pixelSize: 12
                font.weight: Font.Bold
                color: pane.remote ? Theme.accent : Theme.textPrimary
            }
            GlassButton { text: "↑"; variant: "ghost"; implicitWidth: 28; implicitHeight: 28; tooltip: "上一级  Backspace"; onClicked: pane.goUp() }
            GlassTextField {
                id: pathBox
                Layout.fillWidth: true
                implicitHeight: 30
                font.family: Theme.fontMono
                font.pixelSize: 11
                selectByMouse: true
                onAccepted: {
                    if (pane.remote) pane.sftpController.setRemotePath(text)
                    else pane.sftpController.setLocalPath(text)
                    list.forceActiveFocus()
                }
                Keys.onEscapePressed: { text = pane.path; list.forceActiveFocus() }
            }
            GlassTextField {
                id: filterBox
                Layout.preferredWidth: 110
                implicitHeight: 30
                font.pixelSize: 11
                placeholderText: "筛选…"
                onTextChanged: pane.filterText = text
                Keys.onEscapePressed: { text = ""; list.forceActiveFocus() }
                Keys.onDownPressed: { list.forceActiveFocus(); pane.selectOnly(0) }
            }
            GlassButton {
                text: ".*"
                variant: pane.showHidden ? "secondary" : "ghost"
                implicitWidth: 30
                implicitHeight: 28
                fontSize: 11
                tooltip: pane.showHidden ? "隐藏隐藏文件" : "显示隐藏文件"
                onClicked: pane.showHidden = !pane.showHidden
            }
            GlassButton { text: "+"; variant: "ghost"; implicitWidth: 28; implicitHeight: 28; tooltip: "新建文件夹"; onClicked: pane.newFolder() }
            GlassButton { text: "↻"; variant: "ghost"; implicitWidth: 28; implicitHeight: 28; tooltip: "刷新  F5"; onClicked: pane.refresh() }
        }

        // Column header
        RowLayout {
            Layout.fillWidth: true
            Layout.leftMargin: 8
            Layout.rightMargin: 14
            spacing: 8
            Text { text: "名称"; Layout.fillWidth: true; leftPadding: 38; font.family: Theme.fontSans; font.pixelSize: 10; color: Theme.textMuted }
            Text { text: "修改时间"; Layout.preferredWidth: 106; visible: pane.width > 420; font.family: Theme.fontSans; font.pixelSize: 10; color: Theme.textMuted }
            Text { text: "大小"; Layout.preferredWidth: 64; horizontalAlignment: Text.AlignRight; font.family: Theme.fontSans; font.pixelSize: 10; color: Theme.textMuted }
            Text { text: "权限"; Layout.preferredWidth: 74; visible: pane.remote && pane.width > 520; font.family: Theme.fontSans; font.pixelSize: 10; color: Theme.textMuted }
        }

        Item {
            Layout.fillWidth: true
            Layout.fillHeight: true

        ListView {
            id: list
            anchors.fill: parent
            clip: true
            spacing: 2
            model: pane.rows
            currentIndex: -1
            activeFocusOnTab: true
            keyNavigationEnabled: false
            boundsBehavior: Flickable.StopAtBounds
            ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

            function current() { return currentIndex >= 0 && currentIndex < pane.rows.length ? pane.rows[currentIndex] : null }
            function moveTo(i, extend) {
                if (pane.rows.length === 0) return
                i = Math.max(0, Math.min(pane.rows.length - 1, i))
                if (extend) pane.selectRange(i); else pane.selectOnly(i)
                positionViewAtIndex(i, ListView.Contain)
            }

            Keys.onPressed: (event) => {
                const ctrl = event.modifiers & Qt.ControlModifier
                const shift = event.modifiers & Qt.ShiftModifier
                if (event.key === Qt.Key_Down) { moveTo(currentIndex + 1, shift); event.accepted = true }
                else if (event.key === Qt.Key_Up) { moveTo(currentIndex < 0 ? 0 : currentIndex - 1, shift); event.accepted = true }
                else if (event.key === Qt.Key_Home) { moveTo(0, shift); event.accepted = true }
                else if (event.key === Qt.Key_End) { moveTo(pane.rows.length - 1, shift); event.accepted = true }
                else if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
                    const items = pane.selectedItems()
                    if (items.length === 1) pane.openItem(items[0])
                    else if (items.length > 1) pane.transfer(items)
                    event.accepted = true
                }
                else if (event.key === Qt.Key_Backspace) { pane.goUp(); event.accepted = true }
                else if (event.key === Qt.Key_Delete) { pane.deleteItems(pane.selectedItems()); event.accepted = true }
                else if (event.key === Qt.Key_F2) { const s = pane.selectedItems(); if (s.length === 1) pane.renameItem(s[0]); event.accepted = true }
                else if (event.key === Qt.Key_F5) { pane.refresh(); event.accepted = true }
                else if (ctrl && event.key === Qt.Key_A) { pane.selectAll(); event.accepted = true }
                else if (ctrl && event.key === Qt.Key_F) { filterBox.forceActiveFocus(); event.accepted = true }
                else if (event.key === Qt.Key_Escape && pane.selectionCount > 0) { pane.clearSelection(); event.accepted = true }
            }

            // Empty space below the rows: click clears the selection, right-click offers folder actions.
            footer: Item {
                width: list.width
                height: Math.max(24, list.height - list.count * 32)
                MouseArea {
                    anchors.fill: parent
                    acceptedButtons: Qt.LeftButton | Qt.RightButton
                    onPressed: (mouse) => {
                        list.forceActiveFocus()
                        pane.clearSelection()
                        if (mouse.button === Qt.RightButton) {
                            ctxMenu.targets = []
                            ctxMenu.popup()
                        }
                    }
                }
            }

            delegate: Rectangle {
                id: row
                required property var modelData
                required property int index
                readonly property bool isSel: pane.selected[modelData.fullPath] === true
                width: list.width - 6
                height: 30
                radius: 6
                color: isSel ? Theme.surfaceSelected : (rowMouse.containsMouse ? Theme.surfaceHover : "transparent")
                border.width: list.activeFocus && list.currentIndex === index ? 1 : 0
                border.color: Theme.borderFocus

                MouseArea {
                    id: rowMouse
                    anchors.fill: parent
                    hoverEnabled: true
                    acceptedButtons: Qt.LeftButton | Qt.RightButton
                    drag.target: pane.dragGhost
                    drag.threshold: 8
                    preventStealing: true
                    property bool collapseOnRelease: false
                    property bool dragged: false
                    readonly property bool dragging: drag.active

                    onPressed: (mouse) => {
                        list.forceActiveFocus()
                        dragged = false
                        const ctrl = mouse.modifiers & Qt.ControlModifier
                        const shift = mouse.modifiers & Qt.ShiftModifier
                        if (mouse.button === Qt.RightButton) {
                            if (!row.isSel) pane.selectOnly(row.index)
                            ctxMenu.targets = pane.itemsFor(row.modelData)
                            ctxMenu.popup()
                            return
                        }
                        collapseOnRelease = row.isSel && !ctrl && !shift
                        if (shift) pane.selectRange(row.index)
                        else if (ctrl) pane.toggleAt(row.index)
                        else if (!row.isSel) pane.selectOnly(row.index)
                        else list.currentIndex = row.index
                        const p = mapToItem(pane.dragGhost.parent, mouse.x, mouse.y)
                        pane.dragGhost.x = p.x
                        pane.dragGhost.y = p.y
                    }
                    onReleased: (mouse) => {
                        if (mouse.button === Qt.LeftButton && collapseOnRelease && !dragged) {
                            pane.selectOnly(row.index)
                        }
                    }
                    onDoubleClicked: (mouse) => {
                        if (mouse.button === Qt.LeftButton) pane.openItem(row.modelData)
                    }
                    onDraggingChanged: {
                        if (dragging) {
                            dragged = true
                            pane.dragGhost.items = pane.itemsFor(row.modelData)
                            pane.dragGhost.fromRemote = pane.remote
                            pane.dragGhost.Drag.active = true
                        } else {
                            pane.dragGhost.Drag.drop()
                            pane.dragGhost.Drag.active = false
                        }
                    }
                }

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 8
                    anchors.rightMargin: 8
                    spacing: 8
                    Rectangle {
                        Layout.preferredWidth: 30
                        Layout.preferredHeight: 18
                        radius: 4
                        color: row.modelData.isDir ? Theme.accentSoft : "transparent"
                        Text {
                            anchors.centerIn: parent
                            text: row.modelData.isSymlink ? "LINK" : (row.modelData.isDir ? "DIR" : "FILE")
                            font.family: Theme.fontMono
                            font.pixelSize: 9
                            font.weight: Font.DemiBold
                            color: row.modelData.isDir ? Theme.accent : Theme.textMuted
                        }
                    }
                    Text {
                        Layout.fillWidth: true
                        elide: Text.ElideMiddle
                        text: row.modelData.name
                        font.family: Theme.fontSans
                        font.pixelSize: 12
                        color: row.modelData.hidden ? Theme.textSecondary : Theme.textPrimary
                    }
                    Text {
                        Layout.preferredWidth: 106
                        visible: pane.width > 420
                        text: row.modelData.mtimeText || ""
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: Theme.textMuted
                    }
                    Text {
                        Layout.preferredWidth: 64
                        horizontalAlignment: Text.AlignRight
                        text: row.modelData.sizeText || ""
                        font.family: Theme.fontMono
                        font.pixelSize: 11
                        color: Theme.textSecondary
                    }
                    Text {
                        Layout.preferredWidth: 74
                        visible: pane.remote && pane.width > 520
                        text: row.modelData.permText || ""
                        font.family: Theme.fontMono
                        font.pixelSize: 10
                        color: Theme.textMuted
                    }
                }
            }

        }

            Text {
                anchors.centerIn: parent
                visible: list.count === 0
                text: pane.entries.length === 0 ? "空目录" : "没有匹配的项目"
                font.family: Theme.fontSans
                font.pixelSize: 12
                color: Theme.textMuted
            }
        }

        Text {
            Layout.fillWidth: true
            elide: Text.ElideRight
            text: pane.rows.length + " 项" + (pane.selectionCount > 0 ? "  ·  已选 " + pane.selectionCount : "")
                  + (pane.remote ? "  ·  拖到左侧下载，双击打开" : "  ·  拖到右侧或从资源管理器拖入上传")
            font.family: Theme.fontSans
            font.pixelSize: 10
            color: Theme.textMuted
        }
    }

    // ---------------- drop target ----------------
    DropArea {
        id: dropArea
        anchors.fill: parent
        readonly property bool internal: drag.source === pane.dragGhost
        property bool acceptable: false
        onEntered: (drag) => {
            if (drag.source === pane.dragGhost) {
                acceptable = pane.dragGhost.fromRemote !== pane.remote
            } else {
                // Files from Explorer can only be uploaded.
                acceptable = pane.remote && drag.hasUrls && pane.sftpController.connected
            }
            drag.accepted = acceptable
        }
        onExited: acceptable = false
        onDropped: (drop) => {
            const ok = acceptable
            acceptable = false
            if (!ok) return
            if (drop.source === pane.dragGhost) {
                const items = pane.dragGhost.items
                if (pane.remote) pane.sftpController.uploadPaths(items.map(function(e) { return e.fullPath }))
                else pane.sftpController.downloadItems(items)
            } else {
                pane.sftpController.uploadPaths(drop.urls.map(function(u) { return u.toString() }))
            }
            drop.acceptProposedAction()
        }
    }

    Rectangle {
        anchors.fill: parent
        anchors.margins: 2
        visible: dropArea.containsDrag && dropArea.acceptable
        radius: Theme.radiusMd
        color: Qt.rgba(1, 1, 1, 0.72)
        border.width: 2
        border.color: Theme.accent
        Text {
            anchors.centerIn: parent
            width: parent.width - 40
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WrapAnywhere
            text: (pane.remote ? "松开以上传到\n" : "松开以下载到\n") + pane.path
            font.family: Theme.fontSans
            font.pixelSize: 13
            font.weight: Font.DemiBold
            color: Theme.accent
        }
    }
}
