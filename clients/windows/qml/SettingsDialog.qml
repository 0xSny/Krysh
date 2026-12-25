import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

// Settings: category rail on the left (same language as the main window's vertical nav), one
// scrollable page on the right.
GlassDialog {
    id: root
    required property var vaultController
    required property var sessionManager
    required property var cloudSyncController
    width: Math.min(820, (parent ? parent.width : 900) - 64)
    height: Math.min(620, (parent ? parent.height : 700) - 64)
    padding: 0

    signal requestOpenCloudSync()
    signal requestExportBundle()
    signal requestImportBundle()
    signal requestImportSsh()
    signal requestImportSshFrom()
    signal requestChangePassword()

    property int currentPage: 0
    readonly property var pages: [
        { title: "通用", subtitle: "终端外观与连接行为", glyph: "" },
        { title: "快捷键", subtitle: "点击右侧按键即可录制新的组合键，Esc 取消，Backspace 清除", glyph: "" },
        { title: "数据与同步", subtitle: "云同步、离线备份与导入现有 SSH 配置", glyph: "" },
        { title: "安全", subtitle: "主密码、加密库锁定与本机免密凭据", glyph: "" }
    ]

    function openPage(index) {
        currentPage = index
        open()
    }

    onEntering: {
        const idx = themeCombo.indexOfValue(sessionManager.themeId)
        if (idx >= 0) themeCombo.currentIndex = idx
        shortcutsPage.pendingConflict = null
    }

    background: GlassCard {
        fillColor: Theme.surfaceGlassStrong
        radius: Theme.radiusLg
        showShadow: true
    }

    // ---------------------------------------------------------------- building blocks
    component SectionTitle: Text {
        font.family: Theme.fontSans
        font.pixelSize: 12
        font.weight: Font.DemiBold
        color: Theme.textSecondary
        Layout.topMargin: 4
    }

    // White rounded card holding a column of rows separated by hairlines.
    component SectionCard: Rectangle {
        default property alias rows: cardColumn.data
        Layout.fillWidth: true
        implicitHeight: cardColumn.implicitHeight + 8
        radius: Theme.radiusMd
        color: Qt.rgba(1.0, 1.0, 1.0, 0.62)
        border.width: 1
        border.color: Theme.borderSubtle
        ColumnLayout {
            id: cardColumn
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.topMargin: 4
            anchors.leftMargin: 14
            anchors.rightMargin: 12
            spacing: 0
        }
    }

    component RowDivider: Rectangle {
        Layout.fillWidth: true
        implicitHeight: 1
        color: Qt.rgba(0.08, 0.11, 0.16, 0.07)
    }

    // Label (+ optional description) on the left, controls on the right.
    component SettingRow: RowLayout {
        property string title: ""
        property string description: ""
        default property alias trailing: trailingRow.data
        Layout.fillWidth: true
        Layout.minimumHeight: description !== "" ? 54 : 44
        spacing: 12
        ColumnLayout {
            Layout.fillWidth: true
            Layout.alignment: Qt.AlignVCenter
            spacing: 2
            Text {
                Layout.fillWidth: true
                text: title
                elide: Text.ElideRight
                font.family: Theme.fontSans
                font.pixelSize: 13
                color: Theme.textPrimary
            }
            Text {
                visible: description !== ""
                Layout.fillWidth: true
                text: description
                wrapMode: Text.WordWrap
                font.family: Theme.fontSans
                font.pixelSize: 11
                color: Theme.textMuted
            }
        }
        RowLayout {
            id: trailingRow
            Layout.alignment: Qt.AlignVCenter
            spacing: 8
        }
    }

    component GlassSwitch: Switch {
        id: sw
        padding: 0
        implicitWidth: 36
        implicitHeight: 20
        indicator: Rectangle {
            x: 0
            y: 0
            implicitWidth: 36
            implicitHeight: 20
            radius: 10
            color: sw.checked ? Theme.accent : Theme.surfaceHover
            border.width: 1
            border.color: sw.checked ? Theme.accent : Theme.borderGlass
            Behavior on color { ColorAnimation { duration: 120 } }
            Rectangle {
                width: 16
                height: 16
                radius: 8
                y: 2
                x: sw.checked ? parent.width - width - 2 : 2
                color: "#FFFFFF"
                Behavior on x { NumberAnimation { duration: 120; easing.type: Easing.OutCubic } }
            }
        }
        contentItem: Item {}
    }

    // Vertical scrolling page with consistent margins.
    component SettingsPage: ScrollView {
        default property alias content: pageColumn.data
        clip: true
        contentWidth: availableWidth
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
        ColumnLayout {
            id: pageColumn
            width: parent.width - 14
            spacing: 10
            Item { implicitHeight: 2 }
        }
    }

    // ---------------------------------------------------------------- layout
    contentItem: RowLayout {
        spacing: 0

        // Category rail
        Rectangle {
            Layout.fillHeight: true
            Layout.preferredWidth: 184
            radius: Theme.radiusLg
            color: Qt.rgba(0.94, 0.95, 0.965, 0.85)

            // Square off the right edge so only the dialog's outer corners are rounded.
            Rectangle {
                anchors.top: parent.top
                anchors.bottom: parent.bottom
                anchors.right: parent.right
                width: Theme.radiusLg
                color: parent.color
            }
            Rectangle {
                anchors.top: parent.top
                anchors.bottom: parent.bottom
                anchors.right: parent.right
                width: 1
                color: Theme.borderSubtle
            }

            // Shared highlight that glides to the selected category (same idea as the main rail).
            Rectangle {
                id: pageIndicator
                property Item target: null
                property bool gliding: false
                visible: target !== null
                x: target ? pageNavColumn.x + target.x : 0
                y: target ? pageNavColumn.y + target.y : 0
                width: target ? target.width : 0
                height: target ? target.height : 0
                radius: Theme.radiusMd
                color: Theme.surfaceGlassStrong
                border.width: 1
                border.color: Theme.borderGlass

                function select(item) {
                    if (target === item) return
                    if (target !== null) { gliding = true; pageGlideEnd.restart() }
                    target = item
                }
                Timer { id: pageGlideEnd; interval: Theme.motionNormal + 60; onTriggered: pageIndicator.gliding = false }
                Behavior on y {
                    enabled: pageIndicator.gliding
                    NumberAnimation { duration: Theme.motionNormal; easing.type: Theme.easeMove }
                }

                Rectangle {
                    width: 3
                    height: 16
                    radius: 2
                    anchors.left: parent.left
                    anchors.leftMargin: 2
                    anchors.verticalCenter: parent.verticalCenter
                    color: Theme.accent
                }
            }

            ColumnLayout {
                id: pageNavColumn
                anchors.fill: parent
                anchors.margins: 12
                anchors.topMargin: 18
                spacing: 4

                Text {
                    text: "设置"
                    Layout.leftMargin: 8
                    Layout.bottomMargin: 10
                    font.family: Theme.fontSans
                    font.pixelSize: 18
                    font.weight: Font.Bold
                    color: Theme.textPrimary
                }

                Repeater {
                    model: root.pages
                    delegate: Rectangle {
                        id: pageButton
                        required property var modelData
                        required property int index
                        readonly property bool isActive: root.currentPage === index
                        Layout.fillWidth: true
                        implicitHeight: 38
                        radius: Theme.radiusMd
                        color: (!isActive && railHover.containsMouse) ? Theme.surfaceHover : "transparent"
                        Behavior on color { ColorAnimation { duration: Theme.motionFast } }
                        onIsActiveChanged: if (isActive) pageIndicator.select(pageButton)
                        Component.onCompleted: if (isActive) pageIndicator.select(pageButton)

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 14
                            anchors.rightMargin: 10
                            spacing: 10
                            Text {
                                text: modelData.glyph
                                font.family: "Segoe MDL2 Assets"
                                font.pixelSize: 14
                                color: isActive ? Theme.accent : Theme.textSecondary
                            }
                            Text {
                                Layout.fillWidth: true
                                text: modelData.title
                                font.family: Theme.fontSans
                                font.pixelSize: 13
                                font.weight: isActive ? Font.DemiBold : Font.Normal
                                color: isActive ? Theme.textPrimary : Theme.textSecondary
                            }
                        }

                        MouseArea {
                            id: railHover
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: root.currentPage = index
                        }
                    }
                }

                Item { Layout.fillHeight: true }
            }
        }

        // Page area
        ColumnLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: 0

            RowLayout {
                Layout.fillWidth: true
                Layout.leftMargin: 24
                Layout.rightMargin: 14
                Layout.topMargin: 16
                Layout.bottomMargin: 10
                spacing: 10

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 3
                    Text {
                        text: root.pages[root.currentPage].title
                        font.family: Theme.fontSans
                        font.pixelSize: 17
                        font.weight: Font.Bold
                        color: Theme.textPrimary
                    }
                    Text {
                        Layout.fillWidth: true
                        text: root.pages[root.currentPage].subtitle
                        elide: Text.ElideRight
                        font.family: Theme.fontSans
                        font.pixelSize: 11
                        color: Theme.textMuted
                    }
                }

                GlassButton {
                    Layout.alignment: Qt.AlignTop
                    text: ""
                    variant: "ghost"
                    implicitWidth: 30
                    implicitHeight: 30
                    fontSize: 11
                    tooltip: "关闭 (Esc)"
                    onClicked: root.close()
                    fontFamily: "Segoe MDL2 Assets"
                }
            }

            StackLayout {
                id: pageStack
                Layout.fillWidth: true
                Layout.fillHeight: true
                Layout.leftMargin: 24
                Layout.rightMargin: 8
                Layout.bottomMargin: 18
                currentIndex: root.currentPage

                // The new category fades in and settles up a few pixels.
                transform: Translate { id: pageShift }
                onCurrentIndexChanged: pageEnter.restart()
                ParallelAnimation {
                    id: pageEnter
                    NumberAnimation { target: pageStack; property: "opacity"; from: 0.0; to: 1.0; duration: Theme.motionNormal; easing.type: Theme.easeEnter }
                    NumberAnimation { target: pageShift; property: "y"; from: 6; to: 0; duration: Theme.motionNormal; easing.type: Theme.easeEnter }
                }

                // ============================================================ 通用
                SettingsPage {
                    SectionTitle { text: "外观" }
                    SectionCard {
                        SettingRow {
                            title: "终端配色主题"
                            GlassComboBox {
                                id: themeCombo
                                implicitWidth: 168
                                implicitHeight: 32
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
                        RowDivider {}
                        SettingRow {
                            title: "默认终端字号"
                            description: "也可在终端中用 " + keybindings.labels["terminal.zoomIn"] + " / "
                                         + keybindings.labels["terminal.zoomOut"] + " 调整"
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
                    }

                    SectionTitle { text: "连接" }
                    SectionCard {
                        SettingRow {
                            title: "断线自动重连"
                            description: "网络中断后按 2 / 4 / 8 / 15 / 30 秒退避重试"
                            GlassSwitch {
                                checked: sessionManager.autoReconnect
                                onToggled: sessionManager.autoReconnect = checked
                            }
                        }
                    }

                    SectionTitle { text: "复制与粘贴" }
                    SectionCard {
                        SettingRow {
                            title: "有选中内容时 Ctrl+C 直接复制"
                            description: "没有选区时 Ctrl+C 仍发送中断信号（与 Windows Terminal 一致）"
                            GlassSwitch {
                                checked: keybindings.ctrlCCopiesSelection
                                onToggled: keybindings.ctrlCCopiesSelection = checked
                            }
                        }
                        RowDivider {}
                        SettingRow {
                            title: "Ctrl+V 直接粘贴"
                            description: "与 Windows Terminal 一致，兼容 Win+V 剪贴板历史；关闭后 Ctrl+V 发送 ^V 给终端"
                            GlassSwitch {
                                checked: keybindings.ctrlVPastes
                                onToggled: keybindings.ctrlVPastes = checked
                            }
                        }
                        RowDivider {}
                        SettingRow {
                            title: "右键复制 / 粘贴"
                            description: "有选区时右键复制，否则粘贴剪贴板内容"
                            GlassSwitch {
                                checked: keybindings.rightClickCopyPaste
                                onToggled: keybindings.rightClickCopyPaste = checked
                            }
                        }
                        RowDivider {}
                        SettingRow {
                            title: "复制 / 粘贴快捷键"
                            description: keybindings.labels["terminal.copy"] + "  ·  " + keybindings.labels["terminal.paste"]
                            GlassButton {
                                text: "去修改"
                                variant: "ghost"
                                implicitHeight: 28
                                onClicked: root.currentPage = 1
                            }
                        }
                    }
                }

                // ============================================================ 快捷键
                SettingsPage {
                    id: shortcutsPage
                    // { id, sequence, otherId } while asking whether to take a key from another action.
                    property var pendingConflict: null

                    function titleOf(actionId) {
                        const list = keybindings.actions
                        for (let i = 0; i < list.length; ++i) {
                            if (list[i].id === actionId) return list[i].title
                        }
                        return actionId
                    }
                    function apply(actionId, seq) {
                        const other = keybindings.conflictFor(actionId, seq)
                        if (other !== "") {
                            pendingConflict = { id: actionId, sequence: seq, otherId: other }
                            return
                        }
                        pendingConflict = null
                        keybindings.setSequence(actionId, seq)
                    }
                    function confirmConflict() {
                        const c = pendingConflict
                        if (!c) return
                        pendingConflict = null
                        keybindings.setSequence(c.otherId, "")
                        keybindings.setSequence(c.id, c.sequence)
                    }

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 8
                        Text {
                            Layout.fillWidth: true
                            text: "只能使用带 Ctrl / Alt 的组合键或 F1–F12；对话框内的 Ctrl+S 保存等不受影响。"
                            wrapMode: Text.WordWrap
                            font.family: Theme.fontSans
                            font.pixelSize: 11
                            color: Theme.textMuted
                        }
                        GlassButton {
                            text: "全部恢复默认"
                            enabled: keybindings.customized
                            implicitHeight: 28
                            onClicked: {
                                shortcutsPage.pendingConflict = null
                                keybindings.resetAll()
                            }
                        }
                    }

                    Repeater {
                        model: ["终端", "标签页", "窗口与导航"]
                        delegate: ColumnLayout {
                            id: categoryBlock
                            required property string modelData
                            Layout.fillWidth: true
                            spacing: 6

                            SectionTitle { text: categoryBlock.modelData }
                            SectionCard {
                                Repeater {
                                    model: keybindings.actions.filter(function(a) { return a.category === categoryBlock.modelData })
                                    delegate: ColumnLayout {
                                        id: actionRow
                                        required property var modelData
                                        required property int index
                                        readonly property var conflict: shortcutsPage.pendingConflict
                                                                        && shortcutsPage.pendingConflict.id === modelData.id
                                                                        ? shortcutsPage.pendingConflict : null
                                        readonly property bool shadows: modelData.sequence !== ""
                                                                        && keybindings.shadowsTerminalKey(modelData.sequence)
                                        Layout.fillWidth: true
                                        spacing: 0

                                        RowDivider { visible: actionRow.index > 0 }

                                        SettingRow {
                                            title: actionRow.modelData.title
                                            description: actionRow.shadows
                                                         ? "该组合键会拦截终端程序里的同名按键（如 shell 的 Ctrl+W、Alt+B）"
                                                         : ""

                                            Text {
                                                visible: !actionRow.modelData.isDefault
                                                text: "已修改"
                                                font.family: Theme.fontSans
                                                font.pixelSize: 10
                                                color: Theme.accent
                                            }
                                            ShortcutRecorder {
                                                display: actionRow.modelData.display
                                                onCaptured: (seq) => shortcutsPage.apply(actionRow.modelData.id, seq)
                                                onCleared: {
                                                    shortcutsPage.pendingConflict = null
                                                    keybindings.setSequence(actionRow.modelData.id, "")
                                                }
                                            }
                                            GlassButton {
                                                text: ""
                                                variant: "ghost"
                                                implicitWidth: 28
                                                implicitHeight: 28
                                                enabled: !actionRow.modelData.isDefault
                                                opacity: enabled ? 1 : 0
                                                tooltip: "恢复默认：" + actionRow.modelData.defaultDisplay
                                                onClicked: keybindings.resetSequence(actionRow.modelData.id)
                                                fontFamily: "Segoe MDL2 Assets"
                                            }
                                        }

                                        // Inline conflict prompt
                                        Rectangle {
                                            visible: actionRow.conflict !== null
                                            Layout.fillWidth: true
                                            Layout.bottomMargin: 8
                                            implicitHeight: conflictRow.implicitHeight + 12
                                            radius: Theme.radiusSm
                                            color: Qt.rgba(0.66, 0.45, 0.14, 0.08)
                                            border.width: 1
                                            border.color: Qt.rgba(0.66, 0.45, 0.14, 0.28)
                                            RowLayout {
                                                id: conflictRow
                                                anchors.fill: parent
                                                anchors.margins: 6
                                                anchors.leftMargin: 10
                                                spacing: 8
                                                Text {
                                                    Layout.fillWidth: true
                                                    wrapMode: Text.WordWrap
                                                    text: actionRow.conflict
                                                          ? (keybindings.displayText(actionRow.conflict.sequence) + " 已被「"
                                                             + shortcutsPage.titleOf(actionRow.conflict.otherId)
                                                             + "」使用，替换后该操作将不再有快捷键。")
                                                          : ""
                                                    font.family: Theme.fontSans
                                                    font.pixelSize: 11
                                                    color: Theme.warning
                                                }
                                                GlassButton {
                                                    text: "替换"
                                                    variant: "primary"
                                                    implicitHeight: 26
                                                    implicitWidth: 56
                                                    onClicked: shortcutsPage.confirmConflict()
                                                }
                                                GlassButton {
                                                    text: "取消"
                                                    variant: "ghost"
                                                    implicitHeight: 26
                                                    implicitWidth: 50
                                                    onClicked: shortcutsPage.pendingConflict = null
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // ============================================================ 数据与同步
                SettingsPage {
                    SectionTitle { text: "端到端加密云同步" }
                    SectionCard {
                        SettingRow {
                            id: syncStatusRow
                            readonly property bool syncActive: cloudSyncController.loggedIn || cloudSyncController.cloudLinked
                            title: syncStatusRow.syncActive ? ("自动同步已开启：" + cloudSyncController.username) : "未开启云同步"
                            description: syncStatusRow.syncActive
                                         ? (cloudSyncController.lastError !== ""
                                            ? cloudSyncController.lastError
                                            : ("后台静默同步 · " + cloudSyncController.statusText))
                                         : "配置自建零知识同步服务后，所有修改将在后台静默加密同步"
                            Rectangle {
                                visible: syncStatusRow.syncActive
                                width: 8
                                height: 8
                                radius: 4
                                color: cloudSyncController.loggedIn
                                       ? Theme.success
                                       : (cloudSyncController.lastError !== "" ? Theme.danger : Theme.warning)
                            }
                            GlassButton {
                                text: syncStatusRow.syncActive ? "同步账号" : "配置云同步"
                                variant: syncStatusRow.syncActive ? "secondary" : "primary"
                                implicitWidth: 96
                                implicitHeight: 30
                                onClicked: {
                                    root.close()
                                    root.requestOpenCloudSync()
                                }
                            }
                        }
                    }

                    SectionTitle { text: "离线加密备份与迁移" }
                    SectionCard {
                        SettingRow {
                            title: "导出加密备份包"
                            description: "将全部主机、SSH 密钥、命令片段与脚本打包为加密文件 (.kryshvault)"
                            GlassButton {
                                text: "导出…"
                                implicitWidth: 80
                                implicitHeight: 30
                                onClicked: {
                                    root.close()
                                    root.requestExportBundle()
                                }
                            }
                        }
                        RowDivider {}
                        SettingRow {
                            title: "导入备份包"
                            description: "从其他设备导出的 .kryshvault 文件恢复数据"
                            GlassButton {
                                text: "导入…"
                                implicitWidth: 80
                                implicitHeight: 30
                                onClicked: {
                                    root.close()
                                    root.requestImportBundle()
                                }
                            }
                        }
                    }

                    SectionTitle { text: "导入现有 SSH 配置" }
                    SectionCard {
                        SettingRow {
                            title: "从 ~/.ssh 导入"
                            description: "读取 config（主机、端口、用户、ProxyJump）、私钥和 known_hosts，已存在的条目会自动跳过"
                            GlassButton {
                                text: "导入"
                                implicitWidth: 80
                                implicitHeight: 30
                                onClicked: {
                                    root.close()
                                    root.requestImportSsh()
                                }
                            }
                        }
                        RowDivider {}
                        SettingRow {
                            title: "从其他目录导入"
                            description: "选择包含 config / 私钥的文件夹"
                            GlassButton {
                                text: "选择目录…"
                                implicitWidth: 80
                                implicitHeight: 30
                                onClicked: {
                                    root.close()
                                    root.requestImportSshFrom()
                                }
                            }
                        }
                    }
                }

                // ============================================================ 安全
                SettingsPage {
                    SectionTitle { text: "加密库" }
                    SectionCard {
                        SettingRow {
                            title: "修改主密码"
                            description: cloudSyncController.cloudLinked
                                         ? "同时更新云端账号凭据，其他设备需输入新主密码后继续同步"
                                         : "重新包装加密密钥，数据本身无需重新加密"
                            GlassButton {
                                text: "修改…"
                                implicitWidth: 88
                                implicitHeight: 30
                                onClicked: {
                                    root.close()
                                    root.requestChangePassword()
                                }
                            }
                        }
                        RowDivider {}
                        SettingRow {
                            title: "锁定加密库"
                            description: "立即清除内存中的密钥并返回解锁界面"
                                         + (keybindings.labels["app.lockVault"] !== "未设置"
                                            ? "（" + keybindings.labels["app.lockVault"] + "）" : "")
                            GlassButton {
                                text: "立即锁定"
                                variant: "softDanger"
                                implicitWidth: 88
                                implicitHeight: 30
                                onClicked: {
                                    root.close()
                                    vaultController.lockVault()
                                }
                            }
                        }
                        RowDivider { visible: vaultController.hasDpapiCredential }
                        SettingRow {
                            visible: vaultController.hasDpapiCredential
                            title: "免密自动解锁"
                            description: "已用 Windows DPAPI 在本机保存解锁凭据；清除后下次需要输入主密码"
                            GlassButton {
                                text: "清除凭据"
                                implicitWidth: 88
                                implicitHeight: 30
                                onClicked: vaultController.clearDpapiCredential()
                            }
                        }
                    }

                    SectionTitle { text: "关于" }
                    SectionCard {
                        SettingRow {
                            title: "Krysh v0.1.0"
                            description: "Vault ID：" + (vaultController.vaultId || "-")
                            GlassButton {
                                visible: !!vaultController.vaultId
                                text: "复制 ID"
                                variant: "ghost"
                                implicitHeight: 28
                                onClicked: {
                                    idCopyHelper.text = vaultController.vaultId
                                    idCopyHelper.selectAll()
                                    idCopyHelper.copy()
                                    idCopyHelper.text = ""
                                }
                            }
                        }
                    }
                    TextEdit {
                        id: idCopyHelper
                        visible: false
                    }
                }
            }
        }
    }
}
