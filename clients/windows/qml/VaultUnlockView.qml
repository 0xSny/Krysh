import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Item {
    id: root
    required property var vaultController
    required property var cloudSyncController

    property bool recoveryMode: false
    property bool cloudRestoreMode: false
    property string localError: ""

    Connections {
        target: vaultController
        function onStateChanged() {
            if (vaultController.unlocked) {
                passwordField.text = ""
                confirmField.text = ""
            }
        }
    }
    readonly property string activeRecoveryKey: vaultController.pendingRecoveryKey

    // KDF-backed unlock blocks the UI thread for a moment: flip to a busy label first and run the
    // work on the next timer tick so the user sees feedback instead of a frozen window.
    property bool busy: false
    property var pendingWork: null
    function runBusy(work) {
        if (busy) return
        busy = true
        pendingWork = work
        busyTimer.restart()
    }
    Timer {
        id: busyTimer
        interval: 50
        onTriggered: {
            const work = root.pendingWork
            root.pendingWork = null
            try {
                if (work) work()
            } finally {
                root.busy = false
                root.focusInput()
            }
        }
    }

    function focusInput() {
        if (!root.visible || activeRecoveryKey !== "") return
        if (root.cloudRestoreMode && !vaultController.vaultExists && cloudUrlField.text === "") {
            cloudUrlField.forceActiveFocus()
        } else {
            passwordField.forceActiveFocus()
            passwordField.selectAll()
        }
    }

    onVisibleChanged: if (visible) Qt.callLater(focusInput)
    onRecoveryModeChanged: Qt.callLater(focusInput)
    onCloudRestoreModeChanged: Qt.callLater(focusInput)

    Component.onCompleted: {
        // "Remember with DPAPI" promises password-less unlock on next launch: honour it at startup
        // (only at startup - after an explicit lock the user must unlock deliberately).
        if (vaultController.vaultExists && vaultController.hasDpapiCredential && !vaultController.unlocked) {
            runBusy(function() { vaultController.unlockWithDpapi() })
        } else {
            Qt.callLater(focusInput)
        }
    }

    Image {
        anchors.fill: parent
        source: "qrc:/qt/qml/Krysh/assets/liquid_glass_bg.png"
        fillMode: Image.PreserveAspectCrop
        opacity: 0.16
    }

    // Horizontal shake of the card for a rejected password / key.
    function shake() {
        if (Theme.motionEnabled) cardShake.restart()
    }

    GlassCard {
        id: unlockCard
        anchors.centerIn: parent
        width: 420
        height: cardContent.implicitHeight + 64
        fillColor: Theme.surfaceGlassStrong
        showShadow: true
        // Grow / shrink smoothly when an error line or the confirm field appears.
        Behavior on height { NumberAnimation { duration: Theme.motionNormal; easing.type: Theme.easeMove } }

        transform: Translate { id: cardShakeOffset }
        SequentialAnimation {
            id: cardShake
            NumberAnimation { target: cardShakeOffset; property: "x"; to: -8; duration: 45; easing.type: Easing.OutQuad }
            NumberAnimation { target: cardShakeOffset; property: "x"; to: 7; duration: 70; easing.type: Easing.InOutQuad }
            NumberAnimation { target: cardShakeOffset; property: "x"; to: -4; duration: 60; easing.type: Easing.InOutQuad }
            NumberAnimation { target: cardShakeOffset; property: "x"; to: 2; duration: 50; easing.type: Easing.InOutQuad }
            NumberAnimation { target: cardShakeOffset; property: "x"; to: 0; duration: 45; easing.type: Easing.OutQuad }
        }

        ColumnLayout {
            id: cardContent
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.margins: 32
            spacing: 16

            RowLayout {
                Layout.fillWidth: true
                spacing: 14

                Image {
                    source: "qrc:/qt/qml/Krysh/assets/krysh_app_icon.png"
                    Layout.preferredWidth: 42
                    Layout.preferredHeight: 42
                    fillMode: Image.PreserveAspectFit
                }

                ColumnLayout {
                    spacing: 2
                    Text {
                        text: "Krysh"
                        font.family: Theme.fontSans
                        font.pixelSize: 22
                        font.weight: Font.Bold
                        color: Theme.textPrimary
                    }
                    Text {
                        text: activeRecoveryKey !== ""
                              ? "请妥善离线备份恢复密钥"
                              : (vaultController.vaultExists
                                 ? "解锁端到端加密主机库"
                                 : (root.cloudRestoreMode ? "从云端零知识备份恢复" : "初始化零知识加密密钥库"))
                        font.family: Theme.fontSans
                        font.pixelSize: 13
                        color: Theme.textSecondary
                    }
                }
            }

            // Created recovery key notice
            ColumnLayout {
                visible: activeRecoveryKey !== ""
                Layout.fillWidth: true
                spacing: 12

                Rectangle {
                    Layout.fillWidth: true
                    implicitHeight: rkText.implicitHeight + 24
                    radius: Theme.radiusMd
                    color: Theme.accentSoft
                    border.width: 1
                    border.color: Qt.rgba(0.01, 0.52, 0.78, 0.25)

                    Text {
                        id: rkText
                        anchors.fill: parent
                        anchors.margins: 12
                        text: activeRecoveryKey
                        wrapMode: Text.WrapAnywhere
                        font.family: Theme.fontMono
                        font.pixelSize: 13
                        font.weight: Font.Medium
                        color: Theme.textPrimary
                    }
                }

                Text {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: "若遗忘主密码，此恢复密钥是找回全部 SSH 私钥与主机配置的唯一凭证，服务端与本地均不保存明文。"
                    font.family: Theme.fontSans
                    font.pixelSize: 12
                    color: Theme.textSecondary
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 10
                    GlassButton {
                        id: copyRkBtn
                        property bool copied: false
                        text: copied ? "已复制 ✓" : "复制恢复密钥"
                        Layout.fillWidth: true
                        onClicked: {
                            rkHelper.text = activeRecoveryKey
                            rkHelper.selectAll()
                            rkHelper.copy()
                            rkHelper.text = ""
                            copied = true
                            copiedTimer.restart()
                        }
                        Timer {
                            id: copiedTimer
                            interval: 2000
                            onTriggered: copyRkBtn.copied = false
                        }
                    }
                    GlassButton {
                        text: "已备份，进入工作台"
                        variant: "primary"
                        Layout.fillWidth: true
                        onClicked: vaultController.acknowledgeRecoveryKey()
                    }
                }

                TextEdit {
                    id: rkHelper
                    visible: false
                }
            }

            // Normal Create / Unlock / Cloud Restore Form
            ColumnLayout {
                visible: activeRecoveryKey === ""
                Layout.fillWidth: true
                spacing: 12

                GlassTextField {
                    id: cloudUrlField
                    visible: !vaultController.vaultExists && root.cloudRestoreMode
                    Layout.fillWidth: true
                    implicitHeight: 38
                    text: cloudSyncController.serverUrl
                    placeholderText: "同步服务端地址 (https://...)"
                    font.family: Theme.fontMono
                }

                GlassTextField {
                    id: cloudUserField
                    visible: !vaultController.vaultExists && root.cloudRestoreMode
                    Layout.fillWidth: true
                    implicitHeight: 38
                    text: cloudSyncController.username
                    placeholderText: "云端同步用户名"
                }

                GlassTextField {
                    id: passwordField
                    Layout.fillWidth: true
                    implicitHeight: 40
                    echoMode: root.recoveryMode ? TextInput.Normal : TextInput.Password
                    placeholderText: root.recoveryMode
                                     ? "输入恢复密钥 (XXXX-XXXX-...)"
                                     : (vaultController.vaultExists || root.cloudRestoreMode
                                        ? "输入主密码"
                                        : "设置主密码（至少 4 位）")
                    font.family: root.recoveryMode ? Theme.fontMono : Theme.fontSans
                    Keys.onReturnPressed: if (submitBtn.enabled) submitBtn.clicked()
                    Keys.onEnterPressed: if (submitBtn.enabled) submitBtn.clicked()
                }

                GlassTextField {
                    id: confirmField
                    visible: !vaultController.vaultExists && !root.cloudRestoreMode
                    Layout.fillWidth: true
                    implicitHeight: 40
                    echoMode: TextInput.Password
                    placeholderText: "再次确认主密码"
                    font.family: Theme.fontSans
                    Keys.onReturnPressed: if (submitBtn.enabled) submitBtn.clicked()
                    Keys.onEnterPressed: if (submitBtn.enabled) submitBtn.clicked()
                }

                CheckBox {
                    id: dpapiCheck
                    visible: !root.recoveryMode
                    checked: true
                    text: "使用 Windows DPAPI 保护凭据（下次免密自动解锁）"
                    font.family: Theme.fontSans
                    font.pixelSize: 12
                    indicator: Rectangle {
                        implicitWidth: 16
                        implicitHeight: 16
                        x: dpapiCheck.leftPadding
                        y: parent.height / 2 - height / 2
                        radius: 4
                        color: dpapiCheck.checked ? Theme.accent : "#FFFFFF"
                        border.width: 1
                        border.color: dpapiCheck.checked ? Theme.accent : Theme.borderSubtle

                        Text {
                            anchors.centerIn: parent
                            visible: dpapiCheck.checked
                            text: "✓"
                            font.pixelSize: 11
                            font.weight: Font.Bold
                            color: "#FFFFFF"
                        }
                    }
                    contentItem: Text {
                        text: dpapiCheck.text
                        font: dpapiCheck.font
                        color: Theme.textSecondary
                        verticalAlignment: Text.AlignVCenter
                        leftPadding: dpapiCheck.indicator.width + dpapiCheck.spacing
                    }
                }

                GlassButton {
                    visible: vaultController.vaultExists && vaultController.hasDpapiCredential && !root.recoveryMode
                    text: "清除本机 DPAPI 自动解锁凭据"
                    variant: "ghost"
                    Layout.fillWidth: true
                    implicitHeight: 28
                    fontSize: 11
                    onClicked: vaultController.clearDpapiCredential()
                }

                Text {
                    id: errLabel
                    visible: text !== ""
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: root.localError !== ""
                          ? root.localError
                          : (root.cloudRestoreMode ? cloudSyncController.lastError : vaultController.lastError)
                    font.family: Theme.fontSans
                    font.pixelSize: 12
                    color: Theme.danger
                }

                GlassButton {
                    id: submitBtn
                    Layout.fillWidth: true
                    implicitHeight: 40
                    variant: "primary"
                    enabled: !root.busy && !(root.cloudRestoreMode && cloudSyncController.syncing)
                    text: {
                        if (root.busy) {
                            return vaultController.vaultExists ? "正在解锁…" : "正在初始化…"
                        }
                        if (!vaultController.vaultExists) {
                            if (root.cloudRestoreMode) {
                                return cloudSyncController.syncing ? "正在从云端恢复..." : "从云端恢复并解锁"
                            }
                            return "创建并加密初始化 Vault"
                        }
                        return root.recoveryMode ? "使用恢复密钥解锁" : "解锁 Vault"
                    }
                    onClicked: {
                        root.localError = ""
                        if (vaultController.vaultExists && passwordField.text === "") {
                            root.localError = root.recoveryMode ? "请输入恢复密钥" : "请输入主密码"
                            passwordField.forceActiveFocus()
                            root.shake()
                            return
                        }
                        root.runBusy(function() { submitBtn.submitWork() })
                    }

                    function submitWork() {
                        if (!vaultController.vaultExists) {
                            if (root.cloudRestoreMode) {
                                cloudSyncController.restoreFromCloud(
                                    cloudUrlField.text,
                                    cloudUserField.text,
                                    passwordField.text,
                                    dpapiCheck.checked)
                                return
                            }
                            if (passwordField.text !== confirmField.text) {
                                root.localError = "两次输入的主密码不一致"
                                root.shake()
                                return
                            }
                            const rk = vaultController.createVault(passwordField.text, dpapiCheck.checked)
                            if (rk !== "") {
                                passwordField.text = ""
                                confirmField.text = ""
                            }
                        } else if (root.recoveryMode) {
                            if (vaultController.unlockWithRecoveryKey(passwordField.text)) {
                                passwordField.text = ""
                            } else {
                                root.shake()
                            }
                        } else {
                            if (vaultController.unlockWithPassword(passwordField.text, dpapiCheck.checked)) {
                                passwordField.text = ""
                            } else {
                                root.shake()
                            }
                        }
                    }
                }

                GlassButton {
                    visible: !vaultController.vaultExists
                    Layout.fillWidth: true
                    variant: "ghost"
                    text: root.cloudRestoreMode ? "返回新建本地加密库" : "已有同步账号？从云端恢复 Vault"
                    onClicked: {
                        root.cloudRestoreMode = !root.cloudRestoreMode
                        root.localError = ""
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    visible: vaultController.vaultExists

                    GlassButton {
                        visible: vaultController.hasDpapiCredential && !root.recoveryMode
                        enabled: !root.busy
                        text: "本机 DPAPI 一键解锁"
                        Layout.fillWidth: true
                        onClicked: root.runBusy(function() { vaultController.unlockWithDpapi() })
                    }

                    GlassButton {
                        text: root.recoveryMode ? "返回主密码解锁" : "忘记密码？使用恢复密钥"
                        variant: "ghost"
                        Layout.fillWidth: true
                        onClicked: {
                            root.recoveryMode = !root.recoveryMode
                            passwordField.text = ""
                            root.localError = ""
                        }
                    }
                }
            }
        }
    }
}
