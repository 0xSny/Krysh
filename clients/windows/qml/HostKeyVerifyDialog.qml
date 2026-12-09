import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Dialog {
    id: root
    required property var sessionManager
    required property var sftpController
    required property var portForwardController
    required property var remoteOpsController
    modal: true
    closePolicy: Popup.NoAutoClose
    anchors.centerIn: Overlay.overlay
    width: 500
    padding: 24

    Overlay.modal: Rectangle {
        color: Qt.rgba(0.06, 0.09, 0.14, 0.24)
    }

    property string sourceKind: "ssh" // "ssh" | "sftp" | "tunnel" | "remoteOps"
    property string tabId: ""
    property string requestId: ""
    property int verifyStatus: 1 // 1 = UnknownFirstTime, 2 = MismatchDanger
    property string hostName: ""
    property int hostPort: 22
    property string algorithm: ""
    property string fingerprint: ""
    property string expectedFingerprint: ""
    property var pendingQueue: []
    property bool showingPrompt: false

    function showNext() {
        if (pendingQueue.length === 0) {
            showingPrompt = false
            close()
            return
        }
        const item = pendingQueue[0]
        pendingQueue = pendingQueue.slice(1)
        sourceKind = item.srcKind
        tabId = item.tid
        requestId = item.reqId || ""
        verifyStatus = item.status
        hostName = item.host
        hostPort = item.port
        algorithm = item.alg
        fingerprint = item.fp
        expectedFingerprint = item.expFp
        showingPrompt = true
        if (!opened) {
            open()
        }
    }

    function clearQueue() {
        pendingQueue = []
        showingPrompt = false
        close()
    }

    function dismissRequest(srcKind, reqId) {
        const rid = reqId !== undefined && reqId !== null ? String(reqId) : ""
        pendingQueue = pendingQueue.filter(function(item) {
            return !(item.srcKind === srcKind && item.reqId === rid)
        })
        if (showingPrompt && sourceKind === srcKind && requestId === rid) {
            showNext()
        }
    }

    function present(tid, status, host, port, alg, fp, expFp, srcKind, reqId) {
        const nextItem = {
            tid: tid || "",
            reqId: reqId !== undefined && reqId !== null ? String(reqId) : "",
            status: status,
            host: host,
            port: port,
            alg: alg,
            fp: fp,
            expFp: expFp || "",
            srcKind: srcKind || "ssh"
        }
        pendingQueue = pendingQueue.concat([nextItem])
        if (!showingPrompt) {
            showNext()
        }
    }

    background: GlassCard {
        fillColor: Theme.surfaceGlassStrong
        borderColor: verifyStatus === 2 ? Theme.danger : Theme.borderGlass
        radius: Theme.radiusLg
        showShadow: true
    }

    contentItem: ColumnLayout {
        spacing: 14

        Text {
            text: verifyStatus === 2
                  ? "警告：远程主机公钥已变更（潜在 MITM 风险）"
                  : "首次连接：确认远程主机指纹"
            font.family: Theme.fontSans
            font.pixelSize: 16
            font.weight: Font.Bold
            color: verifyStatus === 2 ? Theme.danger : Theme.textPrimary
        }

        Text {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: verifyStatus === 2
                  ? ("目标 " + hostName + ":" + hostPort + " 返回的密钥与 Known Hosts 记录不一致！除非服务器刚刚重装或更换了主机密钥，否则请立即拒绝连接。")
                  : ("正在首次连接 " + hostName + ":" + hostPort + " (" + algorithm + ")，请核对以下 SHA256 指纹：")
            font.family: Theme.fontSans
            font.pixelSize: 13
            color: Theme.textSecondary
        }

        Rectangle {
            Layout.fillWidth: true
            implicitHeight: fpCol.implicitHeight + 20
            radius: Theme.radiusMd
            color: verifyStatus === 2 ? Theme.dangerSoft : Theme.accentSoft

            ColumnLayout {
                id: fpCol
                anchors.fill: parent
                anchors.margins: 10
                spacing: 6

                Text {
                    text: "当前远端指纹：" + fingerprint
                    Layout.fillWidth: true
                    wrapMode: Text.WrapAnywhere
                    font.family: Theme.fontMono
                    font.pixelSize: 12
                    color: Theme.textPrimary
                }
                Text {
                    visible: verifyStatus === 2 && expectedFingerprint !== ""
                    text: "本地已存指纹：" + expectedFingerprint
                    Layout.fillWidth: true
                    wrapMode: Text.WrapAnywhere
                    font.family: Theme.fontMono
                    font.pixelSize: 12
                    color: Theme.danger
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 10
            Item { Layout.fillWidth: true }
            GlassButton {
                text: "拒绝并断开"
                onClicked: {
                    if (sourceKind === "sftp") {
                        sftpController.resolveHostKeyVerification(false, false)
                    } else if (sourceKind === "tunnel") {
                        portForwardController.resolveHostKeyVerification(Number(requestId), false, false)
                    } else if (sourceKind === "remoteOps") {
                        remoteOpsController.resolveHostKeyVerification(Number(requestId), false, false)
                    } else {
                        sessionManager.resolveHostKeyVerification(tabId, false, false)
                    }
                    root.showNext()
                }
            }
            GlassButton {
                text: verifyStatus === 2 ? "仍信任并覆盖记录" : "信任并保存到 Known Hosts"
                variant: verifyStatus === 2 ? "danger" : "primary"
                onClicked: {
                    if (sourceKind === "sftp") {
                        sftpController.resolveHostKeyVerification(true, true)
                    } else if (sourceKind === "tunnel") {
                        portForwardController.resolveHostKeyVerification(Number(requestId), true, true)
                    } else if (sourceKind === "remoteOps") {
                        remoteOpsController.resolveHostKeyVerification(Number(requestId), true, true)
                    } else {
                        sessionManager.resolveHostKeyVerification(tabId, true, true)
                    }
                    root.showNext()
                }
            }
        }
    }
}
