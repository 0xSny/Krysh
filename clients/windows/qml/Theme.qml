pragma Singleton
import QtQuick

QtObject {
    readonly property string fontSans: "Microsoft YaHei UI"
    readonly property string fontMono: "Cascadia Code"

    readonly property color windowTint: Qt.rgba(0.965, 0.970, 0.976, 0.84)
    readonly property color surfaceGlass: Qt.rgba(1.0, 1.0, 1.0, 0.78)
    readonly property color surfaceGlassStrong: Qt.rgba(1.0, 1.0, 1.0, 0.94)
    readonly property color surfaceGlassSubtle: Qt.rgba(0.975, 0.978, 0.984, 0.76)
    readonly property color surfaceHover: Qt.rgba(0.08, 0.11, 0.16, 0.05)
    readonly property color surfaceSelected: Qt.rgba(0.08, 0.11, 0.16, 0.09)

    readonly property color borderGlass: Qt.rgba(0.08, 0.11, 0.16, 0.14)
    readonly property color borderSubtle: Qt.rgba(0.08, 0.11, 0.16, 0.16)
    readonly property color borderFocus: "#3B5570"

    readonly property color textPrimary: "#1E293B"
    readonly property color textSecondary: "#475569"
    readonly property color textMuted: "#64748B"

    readonly property color accent: "#2F4A66"
    readonly property color accentHover: "#243A52"
    readonly property color accentSoft: Qt.rgba(0.18, 0.29, 0.40, 0.08)

    readonly property color success: "#2E7D63"
    readonly property color warning: "#A87424"
    readonly property color danger: "#B23A48"
    readonly property color dangerSoft: Qt.rgba(0.70, 0.23, 0.28, 0.08)

    readonly property int radiusLg: 10
    readonly property int radiusMd: 8
    readonly property int radiusSm: 6

    // Motion. Main.qml mirrors Windows' "Animation effects" setting into motionEnabled; when it is
    // off every duration collapses to 0 so transitions jump straight to their end state.
    property bool motionEnabled: true
    readonly property int motionFast: motionEnabled ? 120 : 0
    readonly property int motionNormal: motionEnabled ? 180 : 0
    readonly property int motionSlow: motionEnabled ? 240 : 0
    readonly property int easeEnter: Easing.OutCubic
    readonly property int easeExit: Easing.InCubic
    readonly property int easeMove: Easing.OutQuart
}
