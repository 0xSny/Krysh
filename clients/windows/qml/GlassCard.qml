import QtQuick

Item {
    id: root
    property int radius: Theme.radiusLg
    property color fillColor: Theme.surfaceGlass
    property color borderColor: Theme.borderGlass
    property bool showShadow: false
    default property alias contentData: contentLayer.data

    Rectangle {
        visible: root.showShadow
        anchors.fill: cardBg
        anchors.margins: -3
        anchors.topMargin: 0
        anchors.bottomMargin: -5
        radius: root.radius + 3
        color: Qt.rgba(0.05, 0.08, 0.14, 0.03)
        z: -2
    }

    Rectangle {
        visible: root.showShadow
        anchors.fill: cardBg
        anchors.margins: -1
        anchors.topMargin: 1
        anchors.bottomMargin: -2
        radius: root.radius + 1
        color: Qt.rgba(0.05, 0.08, 0.14, 0.05)
        z: -1
    }

    Rectangle {
        id: cardBg
        anchors.fill: parent
        radius: root.radius
        color: root.fillColor
        border.width: 1
        border.color: root.borderColor
    }

    Item {
        id: contentLayer
        anchors.fill: parent
    }
}
