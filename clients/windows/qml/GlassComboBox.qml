import QtQuick
import QtQuick.Controls

ComboBox {
    id: control
    property string placeholderText: ""

    implicitHeight: 36
    leftPadding: 11
    rightPadding: 28
    font.family: Theme.fontSans
    font.pixelSize: 13

    indicator: Text {
        anchors.right: parent.right
        anchors.rightMargin: 10
        anchors.verticalCenter: parent.verticalCenter
        text: "▾"
        font.family: Theme.fontSans
        font.pixelSize: 11
        color: Theme.textSecondary
    }

    contentItem: Text {
        leftPadding: 0
        rightPadding: 4
        text: control.displayText !== "" ? control.displayText : control.placeholderText
        font: control.font
        color: control.displayText !== "" ? Theme.textPrimary : Theme.textMuted
        elide: Text.ElideRight
        verticalAlignment: Text.AlignVCenter
    }

    background: Rectangle {
        radius: Theme.radiusSm
        color: control.down ? "#F8FAFC" : "#FFFFFF"
        border.width: (control.activeFocus || control.popup.visible) ? 1.5 : 1
        border.color: (control.activeFocus || control.popup.visible) ? Theme.borderFocus : Theme.borderSubtle
    }

    delegate: ItemDelegate {
        id: itemDel
        width: control.popup.width - 8
        height: 32
        padding: 0
        required property var modelData
        required property int index
        highlighted: control.highlightedIndex === itemDel.index

        readonly property string itemText: {
            if (!control.textRole) return String(modelData)
            return modelData && modelData[control.textRole] !== undefined
                   ? String(modelData[control.textRole])
                   : String(modelData)
        }

        contentItem: Text {
            leftPadding: 10
            rightPadding: 10
            text: itemDel.itemText
            font.family: control.font.family
            font.pixelSize: control.font.pixelSize
            font.weight: control.currentIndex === itemDel.index ? Font.DemiBold : Font.Normal
            color: control.currentIndex === itemDel.index ? Theme.accent : Theme.textPrimary
            elide: Text.ElideRight
            verticalAlignment: Text.AlignVCenter
        }

        background: Rectangle {
            radius: Theme.radiusSm
            color: control.currentIndex === itemDel.index
                   ? Theme.accentSoft
                   : (itemDel.highlighted || itemDel.hovered ? Theme.surfaceHover : "transparent")
        }
    }

    popup: Popup {
        y: control.height + 4
        width: control.width
        implicitHeight: Math.min(240, popupList.contentHeight + 8)
        padding: 4

        contentItem: ListView {
            id: popupList
            clip: true
            implicitHeight: contentHeight
            model: control.popup.visible ? control.delegateModel : null
            currentIndex: control.highlightedIndex
            ScrollIndicator.vertical: ScrollIndicator {}
        }

        background: Rectangle {
            radius: Theme.radiusMd
            color: "#FFFFFF"
            border.width: 1
            border.color: Theme.borderGlass
        }
    }
}
