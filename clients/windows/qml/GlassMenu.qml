import QtQuick
import QtQuick.Controls

// Light context menu matching the glass theme. Use GlassMenuItem / GlassMenuSeparator inside.
Menu {
    padding: 4
    background: Rectangle {
        implicitWidth: 196
        radius: Theme.radiusMd
        color: "#FFFFFF"
        border.width: 1
        border.color: Theme.borderGlass
    }
}
