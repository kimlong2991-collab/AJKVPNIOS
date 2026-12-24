import Foundation
import WidgetKit

/// Names of the widget and the Control Center button, and "show the new state now". In the app, the widget and the tunnel.
enum VpnWidgets {
    static let widgetKind = "AjkVpnWidget"
    static let controlKind = "AjkVpnControl"

    static func reload() {
        if #available(iOS 14.0, *) { WidgetCenter.shared.reloadAllTimelines() }
        if #available(iOS 18.0, *) { ControlCenter.shared.reloadAllControls() }
    }
}
