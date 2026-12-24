import AppIntents
import SwiftUI
import WidgetKit

// Control Center button (iOS 18), Home Screen and Lock Screen widget (iOS 17). Both only draw; connecting is VpnToggle.swift.

@main
struct AjkWidgetMain {
    @MainActor static func main() {
        if #available(iOS 18.0, *) { AjkBundle18.main() } else { AjkBundle17.main() }
    }
}

@available(iOS 18.0, *)
struct AjkBundle18: WidgetBundle {
    var body: some Widget {
        AjkVpnWidget()
        AjkControl()
    }
}

struct AjkBundle17: WidgetBundle {
    var body: some Widget { AjkVpnWidget() }
}

// ------------------------------------------------------------------ Control Center, Lock Screen button, Action button

@available(iOS 18.0, *)
struct AjkControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: VpnWidgets.controlKind, provider: AjkControlValue()) { isOn in
            ControlWidgetToggle("AJKVPN", isOn: isOn, action: AjkSetVpnIntent()) { on in
                Label(on ? "Connected" : "Off", systemImage: on ? "checkmark.shield.fill" : "shield.slash")
            }
            .tint(.green)
        }
        .displayName("AJKVPN")
        .description("Connect or disconnect the VPN.")
    }
}

@available(iOS 18.0, *)
struct AjkControlValue: ControlValueProvider {
    var previewValue: Bool { false }

    func currentValue() async throws -> Bool {
        await withCheckedContinuation { c in VpnToggle.read { on, _ in c.resume(returning: on) } }
    }
}

// ------------------------------------------------------------------ widget

struct AjkEntry: TimelineEntry {
    let date: Date
    let isOn: Bool
    let name: String
}

struct AjkTimeline: TimelineProvider {
    func placeholder(in context: Context) -> AjkEntry { AjkEntry(date: Date(), isOn: false, name: "AJKVPN") }

    func getSnapshot(in context: Context, completion: @escaping (AjkEntry) -> Void) {
        VpnToggle.read { on, name in completion(AjkEntry(date: Date(), isOn: on, name: name)) }
    }

    /// The app and the tunnel ask for a new picture on every change; every 15 minutes in case one was missed.
    func getTimeline(in context: Context, completion: @escaping (Timeline<AjkEntry>) -> Void) {
        VpnToggle.read { on, name in
            let e = AjkEntry(date: Date(), isOn: on, name: name)
            completion(Timeline(entries: [e], policy: .after(Date().addingTimeInterval(15 * 60))))
        }
    }
}

struct AjkVpnWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: VpnWidgets.widgetKind, provider: AjkTimeline()) { entry in
            AjkWidgetView(entry: entry)
        }
        .configurationDisplayName("AJKVPN")
        .description("Connect or disconnect with one tap.")
        .supportedFamilies([.systemSmall, .accessoryCircular])
    }
}

struct AjkWidgetView: View {
    @Environment(\.widgetFamily) private var family
    let entry: AjkEntry

    private var icon: String { entry.isOn ? "checkmark.shield.fill" : "power" }

    var body: some View {
        Button(intent: AjkFlipVpnIntent()) {
            if family == .accessoryCircular {
                ZStack {
                    AccessoryWidgetBackground()
                    Image(systemName: icon).font(.title2)
                }
            } else {
                VStack(spacing: 8) {
                    Image(systemName: icon)
                        .font(.system(size: 30, weight: .bold))
                        .foregroundStyle(.white)
                        .frame(width: 66, height: 66)
                        .background(Circle().fill(entry.isOn ? Color.green : Color.red))
                    Text(entry.isOn ? "Connected" : "Tap to connect").font(.footnote.bold())
                    Text(entry.name).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .buttonStyle(.plain)
        .containerBackground(for: .widget) { Color(.systemBackground) }
    }
}
