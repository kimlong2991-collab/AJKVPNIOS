import AppIntents

/// Shortcuts app, Siri, Action button, Back Tap (iOS 16 and newer).
@available(iOS 16.0, *)
struct AjkConnectIntent: AppIntent {
    static var title: LocalizedStringResource = "Connect AJKVPN"
    static var description = IntentDescription("Connects to the server chosen in AJKVPN.")

    func perform() async throws -> some IntentResult {
        try await VpnToggle.set(true)
        return .result()
    }
}

@available(iOS 16.0, *)
struct AjkDisconnectIntent: AppIntent {
    static var title: LocalizedStringResource = "Disconnect AJKVPN"
    static var description = IntentDescription("Turns the VPN off.")

    func perform() async throws -> some IntentResult {
        try await VpnToggle.set(false)
        return .result()
    }
}

@available(iOS 16.0, *)
struct AjkToggleIntent: AppIntent {
    static var title: LocalizedStringResource = "Turn AJKVPN on or off"
    static var description = IntentDescription("Connects, or disconnects when the VPN is on.")

    func perform() async throws -> some IntentResult {
        try await VpnToggle.flip()
        return .result()
    }
}

@available(iOS 17.0, *)
struct AjkShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: AjkConnectIntent(), phrases: ["Connect \(.applicationName)"],
                    shortTitle: "Connect", systemImageName: "power")
        AppShortcut(intent: AjkDisconnectIntent(), phrases: ["Disconnect \(.applicationName)"],
                    shortTitle: "Disconnect", systemImageName: "stop.fill")
        AppShortcut(intent: AjkToggleIntent(), phrases: ["Toggle \(.applicationName)"],
                    shortTitle: "On / Off", systemImageName: "arrow.triangle.2.circlepath")
    }
}
