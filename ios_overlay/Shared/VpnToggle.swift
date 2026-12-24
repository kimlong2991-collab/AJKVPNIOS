import AppIntents
import Foundation
import NetworkExtension

/// Connect / disconnect without opening the app: Control Center (iOS 18), widget (iOS 17), Shortcuts and Siri (iOS 16).
/// In the app and in the widget extension. The server is the one chosen in the app (VpnBridge.prepare keeps it in the VPN
/// configuration).
enum VpnToggle {
    static func isOn(_ s: NEVPNStatus) -> Bool { s == .connected || s == .connecting || s == .reasserting }

    /// For drawing: on / off and the server's name. Never writes anything.
    static func read(_ done: @escaping (Bool, String) -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { list, _ in
            // the widget's process may not be shown the app's configuration: then the tunnel's own interface tells
            guard let m = list?.first else { done(tunnelUp(), "AJKVPN"); return }
            let s = m.connection.status
            done(isOn(s) || (s == .invalid && tunnelUp()), m.localizedDescription ?? "AJKVPN")
        }
    }

    /// An interface with the tunnel's address exists (PacketTunnelProvider.settings).
    static func tunnelUp() -> Bool {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return false }
        defer { freeifaddrs(list) }
        var p = list
        while let a = p {
            if let sa = a.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET),
               String(cString: a.pointee.ifa_name).hasPrefix("utun") {
                var sin = sockaddr_in()
                memcpy(&sin, sa, MemoryLayout<sockaddr_in>.size)
                if sin.sin_addr.s_addr == inet_addr("10.233.0.2") { return true }
            }
            p = a.pointee.ifa_next
        }
        return false
    }

    @available(iOS 16.0, *)
    static func set(_ on: Bool) async throws {
        guard let m = try await NETunnelProviderManager.loadAllFromPreferences().first,
              let conf = (m.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["config"] as? String,
              !conf.isEmpty else { throw VpnToggleError.noServer }
        defer { VpnWidgets.reload() }
        if !on {
            m.connection.stopVPNTunnel()
            await waitFor(3) { m.connection.status == .disconnected || m.connection.status == .invalid }
            return
        }
        if isOn(m.connection.status) { return }
        if m.connection.status == .disconnecting { await waitFor(3) { m.connection.status == .disconnected } }
        if !m.isEnabled {                                   // another VPN app was used meanwhile
            m.isEnabled = true
            try await m.saveToPreferences()
            try await m.loadFromPreferences()
        }
        try m.connection.startVPNTunnel()
        await waitFor(1) { isOn(m.connection.status) }
        await waitFor(12) { m.connection.status != .connecting }
        if !isOn(m.connection.status) { throw VpnToggleError.failed }
    }

    @available(iOS 16.0, *)
    static func flip() async throws {
        let m = try await NETunnelProviderManager.loadAllFromPreferences().first
        try await set(!isOn(m?.connection.status ?? .invalid))
    }

    @available(iOS 16.0, *)
    private static func waitFor(_ seconds: Double, _ until: () -> Bool) async {
        let end = Date().addingTimeInterval(seconds)
        while !until() && Date() < end { try? await Task.sleep(nanoseconds: 100_000_000) }
    }
}

@available(iOS 16.0, *)
enum VpnToggleError: Error, CustomLocalizedStringResourceConvertible {
    case noServer, failed
    var localizedStringResource: LocalizedStringResource {
        switch self {
        case .noServer: return "Open AJKVPN and connect once first"
        case .failed: return "AJKVPN could not connect"
        }
    }
}

// LiveActivityIntent: iOS runs perform() in the app's own process (started in the background when needed). Only there the
// VPN configuration is sure to be readable; the widget extension just draws.

/// The Control Center button.
@available(iOS 18.0, *)
struct AjkSetVpnIntent: SetValueIntent, LiveActivityIntent {
    static var title: LocalizedStringResource = "Turn AJKVPN on or off"
    static var isDiscoverable: Bool = false

    @Parameter(title: "Connected")
    var value: Bool

    init() {}

    func perform() async throws -> some IntentResult {
        try await VpnToggle.set(value)
        return .result()
    }
}

/// The button in the widget.
@available(iOS 17.0, *)
struct AjkFlipVpnIntent: LiveActivityIntent {
    static var title: LocalizedStringResource = "Switch AJKVPN"
    static var isDiscoverable: Bool = false

    init() {}

    func perform() async throws -> some IntentResult {
        try await VpnToggle.flip()
        return .result()
    }
}
