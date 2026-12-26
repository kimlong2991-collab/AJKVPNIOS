import Flutter
import UIKit
import NetworkExtension
import CryptoKit
import Security
import Ajkcore

/// Flutter <-> native: VPN control, latency probe, link crypto (locked links L1 / device key L2).
final class VpnBridge: NSObject, FlutterStreamHandler {
    static let shared = VpnBridge()
    private var manager: NETunnelProviderManager?
    private var sink: FlutterEventSink?
    private var timer: Timer?
    private var lastError: String?
    private var observer: NSObjectProtocol?
    private var shownStatus: NEVPNStatus?
    private var saving = false                          // a configuration is being written: wait, two writers get "stale"

    func register(_ messenger: FlutterBinaryMessenger) {
        FlutterMethodChannel(name: "ajk/vpn", binaryMessenger: messenger).setMethodCallHandler { [weak self] call, result in self?.handle(call, result) }
        FlutterEventChannel(name: "ajk/vpn/events", binaryMessenger: messenger).setStreamHandler(self)
    }

    // ------------------------------------------------------------------ stream
    func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
        sink = events
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in self?.push() }
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in self?.push() }
        load { [weak self] _ in self?.push() }
        return nil
    }

    func onCancel(withArguments arguments: Any?) -> FlutterError? {
        sink = nil; timer?.invalidate(); timer = nil
        if let o = observer { NotificationCenter.default.removeObserver(o) }
        return nil
    }

    private func statusName(_ s: NEVPNStatus) -> String {
        switch s {
        case .connected: return "connected"
        case .connecting, .reasserting: return "connecting"
        case .disconnecting: return "disconnecting"
        default: return "idle"
        }
    }

    /// Status + traffic for Flutter, every second while the app is open. Traffic comes from the extension (Go core byte
    /// counters) over sendProviderMessage; when that reply is missing, late or empty (seen on some iPhones / sideloaded
    /// builds), the counters of the tunnel interface itself (utun with 10.233.0.2) are used, read here with getifaddrs.
    private func push() {
        guard let m = manager, let sink = sink else { return }
        let st = m.connection.status
        if st != shownStatus { shownStatus = st; VpnWidgets.reload() }      // Control Center button and widget
        let base: [String: Any] = ["status": statusName(st)]
        if st == .connected {
            let deliver: ([String: Any]) -> Void = { ev in DispatchQueue.main.async { self.sink?(ev) } }   // shared singleton
            var fallback = base
            if let l = lastIpc, Date().timeIntervalSince(l.at) < 5 { fallback["up"] = l.up; fallback["down"] = l.down }
            else if let u = VpnBridge.utunCounters() { fallback["up"] = u.up; fallback["down"] = u.down }
            guard !ipcDead, let session = m.connection as? NETunnelProviderSession else { deliver(fallback); return }
            let lock = NSLock()
            var sent = false
            let once: ([String: Any]) -> Bool = { ev in
                lock.lock(); let first = !sent; sent = true; lock.unlock()
                if first { deliver(ev) }
                return first
            }
            do {
                try session.sendProviderMessage(Data("{\"stats\":1}".utf8)) { data in
                    var ev = fallback
                    if let d = data, let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
                        let up = (o["up"] as? NSNumber)?.int64Value ?? 0
                        let down = (o["down"] as? NSNumber)?.int64Value ?? 0
                        if up > 0 || down > 0 {
                            ev["up"] = up; ev["down"] = down
                            DispatchQueue.main.async { self.lastIpc = (up, down, Date()) }
                        }
                        if let f = o["flows"] { ev["flows"] = f }
                        if let t = o["transport"] { ev["transport"] = t }
                        if let id = o["server"] { ev["server"] = id }
                        DispatchQueue.main.async { self.ipcFails = 0; self.lastReplyAt = Date() }
                    }
                    _ = once(ev)
                }
            } catch {
                _ = once(fallback)
            }
            // no reply in time: the interface counters (3 s without any reply = the channel is dead this session)
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { _ = once(fallback) }
            // (not when the app was in the background meanwhile: nothing can arrive there, and the channel was then given up for nothing)
            let asked = Date()
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if !self.lastReplyRecent && Date().timeIntervalSince(asked) < 4 { self.ipcFails += 1 }
            }
        } else if st == .disconnected && lastError == nil, #available(iOS 16.0, *) {
            resetTraffic()
            m.connection.fetchLastDisconnectError { [weak self] err in
                if let e = err { self?.lastError = e.localizedDescription }
                var e2 = base
                if let le = self?.lastError { e2["error"] = le }
                DispatchQueue.main.async { sink(e2) }
            }
        } else {
            if st != .connected && st != .reasserting { resetTraffic() }
            var ev = base
            if let le = lastError { ev["error"] = le }
            sink(ev)
        }
    }

    /// Go core: real round trip on an open connection (like a speed test), after an end-to-end check of the server.
    /// It also fixes the device clock for AJK / VMess and gives DNS tunnels at least 15 s.
    private func pingHere(_ pj: String, _ timeout: Int, _ devId: String, _ devName: String, _ result: @escaping FlutterResult, live: Bool = false) {
        DispatchQueue.global(qos: .userInitiated).async {
            var ms = 0
            var err: NSError?
            // connected: the same light test as in the extension (a DNS server is not logged into a second time)
            let ok = live ? AjkcorePingInTunnel(pj, timeout, &ms, &err) : AjkcorePing(pj, timeout, devId, devName, &ms, &err)
            DispatchQueue.main.async {
                if ok { result(ms) }
                else { result(FlutterError(code: "ping", message: err?.localizedDescription ?? "Server did not answer in time", details: nil)) }
            }
        }
    }

    static func isDnsType(_ pj: String) -> Bool {
        guard let d = pj.data(using: .utf8), let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else { return false }
        return ["dns", "dns2", "vaydns", "vdns"].contains((o["type"] as? String ?? "").lowercased())
    }

    /// Messages to the extension that got no reply in a row this session (2 = stop asking until the next connect).
    private var ipcFails = 0
    private var ipcDead: Bool { ipcFails >= 2 }
    private var lastReplyAt: Date?                      // last answer of any kind from the extension
    private var lastReplyRecent: Bool { if let t = lastReplyAt { return Date().timeIntervalSince(t) < 4 }; return false }

    /// Wrap tracking for the 32-bit interface counters (name -> (in, out) seen last, carried wraps).
    private static var utunWrap: [String: (lastIn: UInt32, lastOut: UInt32, hiIn: Int64, hiOut: Int64)] = [:]
    /// Last numbers the extension sent this session: once it answered, a missed reply repeats them (no jump between the
    /// two sources, which count slightly differently).
    private var lastIpc: (up: Int64, down: Int64, at: Date)?
    private func resetTraffic() { lastIpc = nil; VpnBridge.utunWrap = [:]; ipcFails = 0; lastReplyAt = nil }

    /// Bytes through the VPN interface since it came up: down = into the phone (ifi_ibytes), up = out (ifi_obytes).
    static func utunCounters() -> (up: Int64, down: Int64)? {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return nil }
        defer { freeifaddrs(list) }
        // 1) the interface that carries the tunnel address
        var name: String?
        var p: UnsafeMutablePointer<ifaddrs>? = first
        while let a = p {
            if let sa = a.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) {
                var sin = sockaddr_in()
                memcpy(&sin, sa, MemoryLayout<sockaddr_in>.size)
                if sin.sin_addr.s_addr == inet_addr("10.233.0.2") { name = String(cString: a.pointee.ifa_name) }
            }
            p = a.pointee.ifa_next
        }
        guard let ifn = name else { return nil }
        // 2) its link entry holds the counters
        p = first
        while let a = p {
            if let sa = a.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_LINK),
               String(cString: a.pointee.ifa_name) == ifn, let raw = a.pointee.ifa_data {
                let d = raw.assumingMemoryBound(to: if_data.self).pointee
                var w = utunWrap[ifn] ?? (lastIn: 0, lastOut: 0, hiIn: 0, hiOut: 0)
                if d.ifi_ibytes < w.lastIn { w.hiIn += 1 << 32 }
                if d.ifi_obytes < w.lastOut { w.hiOut += 1 << 32 }
                w.lastIn = d.ifi_ibytes; w.lastOut = d.ifi_obytes
                utunWrap = [ifn: w]
                return (up: w.hiOut + Int64(d.ifi_obytes), down: w.hiIn + Int64(d.ifi_ibytes))
            }
            p = a.pointee.ifa_next
        }
        return nil
    }

    // ------------------------------------------------------------------ manager
    private func load(_ done: @escaping (NETunnelProviderManager?) -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] list, _ in
            let m = list?.first ?? NETunnelProviderManager()
            self?.manager = m
            done(m)
        }
    }

    /// Puts a configuration into the manager; false = it holds exactly this one already.
    private func apply(_ m: NETunnelProviderManager, _ json: String, _ name: String) -> Bool {
        let id = (Bundle.main.bundleIdentifier ?? "com.ajkvpn.kh") + ".PacketTunnel"
        let title = name.isEmpty ? "AJKVPN" : name
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""
        if let p = m.protocolConfiguration as? NETunnelProviderProtocol, p.providerBundleIdentifier == id,
           p.providerConfiguration?["config"] as? String == json, p.providerConfiguration?["build"] as? String == build,
           m.localizedDescription == title { return false }
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = id
        proto.serverAddress = "AJKVPN"
        proto.providerConfiguration = ["config": json, "build": build]
        VpnBridge.applyTunnelOptions(proto, json)
        m.protocolConfiguration = proto
        m.localizedDescription = title
        return true
    }

    /// app: started from the app, with exactly the configuration it has just written. exact: this very server, Smart connect does not choose.
    private static func options(_ exact: Bool) -> [String: NSObject] {
        exact ? ["app": NSNumber(value: true), "exact": NSNumber(value: true)] : ["app": NSNumber(value: true)]
    }

    /// Another server while the VPN is on: the extension tests it next to the old one and changes over, the VPN stays up. Answers the id of
    /// the server in use then, "" = not possible like this (the app then stops the VPN and starts it again).
    private func change(_ json: String, tries: Int = 0, result: @escaping FlutterResult) {
        guard !ipcDead, let m = manager, m.connection.status == .connected, let session = m.connection as? NETunnelProviderSession,
              let msg = try? JSONSerialization.data(withJSONObject: ["switch": json]) else { result(""); return }
        if !lastReplyRecent {                               // the app was just opened: does the extension answer? 1.5 s at most
            if tries >= 15 { result(""); return }
            if tries == 0 { push() }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { self.change(json, tries: tries + 1, result: result) }
            return
        }
        lastError = nil
        do {
            try session.sendProviderMessage(msg) { data in
                let o = (data.flatMap { try? JSONSerialization.jsonObject(with: $0) } as? [String: Any]) ?? [:]
                DispatchQueue.main.async {
                    if let e = o["error"] as? String { result(FlutterError(code: "vpn", message: e, details: nil)) }
                    else { result(o["server"] as? String ?? "") }
                }
            }
        } catch { result("") }
    }

    private func connect(_ json: String, name: String, exact: Bool, tries: Int = 0, result: @escaping FlutterResult) {
        if saving && tries < 30 {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { self.connect(json, name: name, exact: exact, tries: tries + 1, result: result) }
            return
        }
        lastError = nil
        // Same server and settings as last time and the configuration is at hand: start in the moment of the tap. When iOS says no
        // (it was changed or removed in Settings), the normal way below reads it again.
        if let m = manager, m.isEnabled, m.connection.status == .disconnected, !apply(m, json, name) {
            do {
                try m.connection.startVPNTunnel(options: VpnBridge.options(exact))
                result(true)
                return
            } catch {}
        }
        load { [weak self] m in
            guard let self = self, let m = m else { result(FlutterError(code: "vpn", message: "VPN unavailable", details: nil)); return }
            let start: () -> Void = {
                // exact: a server tapped in the app, Smart connect does not choose another one
                do { try m.connection.startVPNTunnel(options: VpnBridge.options(exact)); result(true) }
                catch { result(FlutterError(code: "vpn", message: error.localizedDescription, details: nil)) }
            }
            // same server and settings as last time: nothing to write, start at once
            if !self.apply(m, json, name) && m.isEnabled { start(); return }
            m.isEnabled = true
            m.saveToPreferences { err in
                if let e = err { result(FlutterError(code: "vpn", message: e.localizedDescription, details: nil)); return }
                m.loadFromPreferences { err2 in
                    if let e = err2 { result(FlutterError(code: "vpn", message: e.localizedDescription, details: nil)); return }
                    start()
                }
            }
        }
    }

    /// Answers when the session is really down (looked at every 50 ms, 2 s at most): a new one can start right then. A fixed
    /// wait was too long on a fast iPhone and too short on a slow one.
    private func whenDown(_ left: Int, _ result: @escaping FlutterResult) {
        let st = manager?.connection.status ?? .invalid
        if left <= 0 || st == .disconnected || st == .invalid { result(true); return }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) { self.whenDown(left - 1, result) }
    }

    /// The server chosen in the app goes into the VPN configuration right away, so the Control Center button, the widget
    /// and Shortcuts connect to it. Only when the user has allowed the VPN before (never a permission question from here),
    /// and never while the VPN runs.
    private func prepare(_ json: String, name: String, tries: Int = 0, result: @escaping FlutterResult) {
        if saving { result(false); return }
        if let st = manager?.connection.status, st == .disconnecting, tries < 10 {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { self.prepare(json, name: name, tries: tries + 1, result: result) }
            return
        }
        saving = true
        NETunnelProviderManager.loadAllFromPreferences { [weak self] list, _ in
            DispatchQueue.main.async {
                guard let self = self else { return }
                guard let m = list?.first, [.disconnected, .invalid].contains(m.connection.status), self.apply(m, json, name) else {
                    self.saving = false; result(false); return
                }
                m.saveToPreferences { err in
                    m.loadFromPreferences { _ in
                        DispatchQueue.main.async { self.saving = false; self.manager = m; VpnWidgets.reload(); result(err == nil) }
                    }
                }
            }
        }
    }

    /// Tunnel options from Settings (like V2Box Pro): Include All Networks / Local Networks / APNs. Calls, SMS and MMS
    /// (cellular services) always stay outside the VPN.
    static func applyTunnelOptions(_ proto: NETunnelProviderProtocol, _ json: String) {
        let o = (json.data(using: .utf8).flatMap { try? JSONSerialization.jsonObject(with: $0) } as? [String: Any]) ?? [:]
        let all = o["includeAll"] as? Bool ?? false
        let local = o["includeLocal"] as? Bool ?? false
        let apns = o["includeApns"] as? Bool ?? false
        if #available(iOS 16.4, *) {
            proto.includeAllNetworks = all
            proto.excludeLocalNetworks = !local
            proto.excludeAPNs = !apns
            proto.excludeCellularServices = true
        } else if #available(iOS 14.2, *) {
            // these versions cannot keep cellular services out, so Include All Networks broke calls / MMS there: the
            // tunnel's default route carries the apps and Apple push anyway
            proto.includeAllNetworks = false
            proto.excludeLocalNetworks = !local
        }
        // iOS 13 - 14.1: neither option exists; the tunnel's own routes apply.
        if #available(iOS 14.0, *) { proto.enforceRoutes = false }
        proto.disconnectOnSleep = false
    }

    // ------------------------------------------------------------------ calls
    private func handle(_ call: FlutterMethodCall, _ result: @escaping FlutterResult) {
        let a = call.arguments as? [String: Any] ?? [:]
        switch call.method {
        case "connect": connect(a["config"] as? String ?? "", name: a["name"] as? String ?? "", exact: a["exact"] as? Bool ?? false, result: result)
        case "switch": change(a["config"] as? String ?? "", result: result)
        case "prepare": prepare(a["config"] as? String ?? "", name: a["name"] as? String ?? "", result: result)
        case "disconnect": manager?.connection.stopVPNTunnel(); whenDown(40, result)
        case "ping":
            guard let pj = a["profile"] as? String else { result(FlutterError(code: "ping", message: "bad profile", details: nil)); return }
            let devId = a["deviceId"] as? String ?? "", devName = a["deviceName"] as? String ?? ""
            let timeout = a["timeoutMs"] as? Int ?? 6000
            // connected: the app's sockets would go through the tunnel, so the extension runs the test on the real network.
            // On some iPhones the extension's replies never reach the app: then (no reply in time, or already seen this
            // session) the app runs the test itself, through the tunnel, instead of showing Timeout for every server.
            if (a["viaTunnel"] as? Bool ?? false), !ipcDead, let m = manager, m.connection.status == .connected,
               let session = m.connection as? NETunnelProviderSession {
                let msg: [String: Any] = ["ping": pj, "timeoutMs": timeout]
                let lock = NSLock()
                var done = false
                let claim: () -> Bool = { lock.lock(); defer { lock.unlock() }; if done { return false }; done = true; return true }
                do {
                    try session.sendProviderMessage(try JSONSerialization.data(withJSONObject: msg)) { data in
                        guard let d = data, let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else { return }   // no reply: the deadline handles it
                        guard claim() else { return }
                        DispatchQueue.main.async {
                            self.ipcFails = 0; self.lastReplyAt = Date()
                            if let ms = (o["ms"] as? NSNumber)?.intValue { result(ms) }
                            // a DNS server's light test is final; another type's failed test: one more try from the app
                            else if VpnBridge.isDnsType(pj) { result(FlutterError(code: "ping", message: (o["error"] as? String) ?? "Server did not answer in time", details: nil)) }
                            else { self.pingHere(pj, timeout, devId, devName, result, live: true) }
                        }
                    }
                } catch {
                    if claim() { ipcFails += 1; pingHere(pj, timeout, devId, devName, result, live: true) }
                    return
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(timeout + 2500)) {
                    if claim() { self.ipcFails += 1; self.pingHere(pj, timeout, devId, devName, result, live: true) }
                }
                return
            }
            let live = (a["viaTunnel"] as? Bool ?? false) && manager?.connection.status == .connected
            pingHere(pj, timeout, devId, devName, result, live: live)
        case "deviceInfo":
            result(["name": UIDevice.current.name, "os": "iOS", "osVersion": UIDevice.current.systemVersion, "model": VpnBridge.model(),
                    "publicKey": LinkCrypto.devicePublicKey()])
        case "l1Encrypt":
            do { result(try LinkCrypto.l1Encrypt(Array((a["plain"] as? String ?? "").utf8), seed: a["seed"] as? String ?? "", aad: a["aad"] as? String ?? "")) }
            catch { result(FlutterError(code: "crypto", message: "cannot lock link", details: nil)) }
        case "l1Decrypt":
            if let s = try? LinkCrypto.l1Decrypt(a["blob"] as? String ?? "", seed: a["seed"] as? String ?? "", aad: a["aad"] as? String ?? "") { result(s) }
            else { result(FlutterError(code: "crypto", message: "bad", details: nil)) }
        case "l2Decrypt":
            if let s = try? LinkCrypto.l2Decrypt(a["blob"] as? String ?? "") { result(s) }
            else { result(FlutterError(code: "crypto", message: "bad", details: nil)) }
        default: result(FlutterMethodNotImplemented)
        }
    }

    static func model() -> String {
        var s = utsname(); uname(&s)
        return withUnsafePointer(to: &s.machine) { $0.withMemoryRebound(to: CChar.self, capacity: 1) { String(cString: $0) } }
    }
}

/// Locked links: L1 = AES-256-GCM with a key derived from a phrase; L2 = ECDH(P-256) to this install's device key.
enum LinkCrypto {
    private static let info = Array("AJK-L2".utf8)
    static let damaged = NSError(domain: "AJKVPN", code: 2, userInfo: [NSLocalizedDescriptionKey: "Locked link is damaged"])

    /// HKDF-SHA256 (RFC 5869), single 32 byte block (same as the AJK core).
    static func hkdf(ikm: [UInt8], salt: [UInt8], info: String) -> [UInt8] {
        let prk = Array(HMAC<SHA256>.authenticationCode(for: ikm, using: SymmetricKey(data: salt)))
        return Array(HMAC<SHA256>.authenticationCode(for: Array(info.utf8) + [1], using: SymmetricKey(data: prk)))
    }
    private static let account = "ajk.devicekey.p256"

    static func b64uDecode(_ s: String) -> Data? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }
    static func b64uEncode(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    // ---- L1
    static func l1Encrypt(_ plain: [UInt8], seed: String, aad: String) throws -> String {
        let key = SymmetricKey(data: SHA256.hash(data: Data(seed.utf8)))
        let box = try AES.GCM.seal(Data(plain), using: key, authenticating: Data(aad.utf8))
        return b64uEncode(box.nonce.withUnsafeBytes { Data($0) } + box.ciphertext + box.tag)
    }
    static func l1Decrypt(_ blob: String, seed: String, aad: String) throws -> String {
        guard let all = b64uDecode(blob), all.count >= 28 else { throw LinkCrypto.damaged }
        let key = SymmetricKey(data: SHA256.hash(data: Data(seed.utf8)))
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: all[0..<12]), ciphertext: all[12..<(all.count - 16)], tag: all[(all.count - 16)...])
        return String(decoding: try AES.GCM.open(box, using: key, authenticating: Data(aad.utf8)), as: UTF8.self)
    }

    // ---- L2 (device key in the Keychain)
    private static func deviceKey() -> P256.KeyAgreement.PrivateKey {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: account,
                                kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var out: AnyObject?
        if SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data,
           let k = try? P256.KeyAgreement.PrivateKey(derRepresentation: d) { return k }
        let k = P256.KeyAgreement.PrivateKey()
        let add: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: account,
                                  kSecValueData as String: k.derRepresentation,
                                  kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: account] as CFDictionary)
        SecItemAdd(add as CFDictionary, nil)
        return k
    }

    /// X.509 SubjectPublicKeyInfo DER (91 bytes), base64url: what the subscription URL receives in x-pubkey.
    static func devicePublicKey() -> String { b64uEncode(deviceKey().publicKey.derRepresentation) }

    static func l2Decrypt(_ blob: String) throws -> String {
        guard let all = b64uDecode(blob), all.count >= 91 + 12 + 16 else { throw LinkCrypto.damaged }
        let eph = try P256.KeyAgreement.PublicKey(derRepresentation: all[0..<91])
        let shared = try deviceKey().sharedSecretFromKeyAgreement(with: eph)
        let ikm = shared.withUnsafeBytes { Array($0) }
        let key = SymmetricKey(data: LinkCrypto.hkdf(ikm: ikm, salt: [UInt8](repeating: 0, count: 32), info: "AJK-L2"))
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: all[91..<103]), ciphertext: all[103..<(all.count - 16)], tag: all[(all.count - 16)...])
        return String(decoding: try AES.GCM.open(box, using: key, authenticating: Data(info)), as: UTF8.self)
    }
}
