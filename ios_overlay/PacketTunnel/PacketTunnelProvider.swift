import NetworkExtension
import Network
import Foundation
import Ajkcore

/// Full-device VPN. The VPN engine (transports, mux, DNS, VDNS, V2RAY, userspace TCP/IP stack) is the Go core
/// `Ajkcore.xcframework` (gocore/). Its packet engine AjakTun reads and writes the utun device itself; this class applies the tunnel
/// settings, changes the server while the VPN runs and watches the network.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var engine: AjkcoreEngine?
    private var writer: PacketWriter?
    private var running = false
    private var tunLost = 0                     // how often iOS took the utun device away while the VPN runs
    private var changeNo = 0                    // servers chosen while the VPN is on: only the newest one counts
    private var routed = ""                     // the server addresses in the tunnel settings (always direct)
    static let mtu = 1420                       // safe on every iPhone / carrier; 8500 never reached some devices (ping ok, 0 speed)
    private var monitor: NWPathMonitor?
    private var addrTimer: DispatchSourceTimer?
    private var lastLink = ""                   // "wifi|en0": the network we are on
    private var lastIPs = Set<String>()         // ... and this phone's IPv4 addresses there
    private var offlineSince = 0.0
    private var noAddrSince = 0.0
    private let pathQ = DispatchQueue(label: "ajk.tun.path")

    static let lan = [("10.0.0.0", "255.0.0.0"), ("172.16.0.0", "255.240.0.0"), ("192.168.0.0", "255.255.0.0"),
                      ("169.254.0.0", "255.255.0.0"), ("127.0.0.0", "255.0.0.0"), ("224.0.0.0", "224.0.0.0")]
    /// Apple's own networks (APNs push servers live here).
    static let appleV4 = [("17.0.0.0", "255.0.0.0")]
    static let appleV6 = [("2620:149::", 32), ("2403:300::", 32), ("2a01:b740::", 29)]   // Apple incl. push (2a01:b740-b747)
    // Chat apps on direct: Telegram (core.telegram.org/resources/cidr.txt) and Meta (WhatsApp, Messenger; AS32934)
    static let chatV4 = [("91.105.192.0", "255.255.254.0"), ("91.108.4.0", "255.255.252.0"), ("91.108.8.0", "255.255.252.0"),
                         ("91.108.12.0", "255.255.252.0"), ("91.108.16.0", "255.255.252.0"), ("91.108.20.0", "255.255.252.0"),
                         ("91.108.56.0", "255.255.252.0"), ("95.161.64.0", "255.255.240.0"), ("149.154.160.0", "255.255.240.0"),
                         ("185.76.151.0", "255.255.255.0"),
                         ("31.13.24.0", "255.255.248.0"), ("31.13.64.0", "255.255.192.0"), ("45.64.40.0", "255.255.252.0"),
                         ("57.144.0.0", "255.252.0.0"), ("66.220.144.0", "255.255.240.0"), ("69.63.176.0", "255.255.240.0"),
                         ("69.171.224.0", "255.255.224.0"), ("74.119.76.0", "255.255.252.0"), ("102.132.96.0", "255.255.240.0"),
                         ("103.4.96.0", "255.255.252.0"), ("129.134.0.0", "255.255.0.0"), ("157.240.0.0", "255.255.0.0"),
                         ("163.70.128.0", "255.255.128.0"), ("173.252.64.0", "255.255.192.0"), ("179.60.192.0", "255.255.252.0"),
                         ("185.60.216.0", "255.255.252.0"), ("185.89.216.0", "255.255.252.0"), ("204.15.20.0", "255.255.252.0")]
    static let chatV6 = [("2001:67c:4e8::", 48), ("2001:b28:f23c::", 48), ("2001:b28:f23d::", 48), ("2001:b28:f23f::", 48),
                         ("2a0a:f280::", 32), ("2a03:2880::", 32), ("2620:0:1c00::", 40)]

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let saved = proto.providerConfiguration?["config"] as? String else {
            completionHandler(PacketTunnelProvider.err("Bad VPN configuration")); return
        }
        let w = PacketWriter(self)
        // the WARP device (Settings > Cloudflare WARP) is kept in the extension's Application Support folder
        if let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first {
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            AjkcoreSetDataDir(dir.path)
        }
        // Control Center, widget, Shortcuts: the server chosen last, also when it was changed while the VPN was on (gocore/switch.go)
        let json = AjkcoreStartConfig(saved, options?["app"] != nil)
        var e: NSError?
        guard let eng = AjkcoreNewEngine(json, w, &e) else {
            completionHandler(PacketTunnelProvider.err(e?.localizedDescription ?? "Bad VPN configuration")); return
        }
        writer = w
        engine = eng
        tunLost = 0
        let exact = options?["exact"] != nil
        // One tap = connected: the VPN comes up at once and the server is checked behind it (verify), like v2rayNG. DNS
        // tunnels and WARP need the server first: connect(), which waits. Both block: never on the provider's queue.
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            var fast = false
            do {
                // Smart connect (when on): test the servers, take the fastest that works. Not for a server tapped in the app.
                if !exact { try eng.pick() }
                fast = eng.fastStart()
                if fast { try eng.prepare() } else { try eng.connect() }
            } catch {
                self.teardown()
                completionHandler(PacketTunnelProvider.err(error.localizedDescription))
                return
            }
            let checkLater = fast
            self.setTunnelNetworkSettings(self.settings(eng)) { err in
                if let err = err {
                    self.teardown()
                    completionHandler(err)
                    return
                }
                eng.start()
                self.running = true
                completionHandler(nil)                       // packets wait in the device until AjakTun reads them
                DispatchQueue.global(qos: .userInitiated).async {
                    self.takeDevice(eng)
                    self.watchNetwork()
                    self.recheckLater()
                    if checkLater {
                        if eng.directPending() { self.recheckDirect() }     // the answer came too late for the first settings
                        self.verify(eng)
                    }
                }
                // Control Center / widget: show the new state
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.7) { VpnWidgets.reload() }
            }
        }
    }

    /// Does the server really carry traffic? The VPN is already up; a server that does not answer (3 tries) ends it.
    private func verify(_ eng: AjkcoreEngine) {
        do { try eng.verify() } catch {
            guard running, engine === eng else { return }
            let e = PacketTunnelProvider.err(error.localizedDescription)
            teardown()
            cancelTunnelWithError(e)
            VpnWidgets.reload()
        }
    }

    private static func err(_ m: String) -> NSError {
        NSError(domain: "AJKVPN", code: 1, userInfo: [NSLocalizedDescriptionKey: m])
    }

    private func settings(_ eng: AjkcoreEngine) -> NEPacketTunnelNetworkSettings {
        let s = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.233.0.1")
        // WARP on: the device address is WARP's own (packets go into WireGuard as they are)
        let v4 = NEIPv4Settings(addresses: [eng.tunAddress()], subnetMasks: ["255.255.255.255"])
        v4.includedRoutes = [NEIPv4Route.default()]
        var ex4 = [NEIPv4Route]()
        if eng.bypassLan() { ex4 += PacketTunnelProvider.lan.map { NEIPv4Route(destinationAddress: $0.0, subnetMask: $0.1) } }
        // Push notifications: APNs keeps one long-lived TCP connection to Apple (17.0.0.0/8). Through the tunnel it is cut on
        // every reconnect / network switch, so messages arrive late or never notify. Include APNs = OFF: Apple goes direct.
        if !eng.includeApns() { ex4 += PacketTunnelProvider.appleV4.map { NEIPv4Route(destinationAddress: $0.0, subnetMask: $0.1) } }
        // Chat apps on direct: Telegram / WhatsApp / Messenger connections never depend on the tunnel
        if eng.chatDirect() { ex4 += PacketTunnelProvider.chatV4.map { NEIPv4Route(destinationAddress: $0.0, subnetMask: $0.1) } }
        // The VPN server itself never goes through the tunnel. With Include All Networks the Personal Hotspot guests' traffic
        // is carried by this tunnel too; a guest running its own AJKVPN (PC, another iPhone) to the same server then had to
        // reach the server through the server itself and never connected. The Go core also sends these addresses direct.
        routed = eng.directIPs()
        for ip in routed.split(separator: ",").map(String.init) where !ip.isEmpty {
            ex4.append(NEIPv4Route(destinationAddress: ip, subnetMask: "255.255.255.255"))
        }
        if !ex4.isEmpty { v4.excludedRoutes = ex4 }
        s.ipv4Settings = v4
        let v6 = NEIPv6Settings(addresses: ["fd00:233::2"], networkPrefixLengths: [128])
        v6.includedRoutes = [NEIPv6Route.default()]                 // swallow IPv6 so nothing leaks outside the tunnel
        if !eng.includeApns() {
            v6.excludedRoutes = PacketTunnelProvider.appleV6.map { NEIPv6Route(destinationAddress: $0.0, networkPrefixLength: NSNumber(value: $0.1)) }
        }
        if eng.chatDirect() {
            v6.excludedRoutes = (v6.excludedRoutes ?? []) + PacketTunnelProvider.chatV6.map { NEIPv6Route(destinationAddress: $0.0, networkPrefixLength: NSNumber(value: $0.1)) }
        }
        s.ipv6Settings = v6
        // Always IPv4 resolvers: the carrier's own DNS on mobile data is often IPv6-only and the tunnel cannot carry it.
        let dns = eng.dnsServers().split(separator: ",").map { String($0) }
        let d = NEDNSSettings(servers: dns.isEmpty ? ["8.8.8.8", "1.1.1.1"] : dns)
        d.matchDomains = [""]
        s.dnsSettings = d
        // WARP: 1280 (WireGuard inside the tunnel); else 1420
        let wm = eng.tunMtu()
        s.mtu = NSNumber(value: wm > 0 ? wm : PacketTunnelProvider.mtu)
        return s
    }


    // ------------------------------------------------------------------ AjakTun
    /// AjakTun (Go core) reads and writes the utun device itself: no SOCKS5, no local ports, no copies through Swift. Where that is not
    /// possible, and with WARP on (raw packets go to WireGuard), packetFlow moves the packets; the engine behind it is the same.
    private func takeDevice(_ eng: AjkcoreEngine) {
        if eng.warpOn() || !eng.startTun(AjkcoreTunFd(), watch: writer) { readLoop() }
    }

    /// iOS took the device away while the VPN runs (a new one after other settings): look for it again.
    fileprivate func deviceLost() {
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.3) { [weak self] in
            guard let self = self, self.running, let eng = self.engine else { return }
            self.tunLost += 1
            if self.tunLost > 5 { self.readLoop() } else { self.takeDevice(eng) }
        }
    }

    // ------------------------------------------------------------------ another server
    /// The app chose another server while the VPN is on. The VPN stays up: the new server is tested next to the old one, then takes over
    /// (gocore/switch.go). It does not work: the VPN ends and the app shows why, like for a normal start.
    /// Answer: {"server": id in use} | {"error": why} | {"no": 1} = not possible like this, the app stops and starts the VPN.
    private func change(_ json: String, _ answer: @escaping ([String: Any]) -> Void) {
        guard running, let eng = engine, eng.canSwitch(json) else { answer(["no": 1]); return }
        changeNo += 1
        let no = changeNo
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            do { try eng.switchServer(json) } catch {
                answer(["error": error.localizedDescription])
                guard let self = self, self.running, self.engine === eng else { return }
                let e = PacketTunnelProvider.err(error.localizedDescription)
                // the answer first: teardown ends this process soon
                DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.2) {
                    guard self.running, self.engine === eng, self.changeNo == no else { return }
                    self.teardown()
                    self.cancelTunnelWithError(e)
                    VpnWidgets.reload()
                }
                return
            }
            answer(["server": eng.serverInUse()])
            guard let self = self, self.running, self.engine === eng else { return }
            if eng.directIPs() != self.routed { self.setTunnelNetworkSettings(self.settings(eng)) { _ in } }   // same utun, connections go on
            self.recheckLater()
        }
    }

    // ------------------------------------------------------------------ packets
    /// One call into Go per read burst: packets are framed as length(2, BE) | packet.
    private func readLoop() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self = self, self.running, let eng = self.engine else { return }
            var total = 0
            for p in packets { total += p.count + 2 }
            var batch = Data(capacity: total)
            for p in packets where p.count > 0 && p.count <= 0xffff {
                batch.append(UInt8(p.count >> 8)); batch.append(UInt8(p.count & 0xff))
                batch.append(p)
            }
            eng.inputPackets(batch)
            self.readLoop()
        }
    }

    /// Packets for the device, called by the engine with a batch (same framing).
    fileprivate func write(_ batch: Data) {
        guard running else { return }
        var pkts = [Data](), protos = [NSNumber]()
        let n = batch.count
        batch.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            guard let b = raw.bindMemory(to: UInt8.self).baseAddress else { return }
            var o = 0
            while o + 2 <= n {
                let len = (Int(b[o]) << 8) | Int(b[o + 1])
                if len == 0 || o + 2 + len > n { break }
                pkts.append(Data(bytes: b + o + 2, count: len))           // copied: the batch is only valid during the call
                protos.append(NSNumber(value: AF_INET))
                o += 2 + len
            }
        }
        if !pkts.isEmpty { packetFlow.writePackets(pkts, withProtocols: protos) }
    }

    // ------------------------------------------------------------------ network watch
    /// A change is: another interface (Wi-Fi <-> mobile data), the network coming back after it was lost (airplane mode,
    /// no signal), or the same interface getting another IPv4 address (mobile data re-attach, 4G <-> 5G, DHCP renew).
    /// The address is checked on every path update and every 5 s.
    private func watchNetwork() { pathQ.async { [weak self] in self?.startMonitor() } }

    private func startMonitor() {
        guard running, monitor == nil else { return }
        let m = NWPathMonitor()
        m.pathUpdateHandler = { [weak self] path in self?.checkPath(path) }
        m.start(queue: pathQ)
        monitor = m
        let t = DispatchSource.makeTimerSource(queue: pathQ)
        t.schedule(deadline: .now() + 5, repeating: 5)
        t.setEventHandler { [weak self] in if let p = self?.monitor?.currentPath { self?.checkPath(p) } }
        t.resume()
        addrTimer = t
    }

    /// Interface type and name.
    private func link(_ path: Network.NWPath) -> (id: String, name: String) {
        let kind: String = path.usesInterfaceType(.wifi) ? "wifi" : path.usesInterfaceType(.cellular) ? "cell"
            : path.usesInterfaceType(.wiredEthernet) ? "wired" : "other"
        let name = path.availableInterfaces.first { $0.type != .other }?.name ?? ""
        return (kind + "|" + name, name)
    }

    private static func ipv4(of iface: String) -> [String] {
        if iface.isEmpty { return [] }
        var out = [String]()
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0 else { return [] }
        var p = ifap
        while let cur = p {
            let ifa = cur.pointee
            if String(cString: ifa.ifa_name) == iface, let sa = ifa.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                    out.append(String(cString: host))
                }
            }
            p = ifa.ifa_next
        }
        freeifaddrs(ifap)
        return out
    }

    /// A short drop on the SAME network (5G cell handover, weak signal) does not cut every connection: the tunnels are
    /// pinged and only a dead one is replaced. Another network / address, or offline for longer, resets everything.
    static let blipSec = 20.0

    /// Connections are cut only when they cannot live on: another interface, or the address they use is gone. A second
    /// address coming or going, or an address missing for a moment (DHCP renew, a cell handover), used to cut everything.
    private func checkPath(_ path: Network.NWPath) {
        guard running else { return }
        let t = Date().timeIntervalSince1970
        if path.status != .satisfied {
            if offlineSince == 0 { offlineSince = t; engine?.setOnline(false) }
            return
        }
        engine?.setOnline(true)
        let l = link(path)
        let ips = Set(PacketTunnelProvider.ipv4(of: l.name))
        let off = offlineSince > 0 ? t - offlineSince : 0
        if lastLink.isEmpty { lastLink = l.id; lastIPs = ips; offlineSince = 0; return }
        if l.id == lastLink {
            if ips.isEmpty && !lastIPs.isEmpty {
                if noAddrSince == 0 { noAddrSince = t }
                if t - noAddrSince < 10 { return }                       // looked at again within 5 s
            } else if (ips.isEmpty && lastIPs.isEmpty) || !ips.isDisjoint(with: lastIPs) {
                lastIPs = ips; offlineSince = 0; noAddrSince = 0
                if off >= PacketTunnelProvider.blipSec { netReset() }
                else if off > 0 { engine?.checkNow() }
                return
            }
        }
        lastLink = l.id; lastIPs = ips; offlineSince = 0; noAddrSince = 0
        netReset()
    }

    /// The engine cuts the old connections and keeps trying until the internet answers (gocore/netguard.go); it also puts
    /// several updates of one switch together, so every one is passed on at once.
    private func netReset() {
        engine?.networkChanged()
        pathQ.asyncAfter(deadline: .now() + 1) { [weak self] in self?.recheckDirect() }
        recheckLater()
    }

    /// The iPhone woke up: the path may have died during the sleep. Looked at now, not when the first app hangs.
    override func wake() {
        pathQ.async { [weak self] in
            guard let self = self, self.running else { return }
            self.engine?.checkNow()
            if let p = self.monitor?.currentPath { self.checkPath(p) }
        }
    }

    // ------------------------------------------------------------------ Apple / chat on direct
    /// Can this network reach Apple push and the chat servers without the VPN? Zero-data plans cannot: then they go
    /// through the tunnel (like Happ / V2Box). Another answer than before = other excluded routes.
    private func recheckDirect() {
        guard running, let eng = engine else { return }
        DispatchQueue.global(qos: .utility).async { [weak self] in      // blocking, up to a few seconds
            guard eng.recheckDirect(), let self = self, self.running, self.engine === eng else { return }
            self.setTunnelNetworkSettings(self.settings(eng)) { _ in }  // same utun: app connections go on
        }
    }

    /// One failed test can be a weak moment right after connecting or switching network: ask once more.
    private func recheckLater() {
        pathQ.asyncAfter(deadline: .now() + 30) { [weak self] in
            if let self = self, self.running, self.engine?.directPending() == true { self.recheckDirect() }
        }
    }

    // ------------------------------------------------------------------ lifecycle
    private func teardown() {
        running = false
        pathQ.sync {
            monitor?.cancel(); monitor = nil
            addrTimer?.cancel(); addrTimer = nil
            lastLink = ""; lastIPs = []; offlineSince = 0; noAddrSince = 0
        }
        engine?.stop()
        engine = nil
        writer = nil
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        teardown()
        VpnWidgets.reload()
        completionHandler()
    }

    /// Stats for the app: {"up":..,"down":..,"flows":..}.
    /// Latency test while connected: {"ping": <profile json>, "timeoutMs": n} -> {"ms": n} / {"error": ".."}. The app's
    /// own sockets go INTO the tunnel on iOS, so the test runs here, on the real network (and the open VDNS tunnel).
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        if let o = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any], let pj = o["ping"] as? String {
            let timeout = o["timeoutMs"] as? Int ?? 8000
            DispatchQueue.global(qos: .userInitiated).async {
                var ms = 0
                var err: NSError?
                let r: [String: Any]
                // light test while connected: no second DNS tunnel in here (several of them got the extension killed)
                if AjkcorePingInTunnel(pj, timeout, &ms, &err) { r = ["ms": ms] }
                else { r = ["error": err?.localizedDescription ?? "Server did not answer in time"] }
                completionHandler?(try? JSONSerialization.data(withJSONObject: r))
            }
            return
        }
        if let o = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any], let json = o["switch"] as? String {
            change(json) { r in completionHandler?(try? JSONSerialization.data(withJSONObject: r)) }
            return
        }
        let s = engine?.stats() ?? "{\"up\":0,\"down\":0,\"flows\":0}"
        completionHandler?(s.data(using: .utf8))
    }
}

/// Receives the engine's packets for the device when AjakTun does not write them itself (gomobile interface `ajkcore.PacketFlow`), and hears when
/// the device is gone (`ajkcore.TunWatcher`).
final class PacketWriter: NSObject, AjkcorePacketFlowProtocol, AjkcoreTunWatcherProtocol {
    private weak var provider: PacketTunnelProvider?
    init(_ p: PacketTunnelProvider) { provider = p }
    func writePackets(_ batch: Data?) {
        guard let b = batch, !b.isEmpty else { return }
        provider?.write(b)
    }
    func tunGone() { provider?.deviceLost() }
}
