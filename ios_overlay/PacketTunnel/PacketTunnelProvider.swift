import NetworkExtension
import Network
import Foundation
import Ajkcore

/// Full-device VPN. The VPN engine (transports, mux, DNS, VDNS, V2RAY, userspace TCP/IP stack) is the Go core
/// `Ajkcore.xcframework` (gocore/). This class only moves packets between the utun device and the engine, applies the
/// tunnel settings and watches the network.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var engine: AjkcoreEngine?
    private var writer: PacketWriter?
    private var running = false
    private var hevStarted = false              // hev-socks5-tunnel owns the utun device
    private let hevLock = NSLock()
    static let hevMtu = 1420                     // safe on every iPhone / carrier; 8500 never reached some devices (ping ok, 0 speed)
    private var monitor: NWPathMonitor?
    private var addrTimer: DispatchSourceTimer?
    private var lastLink = ""                   // "wifi|en0": the network we are on
    private var lastIPs = Set<String>()         // ... and this phone's IPv4 addresses there
    private var lastNetReset = 0.0
    private var resetWaiting = false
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
              let json = proto.providerConfiguration?["config"] as? String else {
            completionHandler(PacketTunnelProvider.err("Bad VPN configuration")); return
        }
        let w = PacketWriter(self)
        // the WARP device (Settings > Cloudflare WARP) is kept in the extension's Application Support folder
        if let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first {
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            AjkcoreSetDataDir(dir.path)
        }
        var e: NSError?
        guard let eng = AjkcoreNewEngine(json, w, &e) else {
            completionHandler(PacketTunnelProvider.err(e?.localizedDescription ?? "Bad VPN configuration")); return
        }
        writer = w
        engine = eng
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
                completionHandler(nil)                       // packets wait in the device until hev reads them
                DispatchQueue.global(qos: .userInitiated).async {
                    // WARP: raw packets go to WireGuard through packetFlow (no hev); else hev reads the device, or the Go stack
                    if eng.warpOn() || !self.startHev(eng) { self.readLoop() }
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
        for ip in eng.directIPs().split(separator: ",").map(String.init) where !ip.isEmpty {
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
        // WARP: 1280 (WireGuard inside the tunnel); else 1420, the same for hev and the Go stack
        let wm = eng.tunMtu()
        s.mtu = NSNumber(value: wm > 0 ? wm : PacketTunnelProvider.hevMtu)
        return s
    }


    // ------------------------------------------------------------------ hev-socks5-tunnel
    /// hev-socks5-tunnel (C + lwIP) reads and writes the utun device itself - no packetFlow copies through Swift - and
    /// hands every app connection to the Go core's local SOCKS5 server (tunnel, Apple / chat direct, DNS, XUDP, games).
    /// false: hev could not start, the Go stack reads packetFlow as before.
    private func startHev(_ eng: AjkcoreEngine) -> Bool {
        let fd = Int32(AjkcoreTunFd())
        if fd < 0 { return false }
        let parts = eng.startSocks().split(separator: " ").map(String.init)
        if parts.count != 3 { return false }
        // Include All Networks can cut an extension off from its own local sockets: then hev has nothing to talk to
        if !eng.socksReachable() { eng.stopSocks(); return false }
        // 48 KB per connection (hev sizes each session's stack to fit it), 200 sessions: with 300 x 64 KB next to the Go core
        // a busy phone could pass iOS's ~50 MB and the VPN was killed. At the cap the least recently used one is closed.
        // TCP idle time 1 h: hev's default closes a quiet connection after 5 min, and Apple push / chat connections
        // are quiet for longer than that - notifications stopped until the phone connected again.
        // UDP that got no answer yet: 60 s (hev's default is 10 s, a slow game login or matchmaking lost its port).
        let cfg = """
        tunnel:
          mtu: \(PacketTunnelProvider.hevMtu)
        socks5:
          port: \(parts[0])
          address: 127.0.0.1
          udp: 'udp'
          username: '\(parts[1])'
          password: '\(parts[2])'
          pipeline: true
        misc:
          tcp-buffer-size: 49152
          udp-recv-buffer-size: 524288
          max-session-count: 200
          connect-timeout: 10000
          tcp-read-write-timeout: 3600000
          udp-read-write-timeout: 180000
          udp-new-timeout: 60000
          log-level: warn

        """
        let ended = DispatchSemaphore(value: 0)
        let t = Thread { [weak self] in
            let rc: Int32 = cfg.withCString { p in
                let n = UInt32(strlen(p))
                return p.withMemoryRebound(to: UInt8.self, capacity: Int(n)) { hev_main_from_str($0, n, fd) }
            }
            ended.signal()
            self?.hevEnded(rc)
        }
        t.name = "hev-socks5-tunnel"
        t.qualityOfService = .userInteractive
        t.stackSize = 1 << 20
        t.start()
        // a bad config / fd ends at once: then the Go stack takes the device
        if ended.wait(timeout: .now() + 0.3) == .success {
            eng.stopSocks()
            return false
        }
        hevLock.lock(); hevStarted = true; hevLock.unlock()
        if !running || engine !== eng { stopHev(); return true }    // stopped in this moment
        // iOS may apply Include All Networks only once the VPN shows "connected": look again
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 3) { [weak self] in self?.checkHev(eng) }
        return true
    }

    /// hev cannot reach the Go core any more: the Go stack takes the device, the VPN stays up.
    private func checkHev(_ eng: AjkcoreEngine) {
        guard running, engine === eng, !eng.socksReachable(), running, engine === eng else { return }
        stopHev()
        eng.stopSocks()
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.5) { [weak self] in   // hev lets go of utun
            guard let self = self, self.running, self.engine === eng else { return }
            self.readLoop()
        }
    }

    /// hev returned while the VPN still runs: no packets would move any more - end the session so iOS shows it.
    private func hevEnded(_ rc: Int32) {
        hevLock.lock(); let was = hevStarted; hevStarted = false; hevLock.unlock()
        if was && running {
            cancelTunnelWithError(PacketTunnelProvider.err("Packet engine stopped (\(rc))"))
        }
    }

    private func stopHev() {
        hevLock.lock(); let was = hevStarted; hevStarted = false; hevLock.unlock()
        if was { hev_quit() }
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
        if path.status != .satisfied { if offlineSince == 0 { offlineSince = t }; return }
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

    /// One switch fires several path updates: at most one rebuild per 3 s, and the last change is never lost (Wi-Fi is
    /// often reported before it has its address; that second update used to be skipped).
    private func netReset() {
        let left = 3 - (Date().timeIntervalSince1970 - lastNetReset)
        if left > 0 {
            if resetWaiting { return }
            resetWaiting = true
            pathQ.asyncAfter(deadline: .now() + left) { [weak self] in
                guard let self = self else { return }
                self.resetWaiting = false
                if self.running { self.netReset() }
            }
            return
        }
        lastNetReset = Date().timeIntervalSince1970
        engine?.networkChanged()
        pathQ.asyncAfter(deadline: .now() + 1) { [weak self] in self?.recheckDirect() }
        recheckLater()
    }

    // ------------------------------------------------------------------ Apple / chat on direct
    /// Can this network reach Apple push and the chat servers without the VPN? Zero-data plans cannot: then they go
    /// through the tunnel (like Happ / V2Box). Another answer than before = other excluded routes.
    private func recheckDirect() {
        guard running, let eng = engine else { return }
        DispatchQueue.global(qos: .utility).async { [weak self] in      // blocking, up to a few seconds
            guard eng.recheckDirect(), let self = self, self.running, self.engine === eng else { return }
            self.setTunnelNetworkSettings(self.settings(eng)) { _ in }  // same utun: hev and app connections go on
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
            lastLink = ""; lastIPs = []; offlineSince = 0; noAddrSince = 0; lastNetReset = 0
        }
        stopHev()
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
        let s = engine?.stats() ?? "{\"up\":0,\"down\":0,\"flows\":0}"
        completionHandler?(s.data(using: .utf8))
    }
}

/// Receives the engine's packets for the device (gomobile interface `ajkcore.PacketFlow`).
final class PacketWriter: NSObject, AjkcorePacketFlowProtocol {
    private weak var provider: PacketTunnelProvider?
    init(_ p: PacketTunnelProvider) { provider = p }
    func writePackets(_ batch: Data?) {
        guard let b = batch, !b.isEmpty else { return }
        provider?.write(b)
    }
}

// hev-socks5-tunnel C API (HevSocks5Tunnel.xcframework, linked statically into this extension)
@_silgen_name("hev_socks5_tunnel_main_from_str")
private func hev_main_from_str(_ config: UnsafePointer<UInt8>, _ len: UInt32, _ fd: Int32) -> Int32
@_silgen_name("hev_socks5_tunnel_quit")
private func hev_quit()
