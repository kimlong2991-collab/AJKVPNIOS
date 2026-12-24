package ajkcore

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================================================ public API
//
// Everything exported here is what `gomobile bind` turns into the Objective-C / Swift API of Ajkcore.xcframework.
// Swift side: ios_overlay/PacketTunnel/PacketTunnelProvider.swift (the VPN) and ios_overlay/Runner/VpnBridge.swift (ping).

// Version of the Go core (shown in logs).
const Version = "1.4.26-go"

// PacketFlow is implemented in Swift by the packet tunnel provider. WritePackets receives a batch of IPv4 packets
// for the device, each one prefixed with its length (2 bytes, big endian). The batch is only valid during the call.
type PacketFlow interface {
	WritePackets(batch []byte)
}

// Engine is one VPN session inside the network extension.
type Engine struct {
	cfg    *tunnelConfig
	flow   PacketFlow
	client *ajkClient
	stack  *netStack

	mu      sync.Mutex
	running bool
	appleOK bool // Apple push / chat servers answer on the real network (directcheck.go)
	chatOK  bool
	pinned  []uint32 // the VPN server's IPv4 addresses: always direct (see directSet.pinned)
	smart   []smartServer // Smart connect's servers (smart.go); empty = off
	bad     map[string]time.Time
	stopped atomic.Bool
	serverID string // the app's id of the server in use
	up      switchUp
	warp    *warpPlane // Cloudflare WARP on: the device's packets go into WireGuard instead of the network stack
	warpV4  string
	outMu   sync.Mutex
	outBuf  []byte
	outWake chan struct{}
	stopOut chan struct{}
}

var memOnce sync.Once

// SetMemoryLimit sets the Go heap soft limit in MB (the network extension has ~50 MB in total, binary included).
func SetMemoryLimit(mb int) {
	if mb > 0 {
		debug.SetMemoryLimit(int64(mb) << 20)
	}
}

// SetDevice sets the device id / name sent to AJK servers (for the panel's device list).
func SetDevice(id, name string) { setDevice(id, name) }

// NewEngine parses the tunnel configuration (providerConfiguration["config"]).
func NewEngine(configJSON string, flow PacketFlow) (*Engine, error) {
	memOnce.Do(func() {
		debug.SetMemoryLimit(32 << 20) // hev-socks5-tunnel (C) lives in the same ~50 MB
		debug.SetGCPercent(60)
	})
	cfg, err := decodeConfig(configJSON)
	if err != nil {
		return nil, err
	}
	return &Engine{cfg: cfg, smart: decodeSmart(configJSON), bad: map[string]time.Time{}, serverID: cfg.ServerID, flow: flow, outWake: make(chan struct{}, 1), stopOut: make(chan struct{})}, nil
}

// DnsServers is the comma separated list of IPv4 resolvers for the tunnel settings.
func (e *Engine) DnsServers() string {
	if len(e.cfg.DNS) == 0 {
		if e.WarpOn() {
			return strings.Join(warpDNS, ",") // Cloudflare's own resolvers inside WARP
		}
		return "8.8.8.8,1.1.1.1"
	}
	return strings.Join(e.cfg.DNS, ",")
}

// BypassLan: local networks stay outside the tunnel.
func (e *Engine) BypassLan() bool { return e.cfg.BypassLan }

// IncludeApns: Apple's push network goes through the tunnel: the user's choice, or the real network cannot reach it.
// Valid after Connect.
func (e *Engine) IncludeApns() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg.IncludeApns || !e.appleOK
}

// ChatDirect: Telegram / WhatsApp / Messenger skip the tunnel (routes + DNS + learned addresses).
func (e *Engine) ChatDirect() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg.ChatDirect && e.chatOK
}

// ServerName is the profile's display name.
func (e *Engine) ServerName() string { return e.profile().Name }

// hide replaces the server address in messages of a locked profile.
func (e *Engine) hide(msg string) string {
	p := e.profile()
	if !p.Lock {
		return msg
	}
	for _, x := range []string{p.Address, p.Host, p.SNI} {
		if x != "" {
			msg = replaceFold(msg, x, "server")
		}
	}
	return msg
}

func replaceFold(s, old, repl string) string {
	re, err := regexp.Compile("(?i)" + regexp.QuoteMeta(old))
	if err != nil {
		return s
	}
	return re.ReplaceAllLiteralString(s, repl)
}

// Connect checks the server end to end (blocking, call it off the main thread). The VPN must not show "connected"
// for a dead server. Mobile data: the first attempt can lose to radio wake-up, so it is tried twice.
func (e *Engine) Connect() error {
	checked := make(chan struct{})
	go func() { // next to the server check: no extra waiting on a normal network
		e.RecheckDirect()
		close(checked)
	}()
	err := e.connect()
	for i := 0; err != nil && e.smartOn() && i < 3 && !e.stopped.Load(); i++ { // Smart connect: the next one
		e.markBad()
		if e.Pick() != nil {
			break
		}
		err = e.connect()
	}
	<-checked
	if err != nil {
		return ajkErr(e.hide(err.Error()))
	}
	return nil
}

// newSession checks the profile and makes its client.
func (e *Engine) newSession(p Profile) (*ajkClient, error) {
	cfg := e.cfg
	if p.Notice {
		return nil, ajkErr("Subscription expired - renew it, then update the subscription")
	}
	if p.Exp > 0 && time.Now().Unix() >= p.Exp {
		return nil, ajkErr("This server has expired")
	}
	setDevice(cfg.DeviceID, cfg.DeviceName)
	c := newClient(p)
	c.setCongestion(cfg.Congestion)
	c.setMux(cfg.Mux, cfg.MuxSessions) // XTCP / XUDP: app connections share a few warm tunnels
	return c, nil
}

func (e *Engine) connect() error {
	cfg := e.cfg
	p := e.profile()
	c, err := e.newSession(p)
	if err != nil {
		return err
	}
	// AJK / VMess logins carry the time: an iPhone whose clock is off by more than 2 minutes was refused silently.
	if p.needsClock() {
		clockSync(false, 3*time.Second)
	}
	slow := p.isDnsLike() || p.isVayDns()
	t1, t2 := 10*time.Second, 12*time.Second
	if slow {
		t1, t2 = 15*time.Second, 20*time.Second
	}
	if _, err := c.probe("1.1.1.1", 443, t1); err != nil {
		if p.needsClock() && !clockSynced() {
			clockSync(true, 4*time.Second)
		}
		time.Sleep(600 * time.Millisecond)
		// another target: a VPS that cannot reach 1.1.1.1 failed on every phone before
		if _, err := c.probe("www.google.com", 443, t2); err != nil {
			c.shutdown()
			hint := ""
			if p.needsClock() {
				hint = clockHint()
			}
			return ajkErr(err.Error() + hint)
		}
	}
	e.mu.Lock()
	e.client = c
	e.pinned = serverAddrs(&p, cfg.DNS)
	e.mu.Unlock()
	if cfg.Warp {
		w, d, err := startWarp(c, e.emit)
		if err != nil {
			e.mu.Lock()
			e.client = nil
			e.mu.Unlock()
			c.shutdown()
			return err
		}
		e.mu.Lock()
		e.warp, e.warpV4 = w, d.V4
		e.mu.Unlock()
	}
	return nil
}

// FastStart: this server can use Prepare + Verify (the VPN is up at once and the server is checked behind it, like
// v2rayNG). DNS tunnels need their login first and WARP its address: those use Connect.
func (e *Engine) FastStart() bool {
	p := e.profile()
	return !e.cfg.Warp && !p.isDnsLike() && !p.isVayDns()
}

const (
	prepareWait = 3 * time.Second        // most time for looking up a server given by name
	directWait  = 800 * time.Millisecond // ... for "can this network reach Apple without the VPN"
	clockWait   = 500 * time.Millisecond // ... for the real time (a wrong clock is corrected by Verify anyway)
)

// Prepare is the short half of Connect: everything the tunnel settings need, no waiting for the server itself.
func (e *Engine) Prepare() error {
	p := e.profile()
	c, err := e.newSession(p)
	if err != nil {
		return ajkErr(e.hide(err.Error()))
	}
	addrs := make(chan []uint32, 1)
	go func() {
		h := stripBrackets(strings.TrimSpace(p.Address))
		if p.hasProxy() {
			h = stripBrackets(p.proxyHost())
		}
		if parseIPv4(h) == nil && !strings.Contains(h, ":") {
			go resolveHost(h) // the address the first connection needs: looked up before the tunnel takes the phone's DNS
		}
		addrs <- serverAddrs(&p, e.cfg.DNS)
	}()
	type direct struct{ apple, chat bool }
	dir := make(chan direct, 1)
	go func() {
		a, ch := checkDirect(!e.cfg.IncludeApns, e.cfg.ChatDirect, directCheckTime)
		dir <- direct{a, ch}
	}()
	if p.needsClock() {
		clockSync(false, clockWait)
	}
	var pinned []uint32
	select {
	case pinned = <-addrs:
	case <-time.After(prepareWait):
	}
	var d direct // no answer yet = through the tunnel; the provider asks again right after the start (DirectPending)
	select {
	case d = <-dir:
	case <-time.After(directWait):
	}
	e.mu.Lock()
	e.client, e.pinned, e.appleOK, e.chatOK = c, pinned, d.apple, d.chat
	e.mu.Unlock()
	return nil
}

// Verify is the other half, run while the VPN is already up: does the server really carry traffic? Three tries (a radio
// waking up, a clock that is off); an error ends the VPN, so "connected" never stays on for a dead server. nil also when
// the VPN was stopped meanwhile.
func (e *Engine) Verify() error {
	e.mu.Lock()
	c, st := e.client, e.stack
	e.mu.Unlock()
	if c == nil || st == nil {
		return nil
	}
	p := e.profile()
	var last error
	for i, host := range []string{"1.1.1.1", "www.google.com", "1.1.1.1"} {
		if i > 0 {
			if p.needsClock() && !clockSynced() {
				clockSync(true, 3*time.Second)
			}
			time.Sleep(400 * time.Millisecond)
		}
		if last = c.check(host, 8*time.Second); last == nil {
			return nil
		}
		e.mu.Lock()
		here := e.running && e.client == c
		e.mu.Unlock()
		if !here || st.downBytes.Load() > 0 { // stopped, or apps are already receiving through it
			return nil
		}
	}
	if e.smartOn() { // Smart connect: the VPN stays up and moves to a server that works
		e.markBad()
		if s := e.findBest(); s != nil && e.switchTo(s) {
			return nil
		}
		if e.stopped.Load() {
			return nil
		}
	}
	hint := ""
	if p.needsClock() {
		hint = clockHint()
	}
	return ajkErr(e.hide(last.Error() + hint))
}

// WarpOn: Cloudflare WARP carries this session (the tunnel then uses TunAddress / TunMtu / WARP's DNS, no hev).
func (e *Engine) WarpOn() bool { e.mu.Lock(); defer e.mu.Unlock(); return e.warp != nil }

// TunAddress: the device address for the tunnel settings (WARP's own address while WARP is on).
func (e *Engine) TunAddress() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.warp != nil {
		return e.warpV4
	}
	return "10.233.0.2"
}

// TunMtu: 1280 while WARP is on (WireGuard inside the tunnel), else 0 = the usual value.
func (e *Engine) TunMtu() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.warp != nil {
		return warpMTU
	}
	return 0
}

func (e *Engine) currentWarp() *warpPlane {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.running {
		return nil
	}
	return e.warp
}

// Public resolvers are never pinned: an AJKDNS profile whose address is 8.8.8.8 must not send this phone's own DNS
// around the DNS proxy (and so outside the tunnel).
var neverPin = map[string]bool{"8.8.8.8": true, "8.8.4.4": true, "1.1.1.1": true, "1.0.0.1": true, "9.9.9.9": true,
	"149.112.112.112": true, "208.67.222.222": true, "208.67.220.220": true, "94.140.14.14": true, "94.140.15.15": true}

// serverAddrs: IPv4 addresses of every host this profile dials (server, HTTP proxy, AJKDNS / VDNS resolver), looked up
// now from the extension (outside the tunnel). The VPN's own DNS servers and well-known public resolvers are left out.
func serverAddrs(p *Profile, dns []string) []uint32 {
	skip := map[string]bool{}
	for k := range neverPin {
		skip[k] = true
	}
	for _, d := range dns {
		skip[strings.TrimSpace(d)] = true
	}
	hosts := []string{p.Address}
	if p.hasProxy() {
		hosts = append(hosts, p.proxyHost())
	}
	if p.isDns() {
		hosts = append(hosts, p.dnsHost())
	}
	if p.isVayDns() {
		t := vayTarget(p)
		if i := strings.Index(t, "://"); i >= 0 {
			t = t[i+3:]
		}
		if i := strings.IndexByte(t, '/'); i >= 0 {
			t = t[:i]
		}
		if h, _, ok := splitHostPort(t, 53); ok {
			hosts = append(hosts, h)
		}
	}
	var out []uint32
	seen := map[uint32]bool{}
	add := func(s string) {
		if skip[s] {
			return
		}
		if b := parseIPv4(s); b != nil {
			if ip := ipU32(b); !seen[ip] && ip != 0 && b[0] != 127 {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}
	for _, h := range hosts {
		h = stripBrackets(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if parseIPv4(h) != nil {
			add(h)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, h)
		cancel()
		if err != nil {
			continue
		}
		for _, a := range ips {
			if v4 := a.IP.To4(); v4 != nil {
				add(v4.String())
			}
		}
	}
	return out
}

// DirectIPs: the VPN server's IPv4 addresses, comma separated. PacketTunnelProvider routes them around the tunnel.
func (e *Engine) DirectIPs() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := make([]string, 0, len(e.pinned))
	for _, ip := range e.pinned {
		s = append(s, ipString(ip))
	}
	return strings.Join(s, ",")
}

// Start runs the network stack (after the tunnel settings were applied).
func (e *Engine) Start() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running || e.client == nil {
		return
	}
	if e.warp != nil { // WARP: packets go straight into WireGuard, no network stack
		e.running = true
		go e.flusher()
		e.client.enablePool(true)
		return
	}
	e.up.cur.Store(e.client)
	st := newNetStack(e.emit, &e.up)
	st.setDNSCache(e.cfg.DNSCache)
	st.setAllowQuic(e.cfg.Quic) // QUIC / HTTP3 through the tunnel (XUDP) instead of dropping it
	st.setAppleDirect(!e.cfg.IncludeApns && e.appleOK) // "Apple on direct" = Apple's push network NOT through the tunnel
	st.direct.setChat(e.cfg.ChatDirect && e.chatOK)
	st.direct.pin(e.pinned) // the server itself: direct (hotspot guests' own VPN)
	e.stack = st
	e.running = true
	go e.flusher()
	go e.stallWatch(st)
	e.client.enablePool(true) // ready connections kept fresh: new flows skip TCP/TLS/WS setup
	dns := e.cfg.DNS
	if len(dns) == 0 {
		dns = []string{"8.8.8.8", "1.1.1.1"}
	}
	st.setDNSServers(dns)
	st.warmDNS(dns)
}

// InputPacket hands one IPv4 packet from the device (packetFlow.readPackets) to the stack.
func (e *Engine) InputPacket(pkt []byte) {
	if w := e.currentWarp(); w != nil {
		if len(pkt) > 0 {
			w.input(append([]byte(nil), pkt...))
		}
		return
	}
	st := e.currentStack()
	if st == nil || len(pkt) == 0 {
		return
	}
	st.input(append([]byte(nil), pkt...))
}

// InputPackets hands a batch of packets (each prefixed with a 2-byte big endian length) to the stack.
func (e *Engine) InputPackets(batch []byte) {
	if w := e.currentWarp(); w != nil {
		b := append([]byte(nil), batch...)
		for len(b) >= 2 {
			n := int(binary.BigEndian.Uint16(b))
			if n == 0 || len(b) < 2+n {
				return
			}
			w.input(b[2 : 2+n : 2+n])
			b = b[2+n:]
		}
		return
	}
	st := e.currentStack()
	if st == nil {
		return
	}
	b := append([]byte(nil), batch...)
	for len(b) >= 2 {
		n := int(binary.BigEndian.Uint16(b))
		if n == 0 || len(b) < 2+n {
			return
		}
		st.input(b[2 : 2+n : 2+n])
		b = b[2+n:]
	}
}

func (e *Engine) currentStack() *netStack {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.running {
		return nil
	}
	return e.stack
}

// emit batches packets for the device: one WritePackets call per burst.
func (e *Engine) emit(pkt []byte) {
	if len(pkt) > 0xffff {
		return
	}
	e.outMu.Lock()
	e.outBuf = append(e.outBuf, byte(len(pkt)>>8), byte(len(pkt)))
	e.outBuf = append(e.outBuf, pkt...)
	e.outMu.Unlock()
	select {
	case e.outWake <- struct{}{}:
	default:
	}
}

func (e *Engine) flusher() {
	for {
		select {
		case <-e.stopOut:
			return
		case <-e.outWake:
		}
		e.outMu.Lock()
		b := e.outBuf
		e.outBuf = nil
		e.outMu.Unlock()
		if len(b) > 0 {
			e.flow.WritePackets(b)
		}
	}
}

// NetworkChanged: another network, another address, or the network came back after a longer drop. Mux tunnels, VDNS,
// warm sockets and the server address cache are rebuilt; app connections are reset so apps reconnect at once.
func (e *Engine) NetworkChanged() {
	e.mu.Lock()
	c, st, on, w := e.client, e.stack, e.running, e.warp
	e.mu.Unlock()
	if !on {
		return
	}
	if w != nil {
		c.resetPool()
		w.reconnect() // a new UDP tunnel; the WireGuard session goes on
		return
	}
	c.resetPool()
	st.networkChanged(true)
	socksReset(st) // hev mode: app connections of the old path
}

// stallWatch: recovery when iOS reports no path change (a carrier re-attach, 4G <-> 5G, a call on some networks).
// Every 2 s: when nothing came back for 8 s while apps kept sending, the server is asked on a new connection. It answers:
// nothing is cut (a slow website, a one-way upload), only the DNS tunnels are checked. No answer twice: the path is dead
// and the tunnels are rebuilt as on a network change. Before, 15 s of silence alone cut every connection.
func (e *Engine) stallWatch(st *netStack) {
	var lastUp, lastDown, upAtStall int64 = -1, -1, 0
	var since, quiet time.Time
	for {
		time.Sleep(2 * time.Second)
		e.mu.Lock()
		alive := e.running && e.stack == st
		e.mu.Unlock()
		if !alive {
			return
		}
		up, down := st.upBytes.Load(), st.downBytes.Load()
		now := time.Now()
		if lastDown >= 0 && down == lastDown && up > lastUp {
			if since.IsZero() {
				since, upAtStall = now, lastUp
			} else if now.Sub(since) >= 8*time.Second && up-upAtStall >= 2<<10 && now.After(quiet) {
				since = time.Time{}
				quiet = now.Add(30 * time.Second)
				e.mu.Lock()
				c := e.client
				e.mu.Unlock()
				if c == nil {
					return
				}
				if c.check("1.1.1.1", 5*time.Second) != nil && st.downBytes.Load() == down &&
					c.check("www.google.com", 6*time.Second) != nil && st.downBytes.Load() == down {
					e.NetworkChanged()
					if e.smartOn() {
						e.replaceDead(c, &quiet)
					}
				} else {
					c.checkNow()
				}
			}
		} else if down != lastDown {
			since = time.Time{}
		}
		lastUp, lastDown = up, down
	}
}

// CheckNow: same network back after a short drop: tunnels are pinged, only a dead one is replaced.
func (e *Engine) CheckNow() {
	e.mu.Lock()
	c, on := e.client, e.running
	e.mu.Unlock()
	if on {
		c.dropWarm() // ready connections from before the drop: new ones cost nothing yet, a dead one would
		c.checkNow()
	}
}

// Stats is {"up":..,"down":..,"flows":..,"transport":".."} for the app.
func (e *Engine) Stats() string {
	e.mu.Lock()
	st, c, w := e.stack, e.client, e.warp
	id := e.serverID
	e.mu.Unlock()
	o := map[string]any{"up": 0, "down": 0, "flows": 0}
	if id != "" {
		o["server"] = id // Smart connect may have chosen another one than the app
	}
	if w != nil {
		o["up"] = w.upBytes.Load()
		o["down"] = w.downBytes.Load()
		if c != nil {
			o["transport"] = c.transportInUse() + "+warp"
		}
		b, _ := json.Marshal(o)
		return string(b)
	}
	if st != nil {
		o["up"] = st.upBytes.Load()
		o["down"] = st.downBytes.Load()
		o["flows"] = st.activeFlows()
	}
	if c != nil {
		o["transport"] = c.transportInUse()
	}
	b, _ := json.Marshal(o)
	return string(b)
}

// Stop ends the session (stopTunnel). Safe to call more than once.
func (e *Engine) Stop() {
	e.stopped.Store(true)
	e.mu.Lock()
	was := e.running
	e.running = false
	c, st, w := e.client, e.stack, e.warp
	e.client, e.stack, e.warp = nil, nil, nil
	e.mu.Unlock()
	if was {
		close(e.stopOut)
	}
	if w != nil {
		w.stop()
	}
	if c != nil {
		c.shutdown()
	}
	if st != nil {
		st.stop()
	}
}

// Ping measures the latency of a server like a speed test shows it (one round trip on an open connection, after an
// end-to-end check), in ms. Used by the app and, while connected, by the extension (real network, open VDNS tunnel).
func Ping(profileJSON string, timeoutMs int, deviceID, deviceName string) (int, error) {
	p, err := decodeProfile(profileJSON)
	if err != nil {
		return 0, err
	}
	if deviceID != "" || deviceName != "" {
		setDevice(deviceID, deviceName)
	}
	if timeoutMs <= 0 {
		timeoutMs = 6000
	}
	if p.isDnsLike() || p.isVayDns() { // a DNS tunnel needs several query rounds to log in
		if timeoutMs < 15000 {
			timeoutMs = 15000
		}
	}
	if p.needsClock() { // AJK / VMess: an iPhone clock that is off read as "Timeout"
		clockSync(false, 3*time.Second)
	}
	c := newClient(p)
	defer func() {
		if !p.isVayDns() { // the VDNS tunnel is shared with a running VPN: keep it
			c.shutdown()
		}
	}()
	return c.latency(time.Duration(timeoutMs) * time.Millisecond)
}
