package ajkcore

import (
	"math"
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
const Version = "1.4.28-go"

// PacketFlow is implemented in Swift by the packet tunnel provider. WritePackets receives a batch of IPv4 packets
// for the device, each one prefixed with its length (2 bytes, big endian). The batch is only valid during the call.
type PacketFlow interface {
	WritePackets(batch []byte)
}

// Engine is one VPN session inside the network extension.
type Engine struct {
	cfg    *tunnelConfig
	raw    string // cfg as it came
	flow   PacketFlow
	client *ajkClient
	stack  *netStack

	mu      sync.Mutex
	running bool
	appleOK bool // Apple push / chat servers answer on the real network (directcheck.go)
	chatOK  bool
	guessed    bool // both are the answer of the last session: asked again right after the start
	routesLate bool // the server's address came after the first tunnel settings, or is another one now
	guard      *netGuard
	verifying  atomic.Bool // Verify decides about the server right now
	switching  atomic.Int32 // SwitchServer runs: a new server is tested next to the old one
	turn       atomic.Int64 // counts the choices of a server while the VPN runs: the newest one counts
	offline    atomic.Bool // iOS says there is no network at all
	quiet      time.Time   // replaceDead: only used by the guard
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
		debug.SetMemoryLimit(32 << 20) // the Swift side and the packet engine's buffers live in the same ~50 MB
		debug.SetGCPercent(60)
	})
	cfg, err := decodeConfig(configJSON)
	if err != nil {
		return nil, err
	}
	return &Engine{cfg: cfg, raw: configJSON, smart: decodeSmart(configJSON), bad: map[string]time.Time{}, serverID: cfg.ServerID, flow: flow, outWake: make(chan struct{}, 1), stopOut: make(chan struct{})}, nil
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
	return hideServer(&p, msg)
}

func hideServer(p *Profile, msg string) string {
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
	if c.link != nil { // UDP: nothing came back for 3 s
		c.link.onQuiet = func() { go e.udpQuiet(c) }
	}
	if p.isVayDns() {
		c.vayKept.Store(true)
		vayKeep(&c.p)
	}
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
	prepareWait = 3 * time.Second        // most time for looking up a server given by name (first connect only)
	directWait  = 800 * time.Millisecond // ... for "can this network reach Apple without the VPN" (first connect only)
	clockWait   = 500 * time.Millisecond // ... for the real time (a wrong clock is corrected by Verify anyway)
)

// Prepare is the short half of Connect: everything the tunnel settings need, no waiting for the server itself. What the last
// session found out is used at once and asked again behind the running VPN, so only the first connect ever waits here.
func (e *Engine) Prepare() error {
	p := e.profile()
	c, err := e.newSession(p)
	if err != nil {
		return ajkErr(e.hide(err.Error()))
	}
	h := stripBrackets(strings.TrimSpace(p.Address))
	if p.hasProxy() {
		h = stripBrackets(p.proxyHost())
	}
	known := ""
	named := parseIPv4(h) == nil && !strings.Contains(h, ":")
	if named {
		known = primeHost(h)
	}
	addrs := make(chan []uint32, 1)
	go func() {
		if named {
			go resolveHost(h) // the address the first connection needs: looked up before the tunnel takes the phone's DNS
		}
		addrs <- serverAddrs(&p, e.cfg.DNS)
	}()
	apple, chat, guessed := lastDirect()
	type direct struct{ apple, chat bool }
	dir := make(chan direct, 1)
	if !guessed {
		go func() {
			a, ch := checkDirect(!e.cfg.IncludeApns, e.cfg.ChatDirect, directCheckTime)
			rememberDirect(a, ch)
			dir <- direct{a, ch}
		}()
	}
	synced := make(chan struct{})
	go func() {
		defer close(synced)
		if p.needsClock() {
			clockSync(false, clockWait)
		}
	}()
	addrWait := prepareWait
	if known != "" {
		addrWait = 20 * time.Millisecond
	}
	var pinned []uint32
	late := false
	select {
	case pinned = <-addrs:
	case <-time.After(addrWait):
		late = true
		if b := parseIPv4(known); b != nil {
			pinned = []uint32{ipU32(b)}
		}
	}
	if !guessed {
		select {
		case d := <-dir:
			apple, chat = d.apple, d.chat
		case <-time.After(directWait): // no answer yet = through the tunnel; the provider asks again right after the start (DirectPending)
		}
	}
	if p.needsClock() && clockWasRight() {
		go func() { // it was right last time: only when it is wrong now, the first connections are made again
			clockSync(false, 4*time.Second)
			if math.Abs(clockSkew()) > 60 && !e.stopped.Load() {
				c.resetPool()
			}
		}()
	} else {
		<-synced
	}
	e.mu.Lock()
	e.client, e.pinned, e.appleOK, e.chatOK, e.guessed = c, pinned, apple, chat, guessed
	e.mu.Unlock()
	if late {
		go e.lateAddrs(c, <-addrs)
	}
	return nil
}

// lateAddrs: the server's addresses are known now, after the VPN started. The provider sets the routes again (RecheckDirect).
func (e *Engine) lateAddrs(c *ajkClient, now []uint32) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.client != c || len(now) == 0 {
		return
	}
	have := map[uint32]bool{}
	for _, ip := range e.pinned {
		have[ip] = true
	}
	for _, ip := range now {
		if !have[ip] {
			e.routesLate = true
		}
	}
	e.pinned = now
	if e.stack != nil {
		e.stack.direct.pin(now)
	}
}

// Verify is the other half, run while the VPN is already up: does the server really carry traffic? Three tries on new
// connections (a radio waking up, a clock that is off); an error ends the VPN, so "connected" never stays on for a dead
// server. nil also when the VPN was stopped meanwhile, or when it is the phone's network that is missing: the guard waits for it.
func (e *Engine) Verify() error {
	e.mu.Lock()
	c, st, g := e.client, e.stack, e.guard
	e.mu.Unlock()
	if c == nil || st == nil {
		return nil
	}
	turn := e.turn.Load()
	mine := func() bool { return !e.stopped.Load() && e.turn.Load() == turn } // else SwitchServer decides now
	e.verifying.Store(true)
	defer e.verifying.Store(false)
	p := e.profile()
	var last error
	for i := 0; i < 3; i++ {
		if i > 0 {
			if p.needsClock() && !clockSynced() {
				clockSync(true, 3*time.Second)
			}
			time.Sleep(400 * time.Millisecond)
			if !mine() {
				return nil
			}
			c.resetPool() // what was opened first may hang on a network that was not ready: before, all apps waited on it
		}
		if last = c.alive(checkWait); last == nil {
			return nil
		}
		e.mu.Lock()
		here := e.running && e.client == c && e.turn.Load() == turn
		e.mu.Unlock()
		if !here || st.downBytes.Load() > st.directDown.Load() { // stopped, or apps are already receiving through it
			return nil
		}
		if e.offline.Load() || g != nil && (g.recovering.Load() || g.isChanged()) {
			return nil
		}
	}
	if e.smartOn() { // Smart connect: the VPN stays up and moves to a server that works
		e.markBad()
		if s := e.findBest(); s != nil && e.switchTo(s, turn) {
			return nil
		}
		if !mine() {
			return nil
		}
	}
	hint := ""
	if p.needsClock() {
		hint = clockHint()
	}
	return ajkErr(e.hide(last.Error() + hint))
}

// WarpOn: Cloudflare WARP carries this session (the tunnel then uses TunAddress / TunMtu / WARP's DNS).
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
		e.startGuard()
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
	e.startGuard()
	e.client.enablePool(true) // ready connections kept fresh: new flows skip TCP/TLS/WS setup
	dns := e.cfg.DNS
	if len(dns) == 0 {
		dns = []string{"8.8.8.8", "1.1.1.1"}
	}
	st.setDNSServers(dns)
	st.warmDNS(dns)
}

// StartTun: AjakTun (tundev.go, tcpflow.go, netstack.go) reads and writes the VPN interface itself from now on. fd = TunFd().
// false = that is not possible here (or WARP is on, which takes the packets as they are): the provider moves the packets with packetFlow
// then, through the same engine.
func (e *Engine) StartTun(fd int, watch TunWatcher) bool {
	st := e.currentStack()
	if st == nil || fd < 0 {
		return false
	}
	return st.start(fd, tunHeadLen, func() {
		if watch != nil {
			watch.TunGone()
		}
	}) == nil
}

// TunWatcher hears that the interface was taken away while the VPN runs.
type TunWatcher interface{ TunGone() }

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
			break
		}
		st.feed(b[2 : 2+n : 2+n])
		b = b[2+n:]
	}
	st.settle()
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

// NetworkChanged: another network, another address, or the network came back after a longer drop. Returns at once. The guard
// cuts the old connections and keeps trying until the internet answers again; calls that belong together become one.
func (e *Engine) NetworkChanged() {
	if g := e.currentGuard(); g != nil {
		g.change()
	}
}

// SetOnline: does the iPhone have any network? Without one nothing is tried and no server is called dead.
func (e *Engine) SetOnline(on bool) {
	if e.offline.Swap(!on) && on {
		if g := e.currentGuard(); g != nil {
			g.poke()
		}
	}
}

// CheckNow: same network back after a short drop, or the iPhone woke up: tunnels are pinged and the server is asked;
// everything is replaced only when it does not answer.
func (e *Engine) CheckNow() {
	e.mu.Lock()
	c, on, g := e.client, e.running, e.guard
	e.mu.Unlock()
	if on && c != nil {
		c.dropWarm() // ready connections from before the drop: new ones cost nothing yet, a dead one would
		c.checkNow()
		if g != nil {
			g.poke()
		}
	}
}

// udpQuiet: the UDP session of c ended because nothing came back: the repair starts at once.
func (e *Engine) udpQuiet(c *ajkClient) {
	e.mu.Lock()
	g := e.guard
	mine := e.running && e.client == c && g != nil
	e.mu.Unlock()
	if mine && !g.recovering.Load() { // during a recovery that is no news
		g.change()
	}
}

func (e *Engine) currentGuard() *netGuard {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.running {
		return nil
	}
	return e.guard
}

// startGuard; caller holds the lock.
func (e *Engine) startGuard() {
	st, w := e.stack, e.warp
	now := func() *ajkClient { e.mu.Lock(); defer e.mu.Unlock(); return e.client }
	g := &netGuard{online: func() bool { return !e.offline.Load() }}
	g.alive = func() bool { e.mu.Lock(); defer e.mu.Unlock(); return e.running && e.guard == g }
	g.switching = func() bool { return e.switching.Load() > 0 }
	g.busy = func() bool { return e.verifying.Load() || g.switching() }
	g.reset = func() {
		c := now()
		if c == nil {
			return
		}
		c.resetPool()
		if w != nil {
			w.reconnect() // a new UDP tunnel; the WireGuard session goes on
			return
		}
		st.networkChanged(!c.survives()) // UDP servers: games, calls and downloads simply go on. Others: mux tunnels, DNS; app connections are reset so apps reconnect at once
	}
	if w != nil {
		g.up, g.down = w.upBytes.Load, w.downBytes.Load
		g.failed = func() bool { return false }
		g.check = func(wait time.Duration) bool {
			c := now()
			ok := c != nil && c.alive(wait) == nil
			if ok && !g.recovering.Load() {
				w.reconnect() // the server answers and WARP is silent: its tunnel is the dead part
			}
			return ok
		}
		g.dead = func() {}
	} else {
		// only what goes through the server counts: Apple push on direct made a dead server look alive
		g.up = func() int64 { return st.upBytes.Load() - st.directUp.Load() }
		g.down = func() int64 { return st.downBytes.Load() - st.directDown.Load() }
		g.failed = func() bool {
			c := now()
			return c != nil && c.fails.Load() >= 3 || st.dnsFailing()
		}
		g.check = func(wait time.Duration) bool { c := now(); return c != nil && c.alive(wait) == nil }
		g.dead = func() {
			if e.smartOn() {
				e.replaceDead()
			}
		}
	}
	e.guard = g
	g.start()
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
