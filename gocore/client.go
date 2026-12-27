package ajkcore

import (
	"errors"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ajkClient opens tunnels to a server described by a Profile. Thread-safe; holds no connection itself except the warm
// pool and the mux sessions.
type ajkClient struct {
	p         Profile
	link      *udpTypeLink    // UDP servers: one session carries everything (udplink.go)
	vayKept   atomic.Bool // VDNS: this client is the VPN's own (vayKeep)
	mu        sync.Mutex
	// WebSocket was refused (a CDN stripped it) AND the server answered XHTTP on the same path: later connections use XHTTP directly.
	// Before, one refusal was enough: a CDN's short 502 sent the whole session to XHTTP, which a WebSocket inbound does not
	// answer = "connected" without internet until the VPN was connected again.
	wsRefused bool
	fails     atomic.Int32 // connections to the server that failed in a row
	gen       int          // counts resets of the pool
	early     int // ready connections the server had closed before they were used, in a row
	cc        int // 0 = server default, 1 = BBR, 2 = CUBIC

	// pre-warmed pool: TCP (+TLS) + HTTP upgrade done before the first byte is needed
	pool        []warmStream
	filling     int
	noFillUntil float64
	poolOn      bool
	lastUse     float64
	keeperStop  chan struct{}

	// AJK-MUX (XTCP / XUDP): app connections share a few warm, pinged tunnels instead of one tunnel each
	mux *muxPool
	// game / voice UDP gets its own mux tunnel: on the shared one a download in another app sat in front of every game
	// packet (lag spikes, "reconnecting" in games). DNS (53) and QUIC (443) stay on the shared tunnels.
	gameMux *muxPool

	// V2RAY XUDP (full cone), like Xray / V2Box
	coneFails int
	coneOff   bool
}

type warmStream struct {
	s  stream
	at float64
}

const (
	poolTTL    = 9.0   // the server drops an idle un-authenticated socket after 15 s
	poolTarget = 3     // WebSocket (XHTTP keeps 2: two sockets each, the extension has little memory)
	poolActive = 120.0 // keep the pool topped up while a flow was opened in the last 2 minutes

	// V2RAY: Xray closes a connection that sends no request within 4 s, so ready connections live 3 s and are replaced
	// a little before that, and only while the phone is really in use.
	v2PoolTTL    = 3.0
	v2PoolRenew  = 1.8
	v2PoolActive = 20.0
	v2GameActive = 5.0 // a game is running: no steady handshakes beside it
)

func newClient(p Profile) *ajkClient {
	if h2Poolable(&p) {
		p.h2 = nil
		p.h2 = &h2Pool{p: p}
	}
	c := &ajkClient{p: p}
	if p.isUdp() {
		c.link = newUDPLink(p)
	}
	return c
}

func (c *ajkClient) setCongestion(id int) {
	if id >= 1 && id <= 4 { // 1 BBR, 2 CUBIC, 3 BBR v2, 4 BBR v3
		c.cc = id
	} else {
		c.cc = 0
	}
}

func (c *ajkClient) muxable() bool {
	p := &c.p
	return !(p.isVayDns() || p.isSocks5() || p.isUdp() || p.Type == "v2ray")
}

func (c *ajkClient) muxPool() *muxPool  { c.mu.Lock(); defer c.mu.Unlock(); return c.mux }
func (c *ajkClient) gamePool() *muxPool { c.mu.Lock(); defer c.mu.Unlock(); return c.gameMux }

// setMux turns mux on (sessions parallel tunnels). Only AJK stream transports; VDNS has its own smux.
func (c *ajkClient) setMux(on bool, sessions int) {
	c.mu.Lock()
	old, oldGame := c.mux, c.gameMux
	if !on || !c.muxable() {
		c.mux, c.gameMux = nil, nil
		c.mu.Unlock()
		if old != nil {
			old.close()
		}
		if oldGame != nil {
			oldGame.close()
		}
		return
	}
	if old != nil {
		c.mu.Unlock()
		old.setMax(sessions)
		return
	}
	slow := c.p.isDnsLike()
	dead := 8.0
	if slow {
		dead = 25
	}
	c.mux = newMuxPool(sessions, dead, func() (*muxSession, error) { return c.dialMux(slow) })
	c.gameMux = newMuxPool(1, dead, func() (*muxSession, error) { return c.dialMux(slow) })
	c.mu.Unlock()
}

// muxActive: connections really go through mux (the server supports it).
func (c *ajkClient) muxActive() bool {
	m := c.muxPool()
	return m != nil && !m.isUnsupported()
}

func (c *ajkClient) dialMux(slow bool) (*muxSession, error) {
	s, err := c.openStream()
	if err != nil {
		return nil, err
	}
	cmd, err := encodeCommand(cmdMux, "0.0.0.0", 0, c.cc)
	if err != nil {
		s.close()
		return nil, err
	}
	to := 10 * time.Second
	if slow {
		to = 20 * time.Second
	}
	return openMuxSession(s, c.p.Secret, cmd, to)
}

func (c *ajkClient) enablePool(on bool) {
	if on {
		if m := c.muxPool(); m != nil {
			m.warm() // first mux tunnels ready before the first app connection / game packet
		}
		if g := c.gamePool(); g != nil {
			g.warm()
		}
	}
	c.mu.Lock()
	c.poolOn = on
	if on {
		c.lastUse = nowSec()
	}
	c.mu.Unlock()
	if on {
		if c.p.h2 != nil {
			c.p.h2.enable()
		}
		c.startKeeper()
		c.refill()
	} else {
		c.stopKeeper()
		c.closePool()
	}
}

// resetPool: network changed (Wi-Fi <-> mobile data): warm sockets, mux tunnels and the cached server address
// belong to the old path; drop and rebuild them.
func (c *ajkClient) resetPool() {
	if m := c.muxPool(); m != nil {
		m.killAll("network changed") // streams on it fail now: apps reconnect at once
	}
	if g := c.gamePool(); g != nil {
		g.killAll("network changed")
	}
	if c.p.isVayDns() {
		vayReset() // the tunnel's sockets belong to the old network
	} else if c.p.isDnsLike() {
		renewDNSPorts()
	}
	c.closePool()
	if c.p.h2 != nil {
		c.p.h2.clear(false)
	}
	netConns.drop() // everything else on the old network, also what is just being opened
	forgetResolved()
	device.mu.Lock()
	device.haveLocal = false // the device has another address on the new network
	device.mu.Unlock()
	c.mu.Lock()
	c.noFillUntil = 0
	c.lastUse = nowSec()
	c.gen++
	c.filling = 0
	c.wsRefused = false
	c.fails.Store(0)
	on := c.poolOn
	c.mu.Unlock()
	if c.link != nil {
		c.link.moved()
		return
	}
	c.refill()
	if on {
		if c.p.h2 != nil {
			c.p.h2.enable()
		}
		if m := c.muxPool(); m != nil {
			m.warm()
		}
		if g := c.gamePool(); g != nil {
			g.warm()
		}
	}
}

// checkNow: same network back after a short drop: check the tunnels by ping instead of cutting every connection.
func (c *ajkClient) checkNow() {
	if m := c.muxPool(); m != nil {
		m.checkNow()
	}
	if g := c.gamePool(); g != nil {
		g.checkNow()
	}
}

// survives: open connections go on by themselves after the phone changed its network; they must not be cut.
func (c *ajkClient) survives() bool { return c.link != nil }

func (c *ajkClient) shutdown() {
	if c.link != nil {
		c.link.close()
	}
	c.mu.Lock()
	c.poolOn = false
	m, g := c.mux, c.gameMux
	c.mux, c.gameMux = nil, nil
	c.mu.Unlock()
	if m != nil {
		m.close()
	}
	if g != nil {
		g.close()
	}
	if c.vayKept.Swap(false) {
		vayRelease(&c.p) // only the tunnel of this server; a ping test's tunnel ends by itself
	}
	c.stopKeeper()
	c.closePool()
	if c.p.h2 != nil {
		c.p.h2.clear(true)
	}
}

// startKeeper replaces pooled connections before they expire, so a new flow always finds a fresh one.
func (c *ajkClient) startKeeper() {
	c.mu.Lock()
	if c.keeperStop != nil {
		c.mu.Unlock()
		return
	}
	stop := make(chan struct{})
	c.keeperStop = stop
	c.mu.Unlock()
	every := 2 * time.Second
	if c.v2Pooled() {
		every = 600 * time.Millisecond
	}
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				c.maintain()
			}
		}
	}()
}

func (c *ajkClient) stopKeeper() {
	c.mu.Lock()
	k := c.keeperStop
	c.keeperStop = nil
	c.mu.Unlock()
	if k != nil {
		close(k)
	}
}

func (c *ajkClient) maintain() {
	c.mu.Lock()
	on, used := c.poolOn, c.lastUse
	c.mu.Unlock()
	if !on {
		return
	}
	if c.p.h2 != nil {
		c.p.h2.maintain()
	}
	c.purgeExpired()
	active := poolActive
	if c.v2Pooled() {
		active = v2PoolActive
		if gameLive.Load() > 0 {
			active = v2GameActive
		}
	}
	if nowSec()-used < active {
		c.refill()
	}
}

// v2Pooled: V2RAY transports without HTTP/2 (those have their own pool, h2pool.go).
func (c *ajkClient) v2Pooled() bool { return c.p.isV2() && !h2Poolable(&c.p) }

func (c *ajkClient) ttl() float64 {
	if c.v2Pooled() {
		return v2PoolTTL
	}
	return poolTTL
}

func streamAlive(s stream) bool {
	switch x := s.(type) {
	case *xhttpStream:
		return x.isAlive()
	case *wsStream:
		return !x.c.peerClosed()
	case *upgradeStream:
		return !x.c.peerClosed()
	case *tcpStream:
		return !x.c.peerClosed()
	case *v2XhttpStream:
		return x.isAlive()
	}
	return true
}

// droppedEarly counts ready connections the server did not keep; a server that never does gets none for a while.
// Caller holds mu.
func (c *ajkClient) droppedEarly() {
	c.early++
	if c.early >= 6 {
		c.early = 0
		c.noFillUntil = nowSec() + 300
	}
}

func (c *ajkClient) purgeExpired() {
	t, ttl := nowSec(), c.ttl()
	var dead []stream
	c.mu.Lock()
	kept := c.pool[:0]
	for _, w := range c.pool {
		if t-w.at > ttl {
			dead = append(dead, w.s)
		} else if !streamAlive(w.s) {
			c.droppedEarly()
			dead = append(dead, w.s)
		} else {
			kept = append(kept, w)
		}
	}
	c.pool = kept
	c.mu.Unlock()
	for _, s := range dead {
		s.close()
	}
}

// poolableLocked: caller holds mu.
func (c *ajkClient) poolableLocked() bool {
	if c.mux != nil && !c.mux.isUnsupported() { // mux keeps its own warm tunnels
		return false
	}
	p := &c.p
	if p.isV2() {
		return !h2Poolable(p)
	}
	if p.isVayDns() || p.isDnsLike() || p.isSocks5() || p.isUdp() || p.Type == "grpc" {
		return false
	}
	if p.Type == "httpupgrade" {
		return true
	}
	if p.Type == "ws" {
		return !c.wsRefused
	}
	return !p.hasProxy() // XHTTP (or WebSocket that fell back to it)
}

func (c *ajkClient) openWarm() (stream, error) {
	if c.p.isV2() {
		if _, err := v2ID(&c.p); err != nil {
			return nil, err
		}
		return openV2Transport(&c.p)
	}
	if c.p.Type == "httpupgrade" {
		return openUpgrade(&c.p)
	}
	c.mu.Lock()
	refused := c.wsRefused
	c.mu.Unlock()
	if c.p.Type == "ws" && !refused {
		return openWS(&c.p)
	}
	x := newXhttp(&c.p)
	if !x.awaitReady(8 * time.Second) {
		x.close()
		return nil, ajkErr("xhttp warm-up timed out")
	}
	return x, nil
}

func (c *ajkClient) closePool() {
	c.mu.Lock()
	all := c.pool
	c.pool = nil
	c.mu.Unlock()
	for _, w := range all {
		go w.s.close() // all at once: on a dead network each close may wait
	}
}

// dropWarm: the ready connections are probably dead (same server, same moment as one that just broke).
func (c *ajkClient) dropWarm() {
	c.closePool()
	if c.p.h2 != nil {
		c.p.h2.clear(false)
	}
}

func (c *ajkClient) takeWarm() stream {
	t := nowSec()
	var got stream
	var stale []stream
	c.mu.Lock()
	c.lastUse = t
	ttl, newest := c.ttl(), c.v2Pooled()
	for len(c.pool) > 0 {
		i := 0
		if newest { // the server's 4 s clock runs: the youngest has the most time left
			i = len(c.pool) - 1
		}
		w := c.pool[i]
		c.pool = append(c.pool[:i:i], c.pool[i+1:]...)
		if t-w.at <= ttl {
			if streamAlive(w.s) {
				got = w.s
				c.early = 0
				break
			}
			c.droppedEarly()
		}
		stale = append(stale, w.s)
	}
	c.mu.Unlock()
	for _, s := range stale {
		go s.close()
	}
	c.refill()
	return got
}

func (c *ajkClient) refill() {
	c.mu.Lock()
	if !c.poolOn || !c.poolableLocked() || nowSec() < c.noFillUntil {
		c.mu.Unlock()
		return
	}
	target := 2
	if (c.p.Type == "ws" && !c.wsRefused) || c.p.Type == "httpupgrade" || c.p.isV2() {
		target = poolTarget
	}
	if gameLive.Load() > 0 {
		target = 1 // a game is running: no handshake bursts beside it
	}
	ready := len(c.pool)
	if c.v2Pooled() { // one about to expire is replaced before it is gone
		t := nowSec()
		ready = 0
		for _, w := range c.pool {
			if t-w.at < v2PoolRenew {
				ready++
			}
		}
	}
	n := target - ready - c.filling
	if n <= 0 {
		c.mu.Unlock()
		return
	}
	c.filling += n
	g := c.gen
	c.mu.Unlock()
	for i := 0; i < n; i++ {
		go func() {
			s, err := c.openWarm()
			// Only err counts: after a failure s can be a nil *wsStream inside a non-nil interface. It went into the pool, and the
			// next app connection crashed the VPN process.
			ok := err == nil && s != nil
			c.mu.Lock()
			if err != nil && g == c.gen { // a refused upgrade too: openStream finds out what works
				c.noFillUntil = nowSec() + 3
			}
			if g == c.gen {
				c.filling--
			}
			keep := ok && c.poolOn && g == c.gen
			if keep {
				c.pool = append(c.pool, warmStream{s: s, at: nowSec()})
			}
			c.mu.Unlock()
			if ok && !keep {
				s.close()
			}
		}()
	}
}

// openV2 is one VLESS / VMess connection, on a ready transport when there is one: the request then goes out at once
// instead of after TCP + TLS + WebSocket (3-4 round trips).
func (c *ajkClient) openV2(udp bool, host string, port int, mux bool) (*v2Conn, error) {
	c.mu.Lock()
	use := c.poolOn && c.v2Pooled()
	c.mu.Unlock()
	if use {
		if w, ok := c.takeWarm().(chunkStream); ok {
			if v, err := openV2On(&c.p, w, udp, host, port, mux); err == nil {
				return v, nil
			} // closed in this moment: a new one
		}
	}
	return openV2(&c.p, udp, host, port, mux)
}

func (c *ajkClient) openTCP(host string, port int) (tcpTunnel, error) {
	t, err := c.openTCPNow(host, port)
	if err != nil {
		c.fails.Add(1)
	} else {
		c.fails.Store(0)
	}
	return t, err
}

func (c *ajkClient) openTCPNow(host string, port int) (tcpTunnel, error) {
	if c.link != nil {
		return c.link.openTCP(host, port)
	}
	if c.p.Type == "v2ray" {
		v, err := c.openV2(false, host, port, false)
		if err != nil {
			return nil, err
		}
		return &v2TCP{v: v}, nil
	}
	if c.p.isSocks5() {
		return socksOpenTCP(&c.p, host, port)
	}
	if m := c.muxPool(); m != nil && !m.isUnsupported() {
		if st, err := m.open(false, host, port); err == nil {
			return &muxTCP{m: st}, nil
		}
		// no mux session right now (or an older server): one tunnel for this connection
	}
	ch, err := c.begin(cmdTCP, host, port)
	if err != nil {
		return nil, err
	}
	return &chanTunnel{ch: ch}, nil
}

func (c *ajkClient) supportsCone() bool {
	if c.p.Type != "v2ray" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.coneOff
}

func (c *ajkClient) openCone(globalID []byte) (*xudpConn, error) {
	if !c.supportsCone() {
		return nil, ajkErr("XUDP off")
	}
	v, err := c.openV2(false, "v1.mux.cool", 666, true)
	if err != nil {
		return nil, err
	}
	return newXudp(v, globalID, c.coneResult), nil
}

// coneResult: a server that closes XUDP connections without ever answering does not support it (old v2ray): after
// 3 such connections in a row, UDP goes back to one VLESS / VMess UDP connection per destination.
func (c *ajkClient) coneResult(ok bool) {
	c.mu.Lock()
	if ok {
		c.coneFails = 0
	} else {
		c.coneFails++
		if c.coneFails >= 3 {
			c.coneOff = true
		}
	}
	c.mu.Unlock()
}

func (c *ajkClient) openUDP(host string, port int) (udpTunnel, error) {
	if c.link != nil {
		return c.link.openUDP(host, port)
	}
	if c.p.Type == "v2ray" {
		v, err := c.openV2(true, host, port, false)
		if err != nil {
			return nil, err
		}
		return &v2UDP{v: v}, nil
	}
	if c.p.isSocks5() {
		return socksOpenUDP(&c.p, host, port)
	}
	game := port != 53 && port != 443
	if g := c.gamePool(); game && g != nil && !g.isUnsupported() {
		if st, err := g.open(true, host, port); err == nil {
			return &muxUDP{m: st}, nil
		}
	}
	if m := c.muxPool(); m != nil && !m.isUnsupported() {
		if st, err := m.open(true, host, port); err == nil {
			return &muxUDP{m: st}, nil
		}
	}
	ch, err := c.begin(cmdUDP, host, port)
	if err != nil {
		return nil, err
	}
	return &chanUDP{ch: ch}, nil
}

func (c *ajkClient) begin(cmd byte, host string, port int) (*ajkChannel, error) {
	command, err := encodeCommand(cmd, host, port, c.cc)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	usePool := c.poolOn
	c.mu.Unlock()
	if usePool {
		if w := c.takeWarm(); w != nil {
			ch := newClientChannel(w, c.p.Secret)
			if err := ch.send(command); err == nil {
				return ch, nil
			}
			w.close() // went stale while idle: fall through to a fresh one
		}
	}
	s, err := c.openStream()
	if err != nil {
		return nil, err
	}
	ch := newClientChannel(s, c.p.Secret)
	if err := ch.send(command); err != nil {
		s.close()
		return nil, err
	}
	return ch, nil
}

// transportInUse: "ws", "grpc", "dns", "dns2", or "xhttp" when this profile is xhttp or WebSocket fell back.
func (c *ajkClient) transportInUse() string {
	p := &c.p
	var t string
	c.mu.Lock()
	refused := c.wsRefused
	c.mu.Unlock()
	if p.isDnsLike() || p.isVayDns() || p.isSocks5() || p.isUdp() || p.Type == "v2ray" || p.Type == "grpc" || p.Type == "httpupgrade" {
		t = p.Type
	} else if p.Type == "ws" && !refused {
		t = "ws"
	} else {
		t = "xhttp"
	}
	if c.muxActive() {
		return t + "+mux"
	}
	return t
}

// dnsProfileResolved: DNS / DNS2 to a resolver or server given by NAME is looked up with our own resolver
// (cache + DoH): the system lookup from inside the extension can go to the tunnel's own DNS (itself).
func (c *ajkClient) dnsProfileResolved() Profile {
	p := c.p
	h := p.dnsHost()
	if h == "" || parseIPv4(h) != nil || strings.Contains(h, ":") {
		return p
	}
	ip := resolveHost(h)
	if ip == "" {
		return p
	}
	lit := ip
	if strings.Contains(ip, ":") {
		lit = "[" + ip + "]"
	}
	if p.isDns() && strings.TrimSpace(p.Resolver) != "" {
		p.Resolver = lit + ":" + strconv.Itoa(p.dnsPort())
	} else {
		p.Address = ip
	}
	return p
}

func (c *ajkClient) openStream() (stream, error) {
	p := &c.p
	switch {
	case p.isUdp():
		return nil, ajkErr("UDP has no AJK stream")
	case p.isSocks5():
		return nil, ajkErr("SOCKS5 has no AJK stream")
	case p.Type == "v2ray":
		return nil, ajkErr("V2RAY has no AJK stream")
	case p.isVayDns():
		st, err := vayOpen(p)
		if err != nil {
			return nil, err
		}
		return &vayStream{s: st}, nil
	case p.isDnsLike():
		dp := c.dnsProfileResolved()
		return newDnsStream(&dp)
	case p.Type == "grpc":
		return openGrpc(p)
	case p.Type == "httpupgrade":
		return openUpgrade(p)
	}
	c.mu.Lock()
	refused := c.wsRefused
	c.mu.Unlock()
	if p.Type == "ws" && !refused {
		ws, err := openWS(p)
		if err == nil {
			return ws, nil
		}
		var ur *errUpgradeRefused
		if !errors.As(err, &ur) || p.hasProxy() { // proxy mode is WS only: no XHTTP fallback
			return nil, err
		}
		x := newXhttp(p)
		if !x.awaitAccepted(6 * time.Second) {
			go x.close()
			return nil, err
		}
		c.mu.Lock()
		c.wsRefused = true // this server speaks XHTTP on the same path
		c.mu.Unlock()
		return x, nil
	}
	return newXhttp(p), nil
}

// probe is an end-to-end check: connects, authenticates and asks the server to reach host:port. Returns elapsed ms.
func (c *ajkClient) probe(host string, port int, timeout time.Duration) (int, error) {
	t0 := nowSec()
	isSocks := c.p.isSocks5()
	ms, err := withTimeout(timeout, nil, func() (int, error) {
		t, err := c.openTCP(host, port)
		if err != nil {
			return 0, err
		}
		defer t.close()
		if err := t.awaitConnected(); err != nil {
			return 0, err
		}
		return int((nowSec() - t0) * 1000), nil
	})
	if err == nil {
		return ms, nil
	}
	if err.Error() == "Server did not answer in time" || c.link != nil && !isEOF(err) { // UDP says itself what is wrong
		return 0, err
	}
	if isEOF(err) {
		if isSocks {
			return 0, ajkErr("SOCKS5 server closed the connection")
		}
		return 0, ajkErr("Server closed the connection (wrong secret, path, or device clock?)")
	}
	return 0, ajkErr("Server did not answer in time (" + err.Error() + ")")
}

// check: does the server carry traffic right now? V2RAY servers do not say whether the login was right, so there an answer
// from the internet is waited for (on a new connection).
func (c *ajkClient) check(host string, timeout time.Duration) error {
	if !c.p.isV2() {
		_, err := c.probe(host, 443, timeout)
		return err
	}
	_, err := withTimeout(timeout, nil, func() (int, error) {
		v, err := openV2(&c.p, false, host, 80, false)
		if err != nil {
			return 0, err
		}
		defer v.close()
		stop := time.AfterFunc(timeout, v.close)
		defer stop.Stop()
		if err := v.write([]byte("HEAD /generate_204 HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n")); err != nil {
			return 0, err
		}
		d, err := v.read()
		if err == nil && len(d) == 0 {
			err = ajkErr("Server closed the connection (wrong UUID or path?)")
		}
		return 0, err
	})
	return err
}

// alive: a real answer through the server from one of two well-known places. The second only starts when the first is slow.
func (c *ajkClient) alive(limit time.Duration) error {
	next := 1200 * time.Millisecond
	if smartSlow(&c.p) {
		limit, next = 12*time.Second, 4*time.Second
	}
	hosts := []string{"1.1.1.1", "www.google.com"}
	got := make(chan error, len(hosts))
	run := func(h string) { got <- c.check(h, limit) }
	var err error
	go run(hosts[0])
	left := 1
	select {
	case err = <-got:
		if err == nil {
			return nil
		}
		left--
	case <-time.After(next):
	}
	go run(hosts[1])
	for left++; left > 0; left-- {
		if e := <-got; e == nil {
			return nil
		} else if err == nil {
			err = e
		}
	}
	return err
}

// latency is what a speed test shows as "ping": the round trip on an OPEN connection, best of a few. The server is
// still checked end to end first, so a dead server never shows a number.
//   - servers with mux: one mux tunnel, a stream to 1.1.1.1:443 as the check, then 4 PING / PONG on the open tunnel;
//   - older servers / SOCKS5 / V2RAY: the end-to-end check, then the best of 3 plain TCP connects to the server.
func (c *ajkClient) latency(timeout time.Duration) (int, error) {
	if c.muxable() {
		s, err := withTimeout(timeout, func(s *muxSession) { s.kill("late") }, func() (*muxSession, error) {
			return c.dialMux(c.p.isDnsLike())
		})
		if err == nil {
			defer s.kill("latency test done")
			killer := time.AfterFunc(timeout, func() { s.kill("Server did not answer in time") })
			defer killer.Stop()
			m, err := s.openStream(false, "1.1.1.1", 443)
			if err != nil {
				return 0, err
			}
			err = m.awaitStatus() // end to end: the server reaches the internet
			m.close()
			if err != nil {
				return 0, err
			}
			best := math.MaxFloat64
			for i := 0; i < 4; i++ {
				r, err := s.rtt(timeout)
				if err != nil {
					return 0, err
				}
				best = math.Min(best, r)
			}
			return int(math.Max(1, math.Round(best))), nil
		}
		if !errors.Is(err, errMuxUnsupported) {
			return 0, err
		}
		// older server: measured the old way below
	}
	full, err := c.probe("1.1.1.1", 443, timeout)
	if err != nil {
		return 0, err
	}
	if c.link != nil { // as measured by the packets themselves
		if rtt := c.link.rttMs(); rtt > 0 {
			full = min(full, rtt)
		}
		return max(1, full), nil
	}
	if !(c.p.isDnsLike() || c.p.isVayDns()) {
		best := math.MaxInt
		for i := 0; i < 3; i++ {
			if ms, err := withTimeout(3*time.Second, nil, c.tcpConnectMs); err == nil && ms < best {
				best = ms
			}
		}
		if best != math.MaxInt {
			if full < best {
				best = full
			}
			if best < 1 {
				best = 1
			}
			return best, nil
		}
	}
	if c.p.isVayDns() {
		if again, err := c.probe("1.1.1.1", 443, timeout); err == nil && again < full {
			full = again
		}
	}
	if full < 1 {
		full = 1
	}
	return full, nil
}

// tcpConnectMs is the time of one plain TCP connect to the server (SOCKS5: its proxy), in ms.
func (c *ajkClient) tcpConnectMs() (int, error) {
	host, port := c.p.Address, c.p.Port
	if !c.p.isSocks5() && c.p.hasProxy() {
		host, port = c.p.proxyHost(), c.p.proxyPort()
	}
	t0 := nowSec()
	conn, err := openTCP(host, port, nil, 3)
	if err != nil {
		return 0, err
	}
	ms := int(math.Round((nowSec() - t0) * 1000))
	conn.close()
	return ms, nil
}
