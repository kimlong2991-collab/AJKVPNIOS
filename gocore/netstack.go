package ajkcore

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// netStack is a minimal userspace IPv4 network stack ("tun2socks"): it terminates the TCP connections coming out of
// the TUN device and forwards every flow through an upstream. DNS (UDP/53) goes through the DNS proxy; game / voice UDP
// through UDP associations (XUDP); IPv6 is dropped so apps fall back to IPv4.
type flowKey struct {
	sip   uint32
	sport int
	dip   uint32
	dport int
}

const (
	maxFlows    = 300 // flows x per-flow buffer must stay well below the extension's ~50 MB
	udpIdle     = 150 * time.Second
	maxUDPFlows = 128
)

type netStack struct {
	downBuf   atomic.Int64 // bytes waiting in every flow's download buffer (shared budget, see flowBudget)
	sink      func([]byte)
	up        upstream
	mu        sync.Mutex
	flows     map[flowKey]*tcpFlow
	udpFlows  map[flowKey]*udpFlow
	cones     map[flowKey]*coneFlow
	coneIDs   map[flowKey][]byte
	ipID      int
	stopped   bool
	allowQuic bool
	dns       *dnsProxy
	dnsSrv    map[uint32]bool // the VPN's DNS servers: only DNS to these is answered by the proxy (nil = all DNS)
	direct    directSet // "Apple on direct": addresses whose connections skip the tunnel
	stopTick  chan struct{}
	upBytes   atomic.Int64
	downBytes atomic.Int64
}

func newNetStack(sink func([]byte), up upstream) *netStack {
	s := &netStack{sink: sink, up: up, flows: map[flowKey]*tcpFlow{}, udpFlows: map[flowKey]*udpFlow{},
		cones: map[flowKey]*coneFlow{}, coneIDs: map[flowKey][]byte{}, ipID: randIntn(0x10000), stopTick: make(chan struct{})}
	s.dns = newDNSProxy(s)
	s.direct.setOn(true) // the default; the engine sets the user's choice
	go func() {
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-s.stopTick:
				return
			case <-t.C:
				s.tick()
			}
		}
	}()
	return s
}

func (s *netStack) setAllowQuic(on bool) { s.mu.Lock(); s.allowQuic = on; s.mu.Unlock() }

// setAppleDirect: "Apple on direct" (see appledirect.go).
func (s *netStack) setAppleDirect(on bool) { s.direct.setOn(on) }

func (s *netStack) setDNSCache(on bool) {
	s.dns.setCache(on)
}

// setDNSServers: DNS to these addresses (and to the tunnel's own 10.233.0.1) goes to the DNS proxy. DNS to any other
// address is relayed untouched like other UDP: a hotspot guest's AJKDNS2 / VDNS tunnel to its server's port 53 used to be
// answered by the proxy as a normal lookup, so the guest's VPN never connected. Call before traffic flows.
func (s *netStack) setDNSServers(list []string) {
	m := map[uint32]bool{0x0AE90001: true} // 10.233.0.1
	for _, r := range list {
		if b := parseIPv4(strings.TrimSpace(r)); b != nil {
			m[ipU32(b)] = true
		}
	}
	s.dnsSrv = m
}

func (s *netStack) isDNSServer(ip uint32) bool { return s.dnsSrv == nil || s.dnsSrv[ip] }

func (s *netStack) warmDNS(resolvers []string) {
	for _, r := range resolvers {
		if b := parseIPv4(r); b != nil {
			s.dns.warm(ipU32(b))
		}
	}
}

func (s *netStack) addUp(n int)   { s.upBytes.Add(int64(n)) }
func (s *netStack) addDown(n int) { s.downBytes.Add(int64(n)) }

func (s *netStack) activeFlows() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.flows) }

func (s *netStack) stop() {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.stopped = true
	all := make([]*tcpFlow, 0, len(s.flows))
	for _, f := range s.flows {
		all = append(all, f)
	}
	s.flows = map[flowKey]*tcpFlow{}
	s.mu.Unlock()
	close(s.stopTick)
	socksStop(s)
	s.closeUDP(time.Now().Add(time.Hour))
	for _, f := range all {
		f.shutdownSilently()
	}
	s.dns.shutdown()
}

func (s *netStack) nextID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ipID = (s.ipID + 1) & 0xffff
	return s.ipID
}

func (s *netStack) remove(k flowKey, f *tcpFlow) {
	s.mu.Lock()
	if s.flows[k] == f {
		delete(s.flows, k)
	}
	s.mu.Unlock()
}

func (s *netStack) tick() {
	s.mu.Lock()
	all := make([]*tcpFlow, 0, len(s.flows))
	for _, f := range s.flows {
		all = append(all, f)
	}
	s.mu.Unlock()
	t := nowMs()
	for _, f := range all {
		f.tick(t)
	}
	s.dns.tick(t)
	s.closeUDP(time.Now().Add(-udpIdle))
}

// networkChanged: the phone switched network. hard = it really moved to another network / got another address:
// every app connection rides on a tunnel socket of the OLD path and is reset now. A soft call only rebuilds DNS tunnels.
func (s *netStack) networkChanged(hard bool) {
	s.mu.Lock()
	st := s.stopped
	all := make([]*tcpFlow, 0, len(s.flows))
	for _, f := range s.flows {
		all = append(all, f)
	}
	s.mu.Unlock()
	if st {
		return
	}
	s.dns.resetAll()
	if !hard {
		return
	}
	s.closeUDP(time.Now().Add(time.Hour))
	for _, f := range all {
		f.fail()
	}
}

// ------------------------------------------------------------------ input from TUN

func (s *netStack) input(p []byte) {
	ln := len(p)
	if ln < 20 || p[0]>>4 != 4 { // IPv6: dropped on purpose
		return
	}
	s.mu.Lock()
	stopped := s.stopped
	s.mu.Unlock()
	if stopped {
		return
	}
	ihl := int(p[0]&0xf) * 4
	if ihl < 20 || ln < ihl {
		return
	}
	total := u16(p, 2)
	if total < ihl || total > ln {
		return
	}
	ln = total
	if u16(p, 6)&0x3fff != 0 { // fragments are not supported
		return
	}
	src, dst := u32(p, 12), u32(p, 16)
	switch p[9] {
	case protoTCP:
		s.tcp(p[:ln], ihl, src, dst)
	case protoUDP:
		s.udp(p[:ln], ihl, src, dst)
	}
}

func (s *netStack) tcp(p []byte, o int, src, dst uint32) {
	ln := len(p)
	if ln < o+20 {
		return
	}
	sport, dport := u16(p, o), u16(p, o+2)
	seq, ack := u32(p, o+4), u32(p, o+8)
	dataOff := int(p[o+12]>>4) * 4
	flags := int(p[o+13] & 0x3f)
	wnd := u16(p, o+14)
	if dataOff < 20 || o+dataOff > ln {
		return
	}
	payload := p[o+dataOff:]
	k := flowKey{src, sport, dst, dport}
	s.mu.Lock()
	f := s.flows[k]
	if f == nil {
		if flags&tcpSYN != 0 && flags&(tcpACK|tcpRST) == 0 {
			if len(s.flows) >= maxFlows {
				s.mu.Unlock()
				s.sendRstFor(src, sport, dst, dport, seq, ack, flags, len(payload))
				return
			}
			mss, wscale := 0, -1
			for i := o + 20; i+1 < o+dataOff; {
				kind := int(p[i])
				if kind == 0 {
					break
				}
				if kind == 1 {
					i++
					continue
				}
				ol := int(p[i+1])
				if ol < 2 {
					break
				}
				if kind == 2 && ol == 4 && i+3 < o+dataOff {
					mss = u16(p, i+2)
				}
				if kind == 3 && ol == 3 && i+2 < o+dataOff { // window scale
					wscale = int(p[i+2])
					if wscale > 14 {
						wscale = 14
					}
				}
				i += ol
			}
			nf := newTCPFlow(s, k)
			s.flows[k] = nf
			s.mu.Unlock()
			nf.onSyn(seq, mss, wscale)
			return
		}
		s.mu.Unlock()
		if flags&tcpRST == 0 {
			s.sendRstFor(src, sport, dst, dport, seq, ack, flags, len(payload))
		}
		return
	}
	s.mu.Unlock()
	f.onSegment(flags, seq, ack, wnd, payload)
}

// sendRstFor is the RFC 793 reset for a segment that belongs to no connection.
func (s *netStack) sendRstFor(src uint32, sport int, dst uint32, dport int, seq, ack uint32, flags, payLen int) {
	b := make([]byte, 40)
	var rseq, rack uint32
	rflags := tcpRST
	if flags&tcpACK != 0 {
		rseq = ack
	} else {
		rack = seq + uint32(payLen)
		if flags&tcpSYN != 0 {
			rack++
		}
		if flags&tcpFIN != 0 {
			rack++
		}
		rflags = tcpRST | tcpACK
	}
	ipHeader(b, 40, s.nextID(), protoTCP, dst, src)
	put16(b, 20, dport)
	put16(b, 22, sport)
	put32(b, 24, rseq)
	put32(b, 28, rack)
	b[32], b[33] = 0x50, byte(rflags)
	put16(b, 36, transportChecksum(b, protoTCP, dst, src, 20))
	s.sink(b)
}

func (s *netStack) udp(p []byte, o int, src, dst uint32) {
	if len(p) < o+8 {
		return
	}
	sport, dport := u16(p, o), u16(p, o+2)
	ulen := u16(p, o+4)
	if ulen < 8 || o+ulen > len(p) {
		return
	}
	data := append([]byte(nil), p[o+8:o+ulen]...)
	s.udpData(src, sport, dst, dport, data)
}

// udpData: one datagram from an app (a TUN packet, or hev-socks5-tunnel's UDP ASSOCIATE via hevsocks.go).
func (s *netStack) udpData(src uint32, sport int, dst uint32, dport int, data []byte) {
	// DNS goes to the DNS proxy, except DNS sent to the VPN server itself: that is a hotspot guest's AJKDNS / DNS2 /
	// VDNS tunnel and must reach the server untouched (direct, below)
	if dport == 53 && s.isDNSServer(dst) && !s.direct.isPinned(dst) {
		s.dns.query(src, sport, dst, data)
		return
	}
	if dst >= 0xE0000000 { // multicast, broadcast stay dropped
		return
	}
	k := flowKey{src, sport, dst, dport}
	direct := s.direct.has(dst) // Apple on direct: its own UDP flow, not through the tunnel (QUIC included)
	s.mu.Lock()
	if dport == 443 && !s.allowQuic && !direct {
		s.mu.Unlock()
		return
	}
	// V2RAY: one XUDP connection per app socket, to any destination (53 / 443 stay per destination, like Xray)
	if dport != 443 && !s.stopped && !direct && s.up.supportsCone() {
		ck := flowKey{sip: src, sport: sport}
		c := s.cones[ck]
		var old *coneFlow
		if c == nil {
			if len(s.cones) >= maxUDPFlows {
				for _, e := range s.cones {
					if old == nil || e.lastUsed().Before(old.lastUsed()) {
						old = e
					}
				}
				for kk, e := range s.cones {
					if e == old {
						delete(s.cones, kk)
					}
				}
			}
			gid := s.coneIDs[ck]
			if gid == nil {
				if len(s.coneIDs) >= 1024 {
					s.coneIDs = map[flowKey][]byte{}
				}
				gid = randBytes(8)
				s.coneIDs[ck] = gid
			}
			c = newConeFlow(s, ck, gid)
			s.cones[ck] = c
		}
		s.mu.Unlock()
		if old != nil {
			old.close()
		}
		c.send(dst, dport, data)
		return
	}
	f := s.udpFlows[k]
	var evict *udpFlow
	if f == nil && !s.stopped {
		// full: the least recently used flow makes room (before, a new game flow was silently dropped)
		if len(s.udpFlows) >= maxUDPFlows {
			for _, e := range s.udpFlows {
				if evict == nil || e.lastUsed().Before(evict.lastUsed()) {
					evict = e
				}
			}
			for kk, e := range s.udpFlows {
				if e == evict {
					delete(s.udpFlows, kk)
				}
			}
		}
		f = newUDPFlow(s, k)
		s.udpFlows[k] = f
	}
	s.mu.Unlock()
	if evict != nil {
		evict.close()
	}
	if f != nil {
		f.send(data)
	}
}

func (s *netStack) removeUDP(k flowKey, f *udpFlow) {
	s.mu.Lock()
	if s.udpFlows[k] == f {
		delete(s.udpFlows, k)
	}
	s.mu.Unlock()
}

func (s *netStack) removeCone(k flowKey, c *coneFlow) {
	s.mu.Lock()
	if s.cones[k] == c {
		delete(s.cones, k)
	}
	s.mu.Unlock()
}

func (s *netStack) closeUDP(idleSince time.Time) {
	s.mu.Lock()
	var old []*udpFlow
	var oldC []*coneFlow
	for _, f := range s.udpFlows {
		if f.lastUsed().Before(idleSince) {
			old = append(old, f)
		}
	}
	for _, c := range s.cones {
		if c.lastUsed().Before(idleSince) {
			oldC = append(oldC, c)
		}
	}
	s.mu.Unlock()
	for _, f := range old {
		f.close()
	}
	for _, c := range oldC {
		c.close()
	}
}

// sendUDP sends a UDP datagram to the device (to = app side).
func (s *netStack) sendUDP(fromIP uint32, fromPort int, toIP uint32, toPort int, data []byte) {
	if socksUDPReply(s, fromIP, fromPort, toIP, toPort, data) { // hev mode: the answer goes to its SOCKS5 association
		return
	}
	n := len(data)
	b := make([]byte, 28+n)
	ipHeader(b, 28+n, s.nextID(), protoUDP, fromIP, toIP)
	put16(b, 20, fromPort)
	put16(b, 22, toPort)
	put16(b, 24, 8+n)
	copy(b[28:], data)
	c := transportChecksum(b, protoUDP, fromIP, toIP, 8+n)
	if c == 0 {
		c = 0xffff
	}
	put16(b, 26, c)
	s.sink(b)
}

// ------------------------------------------------------------------ UDP flows

// udpFlow is one game / voice UDP flow: app <-> udpTunnel. Closed after udpIdle without traffic.
type udpFlow struct {
	st   *netStack
	key  flowKey
	mu   sync.Mutex
	used time.Time
	in   chan udpItem
	once sync.Once
	done chan struct{}
}

type udpItem struct {
	d  []byte
	at int64 // ms, when the app sent it
}

func newUDPFlow(st *netStack, key flowKey) *udpFlow {
	f := &udpFlow{st: st, key: key, used: time.Now(), in: make(chan udpItem, 256), done: make(chan struct{})}
	go f.run()
	return f
}

func (f *udpFlow) lastUsed() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.used }
func (f *udpFlow) touch()              { f.mu.Lock(); f.used = time.Now(); f.mu.Unlock() }

func (f *udpFlow) run() {
	defer f.close()
	game := isGamePort(f.key.dport)
	if game {
		gameLive.Add(1)
		defer gameLive.Add(-1)
	}
	var t udpTunnel
	var err error
	if f.st.direct.has(f.key.dip) {
		t, err = dialDirectUDP(ipString(f.key.dip), f.key.dport) // Apple on direct
	} else {
		t, err = f.st.up.openUDP(ipString(f.key.dip), f.key.dport)
	}
	if err != nil {
		return
	}
	defer t.close()
	if game {
		markRealtime(t)
	}
	ready := nowMs() // waiting for the tunnel to open does not make a datagram old
	go func() {
		for {
			d, err := t.recv()
			if err != nil || d == nil {
				f.close()
				return
			}
			f.touch()
			f.st.addDown(len(d))
			f.st.sendUDP(f.key.dip, f.key.dport, f.key.sip, f.key.sport, d)
		}
	}()
	for {
		select {
		case <-f.done:
			return
		case it := <-f.in:
			d := it.d
			if game && nowMs()-max(it.at, ready) > gameStaleMs {
				continue
			}
			if err := t.send(d); err != nil {
				return
			}
			f.st.addUp(len(d))
		}
	}
}

// send queues one datagram (the newest 256 are kept, like a socket buffer).
func (f *udpFlow) send(d []byte) {
	f.touch()
	it := udpItem{d, nowMs()}
	select {
	case f.in <- it:
	default:
		select {
		case <-f.in:
		default:
		}
		select {
		case f.in <- it:
		default:
		}
	}
}

func (f *udpFlow) close() {
	f.once.Do(func() {
		close(f.done)
		f.st.removeUDP(f.key, f)
	})
}

// coneFlow is one app UDP socket through V2RAY XUDP (full cone): datagrams to any destination share one connection
// and one source port at the server; answers go back from the address they came from.
type coneFlow struct {
	st   *netStack
	key  flowKey
	mu   sync.Mutex
	used time.Time
	in   chan xudpDgram
	once sync.Once
	done chan struct{}
}

func newConeFlow(st *netStack, key flowKey, gid []byte) *coneFlow {
	c := &coneFlow{st: st, key: key, used: time.Now(), in: make(chan xudpDgram, 256), done: make(chan struct{})}
	go c.run(gid)
	return c
}

func (c *coneFlow) lastUsed() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.used }
func (c *coneFlow) touch()              { c.mu.Lock(); c.used = time.Now(); c.mu.Unlock() }

func (c *coneFlow) run(gid []byte) {
	defer c.close()
	gameLive.Add(1)
	defer gameLive.Add(-1)
	x, err := c.st.up.openCone(gid)
	if err != nil {
		return
	}
	defer x.close()
	markRealtime(x)
	ready := nowMs()
	go func() {
		for {
			r, err := x.recv()
			if err != nil || r == nil {
				c.close()
				return
			}
			c.touch()
			c.st.addDown(len(r.data))
			c.st.sendUDP(r.ip, r.port, c.key.sip, c.key.sport, r.data)
		}
	}()
	for {
		select {
		case <-c.done:
			return
		case d := <-c.in:
			if nowMs()-max(d.at, ready) > gameStaleMs {
				continue
			}
			if err := x.send(d.ip, d.port, d.data); err != nil {
				return
			}
			c.st.addUp(len(d.data))
		}
	}
}

func (c *coneFlow) send(ip uint32, port int, d []byte) {
	c.touch()
	g := xudpDgram{ip: ip, port: port, data: d, at: nowMs()}
	select {
	case c.in <- g:
	default:
		select {
		case <-c.in:
		default:
		}
		select {
		case c.in <- g:
		default:
		}
	}
}

func (c *coneFlow) close() {
	c.once.Do(func() {
		close(c.done)
		c.st.removeCone(c.key, c)
	})
}
