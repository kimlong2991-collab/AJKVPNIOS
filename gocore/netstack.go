package ajkcore

import (
	"encoding/binary"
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
	maxFlows    = 400 // the least recently used one makes room (see flowBudget for the memory)
	udpIdle     = 150 * time.Second
	maxUDPFlows = 128
)

type netStack struct {
	held      atomic.Int64 // memory of every connection's buffers (see flowBudget)
	sink      func([]byte) // packets for the device while dev is nil (iOS packetFlow)
	dev       atomic.Pointer[tunDev]
	touched   []*tcpFlow // connections that got something in this batch: only the reader
	frags     map[fragKey]*frag
	due       atomic.Int64 // when a connection wants to be looked at (0 = never)
	dueWake   chan struct{}
	up        upstream
	mu        sync.Mutex
	flows     map[flowKey]*tcpFlow
	udpFlows  map[flowKey]*udpFlow
	cones     map[flowKey]*coneFlow
	coneIDs   map[flowKey][]byte
	ipID      atomic.Uint32
	stopped   bool
	allowQuic bool
	dns       *dnsProxy
	dnsSrv    map[uint32]bool // the VPN's DNS servers: only DNS to these is answered by the proxy (nil = all DNS)
	direct    directSet // "Apple on direct": addresses whose connections skip the tunnel
	stopTick  chan struct{}
	ticks     int
	upBytes   atomic.Int64
	downBytes atomic.Int64
	directUp, directDown atomic.Int64 // the part of both that never went through the server (Apple / chat direct)
}

func newNetStack(sink func([]byte), up upstream) *netStack {
	s := &netStack{sink: sink, up: up, flows: map[flowKey]*tcpFlow{}, udpFlows: map[flowKey]*udpFlow{},
		cones: map[flowKey]*coneFlow{}, coneIDs: map[flowKey][]byte{}, stopTick: make(chan struct{}),
		frags: map[fragKey]*frag{}, dueWake: make(chan struct{}, 1)}
	s.ipID.Store(randU32())
	go s.timers()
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

func (s *netStack) setAllowQuic(on bool) {
	s.mu.Lock()
	s.allowQuic = on
	s.mu.Unlock()
	s.dns.noSvcb = !on
}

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
	s.mu.Unlock()
	close(s.stopTick)
	s.closeUDP(time.Now().Add(time.Hour))
	for _, f := range all {
		f.fail() // the apps hear that their connections are over, with the device still there to tell them
	}
	if d := s.dev.Load(); d != nil {
		d.close()
	}
	s.dns.shutdown()
}

func (s *netStack) nextID() int { return int(s.ipID.Add(1) & 0xffff) }

func (s *netStack) remove(k flowKey, f *tcpFlow) {
	s.mu.Lock()
	if s.flows[k] == f {
		delete(s.flows, k)
	}
	s.mu.Unlock()
}

func (s *netStack) tick() {
	s.dns.tick(nowMs())
	if s.ticks++; s.ticks%8 != 0 {
		return
	}
	now := monoMs()
	for _, f := range s.allFlows() {
		f.check(now)
	}
	s.closeUDP(time.Now().Add(-udpIdle))
}

func (s *netStack) allFlows() []*tcpFlow {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := make([]*tcpFlow, 0, len(s.flows))
	for _, f := range s.flows {
		all = append(all, f)
	}
	return all
}

// timer: a connection waits for an answer until at.
func (s *netStack) timer(at int64) {
	for {
		d := s.due.Load()
		if d != 0 && d <= at {
			return
		}
		if s.due.CompareAndSwap(d, at) {
			select {
			case s.dueWake <- struct{}{}:
			default:
			}
			return
		}
	}
}

// timers sends again what got lost. It sleeps while nothing is under way: a quiet iPhone is not woken up.
func (s *netStack) timers() {
	t := time.NewTimer(time.Hour)
	defer t.Stop()
	for {
		wait := time.Hour
		if d := s.due.Load(); d != 0 {
			wait = time.Duration(max(0, d-monoMs())) * time.Millisecond
		}
		t.Reset(wait)
		select {
		case <-s.stopTick:
			return
		case <-s.dueWake:
			continue
		case <-t.C:
		}
		now := monoMs()
		if d := s.due.Load(); d == 0 || d > now {
			continue
		}
		s.due.Store(0) // before looking: a timer set meanwhile is not lost
		next := int64(0)
		for _, f := range s.allFlows() {
			if at := f.tick(now); at != 0 && (next == 0 || at < next) {
				next = at
			}
		}
		if next != 0 {
			s.timer(max(next, now+10))
		}
	}
}

// networkChanged: the phone switched network. hard = it really moved to another network / got another address:
// every app connection rides on a tunnel socket of the OLD path and is reset now. A soft call only rebuilds DNS tunnels.
func (s *netStack) networkChanged(hard bool) {
	s.mu.Lock()
	st := s.stopped
	s.mu.Unlock()
	if st {
		return
	}
	s.dns.resetAll()
	if !hard {
		return
	}
	s.closeUDP(time.Now().Add(time.Hour))
	for _, f := range s.allFlows() {
		f.fail()
	}
}

// serverChanged: another server, the same network. What goes direct (Apple push, chat apps) does not notice.
func (s *netStack) serverChanged() {
	s.dns.clear()
	s.dns.resetAll()
	s.mu.Lock()
	var udp []*udpFlow
	var cones []*coneFlow
	for k, f := range s.udpFlows {
		if !s.direct.has(k.dip) {
			udp = append(udp, f)
		}
	}
	for _, c := range s.cones {
		cones = append(cones, c)
	}
	s.mu.Unlock()
	for _, f := range udp {
		f.close()
	}
	for _, c := range cones {
		c.close()
	}
	now := s.upNow()
	for _, f := range s.allFlows() {
		if f.direct {
			continue
		}
		f.Lock()
		old := f.via != nil && (f.via != now || now == s.up)
		f.Unlock()
		if old {
			f.fail()
		}
	}
}

// upNow is the server new connections go through.
func (s *netStack) upNow() upstream {
	if u, ok := s.up.(*switchUp); ok {
		return u.cur.Load()
	}
	return s.up
}

// ------------------------------------------------------------------ input from TUN

// start: AjakTun takes the VPN interface. head = bytes before each packet. ended is called when the interface is gone on its own.
func (s *netStack) start(fd, head int, ended func()) error {
	d, err := openTun(fd, head)
	if err != nil {
		return err
	}
	s.dev.Store(d)
	go func() {
		d.run(s.feed, s.settle)
		s.dev.CompareAndSwap(d, nil)
		d.close()
		s.mu.Lock()
		stopped := s.stopped
		s.mu.Unlock()
		if !stopped && ended != nil {
			ended()
		}
	}()
	return nil
}

// out sends one packet to the device; p has tunHead free bytes in front and is only valid during the call.
func (s *netStack) out(p []byte) {
	if d := s.dev.Load(); d != nil {
		d.write(p)
		return
	}
	s.sink(append([]byte(nil), p[tunHead:]...))
}

// settle: the end of a batch, one ACK per connection for everything that came.
func (s *netStack) settle() {
	for i, f := range s.touched {
		f.touched = false
		f.settle()
		s.touched[i] = nil
	}
	s.touched = s.touched[:0]
}

// input takes one packet that came alone.
func (s *netStack) input(p []byte) {
	s.feed(p)
	s.settle()
}

// feed takes one packet of a batch (settle ends it). Never called by two goroutines at once; p is only valid during the call.
func (s *netStack) feed(p []byte) {
	ln := len(p)
	if ln < 20 {
		return
	}
	if p[0]>>4 == 6 {
		s.noV6(p)
		return
	}
	ihl, total := int(p[0]&0xf)*4, u16(p, 2)
	if p[0]>>4 != 4 || ihl < 20 || total < ihl || total > ln {
		return
	}
	src, dst := u32(p, 12), u32(p, 16)
	d := p[ihl:total]
	if u16(p, 6)&0x3fff != 0 { // a datagram larger than the MTU comes in pieces
		if d = s.reassemble(p[:total], ihl, src, dst); d == nil {
			return
		}
	}
	switch p[9] {
	case protoTCP:
		s.tcp(d, src, dst)
	case protoUDP:
		s.udp(p[:ihl], d, src, dst)
	case protoICMP:
		if len(d) >= 8 && d[0] == 8 { // ping: answered here (only TCP and UDP can go through the server)
			r := append([]byte(nil), d...)
			r[0], r[2], r[3] = 0, 0, 0
			put16(r, 2, csumFold(csumAdd(0, r)))
			s.sendIP(protoICMP, dst, src, r)
		}
	}
}

type fragKey struct {
	src, dst uint32
	id       int
	proto    byte
}

type frag struct {
	parts map[int][]byte
	total int
	at    int64
}

func (s *netStack) reassemble(p []byte, ihl int, src, dst uint32) []byte {
	now := monoMs()
	k := fragKey{src, dst, u16(p, 4), p[9]}
	off, more, d := (u16(p, 6)&0x1fff)*8, u16(p, 6)&0x2000 != 0, p[ihl:]
	if off+len(d) > 65535 || more && len(d)%8 != 0 {
		return nil
	}
	f := s.frags[k]
	if f == nil {
		for x, y := range s.frags {
			if now-y.at > 5000 || len(s.frags) >= 32 && now-y.at > 1000 {
				delete(s.frags, x)
			}
		}
		if len(s.frags) >= 32 {
			return nil
		}
		f = &frag{parts: map[int][]byte{}, total: -1, at: now}
		s.frags[k] = f
	}
	if !more {
		f.total = off + len(d)
	}
	if len(f.parts) < 64 {
		f.parts[off] = append([]byte(nil), d...)
	}
	if f.total < 0 {
		return nil
	}
	b := make([]byte, 0, f.total)
	for len(b) < f.total {
		x := f.parts[len(b)]
		if len(x) == 0 {
			return nil
		}
		b = append(b, x...)
	}
	delete(s.frags, k)
	return b
}

func (s *netStack) tcp(d []byte, src, dst uint32) {
	if len(d) < 20 {
		return
	}
	hl := int(d[12]>>4) * 4
	if hl < 20 || hl > len(d) {
		return
	}
	k := flowKey{src, u16(d, 0), dst, u16(d, 2)}
	seg := tcpSegment{flags: int(d[13] & 0x3f), seq: u32(d, 4), ack: u32(d, 8), wnd: u16(d, 14), opts: d[20:hl], data: d[hl:]}
	s.mu.Lock()
	f, stopped := s.flows[k], s.stopped
	s.mu.Unlock()
	if stopped {
		return
	}
	isNew := seg.flags&(tcpSYN|tcpACK|tcpRST) == tcpSYN
	if f != nil {
		if !isNew || f.sameSyn(seg.seq) {
			f.deliver(&seg)
			if !f.touched {
				f.touched = true
				s.touched = append(s.touched, f)
			}
			return
		}
		f.abandon() // the app uses the port again: the old connection is long gone on its side
	}
	if !isNew || dst>>28 >= 14 || dst == 0 {
		if seg.flags&tcpRST == 0 {
			s.sendRstFor(src, k.sport, dst, k.dport, seg.seq, seg.ack, seg.flags, len(seg.data))
		}
		return
	}
	s.makeRoom()
	f = newTCPFlow(s, k, seg.seq, seg.wnd, seg.opts)
	f.direct = s.direct.has(dst)
	s.mu.Lock()
	s.flows[k] = f
	s.mu.Unlock()
	f.answerSyn()
}

// makeRoom: too many connections: the one that was quiet for the longest time ends.
func (s *netStack) makeRoom() {
	s.mu.Lock()
	n := len(s.flows)
	s.mu.Unlock()
	if n < maxFlows {
		return
	}
	var old *tcpFlow
	var at int64
	for _, f := range s.allFlows() {
		if !f.mu.TryLock() {
			continue
		}
		used := f.used
		f.Unlock()
		if old == nil || used < at {
			old, at = f, used
		}
	}
	if old != nil {
		old.fail()
	}
}

// sendRstFor is the RFC 793 reset for a segment that belongs to no connection.
func (s *netStack) sendRstFor(src uint32, sport int, dst uint32, dport int, seq, ack uint32, flags, payLen int) {
	v := make([]byte, tunHead+40)
	b := v[tunHead:]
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
	s.out(v)
}

func (s *netStack) udp(ip, d []byte, src, dst uint32) {
	if len(d) < 8 {
		return
	}
	sport, dport, n := u16(d, 0), u16(d, 2), u16(d, 4)
	if n < 8 || n > len(d) {
		return
	}
	if dport == 443 && !s.allowQuic && dst < 0xE0000000 && !s.direct.has(dst) {
		// refused with "port unreachable": Safari and apps use TCP at once instead of waiting for a timeout
		b := append([]byte{3, 3, 0, 0, 0, 0, 0, 0}, ip[:20]...)
		b[8] = 0x45
		b = append(b, d[:8]...)
		put16(b, 2, csumFold(csumAdd(0, b)))
		s.sendIP(protoICMP, dst, src, b)
		return
	}
	s.udpData(src, sport, dst, dport, append([]byte(nil), d[8:n]...))
}

// udpData: one datagram from an app.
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
	n := 8 + len(data)
	if n > 65515 {
		return
	}
	d := make([]byte, 20+n) // the checksum helper wants the segment at offset 20
	put16(d, 20, fromPort)
	put16(d, 22, toPort)
	put16(d, 24, n)
	copy(d[28:], data)
	c := transportChecksum(d, protoUDP, fromIP, toIP, n)
	if c == 0 {
		c = 0xffff
	}
	put16(d, 26, c)
	s.sendIP(protoUDP, fromIP, toIP, d[20:])
}

// sendIP: larger than the MTU goes in pieces, the interface drops bigger packets.
func (s *netStack) sendIP(proto int, from, to uint32, d []byte) {
	id := s.nextID()
	if len(d)+20 <= tunMTU {
		v := make([]byte, tunHead+20+len(d))
		ipHeader(v[tunHead:], 20+len(d), id, proto, from, to)
		copy(v[tunHead+20:], d)
		s.out(v)
		return
	}
	const most = (tunMTU - 20) &^ 7
	for off := 0; off < len(d); off += most {
		x := d[off:min(off+most, len(d))]
		more := 0
		if off+len(x) < len(d) {
			more = 0x2000
		}
		v := make([]byte, tunHead+20+len(x))
		ipHeaderFrag(v[tunHead:], 20+len(x), id, more|off/8, proto, from, to)
		copy(v[tunHead+20:], x)
		s.out(v)
	}
}

// noV6: IPv6 is not carried (the VPN takes all of it, so nothing leaks). "Unreachable" makes apps use IPv4 at once.
func (s *netStack) noV6(p []byte) {
	if len(p) < 40 || p[6] == 58 || p[24] == 0xff || binary.BigEndian.Uint64(p[8:])|binary.BigEndian.Uint64(p[16:]) == 0 {
		return // never an answer to ICMPv6, multicast or an address that is still being set up
	}
	orig := p[:min(len(p), 1232)]
	v := make([]byte, tunHead+48+len(orig))
	b := v[tunHead:]
	b[0], b[6], b[7] = 0x60, 58, 64
	put16(b, 4, 8+len(orig))
	copy(b[8:], p[24:40])
	copy(b[24:], p[8:24])
	b[40] = 1
	if p[6] == protoUDP {
		b[41] = 4
	}
	copy(b[48:], orig)
	acc := csumAdd(uint32(8+len(orig))+58, b[8:40])
	put16(b, 42, csumFold(csumAdd(acc, b[40:])))
	s.out(v)
}

// ------------------------------------------------------------------ UDP flows

// udpCore is what every game / voice UDP flow has: a queue the app side never waits on, and a sender that opens the
// tunnel, keeps it, and opens a new one when it broke in the middle of a game. Before, one failed connection attempt
// ended the flow, and every following packet of the game started another attempt.
type udpCore struct {
	st     *netStack
	key    flowKey
	mu     sync.Mutex
	used   time.Time
	sentAt atomic.Int64 // ms, the app's last datagram
	in     chan xudpDgram
	once   sync.Once
	done   chan struct{}
}

func (f *udpCore) init(st *netStack, key flowKey) {
	f.st, f.key, f.used = st, key, time.Now()
	f.in, f.done = make(chan xudpDgram, 256), make(chan struct{})
}

func (f *udpCore) lastUsed() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.used }
func (f *udpCore) touch()              { f.mu.Lock(); f.used = time.Now(); f.mu.Unlock() }

// put queues one datagram (the newest 256 are kept, like a socket buffer).
func (f *udpCore) put(g xudpDgram) {
	f.touch()
	g.at = nowMs()
	f.sentAt.Store(g.at)
	select {
	case f.in <- g:
	default:
		select {
		case <-f.in:
		default:
		}
		select {
		case f.in <- g:
		default:
		}
	}
}

// udpLink is an open tunnel of a flow. recv returns nil at the end.
type udpLink struct {
	raw   any // for markRealtime
	send  func(g xudpDgram) error
	recv  func() (*xudpDgram, error)
	close func()
}

const (
	udpTries   = 3
	udpAliveMs = 3000 // the app sent something this recently: a broken tunnel is replaced at once
)

func (f *udpCore) serve(game bool, open func() (*udpLink, error)) {
	if game {
		gameLive.Add(1)
		defer gameLive.Add(-1)
	}
	var wait time.Duration
	for fails := 0; fails < udpTries; {
		if wait > 0 {
			select {
			case <-f.done:
				return
			case <-time.After(wait):
			}
		}
		l, err := open()
		if err != nil {
			fails++
			wait = time.Duration(fails) * 300 * time.Millisecond
			continue
		}
		born := nowMs()
		got := f.carry(l, game)
		l.close()
		select {
		case <-f.done:
			return
		default:
		}
		if lived := nowMs() - born; lived > 5000 || (got && lived > 1000) {
			fails, wait = 0, 0 // it worked: a new one now, a ready one when there is
		} else {
			// opened and gone at once: a ready connection that broke together with the last one. The others are no better.
			fails++
			wait = time.Duration(fails*fails) * 20 * time.Millisecond
			if u, ok := f.st.up.(interface{ dropWarm() }); ok {
				u.dropWarm()
			}
		}
		if !game || nowMs()-f.sentAt.Load() > udpAliveMs {
			return // quiet: the next datagram opens a new flow
		}
	}
}

// carry moves datagrams until the tunnel or the flow ends. true = something came back.
func (f *udpCore) carry(l *udpLink, game bool) bool {
	if game {
		markRealtime(l.raw)
	}
	ready := nowMs() // waiting for the tunnel to open does not make a datagram old
	ended := make(chan struct{})
	var got atomic.Bool
	go func() {
		defer close(ended)
		for {
			r, err := l.recv()
			if err != nil || r == nil {
				return
			}
			got.Store(true)
			f.touch()
			f.st.addDown(len(r.data))
			if f.st.direct.has(f.key.dip) {
				f.st.directDown.Add(int64(len(r.data)))
			}
			f.st.sendUDP(r.ip, r.port, f.key.sip, f.key.sport, r.data)
		}
	}()
	for {
		select {
		case <-f.done:
			return got.Load()
		case <-ended:
			return got.Load()
		case g := <-f.in:
			if game && nowMs()-max(g.at, ready) > gameStaleMs {
				continue
			}
			if l.send(g) != nil {
				return got.Load()
			}
			f.st.addUp(len(g.data))
			if f.st.direct.has(f.key.dip) {
				f.st.directUp.Add(int64(len(g.data)))
			}
		}
	}
}

// udpFlow is one UDP flow to one destination: app <-> udpTunnel. Closed after udpIdle without traffic.
type udpFlow struct{ udpCore }

func newUDPFlow(st *netStack, key flowKey) *udpFlow {
	f := &udpFlow{}
	f.init(st, key)
	go func() {
		defer f.close()
		f.serve(isGamePort(key.dport), f.open)
	}()
	return f
}

func (f *udpFlow) open() (*udpLink, error) {
	var t udpTunnel
	var err error
	if f.st.direct.has(f.key.dip) {
		t, err = dialDirectUDP(ipString(f.key.dip), f.key.dport) // Apple on direct
	} else {
		t, err = f.st.up.openUDP(ipString(f.key.dip), f.key.dport)
	}
	if err != nil {
		return nil, err
	}
	return &udpLink{raw: t, close: t.close,
		send: func(g xudpDgram) error { return t.send(g.data) },
		recv: func() (*xudpDgram, error) {
			d, err := t.recv()
			if err != nil || d == nil {
				return nil, err
			}
			return &xudpDgram{ip: f.key.dip, port: f.key.dport, data: d}, nil
		}}, nil
}

func (f *udpFlow) send(d []byte) { f.put(xudpDgram{data: d}) }

func (f *udpFlow) close() {
	f.once.Do(func() {
		close(f.done)
		f.st.removeUDP(f.key, f)
	})
}

// coneFlow is one app UDP socket through V2RAY XUDP (full cone): datagrams to any destination share one connection
// and one source port at the server; answers go back from the address they came from. A replaced connection carries the
// same global id, so an Xray server keeps the port and the game does not notice.
type coneFlow struct{ udpCore }

func newConeFlow(st *netStack, key flowKey, gid []byte) *coneFlow {
	c := &coneFlow{}
	c.init(st, key)
	go func() {
		defer c.close()
		c.serve(true, func() (*udpLink, error) {
			if !st.up.supportsCone() { // found out meanwhile: the next datagram goes the other way
				c.close()
				return nil, ajkErr("XUDP off")
			}
			x, err := st.up.openCone(gid)
			if err != nil {
				return nil, err
			}
			return &udpLink{raw: x, close: x.close, recv: x.recv,
				send: func(g xudpDgram) error { return x.send(g.ip, g.port, g.data) }}, nil
		})
	}()
	return c
}

func (c *coneFlow) send(ip uint32, port int, d []byte) { c.put(xudpDgram{ip: ip, port: port, data: d}) }

func (c *coneFlow) close() {
	c.once.Do(func() {
		close(c.done)
		c.st.removeCone(c.key, c)
	})
}
