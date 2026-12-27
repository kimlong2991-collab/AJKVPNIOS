package ajkcore

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// udpTypeLink is the "UDP" server type (Android: AjkUdp.java): sockets, server ports, login and goroutines around one udpSess.
//
// All connections of the phone share one session, so a new connection costs no round trip of its own: its first data leaves at once. The
// server listens on a range of ports and every packet goes to another one; ports that get nothing through are found and left out. The
// session is known by a number inside the packets, not by the phone's address: after Wi-Fi <-> mobile data it simply goes on.
type udpTypeLink struct {
	p       Profile
	obfs    []byte
	pad     [8]uint32
	looks   sync.Map // way -> *lookPath: ways that do not go plain, and how
	live    atomic.Pointer[udpLive]
	onQuiet func() // the session ended because nothing came back. Called with the lock held: must not block

	mu         sync.Mutex
	change     monitorCh // a login finished, an answer came, the network changed
	wake       *wakeFlag // the timer has to look again
	ways       *udpWays
	connecting bool
	closed     bool
	failure    error
	failedAt   int64
	socks      []*udpSock
	bySlot     map[int]*udpSock
	old        []udpOld
	renewN     int
	renewedAt  int64
	armed      int64
	ticking    bool
	epoch      int
	movedAt    int64
	nudgeAt    int64
	home       string
	resets     int
	resetAt    int64

	waitCid, waitNonce []byte // the login that is waiting for its answer
	answer             *udpAnswer

	canLook            bool // the server knows the looks; those being tried:
	trial              []*udpTrial
	trialNext          int64
	trialAll, trialBig bool

	// Packets on their way to the sender. The radio can be busy for a while and a write then waits; it must not hold up what comes in.
	// Full = dropped, like in any network queue.
	outq chan udpOutPkt
}

type udpLive struct {
	s     *udpSess
	cid   []byte
	rxKey []byte
	ip    netip.Addr
}

type udpSock struct {
	c  *net.UDPConn
	id atomic.Int32 // its number in a way; 0 = gone
}

type udpOld struct {
	s  *udpSock
	at int64
}

type udpAnswer struct {
	err  error
	a    []byte
	from netip.Addr
	way  int
}

type udpTrial struct {
	way, n int
	x      *lookPath
}

type udpOutPkt struct {
	c  *net.UDPConn
	to netip.AddrPort
	d  []byte
}

const (
	udpConnectUs = 8_000_000
	udpIdleUs    = 3_000_000 // without any answer while one is due: log in anew
	udpMTU       = 1400

	udpAskTries, udpEnough      = 12, 5
	udpBigTries, udpBigEnough   = 44, 32
	udpFirstWindow              = 512 << 10
	udpWindow                   = 3 << 20
	udpSessionCap               = 8 << 20
	udpRecvBuf, udpRecvBufLeast = 2 << 20, 128 << 10
)

// monitorCh wakes everybody who waits; used with a lock held around it.
type monitorCh struct{ c chan struct{} }

func (m *monitorCh) get() chan struct{} {
	if m.c == nil {
		m.c = make(chan struct{})
	}
	return m.c
}

func (m *monitorCh) signal() {
	if m.c != nil {
		close(m.c)
		m.c = nil
	}
}

func udpUs() int64 { return time.Since(startMono).Microseconds() + 1_000_000_000 }

func newUDPLink(p Profile) *udpTypeLink {
	l := &udpTypeLink{p: p, obfs: sha256Sum([]byte("AJK-UDP|" + strings.TrimSpace(p.Obfs))), wake: newWakeFlag(), bySlot: map[int]*udpSock{},
		movedAt: -udpNever / 2, outq: make(chan udpOutPkt, 1024)}
	l.pad = udpMaskKey(l.obfs)
	lo, hi := p.portRange()
	l.ways = newUDPWays(lo, hi, udpUs(), &l.looks)
	return l
}

// waitUs: lock held; lets go of it while it waits for a change, at most us.
func (l *udpTypeLink) waitUs(us int64) {
	c := l.change.get()
	l.mu.Unlock()
	t := time.NewTimer(time.Duration(us) * time.Microsecond)
	select {
	case <-c:
	case <-t.C:
	}
	t.Stop()
	l.mu.Lock()
}

// ============================================================================================ looks

// tryLooks: right after the first login on a network: do plain ways last, or does the network end them after a few packets? Small questions
// on two of them for a third of a second. If they get no answers, each look gets two ways; the one that is answered best is used from then
// on. When the server says that ways end early, plain ones are checked with many full packets: a full queue looks the same to it.
func (l *udpTypeLink) tryLooks(v *udpLive, now int64) {
	w := l.ways
	if l.trial == nil {
		if !l.canLook || now < w.trialAt || w.spray == 0 && udpMem.look.Load() != nil {
			return
		}
		w.trialAt = now + 60_000_000
		l.trialAll = false
		l.trialBig = w.spray > 0
		l.addTrial(lookNone)
		l.trialNext = now
	}
	if now < l.trialNext {
		return
	}
	big := l.trialBig && !l.trialAll
	step, tries, enough := int64(60_000), udpAskTries, udpEnough
	if big {
		step, tries, enough = 20_000, udpBigTries, udpBigEnough
	}
	trip := int(w.rtt/step) + 2
	l.trialNext = now + step
	over := true
	plain, best, most, sent := 0, 0, 0, 0
	for _, t := range l.trial {
		n := t.n
		t.n++
		if n < tries {
			over = false
			size := 120
			if big {
				size = 1100
			} else if n%3 == 2 {
				size = 900
			}
			l.out(v, v.s.probe(now, size), t.way, t.x)
		} else if n < tries+3+trip {
			over = false // the last answers are on the way
		}
		if t.x.look == lookNone {
			plain = max(plain, t.x.heard)
			if !l.trialAll {
				sent = n
			}
		} else {
			sent = n
			if t.x.heard > most {
				most, best = t.x.heard, t.x.look
			}
		}
	}
	fine := plain >= enough
	if big && !fine {
		if !over && sent-trip-plain <= udpBigTries-udpBigEnough {
			return
		}
		if plain >= udpEnough || now < w.looksAt {
			// some get through and then no more: it is about the amount, that is not a matter of looks. Or the looks were tried a while ago
			l.dropTrial()
			w.trialAt = now + min(600_000_000, int64(2_000_000)<<min(10, 2*w.checks))
			w.checks++
			return
		}
	}
	if !fine && !l.trialAll && (big || sent >= udpEnough-1+trip) {
		l.trialAll = true
		for k := lookNone + 1; k < lookCount; k++ {
			l.addTrial(k)
		}
		return
	}
	// with the first good one, wait a moment: another may be better
	if !fine && !over && !(most >= udpEnough && sent >= udpEnough+1+trip) {
		return
	}
	var b strings.Builder
	for i, t := range l.trial {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(lookName[t.x.look] + ":" + strconv.Itoa(t.way&0xffff) + "=" + strconv.Itoa(t.x.heard))
	}
	b.WriteString(" of " + strconv.Itoa(sent))
	l.dropTrial()
	if plain+most > 0 {
		w.looksAt = now + 600_000_000
	}
	switch {
	case fine:
		udpMem.look.Store(&[2]int64{lookNone, now})
		if w.spray > 0 && !big {
			w.trialAt = now + 700_000 // small packets on a quiet line prove little
		} else if w.spray > 0 { // that was a full queue somewhere (a fast start), not the network's rule
			w.adopt(lookNone, now)
			w.noSpray = now + 10_000_000
			v.s.hop = 0
		}
	case most >= udpEnough:
		b.WriteString(" -> " + lookName[best])
		w.adopt(best, now)
		v.s.hop = 0
	default:
		// none does: a new way for every packet, without waiting for the server to see it. Nothing at all came back = a dead spot
		w.trialAt = now + min(600_000_000, int64(30_000_000)<<min(5, w.checks))
		w.checks++
		if plain+most == 0 {
			w.trialAt = now + 5_000_000
		} else if w.spray == 0 {
			w.many(max(1, min(2, plain)), now)
			v.s.hop = w.spray
		}
	}
	for i := 0; i < 4; i++ {
		l.send(v, v.s.noteLine(now, b.String()), w.next(now), now)
	}
	if w.look > 0 || w.spray > 0 { // what was lost meanwhile goes again at once
		v.s.ask()
	}
}

func (l *udpTypeLink) dropTrial() {
	for _, t := range l.trial {
		l.looks.Delete(t.way)
	}
	l.trial = nil
}

func (l *udpTypeLink) addTrial(k int) {
	usual := [lookCount]int{443, 443, 3478, 443, 3478}
	for i := 0; i < 2; i++ {
		port := l.ways.any()
		if i == 0 && l.ways.has(usual[k]) {
			port = usual[k]
		}
		way := l.ways.slot[(k+i)%udpSockets]<<16 | port
		if _, there := l.looks.Load(way); there {
			continue
		}
		x := newLookPath(k)
		l.looks.Store(way, x)
		l.trial = append(l.trial, &udpTrial{way: way, x: x})
	}
}

// ============================================================================================ login

// session: the open one; opens one when there is none. Several callers at once share one login. Returns with the lock held when err is nil.
func (l *udpTypeLink) session() (*udpLive, error) {
	l.mu.Lock()
	end := udpUs() + udpConnectUs + 1_500_000
	for {
		if l.closed {
			l.mu.Unlock()
			return nil, ajkErr("closed")
		}
		if v := l.live.Load(); v != nil && v.s.dead < 0 {
			return v, nil
		}
		if !l.connecting {
			break
		}
		left := end - udpUs()
		if left <= 0 {
			l.mu.Unlock()
			return nil, ajkErr("Server did not answer in time (UDP)")
		}
		l.waitUs(left)
		if !l.connecting && l.live.Load() == nil && l.failure != nil && udpUs()-l.failedAt < 300_000 {
			err := l.failure
			l.mu.Unlock()
			return nil, err
		}
	}
	l.connecting = true
	l.live.Store(nil)
	v, err := l.login()
	l.connecting = false
	l.change.signal()
	if err != nil {
		l.failure, l.failedAt = err, udpUs()
		if l.closed && !l.ticking {
			l.closeSockets()
		}
		l.mu.Unlock()
		return nil, err
	}
	l.live.Store(v)
	l.failure = nil
	l.nudgeAt = 0
	if !l.ticking {
		l.ticking = true
		go l.tick()
	}
	l.pump(udpUs())
	return v, nil
}

func udpMaxPayload(ip netip.Addr) int {
	if ip.Is6() {
		return udpMTU - 48
	}
	return udpMTU - 28
}

// login: lock held; lets go of it while it waits.
func (l *udpTypeLink) login() (*udpLive, error) {
	host := stripBrackets(strings.TrimSpace(l.p.Address))
	named := net.ParseIP(host) == nil
	l.mu.Unlock()
	if named {
		host2 := resolveHost(host)
		l.mu.Lock()
		if host2 == "" {
			return nil, ajkErr("cannot resolve " + host)
		}
		host = host2
	} else {
		l.mu.Lock()
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil, ajkErr("bad server address")
	}
	ip = ip.Unmap()
	secret, nonce, cid := []byte(l.p.Secret), randBytes(16), randBytes(8)
	pay := udpMaxPayload(ip)
	l.ways.begin(udpUs())
	ts := binary.BigEndian.AppendUint64(nil, uint64(clockNow()))
	tag := hmacSHA256(secret, bytes.Join([][]byte{[]byte("AJK-auth"), nonce, ts}, nil))[:16]
	cmd, err := encodeCommand(cmdUDP, "0.0.0.0", 0, 0)
	if err != nil {
		return nil, err
	}
	par := []byte{1}
	par = append(par, be32(udpFirstWindow>>10)...)
	par = append(par, 0, 0, 0, 0, byte(pay>>8), byte(pay), 0, 30, byte(len(cmd)>>8), byte(len(cmd)))
	par = append(par, cmd...)
	par = append(par, 1, byte(l.ways.spray))
	if n := udpBase - udpOverhead - 40 - len(par); n > 0 {
		par = append(par, make([]byte, n)...)
	}
	init := udpHeader(cid, udpPnInit, 40+len(par)+udpTag)
	init = append(append(append(init, nonce...), ts...), tag...)
	init = newAeadCipher(hkdf32(secret, nonce, "AJK udp init")).seal(init, 0, par)
	udpMask(&l.pad, init)

	l.waitCid, l.waitNonce, l.answer = cid, nonce, nil
	defer func() { l.waitCid = nil }()
	my := l.epoch
	t0, wait := udpUs(), int64(250_000)
	l.home = localIP()
	if err := l.openSockets(ip); err != nil {
		return nil, err
	}
	l.ways.forget()
	var ioErr error
	for l.answer == nil {
		if l.closed {
			return nil, ajkErr("closed")
		}
		if my != l.epoch { // the network changed meanwhile
			my = l.epoch
			if err := l.openSockets(ip); err != nil {
				return nil, err
			}
		}
		// several ports at once: some may be closed on the way
		for k := 0; k < udpSockets; k++ {
			way := l.ways.next(udpUs())
			if s := l.bySlot[way>>16]; s != nil {
				if _, err := s.c.WriteToUDPAddrPort(init, netip.AddrPortFrom(ip, uint16(way))); err != nil {
					ioErr = err
				}
			}
		}
		for end := udpUs() + wait; l.answer == nil && my == l.epoch && !l.closed; {
			left := end - udpUs()
			if left <= 0 {
				break
			}
			l.waitUs(left)
		}
		if l.answer == nil && udpUs()-t0 > udpConnectUs {
			udpMem.strikes.Add(1)
			if named {
				recheckHost(stripBrackets(strings.TrimSpace(l.p.Address))) // maybe the server moved
			}
			if ioErr != nil {
				return nil, ajkErr("No network for UDP: " + describeNetErr(ioErr))
			}
			return nil, ajkErr("Server did not answer in time (UDP port, secret or phone clock?)")
		}
		wait = min(1_200_000, wait*3/2)
	}
	ans := l.answer
	l.answer = nil
	if ans.err != nil {
		return nil, ans.err
	}
	a := ans.a
	name := 0
	if len(a) > 27 {
		name = int(a[27])
	}
	if want := strings.TrimSpace(l.p.Verify); want != "" { // the answer is sealed with the client's secret: only the real server can say this
		says := ""
		if name > 0 && len(a) >= 28+name {
			says = string(a[28 : 28+name])
		}
		if !strings.EqualFold(says, want) {
			if says == "" {
				says = "nothing"
			}
			return nil, ajkErr("Name verify failed: expected " + want + ", the server says " + says)
		}
	}
	at := func(i int) bool { return len(a) > i && a[i] == 1 }
	w := l.ways
	w.echo = at(28 + name)
	if !w.echo {
		w.spray = 0
	}
	dir := 30 + name
	if w.echo && len(a) >= dir+4 {
		w.told(u16(a, dir), u16(a, dir+2))
	} else {
		w.setDirect(0, 0)
	}
	l.canLook = w.echo && at(dir+4)
	if !l.canLook {
		w.look = 0
	}
	l.trial = nil
	clearLooks(&l.looks)
	now := udpUs()
	if ans.way >= 0 {
		w.proven(ans.way, now)
	}
	salt := append(append([]byte(nil), nonce...), a[1:17]...)
	s := newUDPSess(udpCfg{
		maxPayload: min(udpMaxPayload(ip), u16(a, 25)), firstWindow: udpFirstWindow, window: udpWindow, sessionCap: udpSessionCap,
		peerWindow: int64(u32(a, 17)) << 10, rate: int64(u32(a, 21)) * 1000, idleUs: udpIdleUs, rttUs: min(now-t0, 1_000_000), ports: w,
	}, now, cid, l.pad, hkdf32(secret, salt, "AJK udp c2s"))
	s.knows = w.echo
	s.shortAcks = w.echo && at(29+name)
	s.hop = w.spray
	return &udpLive{s: s, cid: cid, rxKey: hkdf32(secret, salt, "AJK udp s2c"), ip: ans.from}, nil
}

func udpRefused(why byte) string {
	switch why {
	case 1:
		return "Client disabled, expired or over its traffic limit"
	case 2:
		return "The phone's clock is wrong: set date and time to automatic"
	}
	return "The server refused the login"
}

// loginAnswer: udpPnAccept = nonce8 | AEAD(version, random16, window KB, rate KB/s, max payload ...), udpPnRefuse = nonce8 | AEAD(reason).
func (l *udpTypeLink) loginAnswer(pn int64, b []byte, from netip.Addr, way int) {
	if l.answer != nil || len(b) < udpHdr+8+udpTag+1 {
		return
	}
	n := binary.LittleEndian.Uint64(b[udpHdr:])
	a, err := newAeadCipher(hkdf32([]byte(l.p.Secret), l.waitNonce, "AJK udp accept")).open(n, append([]byte(nil), b[udpHdr+8:]...))
	if err != nil { // not from our server
		return
	}
	if pn == udpPnRefuse {
		l.answer = &udpAnswer{err: ajkErr(udpRefused(a[0]))}
	} else if len(a) >= 27 && a[0] == 1 {
		l.answer = &udpAnswer{a: a, from: from, way: way}
	}
	l.change.signal()
}

// ============================================================================================ sockets and goroutines

func (l *udpTypeLink) open(ip netip.Addr) (*udpSock, error) {
	network := "udp4"
	if ip.Is6() {
		network = "udp6"
	}
	c, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, ajkErr("no UDP socket: " + describeNetErr(err))
	}
	for n := udpRecvBuf; n >= udpRecvBufLeast && c.SetReadBuffer(n) != nil; n /= 2 {
	}
	for n := 1 << 20; n >= 64<<10 && c.SetWriteBuffer(n) != nil; n /= 2 {
	}
	s := &udpSock{c: c}
	go l.receive(s)
	return s, nil
}

func (l *udpTypeLink) retire(s *udpSock) {
	l.old = append(l.old, udpOld{s, udpUs() + 5_000_000})
	for len(l.old) > 2*udpSockets {
		l.dropOld()
	}
}

func (l *udpTypeLink) dropOld() {
	s := l.old[0].s
	l.old = l.old[1:]
	s.c.Close()
	id := int(s.id.Swap(0))
	delete(l.bySlot, id)
	l.ways.dropSlot(id)
}

func (l *udpTypeLink) named(s *udpSock, k int) {
	id := l.ways.renew(k)
	s.id.Store(int32(id))
	l.bySlot[id] = s
}

// openSockets: all new. Several source ports: each has a buffer of its own and a goroutine that decrypts.
func (l *udpTypeLink) openSockets(ip netip.Addr) error {
	var a []*udpSock
	for len(a) < udpSockets {
		s, err := l.open(ip)
		if err != nil {
			if len(a) == 0 {
				return err
			}
			break // go on with what there is
		}
		a = append(a, s)
	}
	for _, s := range l.socks {
		l.retire(s)
	}
	l.socks = a
	for k := 0; k < udpSockets; k++ {
		if k < len(a) {
			l.named(a[k], k)
		} else {
			l.ways.slot[k] = l.ways.slot[k%len(a)]
		}
	}
	return nil
}

// renewSocket: one new source port at a time. The others stay, a network that is full lets only known ones through.
func (l *udpTypeLink) renewSocket(ip netip.Addr) {
	if len(l.socks) < udpSockets {
		_ = l.openSockets(ip)
		return
	}
	k := l.renewN % len(l.socks)
	l.renewN++
	if s, err := l.open(ip); err == nil {
		l.retire(l.socks[k])
		l.socks[k] = s
		l.named(s, k)
	}
}

func (l *udpTypeLink) closeSockets() {
	for _, s := range l.socks {
		s.c.Close()
		s.id.Store(0)
	}
	for _, o := range l.old {
		o.s.c.Close()
		o.s.id.Store(0)
	}
	l.socks, l.old = nil, nil
	clear(l.bySlot)
}

func (l *udpTypeLink) receive(s *udpSock) {
	b := make([]byte, 2048)
	var of *udpLive
	var rx *aeadCipher
	errs := 0
	for {
		n, from, err := s.c.ReadFromUDPAddrPort(b)
		id := int(s.id.Load())
		if err != nil {
			if errs++; errs > 20 || strings.Contains(err.Error(), "closed") {
				return
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		errs = 0
		if n < udpOverhead {
			continue
		}
		d := b[:n]
		way := -1
		if id > 0 {
			way = id<<16 | int(from.Port())
		}
		var look *lookPath
		if x, ok := l.looks.Load(way); ok {
			look = x.(*lookPath)
			at := lookStrip(look.look, d)
			if at < 0 || len(d)-at < udpOverhead {
				continue
			}
			d = d[at:]
		}
		udpMask(&l.pad, d)
		pn := int64(u32(d, 8))
		if pn > udpPnMax {
			l.mu.Lock()
			l.special(d, pn, from.Addr().Unmap(), way)
			l.mu.Unlock()
			continue
		}
		v := l.live.Load()
		if v == nil || !bytes.Equal(d[:8], v.cid) {
			continue
		}
		if v != of {
			rx, of = newAeadCipher(v.rxKey), v
		}
		plain, err := rx.open(uint64(pn), d[udpHdr:])
		if err != nil { // not genuine
			continue
		}
		l.mu.Lock()
		if v == l.live.Load() {
			now := udpUs()
			if v.s.onPacket(now, pn, plain) {
				if look != nil {
					look.heard++
				}
				l.ways.heard(way, len(d)+28, now)
				if l.ways.spray > 0 && v.s.gave {
					l.ways.gave(now)
				}
			}
			l.pump(now)
		}
		l.mu.Unlock()
	}
}

// special: login answers and "I do not know you". Lock held.
func (l *udpTypeLink) special(b []byte, pn int64, from netip.Addr, way int) {
	if l.waitCid != nil && bytes.Equal(b[:8], l.waitCid) && (pn == udpPnAccept || pn == udpPnRefuse) {
		l.loginAnswer(pn, b, from, way)
		return
	}
	v := l.live.Load()
	if v == nil || !bytes.Equal(b[:8], v.cid) {
		return
	}
	if pn == udpPnAccept { // the same answer over another way: that one works too
		if way >= 0 {
			l.ways.proven(way, udpUs())
		}
		return
	}
	if pn == udpPnReset && len(b) == 36 { // the server was restarted
		t := hmacSHA256(l.obfs, bytes.Join([][]byte{[]byte("AJK-rst"), v.cid, b[12:20]}, nil))
		if bytes.Equal(t[:16], b[20:36]) {
			v.s.end(0)
			l.wake.set()
		}
	}
}

// pump sends whatever may go now and sets the alarm. Lock held.
func (l *udpTypeLink) pump(now int64) {
	v := l.live.Load()
	if v == nil {
		return
	}
	s, w := v.s, l.ways
	if s.hopAsked >= 0 {
		was := w.spray > 0
		if w.asked(s.hopAsked, now) {
			s.hop = w.spray
			if !was && l.trial == nil { // soon, when queues are empty again: is it true?
				w.trialAt = now + min(600_000_000, int64(700_000)<<min(10, 2*w.alarms))
				w.alarms++
			}
		}
		s.hopAsked = -1
	}
	busy := false
	for d := s.poll(now); d != nil; d = s.poll(now) {
		busy = true
		l.send(v, d, w.next(now), now)
	}
	if s.dead >= 0 {
		l.wake.set()
		return
	}
	l.tryLooks(v, now)
	w.rtt = s.srtt
	if s.kept {
		s.kept = false
		w.rest()
		if w.spray > 0 {
			for i := 0; i < 3; i++ {
				l.send(v, s.test(now), w.next(now), now)
			}
		} else {
			for _, x := range append([]*udpWayS(nil), w.good...) {
				l.send(v, s.test(now), x.id, now)
			}
		}
	}
	for k := 0; busy && k < 8; k++ {
		way := w.test(now)
		if way < 0 {
			break
		}
		l.send(v, s.test(now), way, now)
	}
	if w.exhausted && now > l.renewedAt+400_000 { // small port range: another phone port makes new ways
		l.renewedAt = now
		l.renewSocket(v.ip)
	}
	if w.spray > 0 {
		if s.pool >= 0 {
			w.left(s.pool, now)
			s.pool = -1
		}
		asks := s.asks
		s.asks = false
		for i := w.lack(asks, s.lastRx, now); i > 0; i-- {
			l.send(v, s.way(now), w.next(now), now)
		}
	}
	if s.nextTimeout(now) < l.armed {
		l.wake.set()
	}
}

func (l *udpTypeLink) send(v *udpLive, d []byte, way int, now int64) {
	v.s.sentTo(way)
	l.ways.sentOn(way, len(d)+28, now)
	l.out(v, d, way, l.ways.path(way))
}

func (l *udpTypeLink) out(v *udpLive, d []byte, way int, x *lookPath) {
	s := l.bySlot[way>>16]
	if s == nil {
		return
	}
	to := netip.AddrPortFrom(v.ip, uint16(way))
	put := func(d []byte) {
		select {
		case l.outq <- udpOutPkt{s.c, to, d}:
		default:
		}
	}
	if x != nil && x.look != lookNone {
		if !x.greeted {
			x.greeted = true
			if h := x.hello(); h != nil {
				put(h)
			}
		}
		d = x.wrap(d)
	}
	put(d)
}

func (l *udpTypeLink) sender(stop chan struct{}) {
	for {
		select {
		case o := <-l.outq:
			_, _ = o.c.WriteToUDPAddrPort(o.d, o.to) // no network right now: the repeats go on until there is one
		case <-stop:
			return
		}
	}
}

// tick lives as long as a session does.
func (l *udpTypeLink) tick() {
	stop := make(chan struct{})
	go l.sender(stop)
	l.mu.Lock()
	var last *udpLive
	for {
		v := l.live.Load()
		if v != nil {
			last = v
		}
		if l.closed || v == nil || v.s.dead >= 0 {
			break
		}
		now := udpUs()
		for len(l.old) > 0 && l.old[0].at <= now {
			l.dropOld()
		}
		silent := v.s.silentFor(now)
		if silent == 0 {
			l.nudgeAt = 0
		}
		// Nothing comes back: another source port and other server ports often get through where the old ones do not
		most := max(1_200_000, min(2_500_000, 6*v.s.srtt))
		if silent > most && now >= l.nudgeAt {
			l.nudgeAt = now + min(8_000_000, most+silent/2)
			l.ways.forget()
			l.renewSocket(v.ip)
			v.s.ask()
		}
		l.pump(now)
		if v.s.dead >= 0 {
			break
		}
		t := v.s.nextTimeout(udpUs())
		if silent > 0 || v.s.silentFor(now) > 0 {
			t = min(t, now+200_000)
		}
		if l.trial != nil {
			t = min(t, l.trialNext)
		}
		if len(l.old) > 0 {
			t = min(t, l.old[0].at)
		}
		l.armed = t
		if d := t - udpUs(); d > 0 {
			l.mu.Unlock()
			l.wake.wait(time.Duration(max(200, d)) * time.Microsecond)
			l.mu.Lock()
		}
		l.armed = 0
	}
	close(stop)
	l.ticking = false
	l.armed = 0
	if last != nil {
		l.ways.over(last.s.silentEnd, udpUs())
		if last.s.silentEnd && l.onQuiet != nil && !l.closed {
			l.onQuiet()
		}
	}
	if !l.connecting && (l.closed || l.live.Load() == nil || l.live.Load().s.dead >= 0) {
		l.closeSockets()
	}
	l.mu.Unlock()
}

// moved: the phone is on another network, or nothing came through for a while. The session moves to new sockets and goes on; when that has
// already been tried without an answer, it is given up and the next connection logs in anew.
func (l *udpTypeLink) moved() {
	ip := localIP()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.epoch++
	l.change.signal()
	v := l.live.Load()
	if v == nil || v.s.dead >= 0 {
		return
	}
	now := udpUs()
	other := ip != l.home
	l.home = ip
	if now-l.resetAt > 40_000_000 || other {
		l.resets = 0
	}
	if now-l.resetAt > 1_500_000 { // several events of one change count once
		l.resets++
	}
	l.resetAt = now
	unheard := v.s.lastRx < l.movedAt
	// Asked before and nothing came, or the internet check fails again and again although packets come: log in anew
	if unheard && now-l.movedAt > 2_500_000 || l.resets > 3 {
		l.resets = 0
		v.s.end(0)
		l.wake.set()
		return
	}
	if !unheard {
		l.movedAt = now
	}
	l.nudgeAt = now + 2_500_000
	l.ways.forget()
	// iOS ties a socket to the network it was opened on: new ones. A "change" that is none throws away nothing that was learned
	_ = l.openSockets(v.ip)
	if other {
		l.ways.elsewhere(now)
		v.s.moved(now)
	} else {
		v.s.ask()
	}
	l.pump(now)
}

// hangUp ends the session; the next connection logs in again. Lock held.
func (l *udpTypeLink) hangUp() {
	v := l.live.Load()
	if v == nil || v.s.dead >= 0 {
		return
	}
	v.s.close(0)
	bye := v.s.poll(udpUs()) // the server frees the session at once
	v.s.end(0)
	if way := l.ways.next(udpUs()); bye != nil {
		if s := l.bySlot[way>>16]; s != nil {
			_, _ = s.c.WriteToUDPAddrPort(bye, netip.AddrPortFrom(v.ip, uint16(way)))
		}
	}
	l.wake.set()
}

func (l *udpTypeLink) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	l.hangUp()
	l.closed = true
	l.change.signal()
	l.wake.set()
	if !l.ticking && !l.connecting {
		l.closeSockets()
	}
}

// rttMs: lowest round trip phone -> server -> phone, as measured by the packets themselves; -1 = no session.
func (l *udpTypeLink) rttMs() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	v := l.live.Load()
	if v == nil {
		return -1
	}
	return int(max(1, (v.s.minRtt+500)/1000))
}

// ============================================================================================ connections

func udpHost(h string) ([]byte, error) {
	b := []byte(stripBrackets(h))
	if len(b) == 0 || len(b) > 250 {
		return nil, ajkErr("bad host")
	}
	return b, nil
}

// udpTCP is one TCP connection of an app inside the session.
type udpTCP struct {
	l       *udpTypeLink
	v       *udpLive
	s       *udpStream
	first   sync.Mutex
	checked bool
	rest    []byte
}

func (l *udpTypeLink) openTCP(host string, port int) (tcpTunnel, error) {
	h, err := udpHost(host)
	if err != nil {
		return nil, err
	}
	v, err := l.session()
	if err != nil {
		return nil, err
	}
	defer l.mu.Unlock()
	s := v.s.openStream()
	s.cond = sync.NewCond(&l.mu)
	now := udpUs()
	head := append(append([]byte{byte(len(h))}, h...), byte(port>>8), byte(port))
	if v.s.write(now, s, head) < 0 {
		return nil, errEOF
	}
	l.pump(now)
	return &udpTCP{l: l, v: v, s: s}, nil
}

func (t *udpTCP) write(d []byte) error {
	t.l.mu.Lock()
	defer t.l.mu.Unlock()
	for len(d) > 0 {
		now := udpUs()
		k := t.v.s.write(now, t.s, d)
		if k < 0 {
			return errEOF
		}
		if k > 0 {
			t.l.pump(now)
			d = d[k:]
		} else {
			t.s.cond.Wait()
		}
	}
	return nil
}

func (t *udpTCP) shutdownOutput() error {
	t.l.mu.Lock()
	defer t.l.mu.Unlock()
	t.v.s.finish(t.s)
	t.l.pump(udpUs())
	return nil
}

// awaitConnected waits until the server has connected to the target.
func (t *udpTCP) awaitConnected() error {
	t.first.Lock()
	defer t.first.Unlock()
	if t.checked {
		return nil
	}
	d, err := t.next()
	if err != nil {
		return err
	}
	if len(d) == 0 {
		return errEOF
	}
	if d[0] != 0 {
		return ajkErr("remote connect failed")
	}
	t.checked = true
	t.rest = d[1:]
	return nil
}

func (t *udpTCP) read() ([]byte, error) {
	if err := t.awaitConnected(); err != nil {
		return nil, err
	}
	t.first.Lock()
	r := t.rest
	t.rest = nil
	t.first.Unlock()
	if len(r) > 0 {
		return r, nil
	}
	return t.next()
}

func (t *udpTCP) next() ([]byte, error) {
	t.l.mu.Lock()
	defer t.l.mu.Unlock()
	for {
		switch d, st := t.v.s.read(t.s, 4*ajkMaxPayload); st {
		case udpGot:
			t.l.pump(udpUs())
			return d, nil
		case udpEOF:
			return nil, nil
		case udpGone:
			return nil, errEOF
		}
		t.s.cond.Wait()
	}
}

func (t *udpTCP) close() {
	t.l.mu.Lock()
	defer t.l.mu.Unlock()
	t.v.s.closeStream(t.s)
	t.s.dead = true
	t.s.cond.Broadcast()
	t.l.pump(udpUs())
}

// udpUDP is one UDP flow of an app: its datagrams really travel as UDP.
type udpUDP struct {
	l *udpTypeLink
	v *udpLive
	f *udpGame
}

func (l *udpTypeLink) openUDP(host string, port int) (udpTunnel, error) {
	h, err := udpHost(host)
	if err != nil {
		return nil, err
	}
	v, err := l.session()
	if err != nil {
		return nil, err
	}
	defer l.mu.Unlock()
	f := v.s.openFlow(h, port)
	f.cond = sync.NewCond(&l.mu)
	return &udpUDP{l, v, f}, nil
}

func (t *udpUDP) send(d []byte) error {
	t.l.mu.Lock()
	defer t.l.mu.Unlock()
	if t.v.s.dead >= 0 || t.f.closed {
		return errEOF
	}
	now := udpUs()
	t.v.s.sendDgram(now, t.f, d)
	t.l.pump(now)
	return nil
}

func (t *udpUDP) recv() ([]byte, error) {
	t.l.mu.Lock()
	defer t.l.mu.Unlock()
	for {
		if d := t.f.take(); d != nil {
			return d, nil
		}
		if t.f.closed || t.v.s.dead >= 0 {
			return nil, nil
		}
		t.f.cond.Wait()
	}
}

func (t *udpUDP) close() {
	t.l.mu.Lock()
	defer t.l.mu.Unlock()
	t.v.s.closeFlow(t.f)
	t.l.pump(udpUs())
}
