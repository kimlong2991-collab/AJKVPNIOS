package ajkcore

import (
	"encoding/binary"
	"math"
	"math/bits"
	"sort"
	"sync"
)

// The engine of the "UDP" server type (Android: UdpSession.java, rpanel: src/ajk/udpcore.rs; change all together). One encrypted UDP
// session carries all connections of the phone as reliable streams (a lost packet only holds up its own stream) and game / call UDP as
// datagrams that are sent at once and never wait behind a download.
//
// No sockets, no goroutines, no clock in here: udpTypeLink (udplink.go) owns them, holds its lock around every call and passes the time in
// microseconds.
//
// Packet: mask( cid[8] pn[4] ) | AEAD( frames ). Every byte on the wire looks random.

const (
	udpHdr      = 12
	udpTag      = 16
	udpOverhead = udpHdr + udpTag
	udpBase     = 1200 // UDP payload that passes every network; larger ones are tried first
	udpSmall    = 1000 // when even packets of udpBase do not get through

	udpPnMax    = int64(0xF0000000)
	udpPnInit   = int64(0xFFFFFFFF)
	udpPnReset  = int64(0xFFFFFFFE)
	udpPnAccept = int64(0xFFFFFFFD)
	udpPnRefuse = int64(0xFFFFFFFC)

	ufPad, ufPing, ufAck, ufData, ufFin, ufMax, ufReset, ufDgram, ufDclose, ufClose = 0, 1, 2, 3, 4, 5, 6, 7, 8, 9
	ufTest, ufHop, ufEcho, ufWay, ufPool, ufAcks, ufProbe, ufNote                   = 10, 11, 12, 13, 14, 15, 16, 17

	udpDgAddr, udpDgFrag = 1, 2

	udpMaxRanges  = 32
	udpAckEvery   = 8
	udpAckDataUs  = 2_000
	udpAckDgramUs = 20_000
	udpBurstUs    = 2_000
	udpHotBytes   = 64 * 1024
	udpMinCwnd    = 8 * 1452
	udpNever      = int64(math.MaxInt64)

	// the extension has ~50 MB in all (Android: up to 12 / 50 MB)
	udpFlowBuf  = 256 << 10
	udpOutMost  = 1 << 20 // unsent + unconfirmed bytes of one upload ...
	udpOutTotal = 4 << 20 // ... and of all; above it each gets only udpOutLeast
	udpOutLeast = 64 << 10
)

var udpSteps = []int{1200, 1252, 1322, 1372, 1392, 1432, 1472}

// udpPortWatch learns which server ports get through.
type udpPortWatch interface{ result(way int, arrived bool) }

type udpCfg struct {
	maxPayload  int
	firstWindow int64 // what the server may send ahead on a new connection (told at login)
	window      int64 // ... at most, once the connection has shown that it needs it
	peerWindow  int64
	sessionCap  int64
	rate        int64 // bytes per second, 0 = only the automatic control
	idleUs      int64
	rttUs       int64
	ports       udpPortWatch
}

const (
	uiData, uiMax, uiReset, uiAddr, uiDclose, uiProbe, uiTest = 0, 1, 2, 3, 4, 5, 6
	usFly, usAcked, usLost, usQuiet                           = 0, 1, 2, 3
	umStartup, umDrain, umCruise, umProbeRtt                  = 0, 1, 2, 3
)

// udpItem: what a packet carried.
type udpItem struct {
	kind int8
	fin  bool
	id   uint32
	len  int32
	off  int64
}

type udpSent struct {
	time, delivered, deliveredAt, firstAt, ackUpto int64
	size, way                                      int
	state                                          int8
	appLimited                                     bool
	items                                          []udpItem
}

// udpDeque is a small queue with push at both ends.
type udpDeque[T any] struct {
	a    []T
	head int
}

func (d *udpDeque[T]) len() int    { return len(d.a) - d.head }
func (d *udpDeque[T]) empty() bool { return d.head >= len(d.a) }
func (d *udpDeque[T]) front() *T   { return &d.a[d.head] }
func (d *udpDeque[T]) back() *T    { return &d.a[len(d.a)-1] }
func (d *udpDeque[T]) at(i int) *T { return &d.a[d.head+i] }
func (d *udpDeque[T]) clear()      { d.a, d.head = nil, 0 }
func (d *udpDeque[T]) pushFront(v T) {
	if d.head > 0 {
		d.head--
		d.a[d.head] = v
		return
	}
	d.a = append([]T{v}, d.a...)
}
func (d *udpDeque[T]) push(v T) {
	if d.head > 32 && d.head*2 > len(d.a) {
		n := copy(d.a, d.a[d.head:])
		clear(d.a[n:])
		d.a, d.head = d.a[:n], 0
	}
	d.a = append(d.a, v)
}
func (d *udpDeque[T]) popBack() {
	var z T
	d.a[len(d.a)-1] = z
	d.a = d.a[:len(d.a)-1]
}
func (d *udpDeque[T]) pop() (v T, ok bool) {
	if d.empty() {
		return v, false
	}
	var z T
	v = d.a[d.head]
	d.a[d.head] = z
	d.head++
	if d.head == len(d.a) {
		d.a, d.head = d.a[:0], 0
	}
	return v, true
}

type udpRange struct{ a, b int64 }

type udpSeg struct {
	off int64
	d   []byte
}

// udpStream is one TCP connection of an app.
type udpStream struct {
	id uint32
	// out: a ring of the bytes base .. base + n
	ring                           []byte
	head, n                        int
	base, next, peerMax            int64
	acked                          []udpRange // sorted, apart
	lost                           udpDeque[udpRange]
	fin, finSent, finAcked, queued bool
	hot                            int64
	seg                            udpDeque[udpSeg] // in, out of order: sorted
	ready                          udpDeque[[]byte]
	inNext, read, given, win, end  int64
	eofRead, maxQueued, dead       bool
	cond                           *sync.Cond // something to read, room to write, or the end
}

func (s *udpStream) endOff() int64 { return s.base + int64(s.n) }

func (s *udpStream) wants() bool {
	return !s.lost.empty() || s.next < min(s.endOff(), s.peerMax) || s.fin && !s.finSent && s.next == s.endOff()
}

func (s *udpStream) put(d []byte) {
	if s.n+len(d) > len(s.ring) {
		c := max(4096, len(s.ring))
		for c < s.n+len(d) {
			c *= 2
		}
		r := make([]byte, c)
		s.copyOut(0, r[:s.n])
		s.ring, s.head = r, 0
	}
	at := (s.head + s.n) & (len(s.ring) - 1)
	k := copy(s.ring[at:], d)
	copy(s.ring, d[k:])
	s.n += len(d)
}

func (s *udpStream) copyOut(from int, to []byte) {
	if len(to) == 0 {
		return
	}
	at := (s.head + from) & (len(s.ring) - 1)
	k := copy(to, s.ring[at:])
	copy(to[k:], s.ring)
}

func (s *udpStream) drop(k int) {
	k = min(k, s.n)
	if k <= 0 {
		return
	}
	s.head = (s.head + k) & (len(s.ring) - 1)
	s.n -= k
	if s.n == 0 {
		s.head = 0
		if len(s.ring) > 16384 { // an upload is over: hand the memory back
			s.ring = nil
		}
	}
}

func (s *udpStream) wake() {
	if s.cond != nil {
		s.cond.Broadcast()
	}
}

// has: a .. b is confirmed already.
func (s *udpStream) has(a, b int64) bool {
	i := sort.Search(len(s.acked), func(i int) bool { return s.acked[i].a > a }) - 1
	return i >= 0 && s.acked[i].b >= b
}

type udpFrag struct {
	seq   int
	parts [][]byte
}

// udpGame is one UDP flow of an app (app port -> one destination).
type udpGame struct {
	id         uint32
	host       []byte
	port       int
	seq, last  int
	known, any bool
	bits       uint64
	frags      []udpFrag
	in         udpDeque[[]byte]
	inBytes    int
	closed     bool
	cond       *sync.Cond
}

func (f *udpGame) take() []byte {
	d, ok := f.in.pop()
	if ok {
		f.inBytes -= len(d)
	}
	return d
}

type udpDout struct {
	f             *udpGame
	seq, idx, cnt int
	d             []byte
}

type udpAgain struct {
	due int64
	o   udpDout
}

type udpBw struct{ round, rate, at int64 }

type udpSess struct {
	cfg     udpCfg
	cid     []byte
	maskKey [8]uint32
	tx      *aeadCipher

	knows     bool // the server knows ufTest and ufHop
	shortAcks bool // ... and ufAcks
	hopAsked  int  // what the server asks for: only so many packets down on one way (0 = no limit seen); -1 = nothing new
	hop       int  // what we tell it: every packet of ours takes a new way and it may answer so many times there. 0 = no, 255 = never

	// packets in: ranges {hi, lo}, newest first
	ranges             []udpRange // a = hi, b = lo
	floor, largestAt   int64
	pending, acksAlone int
	ackDue, lastRx     int64
	heard              bool // data came and nothing of ours is under way: when it stops, ask once whether the server is still there

	// packets out
	pn, sentBase                                        int64
	sent                                                []udpSent
	sentHead, sentN                                     int
	last                                                *udpSent
	inflight, largestAcked, lossAt, lastEl, silentSince int64
	ptoCount, probes                                    int
	ping                                                bool
	kept                                                bool // a keep-alive is due: the link sends some on the other ways too
	ctrl                                                udpDeque[udpItem]
	closing, dead                                       int // reason byte, -1 = no
	silentEnd                                           bool

	srtt, minRtt, rttvar, latest, minRttAt, reorder int64

	// speed (BBR: the measured delivery rate, not loss, decides)
	low, lowBefore, lowAt                                              int64
	avg                                                                float64
	mode                                                               int
	delivered, deliveredAt, firstAt, appLimit, round, roundEnd, fullBw int64
	roundRtt, cycleAt, probeRttEnd, pace                               int64
	fullN, cycle                                                       int
	bw                                                                 udpDeque[udpBw]
	loss                                                               float64
	gameUntil, gameT                                                   int64
	gameN                                                              int

	mss, step, stepFail, bigLost int
	stepAt, bigOk                int64
	stepOut                      bool

	streams          map[uint32]*udpStream
	flows            map[uint32]*udpGame
	nextID, nextFlow uint32
	hotQ, bulkQ      udpDeque[*udpStream]
	held, extra      int64 // received and not read yet; windows given beyond the first one
	queuedOut        int64
	starved          []uint32
	dq               udpDeque[udpDout]
	again            udpDeque[udpAgain]

	pool       int  // unused ways the server had left when it sent its last packet, -1 = already looked at
	gave, asks bool // the last packet in / one of the packets out had something for an app in it

	out []byte // the packet being made
}

func newUDPSess(cfg udpCfg, now int64, cid []byte, maskKey [8]uint32, txKey []byte) *udpSess {
	rtt := max(1_000, min(1_000_000, cfg.rttUs))
	s := &udpSess{cfg: cfg, cid: cid, maskKey: maskKey, tx: newAeadCipher(txKey), hopAsked: -1, ackDue: udpNever, lossAt: udpNever,
		silentSince: udpNever, roundRtt: udpNever, pn: 1, sentBase: 1, sent: make([]udpSent, 1024), closing: -1, dead: -1, reorder: 2_000,
		cycle: 2, streams: map[uint32]*udpStream{}, flows: map[uint32]*udpGame{}, nextID: 1, nextFlow: 1, pool: -1, out: make([]byte, 0, 2048)}
	s.srtt, s.latest, s.minRtt, s.low, s.lowBefore = rtt, rtt, rtt, rtt, rtt
	s.lowAt = now
	s.rttvar = rtt / 4
	s.largestAt, s.lastRx, s.lastEl, s.minRttAt, s.deliveredAt, s.firstAt, s.cycleAt, s.gameT = now, now, now, now, now, now, now, now
	s.mss = min(udpBase, cfg.maxPayload)
	s.stepAt = now + rtt
	return s
}

// ============================================================================================ packets in

// onPacket: b is the packet's decrypted content (done by the receiving goroutines, outside the lock). False = seen before.
func (u *udpSess) onPacket(now, num int64, b []byte) bool {
	if u.dead >= 0 || num == 0 || num > udpPnMax || num <= u.floor {
		return false
	}
	for _, r := range u.ranges {
		if num > r.a {
			break
		}
		if num >= r.b {
			return false
		}
	}
	top := u.floor
	if len(u.ranges) > 0 {
		top = u.ranges[0].a
	}
	if num > top {
		u.largestAt = now
	}
	u.note(num)
	u.lastRx = now
	delay := u.frames(now, b)
	u.gave = delay != udpNever
	if u.gave {
		u.heard = true
		u.pending++
		// with a new way for every packet much is lost and an ACK is large, while a phone's upload may be weak: fewer, for more packets
		every := udpAckEvery
		if u.spraying() {
			every *= 2
			delay *= 2
		}
		if u.pending >= every {
			delay = 0
		}
		u.ackDue = min(u.ackDue, now+delay)
	}
	return true
}

func (u *udpSess) note(num int64) {
	r := u.ranges
	i := 0
	for i < len(r) && r[i].b > num {
		i++
	}
	up, down := i > 0 && r[i-1].b == num+1, i < len(r) && r[i].a+1 == num
	switch {
	case up && down:
		r[i-1].b = r[i].b
		u.ranges = append(r[:i], r[i+1:]...)
	case up:
		r[i-1].b = num
	case down:
		r[i].a = num
	default:
		r = append(r, udpRange{})
		copy(r[i+1:], r[i:])
		r[i] = udpRange{num, num}
		u.ranges = r
	}
	for len(u.ranges) > 256 {
		u.floor = max(u.floor, u.ranges[len(u.ranges)-1].a)
		u.ranges = u.ranges[:len(u.ranges)-1]
	}
}

func udpI64(b []byte) int64 { return int64(binary.BigEndian.Uint64(b)) }

// frames returns how long the ACK may wait; udpNever = none is wanted.
func (u *udpSess) frames(now int64, b []byte) int64 {
	want := udpNever
	for len(b) > 0 {
		t := b[0]
		b = b[1:]
		need := 0
		switch t {
		case ufPool, ufProbe:
			need = 2
		case ufHop:
			need = 1
		case ufAck:
			need = 7
		case ufData, ufFin:
			need = 14
		case ufMax:
			need = 12
		case ufReset, ufDclose:
			need = 4
		case ufDgram:
			need = 7
		}
		if len(b) < need {
			return min(want, udpAckDataUs)
		}
		switch t {
		case ufPad:
			return want
		case ufEcho:
		case ufProbe:
			n := 2 + u16(b, 0)
			if n > len(b) {
				return want
			}
			b = b[n:]
		case ufPool:
			u.pool = u16(b, 0)
			b = b[2:]
		case ufHop:
			u.hopAsked = int(b[0])
			b = b[1:]
		case ufTest, ufPing:
			want = min(want, udpAckDataUs)
		case ufAck:
			delay, n := int64(u16(b, 4))*100, int(b[6])
			b = b[7:]
			if len(b) < 8*n {
				return min(want, udpAckDataUs)
			}
			u.onAck(now, delay, b[:8*n])
			b = b[8*n:]
		case ufData, ufFin:
			id, off, n := u32(b, 0), udpI64(b[4:]), u16(b, 12)
			b = b[14:]
			if n > len(b) {
				return want
			}
			want = udpAckDataUs
			u.onData(id, off, b[:n], t == ufFin)
			b = b[n:]
		case ufMax:
			want = udpAckDataUs
			if s := u.streams[u32(b, 0)]; s != nil {
				s.peerMax = max(s.peerMax, udpI64(b[4:]))
				u.queue(s)
			}
			b = b[12:]
		case ufReset:
			want = udpAckDataUs
			if s := u.streams[u32(b, 0)]; s != nil {
				s.dead = true
				s.wake()
			}
			b = b[4:]
		case ufDgram:
			want = min(want, udpAckDgramUs)
			n := u.onDgram(now, b)
			if n < 0 {
				return min(want, udpAckDataUs)
			}
			b = b[n:]
		case ufDclose:
			// the server forgot this flow (long pause): say the address again with the next datagram
			want = udpAckDataUs
			if f := u.flows[u32(b, 0)]; f != nil {
				f.known = false
			}
			b = b[4:]
		case ufClose:
			why := 0
			if len(b) > 0 {
				why = int(b[0])
			}
			u.end(why)
			return udpNever
		default:
			return want
		}
	}
	return want
}

// end: the session is over now; whoever waits is woken.
func (u *udpSess) end(reason int) {
	if u.dead >= 0 {
		return
	}
	u.dead = reason
	for _, s := range u.streams {
		s.wake()
	}
	for _, f := range u.flows {
		if f.cond != nil {
			f.cond.Broadcast()
		}
	}
}

// ============================================================================================ acknowledgements, loss, speed

func (u *udpSess) sentAt(i int) *udpSent { return &u.sent[(u.sentHead+i)&(len(u.sent)-1)] }

func (u *udpSess) onAck(now, delay int64, rs []byte) {
	var newest *udpSent
	var newestPn, got, upto, first int64
	spurious := false
	for i := 0; i+8 <= len(rs); i += 8 {
		hi, lo := int64(u32(rs, i)), int64(u32(rs, i+4))
		if i == 0 {
			first = hi
		}
		a, b := max(lo, u.sentBase), min(hi, u.sentBase+int64(u.sentN)-1)
		if u.sentN == 0 || a > b {
			continue
		}
		u.largestAcked = max(u.largestAcked, b)
		for num := a; num <= b; num++ {
			p := u.sentAt(int(num - u.sentBase))
			upto = max(upto, p.ackUpto)
			if p.state == usAcked {
				continue
			}
			if p.state == usQuiet {
				p.state = usAcked
				continue
			}
			if p.state == usLost {
				spurious = true
			} else {
				u.inflight -= int64(p.size)
			}
			p.state = usAcked
			got += int64(p.size)
			if num > newestPn {
				newestPn, newest = num, p
			}
			if p.size > min(u.mss, udpBase) {
				u.bigLost = 0
				u.bigOk = now
			}
			if u.cfg.ports != nil {
				u.cfg.ports.result(p.way, true)
			}
			items := p.items
			p.items = nil
			for k := range items {
				u.itemAcked(now, &items[k])
			}
		}
	}
	// the server has our ACKs up to here: older ranges need not be repeated
	if upto > u.floor {
		u.floor = upto
		for n := len(u.ranges); n > 0 && u.ranges[n-1].a <= upto; n-- {
			u.ranges = u.ranges[:n-1]
		}
		if n := len(u.ranges); n > 0 {
			u.ranges[n-1].b = max(u.ranges[n-1].b, upto+1)
		}
	}
	if newest == nil {
		return
	}
	if spurious {
		u.reorder = min(u.reorder+2_000+u.srtt/16, u.srtt/2+4_000)
	}
	u.ptoCount = 0
	// Only this is a sign of life: the server got something. Packets that merely arrive say nothing about the way there.
	u.silentSince = udpNever
	u.delivered += got
	u.deliveredAt = now
	u.loss *= math.Pow(0.98, float64(max(1, min(50, got/1200))))
	if first == newestPn {
		raw := max(1, now-newest.time)
		r := min(raw, max(raw-delay, u.minRtt))
		if raw > delay+u.minRtt {
			r = raw - delay
		}
		u.latest = r
		d := u.srtt - r
		if d < 0 {
			d = -d
		}
		u.rttvar = (u.rttvar*3 + d) / 4
		u.srtt = (u.srtt*7 + r) / 8
		u.roundRtt = min(u.roundRtt, r)
		if now > u.lowAt+250_000 {
			u.lowBefore, u.low, u.lowAt = u.low, r, now
		}
		u.low = min(u.low, r)
		if r <= u.minRtt {
			u.minRtt, u.minRttAt = r, now
		}
	}
	took := max(1, now-newest.deliveredAt, newest.time-newest.firstAt)
	u.firstAt = newest.time
	newRound := newest.delivered >= u.roundEnd
	if newRound {
		u.round++
		u.reorder = max(2_000, u.reorder*31/32)
		u.roundEnd = u.delivered
	}
	if took >= u.minRtt/2 {
		rate := int64(float64(u.delivered-newest.delivered) * 1e6 / float64(took))
		if !newest.appLimited || rate > u.maxBw() {
			if u.avg == 0 { // over about a quarter second
				u.avg = float64(rate)
			} else {
				u.avg += (float64(rate) - u.avg) * math.Min(1, float64(got)/math.Max(1, u.avg/4))
			}
			for !u.bw.empty() && u.bw.back().rate <= rate {
				u.bw.popBack()
			}
			u.bw.push(udpBw{u.round, rate, now})
		}
	}
	for u.bw.len() > 1 && u.bw.front().round+10 < u.round && u.bw.front().at+2_000_000 < now {
		u.bw.pop()
	}
	u.control(now, newRound, newest.appLimited)
	u.detect(now)
}

func (u *udpSess) maxBw() int64 {
	if u.bw.empty() {
		return 0
	}
	return u.bw.front().rate
}

// speed is the rate to work with now.
func (u *udpSess) speed(now int64) int64 {
	if u.careful(now) {
		return min(u.maxBw(), int64(u.avg*1.1))
	}
	return u.maxBw()
}

func (u *udpSess) bdp() int64 { return int64(float64(u.maxBw()) * float64(u.minRtt) / 1e6) }

// jumps: bytes for how far the round trip jumps by itself on a mobile link (blocks, repeats at the antenna), without the queue.
func (u *udpSess) jumps(now int64) int64 {
	l := min(u.low, u.lowBefore)
	queue := max(0, l-u.minRtt)
	j := max(0, min(150_000, u.srtt+2*u.rttvar-l))
	// a game runs: what already waits in the queue counts. Otherwise speed goes first.
	if u.gaming(now) {
		j = min(j, 60_000) - 2*queue
	} else {
		j -= queue / 2
	}
	return int64(float64(u.speed(now)) * float64(max(0, j)) / 1e6)
}

func (u *udpSess) control(now int64, newRound, app bool) {
	switch u.mode {
	case umStartup:
		if newRound {
			lim := u.minRtt*2 + 50_000
			if u.gaming(now) {
				lim = u.minRtt*3/2 + 15_000
			}
			q := u.roundRtt != udpNever && u.roundRtt > lim
			u.roundRtt = udpNever
			if !app {
				if u.maxBw() > u.fullBw*5/4 {
					u.fullBw, u.fullN = u.maxBw(), 0
				} else {
					u.fullN++
				}
			}
			if u.fullN >= 3 || q && u.fullBw > 0 {
				u.mode = umDrain
			}
		}
	case umCruise:
		n := max(u.minRtt, 10_000)
		if now >= u.cycleAt+n && (u.cycle != 1 || u.inflight <= u.bdp() || now >= u.cycleAt+3*n) {
			u.cycle = (u.cycle + 1) % 8
			u.cycleAt = now
		}
		if newRound {
			u.roundRtt = udpNever
		}
	case umProbeRtt:
		// the time counts from when the queue is really empty: measured too early, a queue would pass for the distance
		if u.probeRttEnd == 0 {
			if u.inflight <= u.cwnd(now) || now > u.minRttAt+12_000_000 {
				u.probeRttEnd = now + 60_000 + u.minRtt
				u.roundRtt = udpNever
			}
		} else if now >= u.probeRttEnd {
			u.minRtt = max(1, min(u.roundRtt, u.latest))
			u.minRttAt = now
			u.mode = umStartup
			if u.fullBw > 0 {
				u.mode = umCruise
			}
			u.cycle, u.cycleAt = 2, now
		}
	}
	if u.mode == umDrain && u.inflight <= max(u.bdp(), udpMinCwnd) {
		u.mode = umCruise
		u.cycle, u.cycleAt = 2, now
	}
	if u.mode == umCruise && now > u.minRttAt+10_000_000 {
		if app {
			u.minRtt = min(u.low, u.lowBefore)
			u.minRttAt = now
		} else {
			u.mode = umProbeRtt
			u.roundRtt = udpNever
			u.probeRttEnd = 0
		}
	}
}

func (u *udpSess) gaming(now int64) bool { return now < u.gameUntil }

// careful: a game or call runs and something waits in the queue: hold back. With an empty queue there is no reason to.
func (u *udpSess) careful(now int64) bool {
	return u.gaming(now) && min(u.low, u.lowBefore) > u.minRtt+6_000
}

func (u *udpSess) rate(now int64) int64 {
	first, m := int64(32*1200*1_000_000)/max(1_000, u.srtt), u.speed(now)
	r := first
	if m != 0 {
		game := u.careful(now)
		g := 1.0
		switch {
		case u.mode == umStartup && u.gaming(now):
			g = 1.8
		case u.mode == umStartup:
			g = 2.77
		case u.mode == umDrain:
			g = 0.4
		case u.mode == umProbeRtt:
		case u.cycle == 0 && game:
			g = 1.1
		case u.cycle == 0:
			g = 1.25
		case u.cycle == 1 && game:
			g = 0.85
		case u.cycle == 1:
			g = 0.75
		}
		r = int64(float64(m) * g)
		if u.mode == umStartup {
			r = max(r, first)
		}
	}
	r = max(r, 20_000)
	if u.cfg.rate > 0 {
		r = min(r, u.cfg.rate)
	}
	return r
}

func (u *udpSess) cwnd(now int64) int64 {
	if u.ptoCount >= 2 { // nothing comes back: only ask, do not flood
		return 2 * 1452
	}
	m := u.speed(now)
	if m == 0 {
		return 32 * 1452
	}
	b := int64(float64(m) * float64(u.minRtt) / 1e6)
	var w int64
	switch {
	case u.mode == umProbeRtt:
		w = b / 2
	case u.mode == umStartup:
		w = max(b*29/10+2*u.jumps(now), 32*1452) + 16*1452
	case u.careful(now): // a game or a call runs: hardly anything may wait in the queue at the antenna
		w = b*9/8 + u.jumps(now) + 6*1452
	case u.gaming(now):
		w = b*5/4 + u.jumps(now) + 8*1452
	default:
		w = b*2 + 2*u.jumps(now) + 16*1452
	}
	return max(w, udpMinCwnd)
}

func (u *udpSess) detect(now int64) {
	u.lossAt = udpNever
	wait := max(u.srtt, u.latest) + max(u.srtt/8, u.reorder)
	for i := 0; i < u.sentN; i++ {
		if u.sentBase+int64(i)+3 > u.largestAcked {
			break
		}
		p := u.sentAt(i)
		if p.state != usFly {
			continue
		}
		if p.time+wait > now {
			u.lossAt = p.time + wait
			break
		}
		u.lose(now, p, true)
	}
	// records of lost packets stay a while: an ACK may still come for them
	keep := 2*u.srtt + 100_000
	for u.sentN > 0 {
		p := &u.sent[u.sentHead]
		if p.state == usFly || p.state == usLost && p.time+keep > now || p.state == usQuiet && u.sentBase >= u.largestAcked {
			break
		}
		p.items = nil
		u.sentHead = (u.sentHead + 1) & (len(u.sent) - 1)
		u.sentN--
		u.sentBase++
	}
}

func (u *udpSess) shrink(now int64, to int) {
	u.mss = min(to, u.cfg.maxPayload)
	u.step, u.stepFail, u.bigLost = 0, 0, 0
	u.stepAt = now + 30_000_000
}

func (u *udpSess) lose(now int64, p *udpSent, count bool) {
	p.state = usLost
	u.inflight -= int64(p.size)
	items := p.items
	p.items = nil
	first := int8(-1)
	if len(items) > 0 {
		first = items[0].kind
	}
	probe := first == uiProbe
	if !probe && u.cfg.ports != nil {
		u.cfg.ports.result(p.way, false)
	}
	if first == uiTest { // its port is closed: that says nothing about the link
		return
	}
	if !probe && p.size > udpSmall+28 && u.mss <= udpBase && u.mss > udpSmall {
		if u.bigLost++; u.bigLost >= 6 && now > u.bigOk+1_000_000 {
			u.shrink(now, udpSmall)
		}
	}
	if count && !probe {
		u.loss += (1 - u.loss) * 0.02
		// large packets stopped getting through (another path): back to the size that always does
		if p.size > udpBase+28 && u.mss > udpBase {
			if u.bigLost++; u.bigLost >= 12 {
				u.shrink(now, udpBase)
			}
		}
	}
	for k := range items {
		it := items[k]
		switch it.kind {
		case uiData:
			s := u.streams[it.id]
			if s == nil {
				break
			}
			if it.fin && !s.finAcked {
				s.finSent = false
			}
			end, from := it.off+int64(it.len), max(it.off, s.base)
			if from < end && !s.has(from, end) {
				s.lost.push(udpRange{from, end})
			}
			u.queue(s)
		case uiProbe:
			u.stepOut = false
			if u.stepFail++; u.stepFail >= 3 {
				u.stepFail = 0
				u.stepAt = now + 600_000_000
			} else {
				u.stepAt = now + u.srtt
			}
		case uiAddr:
		default:
			u.ctrl.push(it)
		}
	}
}

func (u *udpSess) itemAcked(now int64, it *udpItem) {
	switch it.kind {
	case uiData:
		s := u.streams[it.id]
		if s == nil {
			return
		}
		if it.fin {
			s.finAcked = true
		}
		if end := it.off + int64(it.len); end > s.base && it.len > 0 {
			a, b := max(it.off, s.base), end
			// everything that touches a .. b becomes one range
			i := sort.Search(len(s.acked), func(i int) bool { return s.acked[i].b >= a })
			j := i
			for j < len(s.acked) && s.acked[j].a <= b {
				a, b = min(a, s.acked[j].a), max(b, s.acked[j].b)
				j++
			}
			if a <= s.base {
				s.acked = append(s.acked[:i], s.acked[j:]...)
				was := s.n
				s.drop(int(b - s.base))
				u.queuedOut -= int64(was - s.n)
				s.base = b
				s.wake()
			} else if i == j {
				s.acked = append(s.acked, udpRange{})
				copy(s.acked[i+1:], s.acked[i:])
				s.acked[i] = udpRange{a, b}
			} else {
				s.acked[i] = udpRange{a, b}
				s.acked = append(s.acked[:i+1], s.acked[j:]...)
			}
		}
		u.reap(s)
	case uiAddr:
		if f := u.flows[it.id]; f != nil {
			f.known = true
		}
	case uiProbe:
		u.stepOut = false
		u.stepFail = 0
		u.mss = max(u.mss, int(it.len))
		u.step++
		u.stepAt = now
	}
}

// ============================================================================================ streams

func (u *udpSess) forget(s *udpStream) {
	if u.streams[s.id] != s {
		return
	}
	delete(u.streams, s.id)
	for i := 0; i < s.ready.len(); i++ {
		u.held -= int64(len(*s.ready.at(i)))
	}
	for i := 0; i < s.seg.len(); i++ {
		u.held -= int64(len(s.seg.at(i).d))
	}
	u.extra -= s.win - u.cfg.firstWindow
	u.queuedOut -= int64(s.n)
	s.n, s.ring = 0, nil
	s.ready.clear()
	s.seg.clear()
	s.dead = true // it may still stand in a send queue
	s.wake()
}

// reap: both directions finished: nothing is left to do for it.
func (u *udpSess) reap(s *udpStream) {
	if s.finAcked && s.eofRead && s.n == 0 {
		u.forget(s)
	}
}

func (u *udpSess) onData(id uint32, off int64, d []byte, fin bool) {
	s := u.streams[id]
	if s == nil || s.dead {
		return
	}
	end := off + int64(len(d))
	if off < 0 || end > s.given+65536 {
		return
	}
	if fin {
		s.end = end
	}
	news := fin
	if end > s.inNext && len(d) > 0 {
		if off <= s.inNext {
			v := append([]byte(nil), d[s.inNext-off:]...)
			u.held += int64(len(v))
			s.inNext = end
			s.ready.push(v)
			for !s.seg.empty() && s.seg.front().off <= s.inNext {
				e, _ := s.seg.pop()
				stop := e.off + int64(len(e.d))
				if stop <= s.inNext {
					u.held -= int64(len(e.d))
					continue
				}
				cut := s.inNext - e.off
				u.held -= cut
				s.inNext = stop
				s.ready.push(e.d[cut:])
			}
			news = true
		} else {
			n := s.seg.len()
			i := n
			if n > 0 && s.seg.back().off >= off {
				i = sort.Search(n, func(i int) bool { return s.seg.at(i).off >= off })
			}
			if i < n && s.seg.at(i).off == off {
				if e := s.seg.at(i); len(e.d) < len(d) {
					u.held += int64(len(d) - len(e.d))
					e.d = append([]byte(nil), d...)
				}
			} else {
				s.seg.push(udpSeg{})
				copy(s.seg.a[s.seg.head+i+1:], s.seg.a[s.seg.head+i:])
				*s.seg.at(i) = udpSeg{off, append([]byte(nil), d...)}
				u.held += int64(len(d))
			}
		}
	}
	if news {
		s.wake()
	}
}

func (u *udpSess) openStream() *udpStream {
	s := &udpStream{id: u.nextID, peerMax: u.cfg.peerWindow, given: u.cfg.firstWindow, win: u.cfg.firstWindow, end: -1}
	u.nextID++
	u.streams[s.id] = s
	return s
}

// write returns how much is taken; 0 = full, wait. -1 = the stream is gone.
func (u *udpSess) write(now int64, s *udpStream, d []byte) int {
	if u.dead >= 0 || s.dead || s.fin {
		return -1
	}
	most := max(udpOutLeast*4, min(udpOutMost, 4*u.cwnd(now)))
	if u.queuedOut > udpOutTotal {
		most = udpOutLeast
	}
	k := max(0, min(len(d), int(most)-s.n))
	if s.n == 0 {
		s.hot = 0
	}
	if k > 0 {
		s.put(d[:k])
		u.queuedOut += int64(k)
	}
	u.queue(s)
	return k
}

func (u *udpSess) finish(s *udpStream) { s.fin = true; u.queue(s) }

const (
	udpWait = iota
	udpGot
	udpEOF
	udpGone
)

func (u *udpSess) read(s *udpStream, most int) ([]byte, int) {
	if v, ok := s.ready.pop(); ok {
		if !s.ready.empty() && len(v)+len(*s.ready.front()) <= most {
			sum, k := len(v), 0
			for k < s.ready.len() && sum+len(*s.ready.at(k)) <= most {
				sum += len(*s.ready.at(k))
				k++
			}
			all := make([]byte, 0, sum)
			all = append(all, v...)
			for ; k > 0; k-- {
				x, _ := s.ready.pop()
				all = append(all, x...)
			}
			v = all
		}
		s.read += int64(len(v))
		u.held -= int64(len(v))
		if s.end < 0 && !s.maxQueued && s.given-s.read <= s.win-u.cfg.firstWindow/4 {
			s.maxQueued = true
			if u.held > u.cfg.sessionCap {
				u.starved = append(u.starved, s.id)
			} else {
				u.ctrl.push(udpItem{kind: uiMax, id: s.id})
			}
		}
		if u.held <= u.cfg.sessionCap/2 && len(u.starved) > 0 {
			for _, id := range u.starved {
				u.ctrl.push(udpItem{kind: uiMax, id: id})
			}
			u.starved = nil
		}
		return v, udpGot
	}
	if s.end >= 0 && s.end == s.inNext {
		s.eofRead = true
		u.reap(s)
		return nil, udpEOF
	}
	if s.dead || u.dead >= 0 {
		return nil, udpGone
	}
	return nil, udpWait
}

// grant: a connection that empties its window gets a larger one, as long as there is memory for all of them.
func (u *udpSess) grant(s *udpStream) {
	if room := s.given - s.inNext; room < s.win/2 && u.held < u.cfg.sessionCap/2 {
		if add := min(s.win, u.cfg.window-s.win, u.cfg.sessionCap-u.extra); add > 0 {
			s.win += add
			u.extra += add
		}
	} else if u.held > u.cfg.sessionCap*3/4 && s.win > u.cfg.firstWindow {
		u.extra -= s.win - u.cfg.firstWindow
		s.win = u.cfg.firstWindow
	}
	s.given = max(s.given, s.read+s.win)
}

// closeStream: the app is done with it. What was finished cleanly still goes out; anything else is broken off.
func (u *udpSess) closeStream(s *udpStream) {
	if u.streams[s.id] != s {
		return
	}
	if s.fin && s.eofRead && !s.dead {
		u.reap(s)
		return
	}
	if !s.dead {
		u.ctrl.push(udpItem{kind: uiReset, id: s.id})
	}
	u.forget(s)
}

func (u *udpSess) queue(s *udpStream) {
	if !s.queued && !s.dead && s.wants() {
		s.queued = true
		if s.hot < udpHotBytes {
			u.hotQ.push(s)
		} else {
			u.bulkQ.push(s)
		}
	}
}

// ============================================================================================ datagrams

func (u *udpSess) openFlow(host []byte, port int) *udpGame {
	f := &udpGame{id: u.nextFlow, host: host, port: port}
	u.nextFlow++
	u.flows[f.id] = f
	return f
}

func (u *udpSess) sendDgram(now int64, f *udpGame, d []byte) {
	if u.dead >= 0 || f.closed || u.dq.len() >= 1024 || len(d) == 0 {
		return
	}
	f.seq = (f.seq + 1) & 0xffff
	d = append([]byte(nil), d...)
	room := u.mss - udpOverhead - 10
	if !f.known {
		room -= len(f.host) + 3
	}
	if len(d) <= room {
		o := udpDout{f: f, seq: f.seq, d: d}
		// a small packet (game, voice) on a link that loses some: the same once more a moment later. The receiver takes whichever
		// comes first, so a single lost packet is not noticed.
		if u.loss > 0.01 && len(d) <= 400 && u.again.len() < 256 {
			u.again.push(udpAgain{now + max(3_000, min(12_000, u.srtt/8)), o})
		}
		u.dq.push(o)
	} else {
		part := room - 2
		n := (len(d) + part - 1) / part
		if n > 60 {
			return
		}
		for i := 0; i < n; i++ {
			u.dq.push(udpDout{f, f.seq, i, n, d[i*part : min(len(d), (i+1)*part)]})
		}
	}
	u.game(now, len(d))
}

// game: steady small packets = a game or a call is running.
func (u *udpSess) game(now int64, n int) {
	if n > 600 {
		return
	}
	if now > u.gameT+1_000_000 {
		if u.gameN >= 16 {
			u.gameUntil = now + 4_000_000
		}
		u.gameN = 0
		u.gameT = now
	}
	u.gameN++
}

func (u *udpSess) closeFlow(f *udpGame) {
	f.closed = true
	if f.cond != nil {
		f.cond.Broadcast()
	}
	if u.flows[f.id] == f {
		delete(u.flows, f.id)
		u.ctrl.push(udpItem{kind: uiDclose, id: f.id})
	}
}

// onDgram returns the length of the frame, -1 = damaged.
func (u *udpSess) onDgram(now int64, b []byte) int {
	f := u.flows[u32(b, 0)]
	seq, flags, idx, cnt := u16(b, 4), b[6], 0, 0
	p := 7
	if flags&udpDgAddr != 0 {
		if p >= len(b) {
			return -1
		}
		p += int(b[p]) + 3
	}
	if flags&udpDgFrag != 0 {
		if p+2 > len(b) {
			return -1
		}
		idx, cnt = int(b[p]), int(b[p+1])
		p += 2
	}
	if p+2 > len(b) {
		return -1
	}
	from := p + 2
	next := from + u16(b, p)
	if next > len(b) {
		return -1
	}
	if f == nil {
		return next
	}
	ahead := int(int16(seq - f.last))
	if f.any && ahead <= 0 && (-ahead >= 64 || f.bits>>uint(-ahead)&1 == 1) { // the repeated copy
		return next
	}
	d := append([]byte(nil), b[from:next]...)
	if flags&udpDgFrag != 0 {
		if cnt == 0 || idx >= cnt {
			return next
		}
		k := 0
		for k < len(f.frags) && !(f.frags[k].seq == seq && len(f.frags[k].parts) == cnt) {
			k++
		}
		if k == len(f.frags) {
			if len(f.frags) >= 8 {
				f.frags = append(f.frags[:0], f.frags[1:]...)
				k--
			}
			f.frags = append(f.frags, udpFrag{seq, make([][]byte, cnt)})
		}
		parts := f.frags[k].parts
		parts[idx] = d
		sum := 0
		for _, x := range parts {
			if x == nil {
				return next
			}
			sum += len(x)
		}
		f.frags = append(f.frags[:k], f.frags[k+1:]...)
		d = make([]byte, 0, sum)
		for _, x := range parts {
			d = append(d, x...)
		}
	}
	if !f.any || ahead > 0 {
		if !f.any || ahead >= 64 {
			f.bits = 1
		} else {
			f.bits = f.bits<<uint(ahead) | 1
		}
		f.last = seq
		f.any = true
	} else {
		f.bits |= 1 << uint(-ahead)
	}
	u.game(now, next-from)
	f.in.push(d)
	f.inBytes += len(d)
	for f.in.len() > 1 && f.inBytes > udpFlowBuf { // the oldest go: a game needs its newest state
		f.take()
	}
	if f.cond != nil {
		f.cond.Signal()
	}
	return next
}

// ============================================================================================ packets out

func (u *udpSess) p8(v int)       { u.out = append(u.out, byte(v)) }
func (u *udpSess) p16(v int)      { u.out = append(u.out, byte(v>>8), byte(v)) }
func (u *udpSess) p32(v uint32)   { u.out = binary.BigEndian.AppendUint32(u.out, v) }
func (u *udpSess) p64(v int64)    { u.out = binary.BigEndian.AppendUint64(u.out, uint64(v)) }
func (u *udpSess) start()         { u.out = u.out[:0] }
func (u *udpSess) at() int        { return udpHdr + len(u.out) }
func (u *udpSess) fill(n int)     { u.out = append(u.out, make([]byte, n)...) }
func (u *udpSess) spraying() bool { return u.hop > 0 && u.hop < 255 }

func (u *udpSess) putAck(now int64) int64 {
	u.ackDue = udpNever
	u.pending = 0
	if len(u.ranges) == 0 {
		return 0
	}
	hi := u.ranges[0].a
	n := udpMaxRanges
	if u.shortAcks {
		u.p8(ufAcks)
		if u.spraying() {
			n = 64
		}
	} else {
		u.p8(ufAck)
	}
	n = min(n, len(u.ranges))
	u.p32(uint32(hi))
	u.p16(int(min(65535, (now-u.largestAt)/100)))
	u.p8(n)
	for i, r := range u.ranges[:n] {
		if !u.shortAcks {
			u.p32(uint32(r.a))
			u.p32(uint32(r.b))
			continue
		}
		if i > 0 {
			u.out = binary.AppendUvarint(u.out, uint64(u.ranges[i-1].b-r.a))
		}
		u.out = binary.AppendUvarint(u.out, uint64(r.a-r.b))
	}
	return hi // the older ones were told many times already
}

func udpDgramLen(o *udpDout) int {
	n := 10 + len(o.d)
	if !o.f.known {
		n += len(o.f.host) + 3
	}
	if o.cnt > 0 {
		n += 2
	}
	return n
}

// poll: the next packet to send, or nil. Call again until nil, then sleep until nextTimeout.
func (u *udpSess) poll(now int64) []byte {
	if u.dead >= 0 {
		return nil
	}
	u.start()
	if u.closing >= 0 {
		u.p8(ufClose)
		u.p8(u.closing)
		r := u.seal(now, nil, false, 0)
		u.end(u.closing)
		return r
	}
	u.timers(now)
	if u.dead >= 0 {
		return nil
	}
	for !u.again.empty() && u.again.front().due <= now {
		a, _ := u.again.pop()
		u.dq.push(a.o)
	}
	ack, urgent := u.ackDue <= now, !u.ctrl.empty() || !u.dq.empty() || u.probes > 0 || u.ping
	work := !u.hotQ.empty() || !u.bulkQ.empty()
	may := work && u.pace <= now && u.inflight < u.cwnd(now)
	if !(ack || urgent || may) {
		if !work {
			u.appLimit = u.delivered + max(1, u.inflight)
		}
		return u.probeSize(now)
	}
	limit := u.mss - udpTag
	var items []udpItem
	upto := int64(0)
	if u.pending > 0 || ack {
		upto = u.putAck(now)
	}
	if u.knows && upto != 0 {
		u.p8(ufHop)
		u.p8(u.hop)
	}
	base := u.at()
	if u.ping {
		u.ping = false
		u.p8(ufPing)
	}
	for u.at()+13 <= limit && !u.ctrl.empty() {
		it, _ := u.ctrl.pop()
		if it.kind == uiMax {
			s := u.streams[it.id]
			if s == nil {
				continue
			}
			s.maxQueued = false
			u.grant(s)
			u.p8(ufMax)
			u.p32(it.id)
			u.p64(s.given)
		} else {
			if it.kind == uiReset {
				u.p8(ufReset)
			} else {
				u.p8(ufDclose)
			}
			u.p32(it.id)
		}
		items = append(items, it)
	}
	for !u.dq.empty() {
		o := u.dq.front()
		if u.at()+udpDgramLen(o) > limit {
			if u.at() <= udpHdr { // the packet size went down meanwhile: it can never fit
				u.dq.pop()
				continue
			}
			break
		}
		u.p8(ufDgram)
		u.p32(o.f.id)
		u.p16(o.seq)
		fl := 0
		if !o.f.known {
			fl |= udpDgAddr
		}
		if o.cnt > 0 {
			fl |= udpDgFrag
		}
		u.p8(fl)
		if !o.f.known {
			u.p8(len(o.f.host))
			u.out = append(u.out, o.f.host...)
			u.p16(o.f.port)
			items = append(items, udpItem{kind: uiAddr, id: o.f.id})
		}
		if o.cnt > 0 {
			u.p8(o.idx)
			u.p8(o.cnt)
		}
		u.p16(len(o.d))
		u.out = append(u.out, o.d...)
		u.dq.pop()
	}
	forced, data := u.probes > 0, false
	if (may || forced) && u.dq.empty() {
		for u.at()+40 <= limit && u.putStream(limit, &items) {
			data = true
		}
	}
	if forced {
		u.probes--
		if u.at() == base {
			u.p8(ufPing)
		}
	}
	el := u.at() > base
	if !el && upto != 0 {
		if u.acksAlone++; u.acksAlone >= 24 {
			// ACKs alone are never acknowledged: now and then ask for it, so old ranges can be forgotten
			u.acksAlone = 0
			u.p8(ufPing)
			el = true
		}
	}
	if len(u.out) == 0 {
		return nil
	}
	if len(items) > 0 {
		u.asks = true
	}
	r := u.seal(now, items, el, upto)
	if data {
		u.pace = max(u.pace, now-udpBurstUs) + int64(len(r))*1_000_000/u.rate(now)
	}
	return r
}

// putStream: one piece of one stream: repeats first, then new data. New and small streams go before downloads.
func (u *udpSess) putStream(limit int, items *[]udpItem) bool {
	for {
		first := !u.hotQ.empty()
		var s *udpStream
		ok := false
		if first {
			s, ok = u.hotQ.pop()
		} else {
			s, ok = u.bulkQ.pop()
		}
		if !ok {
			return false
		}
		s.queued = false
		if s.dead || !s.wants() {
			continue
		}
		room := int64(limit - u.at() - 15)
		var off, end int64
		if l, ok := s.lost.pop(); ok {
			off = max(l.a, s.base)
			if off >= l.b {
				u.queue(s)
				continue
			}
			end = min(l.b, off+room)
			if end < l.b {
				s.lost.pushFront(udpRange{end, l.b})
			}
		} else {
			off = s.next
			end = min(s.endOff(), s.peerMax, off+room)
			s.next = end
		}
		fin := s.fin && end == s.endOff() && s.next == end
		n := int(end - off)
		if fin {
			s.finSent = true
			u.p8(ufFin)
		} else {
			u.p8(ufData)
		}
		u.p32(s.id)
		u.p64(off)
		u.p16(n)
		k := len(u.out)
		u.out = u.out[:k+n] // room for every packet size was made at the start
		s.copyOut(int(off-s.base), u.out[k:])
		*items = append(*items, udpItem{uiData, fin, s.id, int32(n), off})
		s.hot += int64(n)
		// a stream that is still short stays in front until it is empty; downloads take turns
		if first && s.hot < udpHotBytes && s.wants() {
			s.queued = true
			u.hotQ.pushFront(s)
		} else {
			u.queue(s)
		}
		return true
	}
}

// probeSize tries the next larger packet size; it carries nothing, so a network that drops it costs nothing.
func (u *udpSess) probeSize(now int64) []byte {
	for u.step < len(udpSteps) && udpSteps[u.step] <= u.mss {
		u.step++
	}
	if u.stepOut || u.step >= len(udpSteps) || udpSteps[u.step] > u.cfg.maxPayload || now < u.stepAt {
		return nil
	}
	u.stepOut = true
	u.start()
	u.p8(ufPing)
	u.fill(udpSteps[u.step] - udpOverhead - 1) // ufPad = 0
	return u.seal(now, []udpItem{{kind: uiProbe, len: int32(udpSteps[u.step])}}, true, 0)
}

// way: nothing but one more way for the server to answer on.
func (u *udpSess) way(now int64) []byte {
	u.start()
	u.p8(ufWay)
	u.acksAlone++
	el := u.acksAlone >= 24 // now and then an answer, so what was sent can be forgotten
	if el {
		u.acksAlone = 0
		u.p8(ufPing)
	}
	return u.seal(now, nil, el, 0)
}

// probe asks for an answer of the same size on the same way.
func (u *udpSess) probe(now int64, size int) []byte {
	u.start()
	u.p8(ufProbe)
	u.p16(size)
	u.fill(size)
	return u.seal(now, nil, false, 0)
}

// noteLine: a line for the server's log.
func (u *udpSess) noteLine(now int64, text string) []byte {
	u.start()
	u.p8(ufNote)
	n := min(250, len(text))
	u.p8(n)
	u.out = append(u.out, text[:n]...)
	return u.seal(now, nil, false, 0)
}

// test: a small packet for a port that is not in use yet.
func (u *udpSess) test(now int64) []byte {
	u.start()
	if u.knows {
		u.p8(ufTest)
	} else {
		u.p8(ufPing)
	}
	return u.seal(now, []udpItem{{kind: uiTest}}, true, 0)
}

// sentTo: the way the last packet took.
func (u *udpSess) sentTo(way int) {
	if u.last != nil {
		u.last.way = way
	}
}

func (u *udpSess) seal(now int64, items []udpItem, eliciting bool, upto int64) []byte {
	num := u.pn
	u.pn++
	p := udpHeader(u.cid, num, len(u.out)+udpTag)
	p = u.tx.seal(p, uint64(num), u.out)
	udpMask(&u.maskKey, p)
	if u.inflight == 0 {
		u.firstAt, u.deliveredAt = now, now
	}
	if u.sentN == len(u.sent) {
		n := make([]udpSent, 2*len(u.sent))
		for i := 0; i < u.sentN; i++ {
			n[i] = *u.sentAt(i)
		}
		u.sent, u.sentHead = n, 0
	}
	st := int8(usQuiet)
	if eliciting {
		st = usFly
	}
	s := u.sentAt(u.sentN)
	u.sentN++
	*s = udpSent{time: now, size: len(p) + 28, state: st, appLimited: u.appLimit > u.delivered, delivered: u.delivered,
		deliveredAt: u.deliveredAt, firstAt: u.firstAt, ackUpto: upto, items: items}
	u.last = s
	if eliciting {
		u.inflight += int64(s.size)
		u.lastEl = now
		if u.silentSince == udpNever {
			u.silentSince = now
		}
	}
	if num >= udpPnMax {
		u.closing = 0
	}
	if u.sentN > 100_000 {
		u.end(0)
	}
	return p
}

// udpHeader: cid | pn, with room for the body.
func udpHeader(cid []byte, num int64, body int) []byte {
	p := make([]byte, udpHdr, udpHdr+body)
	copy(p, cid[:8])
	binary.BigEndian.PutUint32(p[8:], uint32(num))
	return p
}

func udpMaskKey(key []byte) (k [8]uint32) {
	for i := range k {
		k[i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	return k
}

// udpMask hides / shows the first 12 bytes of a packet with a pad that depends on its last 16 bytes: one ChaCha20 block, of which these
// are the counter and the nonce.
func udpMask(key *[8]uint32, p []byte) {
	t := p[len(p)-16:]
	var s [16]uint32
	s[0], s[1], s[2], s[3] = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
	copy(s[4:], key[:])
	for i := 0; i < 4; i++ {
		s[12+i] = binary.LittleEndian.Uint32(t[4*i:])
	}
	x := s
	q := func(a, b, c, d int) {
		x[a] += x[b]
		x[d] = bits.RotateLeft32(x[d]^x[a], 16)
		x[c] += x[d]
		x[b] = bits.RotateLeft32(x[b]^x[c], 12)
		x[a] += x[b]
		x[d] = bits.RotateLeft32(x[d]^x[a], 8)
		x[c] += x[d]
		x[b] = bits.RotateLeft32(x[b]^x[c], 7)
	}
	for i := 0; i < 10; i++ {
		q(0, 4, 8, 12)
		q(1, 5, 9, 13)
		q(2, 6, 10, 14)
		q(3, 7, 11, 15)
		q(0, 5, 10, 15)
		q(1, 6, 11, 12)
		q(2, 7, 8, 13)
		q(3, 4, 9, 14)
	}
	for i := 0; i < 3; i++ {
		binary.LittleEndian.PutUint32(p[4*i:], binary.LittleEndian.Uint32(p[4*i:])^(x[i]+s[i]))
	}
}

// ============================================================================================ time

func (u *udpSess) pto() int64 {
	return min(2_000_000, (u.srtt+max(5_000, 4*u.rttvar)+25_000)<<min(6, u.ptoCount))
}

// keepUs: with a new way for every packet each is forgotten sooner, also by the server's firewall (15 s).
func (u *udpSess) keepUs() int64 {
	if u.spraying() {
		return 10_000_000
	}
	return 20_000_000
}

// patience: on a link that takes seconds for an answer (a long queue at the antenna) none is missing yet.
func (u *udpSess) patience() int64 { return max(u.cfg.idleUs, min(8_000_000, 4*u.srtt)) }

func (u *udpSess) timers(now int64) {
	if u.lossAt <= now {
		u.detect(now)
	}
	if u.inflight > 0 && now >= u.lastEl+u.pto() {
		// everything under way may be gone (dead spot, new network): send the oldest data again
		u.ptoCount++
		all := u.ptoCount >= 2
		n := 0
		for i := 0; i < u.sentN; i++ {
			p := u.sentAt(i)
			if p.state != usFly {
				continue
			}
			u.lose(now, p, false)
			if n++; n >= 2 && !all {
				break
			}
		}
		u.probes = 2 // one for every way
		if all {
			u.probes = 4
		}
		u.lastEl = now
	}
	if u.silentSince != udpNever && now > u.silentSince+u.patience() {
		u.silentEnd = true
		u.end(0)
	}
	if u.heard && now > u.lastRx+1_000_000 {
		u.heard = false
		if u.inflight == 0 {
			u.ping = true
		}
	}
	// the address translation of a mobile network forgets a silent UDP port after ~30 s
	if now > u.lastEl+u.keepUs() {
		u.ping, u.kept = true, true
	}
}

func (u *udpSess) nextTimeout(now int64) int64 {
	t := min(u.lastEl+u.keepUs()+1, u.ackDue, u.lossAt)
	if u.heard {
		t = min(t, u.lastRx+1_000_001)
	}
	if u.inflight > 0 || u.probes > 0 {
		t = min(t, u.lastEl+u.pto())
	}
	if !u.again.empty() {
		t = min(t, u.again.front().due)
	}
	if (!u.hotQ.empty() || !u.bulkQ.empty()) && u.inflight < u.cwnd(now) {
		t = min(t, u.pace)
	}
	if !u.stepOut && u.step < len(udpSteps) && udpSteps[u.step] <= u.cfg.maxPayload {
		t = min(t, u.stepAt)
	}
	if u.silentSince != udpNever {
		t = min(t, u.silentSince+u.patience()+1)
	}
	return t
}

// silentFor: microseconds since the first packet after the last confirmed one; 0 = all is well.
func (u *udpSess) silentFor(now int64) int64 {
	if u.silentSince == udpNever {
		return 0
	}
	return now - u.silentSince
}

// ask: other ports are used from now on: ask again at once.
func (u *udpSess) ask() { u.ptoCount = 0; u.probes = max(u.probes, 2) }

func (u *udpSess) close(reason int) {
	if u.dead < 0 {
		u.closing = reason
	}
}

// moved: another network: nothing learned on the old path is true any more, but every stream goes on.
func (u *udpSess) moved(now int64) {
	for i := 0; i < u.sentN; i++ {
		if p := u.sentAt(i); p.state == usFly {
			u.lose(now, p, false)
		}
	}
	u.bw.clear()
	u.avg, u.fullBw, u.fullN, u.mode = 0, 0, 0, umStartup
	u.minRtt, u.minRttAt, u.roundRtt = 1_000_000, now, udpNever
	u.mss = min(udpBase, u.cfg.maxPayload)
	u.step, u.stepFail, u.stepOut, u.stepAt = 0, 0, false, now+1_000_000
	u.pace = 0
	u.silentSince = udpNever
	u.ask()
}
