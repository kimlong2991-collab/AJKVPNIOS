package ajkcore

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

// tcpFlow is one TCP connection of an app, ended here: AjakTun's TCP side (the same design as Android's libajaktun.so). The iPhone's
// kernel is the other end, one memory copy away. There is no real network in between, so there is no congestion control; what
// matters is never to lose a byte and never to hold up another connection.
//
// Locking: the goroutine that reads the device never waits for a connection. While another goroutine is busy with one (copying a download
// into packets), the reader leaves the segment in the inbox and goes on with the next packet, so a game's packets never
// wait behind a download. Whoever lets go of a connection takes what is in its inbox first (Unlock).
type tcpFlow struct {
	st     *netStack
	key    flowKey
	direct bool // Apple / chat on direct: not through the server

	mu     sync.Mutex
	rd, wr *sync.Cond

	inMu  sync.Mutex
	inbox []tcpSegment
	inN   atomic.Int32

	touched bool // only the reader

	// all below: guarded by mu
	phase int
	// app -> server
	rcvNxt   uint32
	rx       ring
	adv      uint32 // right edge of the window the kernel knows
	ooo      []tcpPart
	finAt    uint32
	hasFin   bool
	rxFin    bool
	ackDue   bool
	ackBytes int
	// server -> app
	una, nxt uint32
	tx       ring // from una on
	wnd      int
	finQ     bool
	finSent  bool
	finAcked bool
	dup      int
	recover  uint32
	inRec    bool
	have     []seqRange // what the kernel has behind the first hole (SACK), in order
	rex      uint32     // sent again up to here in this recovery
	rto      int64
	timerAt  int64 // 0 = nothing to wait for
	heard    int64
	wrNeed   int // a writer waits for this much room
	// options
	mss   int
	shift int // the app's window scale, -1 = not used
	sack  bool
	// life
	tunnel tcpTunnel
	via    upstream // the server it goes through (nil = not asked yet)
	served bool     // its goroutines run
	used   int64    // last packet or data
	upEnd  int64    // when the app hung up (0 = not yet)
	downAt int64    // when something came from the server
}

type tcpSegment struct {
	flags    int
	seq, ack uint32
	wnd      int
	opts     []byte
	data     []byte
}

type tcpPart struct {
	seq  uint32
	data []byte
}

type seqRange struct{ a, z uint32 }

const (
	flowSyn = iota
	flowOpen
	flowDead
)

const (
	tunMTU    = 1420
	flowRxMax = 64 << 10  // upload of one connection: several at once must not fill the queue of the interface, where a game's packets wait too
	flowTxMax = 256 << 10 // download of one connection
	flowSmall = 32 << 10  // ... of each one while all together are above the budget
	// The extension has ~50 MB in all, the Go core included. Only what is really queued costs memory.
	flowBudget  = 8 << 20
	flowChunk   = 32 << 10 // most that is copied while the connection is held
	flowShift   = 3        // our window scale
	flowRTO     = 120
	flowRTOMax  = 5000
	flowGoneMs  = 90_000 // the kernel answers in microseconds: silent for this long while something waits = the app's side is gone
	flowIdleMs  = 2 * 3600 * 1000
	flowHalfMs  = 120_000 // the server has sent everything, the app's side stays open and quiet
	flowQuietMs = 2000    // empty buffers of a quiet connection are given back
)

var flowHungMs int64 = 30_000 // the app has hung up and nothing comes any more

// monoMs is a clock that is never set back.
func monoMs() int64 { return time.Since(startMono).Milliseconds() + 1 }

func before(a, b uint32) bool { return int32(a-b) < 0 }

func newTCPFlow(st *netStack, key flowKey, seq uint32, wnd int, opts []byte) *tcpFlow {
	now := monoMs()
	iss := randU32()
	f := &tcpFlow{st: st, key: key, rcvNxt: seq + 1, adv: seq + 1, una: iss, nxt: iss + 1, rex: iss, wnd: wnd, rto: flowRTO,
		heard: now, used: now, downAt: now, mss: 536, shift: -1}
	f.rx.used, f.tx.used = &st.held, &st.held
	f.rd, f.wr = sync.NewCond(f), sync.NewCond(f)
	eachOpt(opts, func(kind byte, d []byte) {
		switch {
		case kind == 2 && len(d) == 2:
			f.mss = u16(d, 0)
		case kind == 3 && len(d) == 1:
			f.shift = min(int(d[0]), 14)
		case kind == 4:
			f.sack = true
		}
	})
	f.mss = max(88, min(f.mss, tunMTU-40))
	return f
}

func eachOpt(o []byte, f func(kind byte, data []byte)) {
	for i := 0; i < len(o) && o[i] != 0; {
		if o[i] == 1 {
			i++
			continue
		}
		if i+1 >= len(o) || o[i+1] < 2 || i+int(o[i+1]) > len(o) {
			return
		}
		f(o[i], o[i+2:i+int(o[i+1])])
		i += int(o[i+1])
	}
}

// ------------------------------------------------------------------ the lock

func (f *tcpFlow) Lock() { f.mu.Lock() }

// Unlock takes what the reader has left meanwhile, sends the ACK that is due and lets go. The reader puts a segment into the inbox before
// it tries the lock once more, so either it gets the lock or this loop sees the segment: none is left behind.
func (f *tcpFlow) Unlock() {
	for {
		f.settleLocked()
		f.mu.Unlock()
		if f.inN.Load() == 0 || !f.mu.TryLock() {
			return
		}
	}
}

func (f *tcpFlow) settleLocked() {
	for f.inN.Load() > 0 {
		f.inMu.Lock()
		v := f.inbox
		f.inbox = nil
		f.inN.Store(0)
		f.inMu.Unlock()
		for i := range v {
			f.segment(&v[i])
		}
	}
	if f.ackDue && f.phase == flowOpen {
		f.ack()
	}
}

// ------------------------------------------------------------------ the reader's goroutine

// deliver: a segment from the app. Never waits.
func (f *tcpFlow) deliver(s *tcpSegment) {
	if f.inN.Load() == 0 && f.mu.TryLock() {
		if f.inN.Load() == 0 {
			f.segment(s) // the ACK waits for the end of the batch (settle)
			f.mu.Unlock()
			return
		}
		f.mu.Unlock()
	}
	c := *s
	c.opts, c.data = append([]byte(nil), s.opts...), append([]byte(nil), s.data...) // the reader's buffer is used again
	f.inMu.Lock()
	f.inbox = append(f.inbox, c)
	f.inN.Add(1)
	f.inMu.Unlock()
	f.settle()
}

// settle: the end of a batch, one ACK for everything that came. Busy = its holder does it.
func (f *tcpFlow) settle() {
	if f.mu.TryLock() {
		f.Unlock()
	}
}

func (f *tcpFlow) answerSyn() {
	f.mu.Lock()
	if f.phase == flowSyn {
		f.synAck()
	}
	f.Unlock()
}

// sameSyn: our answer got lost and the app asks again; not a new connection from the same port.
func (f *tcpFlow) sameSyn(seq uint32) bool {
	if !f.mu.TryLock() {
		return false
	}
	same := f.phase == flowSyn && seq+1 == f.rcvNxt
	f.mu.Unlock()
	return same
}

func (f *tcpFlow) segment(s *tcpSegment) {
	if f.phase == flowDead {
		return
	}
	now := monoMs()
	f.heard, f.used = now, now
	if s.flags&tcpRST != 0 {
		// only one that fits our window: never a stray one of an earlier connection
		if !before(s.seq, f.rcvNxt) && !before(f.rcvNxt+flowRxMax, s.seq) {
			f.die()
		}
		return
	}
	if s.flags&tcpSYN != 0 {
		if f.phase == flowSyn {
			f.synAck()
		}
		return
	}
	if s.flags&tcpACK == 0 {
		return
	}
	if f.phase == flowSyn {
		if s.ack != f.nxt {
			return
		}
		f.phase, f.una, f.rto, f.timerAt = flowOpen, s.ack, flowRTO, 0
		f.wnd = s.wnd << max(f.shift, 0)
		if !f.served {
			f.served = true
			go f.serve()
		}
	} else {
		f.acked(s)
		if f.phase == flowDead {
			return
		}
	}
	if len(s.data) > 0 || s.flags&tcpFIN != 0 {
		f.received(s.seq, s.data, s.flags&tcpFIN != 0)
	} else if before(s.seq, f.rcvNxt) {
		// keepalive, or "is your window still closed?": without an answer the app's side waits or gives up
		f.ackDue = true
	}
}

func (f *tcpFlow) acked(s *tcpSegment) {
	n, flight := int(s.ack-f.una), int(f.nxt-f.una)
	w := s.wnd << max(f.shift, 0)
	if n > flight {
		return // older than what we know, or for bytes never sent
	}
	if n > 0 {
		fin := f.finSent && s.ack == f.nxt
		if fin {
			f.tx.consume(n - 1)
			f.finAcked = true
		} else {
			f.tx.consume(n)
		}
		f.una, f.dup, f.rto, f.timerAt = s.ack, 0, flowRTO, 0
		if f.wrNeed > 0 && f.txFree() >= f.wrNeed {
			f.wrNeed = 0
			f.wr.Signal()
		}
		for len(f.have) > 0 && !before(s.ack, f.have[0].a) {
			f.have = f.have[1:]
		}
		if f.inRec && before(s.ack, f.recover) {
			if len(f.have) == 0 {
				f.again() // the next hole
			}
		} else {
			f.inRec = false
		}
	}
	told := f.sack && len(s.opts) > 0 && f.learn(s.opts)
	if n == 0 && len(s.data) == 0 && s.flags&tcpFIN == 0 && flight > 0 && (told || w == f.wnd) {
		f.dup++
	}
	if f.dup >= 3 && !f.inRec {
		f.inRec, f.recover, f.rex = true, f.nxt, f.una
		if len(f.have) == 0 {
			f.again()
		}
	}
	if f.inRec && len(f.have) > 0 {
		f.holes()
	}
	if w > f.wnd && flight == n {
		f.rto, f.timerAt = flowRTO, 0 // it was closed: from now on a lost packet must not wait for the slow window probes
	}
	f.wnd = w
	f.push()
	if f.finAcked && f.rxFin { // both sides have said goodbye
		if f.ackDue {
			f.ack()
		}
		f.die()
	}
}

// learn: the SACK blocks of an ACK. true when there was one.
func (f *tcpFlow) learn(o []byte) (any bool) {
	eachOpt(o, func(kind byte, d []byte) {
		if kind != 5 {
			return
		}
		for ; len(d) >= 8; d = d[8:] {
			a, z := u32(d, 0), u32(d, 4)
			if !before(f.una, a) || !before(a, z) || before(f.nxt, z) {
				continue // already covered by the ACK, or nonsense
			}
			any = true
			var keep []seqRange
			at := 0
			for _, r := range f.have {
				if before(r.z, a) || before(z, r.a) {
					keep = append(keep, r)
					if before(r.a, a) {
						at = len(keep)
					}
					continue
				}
				if before(r.a, a) {
					a = r.a
				}
				if before(z, r.z) {
					z = r.z
				}
			}
			if len(keep) < 64 {
				keep = append(keep, seqRange{})
				copy(keep[at+1:], keep[at:])
				keep[at] = seqRange{a, z}
			}
			f.have = keep
		}
	})
	return any
}

// holes sends what is missing between the ranges the kernel has, each part once per recovery.
func (f *tcpFlow) holes() {
	at := f.rex
	if before(at, f.una) {
		at = f.una
	}
	left := 16
	for _, r := range f.have {
		for before(at, r.a) && left > 0 {
			off := int(at - f.una)
			n := min(int(r.a-at), f.mss, max(0, f.tx.n-off))
			if n == 0 {
				return
			}
			f.emit(tcpACK, at, off, n, nil)
			at += uint32(n)
			left--
		}
		if left == 0 {
			break
		}
		if before(at, r.z) {
			at = r.z
		}
	}
	f.rex = at
}

func (f *tcpFlow) rxFree() int { return f.room(&f.rx, flowRxMax) }
func (f *tcpFlow) txFree() int { return f.room(&f.tx, flowTxMax) }

// room: all connections together share the budget; above it each one still has a small buffer.
func (f *tcpFlow) room(r *ring, most int) int {
	if f.st.held.Load() > flowBudget {
		most = min(most, max(flowSmall, len(r.b)))
	}
	return max(0, most-r.n)
}

func (f *tcpFlow) received(seq uint32, d []byte, fin bool) {
	if fin {
		f.finAt, f.hasFin = seq+uint32(len(d)), true
	}
	end := seq + uint32(len(d))
	if before(seq, f.rcvNxt) {
		d = d[min(int(f.rcvNxt-seq), len(d)):]
		seq = f.rcvNxt
	}
	if seq == f.rcvNxt {
		if n := min(len(d), flowRxMax-f.rx.n); n > 0 {
			f.rx.push(d[:n])
			f.rcvNxt += uint32(n)
			f.ackBytes += n
			f.fillHoles()
			f.rd.Signal()
		}
	} else if len(d) > 0 && !before(f.adv, end) {
		// a packet was lost (the device's queue was full): kept, and the kernel is told at once what is missing
		i := 0
		for i < len(f.ooo) && before(f.ooo[i].seq, seq) {
			i++
		}
		if i == len(f.ooo) || f.ooo[i].seq != seq {
			f.ooo = append(f.ooo, tcpPart{})
			copy(f.ooo[i+1:], f.ooo[i:])
			f.ooo[i] = tcpPart{seq, append([]byte(nil), d...)}
		}
		f.ack()
		return
	}
	f.endReached()
	f.ackDue = true
	// a long upload: the kernel must not run out of window while the batch is read
	if f.ackBytes >= flowRxMax/4 {
		f.ack()
	}
	if f.finAcked && f.rxFin {
		f.ack()
		f.die()
	}
}

// endReached: everything up to the app's FIN is here.
func (f *tcpFlow) endReached() {
	if f.hasFin && f.finAt == f.rcvNxt && !f.rxFin {
		f.rcvNxt++
		f.rxFin, f.ackDue, f.upEnd = true, true, monoMs()
		f.rd.Signal()
	}
}

func (f *tcpFlow) fillHoles() {
	for len(f.ooo) > 0 && !before(f.rcvNxt, f.ooo[0].seq) {
		p := f.ooo[0]
		old := int(f.rcvNxt - p.seq)
		if old < len(p.data) {
			n := min(len(p.data)-old, flowRxMax-f.rx.n)
			f.rx.push(p.data[old : old+n])
			f.rcvNxt += uint32(n)
			if n < len(p.data)-old {
				return // the rest when there is room
			}
		}
		f.ooo = f.ooo[1:]
	}
	if len(f.ooo) == 0 {
		f.ooo = nil
	}
}

// ------------------------------------------------------------------ packets to the app

func (f *tcpFlow) window() int {
	sh := 0
	if f.shift >= 0 {
		sh = flowShift
	}
	// never take back what was promised
	w := min(max(f.rxFree(), int(int32(f.adv-f.rcvNxt))), 0xffff<<sh) >> sh
	f.adv = f.rcvNxt + uint32(w<<sh)
	return w
}

var pktPool = sync.Pool{New: func() any { b := make([]byte, tunHead+tunMTU); return &b }}

// emit: one segment, n bytes from off in the send queue (= sequence number seq).
func (f *tcpFlow) emit(flags int, seq uint32, off, n int, opts []byte) {
	wnd := 0xffff
	if flags&tcpSYN == 0 {
		wnd = f.window()
	}
	hl := 20 + len(opts)
	v := pktPool.Get().(*[]byte)
	b := (*v)[tunHead : tunHead+20+hl+n]
	put16(b, 20, f.key.dport)
	put16(b, 22, f.key.sport)
	put32(b, 24, seq)
	put32(b, 28, f.rcvNxt)
	b[32], b[33] = byte(hl/4)<<4, byte(flags)
	put16(b, 34, wnd)
	put32(b, 36, 0)
	copy(b[40:], opts)
	x, y := f.tx.get(off, n)
	copy(b[20+hl+copy(b[20+hl:], x):], y)
	ipHeader(b, len(b), f.st.nextID(), protoTCP, f.key.dip, f.key.sip)
	put16(b, 36, transportChecksum(b, protoTCP, f.key.dip, f.key.sip, hl+n))
	f.st.out((*v)[:tunHead+len(b)])
	pktPool.Put(v)
	f.ackDue, f.ackBytes = false, 0
}

func (f *tcpFlow) synAck() {
	o := append(make([]byte, 0, 12), 2, 4, byte((tunMTU-40)>>8), byte((tunMTU-40)&255))
	if f.sack {
		o = append(o, 1, 1, 4, 2)
	}
	if f.shift >= 0 {
		o = append(o, 1, 3, 3, flowShift)
	}
	f.adv = f.rcvNxt + 0xffff
	f.emit(tcpSYN|tcpACK, f.una, 0, 0, o)
	f.arm()
}

func (f *tcpFlow) ack() {
	if len(f.ooo) == 0 || !f.sack {
		f.emit(tcpACK, f.nxt, 0, 0, nil)
		return
	}
	// what lies behind the hole (at most 3 ranges), so that only the missing part is sent again
	var r []seqRange
	for _, p := range f.ooo {
		end := p.seq + uint32(len(p.data))
		if l := len(r); l > 0 && !before(r[l-1].z, p.seq) {
			if before(r[l-1].z, end) {
				r[l-1].z = end
			}
		} else {
			r = append(r, seqRange{p.seq, end})
		}
	}
	r = r[:min(3, len(r))]
	o := append(make([]byte, 0, 28), 1, 1, 5, byte(2+8*len(r)))
	for _, x := range r {
		o = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(o, x.a), x.z)
	}
	f.emit(tcpACK, f.nxt, 0, 0, o)
}

// push sends what the app's window has room for.
func (f *tcpFlow) push() {
	if f.phase != flowOpen {
		return
	}
	for !f.finSent {
		flight := int(f.nxt - f.una)
		left := f.tx.n - flight
		if left == 0 {
			if f.finQ {
				f.emit(tcpFIN|tcpACK, f.nxt, 0, 0, nil)
				f.nxt++
				f.finSent = true
			}
			break
		}
		n := min(left, f.mss, f.wnd-flight)
		if n <= 0 || n < f.mss && n < left && flight > 0 {
			break // full, or not worth a tiny packet: the app's next ACK goes on
		}
		fl := tcpACK
		if n == left {
			fl |= tcpPSH
		}
		f.emit(fl, f.nxt, flight, n, nil)
		f.nxt += uint32(n)
	}
	f.arm()
}

// again: the oldest segment without an answer once more; nothing under way = asks for the window.
func (f *tcpFlow) again() {
	flight := int(f.nxt - f.una)
	data := flight
	if f.finSent && flight > 0 {
		data--
	}
	if data > 0 {
		f.emit(tcpACK|tcpPSH, f.una, 0, min(data, f.mss), nil)
	} else if flight > 0 {
		f.emit(tcpFIN|tcpACK, f.una, 0, 0, nil)
	} else {
		f.emit(tcpACK, f.una-1, 0, 0, nil)
	}
}

func (f *tcpFlow) arm() {
	if f.phase != flowSyn && f.nxt == f.una && f.tx.n == 0 {
		f.timerAt = 0
	} else if f.timerAt == 0 {
		f.timerAt = monoMs() + f.rto
		f.st.timer(f.timerAt)
	}
}

// tick: a lost packet, a closed window. Returns when to look again (0 = never).
func (f *tcpFlow) tick(now int64) int64 {
	if !f.mu.TryLock() {
		return now + 20
	}
	defer f.Unlock()
	if f.timerAt == 0 || f.phase == flowDead {
		return 0
	}
	if now < f.timerAt {
		return f.timerAt
	}
	if now-f.heard > flowGoneMs || f.phase == flowSyn && f.rto > 2000 {
		f.resetLocked()
		return 0
	}
	if f.phase == flowSyn {
		f.synAck()
	} else {
		f.again()
		f.rex = f.una // what was sent again got lost too
		if f.nxt != f.una {
			// perhaps everything under way is lost: each answer brings the next piece at once, not one piece per timeout
			f.inRec, f.recover = true, f.nxt
		}
	}
	f.rto = min(f.rto*2, flowRTOMax)
	f.timerAt = now + f.rto
	return f.timerAt
}

// ------------------------------------------------------------------ the end

func (f *tcpFlow) die() {
	if f.phase == flowDead {
		return
	}
	f.phase, f.timerAt = flowDead, 0
	if !f.rxFin || !f.finAcked {
		f.rx.clear() // broken off: nobody may take it for complete
	}
	f.tx.clear()
	f.ooo, f.have, f.ackDue = nil, nil, false
	f.rd.Broadcast()
	f.wr.Broadcast()
	f.st.remove(f.key, f)
	if t := f.tunnel; t != nil && !(f.rxFin && f.finAcked) { // both sides finished: serve closes it when all is delivered
		f.tunnel = nil
		go t.close()
	}
}

func (f *tcpFlow) resetLocked() {
	if f.phase != flowDead {
		f.emit(tcpRST|tcpACK, f.nxt, 0, 0, nil)
		f.die()
	}
}

// fail: the tunnel broke, the network changed: the app sees a broken connection and connects again at once.
func (f *tcpFlow) fail() {
	f.Lock()
	f.resetLocked()
	f.Unlock()
}

// abandon ends it without a word to the app.
func (f *tcpFlow) abandon() {
	f.Lock()
	f.die()
	f.Unlock()
}

// check, every 2 s: connections nobody uses any more, buffers nobody needs.
func (f *tcpFlow) check(now int64) {
	if !f.mu.TryLock() {
		return
	}
	defer f.Unlock()
	if f.phase == flowDead {
		return
	}
	// The app has hung up. V2RAY has no way to tell the server, and a dead path never answers: such connections stayed for good.
	hung := f.upEnd != 0 && f.rx.n == 0 && !f.finQ && now-max(f.upEnd, f.downAt) > flowHungMs
	half := f.finSent && f.finAcked && now-f.used > flowHalfMs
	if hung || half || now-f.used > flowIdleMs {
		f.resetLocked()
		return
	}
	if now-f.used > flowQuietMs {
		if f.rx.n == 0 && len(f.rx.b) > 0 {
			f.rx.clear()
		}
		if f.tx.n == 0 && len(f.tx.b) > 0 {
			f.tx.clear()
		}
	}
}

// ------------------------------------------------------------------ between the app and the server

// read waits for data of the app. nil = the app has finished, ok false = the connection is gone.
func (f *tcpFlow) read(most int) (d []byte, ok bool) {
	f.Lock()
	defer f.Unlock()
	for {
		f.settleLocked()
		if f.rx.n > 0 {
			break
		}
		if f.rxFin {
			return nil, true
		}
		if f.phase == flowDead {
			return nil, false
		}
		f.rd.Wait()
	}
	n := min(f.rx.n, most)
	d = make([]byte, n) // a tunnel may keep it
	x, y := f.rx.get(0, n)
	copy(d[copy(d, x):], y)
	f.rx.consume(n)
	if len(f.ooo) > 0 {
		f.fillHoles()
		f.endReached()
	}
	// the window was nearly closed and is open again: the kernel waits for this
	if f.phase == flowOpen && !f.rxFin && int(int32(f.adv-f.rcvNxt)) < flowRxMax/4 && f.rxFree() >= min(flowRxMax/2, flowSmall) {
		f.ackDue = true
	}
	return d, true
}

// write queues data for the app and sends it; waits while the app does not read. false = the connection is gone.
func (f *tcpFlow) write(d []byte) bool {
	for len(d) > 0 {
		f.Lock()
		n := min(len(d), flowChunk)
		for {
			f.settleLocked()
			if f.phase == flowDead || f.finQ {
				f.Unlock()
				return false
			}
			if free := f.txFree(); free >= n || free >= flowSmall/2 {
				n = min(n, free)
				break
			}
			f.wrNeed = min(n, flowSmall/2)
			f.wr.Wait()
		}
		f.tx.push(d[:n])
		d = d[n:]
		f.downAt = monoMs()
		f.used = f.downAt
		f.push()
		f.Unlock()
	}
	return true
}

// finish: the server has sent everything.
func (f *tcpFlow) finish() {
	f.Lock()
	if f.phase != flowDead && !f.finQ {
		f.finQ = true
		f.push()
	}
	f.Unlock()
}

// serve carries the connection: open the tunnel, both directions, the end.
func (f *tcpFlow) serve() {
	host := ipString(f.key.dip)
	var t tcpTunnel
	var err error
	if f.direct {
		t, err = dialDirectTCP(host, f.key.dport) // Apple on direct: straight from the extension, not through the server
	} else {
		up := f.st.upNow()
		f.Lock()
		f.via = up
		f.Unlock()
		t, err = up.openTCP(host, f.key.dport)
	}
	if err != nil {
		f.fail()
		return
	}
	f.Lock()
	gone := f.phase == flowDead
	if !gone {
		f.tunnel = t
	}
	f.Unlock()
	if gone {
		t.close()
		return
	}
	go f.upload(t)
	for {
		d, err := t.read()
		if err != nil {
			f.fail()
			break
		}
		if d == nil {
			f.finish()
			return // upload ends it: the app may still be sending
		}
		f.st.addDown(len(d))
		if f.direct {
			f.st.directDown.Add(int64(len(d)))
		}
		if !f.write(d) {
			break
		}
	}
	t.close()
}

func (f *tcpFlow) upload(t tcpTunnel) {
	for {
		d, ok := f.read(16 << 10) // one TLS record
		if !ok {
			t.close()
			return
		}
		if d == nil { // the app has sent everything
			if t.shutdownOutput() != nil {
				f.fail()
			}
			break
		}
		if t.write(d) != nil {
			f.fail()
			t.close()
			return
		}
		f.st.addUp(len(d))
		if f.direct {
			f.st.directUp.Add(int64(len(d)))
		}
	}
	// now the download decides; when it is through as well, the tunnel is closed
	f.Lock()
	for f.phase != flowDead {
		f.rd.Wait()
	}
	f.rx.clear()
	f.Unlock()
	t.close()
}
