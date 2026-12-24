package ajkcore

import (
	"time"
)

// tcpFlow is one TCP connection between an app (through the TUN) and a remote host (through a tunnel). This object
// plays the role of the remote host towards the app: it answers the handshake, ACKs the app's data and feeds it
// upstream, and turns downstream bytes into TCP segments. All state is guarded by m.mu.
type tcpFlow struct {
	st                                                       *netStack
	key                                                      flowKey
	cIP, sIP                                                 uint32
	cPort                                                    int
	sPort                                                    int
	m                                                        monitor
	established, closed, finSent, finAcked, peerFin, downEOF bool
	iss, sndUna, rcvNxt                                      uint32
	peerWnd, mss                                             int
	peerShift, ourShift                                      uint // window scale (RFC 7323): 0 when the app does not use it
	sentOff                                                  int
	out                                                      []byte // unacknowledged + unsent bytes; out[0] is sndUna
	dupAcks, retries                                         int
	rto                                                      int64
	created, lastActivity, lastProgress                      int64
	upPending                                                int
	lastAdvWnd                                               int
	tunnel                                                   tcpTunnel
	upQ                                                      [][]byte // nil entry = EOF (half close)
	upEOF, upPoison                                          bool
}

// Speed: with the old 64 KB limits (no TCP window scaling, 64 KB buffer) at most 64 KB were on their way to the app
// at any time, and every round trip through iOS' packet path (tens of ms) capped one download near 1.5-3 MB/s.
// Now windows are scaled (RFC 7323) and a busy download buffers up to 1 MB, inside a shared budget so the
// extension's ~50 MB is never at risk with many connections.
const (
	flowOurMss      = 1380             // tunnel MTU 1420 - 40
	flowCapMin      = 64 * 1024        // every flow may always buffer this much
	flowCapMax      = 1024 * 1024      // a busy download may grow to this ...
	flowBudget      = 12 * 1024 * 1024 // ... while all flows together hold less than this
	flowMaxWnd      = 65535            // largest unscaled window
	flowSendWnd     = 4 * 1024 * 1024  // most bytes in flight to the app (its own window decides below that)
	flowRecvWnd     = 256 * 1024       // window offered to the app for uploads (scaled)
	flowOurShift    = 6                // our window scale: 65535 << 6 = 4 MB
	flowIdleMs      = 15 * 60 * 1000
	flowHandshakeMs = 20000
)

// capOK: may this flow buffer more downstream bytes now?
func (f *tcpFlow) capOK() bool {
	n := len(f.out)
	return n < flowCapMin || (n < flowCapMax && f.st.downBuf.Load() < flowBudget)
}

func newTCPFlow(st *netStack, key flowKey) *tcpFlow {
	t := nowMs()
	return &tcpFlow{st: st, key: key, cIP: key.sip, cPort: key.sport, sIP: key.dip, sPort: key.dport,
		mss: flowOurMss, rto: 1000, created: t, lastActivity: t, lastProgress: t, lastAdvWnd: flowMaxWnd}
}

// ------------------------------------------------------------------ handshake

func (f *tcpFlow) onSyn(seq uint32, peerMss int, wscale int) {
	f.m.mu.Lock()
	if wscale >= 0 { // the app scales its window: so do we (scaling is on only when both SYNs carry it)
		f.peerShift, f.ourShift = uint(wscale), flowOurShift
	} else {
		f.peerShift, f.ourShift = 0, 0
	}
	f.rcvNxt = seq + 1
	f.iss = randU32()
	if f.iss == 0 {
		f.iss = 1
	}
	f.sndUna = f.iss + 1
	f.mss = flowOurMss
	if peerMss <= 0 {
		peerMss = 536
	}
	if peerMss < f.mss {
		f.mss = peerMss
	}
	f.sendSynAck()
	f.m.mu.Unlock()
	go f.connectAndRead(ipString(f.sIP))
}

func (f *tcpFlow) sendSynAck() { f.send(tcpSYN|tcpACK, f.iss, nil, true) }

// trim drops acknowledged bytes from the download buffer (and from the shared budget).
func (f *tcpFlow) trim(n int) {
	if n <= 0 {
		return
	}
	f.out = f.out[n:]
	if len(f.out) == 0 {
		f.out = nil
	}
	f.st.downBuf.Add(int64(-n))
}

// ------------------------------------------------------------------ upstream side

func (f *tcpFlow) connectAndRead(host string) {
	var t tcpTunnel
	var err error
	if f.st.direct.has(f.sIP) {
		t, err = dialDirectTCP(host, f.sPort) // Apple on direct: straight from the extension, not through the server
	} else {
		t, err = f.st.up.openTCP(host, f.sPort)
	}
	if err != nil {
		f.fail()
		return
	}
	f.m.mu.Lock()
	if f.closed {
		f.m.mu.Unlock()
		t.close()
		return
	}
	f.tunnel = t
	f.m.mu.Unlock()
	go f.writerLoop(t)
	for {
		d, err := t.read()
		if err != nil {
			f.fail()
			return
		}
		if d == nil {
			f.m.mu.Lock()
			f.downEOF = true
			f.pump()
			f.m.mu.Unlock()
			return
		}
		f.st.addDown(len(d))
		if !f.onDown(d) {
			return
		}
	}
}

func (f *tcpFlow) writerLoop(t tcpTunnel) {
	for {
		f.m.mu.Lock()
		f.m.waitLocked(func() bool { return len(f.upQ) > 0 || f.upPoison }, time.Time{})
		if f.upPoison {
			f.m.mu.Unlock()
			return
		}
		d := f.upQ[0]
		f.upQ[0] = nil
		f.upQ = f.upQ[1:]
		f.m.mu.Unlock()
		if d == nil { // EOF from the app
			if t.shutdownOutput() != nil {
				f.fail()
			}
			return
		}
		if err := t.write(d); err != nil {
			f.fail()
			return
		}
		f.st.addUp(len(d))
		f.m.mu.Lock()
		f.upPending -= len(d)
		if !f.closed && f.advWnd()-f.lastAdvWnd >= 16384 {
			f.sendAck()
		}
		f.m.mu.Unlock()
	}
}

// onDown queues downstream bytes; waits (back-pressure) while the buffer is full. false if closed.
func (f *tcpFlow) onDown(d []byte) bool {
	off := 0
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	for off < len(d) {
		// back-pressure; the shared budget is freed by other flows too, so look again every 20 ms
		for !f.closed && !f.capOK() {
			f.m.waitLocked(func() bool { return f.closed || f.capOK() }, time.Now().Add(20*time.Millisecond))
		}
		if f.closed {
			return false
		}
		lim := flowCapMax
		if f.st.downBuf.Load() >= flowBudget {
			lim = flowCapMin
		}
		n := lim - len(f.out)
		if n <= 0 {
			n = 1
		}
		if n > len(d)-off {
			n = len(d) - off
		}
		f.out = append(f.out, d[off:off+n]...)
		f.st.downBuf.Add(int64(n))
		off += n
		f.pump()
	}
	return true
}

// ------------------------------------------------------------------ segments from the app

func (f *tcpFlow) onSegment(flags int, seq, ack uint32, wnd int, payload []byte) {
	f.m.mu.Lock()
	f.segment(flags, seq, ack, wnd, payload)
	f.m.broadcastLocked()
	f.m.mu.Unlock()
}

func (f *tcpFlow) segment(flags int, seq, ack uint32, wnd int, p []byte) {
	if f.closed {
		return
	}
	now := nowMs()
	f.lastActivity = now
	if flags&tcpRST != 0 {
		f.closeLocked()
		return
	}
	if flags&tcpSYN != 0 {
		if !f.established {
			f.sendSynAck()
		}
		return
	}
	if flags&tcpACK == 0 {
		return
	}
	if !f.established {
		if ack != f.iss+1 {
			return
		}
		f.established = true
		f.peerWnd = wnd << f.peerShift
		f.lastProgress = now
	}
	f.processAck(ack, wnd<<f.peerShift, now)

	needAck := false
	if len(p) > 0 && !f.peerFin {
		diff := int(int32(seq - f.rcvNxt))
		if diff == 0 {
			f.accept(p)
		} else if diff < 0 && diff+len(p) > 0 {
			f.accept(p[-diff:])
		}
		needAck = true // also covers duplicates / out of order -> dup ACK
	} else if len(p) > 0 {
		needAck = true
	}
	if flags&tcpFIN != 0 {
		if !f.peerFin && seq+uint32(len(p)) == f.rcvNxt {
			f.peerFin = true
			f.rcvNxt++
			f.upQ = append(f.upQ, nil)
		}
		needAck = true
	}
	if needAck && !f.closed {
		f.sendAck()
	}
	if f.finAcked && f.peerFin {
		f.closeLocked()
	}
}

func (f *tcpFlow) accept(p []byte) {
	f.rcvNxt += uint32(len(p))
	f.upPending += len(p)
	f.upQ = append(f.upQ, append([]byte(nil), p...))
}

func (f *tcpFlow) processAck(ack uint32, wnd int, now int64) {
	f.peerWnd = wnd
	fin := 0
	if f.finSent {
		fin = 1
	}
	outstanding := f.sentOff + fin
	adv := int(int32(ack - f.sndUna))
	if adv > 0 && adv <= outstanding {
		dataAcked := adv
		if dataAcked > f.sentOff {
			dataAcked = f.sentOff
		}
		f.trim(dataAcked)
		f.sentOff -= dataAcked
		f.sndUna += uint32(adv)
		if f.finSent && adv > dataAcked {
			f.finAcked = true
		}
		f.dupAcks, f.retries, f.rto = 0, 0, 1000
		f.lastProgress = now
	} else if adv == 0 && outstanding > 0 {
		f.dupAcks++
		if f.dupAcks == 3 {
			f.retransmit()
		}
	}
	f.pump()
}

// ------------------------------------------------------------------ sending to the app

func (f *tcpFlow) pump() {
	if !f.established || f.closed {
		return
	}
	for {
		fin := 0
		if f.finSent {
			fin = 1
		}
		inflight := f.sentOff + fin
		w := f.peerWnd
		if w > flowSendWnd {
			w = flowSendWnd
		}
		wndLeft := w - inflight
		avail := len(f.out) - f.sentOff
		if avail > 0 && wndLeft > 0 && !f.finSent {
			n := avail
			if n > f.mss {
				n = f.mss
			}
			if n > wndLeft {
				n = wndLeft
			}
			f.send(tcpACK|tcpPSH, f.sndUna+uint32(f.sentOff), f.out[f.sentOff:f.sentOff+n], false)
			f.sentOff += n
			continue
		}
		if avail == 0 && f.downEOF && !f.finSent {
			f.send(tcpFIN|tcpACK, f.sndUna+uint32(f.sentOff), nil, false)
			f.finSent = true
		}
		return
	}
}

func (f *tcpFlow) retransmit() {
	if f.sentOff > 0 {
		n := f.sentOff
		if n > f.mss {
			n = f.mss
		}
		f.send(tcpACK|tcpPSH, f.sndUna, f.out[:n], false)
	} else if f.finSent && !f.finAcked {
		f.send(tcpFIN|tcpACK, f.sndUna, nil, false)
	}
}

func (f *tcpFlow) advWnd() int {
	max := flowMaxWnd
	if f.ourShift > 0 {
		max = flowRecvWnd
	}
	w := max - f.upPending
	if w < 0 {
		return 0
	}
	return w
}

func (f *tcpFlow) sendAck() {
	fin := uint32(0)
	if f.finSent {
		fin = 1
	}
	f.send(tcpACK, f.sndUna+uint32(f.sentOff)+fin, nil, false)
}

func (f *tcpFlow) sendRst() { f.send(tcpRST|tcpACK, f.sndUna+uint32(f.sentOff), nil, false) }

func (f *tcpFlow) send(flags int, seq uint32, data []byte, mssOpt bool) {
	tcpHdr := 20
	if mssOpt {
		tcpHdr = 24
		if f.ourShift > 0 {
			tcpHdr = 28 // + NOP, window scale
		}
	}
	total := 20 + tcpHdr + len(data)
	b := make([]byte, total)
	ipHeader(b, total, f.st.nextID(), protoTCP, f.sIP, f.cIP)
	put16(b, 20, f.sPort)
	put16(b, 22, f.cPort)
	put32(b, 24, seq)
	if flags&tcpACK != 0 {
		put32(b, 28, f.rcvNxt)
	}
	b[32] = byte(tcpHdr / 4 << 4)
	b[33] = byte(flags)
	w := f.advWnd()
	f.lastAdvWnd = w
	if flags&tcpSYN != 0 { // the window in a SYN is never scaled
		if w > flowMaxWnd {
			w = flowMaxWnd
		}
		put16(b, 34, w)
	} else {
		ws := w >> f.ourShift
		if ws > flowMaxWnd {
			ws = flowMaxWnd
		}
		put16(b, 34, ws)
	}
	if mssOpt {
		b[40], b[41] = 2, 4
		put16(b, 42, flowOurMss)
		if f.ourShift > 0 {
			b[44], b[45], b[46], b[47] = 1, 3, 3, byte(f.ourShift) // NOP, window scale
		}
	}
	copy(b[20+tcpHdr:], data)
	put16(b, 36, transportChecksum(b, protoTCP, f.sIP, f.cIP, tcpHdr+len(data)))
	f.st.sink(b)
	f.lastActivity = nowMs()
}

// ------------------------------------------------------------------ timers / teardown

func (f *tcpFlow) tick(now int64) {
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	if f.closed {
		return
	}
	if !f.established {
		if now-f.created > flowHandshakeMs {
			f.closeLocked()
		}
		return
	}
	if now-f.lastActivity > flowIdleMs {
		f.sendRst()
		f.closeLocked()
		return
	}
	fin := 0
	if f.finSent {
		fin = 1
	}
	inflight := f.sentOff + fin
	if inflight > 0 && !f.finAcked {
		if now-f.lastProgress > f.rto {
			f.retransmit()
			f.lastProgress = now
			f.rto *= 2
			if f.rto > 8000 {
				f.rto = 8000
			}
			f.retries++
			if f.retries > 8 {
				f.sendRst()
				f.closeLocked()
			}
		}
	} else if f.peerWnd == 0 && len(f.out)-f.sentOff > 0 && now-f.lastProgress > 1500 {
		f.send(tcpACK, f.sndUna+uint32(f.sentOff), f.out[f.sentOff:f.sentOff+1], false) // zero-window probe
		f.lastProgress = now
	}
}

// fail: tunnel failed or refused: reset the app's connection.
func (f *tcpFlow) fail() {
	f.m.mu.Lock()
	if !f.closed {
		f.sendRst()
		f.closeLocked()
	}
	f.m.mu.Unlock()
}

func (f *tcpFlow) closeLocked() {
	if f.closed {
		return
	}
	f.closed = true
	f.st.remove(f.key, f)
	f.upPoison = true
	f.upQ = nil
	f.st.downBuf.Add(int64(-len(f.out))) // its buffered bytes leave the shared budget
	f.out = nil
	t := f.tunnel
	f.tunnel = nil
	f.m.broadcastLocked()
	if t != nil {
		go t.close()
	}
}

// shutdownSilently is used when the whole stack stops: no RST.
func (f *tcpFlow) shutdownSilently() {
	f.m.mu.Lock()
	if f.closed {
		f.m.mu.Unlock()
		return
	}
	f.closed = true
	f.upPoison = true
	f.upQ = nil
	t := f.tunnel
	f.tunnel = nil
	f.m.broadcastLocked()
	f.m.mu.Unlock()
	if t != nil {
		t.close()
	}
}
