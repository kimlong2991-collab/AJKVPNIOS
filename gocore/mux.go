package ajkcore

import (
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// AJK-MUX: many app connections (XTCP) and UDP associations (XUDP, QUIC included) inside a few long-lived AJK
// tunnels. A new connection starts with zero handshakes, and a tunnel that dies (network switch, NAT timeout, mobile IP
// change) is noticed within seconds by ping, so every stream on it fails at once and the apps reconnect.
//
// Wire format (inside one AJK channel opened with command 3; the server answers [0]). One frame per AJK message:
//
//	type(1) | stream id(4, BE) | body
//	1 OPEN_TCP / 2 OPEN_UDP  body = port(2) host_len(1) host, answered by 9 OK status(1)
//	3 DATA  4 FIN  5 RST  6 WND credit(4)  7 PING 8 bytes -> 8 PONG same bytes
//	10 WIN window(4), stream 0: the receive window we want per TCP stream (updated servers; old ones ignore it)
const (
	muxOpenTCP = 1
	muxOpenUDP = 2
	muxData    = 3
	muxFin     = 4
	muxRst     = 5
	muxWnd     = 6
	muxPing    = 7
	muxPong    = 8
	muxOK      = 9
	muxWin     = 10

	muxWindow = 1024 * 1024
	// what we ask the server for: the extension has ~50 MB and every TCP stream may have this much waiting in memory.
	muxRecvWindow = 512 * 1024
	muxGrantAt    = 128 * 1024
	muxHdr        = 5
	muxMaxData    = ajkMaxPayload - muxHdr
	muxUDPQueue   = 512
)

// errMuxUnsupported: the server does not speak AJK-MUX (older server); one tunnel per connection is used instead.
var errMuxUnsupported = errors.New("mux unsupported")

const muxHang = 2.5 // s: a dial that takes longer gets another one next to it

func muxOpenBody(host string, port int) ([]byte, error) {
	h := []byte(host)
	if len(h) == 0 || len(h) > 255 {
		return nil, ajkErr("bad host")
	}
	return append([]byte{byte(port >> 8), byte(port), byte(len(h))}, h...), nil
}

// ============================================================================================================ session

type muxSession struct {
	ch       *ajkChannel
	mu       sync.Mutex
	streams  map[uint32]*muxStream
	nextID   uint32
	dead     bool
	why      string
	lastRx   float64
	lastTx   float64
	pingAt   float64
	pongWait map[uint64]chan error
}

// openMuxSession authenticates a session over s. Returns errMuxUnsupported when the server closed it without an answer.
func openMuxSession(s stream, secret string, command []byte, timeout time.Duration) (*muxSession, error) {
	ch := newClientChannel(s, secret)
	if err := ch.send(command); err != nil {
		ch.close()
		return nil, err
	}
	var mu sync.Mutex
	answered, timedOut := false, false
	dog := time.AfterFunc(timeout, func() {
		mu.Lock()
		fire := !answered
		if fire {
			timedOut = true
		}
		mu.Unlock()
		if fire {
			ch.close()
		}
	})
	st, err := ch.recv()
	mu.Lock()
	answered = true
	slow := timedOut
	mu.Unlock()
	dog.Stop()
	if err != nil {
		ch.close()
		if slow {
			return nil, ajkErr("mux handshake timed out")
		}
		return nil, errMuxUnsupported // closed without an answer: no MUX command on this server
	}
	if len(st) != 1 || st[0] != 0 {
		ch.close()
		return nil, errMuxUnsupported
	}
	t := nowSec()
	ses := &muxSession{ch: ch, streams: map[uint32]*muxStream{}, why: "mux session closed", lastRx: t, lastTx: t,
		pongWait: map[uint64]chan error{}}
	_ = ses.send(muxWin, 0, be32(muxRecvWindow))
	go ses.readLoop()
	return ses, nil
}

func (s *muxSession) alive() bool { s.mu.Lock(); defer s.mu.Unlock(); return !s.dead }
func (s *muxSession) active() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.streams) }
func (s *muxSession) reason() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.why
}

// kill: every stream on the session fails at once so the apps reconnect right away.
func (s *muxSession) kill(why string) {
	s.mu.Lock()
	if s.dead {
		s.mu.Unlock()
		return
	}
	s.dead = true
	s.why = why
	all := make([]*muxStream, 0, len(s.streams))
	for _, m := range s.streams {
		all = append(all, m)
	}
	s.streams = map[uint32]*muxStream{}
	pw := s.pongWait
	s.pongWait = map[uint64]chan error{}
	s.mu.Unlock()
	s.ch.close()
	for _, m := range all {
		m.lost()
	}
	for _, c := range pw {
		c <- ajkErr(why)
	}
}

func (s *muxSession) send(typ byte, sid uint32, body []byte) error {
	s.mu.Lock()
	dead, why := s.dead, s.why
	s.mu.Unlock()
	if dead {
		return ajkErr(why)
	}
	f := make([]byte, muxHdr, muxHdr+len(body))
	f[0] = typ
	binary.BigEndian.PutUint32(f[1:], sid)
	f = append(f, body...)
	if err := s.ch.send(f); err != nil {
		s.kill("mux session lost (" + err.Error() + ")")
		return err
	}
	s.mu.Lock()
	s.lastTx = nowSec()
	s.mu.Unlock()
	return nil
}

func be64(v uint64) []byte { b := make([]byte, 8); binary.BigEndian.PutUint64(b, v); return b }

// ping is a keepalive (answer not awaited: any frame clears pingAt).
func (s *muxSession) ping() {
	s.mu.Lock()
	if s.dead || s.pingAt != 0 {
		s.mu.Unlock()
		return
	}
	s.pingAt = nowSec()
	s.mu.Unlock()
	v := uint64(time.Now().UnixNano())
	go func() { _ = s.send(muxPing, 0, be64(v)) }()
}

// rtt is one round trip on the open session (PING -> PONG) in ms: what a speed test calls "ping".
func (s *muxSession) rtt(timeout time.Duration) (float64, error) {
	v := uint64(time.Now().UnixNano()) + uint64(1+randIntn(1000))
	c := make(chan error, 1)
	s.mu.Lock()
	if s.dead {
		w := s.why
		s.mu.Unlock()
		return 0, ajkErr(w)
	}
	s.pongWait[v] = c
	s.mu.Unlock()
	t0 := nowSec()
	if err := s.send(muxPing, 0, be64(v)); err != nil {
		s.mu.Lock()
		delete(s.pongWait, v)
		s.mu.Unlock()
		return 0, err
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case err := <-c:
		if err != nil {
			return 0, err
		}
		return (nowSec() - t0) * 1000, nil
	case <-t.C:
		s.mu.Lock()
		delete(s.pongWait, v)
		s.mu.Unlock()
		return 0, ajkErr("ping timed out")
	}
}

func (s *muxSession) openStream(udp bool, host string, port int) (*muxStream, error) {
	body, err := muxOpenBody(host, port)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.dead {
		w := s.why
		s.mu.Unlock()
		return nil, ajkErr(w)
	}
	s.nextID++
	sid := s.nextID
	m := newMuxStream(s, sid, udp)
	s.streams[sid] = m
	s.mu.Unlock()
	typ := byte(muxOpenTCP)
	if udp {
		typ = muxOpenUDP
	}
	if err := s.send(typ, sid, body); err != nil {
		s.forget(sid)
		return nil, err
	}
	return m, nil
}

func (s *muxSession) forget(sid uint32) {
	s.mu.Lock()
	delete(s.streams, sid)
	s.mu.Unlock()
}

func (s *muxSession) readLoop() {
	for s.alive() {
		f, err := s.ch.recv()
		if err != nil {
			s.kill("mux session lost (" + err.Error() + ")")
			return
		}
		if len(f) == 0 {
			s.kill("server ended the mux session")
			return
		}
		s.mu.Lock()
		s.lastRx = nowSec()
		s.pingAt = 0 // any frame proves the session is alive
		s.mu.Unlock()
		if len(f) < muxHdr {
			continue
		}
		typ := f[0]
		sid := binary.BigEndian.Uint32(f[1:])
		switch typ {
		case muxPing:
			body := append([]byte(nil), f[muxHdr:]...)
			go func() { _ = s.send(muxPong, 0, body) }()
			continue
		case muxPong:
			if len(f) >= muxHdr+8 {
				v := binary.BigEndian.Uint64(f[muxHdr:])
				s.mu.Lock()
				w := s.pongWait[v]
				delete(s.pongWait, v)
				s.mu.Unlock()
				if w != nil {
					w <- nil
				}
			}
			continue
		}
		s.mu.Lock()
		st := s.streams[sid]
		s.mu.Unlock()
		if st == nil {
			continue
		}
		switch typ {
		case muxData:
			st.onData(f[muxHdr:])
		case muxFin:
			st.onFin()
		case muxRst:
			st.onRst()
			s.forget(sid)
		case muxWnd:
			if len(f) >= muxHdr+4 {
				st.onWnd(int(binary.BigEndian.Uint32(f[muxHdr:])))
			}
		case muxOK:
			code := 1
			if len(f) > muxHdr {
				code = int(f[muxHdr])
			}
			st.onStatus(code)
		}
	}
}

// ============================================================================================================ stream

type muxStream struct {
	s   *muxSession
	sid uint32
	udp bool
	m   monitor

	q                                      fifo[[]byte]
	status                                 int // -1 not answered yet, 0 ok, >0 failed
	finFlag, rstFlag, lostFlag, closedFlag bool
	finSent                                bool
	sendCredit                             int
	consumed                               int
}

func newMuxStream(s *muxSession, sid uint32, udp bool) *muxStream {
	return &muxStream{s: s, sid: sid, udp: udp, status: -1, sendCredit: muxWindow}
}

func (m *muxStream) change(f func()) {
	m.m.mu.Lock()
	f()
	m.m.broadcastLocked()
	m.m.mu.Unlock()
}

// from the session reader (never blocks)
func (m *muxStream) onData(d []byte) {
	m.change(func() {
		if m.closedFlag {
			return
		}
		if m.udp && m.q.count() >= muxUDPQueue { // UDP: dropped like a full socket buffer
			return
		}
		m.q.push(d)
	})
}
func (m *muxStream) onFin() { m.change(func() { m.finFlag = true }) }
func (m *muxStream) onRst() { m.change(func() { m.rstFlag = true; m.finFlag = true }) }
func (m *muxStream) lost()  { m.change(func() { m.lostFlag = true }) }
func (m *muxStream) onWnd(n int) {
	if n > 0 {
		m.change(func() { m.sendCredit += n })
	}
}
func (m *muxStream) onStatus(st int) { m.change(func() { m.status = st }) }

func (m *muxStream) goneErrLocked() error {
	if m.lostFlag {
		return ajkErr(m.s.reason())
	}
	return ajkErr("stream closed")
}

func (m *muxStream) failText() string {
	if m.udp {
		return "remote udp failed"
	}
	return "remote connect failed"
}

// awaitStatus waits for the server's connect answer.
func (m *muxStream) awaitStatus() error {
	m.m.mu.Lock()
	defer m.m.mu.Unlock()
	m.m.waitLocked(func() bool { return m.status >= 0 || m.lostFlag || m.closedFlag || m.rstFlag }, time.Time{})
	if m.status < 0 {
		if m.lostFlag || m.closedFlag {
			return m.goneErrLocked()
		}
		return ajkErr(m.failText())
	}
	if m.status != 0 {
		return ajkErr(m.failText())
	}
	return nil
}

// read returns the next chunk / datagram, (nil, nil) at end of stream.
func (m *muxStream) read() ([]byte, error) {
	if err := m.awaitStatus(); err != nil {
		return nil, err
	}
	m.m.mu.Lock()
	m.m.waitLocked(func() bool { return !m.q.empty() || m.lostFlag || m.closedFlag || m.finFlag }, time.Time{})
	if m.q.empty() {
		lost, closed := m.lostFlag, m.closedFlag
		e := m.goneErrLocked()
		m.m.mu.Unlock()
		if lost || closed {
			return nil, e
		}
		return nil, nil // FIN
	}
	d, _ := m.q.pop()
	grant := 0
	if !m.udp {
		m.consumed += len(d)
		if m.consumed >= muxGrantAt || (m.q.empty() && m.consumed >= 32768) {
			grant = m.consumed
			m.consumed = 0
		}
	}
	m.m.mu.Unlock()
	if grant > 0 {
		_ = m.s.send(muxWnd, m.sid, be32(grant))
	}
	return d, nil
}

// write: TCP = all bytes, honouring the server's window. UDP = one datagram.
func (m *muxStream) write(b []byte) error {
	if m.udp {
		if len(b) == 0 || len(b) > muxMaxData {
			return nil
		}
		m.m.mu.Lock()
		bad := m.lostFlag || m.closedFlag || m.rstFlag
		e := m.goneErrLocked()
		m.m.mu.Unlock()
		if bad {
			return e
		}
		return m.s.send(muxData, m.sid, b)
	}
	for off := 0; off < len(b); {
		m.m.mu.Lock()
		m.m.waitLocked(func() bool {
			return m.sendCredit > 0 || m.lostFlag || m.closedFlag || m.rstFlag || m.finSent || m.status > 0
		}, time.Time{})
		if m.lostFlag || m.closedFlag || m.rstFlag || m.finSent || m.status > 0 {
			var e error
			if m.status > 0 {
				e = ajkErr("remote connect failed")
			} else {
				e = m.goneErrLocked()
			}
			m.m.mu.Unlock()
			return e
		}
		n := len(b) - off
		if n > muxMaxData {
			n = muxMaxData
		}
		if n > m.sendCredit {
			n = m.sendCredit
		}
		m.sendCredit -= n
		m.m.mu.Unlock()
		if err := m.s.send(muxData, m.sid, b[off:off+n]); err != nil {
			return err
		}
		off += n
	}
	return nil
}

// finish is a half close: this side sends nothing more.
func (m *muxStream) finish() error {
	m.m.mu.Lock()
	if m.finSent || m.closedFlag {
		m.m.mu.Unlock()
		return nil
	}
	m.finSent = true
	m.m.broadcastLocked()
	m.m.mu.Unlock()
	return m.s.send(muxFin, m.sid, nil)
}

func (m *muxStream) close() {
	m.m.mu.Lock()
	if m.closedFlag {
		m.m.mu.Unlock()
		return
	}
	m.closedFlag = true
	send := !m.lostFlag && !m.rstFlag
	m.q.clear()
	m.m.broadcastLocked()
	m.m.mu.Unlock()
	m.s.forget(m.sid)
	if send {
		go func() { _ = m.s.send(muxRst, m.sid, nil) }()
	}
}

// tcpTunnel / udpTunnel adapters
type muxTCP struct {
	m        *muxStream
	statusOK bool
	smu      sync.Mutex
}

func (t *muxTCP) write(b []byte) error  { return t.m.write(b) }
func (t *muxTCP) shutdownOutput() error { return t.m.finish() }
func (t *muxTCP) awaitConnected() error {
	t.smu.Lock()
	defer t.smu.Unlock()
	if t.statusOK {
		return nil
	}
	if err := t.m.awaitStatus(); err != nil {
		return err
	}
	t.statusOK = true
	return nil
}
func (t *muxTCP) read() ([]byte, error) { return t.m.read() }
func (t *muxTCP) close()                { t.m.close() }

type muxUDP struct{ m *muxStream }

func (t *muxUDP) send(d []byte) error   { return t.m.write(d) }
func (t *muxUDP) recv() ([]byte, error) { return t.m.read() }
func (t *muxUDP) close()                { t.m.close() }

// ============================================================================================================ pool

// muxPool: a few sessions shared by all connections. A new stream goes to the least loaded live session; another
// session is opened in the background while the busiest has more than muxSoft streams (up to max).
type muxPool struct {
	deadAfter   float64
	dialer      func() (*muxSession, error)
	mu          sync.Mutex
	list        []*muxSession
	maxN        int
	dialing     int
	closed      bool
	unsupported bool
	gen         int     // counts network changes: a session dialed before the last one is thrown away
	dialAt      float64 // start of the newest dial
	refusals    int
	failUntil   float64
	stop        chan struct{}
}

const (
	muxSoft     = 6
	muxHard     = 128
	muxPingIdle = 3.0 // nothing heard for this long: ping
)

func clampSessions(n int) int {
	if n < 1 {
		return 1
	}
	if n > 16 {
		return 16
	}
	return n
}

func newMuxPool(max int, deadAfter float64, dialer func() (*muxSession, error)) *muxPool {
	p := &muxPool{deadAfter: deadAfter, dialer: dialer, maxN: clampSessions(max), stop: make(chan struct{})}
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-p.stop:
				return
			case <-t.C:
				p.keep()
			}
		}
	}()
	return p
}

func (p *muxPool) isUnsupported() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.unsupported }
func (p *muxPool) setMax(m int)        { p.mu.Lock(); p.maxN = clampSessions(m); p.mu.Unlock() }

func (p *muxPool) snapshot() []*muxSession {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]*muxSession(nil), p.list...)
}

// checkNow: the network blinked (same network back within seconds): ping every session now.
func (p *muxPool) checkNow() {
	for _, s := range p.snapshot() {
		if s.alive() {
			s.ping()
		}
	}
}

// keep: ping idle sessions, kill silent ones, drop the dead, keep one idle session warm.
func (p *muxPool) keep() {
	t := nowSec()
	for _, s := range p.snapshot() {
		if !s.alive() {
			continue
		}
		s.mu.Lock()
		quiet := t - s.lastRx
		pingAt := s.pingAt
		s.mu.Unlock()
		if pingAt != 0 && t-pingAt > p.deadAfter {
			s.kill("mux session timed out (no answer to ping)")
			continue
		}
		if quiet > p.deadAfter+muxPingIdle {
			s.kill("mux session timed out")
			continue
		}
		if quiet >= muxPingIdle {
			s.ping()
		}
	}
	p.mu.Lock()
	kept := p.list[:0]
	for _, s := range p.list {
		if s.alive() {
			kept = append(kept, s)
		}
	}
	p.list = kept
	idle := 0
	var drop []*muxSession
	kept = p.list[:0]
	for _, s := range p.list {
		s.mu.Lock()
		isIdle := len(s.streams) == 0 && t-s.lastTx > 120 && t-s.lastRx > 4
		s.mu.Unlock()
		if isIdle {
			idle++
			if idle > 1 {
				drop = append(drop, s)
				continue
			}
		}
		kept = append(kept, s)
	}
	p.list = kept
	p.mu.Unlock()
	for _, s := range drop {
		s.kill("idle")
	}
}

func (p *muxPool) refused() {
	p.mu.Lock()
	p.refusals++
	if p.refusals >= 2 {
		p.unsupported = true
	}
	p.mu.Unlock()
}

// warm opens one session ahead of the first connection.
func (p *muxPool) warm() {
	p.mu.Lock()
	if p.closed || p.unsupported || len(p.list) > 0 || p.dialing > 0 {
		p.mu.Unlock()
		return
	}
	p.dialing++
	p.dialAt = nowSec()
	g := p.gen
	p.mu.Unlock()
	go p.background(g)
}

func (p *muxPool) background(g int) {
	s, err := p.dialer()
	if p.stale(g) {
		if s != nil {
			s.kill("network changed")
		}
		return
	}
	if errors.Is(err, errMuxUnsupported) {
		p.refused()
	} else if err != nil {
		p.mu.Lock()
		p.failUntil = nowSec() + 3
		p.mu.Unlock()
	}
	p.mu.Lock()
	if g == p.gen {
		p.dialing--
	}
	var drop *muxSession
	if s != nil {
		p.refusals = 0
		if g != p.gen || p.closed || p.unsupported {
			drop = s
		} else {
			p.list = append(p.list, s)
		}
	}
	p.mu.Unlock()
	if drop != nil {
		drop.kill("closed")
	}
}

// stale: the network changed since that dial began; it counts for nothing.
func (p *muxPool) stale(g int) bool { p.mu.Lock(); defer p.mu.Unlock(); return g != p.gen }

// open returns a stream on the least loaded live session; dials when there is none.
func (p *muxPool) open(udp bool, host string, port int) (*muxStream, error) {
	for attempt := 0; attempt < 3; attempt++ {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, ajkErr("closed")
		}
		if p.unsupported {
			p.mu.Unlock()
			return nil, errMuxUnsupported
		}
		var best *muxSession
		bestN := 0
		live := 0
		for _, s := range p.list {
			if !s.alive() {
				continue
			}
			live++
			n := s.active()
			if n >= muxHard {
				continue
			}
			if best == nil || n < bestN {
				best, bestN = s, n
			}
		}
		grow := false
		if (best == nil || bestN >= muxSoft) && live+p.dialing < p.maxN && nowSec() >= p.failUntil {
			p.dialing++
			p.dialAt = nowSec()
			grow = true
		} else if best == nil && p.dialing > 0 && p.dialing < p.maxN+2 && nowSec()-p.dialAt > muxHang {
			p.dialing++ // the running dial hangs (lost in a network that was not ready): everybody waited up to 15 s for it
			p.dialAt = nowSec()
			grow = true
		}
		g := p.gen
		p.mu.Unlock()
		if best == nil {
			if !grow {
				// another connection is dialing (or the last try failed a moment ago): wait for it briefly
				end := nowSec() + 15
				for nowSec() < end {
					p.mu.Lock()
					ready := p.dialing == 0 || nowSec()-p.dialAt > muxHang
					for _, s := range p.list {
						if s.alive() {
							ready = true
							break
						}
					}
					p.mu.Unlock()
					if ready {
						break
					}
					time.Sleep(50 * time.Millisecond)
				}
				continue
			}
			fresh, err := p.dialer()
			if p.stale(g) {
				if fresh != nil {
					fresh.kill("network changed")
				}
				return nil, ajkErr("network changed")
			}
			if err != nil {
				p.mu.Lock()
				p.dialing--
				if !errors.Is(err, errMuxUnsupported) {
					p.failUntil = nowSec() + 1.5
				}
				p.mu.Unlock()
				if errors.Is(err, errMuxUnsupported) {
					p.refused()
				}
				return nil, err
			}
			p.mu.Lock()
			p.dialing--
			p.refusals = 0
			c := p.closed
			if !c {
				p.list = append(p.list, fresh)
			}
			p.mu.Unlock()
			if c {
				fresh.kill("closed")
				return nil, ajkErr("closed")
			}
			best = fresh
		} else if grow {
			go p.background(g)
		}
		if st, err := best.openStream(udp, host, port); err == nil {
			return st, nil
		}
	}
	return nil, ajkErr("mux: no usable session")
}

// killAll: network changed / disconnect: every session is bound to the old path.
func (p *muxPool) killAll(why string) {
	p.mu.Lock()
	all := p.list
	p.list = nil
	p.gen++
	p.dialing = 0
	p.failUntil = 0
	p.failUntil = 0
	p.mu.Unlock()
	for _, s := range all {
		s.kill(why)
	}
}

func (p *muxPool) close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	close(p.stop)
	p.mu.Unlock()
	p.killAll("closed")
}
