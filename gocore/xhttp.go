package ajkcore

import (
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// xhttpStream is the AJK XHTTP client stream: downlink = one long chunked GET, uplink = numbered POSTs on other
// connections (ajk/transport.py).
type xhttpStream struct {
	p    *Profile
	base string
	sid  string
	m    monitor

	// guarded by m.mu
	chunks     fifo[[]byte]
	curOff     int
	total      int
	eof        bool
	err        error
	closed     bool
	upItems    [][]byte // nil = CLOSE marker
	upWorkers  int      // upload connections opened
	upLive     int      // ... still running
	upClosing  bool
	upSeq      int
	upBytes    int
	low        bool // a game / voice flow
	downConn   *tcpConn
	upConns    []*tcpConn
	upUp       bool
	accepted   bool // the server answered the download request
	downUp     bool
	closeStart bool
}

const (
	xhttpMaxBuf  = 1 << 20
	xhttpMaxPost = 262144
	// A POST waits for its answer, so one upload connection carries one POST per round trip and everything sent meanwhile
	// waits up to a whole round trip. The server puts POSTs in order by their number, so several connections work together:
	// all of them at once for a game, more only for a real upload.
	xhttpUpGame = 4
	xhttpUpBulk = 3
	xhttpWideAt = 24 << 10
)

func newXhttp(p *Profile) *xhttpStream {
	b := strings.TrimRight(p.Path, "/")
	x := &xhttpStream{p: p, base: b, sid: hex.EncodeToString(randBytes(8))}
	x.upWorkers, x.upLive = 1, 1
	go x.downLoop()
	go x.upLoop(true)
	return x
}

// widenLocked opens upload connections up to n (caller holds m.mu).
func (x *xhttpStream) widenLocked(n int) {
	for x.upWorkers < n && !x.closed && !x.closeStart && !x.upClosing && x.err == nil {
		x.upWorkers++
		x.upLive++
		go x.upLoop(false)
	}
}

// lowLatency: this stream carries a game (markRealtime).
func (x *xhttpStream) lowLatency() {
	x.m.mu.Lock()
	x.low = true
	x.widenLocked(xhttpUpGame)
	cs := append([]*tcpConn(nil), x.upConns...)
	if x.downConn != nil {
		cs = append(cs, x.downConn)
	}
	x.m.mu.Unlock()
	for _, c := range cs {
		markRealtimeConn(c.raw)
	}
}

func (x *xhttpStream) fail(e error) {
	x.m.mu.Lock()
	if x.err == nil {
		x.err = e
	}
	x.eof = true
	x.m.broadcastLocked()
	x.m.mu.Unlock()
}

func (x *xhttpStream) downLoop() {
	err := func() error {
		s, err := transportConnect(x.p)
		if err != nil {
			return err
		}
		x.m.mu.Lock()
		cl := x.closed
		x.downConn = s
		x.m.mu.Unlock()
		if cl {
			s.close()
			return nil
		}
		if err := s.send(latin1Bytes("GET " + x.base + "/" + x.sid + " HTTP/1.1\r\nHost: " + x.p.hostHeader() + "\r\n" +
			"Accept: */*\r\nUser-Agent: Mozilla/5.0\r\nCache-Control: no-store\r\n\r\n")); err != nil {
			return err
		}
		x.m.mu.Lock()
		x.downUp = true
		low := x.low
		x.m.broadcastLocked()
		x.m.mu.Unlock()
		if low {
			markRealtimeConn(s.raw)
		}
		var head string
		if err := s.withDeadline(15, func() (e error) { head, e = s.readHead(); return }); err != nil {
			return err
		}
		if !httpStatusIs(head, "200") {
			return ajkErr("xhttp downlink refused (check path/host)")
		}
		x.m.mu.Lock()
		x.accepted = true
		x.m.broadcastLocked()
		x.m.mu.Unlock()
		for {
			line, err := s.readLine()
			if err != nil {
				return err
			}
			if semi := strings.IndexByte(line, ';'); semi >= 0 {
				line = line[:semi]
			}
			size, perr := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
			if perr != nil {
				return ajkErr("bad chunk size (server did not speak XHTTP)")
			}
			if size == 0 {
				break
			}
			if size < 0 || size > 1<<24 {
				return ajkErr("xhttp downlink is not a chunked stream (CDN/host mismatch?)")
			}
			data, err := s.readFull(int(size))
			if err != nil {
				return err
			}
			if _, err := s.readFull(2); err != nil { // CRLF
				return err
			}
			x.put(data)
		}
		x.m.mu.Lock()
		x.eof = true
		x.m.broadcastLocked()
		x.m.mu.Unlock()
		return nil
	}()
	if err != nil {
		x.m.mu.Lock()
		cl := x.closed
		x.m.mu.Unlock()
		if cl {
			x.m.mu.Lock()
			x.eof = true
			x.m.broadcastLocked()
			x.m.mu.Unlock()
		} else {
			x.fail(err)
		}
	}
}

func (x *xhttpStream) put(d []byte) {
	x.m.mu.Lock()
	x.m.waitLocked(func() bool { return x.total <= xhttpMaxBuf || x.closed }, time.Time{})
	x.chunks.push(d)
	x.total += len(d)
	x.m.broadcastLocked()
	x.m.mu.Unlock()
}

// nextPost: the next upload body (everything that waits, up to 256 KB) and its number; ok=false = closing.
func (x *xhttpStream) nextPost() (data []byte, seq int, ok bool) {
	x.m.mu.Lock()
	defer x.m.mu.Unlock()
	x.m.waitLocked(func() bool { return len(x.upItems) > 0 || x.closed || x.upClosing }, time.Time{})
	if x.upClosing || len(x.upItems) == 0 {
		return nil, 0, false
	}
	data = x.upItems[0]
	x.upItems = x.upItems[1:]
	if data == nil {
		x.upClosing = true
		x.m.broadcastLocked()
		return nil, 0, false
	}
	for len(x.upItems) > 0 && x.upItems[0] != nil && len(data)+len(x.upItems[0]) <= xhttpMaxPost {
		data = append(data, x.upItems[0]...) // write() made its own copy: this one is ours
		x.upItems = x.upItems[1:]
	}
	seq = x.upSeq
	x.upSeq++
	x.m.broadcastLocked()
	return data, seq, true
}

// upDial opens an upload connection and registers it; nil, nil when the stream was closed meanwhile.
func (x *xhttpStream) upDial(old *tcpConn) (*tcpConn, error) {
	if old != nil {
		old.close()
	}
	s, err := transportConnect(x.p)
	if err != nil {
		return nil, err
	}
	x.m.mu.Lock()
	cl, low := x.closed, x.low
	kept := x.upConns[:0]
	for _, c := range x.upConns {
		if c != old {
			kept = append(kept, c)
		}
	}
	x.upConns = append(kept, s)
	x.m.mu.Unlock()
	if cl {
		s.close()
		return nil, nil
	}
	if low {
		markRealtimeConn(s.raw)
	}
	return s, nil
}

func (x *xhttpStream) upLoop(first bool) {
	defer func() {
		x.m.mu.Lock()
		x.upLive--
		x.m.broadcastLocked()
		x.m.mu.Unlock()
	}()
	err := func() error {
		s, err := x.upDial(nil)
		if err != nil {
			if !first { // an extra connection that did not open: the others carry on
				return nil
			}
			return err
		}
		if s == nil {
			return nil
		}
		if first {
			x.m.mu.Lock()
			x.upUp = true
			x.m.broadcastLocked()
			x.m.mu.Unlock()
		}
		for {
			data, seq, ok := x.nextPost()
			if !ok {
				return nil
			}
			if s.peerClosed() { // idle too long for the server / CDN: before, this ended the whole stream
				if s, err = x.upDial(s); err != nil || s == nil {
					return err
				}
			}
			req := latin1Bytes("POST " + x.base + "/" + x.sid + "/" + strconv.Itoa(seq) + " HTTP/1.1\r\nHost: " + x.p.hostHeader() + "\r\n" +
				"Content-Type: application/octet-stream\r\nContent-Length: " + strconv.Itoa(len(data)) + "\r\n\r\n")
			req = append(req, data...)
			if err := s.send(req); err != nil {
				return err
			}
			var h string
			if err := s.withDeadline(20, func() (e error) { h, e = s.readHead(); return }); err != nil { // a dead path hung for a minute
				return err
			}
			if !httpStatusIs(h, "200") {
				return ajkErr("xhttp uplink refused")
			}
			if cl := httpContentLength(h); cl > 0 {
				if _, err := s.readFull(cl); err != nil {
					return err
				}
			}
		}
	}()
	if err != nil {
		x.m.mu.Lock()
		c := x.closed
		x.m.mu.Unlock()
		if !c {
			x.fail(err)
		}
	}
}

// isAlive: open, no error, not closed: usable for a new flow.
func (x *xhttpStream) isAlive() bool {
	x.m.mu.Lock()
	defer x.m.mu.Unlock()
	return !x.closed && !x.eof && x.err == nil && !x.closeStart
}

// awaitAccepted waits until the server has answered the download request with 200: XHTTP really works on this path.
func (x *xhttpStream) awaitAccepted(d time.Duration) bool {
	x.m.mu.Lock()
	defer x.m.mu.Unlock()
	x.m.waitLocked(func() bool { return x.accepted || x.closed || x.eof || x.err != nil }, time.Now().Add(d))
	return x.accepted && !x.closed && x.err == nil
}

// awaitReady waits until both connections are established (TCP + TLS done), for the pre-warmed pool.
func (x *xhttpStream) awaitReady(d time.Duration) bool {
	x.m.mu.Lock()
	defer x.m.mu.Unlock()
	x.m.waitLocked(func() bool { return (x.upUp && x.downUp) || x.closed || x.eof || x.err != nil }, time.Now().Add(d))
	return x.upUp && x.downUp && !x.closed && !x.eof && x.err == nil
}

func (x *xhttpStream) readFull(n int) ([]byte, error) {
	x.m.mu.Lock()
	defer x.m.mu.Unlock()
	x.m.waitLocked(func() bool { return x.total >= n || x.eof }, time.Time{})
	if x.total < n {
		if x.err != nil {
			return nil, x.err
		}
		return nil, errEOF
	}
	out := make([]byte, 0, n)
	for len(out) < n {
		c := x.chunks.a[x.chunks.head]
		k := n - len(out)
		if k > len(c)-x.curOff {
			k = len(c) - x.curOff
		}
		out = append(out, c[x.curOff:x.curOff+k]...)
		x.curOff += k
		if x.curOff >= len(c) {
			x.chunks.pop()
			x.curOff = 0
		}
	}
	x.total -= n
	x.m.broadcastLocked()
	return out, nil
}

func (x *xhttpStream) write(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	x.m.mu.Lock()
	defer x.m.mu.Unlock()
	if x.err != nil {
		return x.err
	}
	if x.closed || x.closeStart {
		return ajkErr("stream closed")
	}
	x.m.waitLocked(func() bool { return len(x.upItems) < 32 || x.err != nil || x.closed }, time.Time{})
	if x.err != nil {
		return x.err
	}
	if x.closed {
		return ajkErr("stream closed")
	}
	x.upItems = append(x.upItems, append([]byte(nil), b...))
	if x.upBytes < xhttpWideAt {
		if x.upBytes += len(b); x.upBytes >= xhttpWideAt { // a photo / video goes up: more connections, together
			x.widenLocked(xhttpUpBulk)
		}
	}
	x.m.broadcastLocked()
	return nil
}

func (x *xhttpStream) close() {
	x.m.mu.Lock()
	if x.closed || x.closeStart {
		x.m.mu.Unlock()
		return
	}
	x.closeStart = true
	x.upItems = append(x.upItems, nil) // flush pending uplink, then stop
	x.m.broadcastLocked()
	x.m.mu.Unlock()
	go func() {
		x.m.mu.Lock()
		x.m.waitLocked(func() bool { return x.upLive == 0 }, time.Now().Add(3*time.Second))
		x.closed = true
		x.eof = true
		d, us := x.downConn, x.upConns
		x.m.broadcastLocked()
		x.m.mu.Unlock()
		if d != nil {
			d.close()
		}
		for _, u := range us {
			u.close()
		}
	}()
}
