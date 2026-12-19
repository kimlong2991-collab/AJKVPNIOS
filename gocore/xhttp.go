package ajkcore

import (
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// xhttpStream is the AJK XHTTP client stream: downlink = one long chunked GET, uplink = ordered POSTs on a second
// connection (ajk/transport.py).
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
	upDone     bool
	downConn   *tcpConn
	upConn     *tcpConn
	upUp       bool
	downUp     bool
	closeStart bool
}

const xhttpMaxBuf = 1 << 20

func newXhttp(p *Profile) *xhttpStream {
	b := strings.TrimRight(p.Path, "/")
	x := &xhttpStream{p: p, base: b, sid: hex.EncodeToString(randBytes(8))}
	go x.downLoop()
	go x.upLoop()
	return x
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
		x.m.mu.Unlock()
		var head string
		if err := s.withDeadline(15, func() (e error) { head, e = s.readHead(); return }); err != nil {
			return err
		}
		if !httpStatusIs(head, "200") {
			return ajkErr("xhttp downlink refused (check path/host)")
		}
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

// nextUp returns the next uplink item; ok=false means CLOSE.
func (x *xhttpStream) nextUp() ([]byte, bool) {
	x.m.mu.Lock()
	defer x.m.mu.Unlock()
	x.m.waitLocked(func() bool { return len(x.upItems) > 0 || x.closed }, time.Time{})
	if len(x.upItems) == 0 {
		return nil, false
	}
	it := x.upItems[0]
	x.upItems = x.upItems[1:]
	x.m.broadcastLocked()
	return it, it != nil
}

func (x *xhttpStream) upLoop() {
	defer func() {
		x.m.mu.Lock()
		x.upDone = true
		x.m.broadcastLocked()
		x.m.mu.Unlock()
	}()
	err := func() error {
		s, err := transportConnect(x.p)
		if err != nil {
			return err
		}
		x.m.mu.Lock()
		cl := x.closed
		x.upConn = s
		if !cl {
			x.upUp = true
		}
		x.m.mu.Unlock()
		if cl {
			s.close()
			return nil
		}
		seq := 0
		closing := false
		for !closing {
			data, ok := x.nextUp()
			if !ok {
				break
			}
			// coalesce what is already queued (max 256 KB per POST)
			if len(data) < 262144 {
				x.m.mu.Lock()
				data = append([]byte(nil), data...)
				for len(data) < 262144 && len(x.upItems) > 0 {
					nxt := x.upItems[0]
					x.upItems = x.upItems[1:]
					if nxt == nil {
						closing = true
						break
					}
					data = append(data, nxt...)
				}
				x.m.broadcastLocked()
				x.m.mu.Unlock()
			}
			req := latin1Bytes("POST " + x.base + "/" + x.sid + "/" + strconv.Itoa(seq) + " HTTP/1.1\r\nHost: " + x.p.hostHeader() + "\r\n" +
				"Content-Type: application/octet-stream\r\nContent-Length: " + strconv.Itoa(len(data)) + "\r\n\r\n")
			req = append(req, data...)
			if err := s.send(req); err != nil {
				return err
			}
			seq++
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
		return nil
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
		x.m.waitLocked(func() bool { return x.upDone }, time.Now().Add(3*time.Second))
		x.closed = true
		x.eof = true
		d, u := x.downConn, x.upConn
		x.m.broadcastLocked()
		x.m.mu.Unlock()
		if d != nil {
			d.close()
		}
		if u != nil {
			u.close()
		}
	}()
}
