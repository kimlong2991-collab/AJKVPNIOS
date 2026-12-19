package ajkcore

import (
	"strconv"
	"sync"
	"time"
)

// h2Conn is a minimal HTTP/2 client connection (RFC 9113) shared by gRPC and V2RAY XHTTP:
// literal HPACK only (no dynamic table, no Huffman), no server push, no CONTINUATION, one read loop.
// The receive window is 1 MB per stream and is given back when the app has READ the bytes (h2Inbox), so a slow
// reader can never make the extension buffer more than one window per connection.
type h2Conn struct {
	tcp *tcpConn

	mu         sync.Mutex
	connWin    int
	peerInit   int
	peerMaxFr  int
	streamWin  map[int]int
	credConn   int
	credStream map[int]int
	dead       bool
	failure    error
	winWake    *wakeFlag

	maxStreams int // the server's limit, -1 = not told yet

	// silence check (probeLater)
	since   time.Time // oldest data sent that nothing came back after (zero: none)
	waiting bool      // a check is scheduled
	probed  bool      // one PING per answer: gRPC servers close a connection that pings too much
	pong    bool      // this server answers PING, so a missing answer means a dead path
	rxSeq   int

	// set by bind(); called from the read loop, one frame at a time
	onHeaders    func(sid, status int, end bool)
	onData       func(sid int, payload []byte, flowLen int, end bool)
	onReset      func(sid int, code uint32)
	onMaxStreams func(n int)
	onFail       func(e error)
}

const (
	h2RxWindow    = 1 << 20
	h2CreditBatch = 32768
)

var h2Preface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

func newH2Conn(tcp *tcpConn) *h2Conn {
	return &h2Conn{tcp: tcp, connWin: 65535, peerInit: 65535, peerMaxFr: 16384, streamWin: map[int]int{},
		credStream: map[int]int{}, winWake: newWakeFlag(), maxStreams: -1,
		onHeaders: func(int, int, bool) {}, onData: func(int, []byte, int, bool) {}, onReset: func(int, uint32) {},
		onMaxStreams: func(int) {}, onFail: func(error) {}}
}

// bind sets the stream's callbacks (a ready connection was started before it had a stream).
func (h *h2Conn) bind(onData func(int, []byte, int, bool), onHeaders func(int, int, bool), onReset func(int, uint32),
	onMax func(int), onFail func(error)) error {
	h.mu.Lock()
	h.onData, h.onHeaders, h.onReset, h.onFail = onData, onHeaders, onReset, onFail
	if onMax != nil {
		h.onMaxStreams = onMax
	}
	n, e := h.maxStreams, h.failure
	h.mu.Unlock()
	if n >= 0 && onMax != nil {
		onMax(n)
	}
	return e
}

const (
	h2SilentAfter = 6 * time.Second // data went up and nothing came back for this long: ask with a PING
	h2PongWait    = 6 * time.Second // no answer to it either: the path is dead
)

// probeLater: mobile networks drop a connection without telling either side. The app's data then went into the void for
// a minute or more; now a PING finds out and the connection is closed, so the app / game opens a new one.
func (h *h2Conn) probeLater() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.since.IsZero() {
		h.since = time.Now()
	}
	if !h.waiting && !h.dead && h.pong && !h.probed {
		h.waiting = true
		time.AfterFunc(h2SilentAfter, h.silenceCheck)
	}
}

func (h *h2Conn) silenceCheck() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.waiting = false
	if h.dead || h.probed || h.since.IsZero() {
		return
	}
	if left := h2SilentAfter - time.Since(h.since); left > 0 { // answered meanwhile, then newer data went up
		h.waiting = true
		time.AfterFunc(left, h.silenceCheck)
		return
	}
	h.probed = true
	seq := h.rxSeq
	go h.tcp.send(h2Frame(0x6, 0, 0, make([]byte, 8))) // may block on a dead path
	time.AfterFunc(h2PongWait, func() {
		h.mu.Lock()
		gone := !h.dead && h.rxSeq == seq
		h.mu.Unlock()
		if gone {
			h.fail(ajkErr("connection lost"))
		}
	})
}

func h2Frame(typ, flags byte, sid int, payload []byte) []byte {
	n := len(payload)
	f := make([]byte, 9, 9+n)
	f[0], f[1], f[2] = byte(n>>16), byte(n>>8), byte(n)
	f[3], f[4] = typ, flags
	f[5], f[6], f[7], f[8] = byte(sid>>24)&0x7f, byte(sid>>16), byte(sid>>8), byte(sid)
	return append(f, payload...)
}

// hpackInt is an HPACK integer (RFC 7541 5.1).
func hpackInt(value int, prefixBits byte, prefixSize uint) []byte {
	mx := (1 << prefixSize) - 1
	if value < mx {
		return []byte{prefixBits | byte(value)}
	}
	out := []byte{prefixBits | byte(mx)}
	v := value - mx
	for v >= 128 {
		out = append(out, byte(v&0x7f|0x80))
		v >>= 7
	}
	return append(out, byte(v))
}

// hpackLit is a literal header field without indexing, new name, no Huffman.
func hpackLit(name, value string) []byte {
	n, v := latin1Bytes(name), []byte(value)
	out := []byte{0x00, byte(len(n))}
	out = append(out, n...)
	out = append(out, hpackInt(len(v), 0, 7)...)
	return append(out, v...)
}

// h2StatusOf reads :status from the first field of a response HEADERS block (static table 8...14 or a literal); -1 if unknown.
func h2StatusOf(p []byte, start, end int) int {
	off := start
	for off < end && p[off]&0xE0 == 0x20 { // dynamic table size update
		off++
	}
	if off >= end {
		return -1
	}
	c := int(p[off])
	if c >= 0x88 && c <= 0x8e {
		return []int{200, 204, 206, 304, 400, 404, 500}[c-0x88]
	}
	if (c&0xC0 == 0x40 && c&0x3f == 8) || (c&0xF0 == 0 && c&0x0f == 8) {
		if off+1 < end {
			ln := int(p[off+1])
			if ln&0x80 == 0 && ln == 3 && off+5 <= end {
				if v, err := strconv.Atoi(string(p[off+2 : off+5])); err == nil {
					return v
				}
			}
		}
	}
	return -1
}

// start sends the client preface (SETTINGS: no push, 1 MB stream window; connection window +1 MB) and starts the read loop.
func (h *h2Conn) start() error {
	pre := append([]byte(nil), h2Preface...)
	settings := []byte{0, 2, 0, 0, 0, 0, 0, 4} // ENABLE_PUSH = 0, INITIAL_WINDOW_SIZE = rxWindow
	settings = append(settings, be32(h2RxWindow)...)
	pre = append(pre, h2Frame(0x4, 0, 0, settings)...)
	pre = append(pre, h2Frame(0x8, 0, 0, be32(h2RxWindow))...)
	pre = append(pre, h2Frame(0x6, 0, 0, make([]byte, 8))...) // PING: does this server answer them?
	if err := h.tcp.send(pre); err != nil {
		return err
	}
	go h.readLoop()
	return nil
}

// fail ends the connection with an error; every waiting reader / writer wakes up.
func (h *h2Conn) fail(e error) {
	h.mu.Lock()
	if h.dead {
		h.mu.Unlock()
		return
	}
	h.dead = true
	h.failure = e
	onFail := h.onFail
	h.mu.Unlock()
	h.winWake.set()
	onFail(e)
	h.tcp.close()
}

func (h *h2Conn) close() { h.fail(errEOF) }

func (h *h2Conn) failureErr() error { h.mu.Lock(); defer h.mu.Unlock(); return h.failure }

func (h *h2Conn) openStream(sid int) {
	h.mu.Lock()
	h.streamWin[sid] = h.peerInit
	h.mu.Unlock()
}

func (h *h2Conn) closeStream(sid int) {
	h.mu.Lock()
	delete(h.streamWin, sid)
	delete(h.credStream, sid)
	h.mu.Unlock()
}

func (h *h2Conn) sendHeaders(sid int, block []byte, end bool) error {
	flags := byte(0x4) // END_HEADERS
	if end {
		flags |= 0x1
	}
	return h.tcp.send(h2Frame(0x1, flags, sid, block))
}

// sendEnd is an empty DATA frame with END_STREAM (best effort).
func (h *h2Conn) sendEnd(sid int) { _ = h.tcp.send(h2Frame(0x0, 0x1, sid, nil)) }

// reserve waits (max 10 s) for n bytes of stream and connection send window and takes them.
func (h *h2Conn) reserve(sid, n int) (bool, error) {
	until := nowSec() + 10
	for {
		h.mu.Lock()
		if h.failure != nil {
			e := h.failure
			h.mu.Unlock()
			return false, e
		}
		sw, ok := h.streamWin[sid]
		if !ok {
			h.mu.Unlock()
			if sid != 1 {
				return false, nil // an upload POST the server already answered: stop sending it
			}
			return false, ajkErr("stream closed")
		}
		if h.connWin >= n && sw >= n {
			h.connWin -= n
			h.streamWin[sid] = sw - n
			h.mu.Unlock()
			return true, nil
		}
		h.mu.Unlock()
		if nowSec() > until {
			return false, ajkErr("HTTP/2 flow-control window stall")
		}
		h.winWake.wait(200 * time.Millisecond)
	}
}

// sendData sends DATA frames (flow controlled, split at the peer's max frame size, capped at 16 KB). prefix (the
// HEADERS frame of a new stream) goes out in the same write as the first DATA frame. Callers serialize per connection.
func (h *h2Conn) sendData(sid int, data []byte, end bool, prefix []byte) error {
	pos := 0
	pre := prefix
	for {
		h.mu.Lock()
		mf := h.peerMaxFr
		h.mu.Unlock()
		n := len(data) - pos
		if n > mf {
			n = mf
		}
		ok, err := h.reserve(sid, n)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		last := pos+n >= len(data)
		flags := byte(0)
		if end && last {
			flags = 0x1
		}
		out := append(pre, h2Frame(0x0, flags, sid, data[pos:pos+n])...)
		pre = nil
		if err := h.tcp.send(out); err != nil {
			return err
		}
		h.probeLater()
		pos += n
		if pos >= len(data) {
			return nil
		}
	}
}

// credit gives n consumed receive-window bytes back (batched). sid 0 = connection only.
func (h *h2Conn) credit(sid, n int) {
	if n <= 0 {
		return
	}
	h.mu.Lock()
	if h.dead {
		h.mu.Unlock()
		return
	}
	sendConn, sendStream := 0, 0
	h.credConn += n
	if h.credConn >= h2CreditBatch {
		sendConn = h.credConn
		h.credConn = 0
	}
	if _, open := h.streamWin[sid]; sid != 0 && open { // no stream update once the stream is closed
		c := h.credStream[sid] + n
		if c >= h2CreditBatch {
			sendStream = c
			delete(h.credStream, sid)
		} else {
			h.credStream[sid] = c
		}
	}
	h.mu.Unlock()
	var out []byte
	if sendConn > 0 {
		out = append(out, h2Frame(0x8, 0, 0, be32(sendConn))...)
	}
	if sendStream > 0 {
		out = append(out, h2Frame(0x8, 0, sid, be32(sendStream))...)
	}
	if len(out) > 0 {
		_ = h.tcp.send(out)
	}
}

func (h *h2Conn) readLoop() {
	err := func() error {
		for {
			hd, err := h.tcp.readFull(9)
			if err != nil {
				return err
			}
			ln := int(hd[0])<<16 | int(hd[1])<<8 | int(hd[2])
			typ, flags := hd[3], hd[4]
			sid := int(u32(hd, 5) & 0x7fffffff)
			if ln > 1<<24 {
				return ajkErr("HTTP/2 frame too large")
			}
			var pl []byte
			if ln > 0 {
				if pl, err = h.tcp.readFull(ln); err != nil {
					return err
				}
			}
			h.mu.Lock()
			h.rxSeq++
			h.since = time.Time{}
			if typ == 0x0 || typ == 0x1 {
				h.probed = false
			}
			onData, onHeaders, onReset := h.onData, h.onHeaders, h.onReset
			h.mu.Unlock()
			switch typ {
			case 0x0: // DATA
				off, pad := 0, 0
				if flags&0x8 != 0 && ln > 0 {
					pad = int(pl[0])
					off = 1
				}
				n := ln - off - pad
				if n < 0 {
					return ajkErr("HTTP/2 bad padding")
				}
				var payload []byte
				if n > 0 {
					payload = pl[off : off+n]
				}
				onData(sid, payload, ln, flags&0x1 != 0)
			case 0x1: // HEADERS
				off, end := 0, ln
				if flags&0x8 != 0 && ln > 0 {
					end -= int(pl[0])
					off = 1
				}
				if flags&0x20 != 0 {
					off += 5
				}
				st := -1
				if end > off && end <= ln {
					st = h2StatusOf(pl, off, end)
				}
				onHeaders(sid, st, flags&0x1 != 0)
			case 0x3: // RST_STREAM
				code := uint32(0xffffffff)
				if len(pl) >= 4 {
					code = u32(pl, 0)
				}
				onReset(sid, code)
			case 0x4: // SETTINGS
				if flags&0x1 == 0 {
					for i := 0; i+6 <= len(pl); i += 6 {
						id, val := u16(pl, i), int(u32(pl, i+2))
						switch {
						case id == 0x3:
							h.mu.Lock()
							h.maxStreams = min(val, 1<<20)
							onMax := h.onMaxStreams
							h.mu.Unlock()
							onMax(min(val, 1<<20))
						case id == 0x4: // INITIAL_WINDOW_SIZE moves every open stream window
							h.mu.Lock()
							d := val - h.peerInit
							h.peerInit = val
							for k, v := range h.streamWin {
								h.streamWin[k] = v + d
							}
							h.mu.Unlock()
							h.winWake.set()
						case id == 0x5 && val >= 16384 && val <= 16777215:
							h.mu.Lock()
							h.peerMaxFr = 16384
							h.mu.Unlock()
						}
					}
					if err := h.tcp.send(h2Frame(0x4, 0x1, 0, nil)); err != nil { // ACK
						return err
					}
				}
			case 0x6: // PING
				if flags&0x1 != 0 {
					h.mu.Lock()
					h.pong = true
					h.mu.Unlock()
				} else {
					if err := h.tcp.send(h2Frame(0x6, 0x1, 0, pl)); err != nil {
						return err
					}
				}
			case 0x7: // GOAWAY
				return ajkErr("HTTP/2 GOAWAY from server")
			case 0x8: // WINDOW_UPDATE
				if len(pl) >= 4 {
					inc := int(u32(pl, 0) & 0x7fffffff)
					h.mu.Lock()
					if sid == 0 {
						h.connWin += inc
					} else if w, ok := h.streamWin[sid]; ok {
						h.streamWin[sid] = w + inc
					}
					h.mu.Unlock()
					h.winWake.set()
				}
			}
		}
	}()
	h.fail(err)
}

// ---------------------------------------------------------------------- read buffer

type inboxItem struct {
	d      []byte
	credit int
}

// h2Inbox holds bytes received on an HTTP/2 stream (or a plain HTTP/1.1 body). Every item carries the flow-control
// credit of the DATA frame it came from; the credit goes back only when the item has been completely read.
type h2Inbox struct {
	m       monitor
	items   fifo[inboxItem]
	off     int
	total   int
	eof     bool
	err     error
	timeout time.Duration // only until the first data: the server never answered
	got     bool          // data has arrived: an idle connection stays open from now on
	grant   func(n int)
}

func newH2Inbox(timeout time.Duration, grant func(int)) *h2Inbox {
	return &h2Inbox{timeout: timeout, grant: grant}
}

func (b *h2Inbox) push(d []byte, credit int) {
	if len(d) == 0 {
		return
	}
	b.m.mu.Lock()
	if !b.eof {
		b.items.push(inboxItem{d, credit})
		b.total += len(d)
		b.got = true
		b.m.broadcastLocked()
	}
	b.m.mu.Unlock()
}

// finish is the end of the stream; the first call wins. nil is a clean end.
func (b *h2Inbox) finish(e error) {
	b.m.mu.Lock()
	if !b.eof {
		b.eof = true
		b.err = e
	}
	b.m.broadcastLocked()
	b.m.mu.Unlock()
}

// throttle waits while more than limit bytes are waiting to be read (plain HTTP/1.1 reader backpressure).
func (b *h2Inbox) throttle(limit int) {
	b.m.mu.Lock()
	b.m.waitLocked(func() bool { return b.total <= limit || b.eof }, time.Time{})
	b.m.mu.Unlock()
}

// deadlineLocked: a server that never answers is given up after timeout. A connection that worked may be quiet for as
// long as the app wants (push, chat, a game lobby): before, it was cut after 30 s (gRPC) / 60 s (XHTTP) of silence, so
// messages and notifications stopped until the app connected again. A dead path is found by TCP keep-alive.
func (b *h2Inbox) deadlineLocked() time.Time {
	if b.got {
		return time.Time{}
	}
	return time.Now().Add(b.timeout)
}

func (b *h2Inbox) endErrLocked() error {
	if b.err != nil {
		return b.err
	}
	if b.eof {
		return errEOF
	}
	return ajkErr("read timed out")
}

func (b *h2Inbox) readFull(n int) ([]byte, error) {
	if n <= 0 {
		return nil, nil
	}
	b.m.mu.Lock()
	b.m.waitLocked(func() bool { return b.total >= n || b.eof }, b.deadlineLocked())
	if b.total < n {
		e := b.endErrLocked()
		b.m.mu.Unlock()
		return nil, e
	}
	out := make([]byte, 0, n)
	give := 0
	for len(out) < n {
		it := b.items.a[b.items.head]
		k := n - len(out)
		if k > len(it.d)-b.off {
			k = len(it.d) - b.off
		}
		out = append(out, it.d[b.off:b.off+k]...)
		b.off += k
		if b.off >= len(it.d) {
			give += it.credit
			b.items.pop()
			b.off = 0
		}
	}
	b.total -= n
	b.m.broadcastLocked()
	b.m.mu.Unlock()
	if give > 0 {
		b.grant(give)
	}
	return out, nil
}

// readSome returns the rest of the oldest waiting item (at least one byte).
func (b *h2Inbox) readSome() ([]byte, error) {
	b.m.mu.Lock()
	b.m.waitLocked(func() bool { return b.total > 0 || b.eof }, b.deadlineLocked())
	if b.total == 0 {
		e := b.endErrLocked()
		b.m.mu.Unlock()
		return nil, e
	}
	it, _ := b.items.pop()
	out := it.d[b.off:]
	b.off = 0
	b.total -= len(out)
	b.m.broadcastLocked()
	b.m.mu.Unlock()
	if it.credit > 0 {
		b.grant(it.credit)
	}
	return out, nil
}
