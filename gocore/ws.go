package ajkcore

import (
	"encoding/base64"
	"strings"
	"sync"
	"time"
)

// wsStream is a client side WebSocket (RFC 6455) carrying binary frames (ajk/transport.py WSStream).
type wsStream struct {
	c      *tcpConn
	rmu    sync.Mutex
	cur    []byte
	wmu    sync.Mutex
	cmu    sync.Mutex
	closed bool
}

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// errUpgradeRefused: the server (or a CDN in front of it) did not switch protocols. XHTTP can be used instead.
type errUpgradeRefused struct{ msg string }

func (e *errUpgradeRefused) Error() string { return e.msg }

func openWS(p *Profile) (*wsStream, error) {
	key := base64.StdEncoding.EncodeToString(randBytes(16))
	link, err := transportDial(p, key)
	if err != nil {
		return nil, err
	}
	c := link.conn
	head := link.head
	if head != "" { // the handshake went out inside the payload
		if link.key != "" {
			key = link.key
		}
	} else {
		scheme := "http://"
		if p.isTLS() {
			scheme = "https://"
		}
		req := "GET " + p.Path + " HTTP/1.1\r\nHost: " + p.hostHeader() + "\r\nUpgrade: websocket\r\n" +
			"Connection: Upgrade\r\nSec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n" +
			"Origin: " + scheme + p.hostHeader() + "\r\n" +
			"Pragma: no-cache\r\nCache-Control: no-cache\r\n" +
			"User-Agent: Mozilla/5.0\r\n\r\n"
		if err := c.send(latin1Bytes(req)); err != nil {
			c.close()
			return nil, err
		}
		if err := c.withDeadline(15, func() (e error) { head, e = c.readHead(); return }); err != nil {
			c.close()
			return nil, err
		}
	}
	if !httpStatusIs(head, "101") {
		c.close()
		return nil, &errUpgradeRefused{"websocket upgrade refused: " + headFirstLine(head)}
	}
	accept := base64.StdEncoding.EncodeToString(sha1Sum([]byte(key + wsGUID)))
	if !strings.Contains(head, accept) {
		c.close()
		return nil, ajkErr("bad websocket accept key")
	}
	return &wsStream{c: c}, nil
}

func wsFrame(op byte, payload []byte) []byte {
	n := len(payload)
	f := make([]byte, 0, n+14)
	f = append(f, 0x80|op)
	switch {
	case n < 126:
		f = append(f, 0x80|byte(n))
	case n < 65536:
		f = append(f, 0x80|126, byte(n>>8), byte(n))
	default:
		f = append(f, 0x80|127)
		for i := 7; i >= 0; i-- {
			f = append(f, byte(uint64(n)>>(8*uint(i))))
		}
	}
	mk := randBytes(4)
	f = append(f, mk...)
	for i, b := range payload {
		f = append(f, b^mk[i&3])
	}
	return f
}

// fill reads frames until a data frame arrives (caller holds rmu).
func (w *wsStream) fill() error {
	for {
		h, err := w.c.readFull(2)
		if err != nil {
			return err
		}
		op := h[0] & 0x0f
		ln := uint64(h[1] & 0x7f)
		if ln == 126 {
			e, err := w.c.readFull(2)
			if err != nil {
				return err
			}
			ln = uint64(u16(e, 0))
		} else if ln == 127 {
			e, err := w.c.readFull(8)
			if err != nil {
				return err
			}
			ln = 0
			for _, x := range e {
				ln = ln<<8 | uint64(x)
			}
		}
		if ln > 1<<24 {
			return ajkErr("ws frame too large")
		}
		var mk []byte
		if h[1]&0x80 != 0 {
			if mk, err = w.c.readFull(4); err != nil {
				return err
			}
		}
		var data []byte
		if ln > 0 {
			if data, err = w.c.readFull(int(ln)); err != nil {
				return err
			}
		}
		if mk != nil {
			for i := range data {
				data[i] ^= mk[i&3]
			}
		}
		switch op {
		case 0x0, 0x1, 0x2:
			if len(data) == 0 {
				continue
			}
			w.cur = data
			return nil
		case 0x8:
			return ajkErr("websocket closed by server")
		case 0x9:
			w.wmu.Lock()
			err := w.c.send(wsFrame(0xA, data))
			w.wmu.Unlock()
			if err != nil {
				return err
			}
		}
	}
}

func (w *wsStream) readFull(n int) ([]byte, error) {
	w.rmu.Lock()
	defer w.rmu.Unlock()
	out := make([]byte, 0, n)
	for len(out) < n {
		if len(w.cur) == 0 {
			if err := w.fill(); err != nil {
				return nil, err
			}
		}
		k := n - len(out)
		if k > len(w.cur) {
			k = len(w.cur)
		}
		out = append(out, w.cur[:k]...)
		w.cur = w.cur[k:]
	}
	return out, nil
}

func (w *wsStream) readSome() ([]byte, error) {
	w.rmu.Lock()
	defer w.rmu.Unlock()
	if len(w.cur) == 0 {
		if err := w.fill(); err != nil {
			return nil, err
		}
	}
	out := w.cur
	w.cur = nil
	return out, nil
}

func (w *wsStream) write(b []byte) error {
	w.cmu.Lock()
	cl := w.closed
	w.cmu.Unlock()
	if cl {
		return ajkErr("stream closed")
	}
	f := wsFrame(0x2, b)
	w.wmu.Lock()
	defer w.wmu.Unlock()
	return w.c.send(f)
}

func (w *wsStream) close() {
	w.cmu.Lock()
	was := w.closed
	w.closed = true
	w.cmu.Unlock()
	if was {
		return
	}
	go func() {
		_ = w.c.c.SetWriteDeadline(time.Now().Add(time.Second)) // a writer stuck on a dead path lets go
		w.wmu.Lock()
		_ = w.c.send(wsFrame(0x8, nil))
		w.wmu.Unlock()
		w.c.close()
	}()
}
