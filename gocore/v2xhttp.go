package ajkcore

import (
	"crypto/rand"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// v2XhttpStream is the Xray XHTTP client for V2RAY links (net=xhttp / splithttp).
//   - TLS: HTTP/2 packet-up on ONE connection. GET {path}{sid} is the downlink (stream 1), every upload packet is
//     POST {path}{sid}/{seq} (streams 3, 5, ...). Needs ALPN h2.
//   - Plain: HTTP/1.1 stream-one: a chunked POST up, the response body down.
//
// (The AJK server's own XHTTP transport is xhttp.go - a different wire protocol.)
type v2XhttpStream struct {
	h2    *h2Conn
	tcp   *tcpConn
	inbox *h2Inbox
	wmu   sync.Mutex

	mu          sync.Mutex
	closed      bool
	sessionPath string
	sessionQ    string
	authority   string
	sessionID   string
	seqNo       int
	nextStream  int
	maxInflight int // uploads waiting for their answer
	maxSmall    int // the same for small packets (games, voice): on a slow moment of a mobile link 16 is < 0.3 s of play
	inflight    map[int]bool
	getStatus   int
	headWake    *wakeFlag
	inflWake    *wakeFlag
}

func uuidV4() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func xhttpHeaders(method, pathq, scheme, authority, contentType string, contentLen int, small bool) []byte {
	var b []byte
	b = append(b, hpackLit(":method", method)...)
	b = append(b, hpackLit(":scheme", scheme)...)
	b = append(b, hpackLit(":path", pathq)...)
	b = append(b, hpackLit(":authority", authority)...)
	if contentType != "" {
		b = append(b, hpackLit("content-type", contentType)...)
	}
	if contentLen >= 0 {
		b = append(b, hpackLit("content-length", strconv.Itoa(contentLen))...)
	}
	b = append(b, hpackLit("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")...)
	// Xray default xPaddingBytes 100-1000, in the Referer query. Small packets use the short end: a 60-byte game
	// packet went up with ~550 bytes of padding, ten times its size on the weakest part of a mobile link.
	n := 100 + randIntn(901)
	if small {
		n = 100 + randIntn(60)
	}
	pad := strings.Repeat("X", n)
	sep := "?"
	if strings.Contains(pathq, "?") {
		sep = "&"
	}
	return append(b, hpackLit("referer", scheme+"://"+authority+pathq+sep+"x_padding="+pad)...)
}

func openV2Xhttp(p *Profile) (*v2XhttpStream, error) {
	path := p.Path
	if path == "" {
		path = "/"
	}
	query := ""
	if q := strings.IndexByte(path, '?'); q >= 0 {
		query, path = path[q:], path[:q]
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	// Xray normalizes the XHTTP path to end with "/"; "/xhttp" and "/xhttp/" are different routes there (404).
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}

	if p.isTLS() && !p.hasProxy() {
		if h2 := takeH2(p); h2 != nil {
			if st, err := openXhttpOn(p, h2, path, query, 4*time.Second); err == nil {
				return st, nil
			} // closed or lost in this moment: a new one
		}
		h2, err := dialH2(p)
		if err != nil {
			return nil, err
		}
		return openXhttpOn(p, h2, path, query, 15*time.Second)
	}

	c, err := transportConnect(p)
	if err != nil {
		return nil, err
	}
	req := "POST " + path + " HTTP/1.1\r\nHost: " + p.hostHeader() + "\r\nUser-Agent: Mozilla/5.0\r\n" +
		"Content-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
	if err := c.send(latin1Bytes(req)); err != nil {
		c.close()
		return nil, err
	}
	var head string
	if err := c.withDeadline(15, func() (e error) { head, e = c.readHead(); return }); err != nil {
		c.close()
		return nil, err
	}
	if !httpStatusIs(head, "200") {
		c.close()
		return nil, ajkErr("xhttp refused: " + headFirstLine(head))
	}
	chunked := strings.Contains(strings.ToLower(head), "transfer-encoding: chunked")
	st := &v2XhttpStream{tcp: c, inbox: newH2Inbox(60*time.Second, func(int) {})}
	go st.plainReader(chunked)
	return st, nil
}

// openXhttpOn starts an XHTTP session on an HTTP/2 connection and waits for the download answer.
func openXhttpOn(p *Profile, h2 *h2Conn, path, query string, wait time.Duration) (*v2XhttpStream, error) {
	st := &v2XhttpStream{h2: h2, nextStream: 3, maxInflight: 16, maxSmall: 16, inflight: map[int]bool{}, getStatus: -1,
		headWake: newWakeFlag(), inflWake: newWakeFlag()}
	st.inbox = newH2Inbox(60*time.Second, func(n int) { h2.credit(1, n) })
	st.sessionPath, st.sessionQ = path, query
	st.authority = p.hostHeader()
	if p.Port != 443 {
		st.authority += ":" + strconv.Itoa(p.Port)
	}
	st.sessionID = uuidV4()
	h2.openStream(1)
	if err := st.wire(); err != nil {
		return nil, err
	}
	if err := h2.sendHeaders(1, xhttpHeaders("GET", path+st.sessionID+query, "https", st.authority, "", -1, false), true); err != nil {
		h2.close()
		return nil, err
	}
	// Xray starts uploading only after the download request got its response headers
	st.headWake.wait(wait)
	if e := h2.failureErr(); e != nil {
		h2.close()
		return nil, e
	}
	st.mu.Lock()
	gs := st.getStatus
	st.mu.Unlock()
	if gs < 0 {
		h2.close()
		return nil, ajkErr("xhttp: no answer to the download request (server / CDN not routing this path)")
	}
	if gs != 200 {
		h2.close()
		s := "?"
		if gs > 0 {
			s = strconv.Itoa(gs)
		}
		return nil, ajkErr("xhttp download request refused: HTTP " + s)
	}
	return st, nil
}

func (s *v2XhttpStream) wire() error {
	h2 := s.h2
	return h2.bind(s.gotData, s.gotHeaders, func(sid int, code uint32) {
		if sid != 1 && code == 0 {
			s.release(sid) // server finished a POST early: fine
		} else {
			go h2.fail(ajkErr(fmt.Sprintf("xhttp rst_stream %d on stream %d", code, sid)))
		}
	}, func(n int) {
		s.mu.Lock()
		s.maxInflight = max(1, min(n-1, 16))
		s.maxSmall = max(1, min(n-1, 64))
		s.mu.Unlock()
		s.inflWake.set()
	}, func(e error) {
		s.inbox.finish(e)
		s.headWake.set()
		s.inflWake.set()
	})
}

func (s *v2XhttpStream) gotHeaders(sid, status int, end bool) {
	if sid == 1 {
		s.mu.Lock()
		if s.getStatus < 0 {
			if status > 0 {
				s.getStatus = status
			} else {
				s.getStatus = 0
			}
		}
		s.mu.Unlock()
		s.headWake.set()
		if end {
			s.h2.closeStream(1)
			s.inbox.finish(nil)
		}
		return
	}
	if status > 0 && status != 200 {
		go s.h2.fail(ajkErr("xhttp upload refused: HTTP " + strconv.Itoa(status)))
		return
	}
	if end {
		s.release(sid)
	}
}

func (s *v2XhttpStream) gotData(sid int, payload []byte, flowLen int, end bool) {
	if sid == 1 {
		if len(payload) == 0 {
			s.h2.credit(1, flowLen)
		} else {
			s.inbox.push(payload, flowLen)
		}
		if end {
			s.h2.closeStream(1)
			s.inbox.finish(nil)
		}
		return
	}
	s.h2.credit(0, flowLen) // body of a POST answer: count it, drop it
	if end {
		s.release(sid)
	}
}

func (s *v2XhttpStream) release(sid int) {
	s.mu.Lock()
	delete(s.inflight, sid)
	s.mu.Unlock()
	s.h2.closeStream(sid)
	s.inflWake.set()
}

func (s *v2XhttpStream) plainReader(chunked bool) {
	c := s.tcp
	err := func() error {
		if chunked {
			for {
				line, err := c.readLine()
				if err != nil {
					return err
				}
				if line == "" {
					continue
				}
				if semi := strings.IndexByte(line, ';'); semi >= 0 {
					line = line[:semi]
				}
				size, perr := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
				if perr != nil || size < 0 || size > 1<<24 {
					return ajkErr("xhttp bad chunk (server did not speak XHTTP)")
				}
				if size == 0 {
					for {
						l, err := c.readLine()
						if err != nil || l == "" {
							return nil
						}
					}
				}
				data, err := c.readFull(int(size))
				if err != nil {
					return err
				}
				if _, err := c.readFull(2); err != nil {
					return err
				}
				s.inbox.push(data, 0)
				s.inbox.throttle(1 << 20)
			}
		}
		for {
			d, err := c.readSome(16384)
			if err != nil {
				return err
			}
			s.inbox.push(d, 0)
			s.inbox.throttle(1 << 20)
		}
	}()
	s.inbox.finish(err)
}

// isAlive: a ready plain-HTTP session is still open (nothing has come or gone on it yet).
func (s *v2XhttpStream) isAlive() bool {
	s.mu.Lock()
	cl := s.closed
	s.mu.Unlock()
	s.inbox.m.mu.Lock()
	eof := s.inbox.eof
	s.inbox.m.mu.Unlock()
	return !cl && !eof
}

func (s *v2XhttpStream) readFull(n int) ([]byte, error) { return s.inbox.readFull(n) }
func (s *v2XhttpStream) readSome() ([]byte, error)      { return s.inbox.readSome() }

func (s *v2XhttpStream) write(b []byte) error {
	s.mu.Lock()
	cl := s.closed
	s.mu.Unlock()
	if cl {
		return ajkErr("stream closed")
	}
	if len(b) == 0 {
		return nil
	}
	s.wmu.Lock() // one writer: POST sequence numbers and stream ids stay in order
	defer s.wmu.Unlock()
	if s.h2 != nil {
		for pos := 0; pos < len(b); {
			c := len(b) - pos
			if c > 32768 {
				c = 32768
			}
			if err := s.postPacket(b[pos : pos+c]); err != nil {
				return err
			}
			pos += c
		}
		return nil
	}
	out := latin1Bytes(strconv.FormatInt(int64(len(b)), 16) + "\r\n")
	out = append(out, b...)
	out = append(out, 13, 10)
	return s.tcp.send(out)
}

// postPacket: one upload packet = one POST {path}{sessionId}/{seq}; packets go out in order, answers are not awaited.
func (s *v2XhttpStream) postPacket(data []byte) error {
	h2 := s.h2
	small := len(data) <= 1500
	until := nowSec() + 15
	for { // wait for a free stream slot
		s.mu.Lock()
		limit := s.maxInflight
		if small {
			limit = s.maxSmall
		}
		free := len(s.inflight) < limit
		cl := s.closed
		s.mu.Unlock()
		if cl {
			return ajkErr("stream closed")
		}
		if e := h2.failureErr(); e != nil {
			return e
		}
		if free {
			break
		}
		if nowSec() > until {
			return ajkErr("xhttp upload stall")
		}
		s.inflWake.wait(200 * time.Millisecond)
	}
	s.mu.Lock()
	sid := s.nextStream
	s.nextStream += 2
	seq := s.seqNo
	s.seqNo++
	s.inflight[sid] = true
	sp, sq, sd, au := s.sessionPath, s.sessionQ, s.sessionID, s.authority
	s.mu.Unlock()
	h2.openStream(sid)
	hd := xhttpHeaders("POST", sp+sd+"/"+strconv.Itoa(seq)+sq, "https", au, "application/octet-stream", len(data), small)
	return h2.sendData(sid, data, true, h2Frame(0x1, 0x4, sid, hd))
}

func (s *v2XhttpStream) close() {
	s.mu.Lock()
	was := s.closed
	s.closed = true
	s.mu.Unlock()
	if was {
		return
	}
	s.inbox.finish(nil)
	if s.h2 != nil {
		s.inflWake.set()
		s.h2.close() // the GET is half-closed; closing the socket ends everything
		return
	}
	go func() {
		_ = s.tcp.send([]byte("0\r\n\r\n"))
		s.tcp.close()
	}()
}
