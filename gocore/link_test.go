package ajkcore

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// raySrv: VLESS over TCP / WebSocket / HTTPUpgrade / plain XHTTP on one port (echo), closing a connection that sends no
// request within 4 s like Xray. AJK over HTTPUpgrade (/ajkup) and AJK XHTTP (/ajkx) go to the AJK test server.
type raySrv struct {
	ln    net.Listener
	ajk   *fakeServer
	mu    sync.Mutex
	conns []net.Conn
	early atomic.Int32 // connections closed by the 4 s rule
	ajkx  sync.Map     // XHTTP session -> *ajkxSess
}

type ajkxSess struct {
	mu   sync.Mutex
	pkts map[int][]byte
	next int
	w    *io.PipeWriter
	r    *io.PipeReader
}

func startRay(t *testing.T, secure bool) *raySrv {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if secure {
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{testCert(t, "example.com")}})
	}
	s := &raySrv{ln: ln, ajk: newFakeServer(t, true)}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, c)
			s.mu.Unlock()
			go s.serve(c)
		}
	}()
	return s
}

func (s *raySrv) killAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		c.Close()
	}
	s.conns = nil
}

func (s *raySrv) late(err error) {
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		s.early.Add(1)
	}
}

func (s *raySrv) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	b, err := r.Peek(1)
	if err != nil {
		s.late(err)
		return
	}
	first := func() { // the VLESS request is due within 4 s
		c.SetReadDeadline(time.Now().Add(4 * time.Second))
		if _, err := r.Peek(1); err != nil {
			s.late(err)
		}
		c.SetReadDeadline(time.Time{})
	}
	some := func() ([]byte, bool) {
		if _, err := r.Peek(1); err != nil {
			return nil, false
		}
		d := make([]byte, r.Buffered())
		_, err := io.ReadFull(r, d)
		return d, err == nil
	}
	if b[0] == 0 { // VLESS on the bare connection
		c.SetReadDeadline(time.Time{})
		vlessEcho(c, func() {}, some)
		return
	}
	for {
		req, err := http.ReadRequest(r)
		if err != nil {
			return
		}
		switch {
		case strings.HasPrefix(req.URL.Path, "/ajkx/"):
			if !s.ajkXhttp(c, r, req) {
				return
			}
			c.SetReadDeadline(time.Time{})
			continue
		case strings.HasPrefix(req.URL.Path, "/x/"): // V2RAY XHTTP stream-one: chunked both ways
			io.WriteString(c, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
			first()
			vlessEcho(writerFunc(func(d []byte) (int, error) {
				return c.Write([]byte(strconv.FormatInt(int64(len(d)), 16) + "\r\n" + string(d) + "\r\n"))
			}), func() {}, func() ([]byte, bool) {
				d := make([]byte, 16384)
				n, _ := req.Body.Read(d)
				return d[:n], n > 0
			})
		case req.URL.Path == "/ajkup":
			c.SetReadDeadline(time.Time{})
			io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			s.ajk.serveAjk(&srvWS{c: c, r: r, raw: true, out: c})
		case req.Header.Get("Sec-WebSocket-Key") != "":
			acc := base64.StdEncoding.EncodeToString(sha1Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + wsGUID)))
			io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+acc+"\r\n\r\n")
			first()
			ws := &srvWS{c: c, r: r}
			vlessEcho(writerFunc(func(d []byte) (int, error) { return len(d), ws.write(d) }), func() {}, func() ([]byte, bool) {
				d, err := ws.readFull(1)
				if err != nil {
					return nil, false
				}
				d = append(d, ws.cur...)
				ws.cur = nil
				return d, true
			})
		case req.Header.Get("Upgrade") != "":
			io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			first()
			vlessEcho(c, func() {}, some)
		}
		return
	}
}

func (s *raySrv) ajkXhttp(c net.Conn, r *bufio.Reader, req *http.Request) bool {
	parts := strings.Split(strings.Trim(req.URL.Path, "/"), "/")
	pr, pw := io.Pipe()
	v, _ := s.ajkx.LoadOrStore(parts[1], &ajkxSess{pkts: map[int][]byte{}, r: pr, w: pw})
	x := v.(*ajkxSess)
	if req.Method == "GET" {
		io.WriteString(c, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
		s.ajk.serveAjk(&srvWS{c: c, r: bufio.NewReader(x.r), raw: true, out: writerFunc(func(d []byte) (int, error) {
			return c.Write([]byte(strconv.FormatInt(int64(len(d)), 16) + "\r\n" + string(d) + "\r\n"))
		})})
		return false
	}
	seq, _ := strconv.Atoi(parts[2])
	b, err := io.ReadAll(req.Body)
	if err != nil {
		return false
	}
	x.mu.Lock()
	x.pkts[seq] = b
	for {
		d, ok := x.pkts[x.next]
		if !ok {
			break
		}
		delete(x.pkts, x.next)
		x.next++
		x.w.Write(d)
	}
	x.mu.Unlock()
	io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	return true
}

func rayProfile(netw string, secure bool, l *mobileLink) Profile {
	p := v2Profile(netw, l)
	if !secure {
		p.Security = "none"
	}
	return p
}

func ajkProfile(s *raySrv, typ, path string, secure bool, l *mobileLink) Profile {
	p := rayProfile("tcp", secure, l)
	p.Type, p.Path, p.Secret = typ, path, s.ajk.secret
	return p
}

type gameResult struct {
	rtt  []time.Duration // of every answered datagram
	sent int
	gap  time.Duration // longest time without an answer
}

func (g *gameResult) pct(q float64) time.Duration {
	if len(g.rtt) == 0 {
		return time.Hour
	}
	s := append([]time.Duration(nil), g.rtt...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[min(len(s)-1, int(q*float64(len(s))))]
}

// playGame sends one 64-byte datagram every 16 ms through the network stack to an echo server; at(i) runs before packet i.
func playGame(t *testing.T, p Profile, packets int, at func(i int)) *gameResult {
	c := newClient(p)
	res := &gameResult{sent: packets}
	var mu sync.Mutex
	sentAt := make([]time.Time, packets)
	var last time.Time
	st := newNetStack(func(b []byte) {
		if len(b) < 28+4 || b[9] != protoUDP {
			return
		}
		i := int(u32(b, 28))
		mu.Lock()
		if i < packets && !sentAt[i].IsZero() {
			now := time.Now()
			if i > 60 { // the first second (connecting) is not play
				res.rtt = append(res.rtt, now.Sub(sentAt[i]))
				if !last.IsZero() && now.Sub(last) > res.gap {
					res.gap = now.Sub(last)
				}
				last = now
			}
		}
		mu.Unlock()
	}, c)
	c.enablePool(true)
	time.Sleep(600 * time.Millisecond)
	defer func() { c.shutdown(); st.stop() }()
	for i := 0; i < packets; i++ {
		if at != nil {
			at(i)
		}
		d := make([]byte, 64)
		put32(d, 0, uint32(i))
		mu.Lock()
		sentAt[i] = time.Now()
		mu.Unlock()
		st.udpData(0x0AE90002, 50000, 0x01020304, 5000, d)
		time.Sleep(16 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	return &gameResult{rtt: append([]time.Duration(nil), res.rtt...), sent: packets, gap: res.gap}
}

func ms(d time.Duration) int64 { return d.Milliseconds() }
