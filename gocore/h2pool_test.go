package ajkcore

import (
	"bytes"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// xraySrv: XHTTP packet-up and gRPC "gun" like Xray, on Go's own HTTP/2 server; VLESS request, then echo.
type xraySrv struct {
	mu      sync.Mutex
	sess    map[string]*xraySess
	posts   atomic.Int32
	maxRef  atomic.Int32
	postLag time.Duration
}
type xraySess struct {
	mu   sync.Mutex
	pkts map[int][]byte
	next int
	wake chan struct{}
}

func vlessEcho(w io.Writer, fl func(), in func() ([]byte, bool)) {
	var head []byte
	started := false
	for {
		d, ok := in()
		if !ok {
			return
		}
		if !started { // ver uuid(16) addons(0) cmd [port(2) atyp ip(4)]
			head = append(head, d...)
			if len(head) < 19 || (head[18] != 3 && len(head) < 26) {
				continue
			}
			n := 26
			if head[18] == 3 {
				n = 19
			}
			d, started = head[n:], true
			w.Write([]byte{0, 0})
		}
		if len(d) > 0 {
			w.Write(d)
		}
		fl()
	}
}

func (x *xraySrv) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	fl := w.(http.Flusher).Flush
	if strings.HasSuffix(r.URL.Path, "/Tun") {
		w.Header().Set("content-type", "application/grpc")
		fl()
		gw := writerFunc(func(b []byte) (int, error) { // Hunk, < 128 bytes
			return w.Write(append([]byte{0, 0, 0, 0, byte(len(b) + 2), 0x0a, byte(len(b))}, b...))
		})
		vlessEcho(gw, fl, func() ([]byte, bool) {
			h := make([]byte, 7)
			if _, err := io.ReadFull(r.Body, h); err != nil {
				return nil, false
			}
			b := make([]byte, h[6])
			_, err := io.ReadFull(r.Body, b)
			return b, err == nil
		})
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	x.mu.Lock()
	s := x.sess[parts[1]]
	if s == nil {
		s = &xraySess{pkts: map[int][]byte{}, wake: make(chan struct{}, 1)}
		x.sess[parts[1]] = s
	}
	x.mu.Unlock()
	ref, _ := url.Parse(r.Referer())
	if n := len(ref.Query().Get("x_padding")); n < 100 || n > 1000 { // Xray refuses other lengths
		w.WriteHeader(400)
		return
	}
	if r.Method == "POST" {
		seq, _ := strconv.Atoi(parts[2])
		b, _ := io.ReadAll(r.Body)
		if len(b) < 200 {
			x.maxRef.Store(max(x.maxRef.Load(), int32(len(ref.Query().Get("x_padding")))))
		}
		x.posts.Add(1)
		s.mu.Lock()
		s.pkts[seq] = b
		s.mu.Unlock()
		select {
		case s.wake <- struct{}{}:
		default:
		}
		time.Sleep(x.postLag)
		return
	}
	w.WriteHeader(200)
	fl()
	vlessEcho(w, fl, func() ([]byte, bool) {
		for {
			s.mu.Lock()
			b, ok := s.pkts[s.next]
			if ok {
				delete(s.pkts, s.next)
				s.next++
			}
			s.mu.Unlock()
			if ok {
				return b, true
			}
			select {
			case <-s.wake:
			case <-r.Context().Done():
				return nil, false
			}
		}
	})
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

// mobileLink: a TCP relay with a one-way delay; black = swallows everything silently (a dropped NAT entry).
type mobileLink struct {
	ln    net.Listener
	black atomic.Bool
	conns atomic.Int32
}

func newMobileLink(t *testing.T, target string, oneWay time.Duration) *mobileLink {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	m := &mobileLink{ln: ln}
	pipe := func(dst, src net.Conn) {
		type it struct {
			b  []byte
			at time.Time
		}
		ch := make(chan it, 4096)
		go func() {
			for i := range ch {
				time.Sleep(time.Until(i.at))
				if !m.black.Load() {
					dst.Write(i.b)
				}
			}
			dst.Close()
		}()
		for {
			b := make([]byte, 16384)
			n, err := src.Read(b)
			if n > 0 {
				ch <- it{b[:n], time.Now().Add(oneWay)}
			}
			if err != nil {
				close(ch)
				return
			}
		}
	}
	go func() {
		for {
			a, err := ln.Accept()
			if err != nil {
				return
			}
			m.conns.Add(1)
			go func() {
				time.Sleep(2 * oneWay) // the TCP handshake's round trip
				b, err := net.Dial("tcp", target)
				if err != nil {
					a.Close()
					return
				}
				go pipe(a, b)
				pipe(b, a)
			}()
		}
	}()
	return m
}

func startXray(t *testing.T) (*xraySrv, string) {
	x := &xraySrv{sess: map[string]*xraySess{}}
	s := httptest.NewUnstartedServer(x)
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(func() { s.CloseClientConnections() })
	return x, s.Listener.Addr().String()
}

func v2Profile(netw string, l *mobileLink) Profile {
	p := defaultProfile()
	p.Type, p.Proto, p.Net, p.Path = "v2ray", "vless", netw, "/x"
	p.Security, p.Insecure, p.SNI = "tls", true, "example.com"
	p.Address, p.Port = "127.0.0.1", l.ln.Addr().(*net.TCPAddr).Port
	p.Secret = hex.EncodeToString(bytes.Repeat([]byte{7}, 16))
	return p
}

func firstByte(t *testing.T, c *ajkClient) (time.Duration, tcpTunnel) {
	t.Helper()
	t0 := time.Now()
	tun, err := c.openTCP("1.2.3.4", 80)
	if err != nil {
		t.Fatal(err)
	}
	if err := tun.write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for len(got) < 2 {
		d, err := tun.read()
		if err != nil || d == nil {
			t.Fatal("read:", err)
		}
		got = append(got, d...)
	}
	if string(got) != "hi" {
		t.Fatalf("echo %q", got)
	}
	return time.Since(t0), tun
}

func TestH2ReadyConnections(t *testing.T) {
	for _, netw := range []string{"xhttp", "grpc"} {
		_, addr := startXray(t)
		l := newMobileLink(t, addr, 50*time.Millisecond) // 100 ms round trip
		c := newClient(v2Profile(netw, l))
		cold, t1 := firstByte(t, c) // pool off
		t1.close()
		c.enablePool(true)
		time.Sleep(700 * time.Millisecond)
		warm, t2 := firstByte(t, c)
		t.Logf("%s, 100 ms link: new connection to first byte %d ms -> %d ms", netw, cold.Milliseconds(), warm.Milliseconds())
		if warm > cold-60*time.Millisecond {
			t.Error("ready connection not used")
		}
		t2.close()
		time.Sleep(600 * time.Millisecond)
		// another network: ready connections of the old one are not used, new ones open by themselves
		before := l.conns.Load()
		c.resetPool()
		time.Sleep(600 * time.Millisecond)
		if l.conns.Load() == before {
			t.Error("pool not refilled after a network change")
		}
		_, t3 := firstByte(t, c)
		t3.close()
		c.shutdown()
		if n := len(c.p.h2.conns); n != 0 {
			t.Error("connections left after stop:", n)
		}
	}
}

// 60 game packets per second while the answers to the uploads take 600 ms (weak signal): no packet waits for a slot.
func TestXhttpGamePackets(t *testing.T) {
	x, addr := startXray(t)
	x.postLag = 600 * time.Millisecond
	l := newMobileLink(t, addr, 10*time.Millisecond)
	p := v2Profile("xhttp", l)
	v, err := openV2(&p, false, "v1.mux.cool", 666, true)
	if err != nil {
		t.Fatal(err)
	}
	u := newXudp(v, randBytes(8), func(bool) {})
	defer u.close()
	var worst time.Duration
	for i := 0; i < 90; i++ {
		t0 := time.Now()
		if err := u.send(0x01020304, 5000, make([]byte, 60)); err != nil {
			t.Fatal(err)
		}
		worst = max(worst, time.Since(t0))
		time.Sleep(16 * time.Millisecond)
	}
	t.Logf("worst wait %v, padding max %d", worst, x.maxRef.Load())
	if worst > 300*time.Millisecond || x.maxRef.Load() > 160 {
		t.Error("game packets held back", worst, x.maxRef.Load())
	}
}

func TestH2DeadPath(t *testing.T) {
	t.Parallel()
	for _, netw := range []string{"xhttp", "grpc"} {
		t.Run(netw, func(t *testing.T) {
			t.Parallel()
			_, addr := startXray(t)
			l := newMobileLink(t, addr, 5*time.Millisecond)
			c := newClient(v2Profile(netw, l))
			_, tun := firstByte(t, c)
			defer tun.close()
			time.Sleep(13 * time.Second) // quiet but alive: stays open
			tun.write([]byte("a"))
			if d, err := tun.read(); err != nil || string(d) != "a" {
				t.Fatal("idle connection cut", err)
			}
			l.black.Store(true)
			t0 := time.Now()
			tun.write([]byte("b"))
			_, err := tun.read()
			t.Logf("dead path found after %v (%v)", time.Since(t0).Round(time.Second), err)
			if el := time.Since(t0); err == nil || el > 20*time.Second {
				t.Error("dead path not found", el, err)
			}
		})
	}
}
