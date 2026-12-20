package ajkcore

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// fake upstream: dials directly (stands in for the VPN server)
type directUp struct{}

type netTun struct{ c net.Conn }

func (t *netTun) write(b []byte) error { _, err := t.c.Write(b); return err }
func (t *netTun) shutdownOutput() error {
	if tc, ok := t.c.(*net.TCPConn); ok {
		return tc.CloseWrite()
	}
	return nil
}
func (t *netTun) awaitConnected() error { return nil }
func (t *netTun) read() ([]byte, error) {
	b := make([]byte, 4096)
	n, err := t.c.Read(b)
	if n > 0 {
		return b[:n], nil
	}
	if errors.Is(err, io.EOF) {
		return nil, nil
	}
	return nil, err
}
func (t *netTun) close() { t.c.Close() }

func (directUp) openTCP(h string, p int) (tcpTunnel, error) {
	c, err := net.Dial("tcp", net.JoinHostPort(h, itoa(p)))
	if err != nil {
		return nil, err
	}
	return &netTun{c}, nil
}
func (directUp) openUDP(string, int) (udpTunnel, error) { return nil, errors.New("no") }
func (directUp) supportsCone() bool                     { return false }
func (directUp) openCone([]byte) (*xudpConn, error)     { return nil, errors.New("no") }

func itoa(i int) string { return strings.TrimSpace(strings.Repeat(" ", 0) + func() string { return fmtInt(i) }()) }
func fmtInt(i int) string {
	if i == 0 {
		return "0"
	}
	s := ""
	for i > 0 {
		s = string(rune('0'+i%10)) + s
		i /= 10
	}
	return s
}

func TestShare(t *testing.T) {
	// origin: echo-ish HTTP server
	ol, _ := net.Listen("tcp4", "127.0.0.1:0")
	go func() {
		for {
			c, err := ol.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				l, _ := r.ReadString('\n')
				for {
					h, _ := r.ReadString('\n')
					if h == "\r\n" || h == "" {
						break
					}
				}
				body := "GOT " + strings.TrimSpace(l)
				io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: "+fmtInt(len(body))+"\r\n\r\n"+body)
			}(c)
		}
	}()
	oport := ol.Addr().(*net.TCPAddr).Port
	s, err := startShare(directUp{}, func(int, int) {})
	if err != nil {
		t.Fatal(err)
	}
	defer s.stop()
	px := "127.0.0.1:1082"
	// 1. plain HTTP
	c, _ := net.Dial("tcp", px)
	io.WriteString(c, "GET http://127.0.0.1:"+fmtInt(oport)+"/hello?x=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Connection: keep-alive\r\n\r\n")
	c.SetDeadline(time.Now().Add(3 * time.Second))
	b, _ := io.ReadAll(c)
	if !strings.Contains(string(b), "GOT GET /hello?x=1 HTTP/1.1") {
		t.Fatalf("http: %q", b)
	}
	// 2. CONNECT
	c, _ = net.Dial("tcp", px)
	io.WriteString(c, "CONNECT 127.0.0.1:"+fmtInt(oport)+" HTTP/1.1\r\nHost: x\r\n\r\n")
	r := bufio.NewReader(c)
	l, _ := r.ReadString('\n')
	if !strings.Contains(l, "200") {
		t.Fatalf("connect: %q", l)
	}
	r.ReadString('\n')
	io.WriteString(c, "GET /tls HTTP/1.1\r\n\r\n")
	c.SetDeadline(time.Now().Add(3 * time.Second))
	b, _ = io.ReadAll(r)
	if !strings.Contains(string(b), "GOT GET /tls") {
		t.Fatalf("connect body: %q", b)
	}
	// 3. SOCKS5
	c, _ = net.Dial("tcp", px)
	c.Write([]byte{5, 1, 0})
	rb := make([]byte, 2)
	io.ReadFull(c, rb)
	c.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, byte(oport >> 8), byte(oport)})
	rb = make([]byte, 10)
	io.ReadFull(c, rb)
	if rb[1] != 0 {
		t.Fatalf("socks rep %v", rb)
	}
	io.WriteString(c, "GET /s HTTP/1.1\r\n\r\n")
	c.SetDeadline(time.Now().Add(3 * time.Second))
	b, _ = io.ReadAll(c)
	if !strings.Contains(string(b), "GOT GET /s") {
		t.Fatalf("socks body %q", b)
	}
	// 4. PAC
	c, _ = net.Dial("tcp", px)
	io.WriteString(c, "GET /proxy.pac HTTP/1.1\r\nHost: 172.20.10.1:1082\r\n\r\n")
	c.SetDeadline(time.Now().Add(3 * time.Second))
	b, _ = io.ReadAll(c)
	if !strings.Contains(string(b), "PROXY 172.20.10.1:1082") {
		t.Fatalf("pac %q", b)
	}
	t.Log(string(b))
}

type udpEcho struct{ c *net.UDPConn }

func (u *udpEcho) send(d []byte) error { _, err := u.c.Write(d); return err }
func (u *udpEcho) recv() ([]byte, error) {
	b := make([]byte, 2048)
	n, err := u.c.Read(b)
	if err != nil {
		return nil, err
	}
	return b[:n], nil
}
func (u *udpEcho) close() { u.c.Close() }

type udpUp struct{ directUp }

func (udpUp) openUDP(h string, p int) (udpTunnel, error) {
	a, _ := net.ResolveUDPAddr("udp4", net.JoinHostPort(h, fmtInt(p)))
	c, err := net.DialUDP("udp4", nil, a)
	if err != nil {
		return nil, err
	}
	return &udpEcho{c}, nil
}

func TestShareUDP(t *testing.T) {
	// UDP echo origin
	ol, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, err := ol.ReadFromUDP(b)
			if err != nil {
				return
			}
			ol.WriteToUDP(append([]byte("ECHO "), b[:n]...), a)
		}
	}()
	op := ol.LocalAddr().(*net.UDPAddr).Port
	s, err := startShare(udpUp{}, func(int, int) {})
	if err != nil {
		t.Fatal(err)
	}
	defer s.stop()
	// login with a password (like AJKVPN's socks5 client with a user set)
	c, _ := net.Dial("tcp", "127.0.0.1:1082")
	c.Write([]byte{5, 1, 2})
	r := make([]byte, 2)
	io.ReadFull(c, r)
	if r[1] != 2 {
		t.Fatalf("method %v", r)
	}
	c.Write([]byte{1, 1, 'u', 1, 'p'})
	io.ReadFull(c, r)
	c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	rb := make([]byte, 10)
	io.ReadFull(c, rb)
	if rb[1] != 0 {
		t.Fatalf("assoc %v", rb)
	}
	relay := &net.UDPAddr{IP: net.IP(rb[4:8]), Port: int(rb[8])<<8 | int(rb[9])}
	u, _ := net.DialUDP("udp4", nil, relay)
	for i := 0; i < 3; i++ {
		pkt := append([]byte{0, 0, 0, 1, 127, 0, 0, 1, byte(op >> 8), byte(op)}, []byte("game"+fmtInt(i))...)
		u.Write(pkt)
		u.SetReadDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 2048)
		n, err := u.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		if string(b[10:n]) != "ECHO game"+fmtInt(i) || b[3] != 1 {
			t.Fatalf("got %q", b[:n])
		}
	}
	c.Close()
	time.Sleep(100 * time.Millisecond)
}
