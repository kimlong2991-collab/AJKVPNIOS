package ajkcore

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- fake upstream: TCP echoes, UDP answers "re:" + datagram
type echoTCP struct {
	mu   sync.Mutex
	q    [][]byte
	eof  bool
	wake chan struct{}
}

func (t *echoTCP) write(b []byte) error {
	t.mu.Lock()
	t.q = append(t.q, b)
	t.mu.Unlock()
	select {
	case t.wake <- struct{}{}:
	default:
	}
	return nil
}
func (t *echoTCP) shutdownOutput() error  { t.mu.Lock(); t.eof = true; t.mu.Unlock(); t.write(nil); return nil }
func (t *echoTCP) awaitConnected() error { return nil }
func (t *echoTCP) read() ([]byte, error) {
	for {
		t.mu.Lock()
		for len(t.q) > 0 {
			d := t.q[0]
			t.q = t.q[1:]
			if len(d) > 0 {
				t.mu.Unlock()
				return d, nil
			}
		}
		if t.eof {
			t.mu.Unlock()
			return nil, nil
		}
		t.mu.Unlock()
		<-t.wake
	}
}
func (t *echoTCP) close() {}

type echoUDP struct{ in chan []byte }

func (u *echoUDP) send(d []byte) error { u.in <- append([]byte("re:"), d...); return nil }
func (u *echoUDP) recv() ([]byte, error) {
	d, ok := <-u.in
	if !ok {
		return nil, nil
	}
	return d, nil
}
func (u *echoUDP) close() {}

type echoUp struct {
	mu   sync.Mutex
	tcp  []string
	udps int
}

func (u *echoUp) openTCP(h string, p int) (tcpTunnel, error) {
	u.mu.Lock()
	u.tcp = append(u.tcp, h+":"+strconv.Itoa(p))
	u.mu.Unlock()
	if p == 9 {
		return nil, errors.New("refused")
	}
	return &echoTCP{wake: make(chan struct{}, 1)}, nil
}
func (u *echoUp) openUDP(string, int) (udpTunnel, error) {
	u.mu.Lock()
	u.udps++
	u.mu.Unlock()
	return &echoUDP{in: make(chan []byte, 16)}, nil
}
func (u *echoUp) supportsCone() bool                    { return false }
func (u *echoUp) openCone([]byte) (*xudpConn, error)    { return nil, errors.New("no") }

// hevLogin does what hev does: greeting + login + request in ONE write (pipeline mode).
func hevLogin(t *testing.T, port int, user, pass string, req []byte) (net.Conn, []byte) {
	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	w := []byte{5, 1, 2, 1, byte(len(user))}
	w = append(w, user...)
	w = append(w, byte(len(pass)))
	w = append(w, pass...)
	w = append(w, req...)
	c.Write(w)
	r := make([]byte, 2+2+10)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, r); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	return c, r
}

func TestHevSocks(t *testing.T) {
	up := &echoUp{}
	var devMu sync.Mutex
	var device [][]byte
	st := newNetStack(func(b []byte) { devMu.Lock(); device = append(device, b); devMu.Unlock() }, up)
	defer st.stop()
	st.setAppleDirect(false)
	e := &Engine{stack: st}
	info := strings.Fields(e.StartSocks())
	if len(info) != 3 {
		t.Fatal("StartSocks:", info)
	}
	if !e.SocksReachable() {
		t.Fatal("own SOCKS5 server not reachable")
	}
	port, _ := strconv.Atoi(info[0])
	user, pass := info[1], info[2]

	// wrong password refused
	c0, _ := net.Dial("tcp", "127.0.0.1:"+info[0])
	c0.Write([]byte{5, 1, 2, 1, 3, 'a', 'j', 'k', 1, 'x'})
	r0 := make([]byte, 4)
	c0.SetReadDeadline(time.Now().Add(2 * time.Second))
	n0, _ := io.ReadAtLeast(c0, r0, 4)
	if n0 < 4 || r0[3] != 1 {
		t.Fatal("wrong password not refused", r0[:n0])
	}
	c0.Close()

	// CONNECT 93.184.216.34:443 + 2 MB echo through the upstream
	c, r := hevLogin(t, port, user, pass, []byte{5, 1, 0, 1, 93, 184, 216, 34, 1, 187})
	if r[1] != 2 || r[3] != 0 || r[5] != 0 {
		t.Fatal("connect reply", r)
	}
	data := bytes.Repeat([]byte("0123456789abcdef"), 1<<17)
	go func() { c.Write(data); c.(*net.TCPConn).CloseWrite() }()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	back, _ := io.ReadAll(c)
	c.Close()
	if !bytes.Equal(back, data) {
		t.Fatalf("echo: %d of %d bytes", len(back), len(data))
	}
	up.mu.Lock()
	first := up.tcp[0]
	up.mu.Unlock()
	if first != "93.184.216.34:443" || st.upBytes.Load() != int64(len(data)) || st.downBytes.Load() != int64(len(data)) {
		t.Fatal("upstream / counters", up.tcp, st.upBytes.Load(), st.downBytes.Load())
	}

	// refused target -> reply 5 at once
	c2, r2 := hevLogin(t, port, user, pass, []byte{5, 1, 0, 1, 10, 0, 0, 1, 0, 9})
	c2.Close()
	if r2[5] != 5 {
		t.Fatal("refused target", r2)
	}
	// IPv6 target -> refused at once (the tunnel is IPv4 only)
	c3, r3 := hevLogin(t, port, user, pass, append(append([]byte{5, 1, 0, 4}, make([]byte, 16)...), 1, 187))
	c3.Close()
	if r3[5] != 4 {
		t.Fatal("ipv6 not refused", r3)
	}

	// UDP ASSOCIATE: a game datagram and a DNS AAAA question, answered through the Go stack's own UDP path
	cu, ru := hevLogin(t, port, user, pass, []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	defer cu.Close()
	if ru[5] != 0 {
		t.Fatal("associate reply", ru)
	}
	relay := &net.UDPAddr{IP: net.IP(ru[8:12]), Port: int(binary.BigEndian.Uint16(ru[12:14]))}
	uc, _ := net.DialUDP("udp4", nil, relay)
	defer uc.Close()
	send := func(ip [4]byte, port int, payload []byte) {
		h := []byte{0, 0, 0, 1, ip[0], ip[1], ip[2], ip[3], byte(port >> 8), byte(port)}
		uc.Write(append(h, payload...))
	}
	recv := func() ([]byte, []byte) {
		b := make([]byte, 2048)
		uc.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := uc.Read(b)
		if err != nil {
			t.Fatal("udp answer:", err)
		}
		return b[4:10], b[10:n]
	}
	send([4]byte{8, 8, 4, 4}, 27015, []byte("ping"))
	from, d := recv()
	if string(d) != "re:ping" || !bytes.Equal(from, []byte{8, 8, 4, 4, 0x69, 0x87}) {
		t.Fatalf("game udp: %q from %v", d, from)
	}
	aaaa := []byte{0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'w', 'w', 'w', 6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 28, 0, 1}
	send([4]byte{8, 8, 8, 8}, 53, aaaa)
	from, d = recv()
	if len(d) < 12 || d[0] != 0xab || d[1] != 0xcd || d[2]&0x80 == 0 || d[7] != 0 || from[5] != 53 {
		t.Fatalf("dns AAAA answer: %v from %v", d, from)
	}
	// QUIC dropped (QUIC off): nothing comes back, nothing opened
	udps := func() int { up.mu.Lock(); defer up.mu.Unlock(); return up.udps }
	before := udps()
	send([4]byte{142, 250, 1, 1}, 443, []byte("quic"))
	time.Sleep(200 * time.Millisecond)
	if udps() != before {
		t.Fatal("QUIC must be dropped")
	}
	devMu.Lock()
	nd := len(device)
	devMu.Unlock()
	if nd != 0 {
		t.Fatal("nothing may go to the device in hev mode, got", nd)
	}
	// association closed -> its flows end
	cu.Close()
	time.Sleep(200 * time.Millisecond)
	st.mu.Lock()
	left := len(st.udpFlows)
	st.mu.Unlock()
	if left != 0 {
		t.Fatal("udp flows left after the association closed:", left)
	}
	// network change closes app connections; stop closes the server
	c4, _ := hevLogin(t, port, user, pass, []byte{5, 1, 0, 1, 1, 1, 1, 1, 1, 187})
	socksReset(st)
	c4.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c4.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection kept after a network change")
	}
	e.StopSocks()
	if e.SocksReachable() {
		t.Fatal("stopped server reported reachable")
	}
	if _, err := net.Dial("tcp", "127.0.0.1:"+info[0]); err == nil {
		t.Fatal("server still listening after stop")
	}
}
