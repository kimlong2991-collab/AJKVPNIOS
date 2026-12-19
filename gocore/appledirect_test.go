package ajkcore

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type refuseUp struct{ asked atomic.Int32 }

func (u *refuseUp) openTCP(string, int) (tcpTunnel, error) { u.asked.Add(1); return nil, errors.New("tunnel refused") }
func (u *refuseUp) openUDP(string, int) (udpTunnel, error) { u.asked.Add(1); return nil, errors.New("tunnel refused") }
func (u *refuseUp) supportsCone() bool                     { return false }
func (u *refuseUp) openCone([]byte) (*xudpConn, error)     { return nil, errors.New("no") }

func seg(src, dst uint32, sport, dport, flags int, seq, ack uint32, wnd int, opts, data []byte) []byte {
	hl := 20 + len(opts)
	b := make([]byte, 20+hl+len(data))
	ipHeader(b, len(b), 1, protoTCP, src, dst)
	put16(b, 20, sport)
	put16(b, 22, dport)
	put32(b, 24, seq)
	put32(b, 28, ack)
	b[32] = byte(hl / 4 << 4)
	b[33] = byte(flags)
	put16(b, 34, wnd)
	copy(b[40:], opts)
	copy(b[20+hl:], data)
	put16(b, 36, transportChecksum(b, protoTCP, src, dst, hl+len(data)))
	return b
}

func TestAppleDirect(t *testing.T) {
	if !dnsIsAppleDirect(dnsQ(1, "www.apple.com", 1)) || !dnsIsAppleDirect(dnsQ(1, "p23-contacts.icloud.com", 1)) ||
		dnsIsAppleDirect(dnsQ(1, "apple.com.evil.net", 1)) || dnsIsAppleDirect(dnsQ(1, "google.com", 1)) {
		t.Fatal("name match")
	}
	// the "real" app server Apple's name points at: 127.0.0.2:<port>, answers "hello"
	ln, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skip("no 127.0.0.2 here")
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("hello"))
			c.Close()
		}
	}()
	srvPort := ln.Addr().(*net.TCPAddr).Port
	// direct DNS server: answers every A question with 127.0.0.2
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer pc.Close()
	var asked atomic.Int32
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			asked.Add(1)
			r := append([]byte(nil), b[:n]...)
			r[2], r[3], r[7] = 0x81, 0x80, 1
			r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 2)
			pc.WriteTo(r, from)
		}
	}()
	old, oldB := dnsDirectPort, dnsDirectBackup
	dnsDirectPort, dnsDirectBackup = pc.LocalAddr().(*net.UDPAddr).Port, ""
	defer func() { dnsDirectPort, dnsDirectBackup = old, oldB }()

	up := &refuseUp{}
	cap := &capture{ch: make(chan []byte, 256)}
	st := newNetStack(cap.sink, up)
	defer st.stop()
	dIP := u32([]byte{127, 0, 0, 1}, 0)
	cIP := u32([]byte{10, 233, 0, 2}, 0)
	appIP := u32([]byte{127, 0, 0, 2}, 0)

	// 1) on: the lookup is answered directly and remembered
	st.dns.query(cIP, 5353, dIP, dnsQ(0x10, "www.apple.com", 1))
	cap.next(t, func(b []byte) bool { return len(b) > 28 && b[9] == 17 })
	if !st.direct.has(appIP) {
		t.Fatal("address not learned")
	}
	// 2) a TCP connection to it goes direct (the tunnel refuses everything)
	st.input(seg(cIP, appIP, 40001, srvPort, tcpSYN, 500, 0, 65535, []byte{2, 4, 5, 180}, nil))
	sa := cap.next(t, func(b []byte) bool { return len(b) >= 40 && b[9] == protoTCP && b[33]&tcpSYN != 0 })
	iss := u32(sa, 24)
	st.input(seg(cIP, appIP, 40001, srvPort, tcpACK, 501, iss+1, 65535, nil, nil))
	data := cap.next(t, func(b []byte) bool { return len(b) > 40 && b[9] == protoTCP && len(b)-20-int(b[32]>>4)*4 > 0 })
	if got := string(data[20+int(data[32]>>4)*4:]); got != "hello" {
		t.Fatalf("direct connection got %q", got)
	}
	if up.asked.Load() != 0 {
		t.Fatal("the tunnel was used")
	}
	// 3) off: Apple names are not answered directly and addresses are not direct any more
	st.setAppleDirect(false)
	n := asked.Load()
	st.dns.query(cIP, 5353, dIP, dnsQ(0x11, "www.apple.com", 1))
	time.Sleep(300 * time.Millisecond)
	if asked.Load() != n {
		t.Fatal("off: lookup still went direct")
	}
	if st.direct.has(appIP) || st.direct.has(u32([]byte{17, 1, 2, 3}, 0)) {
		t.Fatal("off: address still direct")
	}
}
