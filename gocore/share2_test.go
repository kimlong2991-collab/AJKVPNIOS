package ajkcore

import (
	"net"
	"testing"
	"time"
)

// AJKVPN's own SOCKS5 client (server type socks5) through the hotspot share: TCP and UDP
func TestShareWithOwnClient(t *testing.T) {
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
	p := Profile{Type: "socks5", Address: "127.0.0.1", Port: 1082}
	u, err := socksOpenUDP(&p, "127.0.0.1", op)
	if err != nil {
		t.Fatal(err)
	}
	defer u.close()
	u.send([]byte("hello"))
	ch := make(chan string, 1)
	go func() { d, _ := u.recv(); ch <- string(d) }()
	select {
	case got := <-ch:
		if got != "ECHO hello" {
			t.Fatalf("got %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout")
	}
}
