package ajkcore

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// slowPorts answers every datagram, but only a number of them per port of the client: what a mobile network does with a long, busy UDP
// connection.
type slowPorts struct {
	c     *net.UDPConn
	mu    sync.Mutex
	seen  map[string]int
	most  atomic.Int64
	quiet atomic.Bool
}

func startSlowPorts(t *testing.T, most int64) *slowPorts {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &slowPorts{c: c, seen: map[string]int{}}
	s.most.Store(most)
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDP(b)
			if err != nil {
				return
			}
			s.mu.Lock()
			k := from.String()
			s.seen[k]++
			ok := int64(s.seen[k]) <= s.most.Load() && !s.quiet.Load()
			s.mu.Unlock()
			if ok {
				c.WriteToUDP(b[:n], from)
			}
		}
	}()
	return s
}

func (s *slowPorts) ports() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.seen) }

func TestUDPPorts(t *testing.T) {
	s := startSlowPorts(t, 1<<40)
	var got atomic.Int64
	u, err := newUDPPorts(s.c.LocalAddr().(*net.UDPAddr), func([]byte) { got.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	defer u.close()
	send := func(n int) (answers int64) {
		was := got.Load()
		for i := 0; i < n; i++ {
			u.send(make([]byte, 100))
			time.Sleep(2 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		return got.Load() - was
	}
	if n := send(200); n < 199 {
		t.Fatal("answers:", n)
	}
	if s.ports() != portsN {
		t.Error("ports:", s.ports())
	}
	u.renew()
	if n := send(20); n < 20 || s.ports() != 2*portsN {
		t.Error("another network:", n, s.ports())
	}
	// now the network cuts these ports: others must be in use soon, and all answers are back
	s.most.Store(10)
	s.mu.Lock()
	before := len(s.seen)
	s.mu.Unlock()
	end := time.Now().Add(15 * time.Second)
	for s.ports() == before && time.Now().Before(end) {
		send(20)
	}
	s.most.Store(1 << 40)
	if n := send(100); n < 99 {
		t.Error("the ports did not change:", n, s.ports())
	}
	// a server that is silent: not a new set of ports every moment
	s.quiet.Store(true)
	at := s.ports()
	for i := 0; i < 12; i++ {
		send(20)
		time.Sleep(400 * time.Millisecond)
	}
	if n := s.ports() - at; n > 3*portsN {
		t.Error("ports opened for a silent server:", n)
	}
}

// One VDNS server that does not answer must not hold up another one, and a network change ends the waiting at once.
func TestVayDeadServer(t *testing.T) {
	s := startSlowPorts(t, 0)
	prof := func(host string) *Profile {
		p := defaultProfile()
		p.Type, p.Host, p.DnsType, p.Resolver = "vaydns", host, "txt", s.c.LocalAddr().String()
		p.PubKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
		return &p
	}
	done := make(chan time.Duration, 3)
	for _, h := range []string{"a.example.com", "b.example.com", "a.example.com"} {
		go func() {
			t0 := time.Now()
			if _, err := vayOpen(prof(h)); err == nil {
				t.Error("opened without a server")
			}
			done <- time.Since(t0)
		}()
	}
	time.Sleep(500 * time.Millisecond)
	vayDns.mu.Lock()
	n := 0
	for _, x := range vayDns.slots {
		x.mu.Lock()
		if x.opening != nil {
			n++
		}
		x.mu.Unlock()
	}
	vayDns.mu.Unlock()
	if n != 2 {
		t.Error("servers being opened at the same time:", n)
	}
	// the VPN's own server is left alone when tests are cleaned up
	vayKeep(prof("a.example.com"))
	vayResetUnused(nil)
	vayDns.mu.Lock()
	if len(vayDns.slots) != 1 {
		t.Error("left:", len(vayDns.slots))
	}
	vayDns.mu.Unlock()
	vayRelease(prof("a.example.com"))
	vayDns.mu.Lock()
	if len(vayDns.slots) != 0 || len(vayDns.kept) != 0 {
		t.Error("left:", len(vayDns.slots), len(vayDns.kept))
	}
	vayDns.mu.Unlock()
	for i := 0; i < 3; i++ {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("still waiting for a server nobody needs any more")
		}
	}
}

// The server may send about twice what the link carries in one round trip: enough for full speed, and no queue of seconds.
func TestVayPace(t *testing.T) {
	run := func(perSecond, rtt int32) int {
		k := newVayKcp(1, 200)
		k.setWindow(vayKcpSndWindow, vayKcpRcvWindow)
		for now := int32(10); now < 5000; now += 10 {
			k.pace.sample(rtt+now%30, now)
			k.pace.segs += int(perSecond / 100)
			k.pace.bytes += int(perSecond / 100 * 1100)
			k.pace.step(now)
		}
		if w := k.wndUnused(); w != k.pace.lim {
			t.Error("window", w, "limit", k.pace.lim)
		}
		return k.pace.lim
	}
	if w := run(900, 90); w < 180 || w > 300 { // 8 Mbit/s
		t.Error("weak link:", w)
	}
	if w := run(7000, 50); w < 700 || w > 900 { // 60 Mbit/s
		t.Error("4G:", w)
	}
	if w := run(30000, 80); w != vayKcpRcvWindow {
		t.Error("fast link:", w)
	}
	var p vayPace
	if p.streamWindow(1) != smuxMaxStreamBf {
		t.Error("nothing known yet:", p.streamWindow(1))
	}
}
