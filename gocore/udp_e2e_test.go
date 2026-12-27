package ajkcore

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Against a real rpanel UDP inbound: AJK_UDP_PORTS=20000-20199 AJK_UDP_SECRET=... AJK_UDP_OBFS=... go test -run UDPServer
func udpTestProfile(t *testing.T) Profile {
	r := os.Getenv("AJK_UDP_PORTS")
	if r == "" {
		t.Skip("no server given")
	}
	p := defaultProfile()
	p.Type, p.Address, p.Ports = "udp", "127.0.0.1", r
	if a := os.Getenv("AJK_UDP_HOST"); a != "" {
		p.Address = a
	}
	p.Secret, p.Obfs, p.Verify = os.Getenv("AJK_UDP_SECRET"), os.Getenv("AJK_UDP_OBFS"), os.Getenv("AJK_UDP_NAME")
	p.Port, _ = p.portRange()
	return p
}

// a TCP server: 8 bytes = how much it sends (then it waits for the end); 0 = it counts what comes and answers with the sum.
func udpTestTCP(t *testing.T) (string, int) {
	ip := "127.0.0.1"
	if a := os.Getenv("AJK_UDP_BACK"); a != "" {
		ip = a
	}
	ln, err := net.Listen("tcp", ip+":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var h [8]byte
				if _, err := io.ReadFull(c, h[:]); err != nil {
					return
				}
				n := int64(binary.BigEndian.Uint64(h[:]))
				if n == 0 {
					k, _ := io.Copy(io.Discard, c)
					fmt.Fprint(c, k)
					return
				}
				b := make([]byte, 64<<10)
				for i := range b {
					b[i] = byte(i * 7)
				}
				for n > 0 {
					k, err := c.Write(b[:min(n, int64(len(b)))])
					if err != nil {
						return
					}
					n -= int64(k)
				}
			}()
		}
	}()
	return ip, ln.Addr().(*net.TCPAddr).Port
}

func udpDown(c *ajkClient, host string, port int, n int64, got *atomic.Int64) error {
	t, err := c.openTCP(host, port)
	if err != nil {
		return err
	}
	defer t.close()
	if err := t.write(binary.BigEndian.AppendUint64(nil, uint64(n))); err != nil {
		return err
	}
	at := int64(0)
	for {
		d, err := t.read()
		if err != nil {
			return err
		}
		if d == nil {
			break
		}
		for i := range d {
			if d[i] != byte((at+int64(i))%(64<<10)*7) {
				return fmt.Errorf("wrong byte at %d", at+int64(i))
			}
		}
		at += int64(len(d))
		if got != nil {
			got.Add(int64(len(d)))
		}
	}
	if at != n {
		return fmt.Errorf("%d of %d bytes", at, n)
	}
	return nil
}

func TestUDPServer(t *testing.T) {
	p := udpTestProfile(t)
	host, port := udpTestTCP(t)
	c := newClient(p)
	defer c.shutdown()
	t0 := time.Now()
	if err := udpDown(c, host, port, 3000, nil); err != nil {
		t.Fatal(err)
	}
	t.Logf("first page %v, rtt %d ms", time.Since(t0), c.link.rttMs())
	t0 = time.Now()
	if err := udpDown(c, host, port, 60<<20, nil); err != nil {
		t.Fatal(err)
	}
	t.Logf("60 MB down: %.0f Mbit/s", 60*8.39/time.Since(t0).Seconds())

	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := udpDown(c, host, port, int64(1+i*77777), nil); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	u, err := c.openTCP(host, port)
	if err != nil {
		t.Fatal(err)
	}
	t0 = time.Now()
	_ = u.write(make([]byte, 8))
	for i := 0; i < 30<<20; i += 1 << 16 {
		if err := u.write(make([]byte, 1<<16)); err != nil {
			t.Fatal(err)
		}
	}
	_ = u.shutdownOutput()
	d, err := u.read()
	if err != nil || string(d) != strconv.Itoa(30<<20) {
		t.Fatalf("upload: %q %v", d, err)
	}
	u.close()
	t.Logf("30 MB up: %.0f Mbit/s", 30*8.39/time.Since(t0).Seconds())

	// a closed port must be told
	x, err := c.openTCP(host, 1)
	if err == nil {
		err = x.awaitConnected()
		x.close()
	}
	if err == nil {
		t.Error("connected to a closed port")
	}

	// datagrams, small and in pieces
	echo, err := net.ListenPacket("udp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 65536)
		for {
			n, a, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(b[:n], a)
		}
	}()
	f, err := c.openUDP(host, echo.LocalAddr().(*net.UDPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 60, 1100, 1300, 9000, 300} {
		q := randBytes(n)
		_ = f.send(q)
		r, err := f.recv()
		if err != nil || !bytes.Equal(q, r) {
			t.Fatalf("datagram of %d: %d %v", n, len(r), err)
		}
	}
	f.close()
	ms, err := c.latency(5 * time.Second)
	t.Logf("latency %d ms %v", ms, err)
	c.link.mu.Lock()
	s := c.link.live.Load().s
	if s.held != 0 || s.extra != 0 || s.queuedOut != 0 || len(s.streams) != 0 || len(s.flows) != 0 {
		t.Errorf("left over: held %d extra %d out %d streams %d flows %d", s.held, s.extra, s.queuedOut, len(s.streams), len(s.flows))
	}
	c.link.mu.Unlock()
}

// Speed of every second with 3 downloads at once, and a small new connection each second: AJK_UDP_SECS=20
func TestUDPSeconds(t *testing.T) {
	p := udpTestProfile(t)
	secs, _ := strconv.Atoi(os.Getenv("AJK_UDP_SECS"))
	if secs == 0 {
		t.Skip("no time given")
	}
	debug.SetMemoryLimit(32 << 20)
	host, port := udpTestTCP(t)
	c := newClient(p)
	defer c.shutdown()
	var got atomic.Int64
	var stop atomic.Bool
	for i := 0; i < 3; i++ {
		go func() {
			for !stop.Load() {
				if err := udpDown(c, host, port, 4<<30, &got); err != nil && !stop.Load() {
					t.Logf("broken: %v", err)
					time.Sleep(300 * time.Millisecond)
				}
			}
		}()
	}
	var speed, page []string
	last, heap := int64(0), uint64(0)
	for i := 0; i < secs; i++ {
		var ms atomic.Int64
		ms.Store(-1)
		go func() {
			t0 := time.Now()
			if udpDown(c, host, port, 3000, nil) == nil {
				ms.Store(time.Since(t0).Milliseconds())
			}
		}()
		time.Sleep(time.Second)
		n := got.Load()
		speed = append(speed, strconv.FormatInt((n-last)*8/1e6, 10))
		last = n
		if m := ms.Load(); m < 0 {
			page = append(page, "X")
		} else {
			page = append(page, strconv.FormatInt(m, 10))
		}
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		heap = max(heap, m.HeapInuse)
	}
	stop.Store(true)
	c.link.mu.Lock()
	w := c.link.ways
	t.Logf("Mbit/s %v\n page ms %v\n spray=%d look=%d ways=%d cuts=%d rolled=%d budget=%dK heap=%d MB", speed, page, w.spray, w.look, len(w.good), w.cuts,
		w.rolled, w.budget>>10, heap>>20)
	c.link.mu.Unlock()
}

// The test starts and stops the server itself: AJK_UDP_CMD="/path/server ports"
func TestUDPRecovery(t *testing.T) {
	p := udpTestProfile(t)
	cmd := strings.Fields(os.Getenv("AJK_UDP_CMD"))
	if len(cmd) == 0 {
		t.Skip("no server program given")
	}
	run := func() *exec.Cmd {
		x := exec.Command(cmd[0], cmd[1:]...)
		if err := x.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(500 * time.Millisecond)
		return x
	}
	kill := func(x *exec.Cmd) { _ = x.Process.Kill(); _ = x.Wait() }
	host, port := udpTestTCP(t)
	x := run()
	defer func() { kill(x) }()

	bad := p
	bad.Verify = "other.example.com"
	b := newClient(bad)
	_, err := b.probe(host, port, 5*time.Second)
	t.Logf("wrong name: %v", err)
	if err == nil {
		t.Error("a wrong name was accepted")
	}
	b.shutdown()
	bad = p
	bad.Secret = "nobody"
	b = newClient(bad)
	t0 := time.Now()
	_, err = b.probe(host, port, 12*time.Second)
	t.Logf("wrong secret after %v: %v", time.Since(t0).Round(100*time.Millisecond), err)
	b.shutdown()

	c := newClient(p)
	defer c.shutdown()
	quiet := make(chan time.Time, 4)
	c.link.onQuiet = func() { quiet <- time.Now() }

	// the network changes in the middle of a download: it goes on
	var got atomic.Int64
	done := make(chan error, 1)
	go func() { done <- udpDown(c, host, port, 300<<20, &got) }()
	for i := 0; i < 3; i++ {
		for n := got.Load(); got.Load() < n+20<<20; {
			time.Sleep(time.Millisecond)
		}
		c.resetPool()
	}
	if err := <-done; err != nil {
		t.Errorf("download over a network change: %v", err)
	}

	// the server is restarted
	u, _ := c.openTCP(host, port)
	_ = u.write(binary.BigEndian.AppendUint64(nil, 4<<30))
	_, _ = u.read()
	kill(x)
	x = run()
	t0 = time.Now()
	if err := udpDown(c, host, port, 100000, nil); err != nil { // the first may still end with the old session
		err = udpDown(c, host, port, 100000, nil)
		if err != nil {
			t.Errorf("after a restart: %v", err)
		}
	}
	t.Logf("server restarted: works again after %v", time.Since(t0).Round(10*time.Millisecond))
	u.close()

	// the server is gone
	u, _ = c.openTCP(host, port)
	_ = u.write(binary.BigEndian.AppendUint64(nil, 4<<30))
	_, _ = u.read()
	kill(x)
	t0 = time.Now()
	go func() {
		for i := 0; i < 80; i++ {
			_ = u.write([]byte("hello"))
			time.Sleep(100 * time.Millisecond)
		}
	}()
	select {
	case at := <-quiet:
		t.Logf("dead server told after %v", at.Sub(t0).Round(100*time.Millisecond))
		if at.Sub(t0) > 5*time.Second {
			t.Error("too late")
		}
	case <-time.After(10 * time.Second):
		t.Error("dead server not noticed")
	}
	x = run()
	if err := udpDown(c, host, port, 100000, nil); err != nil {
		t.Errorf("after the server came back: %v", err)
	}
}
