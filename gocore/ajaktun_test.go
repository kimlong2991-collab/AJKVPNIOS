//go:build linux || darwin

package ajkcore

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// AjakTun with a real kernel on the other side (Linux TUN, macOS utun; needs root): what the apps see through the engine.

// tunStack: a stack that owns the device.
func tunStack(t testing.TB, up upstream) *netStack {
	fd := testTun(t)
	st := newNetStack(func([]byte) {}, up)
	st.direct.setOn(false)
	if err := st.start(fd, tunHeadLen, nil); err != nil {
		t.Fatal(err)
	}
	syscall.Close(fd) // the engine has its own copy
	t.Cleanup(func() { st.stop(); time.Sleep(50 * time.Millisecond) })
	return st
}

// pipeUp: every connection of an app ends at serve.
type pipeUp struct {
	echoUp
	serve func(c net.Conn)
	n     atomic.Int32
}

type pipeTun struct{ c *net.TCPConn }

func (p *pipeTun) read() ([]byte, error) {
	b := make([]byte, 16384)
	n, err := p.c.Read(b)
	if err == io.EOF {
		return nil, nil
	}
	return b[:n], err
}
func (p *pipeTun) write(b []byte) error  { _, err := p.c.Write(b); return err }
func (p *pipeTun) shutdownOutput() error { return p.c.CloseWrite() }
func (p *pipeTun) close()                { p.c.Close() }
func (p *pipeTun) awaitConnected() error { return nil }

func (u *pipeUp) openTCP(string, int) (tcpTunnel, error) {
	u.n.Add(1)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		return nil, err
	}
	s, err := ln.Accept()
	if err != nil {
		return nil, err
	}
	go u.serve(s)
	return &pipeTun{c.(*net.TCPConn)}, nil
}

func pattern(n int) []byte {
	b := make([]byte, n)
	rand.Read(b[:min(n, 65521)])
	for i := 65521; i < n; i *= 2 {
		copy(b[i:], b[:i])
	}
	return b
}

func mustDial(t testing.TB, port int) *net.TCPConn {
	t.Helper()
	c, err := net.DialTimeout("tcp4", fmt.Sprintf("198.18.0.9:%d", port), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c.(*net.TCPConn)
}

func TestTunBytes(t *testing.T) {
	data := pattern(60 << 20)
	st := tunStack(t, &pipeUp{serve: func(c net.Conn) { // sends back everything it gets, then says goodbye
		defer c.Close()
		io.Copy(c, c)
	}})
	for _, n := range []int{1, 1380, 1381, 70000, len(data)} {
		c := mustDial(t, 80)
		t0 := time.Now()
		go func() { c.Write(data[:n]); c.CloseWrite() }()
		got, err := io.ReadAll(c)
		c.Close()
		if err != nil || !bytes.Equal(got, data[:n]) {
			t.Fatalf("%d bytes: got %d, %v", n, len(got), err)
		}
		if n == len(data) {
			t.Logf("both directions at once: %.0f MB/s each", float64(n)/1e6/time.Since(t0).Seconds())
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := mustDial(t, 80)
			defer c.Close()
			d := data[i*1000 : i*1000+700000]
			go func() { c.Write(d); c.CloseWrite() }()
			if got, err := io.ReadAll(c); err != nil || !bytes.Equal(got, d) {
				t.Errorf("connection %d: %d %v", i, len(got), err)
			}
		}()
	}
	wg.Wait()
	time.Sleep(200 * time.Millisecond)
	if n := st.activeFlows(); n != 0 {
		t.Error("connections left:", n)
	}
	if h := st.held.Load(); h != 0 {
		t.Error("memory left:", h)
	}
}

func TestTunSpeed(t *testing.T) {
	block := pattern(16384)
	tunStack(t, &pipeUp{serve: func(c net.Conn) {
		defer c.Close()
		var h [1]byte
		io.ReadFull(c, h[:])
		if h[0] == 'D' {
			for i := 0; i < 400<<20/len(block); i++ {
				c.Write(block)
			}
			return
		}
		n, _ := io.Copy(io.Discard, c)
		fmt.Fprint(c, n)
	}})
	c := mustDial(t, 80)
	t0 := time.Now()
	c.Write([]byte("D"))
	n, err := io.Copy(io.Discard, c)
	t.Logf("download %.0f Mbit/s %v", float64(n)*8/1e6/time.Since(t0).Seconds(), err)
	c.Close()
	c = mustDial(t, 80)
	t0 = time.Now()
	c.Write([]byte("U"))
	for i := 0; i < 300<<20/len(block); i++ {
		c.Write(block)
	}
	c.CloseWrite()
	b, err := io.ReadAll(c)
	t.Logf("upload %.0f Mbit/s %v", float64(300<<20)*8/1e6/time.Since(t0).Seconds(), err)
	if string(b) != fmt.Sprint(300<<20/len(block)*len(block)) {
		t.Error("server got", string(b))
	}
	c.Close()
}

// The device between engine and kernel loses packets in both directions.
func TestTunLoss(t *testing.T) {
	fd := testTun(t)
	if err := syscall.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	dev := os.NewFile(uintptr(fd), "tun")
	defer dev.Close()
	var lossy atomic.Int32 // per mille
	drop := func() bool { return mrand.Intn(1000) < int(lossy.Load()) }
	st := newNetStack(func(b []byte) {
		if !drop() {
			h := make([]byte, tunHeadLen, tunHeadLen+len(b))
			if tunHeadLen == 4 {
				h[3] = syscall.AF_INET
			}
			dev.Write(append(h, b...))
		}
	}, &pipeUp{serve: func(c net.Conn) { defer c.Close(); io.Copy(c, c) }})
	defer st.stop()
	go func() {
		b := make([]byte, 65536)
		for {
			n, err := dev.Read(b)
			if err != nil {
				return
			}
			if !drop() && n > tunHeadLen {
				st.input(b[tunHeadLen:n])
			}
		}
	}()
	data := pattern(8 << 20)
	for _, p := range []int32{10, 30} {
		lossy.Store(p)
		t0 := time.Now()
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c := mustDial(t, 80)
				defer c.Close()
				c.SetDeadline(time.Now().Add(40 * time.Second))
				go func() { c.Write(data); c.CloseWrite() }()
				if got, err := io.ReadAll(c); err != nil || !bytes.Equal(got, data) {
					t.Errorf("loss %d/1000: %d bytes %v", p, len(got), err)
				}
			}()
		}
		wg.Wait()
		t.Logf("loss %.0f%%: 4 x 8 MB both ways in %v", float64(p)/10, time.Since(t0).Round(time.Millisecond))
	}
	lossy.Store(0)
	// everything under way is lost: the download must go on within a moment
	c := mustDial(t, 80)
	defer c.Close()
	got := make(chan int, 1)
	go func() { c.Write(data); c.CloseWrite() }()
	go func() { b, _ := io.ReadAll(c); got <- len(b) }()
	time.Sleep(5 * time.Millisecond)
	lossy.Store(1000)
	time.Sleep(300 * time.Millisecond)
	lossy.Store(0)
	t0 := time.Now()
	select {
	case n := <-got:
		if n != len(data) {
			t.Error("after an outage:", n)
		}
		t.Log("after an outage of 0.3 s:", time.Since(t0).Round(time.Millisecond))
	case <-time.After(5 * time.Second):
		t.Error("stuck after an outage")
	}
}

// An app that does not read for a while, and one that is quiet: both must go on afterwards.
func TestTunQuiet(t *testing.T) {
	data := pattern(3 << 20)
	st := tunStack(t, &pipeUp{serve: func(c net.Conn) {
		defer c.Close()
		var b [4]byte
		for {
			if _, err := io.ReadFull(c, b[:]); err != nil {
				return
			}
			c.Write(data)
		}
	}})
	c := mustDial(t, 80)
	defer c.Close()
	c.SetReadBuffer(16384)
	c.SetKeepAlive(true)
	c.SetKeepAlivePeriod(time.Second)
	rc, _ := c.SyscallConn()
	rc.Control(func(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpKeepCount, 2) })
	c.Write([]byte("more"))
	time.Sleep(6 * time.Second) // the window is closed
	if h := st.held.Load(); h > flowTxMax+flowChunk {
		t.Error("one connection holds", h)
	}
	for i := 0; i < 2; i++ {
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		b := make([]byte, len(data))
		if n, err := io.ReadFull(c, b); err != nil || !bytes.Equal(b, data) {
			t.Fatal("round", i, n, err)
		}
		if i == 0 {
			time.Sleep(6 * time.Second) // keepalives: without an answer the kernel would close it after 3 s
			if h := st.held.Load(); h != 0 {
				t.Error("a quiet connection holds", h)
			}
			if _, err := c.Write([]byte("more")); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestTunUDP(t *testing.T) {
	st := tunStack(t, &echoUp{})
	c, err := net.Dial("udp4", "198.18.0.9:5000")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b := make([]byte, 65536)
	for _, n := range []int{1, 60, 1392, 1393, 4000, 9000} {
		d := pattern(n)
		c.Write(d)
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if m, err := c.Read(b); err != nil || string(b[:m]) != "re:"+string(d) {
			t.Errorf("UDP %d: %d %v", n, m, err)
		}
	}
	st.setAllowQuic(false)
	q, _ := net.Dial("udp4", "198.18.0.9:443")
	defer q.Close()
	q.Write([]byte("quic"))
	q.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := q.Read(b); err == nil || !isRefused(err) {
		t.Error("QUIC is not refused at once:", err)
	}
	if _, err := exec.LookPath("ping"); err == nil {
		cmd := exec.Command("ping", "-c", "2", "-i", "0.2", "198.18.0.9")
		stop := time.AfterFunc(5*time.Second, func() { cmd.Process.Kill() })
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Error("ping:", err, string(out))
		}
		stop.Stop()
	}
}

func isRefused(err error) bool {
	oe, ok := err.(*net.OpError)
	if !ok {
		return false
	}
	se, ok := oe.Err.(*os.SyscallError)
	return ok && se.Err == syscall.ECONNREFUSED
}

// Another server: the apps hear at once that their connections are over, and connect again through the new one.
func TestTunSwitch(t *testing.T) {
	old := &pipeUp{serve: func(c net.Conn) { io.Copy(io.Discard, c) }} // swallows everything
	now := &pipeUp{serve: func(c net.Conn) { defer c.Close(); io.Copy(c, c) }}
	var up swapUp
	up.cur.Store(old)
	st := tunStack(t, &up)
	var conns []*net.TCPConn
	for i := 0; i < 20; i++ {
		c := mustDial(t, 80)
		defer c.Close()
		c.Write([]byte("hello"))
		conns = append(conns, c)
	}
	time.Sleep(100 * time.Millisecond)
	up.cur.Store(now)
	t0 := time.Now()
	st.serverChanged()
	for _, c := range conns {
		c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || err.(net.Error).Timeout() {
			t.Error("the app still waits for the old server:", err)
		}
	}
	c := mustDial(t, 80)
	defer c.Close()
	c.Write([]byte("hi"))
	b := make([]byte, 2)
	c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(c, b); err != nil {
		t.Error("new server:", err)
	}
	t.Log("all over and through the new server after", time.Since(t0).Round(time.Millisecond))
}

type swapUp struct {
	echoUp
	cur atomic.Pointer[pipeUp]
}

func (u *swapUp) openTCP(h string, p int) (tcpTunnel, error) { return u.cur.Load().openTCP(h, p) }

// More connections than there is room for: the quietest one goes, new ones always work.
func TestTunFull(t *testing.T) {
	st := tunStack(t, &pipeUp{serve: func(c net.Conn) { defer c.Close(); io.Copy(c, c) }})
	for i := 0; i < maxFlows+50; i++ {
		c := mustDial(t, 80)
		defer c.Close()
		c.Write([]byte{1})
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
			t.Fatal(i, err)
		}
	}
	if n := st.activeFlows(); n > maxFlows {
		t.Error(n)
	}
}

// Connections whose app hung up while the server never answers must not stay. Through the whole engine, like in the extension.
func TestTunAbandoned(t *testing.T) {
	was := flowHungMs
	flowHungMs = 900
	defer func() { flowHungMs = was }()
	s := startWeb(t, 0, 2) // never answers
	l := newPhoneLink(t, s.ln.Addr().String())
	e := startEngine(t, l.use(s.profile()))
	fd := testTun(t)
	defer syscall.Close(fd)
	if !e.StartTun(fd, nil) {
		t.Fatal("StartTun")
	}
	time.Sleep(500 * time.Millisecond)
	base := netConns.count()
	var wg sync.WaitGroup
	var closed atomic.Int32
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := mustDial(t, 80)
			defer c.Close()
			c.Write([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"))
			time.Sleep(100 * time.Millisecond)
			c.CloseWrite()
			c.SetReadDeadline(time.Now().Add(6 * time.Second))
			_, err := io.Copy(io.Discard, c)
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				closed.Add(1)
			}
		}()
	}
	wg.Wait()
	time.Sleep(300 * time.Millisecond)
	if closed.Load() != 30 || netConns.count() > base+3 {
		t.Errorf("%d of 30 closed, connections %d -> %d", closed.Load(), base, netConns.count())
	}
}
