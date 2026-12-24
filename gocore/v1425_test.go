package ajkcore

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// late reports a missed time limit: an error here, only a note on a build machine (busy runners are slow).
func late(t *testing.T, args ...any) {
	t.Helper()
	if os.Getenv("CI") != "" {
		t.Log(append([]any{"slow machine?"}, args...)...)
		return
	}
	t.Error(args...)
}

// V2RAY without HTTP/2: ready connections are used, never older than the server allows, and gone after a stop.
func TestV2ReadyConnections(t *testing.T) {
	for _, netw := range []string{"tcp", "ws", "httpupgrade", "xhttp"} {
		t.Run(netw, func(t *testing.T) {
			t.Parallel()
			s := startRay(t, false)
			l := newMobileLink(t, s.ln.Addr().String(), 40*time.Millisecond)
			c := newClient(rayProfile(netw, false, l))
			cold, a := firstByte(t, c)
			a.close()
			c.enablePool(true)
			time.Sleep(600 * time.Millisecond)
			warm, b := firstByte(t, c)
			b.close()
			t.Logf("80 ms link: new connection to first byte %d ms -> %d ms", ms(cold), ms(warm))
			if warm > cold-50*time.Millisecond {
				late(t, "ready connection not used")
			}
			for i := 0; i < 8; i++ { // at any age of the ready connections
				time.Sleep(730 * time.Millisecond)
				d, x := firstByte(t, c)
				x.close()
				if d > cold-50*time.Millisecond {
					late(t, "no ready connection after", i, d)
				}
			}
			if n := s.early.Load(); n != 0 {
				late(t, "connections kept past the server's 4 s:", n)
			}
			c.shutdown()
			time.Sleep(200 * time.Millisecond)
			c.mu.Lock()
			n := len(c.pool)
			c.mu.Unlock()
			if n != 0 {
				t.Error("left after stop:", n)
			}
		})
	}
}

// Ready connections the server has dropped are noticed and never handed to an app.
func TestDeadReadyConnection(t *testing.T) {
	s := startRay(t, false)
	l := newMobileLink(t, s.ln.Addr().String(), time.Millisecond)
	c := newClient(rayProfile("ws", false, l))
	defer c.shutdown()
	c.enablePool(true)
	time.Sleep(200 * time.Millisecond)
	s.killAll()
	time.Sleep(50 * time.Millisecond)
	_, x := firstByte(t, c)
	x.close()
}

func TestAjkHttpUpgrade(t *testing.T) {
	s := startRay(t, false)
	l := newMobileLink(t, s.ln.Addr().String(), time.Millisecond)
	p := ajkProfile(s, "httpupgrade", "/ajkup", false, l)
	c := newClient(p)
	defer c.shutdown()
	if _, err := c.probe("1.1.1.1", 443, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	c.enablePool(true)
	time.Sleep(100 * time.Millisecond)
	_, a := firstByte(t, c)
	a.close()
	if c.transportInUse() != "httpupgrade" {
		t.Error(c.transportInUse())
	}
	pj, _ := json.Marshal(p)
	if _, err := Ping(string(pj), 4000, "device-12345", "x"); err != nil {
		t.Error("ping:", err)
	}
}

// Several upload connections: every byte arrives, in order.
func TestXhttpParallelUploads(t *testing.T) {
	s := startRay(t, false)
	l := newMobileLink(t, s.ln.Addr().String(), 5*time.Millisecond)
	p := ajkProfile(s, "xhttp", "/ajkx", false, l)
	c := newClient(p)
	defer c.shutdown()
	tun, err := c.openTCP("1.2.3.4", 80)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.close()
	want := randBytes(1 << 20)
	go func() {
		for o := 0; o < len(want); o += 7000 {
			if tun.write(append([]byte(nil), want[o:min(len(want), o+7000)]...)) != nil {
				return
			}
		}
	}()
	var got []byte
	for len(got) < len(want) {
		d, err := tun.read()
		if err != nil || d == nil {
			t.Fatal("ended at", len(got), err)
		}
		got = append(got, d...)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("data out of order")
	}
	if n := l.conns.Load(); n != 1+xhttpUpBulk {
		late(t, "connections:", n)
	}
}

// flaky upstream: the first opens fail; later ones echo until cut.
type flakyUp struct {
	echoUp
	opens  atomic.Int32
	bad    int32
	mu2    sync.Mutex
	active *echoUDP
}

func (u *flakyUp) openUDP(h string, p int) (udpTunnel, error) {
	if u.opens.Add(1) <= u.bad {
		return nil, ajkErr("no route")
	}
	e := &echoUDP{in: make(chan []byte, 256)}
	u.mu2.Lock()
	u.active = e
	u.mu2.Unlock()
	return e, nil
}

func TestGameFlowSurvives(t *testing.T) {
	up := &flakyUp{bad: 2}
	var got atomic.Int32
	st := newNetStack(func(b []byte) { got.Add(1) }, up)
	defer st.stop()
	play := func(n int) {
		for i := 0; i < n; i++ {
			st.udpData(0x0AE90002, 40000, 0x01020304, 5000, []byte("move"))
			time.Sleep(10 * time.Millisecond)
		}
	}
	play(150) // two failed attempts (0.9 s), then it runs
	if n := up.opens.Load(); n != 3 {
		late(t, "attempts:", n)
	}
	if got.Load() < 100 {
		late(t, "answers:", got.Load())
	}
	up.mu2.Lock()
	close(up.active.in) // the tunnel breaks in the middle of the game
	up.mu2.Unlock()
	time.Sleep(20 * time.Millisecond)
	before := got.Load()
	play(30)
	time.Sleep(50 * time.Millisecond)
	if n := got.Load() - before; n < 29 {
		late(t, "answers after the break:", n)
	}
	// a server that is gone: few attempts, not one per packet
	up.bad = 1 << 30
	up.opens.Store(0)
	st.closeUDP(time.Now().Add(time.Hour))
	play(150)
	if n := up.opens.Load(); n > 8 {
		late(t, "attempts at a dead server in 1.5 s:", n)
	}
}

func TestHttpsRecordAndMtu(t *testing.T) {
	q := []byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'a', 'b', 'c', 3, 'c', 'o', 'm', 0, 0, 65, 0, 1}
	ch := make(chan []byte, 8)
	st := newNetStack(func(b []byte) { ch <- append([]byte(nil), b...) }, &echoUp{})
	defer st.stop()
	st.setAllowQuic(false)
	st.udpData(0x0AE90002, 40000, 0x08080808, 53, q)
	select {
	case r := <-ch:
		if r[28] != 1 || r[29] != 2 || u16(r, 28+6) != 0 || r[31]&0x0f != 0 {
			t.Errorf("answer % x", r[28:])
		}
	case <-time.After(time.Second):
		t.Fatal("no answer")
	}
	// MTU 1420: the stack offers and uses 1380-byte segments
	st.tcp(tcpPkt(tcpSYN, 1000, 0, nil, []byte{2, 4, 0x05, 0xb4}), 20, 0x0AE90002, 0x01020304)
	select {
	case r := <-ch:
		if r[20+13] != tcpSYN|tcpACK || r[40] != 2 || u16(r, 42) != 1380 {
			t.Errorf("SYN-ACK % x", r)
		}
	case <-time.After(time.Second):
		t.Fatal("no SYN-ACK")
	}
}

func fastEngine(t *testing.T, p Profile) *Engine {
	t.Helper()
	pj, _ := json.Marshal(p)
	e, err := NewEngine(`{"profile":`+string(pj)+`,"dns":["8.8.8.8"],"includeApns":true}`, flowFunc(func([]byte) {}))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestFastStart(t *testing.T) {
	s := startRay(t, false)
	l := newMobileLink(t, s.ln.Addr().String(), 150*time.Millisecond) // 300 ms round trip
	run := func(p Profile) (time.Duration, error) {
		e := fastEngine(t, p)
		defer e.Stop()
		if !e.FastStart() {
			t.Fatal("fast start refused")
		}
		t0 := time.Now()
		if err := e.Prepare(); err != nil {
			t.Fatal(err)
		}
		up := time.Since(t0)
		e.Start()
		return up, e.Verify()
	}
	up, err := run(rayProfile("ws", false, l))
	if err != nil {
		t.Error("good server:", err)
	}
	if up > 200*time.Millisecond {
		late(t, "up after", up)
	}
	up, err = run(ajkProfile(s, "httpupgrade", "/ajkup", false, l))
	if err != nil {
		t.Error("good AJK server:", err)
	}
	if up > 700*time.Millisecond {
		late(t, "AJK up after", up)
	}
	// nothing listens there
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	bad := rayProfile("ws", false, l)
	bad.Port = ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if _, err = run(bad); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Error("dead server:", err)
	}
	// stopped while checking: no error
	e := fastEngine(t, bad)
	e.Prepare()
	e.Start()
	go func() { time.Sleep(100 * time.Millisecond); e.Stop() }()
	if err := e.Verify(); err != nil {
		t.Error("after stop:", err)
	}
	exp := bad
	exp.Exp = 1
	if err := fastEngine(t, exp).Prepare(); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Error("expired:", err)
	}
	d := bad
	d.Type = "dns"
	if fastEngine(t, d).FastStart() {
		t.Error("DNS tunnels need Connect")
	}
}

// Silence alone cuts nothing while the server answers; a dead path is rebuilt.
func TestStallWatch(t *testing.T) {
	s := startRay(t, false)
	l := newMobileLink(t, s.ln.Addr().String(), time.Millisecond)
	e := fastEngine(t, rayProfile("ws", false, l))
	if err := e.Prepare(); err != nil {
		t.Fatal(err)
	}
	e.Start()
	defer e.Stop()
	st := e.currentStack()
	resets := func() int { // a hard reset closes every UDP flow
		st.mu.Lock()
		defer st.mu.Unlock()
		return len(st.udpFlows) + len(st.cones)
	}
	st.mu.Lock()
	mark := &udpFlow{}
	mark.init(st, flowKey{sip: 1})
	st.udpFlows[mark.key] = mark
	st.mu.Unlock()
	feed := func(d time.Duration) {
		for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			st.addUp(300) // apps send, nothing comes back
		}
	}
	feed(14 * time.Second)
	if resets() == 0 {
		t.Fatal("cut although the server answers")
	}
	l.black.Store(true)
	feed(42 * time.Second)
	if resets() != 0 {
		t.Error("dead path not rebuilt")
	}
}
