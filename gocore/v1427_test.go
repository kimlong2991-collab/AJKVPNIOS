package ajkcore

import (
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// phoneLink is the phone's network in front of a server. change(): everything open so far is swallowed without a word (what a
// Wi-Fi <-> mobile data switch does). black: new connections are swallowed as well.
type phoneLink struct {
	ln    net.Listener
	gen   atomic.Int32
	black atomic.Bool
	open  atomic.Int32
	conns atomic.Int32
}

func newPhoneLink(t *testing.T, target string) *phoneLink {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	l := &phoneLink{ln: ln}
	go func() {
		for {
			a, err := ln.Accept()
			if err != nil {
				return
			}
			l.conns.Add(1)
			l.open.Add(1)
			g := l.gen.Load()
			go func() {
				defer l.open.Add(-1)
				defer a.Close()
				b, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer b.Close()
				pass := func(dst, src net.Conn) {
					buf := make([]byte, 16384)
					for {
						n, err := src.Read(buf)
						if err != nil {
							if !l.black.Load() && l.gen.Load() == g { // the end is passed on too
								dst.Close()
							}
							return
						}
						if !l.black.Load() && l.gen.Load() == g {
							dst.Write(buf[:n])
						}
					}
				}
				go pass(a, b)
				pass(b, a)
			}()
		}
	}()
	return l
}

func (l *phoneLink) change() { l.gen.Add(1) }

func (l *phoneLink) use(p Profile) Profile {
	p.Port = l.ln.Addr().(*net.TCPAddr).Port
	return p
}

func startEngine(t *testing.T, p Profile) *Engine {
	t.Helper()
	e := fastEngine(t, p)
	if err := e.Prepare(); err != nil {
		t.Fatal(err)
	}
	e.Start()
	t.Cleanup(e.Stop)
	return e
}

// webBack: how long until the phone's apps get answers again (through the client the apps use).
func webBack(t *testing.T, e *Engine, most time.Duration) time.Duration {
	t.Helper()
	t0 := time.Now()
	for time.Since(t0) < most {
		if appAsks(e, time.Second) {
			return time.Since(t0)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no internet after %v", most)
	return 0
}

// appAsks: one web request the way an app's goes (warm connections, mux).
func appAsks(e *Engine, d time.Duration) bool {
	ok := make(chan bool, 1)
	go func() {
		tun, err := e.up.openTCP("1.2.3.4", 80)
		if err != nil {
			ok <- false
			return
		}
		defer tun.close()
		stop := time.AfterFunc(d, tun.close)
		defer stop.Stop()
		if tun.write([]byte("HEAD / HTTP/1.1\r\nHost: a\r\n\r\n")) != nil {
			ok <- false
			return
		}
		b, err := tun.read()
		ok <- err == nil && len(b) > 0
	}()
	select {
	case r := <-ok:
		return r
	case <-time.After(d):
		return false
	}
}

func (e *Engine) waitCalm(t *testing.T, most time.Duration) {
	t.Helper()
	for end := time.Now().Add(most); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if !e.guard.recovering.Load() && !e.guard.isChanged() {
			return
		}
	}
	t.Fatal("still recovering")
}

// A CDN's short 502 must not send the session to XHTTP for good: the server (rpanel's WebSocket inbound) never answers that.
func TestWS502(t *testing.T) {
	s := newFakeServer(t, true)
	u, _ := url.Parse("http://" + s.ln.Addr().String())
	px := httputil.NewSingleHostReverseProxy(u)
	var bad, ws, xh atomic.Int32
	bad.Store(1)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Sec-WebSocket-Key") == "" {
			xh.Add(1)
			w.WriteHeader(404)
			return
		}
		ws.Add(1)
		if bad.Add(-1) >= 0 {
			w.WriteHeader(502)
			return
		}
		px.ServeHTTP(w, r)
	}))
	p := s.profile()
	p.Port = ln.Addr().(*net.TCPAddr).Port
	c := newClient(p)
	defer c.shutdown()
	try := func() error {
		tun, err := c.openTCP("1.2.3.4", 80)
		if err != nil {
			return err
		}
		defer tun.close()
		return tun.awaitConnected()
	}
	if try() == nil {
		t.Error("the 502 was not seen")
	}
	before := ws.Load()
	if err := try(); err != nil {
		t.Error("after one 502:", err)
	}
	if ws.Load() == before || c.wsRefused {
		t.Errorf("WebSocket not tried again (ws %d, xhttp %d, refused %v)", ws.Load(), xh.Load(), c.wsRefused)
	}
}

func TestNetworkChange(t *testing.T) {
	t.Run("v2ray", func(t *testing.T) {
		s := startWeb(t, 20*time.Millisecond, 0)
		networkChange(t, s.ln.Addr().String(), s.profile())
	})
	t.Run("ajk", func(t *testing.T) {
		s := newFakeServer(t, true)
		networkChange(t, s.ln.Addr().String(), s.profile())
	})
	t.Run("ajkmux", func(t *testing.T) {
		s := newFakeServer(t, false)
		networkChange(t, s.ln.Addr().String(), s.profile())
	})
}

func networkChange(t *testing.T, target string, p Profile) {
	l := newPhoneLink(t, target)
	e := startEngine(t, l.use(p))
	if err := e.Verify(); err != nil {
		t.Fatal(err)
	}
	// 1. a plain change
	l.change()
	e.NetworkChanged()
	d := webBack(t, e, 10*time.Second)
	t.Log("change: web back after", d)
	if d > 3*time.Second {
		late(t, "slow recovery", d)
	}
	e.waitCalm(t, 10*time.Second)

	// 2. reported before the network carries anything, then a second change in the same second, never reported again
	l.black.Store(true)
	l.change()
	e.NetworkChanged()
	time.Sleep(400 * time.Millisecond)
	e.NetworkChanged()
	time.Sleep(3 * time.Second)
	l.change() // what was tried so far is lost
	l.black.Store(false)
	d = webBack(t, e, 15*time.Second)
	e.waitCalm(t, 15*time.Second)
	t.Log("late network: web back after", d)

	// 3. airplane mode
	l.black.Store(true)
	l.change()
	e.SetOnline(false)
	time.Sleep(3 * time.Second)
	l.change()
	l.black.Store(false)
	e.SetOnline(true)
	e.NetworkChanged()
	d = webBack(t, e, 10*time.Second)
	e.waitCalm(t, 10*time.Second)
	t.Log("airplane mode off: web back after", d)
	if n := netConns.count(); n > 40 {
		t.Error("connections pile up:", n)
	}
}

// Nobody reports anything: the path dies, apps ask, nothing comes back.
func TestSilentDeath(t *testing.T) {
	s := startWeb(t, 0, 0)
	l := newPhoneLink(t, s.ln.Addr().String())
	e := startEngine(t, l.use(s.profile()))
	st := e.currentStack()
	for i := 0; i < 6; i++ { // Apple push on direct must not hide it
		st.addUp(100)
		time.Sleep(500 * time.Millisecond)
	}
	l.black.Store(true)
	l.change()
	t0 := time.Now()
	for time.Since(t0) < 40*time.Second && !e.guard.recovering.Load() {
		st.addUp(100)
		st.addDown(50) // Apple push, direct
		st.directDown.Add(50)
		time.Sleep(200 * time.Millisecond)
	}
	if !e.guard.recovering.Load() {
		t.Fatal("never noticed")
	}
	t.Log("noticed after", time.Since(t0))
	l.change()
	l.black.Store(false)
	t.Log("web back after", webBack(t, e, 12*time.Second))
	e.waitCalm(t, 12*time.Second)
}

// hangUp is an upstream for DNS: the first opening never comes back.
type hangUp struct {
	echoUp
	n    atomic.Int32
	gate chan struct{}
}

func (u *hangUp) openUDP(h string, p int) (udpTunnel, error) {
	if u.n.Add(1) == 1 {
		<-u.gate
	}
	return u.echoUp.openUDP(h, p)
}

func TestDnsOpeningHangs(t *testing.T) {
	u := &hangUp{gate: make(chan struct{})}
	st := newNetStack(func([]byte) {}, u)
	defer st.stop()
	c := st.dns.chanFor(u32([]byte{8, 8, 8, 8}, 0))
	q := []byte{1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1}
	c.query(1, 1000, q, "a")
	end := time.Now().Add(12 * time.Second)
	for !c.isUp() && time.Now().Before(end) {
		c.query(1, 1000, q, "a")
		c.tick(nowMs())
		time.Sleep(100 * time.Millisecond)
	}
	if !c.isUp() {
		t.Fatal("one hanging opening blocks every lookup")
	}
	c.mu.Lock()
	now := c.tunnel
	c.mu.Unlock()
	close(u.gate)
	time.Sleep(200 * time.Millisecond)
	c.mu.Lock()
	if c.tunnel != now {
		t.Error("the late one replaced the good one")
	}
	c.mu.Unlock()
}

// After a change the lookup tunnel of the old network is replaced at once, also one that is just being opened.
func TestDnsChange(t *testing.T) {
	u := &hangUp{gate: make(chan struct{})}
	defer close(u.gate)
	st := newNetStack(func([]byte) {}, u)
	defer st.stop()
	c := st.dns.chanFor(u32([]byte{8, 8, 8, 8}, 0))
	c.warm()
	time.Sleep(50 * time.Millisecond)
	c.rebuild(false)
	time.Sleep(200 * time.Millisecond)
	if !c.isUp() {
		t.Error("still waiting for the old network")
	}
}

// Connections whose app hung up while the server never answers must not stay: the packet engine has room for 200.
func TestAbandoned(t *testing.T) {
	was := socksLinger
	socksLinger = 900 * time.Millisecond
	defer func() { socksLinger = was }()
	s := startWeb(t, 0, 2) // never answers
	l := newPhoneLink(t, s.ln.Addr().String())
	e := startEngine(t, l.use(s.profile()))
	info := strings.Fields(e.StartSocks())
	if len(info) != 3 {
		t.Fatal(info)
	}
	pt := 0
	for _, ch := range info[0] {
		pt = pt*10 + int(ch-'0')
	}
	time.Sleep(500 * time.Millisecond)
	base := netConns.count()
	var wg sync.WaitGroup
	var closed atomic.Int32
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, _ := hevLogin(t, pt, info[1], info[2], []byte{5, 1, 0, 1, 9, 9, 9, 9, 0, 80})
			defer c.Close()
			c.Write([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"))
			time.Sleep(100 * time.Millisecond)
			c.(*net.TCPConn).CloseWrite()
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

// The second connect waits for nothing, whatever the network does; the first answers are corrected behind it.
func TestStartMemory(t *testing.T) {
	dir := t.TempDir()
	SetDataDir(dir)
	defer SetDataDir("")
	s := startWeb(t, 0, 0)
	p := s.profile()
	p.Address = "vpn.example.invalid"
	pj := func() *Engine {
		e := fastEngine(t, p)
		e.cfg.IncludeApns = false // Apple push on direct is tested too
		return e
	}
	rememberHost(p.Address, "127.0.0.1")
	rememberDirect(true, false)
	resolver.mu.Lock()
	delete(resolver.cache, p.Address)
	resolver.mu.Unlock()
	if b, err := os.ReadFile(dir + "/start.json"); err != nil || !strings.Contains(string(b), "127.0.0.1") {
		t.Fatal("not kept:", err)
	}
	startState.mu.Lock()
	startState.loaded = "?" // another process
	startState.mu.Unlock()
	e := pj()
	defer e.Stop()
	t0 := time.Now()
	if err := e.Prepare(); err != nil {
		t.Fatal(err)
	}
	d := time.Since(t0)
	t.Log("prepared in", d)
	if d > 120*time.Millisecond {
		late(t, "second start waited", d)
	}
	if !e.DirectPending() || e.IncludeApns() {
		t.Error("remembered answer not used, or not asked again")
	}
	e.Start()
	if err := e.Verify(); err != nil {
		t.Error("verify by the remembered address:", err)
	}
	// the server has another address now
	e.lateAddrs(e.client, []uint32{u32([]byte{5, 6, 7, 8}, 0)})
	if !e.routesLate || e.DirectIPs() != "5.6.7.8" {
		t.Error("new address not taken over", e.DirectIPs())
	}
	if !e.RecheckDirect() || e.routesLate {
		t.Error("routes not set again")
	}
}

// A dead server still ends the VPN; a missing network does not.
func TestVerifyOffline(t *testing.T) {
	s := startWeb(t, 0, 2)
	e := startEngine(t, s.profile())
	e.SetOnline(false)
	if err := e.Verify(); err != nil {
		t.Error("no network is not the server's fault:", err)
	}
	s2 := startWeb(t, 0, 1) // ended account: closes after the login
	e2 := startEngine(t, s2.profile())
	if e2.Verify() == nil {
		t.Error("ended account stayed connected")
	}
}

// The server cannot be reached for a moment: ready connections fail to open. That crashed the VPN process before (a nil connection
// in the pool).
func TestPoolAfterFailure(t *testing.T) {
	s := newFakeServer(t, true)
	l := newPhoneLink(t, s.ln.Addr().String())
	e := startEngine(t, l.use(s.profile()))
	time.Sleep(200 * time.Millisecond)
	l.ln.Close()
	e.NetworkChanged()
	time.Sleep(300 * time.Millisecond)
	if appAsks(e, time.Second) || e.client.check("1.1.1.1", time.Second) == nil {
		t.Error("answer without a server")
	}
}

// A server that cannot reach the test sites: after a network change the apps' connections are not cut again and again.
func TestGuardLeavesWorkingAlone(t *testing.T) {
	var resets, down atomic.Int64
	run := atomic.Bool{}
	run.Store(true)
	defer run.Store(false)
	yes := func() bool { return true }
	g := &netGuard{alive: run.Load, up: down.Load, down: down.Load, online: yes, busy: func() bool { return false },
		failed: func() bool { return false }, dead: func() {}, reset: func() { resets.Add(1) },
		check: func(time.Duration) bool { return false }}
	g.start()
	g.change()
	time.Sleep(200 * time.Millisecond)
	for i := 0; i < 40; i++ {
		down.Add(1000)
		time.Sleep(100 * time.Millisecond)
	}
	if resets.Load() > 2 || g.recovering.Load() {
		t.Errorf("%d resets while apps receive", resets.Load())
	}
}

// A dial that hangs must not hold up everybody, and a network change forgets it.
func TestMuxDialHangs(t *testing.T) {
	s := newFakeServer(t, false)
	l := newPhoneLink(t, s.ln.Addr().String())
	l.black.Store(true)
	c := newClient(l.use(s.profile()))
	defer c.shutdown()
	c.setMux(true, 2)
	c.muxPool().warm()
	time.Sleep(200 * time.Millisecond)
	l.change()
	l.black.Store(false)
	t0 := time.Now()
	if err := c.check("1.1.1.1", 8*time.Second); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(t0); d > 4*time.Second {
		t.Error("waited for the hanging one", d)
	}
}
