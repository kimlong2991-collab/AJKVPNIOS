//go:build linux || darwin

package ajkcore

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func serverConfig(id string, p Profile, more string) string {
	b, _ := json.Marshal(p)
	return `{"profile":` + string(b) + `,"serverId":"` + id + `","dns":["8.8.8.8"],"includeApns":true` + more + `}`
}

// phoneOn: a running VPN with a real network interface, started the way the provider does it.
func phoneOn(t *testing.T, js string) *Engine {
	t.Helper()
	fd := testTun(t) // first: it may skip the test
	defer syscall.Close(fd)
	e, err := NewEngine(js, flowFunc(func([]byte) {}))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Prepare(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Stop(); time.Sleep(50 * time.Millisecond) })
	e.Start()
	if !e.StartTun(fd, nil) {
		t.Fatal("StartTun")
	}
	return e
}

// webApp asks for a page again and again, on one connection as long as it lives. An answer may take a second, then it counts as "no internet".
type webApp struct {
	ok, bad, cut atomic.Int32
	longest      atomic.Int64 // ms between two answers
}

func (a *webApp) run(stop chan struct{}) {
	last := time.Now()
	for {
		c, err := net.DialTimeout("tcp4", "198.18.0.9:80", time.Second)
		if err != nil {
			a.bad.Add(1)
			time.Sleep(20 * time.Millisecond)
		} else {
			r := bufio.NewReader(c)
			for {
				select {
				case <-stop:
					c.Close()
					return
				default:
				}
				c.SetDeadline(time.Now().Add(time.Second))
				_, err = c.Write([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"))
				if err == nil {
					_, err = http.ReadResponse(r, nil)
				}
				if err != nil {
					if ne, is := err.(net.Error); is && ne.Timeout() {
						a.bad.Add(1)
					} else {
						a.cut.Add(1)
					}
					break
				}
				a.ok.Add(1)
				a.longest.Store(max(a.longest.Load(), time.Since(last).Milliseconds()))
				last = time.Now()
				time.Sleep(5 * time.Millisecond)
			}
			c.Close()
		}
		select {
		case <-stop:
			return
		default:
		}
	}
}

func startApps(t *testing.T, n int) (all []*webApp, end func()) {
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		a := &webApp{}
		all = append(all, a)
		wg.Add(1)
		go func() { defer wg.Done(); a.run(stop) }()
	}
	var once sync.Once
	end = func() { once.Do(func() { close(stop); wg.Wait() }) }
	t.Cleanup(end)
	return
}

func TestSwitchServer(t *testing.T) {
	delay := []time.Duration{20 * time.Millisecond, 60 * time.Millisecond, 120 * time.Millisecond}
	ids := []string{"a", "b", "c"}
	var srv []*webSrv
	for _, d := range delay {
		srv = append(srv, startWeb(t, d, 0))
	}
	e := phoneOn(t, serverConfig("a", srv[0].profile(), ""))
	if err := e.Verify(); err != nil {
		t.Fatal(err)
	}
	apps, end := startApps(t, 12)
	time.Sleep(300 * time.Millisecond)
	var most time.Duration
	for i := 1; i <= 30; i++ {
		k := i % 3
		js := serverConfig(ids[k], srv[k].profile(), "")
		if !e.CanSwitch(js) {
			t.Fatal("cannot switch")
		}
		t0 := time.Now()
		if err := e.SwitchServer(js); err != nil {
			t.Fatal(i, err)
		}
		most = max(most, time.Since(t0))
		if e.ServerInUse() != ids[k] || e.testServer() != ids[k] {
			t.Fatal("in use:", e.ServerInUse(), "wanted", ids[k])
		}
		old, now := srv[(k+2)%3].hits.Load(), srv[k].hits.Load()
		time.Sleep(400 * time.Millisecond)
		if srv[k].hits.Load() < now+12 {
			t.Error(i, "the apps do not use the new server")
		}
		if n := srv[(k+2)%3].hits.Load() - old; n > 24 { // answers under way
			t.Error(i, "the old server is still in use:", n)
		}
	}
	end()
	var ok, bad, cut, longest int64
	for _, a := range apps {
		ok, bad, cut = ok+int64(a.ok.Load()), bad+int64(a.bad.Load()), cut+int64(a.cut.Load())
		longest = max(longest, a.longest.Load())
	}
	t.Logf("30 changes: %d answers, %d without internet, %d connections cut, longest wait of an app %d ms, slowest change %v", ok, bad, cut, longest, most.Round(time.Millisecond))
	if bad > 0 || longest > 900 {
		t.Error("the internet was gone after a change")
	}
}

// The old server is dead (the usual reason to choose another one), and Verify is still busy with it.
func TestSwitchFromDead(t *testing.T) {
	dead, good := startWeb(t, 0, 2), startWeb(t, 20*time.Millisecond, 0)
	e := phoneOn(t, serverConfig("dead", dead.profile(), ""))
	verified := make(chan error, 1)
	go func() { verified <- e.Verify() }()
	time.Sleep(300 * time.Millisecond)
	if err := e.SwitchServer(serverConfig("good", good.profile(), "")); err != nil {
		t.Fatal(err)
	}
	apps, end := startApps(t, 3)
	select {
	case err := <-verified:
		if err != nil {
			t.Error("the old server's check ends the VPN:", err)
		}
	case <-time.After(25 * time.Second):
		t.Error("the check of the old server hangs")
	}
	time.Sleep(time.Second)
	end()
	for _, a := range apps {
		if a.bad.Load() > 0 || a.cut.Load() > 0 || a.ok.Load() < 10 {
			t.Error("after the change:", a.ok.Load(), "answers,", a.bad.Load(), "without internet,", a.cut.Load(), "cut")
		}
	}
	if e.ServerInUse() != "good" {
		t.Error(e.ServerInUse())
	}
}

func TestSwitchToDead(t *testing.T) {
	good, gone := startWeb(t, 20*time.Millisecond, 0), startWeb(t, 0, 0)
	gone.ln.Close()
	e := phoneOn(t, serverConfig("good", good.profile(), ""))
	apps, end := startApps(t, 3)
	p := gone.profile()
	err := e.SwitchServer(serverConfig("gone", p, ""))
	if err == nil {
		t.Fatal("a dead server counts as working")
	}
	end()
	for _, a := range apps {
		if a.bad.Load() > 0 || a.ok.Load() < 5 {
			t.Error("the old server had to go on meanwhile:", a.ok.Load(), a.bad.Load())
		}
	}
	// two taps: the first server hangs, the second one counts
	hang, other := startWeb(t, 0, 2), startWeb(t, 0, 0)
	first := make(chan error, 1)
	go func() { first <- e.SwitchServer(serverConfig("hang", hang.profile(), "")) }()
	time.Sleep(200 * time.Millisecond)
	t0 := time.Now()
	if err := e.SwitchServer(serverConfig("other", other.profile(), "")); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(t0); d > time.Second {
		late(t, "waited for the first tap", d)
	}
	if err := <-first; err != nil {
		t.Error("the first tap ends the VPN:", err)
	}
	if e.ServerInUse() != "other" {
		t.Error(e.ServerInUse())
	}
	// Smart connect on: another one that works
	b, _ := json.Marshal(other.profile())
	if err := e.SwitchServer(serverConfig("gone", p, `,"smart":[{"id":"x","profile":`+string(b)+`}]`)); err != nil || e.ServerInUse() != "x" {
		t.Error("smart:", err, e.ServerInUse())
	}
	// locked profile: the error does not tell the address
	p.Lock = true
	p.Address = "localhost"
	if err := e.SwitchServer(serverConfig("gone", p, "")); err == nil || strings.Contains(err.Error(), "localhost") {
		t.Error(err)
	}
	// stopped in the middle
	done := make(chan error, 1)
	go func() { done <- e.SwitchServer(serverConfig("hang", hang.profile(), "")) }()
	time.Sleep(100 * time.Millisecond)
	e.Stop()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Error("still running")
	}
}

func TestCanSwitch(t *testing.T) {
	s := startWeb(t, 0, 0)
	e := phoneOn(t, serverConfig("a", s.profile(), ""))
	p := s.profile()
	p.Name = "other"
	for more, want := range map[string]bool{"": true, `,"smart":[]`: true, `,"warp":true`: false, `,"dnsCache":false`: false, `,"includeLocal":true`: false} {
		if e.CanSwitch(serverConfig("b", p, more)) != want {
			t.Error(more, "want", want)
		}
	}
	if e.CanSwitch("{") {
		t.Error("nonsense")
	}
}

// The Control Center button after a change: the new server, until the app writes another configuration.
func TestSwitchRemembered(t *testing.T) {
	SetDataDir(t.TempDir())
	defer SetDataDir("")
	a, b, c := startWeb(t, 0, 0).profile(), startWeb(t, 0, 0).profile(), startWeb(t, 0, 0).profile()
	ja, jb, jc := serverConfig("a", a, ""), serverConfig("b", b, ""), serverConfig("c", c, "")
	is := func(got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("starts %.200s", got)
		}
	}
	is(StartConfig(ja, true), ja)
	e := phoneOn(t, ja)
	if err := e.SwitchServer(jb); err != nil {
		t.Fatal(err)
	}
	is(StartConfig(ja, false), jb) // Control Center
	is(StartConfig(ja, false), jb) // ... again
	if err := e.SwitchServer(jc); err != nil {
		t.Fatal(err)
	}
	is(StartConfig(ja, false), jc)
	is(StartConfig(jb, false), jb) // the app has written another one meanwhile
	is(StartConfig(ja, false), ja)
	if err := e.SwitchServer(jb); err != nil {
		t.Fatal(err)
	}
	is(StartConfig(ja, true), ja) // started in the app: exactly what it says
	is(StartConfig(ja, false), ja)
	if err := e.SwitchServer(jb); err != nil {
		t.Fatal(err)
	}
	if err := e.SwitchServer(ja); err != nil {
		t.Fatal(err)
	}
	is(StartConfig(ja, false), ja)
}
