package ajkcore

import (
	"encoding/json"
	"strings"
	"sync/atomic"
	"time"
)

// Smart connect (like Android's SmartPick.kt): which server works, and which of them is the fastest right now. It runs in
// the network extension, so the Control Center button, the widget and Shortcuts use it too while the app is closed.
//
// Every server gets the same real test: a web request through it and the time of the answer on the open connection. A
// server that only accepts connections but carries nothing (an ended V2RAY account, a CDN whose server is off) fails it.

type smartServer struct {
	ID      string
	Profile Profile
}

const (
	smartParallel = 6                       // the extension has little memory
	smartGrace    = 1500 * time.Millisecond // after the first working server the others get this long to beat it
	smartLimit    = 25 * time.Second
	smartBad      = 5 * time.Minute // a server that failed is left out for this long
)

func decodeSmart(js string) []smartServer {
	var raw struct {
		Smart []struct {
			ID      string          `json:"id"`
			Profile json.RawMessage `json:"profile"`
		} `json:"smart"`
	}
	if json.Unmarshal([]byte(js), &raw) != nil {
		return nil
	}
	var out []smartServer
	for _, s := range raw.Smart {
		if p, err := decodeProfile(string(s.Profile)); err == nil && s.ID != "" && !p.Notice {
			out = append(out, smartServer{s.ID, p})
		}
	}
	return out
}

func smartSlow(p *Profile) bool { return p.isDnsLike() || p.isVayDns() }

// smartAsk: one server's test; how long a web answer takes through it.
func smartAsk(p Profile, host, path string, limit time.Duration) (time.Duration, error) {
	c := newClient(p)
	if !p.isVayDns() { // the VDNS tunnel is shared with a running VPN
		defer c.shutdown()
	}
	return withTimeout(limit, nil, func() (time.Duration, error) {
		t, err := c.openTCP(host, 80)
		if err != nil {
			return 0, err
		}
		defer t.close()
		defer time.AfterFunc(limit, t.close).Stop() // nobody waits for it any more
		first, err := smartOnce(t, host, path)      // includes the server's own connect
		if err != nil {
			return 0, err
		}
		if again, err := smartOnce(t, host, path); err == nil && again < first { // the clean round trip
			first = again
		}
		return first, nil
	})
}

func smartOnce(t tcpTunnel, host, path string) (time.Duration, error) {
	t0 := time.Now()
	if err := t.write([]byte("HEAD " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: Mozilla/5.0\r\nConnection: keep-alive\r\n\r\n")); err != nil {
		return 0, err
	}
	head := ""
	for !strings.Contains(head, "\r\n\r\n") {
		d, err := t.read()
		if err != nil {
			return 0, err
		}
		if d == nil {
			return 0, ajkErr("Server closed the connection")
		}
		head += string(d)
		if !strings.HasPrefix("HTTP/", head[:min(5, len(head))]) || len(head) > 65536 {
			return 0, ajkErr("no web answer through this server")
		}
	}
	return time.Since(t0), nil
}

func smartMeasure(p Profile) (time.Duration, error) {
	a, b := 4500*time.Millisecond, 3500*time.Millisecond
	if smartSlow(&p) {
		a, b = 9*time.Second, 6*time.Second
	}
	d, err := smartAsk(p, "1.1.1.1", "/", a)
	if err != nil { // some servers cannot reach 1.1.1.1
		d, err = smartAsk(p, "www.google.com", "/generate_204", b)
	}
	return d, err
}

// smartBest tests the servers in their order, a few at a time. DNS tunnels (slow, and heavy for the extension: one at a
// time) only when nothing else works. nil = none works, or stopped.
func smartBest(list []smartServer, stopped func() bool, measure func(Profile) (time.Duration, error)) *smartServer {
	var fast, slow []smartServer
	for _, s := range list {
		if smartSlow(&s.Profile) {
			slow = append(slow, s)
		} else {
			fast = append(fast, s)
		}
	}
	if s := smartRace(fast, smartParallel, stopped, measure); s != nil || stopped() {
		return s
	}
	return smartRace(slow, 1, stopped, measure)
}

func smartRace(list []smartServer, parallel int, stopped func() bool, measure func(Profile) (time.Duration, error)) *smartServer {
	if len(list) == 0 {
		return nil
	}
	type result struct {
		i  int
		d  time.Duration
		ok bool
	}
	done := make(chan result, len(list))
	var next atomic.Int32
	var over atomic.Bool
	defer over.Store(true)
	for w := 0; w < min(parallel, len(list)); w++ {
		go func() {
			for !over.Load() {
				i := int(next.Add(1)) - 1
				if i >= len(list) {
					return
				}
				d, err := measure(list[i].Profile)
				done <- result{i, d, err == nil}
			}
		}()
	}
	best := -1
	var bestD time.Duration
	end := time.Now().Add(smartLimit)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for left := len(list); left > 0 && time.Now().Before(end) && !stopped(); {
		select {
		case <-tick.C:
		case r := <-done:
			left--
			if !r.ok {
				continue
			}
			if best < 0 {
				if parallel == 1 { // DNS tunnels one by one: the first that works
					return &list[r.i]
				}
				if g := time.Now().Add(smartGrace); g.Before(end) {
					end = g
				}
			}
			if best < 0 || r.d < bestD {
				best, bestD = r.i, r.d
			}
		}
	}
	if best < 0 || stopped() {
		return nil
	}
	return &list[best]
}

// ------------------------------------------------------------------ engine

func (e *Engine) profile() Profile { e.mu.Lock(); defer e.mu.Unlock(); return e.cfg.Profile }

func (e *Engine) smartOn() bool { return len(e.smart) > 0 }

// markBad leaves the current server out for a while.
func (e *Engine) markBad() {
	e.mu.Lock()
	e.bad[e.serverID] = time.Now()
	e.mu.Unlock()
}

// findBest: the fastest working server. nil = none.
func (e *Engine) findBest() *smartServer {
	now := time.Now()
	var list []smartServer
	clock := false
	e.mu.Lock()
	for _, s := range e.smart {
		if s.Profile.Exp > 0 && now.Unix() >= s.Profile.Exp {
			continue
		}
		if at, ok := e.bad[s.ID]; ok && now.Sub(at) < smartBad {
			continue
		}
		clock = clock || s.Profile.needsClock()
		list = append(list, s)
	}
	running := e.running && e.cfg.Profile.isVayDns()
	e.mu.Unlock()
	setDevice(e.cfg.DeviceID, e.cfg.DeviceName)
	if clock {
		clockSync(false, 1500*time.Millisecond)
	}
	s := smartBest(list, e.stopped.Load, smartMeasure)
	if !running && (s == nil || !s.Profile.isVayDns()) {
		vayReset() // tunnels the tests opened
	}
	return s
}

// Pick chooses the server when Smart connect is on (nothing happens when it is off). Blocking, before Prepare / Connect.
func (e *Engine) Pick() error {
	if !e.smartOn() {
		return nil
	}
	s := e.findBest()
	if s == nil {
		return ajkErr("No working server found")
	}
	e.mu.Lock()
	e.cfg.Profile, e.serverID = s.Profile, s.ID
	e.mu.Unlock()
	return nil
}

// switchTo moves the running VPN to another server: same interface, same packet engine, new tunnels. Apps reconnect at once.
func (e *Engine) switchTo(s *smartServer) bool {
	c, err := e.newSession(s.Profile)
	if err != nil {
		return false
	}
	pinned := serverAddrs(&s.Profile, e.cfg.DNS)
	e.mu.Lock()
	st, old := e.stack, e.client
	if !e.running || st == nil {
		e.mu.Unlock()
		c.shutdown()
		return false
	}
	e.client, e.cfg.Profile, e.serverID, e.pinned = c, s.Profile, s.ID, pinned
	e.mu.Unlock()
	e.up.cur.Store(c)
	st.direct.pin(pinned)
	if old != nil {
		old.shutdown()
	}
	c.enablePool(true)
	st.networkChanged(true)
	socksReset(st)
	return true
}

// replaceDead (stall watch): the server stopped answering and new connections did not help. The others are tested while
// the VPN stays up. Nothing changes when none answers: then it is the phone's own internet.
func (e *Engine) replaceDead(c *ajkClient, quiet *time.Time) {
	time.Sleep(2 * time.Second)
	if e.stopped.Load() || c.check("1.1.1.1", 5*time.Second) == nil || c.check("www.google.com", 5*time.Second) == nil {
		return
	}
	s := e.findBest()
	if s == nil {
		*quiet = time.Now().Add(time.Minute) // do not test them all again at once
		return
	}
	e.mu.Lock()
	same := s.ID == e.serverID
	e.mu.Unlock()
	if !same {
		e.markBad()
		e.switchTo(s)
	}
}

// switchUp is the network stack's upstream: always the client of the current server.
type switchUp struct{ cur atomic.Pointer[ajkClient] }

func (u *switchUp) openTCP(host string, port int) (tcpTunnel, error) {
	return u.cur.Load().openTCP(host, port)
}
func (u *switchUp) openUDP(host string, port int) (udpTunnel, error) {
	return u.cur.Load().openUDP(host, port)
}
func (u *switchUp) supportsCone() bool                    { return u.cur.Load().supportsCone() }
func (u *switchUp) openCone(id []byte) (*xudpConn, error) { return u.cur.Load().openCone(id) }
func (u *switchUp) dropWarm()                             { u.cur.Load().dropWarm() }
