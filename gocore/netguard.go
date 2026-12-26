package ajkcore

import (
	"sync"
	"sync/atomic"
	"time"
)

// netGuard keeps the internet working while the VPN is on, whatever the phone's network does (Android: NetGuard.java). After a
// change, or when nothing comes back any more, the old connections are cut and the server is asked for a real answer from the
// internet, again and again, until there is one. Before, a change cut the connections once and hoped: when the new network was
// not ready in that moment, only disconnecting and connecting the VPN helped.
type netGuard struct {
	alive     func() bool // the session still runs
	up        func() int64
	down      func() int64
	failed    func() bool                   // connections or lookups keep failing right now
	online    func() bool                   // the phone has a network
	check     func(wait time.Duration) bool // a real answer from the internet through the server
	reset     func()                        // cut everything opened before, open anew
	busy      func() bool                   // Verify looks at the server right now: only network changes count
	switching func() bool                   // a new server is being tested: nothing is cut, the old one is on its way out
	dead      func()                        // no answer after several tries although the phone is online (Smart connect: another server)

	mu         sync.Mutex
	changed    bool
	poked      bool
	wake       chan struct{}
	recovering atomic.Bool
}

const (
	guardTick  = 2 * time.Second
	guardStall = 6 * time.Second  // asked, and nothing came back for this long: look
	guardCalm  = 20 * time.Second // everything was fine: the next suspicion waits (a dead site is not the VPN)
)

const checkWait = 6 * time.Second // how long a server may take to answer

var guardWait = []time.Duration{300 * time.Millisecond, 700 * time.Millisecond, 1500 * time.Millisecond, 2500 * time.Millisecond,
	4 * time.Second, 5 * time.Second}

func (g *netGuard) start() {
	g.wake = make(chan struct{}, 1)
	go g.loop()
}

func (g *netGuard) signal() {
	select {
	case g.wake <- struct{}{}:
	default:
	}
}

// change: the phone's network or address changed. Never blocks; every call counts, also in the middle of a recovery.
func (g *netGuard) change() {
	g.mu.Lock()
	g.changed = true
	g.mu.Unlock()
	g.signal()
}

// poke: look now (the iPhone woke up, the same network came back): the path may have died meanwhile.
func (g *netGuard) poke() {
	g.mu.Lock()
	g.poked = true
	g.mu.Unlock()
	g.signal()
}

func (g *netGuard) takeChange() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	c := g.changed
	g.changed = false
	return c
}

func (g *netGuard) isChanged() bool { g.mu.Lock(); defer g.mu.Unlock(); return g.changed }

func (g *netGuard) pause(d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-g.wake:
	}
}

func (g *netGuard) loop() {
	lastUp, lastDown := int64(-1), int64(-1)
	var since, calm time.Time
	for g.alive() {
		g.pause(guardTick)
		if !g.alive() {
			return
		}
		g.mu.Lock()
		poke := g.poked
		g.poked = false
		g.mu.Unlock()
		if g.takeChange() {
			g.recover()
			lastUp, since, calm = -1, time.Time{}, time.Time{}
			continue
		}
		up, down, now := g.up(), g.down(), time.Now()
		if lastUp < 0 || down != lastDown {
			since = time.Time{}
		} else if since.IsZero() && up > lastUp {
			since = now // something was asked and nothing has come back since
		}
		lastUp, lastDown = up, down
		stalled := !since.IsZero() && now.Sub(since) >= guardStall
		if g.busy() || now.Before(calm) && !poke || !(poke || stalled || g.failed()) {
			continue
		}
		since = time.Time{}
		if g.online() && !g.check(checkWait) && g.alive() {
			g.recover()
			lastUp, calm = -1, time.Time{}
		} else {
			calm = time.Now().Add(guardCalm)
		}
	}
}

func (g *netGuard) recover() {
	g.recovering.Store(true)
	defer g.recovering.Store(false)
	var last time.Time
	var down int64
	reset := func() {
		g.reset()
		last, down = time.Now(), g.down()
	}
	reset()
	tries, offline := 0, 0
	for g.alive() {
		if g.isChanged() {
			// several events belong to one change: a moment for them, then once more for all of them
			if d := 700*time.Millisecond - time.Since(last); d > 0 {
				time.Sleep(d)
			}
			g.takeChange()
			reset()
			tries = 0
		}
		if !g.online() { // nothing to try; now and then anyway, iOS's own view can be wrong
			if offline++; offline%8 != 0 {
				g.pause(time.Second)
				continue
			}
		}
		if g.switching != nil && g.switching() {
			g.pause(300 * time.Millisecond)
			tries = 0
			continue
		}
		// The first tries are short: one that began before the network was ready can only hang.
		t0 := time.Now()
		ok := g.check(min(checkWait, 3*time.Second+time.Duration(tries)*time.Second))
		hung := time.Since(t0) > 2*time.Second
		if g.isChanged() || !g.alive() {
			continue
		}
		// Apps receive through it: fine too (a server that cannot reach the test sites). Cutting them again would be the bug.
		if ok || g.down() > down {
			return
		}
		tries++
		if tries >= 3 && g.online() {
			g.dead()
		}
		g.pause(guardWait[min(tries, len(guardWait))-1])
		if g.down() > down && !g.isChanged() {
			return
		}
		if (tries%2 == 0 || hung) && !g.isChanged() && (g.switching == nil || !g.switching()) { // hung: whatever is open is of no use
			reset()
		}
	}
}

// dnsFailing: several lookups in a row got no answer at all.
func (st *netStack) dnsFailing() bool { return st.dns.failed.Load() >= 3 }
