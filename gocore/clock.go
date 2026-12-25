package ajkcore

import (
	"math"
	"strings"
	"sync"
	"time"
)

// Real time for logins that carry a timestamp (AJK hello, VMess auth ID: the server allows +-120 s).
// An iPhone with Date & Time set by hand, or a clock that drifted, was refused without any answer ("timeout").
// The real time is read from the HTTP Date header of plain-HTTP servers (port 80: no TLS, so a wrong clock cannot
// break the check itself) and kept as an offset to the device clock.
var clock = struct {
	mu      sync.Mutex
	offset  float64 // real time - device time, seconds
	synced  bool
	syncing bool
	gen     int
}{}

// clockNow is seconds since 1970, corrected.
func clockNow() float64 {
	clock.mu.Lock()
	o := clock.offset
	clock.mu.Unlock()
	return float64(time.Now().UnixNano())/1e9 + o
}

func clockSkew() float64 {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.offset
}

func clockSynced() bool {
	clock.mu.Lock()
	defer clock.mu.Unlock()
	return clock.synced
}

// clockSync reads the real time once (or again with force). Returns as soon as one source answered, after wait at most;
// a later answer is still applied in the background.
func clockSync(force bool, wait time.Duration) {
	clock.mu.Lock()
	if clock.synced && !force {
		clock.mu.Unlock()
		return
	}
	gen0 := clock.gen
	if !clock.syncing {
		clock.syncing = true
		go func() {
			clockRun()
			clock.mu.Lock()
			clock.syncing = false
			clock.mu.Unlock()
		}()
	}
	clock.mu.Unlock()
	end := time.Now().Add(wait)
	for time.Now().Before(end) {
		clock.mu.Lock()
		g, busy := clock.gen, clock.syncing
		clock.mu.Unlock()
		if g != gen0 || !busy {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func clockRun() {
	sources := []string{"1.1.1.1", "captive.apple.com", "www.google.com"}
	ch := make(chan float64, len(sources))
	for _, s := range sources {
		go func(h string) { ch <- clockFetch(h) }(s)
	}
	for range sources {
		if real := <-ch; real > 0 { // first answer wins
			off := real - float64(time.Now().UnixNano())/1e9
			clock.mu.Lock()
			if math.Abs(off) < 2 { // Date has 1 s resolution: ignore the noise
				off = 0
			}
			clock.offset = off
			clock.synced = true
			clock.gen++
			clock.mu.Unlock()
			rememberClock()
			return
		}
	}
}

// clockFetch: HEAD over plain TCP and the Date header of the reply (0 = no answer).
func clockFetch(host string) float64 {
	t0 := time.Now()
	c, err := openTCP(host, 80, nil, 4)
	if err != nil {
		return 0
	}
	defer c.close()
	if c.send([]byte("HEAD / HTTP/1.1\r\nHost: "+host+"\r\nUser-Agent: AJKVPN\r\nConnection: close\r\n\r\n")) != nil {
		return 0
	}
	var head string
	if c.withDeadline(4, func() (e error) { head, e = c.readHead(); return }) != nil {
		return 0
	}
	rtt := time.Since(t0).Seconds()
	v, ok := httpHeader(head, "date")
	if !ok {
		return 0
	}
	d, err := time.Parse(time.RFC1123, strings.TrimSpace(v))
	if err != nil {
		return 0
	}
	return float64(d.Unix()) + rtt/2 + 0.5 // the header is rounded down to the second
}

// clockHint is appended to an error when the clock is far off and the real time could not be read.
func clockHint() string {
	if math.Abs(clockSkew()) > 90 {
		return "" // known and already corrected
	}
	return " If it keeps failing: Settings > General > Date & Time > Set Automatically ON."
}
