package ajkcore

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// What the last session learned, so the next connect waits for nothing: the server's address, whether Apple push works without the VPN,
// whether the iPhone's clock is right. Everything is still looked up again right after the start and corrected when it changed.
// Kept in the extension's own folder; without one (tests, the app itself) nothing is remembered.
type startMem struct {
	Hosts    map[string]string `json:"hosts"` // name -> address that was found last
	Apple    bool              `json:"apple"`
	Chat     bool              `json:"chat"`
	DirectAt int64             `json:"directAt"` // unix s of that test
	ClockAt  int64             `json:"clockAt"`  // unix s: the clock was right
}

const (
	startFile     = "start.json"
	startMaxHosts = 60
	startMaxAge   = 7 * 24 * 3600
)

var startState = struct {
	mu     sync.Mutex
	loaded string
	m      startMem
}{}

func startPath() string {
	d, _ := warpDataDir.Load().(string)
	if d == "" {
		return ""
	}
	return filepath.Join(d, startFile)
}

// startUse runs f on the remembered values; f returns true when it changed them.
func startUse(f func(m *startMem) bool) {
	p := startPath()
	s := &startState
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded != p || s.m.Hosts == nil {
		s.m = startMem{}
		if p != "" {
			if b, err := os.ReadFile(p); err == nil {
				_ = json.Unmarshal(b, &s.m)
			}
		}
		if s.m.Hosts == nil {
			s.m.Hosts = map[string]string{}
		}
		s.loaded = p
	}
	if f(&s.m) && p != "" {
		if b, err := json.Marshal(s.m); err == nil {
			tmp := p + ".new"
			if os.WriteFile(tmp, b, 0o600) == nil {
				_ = os.Rename(tmp, p)
			}
		}
	}
}

func rememberHost(host, ip string) {
	k := strings.ToLower(host)
	startUse(func(m *startMem) bool {
		if m.Hosts[k] == ip {
			return false
		}
		if len(m.Hosts) >= startMaxHosts {
			m.Hosts = map[string]string{}
		}
		m.Hosts[k] = ip
		return true
	})
}

func lastHost(host string) (ip string) {
	startUse(func(m *startMem) bool { ip = m.Hosts[strings.ToLower(host)]; return false })
	return ip
}

func rememberDirect(apple, chat bool) {
	now := time.Now().Unix()
	startUse(func(m *startMem) bool {
		if m.Apple == apple && m.Chat == chat && now-m.DirectAt < 3600 {
			return false
		}
		m.Apple, m.Chat, m.DirectAt = apple, chat, now
		return true
	})
}

func lastDirect() (apple, chat, ok bool) {
	now := time.Now().Unix()
	startUse(func(m *startMem) bool {
		apple, chat, ok = m.Apple, m.Chat, m.DirectAt > 0 && now-m.DirectAt < startMaxAge
		return false
	})
	return
}

func rememberClock() {
	now := time.Now().Unix()
	right := math.Abs(clockSkew()) < 30
	startUse(func(m *startMem) bool {
		if !right {
			was := m.ClockAt != 0
			m.ClockAt = 0
			return was
		}
		if a := now - m.ClockAt; a >= 0 && a < 3600 {
			return false
		}
		m.ClockAt = now
		return true
	})
}

func clockWasRight() (ok bool) {
	now := time.Now().Unix()
	startUse(func(m *startMem) bool {
		a := now - m.ClockAt
		ok = m.ClockAt > 0 && a >= 0 && a < startMaxAge
		return false
	})
	return ok
}
