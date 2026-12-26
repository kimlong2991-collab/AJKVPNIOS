package ajkcore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"time"
)

// Another server while the VPN is on. Before, the app stopped the whole VPN and started it again: for a moment the iPhone had its normal
// network, apps connected there, and those connections hung when the VPN came back ("connected, no internet"). Now the VPN stays up: the new
// server is tested next to the old one, which goes on working meanwhile, and then takes over in one moment. The apps hear at once that their
// connections are over and open new ones, which go through the new server.

// CanSwitch: only the server is another one. Other settings (DNS, WARP, Include APNs ...) need a new start.
func (e *Engine) CanSwitch(configJSON string) bool {
	e.mu.Lock()
	ok := e.running && e.stack != nil && e.warp == nil
	e.mu.Unlock()
	return ok && !e.cfg.Warp && reflect.DeepEqual(switchRest(e.raw), switchRest(configJSON))
}

// switchRest is a configuration without its server.
func switchRest(js string) map[string]any {
	var m map[string]any
	if json.Unmarshal([]byte(js), &m) != nil {
		return map[string]any{"bad": time.Now().UnixNano()}
	}
	for _, k := range []string{"profile", "serverId", "smart"} {
		delete(m, k)
	}
	return m
}

// SwitchServer moves the running VPN to the server of configJSON. Blocking: returns when apps use the new server. An error means that it does not
// work (then the provider ends the VPN and shows why, like for a normal start). nil also when the VPN was stopped or a newer
// choice came meanwhile: ServerInUse tells.
func (e *Engine) SwitchServer(configJSON string) error {
	cfg, err := decodeConfig(configJSON)
	if err != nil {
		return err
	}
	turn := e.turn.Add(1)
	e.switching.Add(1)
	defer e.switching.Add(-1)
	mine := func() bool { return e.turn.Load() == turn && !e.stopped.Load() }
	p := cfg.Profile
	c, err := e.newSession(p)
	if err != nil {
		return ajkErr(hideServer(&p, err.Error()))
	}
	used := false
	defer func() {
		if !used {
			c.shutdown()
		}
	}()
	addrs := make(chan []uint32, 1)
	go func() { addrs <- serverAddrs(&p, e.cfg.DNS) }()
	e.mu.Lock()
	e.smart = decodeSmart(configJSON)
	g := e.guard
	e.mu.Unlock()
	if p.needsClock() && !clockWasRight() {
		clockSync(false, clockWait)
	}
	tries := 3
	if smartSlow(&p) { // DNS tunnels: 12 s each
		tries = 2
	}
	var last error
	for i := 0; i < tries && mine(); i++ {
		if i > 0 {
			if p.needsClock() && !clockSynced() {
				clockSync(true, 3*time.Second)
			}
			time.Sleep(300 * time.Millisecond)
		}
		if last = c.alive(checkWait); last == nil {
			break
		}
		if e.offline.Load() || g != nil && g.isChanged() { // the iPhone's own network is missing: the guard waits for it
			last = nil
			break
		}
	}
	if !mine() {
		return nil
	}
	if last != nil {
		if e.smartOn() { // Smart connect: another one that works
			e.mu.Lock()
			e.bad[cfg.ServerID] = time.Now()
			e.mu.Unlock()
			if s := e.findBest(); s != nil && e.switchTo(s, turn) {
				return nil
			}
			if !mine() {
				return nil
			}
		}
		hint := ""
		if p.needsClock() {
			hint = clockHint()
		}
		return ajkErr(hideServer(&p, last.Error()+hint))
	}
	var pinned []uint32
	late := false
	select {
	case pinned = <-addrs:
	case <-time.After(500 * time.Millisecond):
		late = true
	}
	if used = e.takeOver(c, p, cfg.ServerID, pinned, turn); !used {
		return nil
	}
	keepSwitched(configJSON)
	if late {
		go e.lateAddrs(c, <-addrs)
	}
	return nil
}

// ServerInUse is the app's id of the server that carries the traffic now.
func (e *Engine) ServerInUse() string { e.mu.Lock(); defer e.mu.Unlock(); return e.serverID }

// takeOver: from now on everything goes through c. false = stopped, or a newer choice (another turn).
func (e *Engine) takeOver(c *ajkClient, p Profile, id string, pinned []uint32, turn int64) bool {
	e.mu.Lock()
	st, old := e.stack, e.client
	if !e.running || st == nil || e.turn.Load() != turn {
		e.mu.Unlock()
		return false
	}
	e.client, e.cfg.Profile, e.serverID, e.pinned = c, p, id, pinned
	e.up.cur.Store(c)
	e.mu.Unlock()
	st.direct.pin(pinned)
	st.serverChanged()
	if old != nil {
		old.shutdown()
	}
	c.enablePool(true)
	return true
}

// ------------------------------------------------------------------ the Control Center button after a switch

// iOS keeps the configuration the VPN was started with, and the Control Center button, the widget and Shortcuts start with that one: after a switch
// they would go back to the server before it. The extension remembers the new choice next to it.

type switchedConfig struct {
	From string `json:"from"` // hash of the configuration iOS has
	To   string `json:"to"`
}

const switchFile = "switched.json"

var savedConfig string // the configuration iOS has, of the running session

func switchPath() string {
	if d, _ := warpDataDir.Load().(string); d != "" {
		return filepath.Join(d, switchFile)
	}
	return ""
}

func configHash(js string) string {
	h := sha256.Sum256([]byte(js))
	return hex.EncodeToString(h[:])
}

// StartConfig is the configuration to start with. saved = the one iOS has; fromApp = started by the app, which has just written it.
func StartConfig(saved string, fromApp bool) string {
	startState.mu.Lock()
	defer startState.mu.Unlock()
	savedConfig = saved
	f := switchPath()
	if f == "" {
		return saved
	}
	b, err := os.ReadFile(f)
	if err != nil {
		return saved
	}
	var s switchedConfig
	if !fromApp && json.Unmarshal(b, &s) == nil && s.From == configHash(saved) {
		if _, err := decodeConfig(s.To); err == nil {
			return s.To
		}
	}
	_ = os.Remove(f) // the app has chosen anew since
	return saved
}

func keepSwitched(to string) {
	startState.mu.Lock()
	defer startState.mu.Unlock()
	f := switchPath()
	if f == "" || savedConfig == "" {
		return
	}
	if to == savedConfig {
		_ = os.Remove(f)
		return
	}
	if b, err := json.Marshal(switchedConfig{configHash(savedConfig), to}); err == nil && os.WriteFile(f+".new", b, 0o600) == nil {
		_ = os.Rename(f+".new", f)
	}
}
