package ajkcore

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// webSrv: VLESS over TCP that answers web requests after a delay. mode: 0 works, 1 closes after the login, 2 is silent, 3 garbage.
type webSrv struct {
	ln   net.Listener
	mode atomic.Int32
	hits atomic.Int32
}

func startWeb(t *testing.T, delay time.Duration, mode int) *webSrv {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &webSrv{ln: ln}
	s.mode.Store(int32(mode))
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				h := make([]byte, 22) // version, uuid, addons, command, port, address type
				if _, err := io.ReadFull(c, h); err != nil {
					return
				}
				n := 4
				if h[21] == 2 {
					b := make([]byte, 1)
					io.ReadFull(c, b)
					n = int(b[0])
				}
				io.ReadFull(c, make([]byte, n))
				if s.mode.Load() == 1 {
					return
				}
				r := bufio.NewReader(c)
				first := []byte{0, 0}
				for {
					req, err := http.ReadRequest(r)
					if err != nil {
						return
					}
					_ = req
					s.hits.Add(1)
					if s.mode.Load() == 2 {
						continue
					}
					time.Sleep(delay)
					ans := "HTTP/1.1 204 No Content\r\n\r\n"
					if s.mode.Load() == 3 {
						ans = "SSH-2.0-x\r\n\r\n"
					}
					c.Write(append(first, ans...))
					first = nil
				}
			}()
		}
	}()
	return s
}

func (s *webSrv) profile() Profile {
	p := defaultProfile()
	p.Type, p.Proto, p.Net, p.Security = "v2ray", "vless", "tcp", "none"
	p.Address, p.Port = "127.0.0.1", s.ln.Addr().(*net.TCPAddr).Port
	p.Secret = "00112233-4455-6677-8899-aabbccddeeff"
	return p
}

func smartEngine(t *testing.T, selected string, ids []string, ps ...Profile) *Engine {
	t.Helper()
	type item struct {
		ID      string  `json:"id"`
		Profile Profile `json:"profile"`
	}
	var list []item
	var sel Profile
	for i, id := range ids {
		list = append(list, item{id, ps[i]})
		if id == selected {
			sel = ps[i]
		}
	}
	b, _ := json.Marshal(map[string]any{"profile": sel, "serverId": selected, "smart": list, "dns": []string{"8.8.8.8"}, "includeApns": true})
	e, err := NewEngine(string(b), flowFunc(func([]byte) {}))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *Engine) testServer() string {
	var o map[string]any
	json.Unmarshal([]byte(e.Stats()), &o)
	s, _ := o["server"].(string)
	return s
}

func TestSmartPick(t *testing.T) {
	gone := startWeb(t, 0, 0)
	gone.ln.Close()
	e := smartEngine(t, "gone", []string{"gone", "ended", "silent", "garbage", "300ms", "40ms", "120ms"}, gone.profile(),
		startWeb(t, 0, 1).profile(), startWeb(t, 0, 2).profile(), startWeb(t, 0, 3).profile(),
		startWeb(t, 300*time.Millisecond, 0).profile(), startWeb(t, 40*time.Millisecond, 0).profile(), startWeb(t, 120*time.Millisecond, 0).profile())
	defer e.Stop()
	t0 := time.Now()
	if err := e.Pick(); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s after %v", e.testServer(), time.Since(t0))
	if e.testServer() != "40ms" {
		late(t, "picked", e.testServer())
	}
	if d := time.Since(t0); d > 3*time.Second {
		late(t, "waited for dead servers:", d)
	}

	none := smartEngine(t, "a", []string{"a", "b"}, gone.profile(), startWeb(t, 0, 1).profile())
	if err := none.Pick(); err == nil || err.Error() != "No working server found" {
		t.Error("all dead:", err)
	}
	off := fastEngine(t, gone.profile()) // switched off: the selected server stays
	if off.Pick() != nil || off.smartOn() {
		t.Error("not off")
	}
	quiet := smartEngine(t, "a", []string{"a"}, startWeb(t, 0, 2).profile())
	go func() { time.Sleep(200 * time.Millisecond); quiet.Stop() }()
	t0 = time.Now()
	if quiet.Pick() == nil || time.Since(t0) > time.Second {
		t.Error("goes on after a stop", time.Since(t0))
	}
}

func TestSmartDnsLast(t *testing.T) {
	dns, ws := defaultProfile(), defaultProfile()
	dns.Type = "dns"
	list := []smartServer{{"dns", dns}, {"ws", ws}}
	no := func() bool { return false }
	ok := func(p Profile) (time.Duration, error) { return time.Millisecond, nil }
	if s := smartBest(list, no, ok); s == nil || s.ID != "ws" {
		t.Error("DNS before the rest", s)
	}
	if s := smartBest(list, no, func(p Profile) (time.Duration, error) {
		if p.Type != "dns" {
			return 0, ajkErr("dead")
		}
		return time.Millisecond, nil
	}); s == nil || s.ID != "dns" {
		t.Error("DNS not used when the rest is dead", s)
	}
}

// The running VPN moves to a working server, through the same network stack: a tapped server that is dead (Verify), then a
// server that dies later (stall watch). With no server left the VPN stays on.
func TestSmartFailover(t *testing.T) {
	dead, b, c := startWeb(t, 0, 1), startWeb(t, 20*time.Millisecond, 0), startWeb(t, 200*time.Millisecond, 0)
	e := smartEngine(t, "dead", []string{"dead", "b", "c"}, dead.profile(), b.profile(), c.profile())
	defer e.Stop()
	if err := e.Prepare(); err != nil { // tapped: no Pick
		t.Fatal(err)
	}
	e.Start()
	if err := e.Verify(); err != nil {
		t.Fatal(err)
	}
	if e.testServer() != "b" {
		t.Fatal("after a dead server:", e.testServer())
	}
	st := e.currentStack()
	through := func() bool {
		tun, err := st.up.openTCP("1.1.1.1", 80)
		if err != nil {
			return false
		}
		defer tun.close()
		_, err = smartOnce(tun, "1.1.1.1", "/")
		return err == nil
	}
	if !through() {
		t.Fatal("the stack does not use the new server")
	}
	b.mode.Store(1)
	end := time.Now().Add(70 * time.Second)
	t0 := time.Now()
	for time.Now().Before(end) && e.testServer() != "c" {
		st.addUp(400)
		time.Sleep(200 * time.Millisecond)
	}
	if e.testServer() != "c" || !through() {
		t.Fatal("after a server died:", e.testServer())
	}
	t.Logf("replaced after %v", time.Since(t0).Round(time.Second))
	if !strings.Contains(e.Stats(), `"server":"c"`) {
		t.Error(e.Stats())
	}
}
