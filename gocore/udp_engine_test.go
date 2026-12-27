//go:build linux || darwin

package ajkcore

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The whole core as on the phone: apps -> network interface -> engine -> UDP server. The server must reach web servers on 198.18.0.9:80 and
// 1.1.1.1:443. AJK_UDP_STOP / AJK_UDP_START = commands that stop and start it.
func TestUDPEngine(t *testing.T) {
	p := udpTestProfile(t)
	stop, start := strings.Fields(os.Getenv("AJK_UDP_STOP")), strings.Fields(os.Getenv("AJK_UDP_START"))
	if len(stop) == 0 || len(start) == 0 {
		t.Skip("no commands given")
	}
	e := phoneOn(t, serverConfig("a", p, ""))
	if err := e.Verify(); err != nil {
		t.Fatal(err)
	}
	apps, end := startApps(t, 8)
	time.Sleep(2 * time.Second)
	for i := 0; i < 3; i++ {
		e.NetworkChanged()
		time.Sleep(1500 * time.Millisecond)
	}
	for i, a := range apps {
		t.Logf("app %d: %d pages, %d late, %d cut, longest gap %d ms", i, a.ok.Load(), a.bad.Load(), a.cut.Load(), a.longest.Load())
		if a.cut.Load() > 0 || a.ok.Load() < 100 {
			t.Error("a network change disturbed the apps")
		}
	}
	t.Log(e.Stats())
	if out, err := exec.Command(stop[0], stop[1:]...).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	time.Sleep(9 * time.Second)
	if err := exec.Command(start[0], start[1:]...).Start(); err != nil {
		t.Fatal(err)
	}
	was := apps[0].ok.Load()
	t0 := time.Now()
	for apps[0].ok.Load() < was+5 {
		if time.Since(t0) > 20*time.Second {
			t.Fatal("the internet did not come back")
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("9 s without the server; internet back %v after it was", time.Since(t0).Round(10*time.Millisecond))
	end()
}
