package ajkcore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

func tlsServer(t *testing.T, name string) (ip, port string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{ClientAuth: tls.RequireAnyClientCert, // like Apple's: the handshake fails later
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p
}

func TestDirectCheck(t *testing.T) {
	oa, oc := applePushTargets, chatDirectTargets
	defer func() { applePushTargets, chatDirectTargets = oa, oc }()
	ip, good := tlsServer(t, "courier.push.apple.com")
	_, portal := tlsServer(t, "login.carrier.com")
	_, tg := tlsServer(t, "api.telegram.org")
	ln, _ := net.Listen("tcp", "127.0.0.1:0") // accepts, never answers: a carrier's transparent proxy
	defer ln.Close()
	_, mute, _ := net.SplitHostPort(ln.Addr().String())
	ap := func(ports ...string) []directTarget {
		return []directTarget{{host: "1-courier.push.apple.com", addr: ip, ports: ports, names: []string{"push.apple.com"}}}
	}
	ct := func(port string) directTarget {
		return directTarget{host: "api.telegram.org", addr: ip, ports: []string{port}, names: []string{"telegram.org"}}
	}
	d := 900 * time.Millisecond
	applePushTargets = ap(mute, good) // one port is enough
	chatDirectTargets = []directTarget{ct(tg), ct(mute)}
	if a, c := checkDirect(true, true, d); !a || c {
		t.Fatal("apple reachable, chat only half:", a, c)
	}
	applePushTargets = ap(portal, mute)
	chatDirectTargets = []directTarget{ct(tg), ct(tg)}
	t0 := time.Now()
	if a, c := checkDirect(true, true, d); a || !c {
		t.Fatal("carrier page must not count as Apple:", a, c)
	}
	if time.Since(t0) > 4*d {
		t.Fatal("check too slow", time.Since(t0))
	}

	// engine: blocked -> through the tunnel; another network where it works -> direct again
	st := newNetStack(func([]byte) {}, &echoUp{})
	defer st.stop()
	e := &Engine{cfg: &tunnelConfig{ChatDirect: true}, stack: st, appleOK: true, chatOK: true}
	if !e.RecheckDirect() || !e.IncludeApns() || !e.ChatDirect() || st.direct.isOn() || !e.DirectPending() {
		t.Fatal("blocked Apple push must go through the tunnel")
	}
	if e.RecheckDirect() {
		t.Fatal("nothing changed: routes stay")
	}
	applePushTargets = ap(good)
	if !e.RecheckDirect() || e.IncludeApns() || !st.direct.isOn() || e.DirectPending() {
		t.Fatal("reachable Apple push must be direct")
	}
	off := &Engine{cfg: &tunnelConfig{IncludeApns: true}} // the user's "off" wins
	if off.RecheckDirect() || !off.IncludeApns() || off.ChatDirect() || off.DirectPending() {
		t.Fatal("switches off must stay off")
	}
}

// A gRPC / XHTTP connection that worked is not cut for being quiet; a server that never answers still is.
func TestInboxIdle(t *testing.T) {
	b := newH2Inbox(50*time.Millisecond, func(int) {})
	if _, err := b.readSome(); err == nil {
		t.Fatal("silent server must time out")
	}
	b.push([]byte("a"), 0)
	b.readSome()
	go func() { time.Sleep(250 * time.Millisecond); b.push([]byte("push"), 0) }()
	if d, err := b.readSome(); err != nil || string(d) != "push" {
		t.Fatal("idle connection was cut:", err)
	}
	go func() { time.Sleep(50 * time.Millisecond); b.finish(nil) }()
	if _, err := b.readFull(1); !isEOF(err) {
		t.Fatal("close must wake the reader:", err)
	}
}

// slowUDP opens late and then blocks once in send, like a tunnel with a stalled TCP connection.
type slowUDP struct {
	mu   sync.Mutex
	sent []string
	gate chan struct{}
	done chan struct{}
}

func (u *slowUDP) send(d []byte) error {
	u.mu.Lock()
	u.sent = append(u.sent, string(d))
	u.mu.Unlock()
	if string(d) == "stall" {
		<-u.gate
	}
	return nil
}
func (u *slowUDP) recv() ([]byte, error) { <-u.done; return nil, errors.New("closed") }
func (u *slowUDP) close()                { close(u.done) }

type slowUp struct {
	echoUp
	u *slowUDP
}

func (s *slowUp) openUDP(string, int) (udpTunnel, error) {
	time.Sleep((gameStaleMs + 150) * time.Millisecond)
	return s.u, nil
}

func TestGameStaleDatagrams(t *testing.T) {
	u := &slowUDP{gate: make(chan struct{}), done: make(chan struct{})}
	st := newNetStack(func([]byte) {}, &slowUp{u: u})
	defer st.stop()
	send := func(s string) { st.udpData(devIP, 5000, remIP, 30000, []byte(s)) }
	send("login") // queued while the tunnel opens: must still go out
	send("stall")
	time.Sleep((gameStaleMs + 300) * time.Millisecond)
	if gameLive.Load() != 1 {
		t.Fatal("game flow not counted")
	}
	send("old1")
	send("old2")
	time.Sleep((gameStaleMs + 100) * time.Millisecond)
	send("new")
	close(u.gate)
	time.Sleep(100 * time.Millisecond)
	u.mu.Lock()
	got := append([]string(nil), u.sent...)
	u.mu.Unlock()
	if len(got) != 3 || got[0] != "login" || got[1] != "stall" || got[2] != "new" {
		t.Fatal("sent:", got)
	}
}
