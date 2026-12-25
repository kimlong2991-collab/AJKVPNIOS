package ajkcore

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"sync"
	"time"
)

// "On direct" only works when the phone's own internet can reach those servers. On a zero-data / carrier-payload plan,
// or a network that blocks Telegram, it cannot: the push connection was routed around the VPN into a dead end and no
// notification ever arrived, while Happ / V2Box (everything through the tunnel) showed them. So the direct path is
// tested at connect and on every network change; what it cannot reach goes through the tunnel instead.
//
// A test is a TLS handshake on the real network (the extension's own sockets never enter the tunnel). Carriers answer
// TCP for blocked addresses with their own pages, so the server must also show a certificate with the right name.

type directTarget struct {
	host  string // name to resolve and to send as SNI
	addr  string // fixed address ("" = resolve host)
	ports []string
	names []string // accepted certificate name endings
	alpn  []string
}

// any one of them reachable = Apple push works direct (iOS itself uses 5223, then 443)
var applePushTargets = []directTarget{
	{host: "1-courier.push.apple.com", ports: []string{"5223", "443"}, names: []string{"push.apple.com"}, alpn: []string{"apns-security-v3"}},
}

// ALL of them must be reachable: one switch covers Telegram and Meta, and some carriers give only Facebook for free
var chatDirectTargets = []directTarget{
	{host: "api.telegram.org", addr: "149.154.167.220", ports: []string{"443"}, names: []string{"telegram.org"}},
	{host: "g.whatsapp.net", ports: []string{"443"}, names: []string{"whatsapp.net", "whatsapp.com", "facebook.com"}},
}

func certNameOK(c *x509.Certificate, ends []string) bool {
	for _, n := range append([]string{c.Subject.CommonName}, c.DNSNames...) {
		n = strings.ToLower(n)
		for _, e := range ends {
			if n == e || strings.HasSuffix(n, "."+e) {
				return true
			}
		}
	}
	return false
}

// tryTarget: the server at addr shows its own certificate within d. The handshake itself may fail afterwards (Apple's
// push servers want a device certificate): reaching the server is all that counts.
func tryTarget(t directTarget, addr string, d time.Duration) bool {
	until := time.Now().Add(d)
	c, err := net.DialTimeout("tcp", addr, d)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(until)
	seen := false
	_ = tls.Client(c, &tls.Config{
		ServerName:         t.host,
		NextProtos:         t.alpn,
		CurvePreferences:   smallHelloCurves,
		InsecureSkipVerify: true, // only the name is compared: no data is sent on this connection
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) > 0 {
				if leaf, err := x509.ParseCertificate(raw[0]); err == nil {
					seen = certNameOK(leaf, t.names)
				}
			}
			return nil
		},
	}).Handshake()
	return seen
}

// targetReachable: resolve + every port at once, two rounds (the first packet after radio sleep is often lost).
func targetReachable(t directTarget, d time.Duration) bool {
	res := make(chan bool, 2*len(t.ports))
	go func() {
		ip := t.addr
		if ip == "" {
			ip = resolveHost(t.host)
		}
		if ip == "" {
			for i := 0; i < cap(res); i++ {
				res <- false
			}
			return
		}
		for round := 0; round < 2; round++ {
			for _, p := range t.ports {
				go func(p string, wait time.Duration) {
					time.Sleep(wait)
					res <- tryTarget(t, net.JoinHostPort(ip, p), d-wait)
				}(p, time.Duration(round)*d/3)
			}
		}
	}()
	end := time.After(d)
	for i := 0; i < cap(res); i++ {
		select {
		case ok := <-res:
			if ok {
				return true
			}
		case <-end:
			return false
		}
	}
	return false
}

// checkDirect tests what the user wants on direct. Takes at most d.
func checkDirect(wantApple, wantChat bool, d time.Duration) (apple, chat bool) {
	var wg sync.WaitGroup
	if wantApple {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var mu sync.Mutex
			var in sync.WaitGroup
			for _, t := range applePushTargets {
				in.Add(1)
				go func(t directTarget) {
					defer in.Done()
					if targetReachable(t, d) {
						mu.Lock()
						apple = true
						mu.Unlock()
					}
				}(t)
			}
			in.Wait()
		}()
	}
	if wantChat {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok := make(chan bool, len(chatDirectTargets))
			for _, t := range chatDirectTargets {
				go func(t directTarget) { ok <- targetReachable(t, d) }(t)
			}
			all := true
			for range chatDirectTargets {
				all = <-ok && all
			}
			chat = all
		}()
	}
	wg.Wait()
	return apple, chat
}

const directCheckTime = 3500 * time.Millisecond

// RecheckDirect repeats the test on the current network (blocking, a few seconds). true = the tunnel's routes must be
// applied again (IncludeApns / ChatDirect have changed).
func (e *Engine) RecheckDirect() bool {
	a, c := checkDirect(!e.cfg.IncludeApns, e.cfg.ChatDirect, directCheckTime)
	rememberDirect(a, c)
	e.mu.Lock()
	defer e.mu.Unlock()
	routes := e.routesLate // the server's own address came or changed after the first settings
	e.routesLate, e.guessed = false, false
	if a == e.appleOK && c == e.chatOK {
		return routes
	}
	e.appleOK, e.chatOK = a, c
	if e.stack != nil {
		e.stack.direct.setOn(a)
		e.stack.direct.setChat(c)
	}
	return true
}

// DirectPending: something the user wants on direct goes through the tunnel because the test failed. One failed test can
// be a weak moment, so the provider asks again once.
func (e *Engine) DirectPending() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.guessed || e.routesLate || (!e.cfg.IncludeApns && !e.appleOK) || (e.cfg.ChatDirect && !e.chatOK)
}
