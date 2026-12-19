package ajkcore

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// "Apple on direct" (Settings, on by default - like V2Box's Route Settings > Apple on direct).
//
// On:  Apple's network 17.0.0.0/8 and Apple's IPv6 ranges skip the tunnel (routes, PacketTunnelProvider), Apple
//      domain names are resolved outside the tunnel, and every connection to an address such a lookup returned
//      (Apple's CDNs: iCloud, App Store, push ...) goes direct from the extension instead of through the server.
// Off: everything goes through the tunnel, Apple push too - for zero-data / carrier-payload users, whose direct
//      traffic is blocked or billed (with "direct" their notifications could never connect).
//
// The switch is the inverse of the existing "includeApns" config field, so older app versions keep their behaviour.

// appleDirectSuffixes: names (and their subdomains) answered outside the tunnel when Apple on direct is on.
var appleDirectSuffixes = []string{
	"apple.com", "icloud.com", "icloud-content.com", "me.com", "mzstatic.com", "itunes.com", "appstore.com",
	"apple-cloudkit.com", "apple-livephotoskit.com", "cdn-apple.com", "aaplimg.com", "apple-dns.net", "apple.news",
	"apple-mapkit.com", "push-apple.com.akadns.net",
}

func dnsIsAppleDirect(q []byte) bool {
	n := dnsQName(q)
	for _, s := range appleDirectSuffixes {
		if n == s || strings.HasSuffix(n, "."+s) {
			return true
		}
	}
	return false
}

// dnsAnswerIPs: IPv4 addresses (A records) of a DNS answer, with their TTL in seconds.
func dnsAnswerIPs(d []byte) (ips []uint32, ttls []int) {
	if len(d) < 12 {
		return nil, nil
	}
	qd, an := int(binary.BigEndian.Uint16(d[4:])), int(binary.BigEndian.Uint16(d[6:]))
	pos := 12
	for i := 0; i < qd && pos < len(d); i++ {
		pos = dnsSkipName(d, pos) + 4
	}
	for i := 0; i < an && pos < len(d); i++ {
		pos = dnsSkipName(d, pos)
		if pos+10 > len(d) {
			break
		}
		typ := binary.BigEndian.Uint16(d[pos:])
		ttl := int(binary.BigEndian.Uint32(d[pos+4:]))
		rl := int(binary.BigEndian.Uint16(d[pos+8:]))
		pos += 10
		if pos+rl > len(d) {
			break
		}
		if typ == 1 && rl == 4 {
			ips = append(ips, binary.BigEndian.Uint32(d[pos:]))
			ttls = append(ttls, ttl)
		}
		pos += rl
	}
	return ips, ttls
}

// ------------------------------------------------------------------ addresses that go direct

type directSet struct {
	mu   sync.Mutex
	on   bool
	chat bool // Chat apps on direct
	ips  map[uint32]int64 // address -> until (ms)
	// The VPN server's own addresses: ALWAYS direct, whatever the switches say. With Include All Networks the iPhone's
	// Personal Hotspot guests (a PC, another iPhone) are carried by this tunnel too, and their own AJKVPN dials the same
	// server: through the tunnel the server had to connect to its own public address (many VPS cannot) and DNS to its
	// own port 53 was handed to an ordinary resolver, so the guest's VPN never connected, on every server type.
	pinned map[uint32]bool
}

// pin: addresses that always go direct (the VPN server). Replaces the previous list.
func (d *directSet) pin(ips []uint32) {
	m := map[uint32]bool{}
	for _, ip := range ips {
		m[ip] = true
	}
	d.mu.Lock()
	d.pinned = m
	d.mu.Unlock()
}

// isPinned: is ip the VPN server itself?
func (d *directSet) isPinned(ip uint32) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.pinned[ip]
}

const directMaxIPs = 4096

func (d *directSet) setOn(on bool) {
	d.mu.Lock()
	if d.on && !on {
		d.ips = nil // learned addresses may be Apple's: they go through the tunnel now
	}
	d.on = on
	d.mu.Unlock()
}
func (d *directSet) isOn() bool    { d.mu.Lock(); defer d.mu.Unlock(); return d.on }

// learn the addresses of an answer for an Apple name. Kept TTL + 10 min (an app keeps using an address it got
// a while ago), at least 5 min, at most 2 h.
func (d *directSet) learn(answer []byte) {
	ips, ttls := dnsAnswerIPs(answer)
	if len(ips) == 0 {
		return
	}
	now := nowMs()
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.on && !d.chat {
		return
	}
	if d.ips == nil {
		d.ips = map[uint32]int64{}
	}
	for i, ip := range ips {
		keep := int64(ttls[i]+600) * 1000
		if keep < 300_000 {
			keep = 300_000
		}
		if keep > 7_200_000 {
			keep = 7_200_000
		}
		if until := now + keep; until > d.ips[ip] {
			d.ips[ip] = until
		}
	}
	if len(d.ips) > directMaxIPs {
		for ip, until := range d.ips {
			if until < now || len(d.ips) > directMaxIPs {
				delete(d.ips, ip)
			}
		}
	}
}

// has: should a connection to ip go direct? Apple's own 17.0.0.0/8 always (with the switch on).
func (d *directSet) has(ip uint32) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pinned[ip] {
		return true // the VPN server itself (hotspot guests running their own VPN)
	}
	if !d.on && !d.chat {
		return false
	}
	if ip>>24 == 17 {
		return d.on // Apple's own network follows the Apple switch only
	}
	until, ok := d.ips[ip]
	return ok && until > nowMs()
}

// ------------------------------------------------------------------ direct connections (from the extension: not tunnelled)

type directTCP struct{ c net.Conn }

func dialDirectTCP(host string, port int) (tcpTunnel, error) {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 10*time.Second)
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return &directTCP{c: c}, nil
}

func (t *directTCP) write(b []byte) error   { _, err := t.c.Write(b); return err }
func (t *directTCP) awaitConnected() error { return nil }
func (t *directTCP) close()                { t.c.Close() }
func (t *directTCP) shutdownOutput() error {
	if tc, ok := t.c.(*net.TCPConn); ok {
		return tc.CloseWrite()
	}
	return nil
}

// read: nil, nil = the far end finished sending (EOF), like the tunnel.
func (t *directTCP) read() ([]byte, error) {
	b := make([]byte, 32*1024)
	n, err := t.c.Read(b)
	if n > 0 {
		return b[:n], nil
	}
	if errors.Is(err, io.EOF) {
		return nil, nil
	}
	if err == nil {
		err = errors.New("read failed")
	}
	return nil, err
}

type directUDP struct{ c net.Conn }

func dialDirectUDP(host string, port int) (udpTunnel, error) {
	c, err := net.Dial("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	return &directUDP{c: c}, nil
}

func (u *directUDP) send(d []byte) error { _, err := u.c.Write(d); return err }
func (u *directUDP) close()              { u.c.Close() }
func (u *directUDP) recv() ([]byte, error) {
	b := make([]byte, 65536)
	n, err := u.c.Read(b)
	if err != nil {
		return nil, err
	}
	return b[:n], nil
}

// ------------------------------------------------------------------ "Chat apps on direct" (Settings, on by default)
//
// Telegram, WhatsApp and Messenger skip the tunnel: their IP ranges are excluded routes (PacketTunnelProvider) and
// their names are resolved outside the tunnel, so their connections (and the notification extensions that fetch a
// message when its push arrives) never depend on the tunnel. Meta serves Facebook / Instagram from the same
// addresses, so those go direct as well. Off: everything through the tunnel (zero-data / carrier-payload users).

var chatDirectSuffixes = []string{
	"telegram.org", "telegram.me", "t.me", "cdn-telegram.org", "telesco.pe", "tdesktop.com",
	"whatsapp.net", "whatsapp.com", "wa.me",
	"facebook.com", "facebook.net", "fbcdn.net", "fbsbx.com", "fb.com", "messenger.com", "m.me",
}

func dnsIsChatDirect(q []byte) bool {
	n := dnsQName(q)
	for _, s := range chatDirectSuffixes {
		if n == s || strings.HasSuffix(n, "."+s) {
			return true
		}
	}
	return false
}

func (d *directSet) setChat(on bool) {
	d.mu.Lock()
	if d.chat && !on {
		d.ips = nil
	}
	d.chat = on
	d.mu.Unlock()
}
func (d *directSet) chatIsOn() bool  { d.mu.Lock(); defer d.mu.Unlock(); return d.chat }
