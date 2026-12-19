package ajkcore

// Settings > Cloudflare WARP (like the Android app): phone -> the user's server -> Cloudflare WARP -> internet, so
// websites see a Cloudflare address. The device's raw IPv4 packets go into a WireGuard session with WARP; WireGuard's
// UDP datagrams travel through the AJK server (openUDP), so no TCP/IP stack is needed. The free WARP device is signed up
// on first use, through the server, and kept in the extension's container. Sign-up request and the 3-byte client id as
// in shahradelahi/cloudflare-warp (MIT); data path from the WireGuard paper. Not affiliated with Cloudflare.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	warpAPI       = "https://api.cloudflareclient.com/v0a1922/reg"
	warpMTU       = 1280
	warpFile      = "warp-device.json"
	wgWindow      = 2048
	wgRekeyMs     = 120_000
	wgRejectMs    = 180_000
	wgRetryMs     = 1_500
	wgKeepaliveMs = 20_000
	wgDeadMs      = 15_000
)

// warpDNS: the resolvers used while WARP is on (when the user set none).
var warpDNS = []string{"1.1.1.1", "1.0.0.1"}

var warpEndpoints = []struct {
	host string
	port int
}{{"162.159.192.1", 2408}, {"162.159.195.1", 500}, {"188.114.96.1", 1701}, {"188.114.97.1", 4500}}

var warpDataDir atomic.Value // string

// SetDataDir: a folder the extension may write to (Application Support). The WARP device is saved there.
func SetDataDir(dir string) { warpDataDir.Store(dir) }

func warpPath() string {
	d, _ := warpDataDir.Load().(string)
	if d == "" {
		if h, err := os.UserHomeDir(); err == nil {
			d = filepath.Join(h, "Library", "Application Support")
		}
	}
	_ = os.MkdirAll(d, 0o700)
	return filepath.Join(d, warpFile)
}

type warpDevice struct {
	Priv     string `json:"priv"`
	Peer     string `json:"peer"`
	ClientID string `json:"cid"`
	V4       string `json:"v4"`
	At       int64  `json:"at"`
	Endpoint int    `json:"ep"`
}

func (d *warpDevice) keys() (priv, peer, cid []byte, err error) {
	priv, e1 := base64.StdEncoding.DecodeString(d.Priv)
	peer, e2 := base64.StdEncoding.DecodeString(d.Peer)
	cid, e3 := base64.StdEncoding.DecodeString(d.ClientID)
	if e1 != nil || e2 != nil || e3 != nil || len(priv) != 32 || len(peer) != 32 || len(cid) != 3 || parseIPv4(d.V4) == nil {
		return nil, nil, nil, ajkErr("Cloudflare WARP sign-up: unexpected answer")
	}
	return priv, peer, cid, nil
}

func loadWarpDevice() *warpDevice {
	b, err := os.ReadFile(warpPath())
	if err != nil {
		return nil
	}
	var d warpDevice
	if json.Unmarshal(b, &d) != nil {
		return nil
	}
	if _, _, _, err := d.keys(); err != nil {
		return nil
	}
	return &d
}

func saveWarpDevice(d *warpDevice) {
	if b, err := json.Marshal(d); err == nil {
		_ = os.WriteFile(warpPath(), b, 0o600)
	}
}

func forgetWarpDevice() { _ = os.Remove(warpPath()) }

// tunnelConn: a tcpTunnel of the AJK client as a net.Conn (for the sign-up HTTPS request through the server).
type tunnelConn struct {
	t    tcpTunnel
	rest []byte
}

func (c *tunnelConn) Read(b []byte) (int, error) {
	if len(c.rest) == 0 {
		d, err := c.t.read()
		if err != nil {
			return 0, err
		}
		if d == nil {
			return 0, io.EOF
		}
		c.rest = d
	}
	n := copy(b, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}
func (c *tunnelConn) Write(b []byte) (int, error) {
	if err := c.t.write(append([]byte(nil), b...)); err != nil {
		return 0, err
	}
	return len(b), nil
}
func (c *tunnelConn) Close() error                       { c.t.close(); return nil }
func (c *tunnelConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *tunnelConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *tunnelConn) SetDeadline(t time.Time) error      { return nil }
func (c *tunnelConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *tunnelConn) SetWriteDeadline(t time.Time) error { return nil }

// warpRegister signs a new WARP device up. via != nil: through the AJK server (zero-data plans reach nothing else).
func warpRegister(priv []byte, via upstream) (*warpDevice, error) {
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(map[string]any{
		"install_id": "", "fcm_token": "", "tos": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"key": base64.StdEncoding.EncodeToString(pub), "type": "Android", "model": "PC", "locale": "en_US", "warp_enabled": true,
	})
	tr := &http.Transport{
		// Cloudflare's sign-up refuses other TLS versions
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives:   true,
	}
	if via != nil {
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, p, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port, _ := strconv.Atoi(p)
			t, err := via.openTCP(h, port)
			if err != nil {
				return nil, err
			}
			if err := t.awaitConnected(); err != nil {
				t.close()
				return nil, err
			}
			return &tunnelConn{t: t}, nil
		}
	}
	cl := &http.Client{Transport: tr, Timeout: 20 * time.Second}
	req, _ := http.NewRequest("POST", warpAPI, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", "a-6.30-3596")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errors.New("HTTP " + strconv.Itoa(resp.StatusCode))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil {
		return nil, ajkErr("Cloudflare WARP sign-up: unexpected answer")
	}
	if r, ok := top["result"]; ok {
		raw = r
	}
	var r struct {
		Config struct {
			ClientID string `json:"client_id"`
			Peers    []struct {
				PublicKey string `json:"public_key"`
			} `json:"peers"`
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
				} `json:"addresses"`
			} `json:"interface"`
		} `json:"config"`
	}
	if json.Unmarshal(raw, &r) != nil || len(r.Config.Peers) == 0 {
		return nil, ajkErr("Cloudflare WARP sign-up: unexpected answer")
	}
	v4 := r.Config.Interface.Addresses.V4
	if i := strings.IndexByte(v4, '/'); i >= 0 {
		v4 = v4[:i]
	}
	d := &warpDevice{Priv: base64.StdEncoding.EncodeToString(priv), Peer: r.Config.Peers[0].PublicKey,
		ClientID: r.Config.ClientID, V4: v4, At: time.Now().Unix()}
	if _, _, _, err := d.keys(); err != nil {
		return nil, err
	}
	return d, nil
}

// warpDeviceFor: the saved device, or a new one (through the server first, then direct).
func warpDeviceFor(via upstream) (*warpDevice, error) {
	if d := loadWarpDevice(); d != nil {
		return d, nil
	}
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return nil, err
	}
	priv[0] &= 248
	priv[31] = priv[31]&127 | 64
	d, err := warpRegister(priv, via)
	if err != nil {
		d2, err2 := warpRegister(priv, nil)
		if err2 != nil {
			return nil, ajkErr("Cloudflare WARP sign-up failed: " + err.Error())
		}
		d = d2
	}
	saveWarpDevice(d)
	return d, nil
}

// ------------------------------------------------------------------ WireGuard (Noise_IKpsk2, no preshared key)

type wgSession struct {
	local, remote uint32
	tx, rx        []byte
	born          int64
	counter       atomic.Uint64
	mu            sync.Mutex
	top           int64
	seen          [wgWindow / 64]uint64
}

// fresh: false for a datagram that was already accepted (or is too old to tell).
func (s *wgSession) fresh(n int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n < 0 || n <= s.top-wgWindow {
		return false
	}
	bit := func(i int64, on bool) {
		w, m := (i%wgWindow)/64, uint64(1)<<(i%64)
		if on {
			s.seen[w] |= m
		} else {
			s.seen[w] &^= m
		}
	}
	if n > s.top {
		if n-s.top >= wgWindow {
			s.seen = [wgWindow / 64]uint64{}
		} else {
			for i := s.top + 1; i <= n; i++ {
				bit(i, false)
			}
		}
		s.top = n
	} else if s.seen[(n%wgWindow)/64]>>(n%64)&1 != 0 {
		return false
	}
	bit(n, true)
	return true
}

type wgPending struct {
	local uint32
	e     []byte
	c, h  []byte
	at    int64
}

type warpPlane struct {
	priv, peer, reserved []byte
	pub, staticDH, mac1  []byte
	address              uint32
	via                  upstream
	sink                 func([]byte)

	mu        sync.Mutex
	cur, prev *wgSession
	pending   *wgPending
	tries     int
	lastStamp int64

	wireMu sync.Mutex
	wire   udpTunnel
	queue  chan []byte
	ep     atomic.Int64
	run    atomic.Bool
	lastTx atomic.Int64
	unans  atomic.Int64 // oldest packet sent since something last came back (0 = none)
	up     chan struct{}
	upOnce sync.Once
	stopCh chan struct{}

	upBytes, downBytes atomic.Int64

	probeMu   sync.Mutex
	probePort uint16
	probeAns  chan []byte
}

func wgNow() int64 { return time.Now().UnixMilli() }

func newWarpPlane(d *warpDevice, via upstream, sink func([]byte)) (*warpPlane, error) {
	priv, peer, cid, err := d.keys()
	if err != nil {
		return nil, err
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	sdh, err := curve25519.X25519(priv, peer)
	if err != nil {
		return nil, err
	}
	w := &warpPlane{priv: priv, peer: peer, reserved: cid, pub: pub, staticDH: sdh, via: via, sink: sink,
		mac1: bhash([]byte("mac1----"), peer), address: ipU32(parseIPv4(d.V4)),
		queue: make(chan []byte, 256), up: make(chan struct{}), stopCh: make(chan struct{})}
	w.ep.Store(int64(d.Endpoint))
	w.lastTx.Store(wgNow())
	return w, nil
}

// endpoint: index of the address in use, to start with it next time.
func (w *warpPlane) endpoint() int { return int(w.ep.Load() % int64(len(warpEndpoints))) }

// connect starts the threads and waits for WARP's answer.
func (w *warpPlane) connect(timeout time.Duration) bool {
	w.run.Store(true)
	go w.linkLoop()
	go w.timerLoop()
	go w.sendLoop()
	select {
	case <-w.up:
		return w.run.Load()
	case <-time.After(timeout):
		return false
	}
}

func (w *warpPlane) stop() {
	if !w.run.Swap(false) {
		return
	}
	close(w.stopCh)
	w.upOnce.Do(func() { close(w.up) })
	w.wireMu.Lock()
	if w.wire != nil {
		w.wire.close()
	}
	w.wireMu.Unlock()
}

// reconnect: the phone switched network. A new UDP tunnel; the WireGuard session itself goes on.
func (w *warpPlane) reconnect() {
	w.wireMu.Lock()
	if w.wire != nil {
		w.wire.close()
	}
	w.wireMu.Unlock()
}

// input: one packet from the device.
func (w *warpPlane) input(p []byte) {
	if len(p) < 20 || p[0]>>4 != 4 {
		return // IPv6 is not carried
	}
	h := int(p[0]&15) * 4
	// QUIC is refused (ICMP port unreachable): apps use TCP at once instead of waiting for QUIC to time out
	if p[9] == 17 && len(p) >= h+4 && binary.BigEndian.Uint16(p[h+2:]) == 443 {
		w.refuse(p, h)
		return
	}
	w.send(p)
	w.upBytes.Add(int64(len(p)))
}

func (w *warpPlane) refuse(p []byte, h int) {
	q := len(p)
	if q > h+8 {
		q = h + 8
	}
	r := make([]byte, 28+q)
	r[0], r[8], r[9] = 0x45, 64, 1
	binary.BigEndian.PutUint16(r[2:], uint16(len(r)))
	copy(r[12:16], p[16:20])
	copy(r[16:20], p[12:16])
	binary.BigEndian.PutUint16(r[10:], uint16(csumFold(csumAdd(0, r[:20]))))
	r[20], r[21] = 3, 3
	copy(r[28:], p[:q])
	binary.BigEndian.PutUint16(r[22:], uint16(csumFold(csumAdd(0, r[20:]))))
	w.sink(r)
}

func (w *warpPlane) send(p []byte) {
	w.mu.Lock()
	s := w.cur
	w.mu.Unlock()
	if s == nil || wgNow()-s.born > wgRejectMs {
		return // no session: dropped, like on any lossy link
	}
	w.data(s, p)
	w.unans.CompareAndSwap(0, wgNow())
}

func wgNonce(n uint64) []byte {
	b := make([]byte, 12)
	binary.LittleEndian.PutUint64(b[4:], n)
	return b
}

func (w *warpPlane) data(s *wgSession, p []byte) {
	n := s.counter.Add(1) - 1
	padded := make([]byte, (len(p)+15)/16*16)
	copy(padded, p)
	a, err := chacha20poly1305.New(s.tx)
	if err != nil {
		return
	}
	m := make([]byte, 16, 16+len(padded)+16)
	m[0] = 4
	binary.LittleEndian.PutUint32(m[4:], s.remote)
	binary.LittleEndian.PutUint64(m[8:], n)
	m = a.Seal(m, wgNonce(n), padded, nil)
	w.transmit(m)
}

func (w *warpPlane) transmit(m []byte) {
	copy(m[1:4], w.reserved) // WARP's client id, after the MAC
	w.wireMu.Lock()
	ok := w.wire != nil
	w.wireMu.Unlock()
	if !ok {
		return
	}
	select {
	case w.queue <- m:
	default: // full: dropped, TCP slows down instead of seconds of packets piling up
	}
}

func (w *warpPlane) sendLoop() {
	for w.run.Load() {
		var m []byte
		select {
		case m = <-w.queue:
		case <-w.stopCh:
			return
		}
		w.wireMu.Lock()
		t := w.wire
		w.wireMu.Unlock()
		if t == nil {
			continue
		}
		if err := t.send(m); err != nil {
			t.close() // linkLoop opens the next one
			continue
		}
		w.lastTx.Store(wgNow())
	}
}

func (w *warpPlane) linkLoop() {
	for w.run.Load() {
		e := warpEndpoints[w.endpoint()]
		t, err := w.via.openUDP(e.host, e.port)
		if err == nil {
			for len(w.queue) > 0 {
				<-w.queue
			}
			w.wireMu.Lock()
			w.wire = t
			w.wireMu.Unlock()
			w.mu.Lock()
			s := w.cur
			w.mu.Unlock()
			if s != nil && wgNow()-s.born < wgRekeyMs {
				w.data(s, nil)
			} else {
				w.handshake()
			}
			for w.run.Load() {
				m, err := t.recv()
				if err != nil || m == nil {
					break
				}
				w.receive(m)
			}
			w.wireMu.Lock()
			if w.wire == t {
				w.wire = nil
			}
			w.wireMu.Unlock()
			t.close()
		}
		select {
		case <-w.stopCh:
			return
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func (w *warpPlane) timerLoop() {
	tk := time.NewTicker(250 * time.Millisecond)
	defer tk.Stop()
	for {
		select {
		case <-w.stopCh:
			return
		case <-tk.C:
		}
		w.wireMu.Lock()
		has := w.wire != nil
		w.wireMu.Unlock()
		if !has {
			continue
		}
		t := wgNow()
		w.mu.Lock()
		s, p, tries := w.cur, w.pending, w.tries
		w.mu.Unlock()
		ua := w.unans.Load()
		switch {
		case p != nil:
			if t-p.at < wgRetryMs {
				continue
			}
			if tries%2 == 0 { // this address does not answer: the next one
				w.ep.Add(1)
				w.mu.Lock()
				w.pending = nil
				w.mu.Unlock()
				w.reconnect()
			} else {
				w.handshake()
			}
		case s == nil || t-s.born > wgRekeyMs || (ua != 0 && t-ua > wgDeadMs):
			w.handshake()
		case t-w.lastTx.Load() > wgKeepaliveMs:
			w.data(s, nil)
		}
	}
}

// ------------------------------------------------------------------ Noise helpers (BLAKE2s)

func bhash(parts ...[]byte) []byte {
	h, _ := blake2s.New256(nil)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func bhmac(key []byte, parts ...[]byte) []byte {
	m := hmac.New(func() hash.Hash { h, _ := blake2s.New256(nil); return h }, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

func wgKdf(key, input []byte, n int) [][]byte {
	t0 := bhmac(key, input)
	out := make([][]byte, 0, n)
	var t []byte
	for i := 1; i <= n; i++ {
		t = bhmac(t0, t, []byte{byte(i)})
		out = append(out, t)
	}
	return out
}

func wgSeal(key, ad, plain []byte) []byte {
	a, _ := chacha20poly1305.New(key)
	return a.Seal(nil, make([]byte, 12), plain, ad)
}

func wgOpen(key, ad, ct []byte) ([]byte, error) {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return a.Open(nil, make([]byte, 12), ct, ad)
}

// stamp: TAI64N, always newer than the one before (the peer refuses anything else). Caller holds w.mu.
func (w *warpPlane) stamp() []byte {
	ms := time.Now().UnixMilli()
	if ms <= w.lastStamp {
		ms = w.lastStamp + 1
	}
	w.lastStamp = ms
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b, 0x400000000000000a+uint64(ms/1000))
	binary.BigEndian.PutUint32(b[8:], uint32(ms%1000)*1_000_000)
	return b
}

func (w *warpPlane) handshake() {
	w.mu.Lock()
	w.tries++
	e := make([]byte, 32)
	_, _ = rand.Read(e)
	e[0] &= 248
	e[31] = e[31]&127 | 64
	ePub, _ := curve25519.X25519(e, curve25519.Basepoint)
	c := bhash([]byte("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"))
	h := bhash(bhash(c, []byte("WireGuard v1 zx2c4 Jason@zx2c4.com")), w.peer)
	m := make([]byte, 148)
	lb := make([]byte, 4)
	_, _ = rand.Read(lb)
	local := binary.LittleEndian.Uint32(lb)
	m[0] = 1
	binary.LittleEndian.PutUint32(m[4:], local)
	copy(m[8:40], ePub)
	c = wgKdf(c, ePub, 1)[0]
	h = bhash(h, ePub)
	dh, _ := curve25519.X25519(e, w.peer)
	k := wgKdf(c, dh, 2)
	c = k[0]
	st := wgSeal(k[1], h, w.pub)
	copy(m[40:88], st)
	h = bhash(h, st)
	k = wgKdf(c, w.staticDH, 2)
	c = k[0]
	ts := wgSeal(k[1], h, w.stamp())
	copy(m[88:116], ts)
	h = bhash(h, ts)
	mh, _ := blake2s.New128(w.mac1)
	mh.Write(m[:116])
	copy(m[116:132], mh.Sum(nil))
	w.pending = &wgPending{local: local, e: e, c: c, h: h, at: wgNow()}
	w.mu.Unlock()
	w.transmit(m)
}

func (w *warpPlane) receive(m []byte) {
	if len(m) < 32 {
		return
	}
	m[1], m[2], m[3] = 0, 0, 0
	switch m[0] {
	case 2:
		if len(m) == 92 {
			w.response(m)
		}
	case 4:
		w.transport(m)
	}
}

func (w *warpPlane) response(m []byte) {
	w.mu.Lock()
	p := w.pending
	if p == nil || binary.LittleEndian.Uint32(m[8:]) != p.local {
		w.mu.Unlock()
		return
	}
	er := m[12:44]
	c := wgKdf(p.c, er, 1)[0]
	h := bhash(p.h, er)
	d1, _ := curve25519.X25519(p.e, er)
	c = wgKdf(c, d1, 1)[0]
	d2, _ := curve25519.X25519(w.priv, er)
	c = wgKdf(c, d2, 1)[0]
	k := wgKdf(c, make([]byte, 32), 3)
	h = bhash(h, k[1])
	if _, err := wgOpen(k[2], h, m[44:60]); err != nil {
		w.mu.Unlock()
		return
	}
	keys := wgKdf(k[0], nil, 2)
	n := &wgSession{local: p.local, remote: binary.LittleEndian.Uint32(m[4:]), tx: keys[0], rx: keys[1], born: wgNow(), top: -1}
	w.prev, w.cur = w.cur, n
	w.pending = nil
	w.tries = 0
	w.mu.Unlock()
	w.unans.Store(0)
	w.data(n, nil) // the peer may only send after it has seen a packet of the new session
	w.upOnce.Do(func() { close(w.up) })
}

func (w *warpPlane) transport(m []byte) {
	idx := binary.LittleEndian.Uint32(m[4:])
	w.mu.Lock()
	var s *wgSession
	for _, x := range []*wgSession{w.cur, w.prev} {
		if x != nil && x.local == idx {
			s = x
			break
		}
	}
	w.mu.Unlock()
	if s == nil || wgNow()-s.born > wgRejectMs {
		return
	}
	n := binary.LittleEndian.Uint64(m[8:])
	a, err := chacha20poly1305.New(s.rx)
	if err != nil {
		return
	}
	p, err := a.Open(nil, wgNonce(n), m[16:], nil)
	if err != nil || !s.fresh(int64(n)) {
		return
	}
	w.unans.Store(0)
	if len(p) < 20 || p[0]>>4 != 4 {
		return // keep-alive, or IPv6
	}
	l := int(binary.BigEndian.Uint16(p[2:]))
	if l < 20 || l > len(p) {
		return
	}
	p = p[:l]
	if w.takeProbe(p) {
		return
	}
	w.downBytes.Add(int64(l))
	w.sink(p)
}

// ------------------------------------------------------------------ "online" check: a DNS answer through WARP

func (w *warpPlane) takeProbe(p []byte) bool {
	h := int(p[0]&15) * 4
	if p[9] != 17 || len(p) < h+8 {
		return false
	}
	w.probeMu.Lock()
	port, ch := w.probePort, w.probeAns
	w.probeMu.Unlock()
	if ch == nil || binary.BigEndian.Uint16(p[h+2:]) != port || binary.BigEndian.Uint16(p[h:]) != 53 {
		return false
	}
	select {
	case ch <- append([]byte(nil), p[h+8:]...):
	default:
	}
	return true
}

// online: true as soon as a website name came back through WARP (not after the handshake alone).
func (w *warpPlane) online(timeout time.Duration) bool {
	q := dnsQueryA("speed.cloudflare.com")
	port := uint16(40000 + time.Now().UnixNano()%20000)
	ch := make(chan []byte, 1)
	w.probeMu.Lock()
	w.probePort, w.probeAns = port, ch
	w.probeMu.Unlock()
	defer func() { w.probeMu.Lock(); w.probeAns = nil; w.probeMu.Unlock() }()
	pkt := udpPacket(w.address, port, ipU32(parseIPv4(warpDNS[0])), 53, q)
	end := time.Now().Add(timeout)
	for time.Now().Before(end) {
		w.send(pkt)
		select {
		case a := <-ch:
			if len(a) >= 12 && a[0] == q[0] && a[1] == q[1] && binary.BigEndian.Uint16(a[6:]) > 0 {
				return true
			}
		case <-time.After(1500 * time.Millisecond):
		}
	}
	return false
}

func dnsQueryA(name string) []byte {
	q := []byte{byte(time.Now().UnixNano()), 0x5a, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

func udpPacket(src uint32, sport uint16, dst uint32, dport uint16, data []byte) []byte {
	p := make([]byte, 28+len(data))
	p[0], p[8], p[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	binary.BigEndian.PutUint32(p[12:], src)
	binary.BigEndian.PutUint32(p[16:], dst)
	binary.BigEndian.PutUint16(p[10:], uint16(csumFold(csumAdd(0, p[:20]))))
	binary.BigEndian.PutUint16(p[20:], sport)
	binary.BigEndian.PutUint16(p[22:], dport)
	binary.BigEndian.PutUint16(p[24:], uint16(8+len(data)))
	copy(p[28:], data)
	ph := make([]byte, 12)
	copy(ph, p[12:20])
	ph[9] = 17
	binary.BigEndian.PutUint16(ph[10:], uint16(8+len(data)))
	ck := uint16(csumFold(csumAdd(csumAdd(0, ph), p[20:])))
	if ck == 0 {
		ck = 0xffff
	}
	binary.BigEndian.PutUint16(p[26:], ck)
	return p
}

// startWarp: sign up when needed and wait until a website name came back through WARP (blocking).
func startWarp(via upstream, sink func([]byte)) (*warpPlane, *warpDevice, error) {
	d, err := warpDeviceFor(via)
	if err != nil {
		return nil, nil, err
	}
	w, err := newWarpPlane(d, via, sink)
	if err != nil {
		forgetWarpDevice()
		return nil, nil, err
	}
	if w.connect(22*time.Second) && w.online(15*time.Second) {
		d.Endpoint = w.endpoint()
		saveWarpDevice(d)
		return w, d, nil
	}
	w.stop()
	// a device that Cloudflare deleted never gets an answer: sign up again next time (not a fresh one)
	if time.Now().Unix()-d.At > 24*3600 {
		forgetWarpDevice()
	}
	return nil, nil, ajkErr("Cloudflare WARP did not answer through this server. Turn it off in Settings or try another server")
}
