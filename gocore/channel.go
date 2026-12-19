package ajkcore

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"unicode/utf8"
)

// AJK framed AEAD channel (ajk/proto.py).
//
//	HELLO = nonce(16) | unix_time(8, BE) | HMAC-SHA256(secret, "AJK-auth"|nonce|time)[:16]
//	keys  = HKDF-SHA256(secret, salt=nonce, info="AJK c2s" / "AJK s2c")
//	frame = AEAD(len:2)(18 bytes) | AEAD(payload)(len+16)       len == 0 -> EOF
const (
	ajkMaxPayload = 16384
	ajkVersion    = 1
	cmdTCP        = 1
	cmdUDP        = 2
	cmdMux        = 3 // AJK-MUX session (mux.go); servers without it close the channel and the client falls back
)

type ajkChannel struct {
	s      stream
	tx, rx *aeadCipher
	txn    uint64
	rxn    uint64
	prefix []byte
	txMu   sync.Mutex
}

func newClientChannel(s stream, secret string) *ajkChannel {
	key := []byte(secret)
	nonce := randBytes(16)
	t := uint64(clockNow()) // corrected clock: the server allows +-120 s
	ts := make([]byte, 8)
	binary.BigEndian.PutUint64(ts, t)
	msg := append(append([]byte("AJK-auth"), nonce...), ts...)
	tag := hmacSHA256(key, msg)
	hello := append(append(append([]byte{}, nonce...), ts...), tag[:16]...)
	return &ajkChannel{
		s:      s,
		tx:     newAeadCipher(hkdf32(key, nonce, "AJK c2s")),
		rx:     newAeadCipher(hkdf32(key, nonce, "AJK s2c")),
		prefix: hello,
	}
}

func (c *ajkChannel) send(data []byte) error {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	out := make([]byte, 0, len(data)+len(data)/800*36+80)
	if c.prefix != nil {
		out = append(out, c.prefix...)
		c.prefix = nil
	}
	var lb [2]byte
	for pos := 0; pos < len(data); {
		n := len(data) - pos
		if n > ajkMaxPayload {
			n = ajkMaxPayload
		}
		lb[0], lb[1] = byte(n>>8), byte(n)
		out = c.tx.seal(out, c.txn, lb[:])
		c.txn++
		out = c.tx.seal(out, c.txn, data[pos:pos+n])
		c.txn++
		pos += n
	}
	if len(out) == 0 {
		return nil
	}
	return c.s.write(out)
}

func (c *ajkChannel) sendEOF() error {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	var out []byte
	if c.prefix != nil {
		out = append(out, c.prefix...)
		c.prefix = nil
	}
	out = c.tx.seal(out, c.txn, []byte{0, 0})
	c.txn++
	return c.s.write(out)
}

// recv returns the next payload; an empty slice means EOF (half close). Single reader.
func (c *ajkChannel) recv() ([]byte, error) {
	hdr, err := c.s.readFull(2 + aeadTag)
	if err != nil {
		return nil, err
	}
	l, err := c.rx.open(c.rxn, hdr)
	if err != nil {
		return nil, err
	}
	c.rxn++
	n := int(l[0])<<8 | int(l[1])
	if n == 0 {
		return []byte{}, nil
	}
	body, err := c.s.readFull(n + aeadTag)
	if err != nil {
		return nil, err
	}
	r, err := c.rx.open(c.rxn, body)
	if err != nil {
		return nil, err
	}
	c.rxn++
	return r, nil
}

func (c *ajkChannel) close() { c.s.close() }

// ---------------------------------------------------------------------- command

var device = struct {
	mu        sync.Mutex
	id, name  string
	localIP   string
	haveLocal bool
}{}

func setDevice(id, name string) {
	device.mu.Lock()
	device.id = cleanDeviceID(id)
	device.name = cleanDeviceName(name)
	device.mu.Unlock()
}

func cleanDeviceID(v string) string {
	t := strings.TrimSpace(v)
	if len(t) < 8 || len(t) > 40 {
		return ""
	}
	for _, c := range t {
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return ""
		}
	}
	return t
}

func cleanDeviceName(v string) string {
	var b strings.Builder
	for _, r := range v {
		if r >= 32 && r != 127 {
			b.WriteRune(r)
		}
	}
	t := strings.TrimSpace(b.String())
	for len(t) > 40 {
		_, size := utf8.DecodeLastRuneInString(t)
		t = t[:len(t)-size]
	}
	return t
}

// encodeCommand: cc 0 = server default, 1 = BBR, 2 = CUBIC. Trailer: 0xCC cc 0xDD n ip [0xEE n id] [0xEF n name].
func encodeCommand(cmd byte, host string, port int, cc int) ([]byte, error) {
	o := []byte{ajkVersion, cmd}
	if v4 := parseIPv4(host); v4 != nil {
		o = append(o, 1)
		o = append(o, v4...)
	} else if strings.Contains(host, ":") {
		ip := net.ParseIP(stripBrackets(host))
		if ip == nil || ip.To16() == nil {
			return nil, ajkErr("bad IPv6 address")
		}
		o = append(o, 4)
		o = append(o, ip.To16()...)
	} else {
		h := []byte(host)
		if len(h) > 255 {
			return nil, ajkErr("host too long")
		}
		o = append(o, 3, byte(len(h)))
		o = append(o, h...)
	}
	o = append(o, byte(port>>8), byte(port))
	d := []byte(localIP())
	if len(d) > 45 {
		d = nil
	}
	device.mu.Lock()
	id, nm := []byte(device.id), []byte(device.name)
	device.mu.Unlock()
	ccv := byte(0)
	if cc >= 1 && cc <= 4 { // 1 BBR, 2 CUBIC, 3 BBR v2, 4 BBR v3
		ccv = byte(cc)
	}
	if len(d) > 0 || len(id) > 0 || len(nm) > 0 {
		o = append(o, 0xCC, ccv, 0xDD, byte(len(d)))
		o = append(o, d...)
		if len(id) > 0 {
			o = append(o, 0xEE, byte(len(id)))
			o = append(o, id...)
		}
		if len(nm) > 0 {
			o = append(o, 0xEF, byte(len(nm)))
			o = append(o, nm...)
		}
	} else if ccv != 0 {
		o = append(o, 0xCC, ccv)
	}
	return o, nil
}

// localIP is this device's own address on its network (first non-loopback IPv4, tunnel interfaces skipped).
func localIP() string {
	device.mu.Lock()
	defer device.mu.Unlock()
	if device.haveLocal {
		return device.localIP
	}
	found := "127.0.0.1"
	ifs, _ := net.Interfaces()
outer:
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if strings.HasPrefix(ifc.Name, "utun") || strings.HasPrefix(ifc.Name, "ipsec") || strings.HasPrefix(ifc.Name, "lo") {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if v4 := ipn.IP.To4(); v4 != nil && !(v4[0] == 169 && v4[1] == 254) {
				found = v4.String()
				break outer
			}
		}
	}
	device.localIP = found
	device.haveLocal = true
	return found
}

// ---------------------------------------------------------------------- tunnels

// tcpTunnel is one proxied TCP connection. read returns (nil, nil) at EOF.
type tcpTunnel interface {
	write(b []byte) error
	shutdownOutput() error
	awaitConnected() error
	read() ([]byte, error)
	close()
}

// udpTunnel is a UDP association to a fixed destination. recv returns (nil, nil) when it was closed by the server.
type udpTunnel interface {
	send(d []byte) error
	recv() ([]byte, error)
	close()
}

// chanTunnel: plain AJK channel, status byte verified lazily by the first read.
type chanTunnel struct {
	ch        *ajkChannel
	statusMu  sync.Mutex
	statusOK  bool
	closeOnce sync.Once
}

func (t *chanTunnel) write(b []byte) error  { return t.ch.send(b) }
func (t *chanTunnel) shutdownOutput() error { return t.ch.sendEOF() }
func (t *chanTunnel) awaitConnected() error {
	t.statusMu.Lock()
	defer t.statusMu.Unlock()
	if t.statusOK {
		return nil
	}
	st, err := t.ch.recv()
	if err != nil {
		return err
	}
	if len(st) != 1 || st[0] != 0 {
		return ajkErr("remote connect failed")
	}
	t.statusOK = true
	return nil
}
func (t *chanTunnel) read() ([]byte, error) {
	if err := t.awaitConnected(); err != nil {
		return nil, err
	}
	d, err := t.ch.recv()
	if err != nil {
		return nil, err
	}
	if len(d) == 0 {
		return nil, nil
	}
	return d, nil
}
func (t *chanTunnel) close() { t.closeOnce.Do(t.ch.close) }

// chanUDP: every AJK frame is one datagram.
type chanUDP struct {
	ch        *ajkChannel
	statusOK  bool
	closeOnce sync.Once
}

func (t *chanUDP) send(d []byte) error {
	if len(d) == 0 || len(d) > ajkMaxPayload {
		return nil
	}
	return t.ch.send(d)
}
func (t *chanUDP) recv() ([]byte, error) {
	if !t.statusOK {
		st, err := t.ch.recv()
		if err != nil {
			return nil, err
		}
		if len(st) != 1 || st[0] != 0 {
			return nil, ajkErr("remote udp failed")
		}
		t.statusOK = true
	}
	d, err := t.ch.recv()
	if err != nil {
		return nil, err
	}
	if len(d) == 0 {
		return nil, nil
	}
	return d, nil
}
func (t *chanUDP) close() { t.closeOnce.Do(t.ch.close) }

// upstream is where the userspace network stack sends its flows.
type upstream interface {
	openTCP(host string, port int) (tcpTunnel, error)
	openUDP(host string, port int) (udpTunnel, error)
	// supportsCone: app UDP sockets use full-cone UDP (one XUDP connection per socket, any destination).
	supportsCone() bool
	openCone(globalID []byte) (*xudpConn, error)
}
