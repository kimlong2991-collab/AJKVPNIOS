package ajkcore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/hex"
	"hash/crc32"
	"strings"
	"sync"
	"time"
)

// v2Conn is one VLESS or VMess connection over TCP / TLS / WebSocket / HTTPUpgrade / gRPC / XHTTP.
type v2Conn struct {
	vmess, udp, mux bool
	tcp             *tcpConn
	ws              *wsStream
	st              chunkStream // gRPC or XHTTP (HTTP/2)
	key, iv         []byte
	verify          byte
	sent, received  int
	started         bool
	rmu             sync.Mutex
	wmu             sync.Mutex
	respKey         []byte
	respIV          []byte
	closeOnce       sync.Once
}

// openV2 opens a connection. mux: command 3 (Mux.Cool / XUDP): no address in the header, the body is a byte stream.
func openV2(p *Profile, udp bool, host string, port int, mux bool) (*v2Conn, error) {
	hx := strings.ReplaceAll(strings.TrimSpace(p.Secret), "-", "")
	id, err := hex.DecodeString(hx)
	if err != nil || len(hx) != 32 || len(id) != 16 {
		return nil, ajkErr("V2RAY needs a UUID")
	}
	v := &v2Conn{vmess: p.Proto == "vmess", udp: udp && !mux, mux: mux, key: randBytes(16), iv: randBytes(16),
		verify: randBytes(1)[0]}
	switch p.Net {
	case "ws":
		if v.ws, err = openWS(p); err != nil {
			return nil, err
		}
	case "tcp":
		if v.tcp, err = transportConnect(p); err != nil {
			return nil, err
		}
	case "httpupgrade":
		t, err := transportConnect(p)
		if err != nil {
			return nil, err
		}
		req := "GET " + p.Path + " HTTP/1.1\r\nHost: " + p.hostHeader() + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
		if err := t.send([]byte(req)); err != nil {
			t.close()
			return nil, err
		}
		var head string
		if err := t.withDeadline(15, func() (e error) { head, e = t.readHead(); return }); err != nil {
			t.close()
			return nil, err
		}
		if !httpStatusIs(head, "101") {
			t.close()
			return nil, ajkErr("httpupgrade refused")
		}
		v.tcp = t
	case "grpc":
		g, err := openGrpc(p)
		if err != nil {
			return nil, err
		}
		v.st = g
	case "xhttp", "splithttp":
		x, err := openV2Xhttp(p)
		if err != nil {
			return nil, err
		}
		v.st = x
	default:
		return nil, ajkErr("V2RAY over " + p.Net + " is not supported on iOS yet")
	}
	if err := v.request(id, host, port); err != nil {
		v.close()
		return nil, err
	}
	return v, nil
}

func (v *v2Conn) send(b []byte) error {
	switch {
	case v.st != nil:
		return v.st.write(b)
	case v.ws != nil:
		return v.ws.write(b)
	}
	return v.tcp.send(b)
}

func (v *v2Conn) take(n int) ([]byte, error) {
	switch {
	case v.st != nil:
		return v.st.readFull(n)
	case v.ws != nil:
		return v.ws.readFull(n)
	}
	return v.tcp.readFull(n)
}

func (v *v2Conn) close() {
	v.closeOnce.Do(func() {
		if v.st != nil {
			v.st.close()
		}
		if v.ws != nil {
			v.ws.close()
		}
		if v.tcp != nil {
			v.tcp.close()
		}
	})
}

func be32u(v uint32) []byte { return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }

func (v *v2Conn) request(id []byte, host string, port int) error {
	var addr []byte
	if !v.mux { // Mux.Cool: no address (the frames carry it)
		a, err := socksAddress(host) // SOCKS5 atyp 1/3/4 -> V2RAY 1/2/3
		if err != nil {
			return err
		}
		at := byte(3)
		if a[0] == 1 {
			at = 1
		} else if a[0] == 3 {
			at = 2
		}
		addr = append([]byte{byte(port >> 8), byte(port), at}, a[1:]...)
	}
	cmd := byte(1)
	if v.mux {
		cmd = 3
	} else if v.udp {
		cmd = 2
	}
	if !v.vmess {
		b := append([]byte{0}, id...)
		b = append(b, 0, cmd)
		return v.send(append(b, addr...))
	}
	h := []byte{1}
	h = append(h, v.iv...)
	h = append(h, v.key...)
	h = append(h, v.verify, 1, 3, 0, cmd)
	h = append(h, addr...)
	f := uint32(0x811c9dc5)
	for _, b := range h {
		f = (f ^ uint32(b)) * 16777619
	}
	h = append(h, be32u(f)...)
	cmdKey := md5.Sum(append(append([]byte(nil), id...), "c48619fe-8f02-49e0-b9e9-edf763e17e21"...))
	t := uint64(clockNow()) // corrected clock: VMess auth ID allows +-120 s
	a1 := append(be32u(uint32(t>>32)), be32u(uint32(t))...)
	a1 = append(a1, randBytes(4)...)
	a1 = append(a1, be32u(crc32.ChecksumIEEE(a1))...)
	authKey := vmessKDF(cmdKey[:], []byte("AES Auth ID Encryption"))[:16]
	blk, _ := aes.NewCipher(authKey)
	auth := make([]byte, 16)
	blk.Encrypt(auth, a1)
	nonce := randBytes(8)
	k := func(label string, n int) []byte { return vmessKDF(cmdKey[:], []byte(label), auth, nonce)[:n] }
	ln, err := gcmSeal(k("VMess Header AEAD Key_Length", 16), k("VMess Header AEAD Nonce_Length", 12),
		[]byte{byte(len(h) >> 8), byte(len(h))}, auth)
	if err != nil {
		return err
	}
	body, err := gcmSeal(k("VMess Header AEAD Key", 16), k("VMess Header AEAD Nonce", 12), h, auth)
	if err != nil {
		return err
	}
	out := append(append(append(append([]byte(nil), auth...), ln...), nonce...), body...)
	return v.send(out)
}

func (v *v2Conn) write(b []byte) error {
	if !v.vmess && !v.udp {
		if len(b) > 0 {
			return v.send(b)
		}
		return nil
	}
	v.wmu.Lock()
	defer v.wmu.Unlock()
	var out []byte
	at := 0
	for {
		n := len(b) - at
		if !v.udp && n > 8192 {
			n = 8192
		}
		part := b[at : at+n]
		if v.vmess {
			// the chunk counter is 16 bits and wraps, like v2ray / Xray (one chunk per UDP packet: long matches)
			sealed, err := gcmSeal(v.key, chunkIV(v.iv, v.sent), part, nil)
			if err != nil {
				return err
			}
			part = sealed
			v.sent = (v.sent + 1) & 0xffff
		}
		out = append(out, byte(len(part)>>8), byte(len(part)))
		out = append(out, part...)
		at += n
		if at >= len(b) {
			break
		}
	}
	return v.send(out)
}

// finish: VMess end of stream is an empty chunk.
func (v *v2Conn) finish() error {
	if v.vmess {
		return v.write(nil)
	}
	return nil
}

func (v *v2Conn) response() error {
	if !v.vmess {
		h, err := v.take(2)
		if err != nil {
			return err
		}
		if h[0] != 0 {
			return ajkErr("Bad VLESS response")
		}
		if h[1] > 0 {
			if _, err := v.take(int(h[1])); err != nil {
				return err
			}
		}
		return nil
	}
	v.respKey = sha256Sum(v.key)[:16]
	v.respIV = sha256Sum(v.iv)[:16]
	k := func(label string, base []byte, n int) []byte { return vmessKDF(base, []byte(label))[:n] }
	lb, err := v.take(18)
	if err != nil {
		return err
	}
	l, err := gcmOpen(k("AEAD Resp Header Len Key", v.respKey, 16), k("AEAD Resp Header Len IV", v.respIV, 12), lb)
	if err != nil {
		return err
	}
	n := int(l[0])<<8 | int(l[1])
	hb, err := v.take(n + 16)
	if err != nil {
		return err
	}
	h, err := gcmOpen(k("AEAD Resp Header Key", v.respKey, 16), k("AEAD Resp Header IV", v.respIV, 12), hb)
	if err != nil {
		return err
	}
	if len(h) == 0 || h[0] != v.verify {
		return ajkErr("Bad VMess response")
	}
	return nil
}

// read returns the next chunk / datagram, (nil, nil) at end of stream.
func (v *v2Conn) read() ([]byte, error) {
	v.rmu.Lock()
	defer v.rmu.Unlock()
	d, err := v.readLocked()
	if isEOF(err) {
		return nil, nil
	}
	return d, err
}

func (v *v2Conn) readLocked() ([]byte, error) {
	if !v.started {
		if err := v.response(); err != nil {
			return nil, err
		}
		v.started = true
	}
	if !v.vmess && !v.udp {
		switch {
		case v.st != nil:
			return v.st.readSome()
		case v.ws != nil:
			return v.ws.readSome()
		}
		return v.tcp.readSome(16384)
	}
	l, err := v.take(2)
	if err != nil {
		return nil, err
	}
	n := int(l[0])<<8 | int(l[1])
	var d []byte
	if n > 0 {
		if d, err = v.take(n); err != nil {
			return nil, err
		}
	}
	if v.vmess {
		if d, err = gcmOpen(v.respKey, chunkIV(v.respIV, v.received), d); err != nil {
			return nil, err
		}
		v.received = (v.received + 1) & 0xffff
	}
	if len(d) == 0 {
		return nil, errEOF
	}
	return d, nil
}

// ------------------------------------------------------------------ crypto helpers

func chunkIV(base []byte, n int) []byte {
	return append([]byte{byte(n >> 8), byte(n)}, base[2:12]...)
}

// vmessKDF is the VMess AEAD KDF: HMAC-SHA256 nested over HMAC for every path element.
func vmessKDF(key []byte, path ...[]byte) []byte {
	h := func(m []byte) []byte { return sha256Sum(m) }
	for _, k := range append([][]byte{[]byte("VMess AEAD KDF")}, path...) {
		inner := h
		block := k
		if len(block) > 64 {
			block = inner(block)
		}
		pad := make([]byte, 64)
		copy(pad, block)
		ipad, opad := make([]byte, 64), make([]byte, 64)
		for i := range pad {
			ipad[i] = pad[i] ^ 0x36
			opad[i] = pad[i] ^ 0x5c
		}
		h = func(m []byte) []byte {
			return inner(append(append([]byte(nil), opad...), inner(append(append([]byte(nil), ipad...), m...))...))
		}
	}
	return h(key)
}

func gcmSeal(key, nonce, d, aad []byte) ([]byte, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, ajkErr("AES failed")
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return nil, ajkErr("AES failed")
	}
	return g.Seal(nil, nonce, d, aad), nil
}

func gcmOpen(key, nonce, d []byte) ([]byte, error) {
	if len(d) < 16 {
		return nil, ajkErr("VMess decrypt failed")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, ajkErr("VMess decrypt failed")
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return nil, ajkErr("VMess decrypt failed")
	}
	out, err := g.Open(nil, nonce, d, nil)
	if err != nil {
		return nil, ajkErr("VMess decrypt failed")
	}
	return out, nil
}

// tunnel adapters
type v2TCP struct{ v *v2Conn }

func (t *v2TCP) write(b []byte) error  { return t.v.write(b) }
func (t *v2TCP) shutdownOutput() error { return t.v.finish() }
func (t *v2TCP) awaitConnected() error { return nil }
func (t *v2TCP) read() ([]byte, error) { return t.v.read() }
func (t *v2TCP) close()                { t.v.close() }

type v2UDP struct{ v *v2Conn }

func (t *v2UDP) send(d []byte) error {
	if len(d) == 0 || len(d) > ajkMaxPayload {
		return nil
	}
	return t.v.write(d)
}
func (t *v2UDP) recv() ([]byte, error) { return t.v.read() }
func (t *v2UDP) close()                { t.v.close() }

// ============================================================================================================ XUDP

// xudpConn: Xray's UDP for VLESS / VMess (what V2Box / v2rayNG use for games and calls). ONE connection per app UDP
// socket, datagrams to any destination; every answer says where it came from (full cone). The 8-byte global id lets
// an Xray server keep the same UDP port when the connection is re-made.
//
// Frame (Mux.Cool, session 0): meta_len(2) | 0 0 | status(1: New / 2: Keep) | option(1 = data follows) | network(2 = UDP)
// | port(2) | atyp(1 = IPv4, 2 = domain, 3 = IPv6) | address [| global id(8) on New]  then  data_len(2) | data
type xudpConn struct {
	v        *v2Conn
	gid      []byte
	first    bool
	rx       []byte
	born     time.Time
	gotFrame bool
	report   func(bool)
	once     syncOnce
	wmu      sync.Mutex
}

type xudpDgram struct {
	ip   uint32
	port int
	data []byte
	at   int64 // ms, when the app sent it (uplink)
}

// openXudp: report(true) after the first answer, report(false) when the server closed before answering (no XUDP).
func openXudp(p *Profile, globalID []byte, report func(bool)) (*xudpConn, error) {
	v, err := openV2(p, false, "v1.mux.cool", 666, true)
	if err != nil {
		return nil, err
	}
	return &xudpConn{v: v, gid: globalID, first: true, born: time.Now(), report: report}, nil
}

func (x *xudpConn) reportOnce(ok bool) {
	if x.once.claim() {
		x.report(ok)
	}
}

// send one datagram to ip:port.
func (x *xudpConn) send(ip uint32, port int, d []byte) error {
	if len(d) == 0 || len(d) > 65000 {
		return nil
	}
	x.wmu.Lock()
	defer x.wmu.Unlock()
	status := byte(2)
	if x.first {
		status = 1
	}
	meta := []byte{0, 0, status, 1, 2, byte(port >> 8), byte(port), 1, byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}
	if x.first {
		meta = append(meta, x.gid...)
		x.first = false
	}
	f := []byte{byte(len(meta) >> 8), byte(len(meta))}
	f = append(f, meta...)
	f = append(f, byte(len(d)>>8), byte(len(d)))
	f = append(f, d...)
	return x.v.write(f)
}

func (x *xudpConn) need(n int) (bool, error) {
	for len(x.rx) < n {
		d, err := x.v.read()
		if err != nil {
			return false, err
		}
		if d == nil {
			return false, nil
		}
		x.rx = append(x.rx, d...)
	}
	return true, nil
}

func (x *xudpConn) take(n int) []byte {
	o := append([]byte(nil), x.rx[:n]...)
	x.rx = x.rx[n:]
	if len(x.rx) == 0 {
		x.rx = nil
	}
	return o
}

func (x *xudpConn) eof() (*xudpDgram, error) {
	if !x.gotFrame && time.Since(x.born) < 15*time.Second {
		x.reportOnce(false)
	}
	return nil, nil
}

// recv returns the next datagram with the IPv4 address it came from; nil when the server closed the connection.
func (x *xudpConn) recv() (*xudpDgram, error) {
	for {
		ok, err := x.need(2)
		if err != nil {
			return x.fail(err)
		}
		if !ok {
			return x.eof()
		}
		h := x.take(2)
		ml := int(h[0])<<8 | int(h[1])
		if ml < 4 {
			return x.eof()
		}
		if ok, err = x.need(ml); err != nil {
			return x.fail(err)
		}
		if !ok {
			return x.eof()
		}
		meta := x.take(ml)
		status, option := meta[2], meta[3]
		if status == 3 { // End
			return x.eof()
		}
		var from *xudpDgram
		if ml >= 12 && meta[4] == 2 && meta[7] == 1 { // UDP, IPv4 source
			from = &xudpDgram{ip: u32(meta, 8), port: u16(meta, 5)}
		}
		var data []byte
		if option&1 != 0 {
			if ok, err = x.need(2); err != nil {
				return x.fail(err)
			}
			if !ok {
				return x.eof()
			}
			n2 := x.take(2)
			n := int(n2[0])<<8 | int(n2[1])
			if ok, err = x.need(n); err != nil {
				return x.fail(err)
			}
			if !ok {
				return x.eof()
			}
			data = x.take(n)
		}
		if !x.gotFrame {
			x.gotFrame = true
			x.reportOnce(true)
		}
		if status == 4 || len(data) == 0 { // KeepAlive / no payload
			continue
		}
		if from == nil { // IPv6 / domain source: the device side is IPv4 only
			continue
		}
		from.data = data
		return from, nil
	}
}

func (x *xudpConn) fail(err error) (*xudpDgram, error) {
	if !x.gotFrame && time.Since(x.born) < 15*time.Second {
		x.reportOnce(false)
	}
	return nil, err
}

func (x *xudpConn) close() { x.v.close() }
