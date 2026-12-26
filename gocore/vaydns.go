package ajkcore

import (
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// VayDNS (VDNS) client: DNS (UDP / DoT / DoH) -> KCP -> Noise NK -> smux. Wire compatible with the AJK-VPN server's
// src/vaydns. One tunnel per server is shared by every AJK connection; each connection is one smux stream.
//
// Stability fixes kept from the Android / Swift versions:
//   - a watchdog closes a tunnel that hears nothing for 20 s (a dead path blocks the writers forever);
//   - 2048 streams per tunnel; a full tunnel makes a new stream wait up to 3 s instead of failing;
//   - a busy or failing stream never tears down a tunnel that is still alive.

// ============================================================================================================ crypto

var b2iv = [8]uint32{0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19}

var b2sigma = [10][16]int{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}}

func rotr32(x uint32, n uint) uint32 { return x>>n | x<<(32-n) }

// blake2s256 hashes the concatenation of parts (BLAKE2s-256, no key).
func blake2s256(parts ...[]byte) []byte {
	data := bytes.Join(parts, nil)
	h := b2iv
	h[0] ^= 0x01010020
	var t uint64
	var m, v [16]uint32
	pos := 0
	for {
		chunk := len(data) - pos
		if chunk > 64 {
			chunk = 64
		}
		last := len(data)-pos <= 64
		var blk [64]byte
		if chunk > 0 {
			copy(blk[:], data[pos:pos+chunk])
		}
		t += uint64(chunk)
		for i := 0; i < 16; i++ {
			m[i] = binary.LittleEndian.Uint32(blk[i*4:])
		}
		for i := 0; i < 8; i++ {
			v[i] = h[i]
			v[i+8] = b2iv[i]
		}
		v[12] ^= uint32(t)
		v[13] ^= uint32(t >> 32)
		if last {
			v[14] = ^v[14]
		}
		g := func(a, b, c, d int, x, y uint32) {
			v[a] = v[a] + v[b] + x
			v[d] = rotr32(v[d]^v[a], 16)
			v[c] = v[c] + v[d]
			v[b] = rotr32(v[b]^v[c], 12)
			v[a] = v[a] + v[b] + y
			v[d] = rotr32(v[d]^v[a], 8)
			v[c] = v[c] + v[d]
			v[b] = rotr32(v[b]^v[c], 7)
		}
		for r := 0; r < 10; r++ {
			s := &b2sigma[r]
			g(0, 4, 8, 12, m[s[0]], m[s[1]])
			g(1, 5, 9, 13, m[s[2]], m[s[3]])
			g(2, 6, 10, 14, m[s[4]], m[s[5]])
			g(3, 7, 11, 15, m[s[6]], m[s[7]])
			g(0, 5, 10, 15, m[s[8]], m[s[9]])
			g(1, 6, 11, 12, m[s[10]], m[s[11]])
			g(2, 7, 8, 13, m[s[12]], m[s[13]])
			g(3, 4, 9, 14, m[s[14]], m[s[15]])
		}
		for i := 0; i < 8; i++ {
			h[i] ^= v[i] ^ v[i+8]
		}
		pos += 64
		if last {
			break
		}
	}
	out := make([]byte, 32)
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], h[i])
	}
	return out
}

// blake2sHMAC is HMAC-BLAKE2s (block size 64) as the Noise spec defines it.
func blake2sHMAC(key, data []byte) []byte {
	k := make([]byte, 64)
	kk := key
	if len(kk) > 64 {
		kk = blake2s256(key)
	}
	copy(k, kk)
	ipad, opad := make([]byte, 64), make([]byte, 64)
	for i := range k {
		ipad[i] = k[i] ^ 0x36
		opad[i] = k[i] ^ 0x5c
	}
	return blake2s256(opad, blake2s256(ipad, data))
}

// noiseCipher is one direction of the Noise transport phase (ChaCha20-Poly1305 with AD, nonce = 4 zero bytes +
// 64-bit little endian counter).
type noiseCipher struct {
	a cipher.AEAD
	n uint64
}

func newNoiseCipher(k []byte) *noiseCipher {
	a, err := chacha20poly1305.New(k)
	if err != nil {
		panic(err)
	}
	return &noiseCipher{a: a}
}

func (c *noiseCipher) nonce() []byte {
	v := make([]byte, 12)
	binary.LittleEndian.PutUint64(v[4:], c.n)
	return v
}

func (c *noiseCipher) seal(ad, pt []byte) []byte {
	out := c.a.Seal(nil, c.nonce(), pt, ad)
	c.n++
	return out
}

func (c *noiseCipher) open(ad, ct []byte) ([]byte, error) {
	if len(ct) < 16 {
		return nil, ajkErr("noise: short message")
	}
	r, err := c.a.Open(nil, c.nonce(), ct, ad)
	if err != nil {
		return nil, ajkErr("noise: decrypt failed")
	}
	c.n++
	return r, nil
}

const noiseMaxPlain = 4096

// noiseInitiator is the client side of Noise_NK_25519_ChaChaPoly_BLAKE2s with the dnstt / VayDNS prologue.
type noiseInitiator struct {
	serverPub []byte
	e         *ecdh.PrivateKey
	ck, h     []byte
	k         *noiseCipher
}

func newNoiseInitiator(serverPub []byte) (*noiseInitiator, error) {
	e, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	n := &noiseInitiator{serverPub: serverPub, e: e}
	n.h = blake2s256([]byte("Noise_NK_25519_ChaChaPoly_BLAKE2s"))
	n.ck = n.h
	n.mixHash([]byte("dnstt 2020-04-13"))
	n.mixHash(serverPub)
	return n, nil
}

func (n *noiseInitiator) mixHash(d []byte) { n.h = blake2s256(n.h, d) }

func (n *noiseInitiator) hkdf2(ikm []byte) ([]byte, []byte) {
	t := blake2sHMAC(n.ck, ikm)
	o1 := blake2sHMAC(t, []byte{1})
	o2 := blake2sHMAC(t, append(append([]byte(nil), o1...), 2))
	return o1, o2
}

func (n *noiseInitiator) mixKey(ikm []byte) {
	ck, k := n.hkdf2(ikm)
	n.ck = ck
	n.k = newNoiseCipher(k)
}

func (n *noiseInitiator) dh(pub []byte) ([]byte, error) {
	p, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, ajkErr("noise: bad public key")
	}
	s, err := n.e.ECDH(p)
	if err != nil {
		return nil, ajkErr("noise: bad public key")
	}
	return s, nil
}

func (n *noiseInitiator) encHash(pt []byte) []byte {
	ct := pt
	if n.k != nil {
		ct = n.k.seal(n.h, pt)
	}
	n.mixHash(ct)
	return ct
}

func (n *noiseInitiator) decHash(ct []byte) ([]byte, error) {
	pt := ct
	if n.k != nil {
		var err error
		if pt, err = n.k.open(n.h, ct); err != nil {
			return nil, err
		}
	}
	n.mixHash(ct)
	return pt, nil
}

// firstMessage: "-> e, es".
func (n *noiseInitiator) firstMessage() ([]byte, error) {
	ePub := n.e.PublicKey().Bytes()
	n.mixHash(ePub)
	s, err := n.dh(n.serverPub)
	if err != nil {
		return nil, err
	}
	n.mixKey(s)
	return append(append([]byte(nil), ePub...), n.encHash(nil)...), nil
}

// readSecond: "<- e, ee"; returns (send cipher, receive cipher).
func (n *noiseInitiator) readSecond(msg []byte) (*noiseCipher, *noiseCipher, error) {
	if len(msg) < 32 {
		return nil, nil, ajkErr("noise: short handshake message")
	}
	re := msg[:32]
	n.mixHash(re)
	s, err := n.dh(re)
	if err != nil {
		return nil, nil, err
	}
	n.mixKey(s)
	pl, err := n.decHash(msg[32:])
	if err != nil {
		return nil, nil, err
	}
	if len(pl) != 0 {
		return nil, nil, ajkErr("noise: unexpected server payload")
	}
	a, b := n.hkdf2(nil)
	return newNoiseCipher(a), newNoiseCipher(b), nil
}

func unhex32(s string) []byte {
	t := strings.TrimSpace(s)
	if len(t) != 64 {
		return nil
	}
	b, err := hex.DecodeString(t)
	if err != nil {
		return nil
	}
	return b
}

// ============================================================================================================ DNS wire format

const (
	rrA     = 1
	rrNS    = 2
	rrCNAME = 5
	rrNULL  = 10
	rrMX    = 15
	rrTXT   = 16
	rrAAAA  = 28
	rrSRV   = 33
	rrOPT   = 41
	rrCAA   = 257
)

const vdB32 = "abcdefghijklmnopqrstuvwxyz234567"

func vdRecordType(name string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "txt":
		return rrTXT, nil
	case "cname":
		return rrCNAME, nil
	case "null":
		return rrNULL, nil
	case "a":
		return rrA, nil
	case "aaaa":
		return rrAAAA, nil
	case "mx":
		return rrMX, nil
	case "ns":
		return rrNS, nil
	case "srv":
		return rrSRV, nil
	case "caa":
		return rrCAA, nil
	}
	return 0, ajkErr("VDNS record must be txt, null, cname, ns, mx, srv, a, aaaa or caa")
}

func vdB32Encode(data []byte) []byte {
	out := make([]byte, 0, (len(data)*8+4)/5)
	buf, bits := 0, 0
	for _, x := range data {
		buf = buf<<8 | int(x)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out = append(out, vdB32[(buf>>bits)&31])
		}
		buf &= (1 << bits) - 1
	}
	if bits > 0 {
		out = append(out, vdB32[(buf<<(5-bits))&31])
	}
	return out
}

func vdB32Decode(s []byte) ([]byte, error) {
	var out []byte
	buf, bits := 0, 0
	for _, c := range s {
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		var v int
		switch {
		case c >= 'a' && c <= 'z':
			v = int(c - 'a')
		case c >= '2' && c <= '7':
			v = int(c-'2') + 26
		default:
			return nil, ajkErr("bad base32")
		}
		buf = buf<<5 | v
		bits += 5
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(buf>>bits))
			buf &= (1 << bits) - 1
		}
	}
	return out, nil
}

func vdParseName(s string) ([][]byte, error) {
	t := strings.TrimRight(strings.TrimSpace(s), ".")
	if t == "" {
		return nil, nil
	}
	var labels [][]byte
	for _, l := range strings.Split(t, ".") {
		labels = append(labels, []byte(l))
	}
	return labels, vdCheckName(labels)
}

func vdCheckName(labels [][]byte) error {
	total := 1
	for _, l := range labels {
		if len(l) == 0 {
			return ajkErr("name contains a zero-length label")
		}
		if len(l) > 63 {
			return ajkErr("name contains a label longer than 63 octets")
		}
		total += 1 + len(l)
	}
	if total > 255 {
		return ajkErr("name is longer than 255 octets")
	}
	return nil
}

func vdNameWire(n [][]byte) []byte {
	var o []byte
	for _, l := range n {
		o = append(o, byte(len(l)))
		o = append(o, l...)
	}
	return append(o, 0)
}

func vdDomainLen(domain [][]byte) int {
	d := 0
	for _, l := range domain {
		d += 1 + len(l)
	}
	return d
}

// vdNameCapacity is the number of raw bytes that fit one query name.
func vdNameCapacity(domain [][]byte, maxQname, maxLabels int) int {
	if maxQname <= 0 || maxQname > 253 {
		maxQname = 253
	}
	dom := vdDomainLen(domain)
	if maxQname <= dom {
		return 0
	}
	c := (maxQname - dom) * 63 / 64
	if maxLabels > 0 && c > maxLabels*63 {
		c = maxLabels * 63
	}
	return c * 5 / 8
}

// vdBuildQuery: a complete query carrying raw in its name, with an EDNS(0) OPT advertising 4096 bytes.
func vdBuildQuery(id int, raw []byte, domain [][]byte, maxQname, maxLabels, qtype int) ([]byte, error) {
	if maxQname <= 0 || maxQname > 253 {
		maxQname = 253
	}
	dom := vdDomainLen(domain)
	if maxQname <= dom {
		return nil, ajkErr("domain too long for max-qname-len")
	}
	c := (maxQname - dom) * 63 / 64
	if maxLabels > 0 && c > maxLabels*63 {
		c = maxLabels * 63
	}
	enc := vdB32Encode(raw)
	if len(enc) > c {
		enc = enc[:c]
	}
	var labels [][]byte
	for i := 0; i < len(enc); i += 63 {
		e := i + 63
		if e > len(enc) {
			e = len(enc)
		}
		labels = append(labels, enc[i:e])
	}
	labels = append(labels, domain...)
	if err := vdCheckName(labels); err != nil {
		return nil, err
	}
	o := make([]byte, 0, 64+len(enc))
	w16 := func(v int) { o = append(o, byte(v>>8), byte(v)) }
	w16(id)
	w16(0x0100)
	w16(1)
	w16(0)
	w16(0)
	w16(1)
	o = append(o, vdNameWire(labels)...)
	w16(qtype)
	w16(1)
	o = append(o, 0)
	w16(rrOPT)
	w16(4096)
	w16(0)
	w16(0)
	w16(0) // root, OPT, class=4096, ttl=0, rdlen=0
	return o, nil
}

type vdReader struct {
	b []byte
	p int
}

var errShort = errors.New("short")

func (r *vdReader) u8() (int, error) {
	if r.p >= len(r.b) {
		return 0, errShort
	}
	v := int(r.b[r.p])
	r.p++
	return v, nil
}

func (r *vdReader) u16() (int, error) {
	a, err := r.u8()
	if err != nil {
		return 0, err
	}
	b, err := r.u8()
	return a<<8 | b, err
}

func (r *vdReader) take(n int) ([]byte, error) {
	if r.p+n > len(r.b) {
		return nil, errShort
	}
	out := r.b[r.p : r.p+n]
	r.p += n
	return out, nil
}

func (r *vdReader) name() ([][]byte, error) {
	var labels [][]byte
	ptrs, back := 0, -1
	for {
		t, err := r.u8()
		if err != nil {
			return nil, err
		}
		switch t & 0xc0 {
		case 0x00:
			n := t & 0x3f
			if n == 0 {
				if back >= 0 {
					r.p = back
				}
				return labels, vdCheckName(labels)
			}
			l, err := r.take(n)
			if err != nil {
				return nil, err
			}
			labels = append(labels, l)
		case 0xc0:
			lo, err := r.u8()
			if err != nil {
				return nil, err
			}
			off := (t&0x3f)<<8 | lo
			if back < 0 {
				back = r.p
			}
			ptrs++
			if ptrs > 10 {
				return nil, ajkErr("too many compression pointers")
			}
			if off >= len(r.b) {
				return nil, ajkErr("bad pointer")
			}
			r.p = off
		default:
			return nil, ajkErr("reserved label type")
		}
	}
}

type vdAnswer struct {
	name [][]byte
	typ  int
	data []byte
}

type vdResponse struct {
	flags   int
	answers []vdAnswer
}

func vdParseResponse(buf []byte) (*vdResponse, error) {
	r := &vdReader{b: buf}
	if _, err := r.u16(); err != nil {
		return nil, err
	}
	flags, err := r.u16()
	if err != nil {
		return nil, err
	}
	var cnt [4]int
	for i := range cnt {
		if cnt[i], err = r.u16(); err != nil {
			return nil, err
		}
	}
	for i := 0; i < cnt[0]; i++ {
		if _, err := r.name(); err != nil {
			return nil, err
		}
		if _, err := r.take(4); err != nil {
			return nil, err
		}
	}
	resp := &vdResponse{flags: flags}
	for i := 0; i < cnt[1]+cnt[2]+cnt[3]; i++ {
		name, err := r.name()
		if err != nil {
			return nil, err
		}
		typ, err := r.u16()
		if err != nil {
			return nil, err
		}
		if _, err := r.take(6); err != nil {
			return nil, err
		}
		rdlen, err := r.u16()
		if err != nil {
			return nil, err
		}
		start := r.p
		if start+rdlen > len(buf) {
			return nil, ajkErr("short rdata")
		}
		var data []byte
		hdr := -1
		switch {
		case typ == rrMX && rdlen > 2:
			hdr = 2
		case typ == rrSRV && rdlen > 6:
			hdr = 6
		case (typ == rrCNAME || typ == rrNS) && rdlen > 0:
			hdr = 0
		}
		if hdr >= 0 {
			h, err1 := r.take(hdr)
			var n [][]byte
			var err2 error
			if err1 == nil {
				n, err2 = r.name()
			}
			if err1 == nil && err2 == nil {
				data = append(append([]byte(nil), h...), vdNameWire(n)...)
			}
			r.p = start + rdlen
			if data == nil {
				r.p = start
			}
		}
		if data == nil {
			if data, err = r.take(rdlen); err != nil {
				return nil, err
			}
		}
		if i < cnt[1] {
			resp.answers = append(resp.answers, vdAnswer{name: name, typ: typ, data: data})
		}
	}
	return resp, nil
}

func vdSuffix(name, domain [][]byte) ([][]byte, bool) {
	if len(name) < len(domain) {
		return nil, false
	}
	split := len(name) - len(domain)
	for i := range domain {
		if !bytes.EqualFold(name[split+i], domain[i]) {
			return nil, false
		}
	}
	return name[:split], true
}

func vdFromName(data []byte, domain [][]byte) []byte {
	var labels [][]byte
	i := 0
	for {
		if i >= len(data) {
			return nil
		}
		n := int(data[i])
		i++
		if n == 0 {
			break
		}
		if n > 63 || i+n > len(data) {
			return nil
		}
		labels = append(labels, data[i:i+n])
		i += n
	}
	prefix, ok := vdSuffix(labels, domain)
	if !ok {
		return nil
	}
	d, err := vdB32Decode(bytes.Join(prefix, nil))
	if err != nil {
		return nil
	}
	return d
}

func vdDecodeTxt(p0 []byte) []byte {
	var o []byte
	p := 0
	for {
		if p >= len(p0) {
			return nil
		}
		n := int(p0[p])
		p++
		if p+n > len(p0) {
			return nil
		}
		o = append(o, p0[p:p+n]...)
		p += n
		if p >= len(p0) {
			return o
		}
	}
}

// vdPayload is the downstream payload of a response; nil when it is not a usable answer.
func vdPayload(resp *vdResponse, domain [][]byte, rtype int) []byte {
	if resp.flags&0x8000 == 0 || resp.flags&0xf != 0 || len(resp.answers) == 0 {
		return nil
	}
	if rtype == rrA || rtype == rrAAAA {
		var all []byte
		for _, a := range resp.answers {
			if a.typ != rtype {
				return nil
			}
			all = append(all, a.data...)
		}
		if len(all) < 2 {
			return nil
		}
		n := int(all[0])<<8 | int(all[1])
		if len(all) < 2+n {
			return nil
		}
		return all[2 : 2+n]
	}
	if len(resp.answers) != 1 {
		return nil
	}
	a := resp.answers[0]
	if _, ok := vdSuffix(a.name, domain); !ok || a.typ != rtype {
		return nil
	}
	d := a.data
	switch rtype {
	case rrNULL:
		return d
	case rrCAA:
		if len(d) < 2 || len(d) < 2+int(d[1]) {
			return nil
		}
		return d[2+int(d[1]):]
	case rrCNAME, rrNS:
		return vdFromName(d, domain)
	case rrMX:
		if len(d) < 2 {
			return nil
		}
		return vdFromName(d[2:], domain)
	case rrSRV:
		if len(d) < 6 {
			return nil
		}
		return vdFromName(d[6:], domain)
	}
	return vdDecodeTxt(d)
}

// ============================================================================================================ KCP

// KCP as VayDNS uses it: stream mode, nodelay=0, 10 ms interval, congestion window off. Wire compatible with
// xtaci/kcp-go. Pure state machine, NOT thread-safe. Sequence numbers / timestamps wrap (int32, compared by difference).
type kcpSeg struct {
	cmd, frg                   byte
	wnd                        int
	ts, sn, una, resendts, rto int32
	fastack, xmit              int
	data                       []byte
}

const (
	kcpOverhead  = 24
	kcpCmdPush   = 81
	kcpCmdAck    = 82
	kcpCmdWask   = 83
	kcpCmdWins   = 84
	kcpAskSend   = 1
	kcpAskTell   = 2
	kcpWndRcv    = 128
	kcpRtoMin    = 100
	kcpRtoDef    = 200
	kcpRtoMax    = 60000
	kcpProbeInit = 7000
	kcpProbeLim  = 120000
	kcpDeadLink  = 20
	kcpInterval  = 10
)

type kcpAck struct{ sn, ts int32 }

type vayKcp struct {
	conv                      uint32
	mtu, mss                  int
	state                     int
	sndUna, sndNxt, rcvNxt    int32
	rxRttval, rxSrtt, rxRto   int32
	sndWnd, rcvWnd, rmtWnd    int
	probe                     int
	current, tsFlush, tsProbe int32
	probeWait                 int32
	updated                   bool
	sndQueue, rcvQueue        fifo[*kcpSeg]
	sndBuf, rcvBuf            []*kcpSeg
	acklist                   []kcpAck
	buffer                    []byte
	out                       [][]byte
	pace                      vayPace
}

func newVayKcp(conv uint32, mtu int) *vayKcp {
	if mtu < kcpOverhead+1 {
		mtu = kcpOverhead + 1
	}
	return &vayKcp{conv: conv, mtu: mtu, mss: mtu - kcpOverhead, rxRto: kcpRtoDef, sndWnd: 32, rcvWnd: kcpWndRcv,
		rmtWnd: kcpWndRcv, tsFlush: kcpInterval, buffer: make([]byte, 0, mtu), pace: vayPace{lim: vayPaceStart}}
}

func (k *vayKcp) setWindow(snd, rcv int) {
	if snd > 0 {
		k.sndWnd = snd
	}
	if rcv > 0 {
		if rcv < kcpWndRcv {
			rcv = kcpWndRcv
		}
		k.rcvWnd = rcv
	}
}

func (k *vayKcp) waitSnd() int      { return len(k.sndBuf) + k.sndQueue.count() }
func (k *vayKcp) hasReadable() bool { return !k.rcvQueue.empty() }
func (k *vayKcp) busy() bool {
	return len(k.sndBuf) > 0 || !k.sndQueue.empty() || len(k.acklist) > 0 || k.probe != 0 || k.rmtWnd == 0
}

// send (stream mode): fills the last queued segment first, then cuts MSS-sized pieces.
func (k *vayKcp) send(d []byte) {
	if len(d) == 0 {
		return
	}
	if last, ok := k.sndQueue.last(); ok && len(last.data) < k.mss {
		n := k.mss - len(last.data)
		if n > len(d) {
			n = len(d)
		}
		last.data = append(last.data, d[:n]...)
		d = d[n:]
	}
	for len(d) > 0 {
		n := k.mss
		if n > len(d) {
			n = len(d)
		}
		k.sndQueue.push(&kcpSeg{data: append([]byte(nil), d[:n]...)})
		d = d[n:]
	}
}

// recvAll returns all in-order bytes.
func (k *vayKcp) recvAll() []byte {
	fastRecover := k.rcvQueue.count() >= k.rcvWnd
	var o []byte
	for {
		s, ok := k.rcvQueue.pop()
		if !ok {
			break
		}
		o = append(o, s.data...)
	}
	k.moveReady()
	if k.rcvQueue.count() < k.rcvWnd && fastRecover {
		k.probe |= kcpAskTell
	}
	return o
}

func (k *vayKcp) moveReady() {
	for len(k.rcvBuf) > 0 && k.rcvBuf[0].sn == k.rcvNxt && k.rcvQueue.count() < k.rcvWnd {
		k.rcvQueue.push(k.rcvBuf[0])
		k.rcvBuf = k.rcvBuf[1:]
		k.rcvNxt++
	}
}

func abs32(x int32) int32 {
	if x < 0 {
		return -x
	}
	return x
}

func (k *vayKcp) updateAck(rtt int32) {
	if k.rxSrtt == 0 {
		k.rxSrtt = rtt
		k.rxRttval = rtt / 2
	} else {
		delta := abs32(rtt - k.rxSrtt)
		k.rxRttval = (3*k.rxRttval + delta) / 4
		k.rxSrtt = (7*k.rxSrtt + rtt) / 8
		if k.rxSrtt < 1 {
			k.rxSrtt = 1
		}
	}
	iv := int32(4 * k.rxRttval)
	if iv < kcpInterval {
		iv = kcpInterval
	}
	rto := k.rxSrtt + iv
	if rto < kcpRtoMin {
		rto = kcpRtoMin
	}
	if rto > kcpRtoMax {
		rto = kcpRtoMax
	}
	k.rxRto = rto
}

func (k *vayKcp) shrinkBuf() {
	if len(k.sndBuf) > 0 {
		k.sndUna = k.sndBuf[0].sn
	} else {
		k.sndUna = k.sndNxt
	}
}

func (k *vayKcp) parseAck(sn int32) {
	if sn-k.sndUna < 0 || sn-k.sndNxt >= 0 {
		return
	}
	for i, s := range k.sndBuf {
		if s.sn == sn {
			k.sndBuf = append(k.sndBuf[:i], k.sndBuf[i+1:]...)
			return
		}
	}
}

func (k *vayKcp) parseUna(una int32) {
	n := 0
	for n < len(k.sndBuf) && una-k.sndBuf[n].sn > 0 {
		n++
	}
	if n > 0 {
		k.sndBuf = k.sndBuf[n:]
	}
}

func (k *vayKcp) parseFastack(sn, ts int32) {
	if sn-k.sndUna < 0 || sn-k.sndNxt >= 0 {
		return
	}
	for _, s := range k.sndBuf {
		if sn-s.sn < 0 {
			break
		}
		if sn != s.sn && s.ts-ts <= 0 {
			s.fastack++
		}
	}
}

func (k *vayKcp) parseData(seg *kcpSeg) {
	sn := seg.sn
	if sn-(k.rcvNxt+int32(k.rcvWnd)) >= 0 || sn-k.rcvNxt < 0 {
		return
	}
	insertAt := 0
	repeat := false
	for i := len(k.rcvBuf) - 1; i >= 0; i-- {
		s := k.rcvBuf[i].sn
		if s == sn {
			repeat = true
			break
		}
		if sn-s > 0 {
			insertAt = i + 1
			break
		}
	}
	if !repeat {
		k.pace.segs++
		k.pace.bytes += len(seg.data)
		k.rcvBuf = append(k.rcvBuf, nil)
		copy(k.rcvBuf[insertAt+1:], k.rcvBuf[insertAt:])
		k.rcvBuf[insertAt] = seg
	}
	k.moveReady()
}

// input takes one received datagram; false when it is not for this conversation or malformed.
func (k *vayKcp) input(data []byte) bool {
	if len(data) < kcpOverhead {
		return false
	}
	p := 0
	flag := false
	var maxack, latestTs int32
	for len(data)-p >= kcpOverhead {
		if binary.LittleEndian.Uint32(data[p:]) != k.conv {
			return false
		}
		cmd, frg := data[p+4], data[p+5]
		wnd := int(binary.LittleEndian.Uint16(data[p+6:]))
		ts := int32(binary.LittleEndian.Uint32(data[p+8:]))
		sn := int32(binary.LittleEndian.Uint32(data[p+12:]))
		una := int32(binary.LittleEndian.Uint32(data[p+16:]))
		ln := int(int32(binary.LittleEndian.Uint32(data[p+20:])))
		p += kcpOverhead
		if ln < 0 || len(data)-p < ln {
			return false
		}
		if cmd != kcpCmdPush && cmd != kcpCmdAck && cmd != kcpCmdWask && cmd != kcpCmdWins {
			return false
		}
		k.rmtWnd = wnd
		k.parseUna(una)
		k.shrinkBuf()
		switch cmd {
		case kcpCmdAck:
			if k.current-ts >= 0 {
				k.updateAck(k.current - ts)
				k.pace.sample(k.current-ts, k.current)
			}
			k.parseAck(sn)
			k.shrinkBuf()
			if !flag {
				flag = true
				maxack, latestTs = sn, ts
			} else if sn-maxack > 0 {
				maxack, latestTs = sn, ts
			}
		case kcpCmdPush:
			if sn-(k.rcvNxt+int32(k.rcvWnd)) < 0 {
				k.acklist = append(k.acklist, kcpAck{sn, ts})
				if sn-k.rcvNxt >= 0 {
					k.parseData(&kcpSeg{cmd: cmd, frg: frg, wnd: wnd, ts: ts, sn: sn, una: una,
						data: append([]byte(nil), data[p:p+ln]...)})
				}
			}
		case kcpCmdWask:
			k.probe |= kcpAskTell
		}
		p += ln
	}
	if flag {
		k.parseFastack(maxack, latestTs)
	}
	k.pace.step(k.current)
	return true
}

// vayPace decides how much the server may have under way. KCP has no congestion control of its own: with the full window (2 MB) a weak link's
// queues ran over, most of it was lost and sent again, and nothing arrived for seconds. Now it is about twice what the link
// carries in one round trip, measured all the time.
type vayPace struct {
	lim         int // segments
	segs, bytes int // new ones since at
	at          int32
	rate        [16]float64 // segments per second, the last rounds
	brate       [16]float64 // ... bytes
	round       int
	rtt, low    int32 // smallest round trip, and the smallest since lowAt
	lowAt       int32
}

const (
	vayPaceRound = 150
	vayPaceMin   = 160
	vayPaceStart = 512
)

func (p *vayPace) sample(rtt, now int32) {
	rtt = max(rtt, 5)
	if p.low == 0 || rtt < p.low {
		p.low = rtt
	}
	if p.rtt == 0 || rtt < p.rtt {
		p.rtt = rtt
	}
	if now-p.lowAt > 60_000 { // the way may have become longer: slowly, under load every sample is too long
		p.rtt = min(p.low, p.rtt*5/4)
		p.low, p.lowAt = 0, now
	}
}

func (p *vayPace) step(now int32) {
	d := now - p.at
	if d < vayPaceRound {
		return
	}
	segs, bytes := p.segs, p.bytes
	p.segs, p.bytes, p.at = 0, 0, now
	if segs < 12 || d > 1000 || p.rtt == 0 { // nearly idle: says nothing about the link
		return
	}
	p.rate[p.round%len(p.rate)] = float64(segs) * 1000 / float64(d)
	p.brate[p.round%len(p.rate)] = float64(bytes) * 1000 / float64(d)
	p.round++
	best := 0.0
	for _, r := range p.rate {
		best = max(best, r)
	}
	want := min(max(int(2*best*float64(p.rtt)/1000)+64, vayPaceMin), vayKcpRcvWindow)
	p.lim = max(want, p.lim*9/10)
}

// streamWindow: what one of n busy streams may have waiting at the server: together about a third of a second. With 1 MB each, a new page
// waited for several seconds behind a download.
func (p *vayPace) streamWindow(n int) int {
	best := 0.0
	for _, r := range p.brate {
		best = max(best, r)
	}
	if best == 0 {
		return smuxMaxStreamBf
	}
	return min(max(int(best*(0.3+2*float64(p.rtt)/1000))/max(n, 1), smuxPeerWindow0), smuxMaxStreamBf)
}

func (k *vayKcp) wndUnused() int {
	w := min(k.rcvWnd, k.pace.lim) - k.rcvQueue.count()
	if w < 0 {
		w = 0
	}
	if w > 0xffff {
		w = 0xffff
	}
	return w
}

func kcpEncode(conv uint32, cmd, frg byte, wnd int, ts, sn, una int32, data []byte) []byte {
	b := make([]byte, kcpOverhead, kcpOverhead+len(data))
	binary.LittleEndian.PutUint32(b[0:], conv)
	b[4], b[5] = cmd, frg
	binary.LittleEndian.PutUint16(b[6:], uint16(wnd))
	binary.LittleEndian.PutUint32(b[8:], uint32(ts))
	binary.LittleEndian.PutUint32(b[12:], uint32(sn))
	binary.LittleEndian.PutUint32(b[16:], uint32(una))
	binary.LittleEndian.PutUint32(b[20:], uint32(len(data)))
	return append(b, data...)
}

func (k *vayKcp) pushBytes(b []byte) {
	if len(k.buffer)+len(b) > k.mtu {
		k.flushBuffer()
	}
	k.buffer = append(k.buffer, b...)
}

func (k *vayKcp) flushBuffer() {
	if len(k.buffer) > 0 {
		k.out = append(k.out, k.buffer)
		k.buffer = make([]byte, 0, k.mtu)
	}
}

func (k *vayKcp) flush() {
	if !k.updated {
		return
	}
	cur := k.current
	wnd := k.wndUnused()
	for _, a := range k.acklist {
		k.pushBytes(kcpEncode(k.conv, kcpCmdAck, 0, wnd, a.ts, a.sn, k.rcvNxt, nil))
	}
	k.acklist = k.acklist[:0]

	if k.rmtWnd == 0 {
		if k.probeWait == 0 {
			k.probeWait = kcpProbeInit
			k.tsProbe = cur + k.probeWait
		} else if cur-k.tsProbe >= 0 {
			if k.probeWait < kcpProbeInit {
				k.probeWait = kcpProbeInit
			}
			k.probeWait += k.probeWait / 2
			if k.probeWait > kcpProbeLim {
				k.probeWait = kcpProbeLim
			}
			k.tsProbe = cur + k.probeWait
			k.probe |= kcpAskSend
		}
	} else {
		k.tsProbe, k.probeWait = 0, 0
	}
	if k.probe&kcpAskSend != 0 {
		k.pushBytes(kcpEncode(k.conv, kcpCmdWask, 0, wnd, 0, 0, k.rcvNxt, nil))
	}
	if k.probe&kcpAskTell != 0 {
		k.pushBytes(kcpEncode(k.conv, kcpCmdWins, 0, wnd, 0, 0, k.rcvNxt, nil))
	}
	k.probe = 0

	cwnd := k.sndWnd
	if k.rmtWnd < cwnd {
		cwnd = k.rmtWnd
	}
	newSegs := 0
	for k.sndNxt-(k.sndUna+int32(cwnd)) < 0 {
		s, ok := k.sndQueue.pop()
		if !ok {
			break
		}
		s.cmd, s.wnd, s.ts, s.sn = kcpCmdPush, wnd, cur, k.sndNxt
		k.sndNxt++
		s.una, s.resendts, s.rto, s.fastack, s.xmit = k.rcvNxt, cur, k.rxRto, 0, 0
		k.sndBuf = append(k.sndBuf, s)
		newSegs++
	}

	rtomin := k.rxRto >> 3
	for _, s := range k.sndBuf {
		need := false
		switch {
		case s.xmit == 0:
			need = true
			s.xmit++
			s.rto = k.rxRto
			s.resendts = cur + s.rto + rtomin
		case cur-s.resendts >= 0:
			need = true
			s.xmit++
			s.rto += k.rxRto
			s.resendts = cur + s.rto
		case s.fastack > 0 && newSegs == 0:
			need = true
			s.xmit++
			s.fastack = 0
			s.rto = k.rxRto
			s.resendts = cur + s.rto
		}
		if need {
			s.ts, s.wnd, s.una = cur, wnd, k.rcvNxt
			k.pushBytes(kcpEncode(k.conv, s.cmd, s.frg, s.wnd, s.ts, s.sn, s.una, s.data))
			if s.xmit >= kcpDeadLink {
				k.state = -1
			}
		}
	}
	k.flushBuffer()
}

// update advances the clock (ms, wrapping) and flushes when the interval elapsed.
func (k *vayKcp) update(now int32) {
	k.current = now
	if !k.updated {
		k.updated = true
		k.tsFlush = now
	}
	slap := now - k.tsFlush
	if slap >= 10000 || slap < -10000 {
		k.tsFlush = now
		slap = 0
	}
	if slap >= 0 {
		k.tsFlush += kcpInterval
		if now-k.tsFlush >= 0 {
			k.tsFlush = now + kcpInterval
		}
		k.flush()
	}
}

func (k *vayKcp) flushNow(now int32) {
	k.current = now
	if !k.updated {
		k.updated = true
		k.tsFlush = now + kcpInterval
	}
	k.flush()
}

func (k *vayKcp) takeOutput() [][]byte {
	r := k.out
	k.out = nil
	return r
}

// ============================================================================================================ KCP connection

const (
	vayRbufHigh     = 1024 * 1024
	vayOutQueue     = 4096
	vayKcpSndWindow = 1024
	vayKcpRcvWindow = 2048
	vayMaxQname     = 253
	vayClientIDLen  = 2
	vayNonceLen     = 4
	vayPollLimit    = 64
	vayPollCredits  = 3
	vayInitPoll     = 500 * time.Millisecond
	vayMaxPoll      = 2 * time.Second // idle poll back-off ceiling (was 10 s: data waiting on the server sat there)
	// Queries in flight are credits: each query spends one, each answer WITH data gives some back. An answer lost on the
	// way never gave its credit back, so over a long connection the credits leaked away and VDNS got slower and slower
	// until the VPN was reconnected. While data moved in the last vayFloorFor, the credits are topped up to
	// vayPollFloor at most every vayRefill (at most ~16 extra queries a second).
	vayPollFloor     = 4
	vayFloorFor      = 5 * time.Second
	vayRefill        = 250 * time.Millisecond
	vayIdleTimeout   = 30.0
	vayKeepalive     = 2 * time.Second
	vayHandshakeTime = 15.0
	vayUnused        = 15   // seconds: nobody uses this tunnel and it is not the VPN's
	vayDead          = 20.0 // nothing at all (not even an ack for our 2 s keepalive) for this long: the tunnel is dead
)

// vayKcpConn is a blocking, thread-safe wrapper around vayKcp: a reliable byte stream plus the outgoing datagram queue.
type vayKcpConn struct {
	m         monitor
	kcp       *vayKcp
	rb        []byte
	outQ      fifo[[]byte]
	start     time.Time
	closed    bool
	lastInput float64
}

func newVayKcpConn(conv uint32, mtu int) *vayKcpConn {
	c := &vayKcpConn{kcp: newVayKcp(conv, mtu), start: time.Now(), lastInput: nowSec()}
	c.kcp.setWindow(vayKcpSndWindow, vayKcpRcvWindow)
	go c.driver()
	return c
}

func (c *vayKcpConn) nowMs() int32 { return int32(time.Since(c.start).Milliseconds()) }

func (c *vayKcpConn) isClosed() bool { c.m.mu.Lock(); defer c.m.mu.Unlock(); return c.closed }

func (c *vayKcpConn) quietSeconds() float64 {
	c.m.mu.Lock()
	defer c.m.mu.Unlock()
	return nowSec() - c.lastInput
}

func (c *vayKcpConn) driver() {
	for {
		c.m.mu.Lock()
		if c.closed {
			c.m.mu.Unlock()
			return
		}
		c.kcp.update(c.nowMs())
		c.drainLocked()
		if c.kcp.state < 0 {
			c.closed = true
			c.m.broadcastLocked()
			c.m.mu.Unlock()
			return
		}
		d := 250 * time.Millisecond
		if c.kcp.busy() {
			d = 10 * time.Millisecond
		}
		ch := c.m.chLocked()
		c.m.mu.Unlock()
		t := time.NewTimer(d)
		select {
		case <-ch:
			t.Stop()
		case <-t.C:
		}
	}
}

func (c *vayKcpConn) drainLocked() {
	any := false
	for _, p := range c.kcp.takeOutput() {
		if c.outQ.count() < vayOutQueue {
			c.outQ.push(p)
		}
		any = true
	}
	if len(c.rb) < vayRbufHigh && c.kcp.hasReadable() {
		c.rb = append(c.rb, c.kcp.recvAll()...)
		any = true
	}
	if any {
		c.m.broadcastLocked()
	}
}

func (c *vayKcpConn) close() {
	c.m.mu.Lock()
	c.closed = true
	c.m.broadcastLocked()
	c.m.mu.Unlock()
}

func (c *vayKcpConn) kick() { c.m.broadcast() }

func (c *vayKcpConn) input(pkt []byte) {
	c.m.mu.Lock()
	c.kcp.update(c.nowMs())
	if c.kcp.input(pkt) {
		c.lastInput = nowSec()
		c.drainLocked()
		c.m.broadcastLocked()
	}
	c.m.mu.Unlock()
}

// awaitOut returns the next outgoing datagram; waits up to timeout or until extra() holds. nil on timeout / close / extra.
func (c *vayKcpConn) awaitOut(timeout time.Duration, extra func() bool) []byte {
	c.m.mu.Lock()
	defer c.m.mu.Unlock()
	c.m.waitLocked(func() bool { return !c.outQ.empty() || c.closed || extra() }, time.Now().Add(timeout))
	p, _ := c.outQ.pop()
	return p
}

// read returns up to max bytes (>= 1); nil at close; error after timeout (0 = never).
func (c *vayKcpConn) read(max int, timeout time.Duration) ([]byte, error) {
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	c.m.mu.Lock()
	defer c.m.mu.Unlock()
	for {
		if len(c.rb) == 0 && c.kcp.hasReadable() {
			c.drainLocked()
		}
		if len(c.rb) > 0 {
			n := max
			if n > len(c.rb) {
				n = len(c.rb)
			}
			r := append([]byte(nil), c.rb[:n]...)
			c.rb = c.rb[n:]
			if len(c.rb) == 0 {
				c.rb = nil
			}
			if len(c.rb) < vayRbufHigh && c.kcp.hasReadable() { // reopen the receive window
				c.drainLocked()
			}
			c.m.broadcastLocked()
			return r, nil
		}
		if c.closed {
			return nil, nil
		}
		if !c.m.waitLocked(func() bool { return len(c.rb) > 0 || c.kcp.hasReadable() || c.closed }, deadline) && timeout > 0 {
			return nil, ajkErr("vdns read timeout")
		}
	}
}

func (c *vayKcpConn) readFully(n int, timeout time.Duration) ([]byte, error) {
	o := make([]byte, 0, n)
	end := time.Now().Add(timeout)
	for len(o) < n {
		var t time.Duration
		if timeout > 0 {
			t = time.Until(end)
			if t <= 0 {
				return nil, ajkErr("vdns read timeout")
			}
		}
		d, err := c.read(n-len(o), t)
		if err != nil {
			return nil, err
		}
		if d == nil {
			return nil, ajkErr("vdns: connection closed")
		}
		o = append(o, d...)
	}
	return o, nil
}

// write queues bytes for reliable delivery; blocks while the send window is full (until close).
func (c *vayKcpConn) write(data []byte) error {
	c.m.mu.Lock()
	defer c.m.mu.Unlock()
	for {
		if c.closed {
			return ajkErr("vdns: connection closed")
		}
		if c.kcp.waitSnd() < c.kcp.sndWnd {
			c.kcp.send(data)
			c.kcp.flushNow(c.nowMs())
			c.drainLocked()
			c.m.broadcastLocked()
			return nil
		}
		c.m.waitLocked(func() bool { return c.closed || c.kcp.waitSnd() < c.kcp.sndWnd }, time.Now().Add(100*time.Millisecond))
	}
}

func vayReadMsg(k *vayKcpConn, timeout time.Duration) ([]byte, error) {
	end := time.Now().Add(timeout)
	left := func() time.Duration {
		if timeout <= 0 {
			return 0
		}
		d := time.Until(end)
		if d < time.Millisecond {
			d = time.Millisecond
		}
		return d
	}
	l, err := k.readFully(2, left())
	if err != nil {
		return nil, err
	}
	return k.readFully(int(l[0])<<8|int(l[1]), left())
}

func vayWriteMsg(k *vayKcpConn, m []byte) error {
	return k.write(append([]byte{byte(len(m) >> 8), byte(len(m))}, m...))
}

// ============================================================================================================ smux v2

const (
	smuxVersion     = 2
	smuxSyn         = 0
	smuxFin         = 1
	smuxPsh         = 2
	smuxNop         = 3
	smuxUpd         = 4
	smuxMaxStreamBf = 1024 * 1024 // per-stream receive window
	smuxMaxFrame    = noiseMaxPlain - 8
	smuxPeerWindow0 = 65536
	smuxMaxStreams  = 2048 // same as the server (AJK-VPN src/vaydns/smux.rs)
)

var errVayTooMany = errors.New("vdns: too many streams")

type vaySmuxSession struct {
	kcp     *vayKcpConn
	rx, tx  *noiseCipher
	mu      sync.Mutex
	streams map[uint32]*vaySmuxStream
	nextID  uint32
	closed  bool
	lastRcv float64
	wmu     sync.Mutex
	inBuf   []byte
	kept    func() bool // the VPN runs through it
	busy    map[*vaySmuxStream]float64
}

func newVaySmuxSession(kcp *vayKcpConn, send, recv *noiseCipher, kept func() bool) *vaySmuxSession {
	s := &vaySmuxSession{kcp: kcp, tx: send, rx: recv, streams: map[uint32]*vaySmuxStream{}, nextID: 1, lastRcv: nowSec(), kept: kept}
	go func() { _ = s.recvLoop(); s.close() }()
	go func() { _ = s.keepaliveLoop(); s.close() }()
	go func() { s.watchdogLoop(); s.close() }()
	return s
}

func (s *vaySmuxSession) isClosed() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.closed }

func (s *vaySmuxSession) streamCount() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.streams) }

// streamWindow: how much the server may send ahead on st, which has just got data.
func (s *vaySmuxSession) streamWindow(st *vaySmuxStream) int {
	now := nowSec()
	s.mu.Lock()
	if s.busy == nil {
		s.busy = map[*vaySmuxStream]float64{}
	}
	s.busy[st] = now
	for x, at := range s.busy {
		if now-at > 1 {
			delete(s.busy, x)
		}
	}
	n := len(s.busy)
	s.mu.Unlock()
	s.kcp.m.mu.Lock()
	defer s.kcp.m.mu.Unlock()
	return s.kcp.kcp.pace.streamWindow(n)
}

func (s *vaySmuxSession) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	all := make([]*vaySmuxStream, 0, len(s.streams))
	for _, st := range s.streams {
		all = append(all, st)
	}
	s.streams = map[uint32]*vaySmuxStream{}
	s.mu.Unlock()
	for _, st := range all {
		st.wake()
	}
	s.kcp.close()
}

// noiseReadFully reads n plaintext bytes (Noise framing on KCP: 16-bit length + ciphertext, at most 4096 plain).
func (s *vaySmuxSession) noiseReadFully(n int) ([]byte, error) {
	o := make([]byte, 0, n)
	for len(o) < n {
		if len(s.inBuf) == 0 {
			m, err := vayReadMsg(s.kcp, 0)
			if err != nil {
				return nil, err
			}
			if s.inBuf, err = s.rx.open(nil, m); err != nil {
				return nil, err
			}
			continue
		}
		k := n - len(o)
		if k > len(s.inBuf) {
			k = len(s.inBuf)
		}
		o = append(o, s.inBuf[:k]...)
		s.inBuf = s.inBuf[k:]
	}
	return o, nil
}

// writeFrame is a blocking frame write.
func (s *vaySmuxSession) writeFrame(cmd byte, sid uint32, data []byte) error {
	if s.isClosed() {
		return ajkErr("vdns: session closed")
	}
	f := make([]byte, 8, 8+len(data))
	f[0], f[1] = smuxVersion, cmd
	binary.LittleEndian.PutUint16(f[2:], uint16(len(data)))
	binary.LittleEndian.PutUint32(f[4:], sid)
	f = append(f, data...)
	s.wmu.Lock()
	defer s.wmu.Unlock()
	for o := 0; o < len(f); {
		n := len(f) - o
		if n > noiseMaxPlain {
			n = noiseMaxPlain
		}
		if err := vayWriteMsg(s.kcp, s.tx.seal(nil, f[o:o+n])); err != nil {
			s.close()
			return err
		}
		o += n
	}
	return nil
}

func (s *vaySmuxSession) forget(id uint32) {
	s.mu.Lock()
	delete(s.streams, id)
	s.mu.Unlock()
}

// openStream: when the tunnel is full (all apps reconnect at once right after connecting) waits up to 3 s for a slot.
func (s *vaySmuxSession) openStream() (*vaySmuxStream, error) {
	until := nowSec() + 3
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return nil, ajkErr("vdns: session closed")
		}
		if len(s.streams) < smuxMaxStreams {
			s.nextID += 2
			sid := s.nextID
			st := &vaySmuxStream{id: sid, sess: s, peerWindow: smuxPeerWindow0}
			s.streams[sid] = st
			s.mu.Unlock()
			if err := s.writeFrame(smuxSyn, sid, nil); err != nil {
				s.forget(sid)
				return nil, err
			}
			return st, nil
		}
		s.mu.Unlock()
		if nowSec() > until {
			return nil, errVayTooMany
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (s *vaySmuxSession) recvLoop() error {
	for !s.isClosed() {
		hdr, err := s.noiseReadFully(8)
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.lastRcv = nowSec()
		s.mu.Unlock()
		if hdr[0] != smuxVersion {
			return nil
		}
		cmd := hdr[1]
		ln := int(binary.LittleEndian.Uint16(hdr[2:]))
		sid := binary.LittleEndian.Uint32(hdr[4:])
		s.mu.Lock()
		st := s.streams[sid]
		s.mu.Unlock()
		switch cmd {
		case smuxNop, smuxSyn:
		case smuxFin:
			if st != nil {
				st.fin()
			}
		case smuxPsh:
			var d []byte
			if ln > 0 {
				if d, err = s.noiseReadFully(ln); err != nil {
					return err
				}
			}
			if st != nil {
				st.push(d)
			}
		case smuxUpd:
			u, err := s.noiseReadFully(8)
			if err != nil {
				return err
			}
			if st != nil {
				st.update(int(binary.LittleEndian.Uint32(u[0:])), int(binary.LittleEndian.Uint32(u[4:])))
			}
		default:
			return nil
		}
	}
	return nil
}

func (s *vaySmuxSession) keepaliveLoop() error {
	for !s.isClosed() {
		time.Sleep(vayKeepalive)
		if err := s.writeFrame(smuxNop, 0, nil); err != nil {
			return err
		}
		s.mu.Lock()
		idle := nowSec() - s.lastRcv
		s.mu.Unlock()
		if idle > vayIdleTimeout {
			return nil
		}
	}
	return nil
}

// watchdogLoop is independent of the writers (which can block on a full send window): closes a tunnel that hears nothing.
// One that nobody uses any more (left over from a ping test) only takes bandwidth from the VPN's own tunnel: closed too.
func (s *vaySmuxSession) watchdogLoop() {
	for unused := 0; !s.isClosed(); {
		time.Sleep(time.Second)
		if s.kcp.quietSeconds() > vayDead {
			return
		}
		if s.streamCount() > 0 || s.kept() {
			unused = 0
		} else if unused++; unused > vayUnused {
			return
		}
	}
}

// vaySmuxStream is one tunnelled connection (an smux stream).
type vaySmuxStream struct {
	id                       uint32
	sess                     *vaySmuxSession
	m                        monitor
	chunks                   fifo[[]byte]
	cur                      []byte
	numRead, incr            int
	readAt                   float64
	window                   int
	told                     int // the window the server knows
	telling                  bool
	finFlag, closedFlag      bool
	numWritten, peerConsumed int
	peerWindow               int
}

func (st *vaySmuxStream) change(f func()) {
	st.m.mu.Lock()
	f()
	st.m.broadcastLocked()
	st.m.mu.Unlock()
}

func (st *vaySmuxStream) wake()         { st.change(func() { st.finFlag = true }) }
func (st *vaySmuxStream) push(d []byte) { st.change(func() { st.chunks.push(d) }) }
func (st *vaySmuxStream) fin()          { st.change(func() { st.finFlag = true }) }
func (st *vaySmuxStream) update(consumed, window int) {
	st.change(func() { st.peerConsumed = consumed; st.peerWindow = window })
}

// inflight: bytes in flight, with the 32-bit wrap-around of smux's counters.
func (st *vaySmuxStream) inflight() int {
	return int(int32(uint32(st.numWritten) - uint32(st.peerConsumed)))
}

// read returns up to max bytes (>= 1); nil when the peer closed or the session ended.
func (st *vaySmuxStream) read(max int) ([]byte, error) {
	st.m.mu.Lock()
	st.m.waitLocked(func() bool {
		return len(st.cur) > 0 || !st.chunks.empty() || st.finFlag || st.closedFlag || st.sess.isClosed()
	}, time.Time{})
	if len(st.cur) == 0 {
		if c, ok := st.chunks.pop(); ok {
			st.cur = c
		}
	}
	if len(st.cur) == 0 {
		st.m.mu.Unlock()
		return nil, nil
	}
	n := max
	if n > len(st.cur) {
		n = len(st.cur)
	}
	out := st.cur[:n]
	st.cur = st.cur[n:]
	st.numRead += n
	st.incr += n
	now := nowSec()
	if st.window == 0 || now-st.readAt > 0.25 {
		st.readAt = now
		st.window = st.sess.streamWindow(st)
	}
	first := st.numRead == n
	if (first || st.incr >= st.told/4) && !st.telling {
		st.telling = true
		go st.tell()
	}
	st.m.mu.Unlock()
	return out, nil
}

// tell: how much was read, and the window from there on. One at a time and always the newest numbers. The next one is due after a quarter of
// the window the server KNOWS: it never waits for one that will not come.
func (st *vaySmuxStream) tell() {
	for {
		st.m.mu.Lock()
		read, win := st.numRead, st.window
		st.incr, st.told = 0, win
		st.m.mu.Unlock()
		u := make([]byte, 8)
		binary.LittleEndian.PutUint32(u[0:], uint32(read))
		binary.LittleEndian.PutUint32(u[4:], uint32(win))
		err := st.sess.writeFrame(smuxUpd, st.id, u)
		st.m.mu.Lock()
		if err != nil || st.closedFlag || st.incr < st.told/4 {
			st.telling = false
			st.m.mu.Unlock()
			return
		}
		st.m.mu.Unlock()
	}
}

// write sends everything, honouring the peer's window.
func (st *vaySmuxStream) write(b []byte) error {
	for off := 0; off < len(b); {
		st.m.mu.Lock()
		st.m.waitLocked(func() bool {
			inf := st.inflight()
			return st.closedFlag || st.sess.isClosed() || inf < 0 || st.peerWindow-inf > 0
		}, time.Time{})
		if st.closedFlag || st.sess.isClosed() {
			st.m.mu.Unlock()
			return ajkErr("vdns: stream closed")
		}
		inf := st.inflight()
		if inf < 0 {
			st.m.mu.Unlock()
			return ajkErr("vdns: bad window")
		}
		take := st.peerWindow - inf
		if take > len(b)-off {
			take = len(b) - off
		}
		st.m.mu.Unlock()
		for o := 0; o < take; {
			n := take - o
			if n > smuxMaxFrame {
				n = smuxMaxFrame
			}
			if err := st.sess.writeFrame(smuxPsh, st.id, b[off+o:off+o+n]); err != nil {
				return err
			}
			st.change(func() { st.numWritten += n })
			o += n
		}
		off += take
	}
	return nil
}

func (st *vaySmuxStream) close() {
	st.m.mu.Lock()
	if st.closedFlag {
		st.m.mu.Unlock()
		return
	}
	st.closedFlag = true
	st.m.broadcastLocked()
	st.m.mu.Unlock()
	st.sess.forget(st.id)
	go func() { _ = st.sess.writeFrame(smuxFin, st.id, nil) }()
}

// ============================================================================================================ DNS links

// vayLink moves DNS query packets to the resolver (or server) and hands responses back.
type vayLink interface {
	send(q []byte)
	close()
}

// vayUDPLink is plain UDP DNS. IPv4 first, then IPv6 (NAT64 synthesized addresses on IPv6-only mobile data).
// Several ports in turn, changed all the time (udpports.go); the server knows its client by the id in the packets.
func newVayUDPLink(host string, port int, onResp func([]byte)) (vayLink, error) {
	h := stripBrackets(host)
	var ips []net.IP
	if ip := net.ParseIP(h); ip != nil {
		ips = []net.IP{ip}
	} else {
		if r := resolveHost(h); r != "" {
			ips = append(ips, net.ParseIP(r))
		}
		if all, err := net.LookupIP(h); err == nil {
			ips = append(ips, all...)
		}
	}
	var order []net.IP
	for _, ip := range ips {
		if ip != nil && ip.To4() != nil {
			order = append(order, ip)
		}
	}
	for _, ip := range ips {
		if ip != nil && ip.To4() == nil {
			order = append(order, ip)
		}
	}
	if len(order) == 0 {
		return nil, ajkErr("VDNS: cannot resolve " + h)
	}
	for _, ip := range order {
		if l, err := newUDPPorts(&net.UDPAddr{IP: ip, Port: port}, func(b []byte) { onResp(append([]byte(nil), b...)) }); err == nil {
			return l, nil
		}
	}
	return nil, ajkErr("VDNS: cannot reach the resolver")
}

// vayDotLink is DNS over TLS (tls://host[:853]): 2-byte length + message.
type vayDotLink struct {
	c      *tcpConn
	wmu    sync.Mutex
	mu     sync.Mutex
	closed bool
	onFail func()
}

func newVayDotLink(host string, port int, onResp func([]byte), onFail func()) (*vayDotLink, error) {
	c, err := openTCP(host, port, &tlsSpec{sni: host}, 10)
	if err != nil {
		return nil, ajkErr("VDNS: DoT resolver not reachable")
	}
	l := &vayDotLink{c: c, onFail: onFail}
	go func() {
		for {
			h, err := c.readFull(2)
			if err != nil {
				l.fail()
				return
			}
			b, err := c.readFull(u16(h, 0))
			if err != nil {
				l.fail()
				return
			}
			onResp(b)
		}
	}()
	return l, nil
}

func (l *vayDotLink) fail() {
	l.mu.Lock()
	was := l.closed
	l.closed = true
	l.mu.Unlock()
	if !was {
		l.onFail()
	}
}

func (l *vayDotLink) send(q []byte) {
	f := append([]byte{byte(len(q) >> 8), byte(len(q))}, q...)
	l.wmu.Lock()
	err := l.c.send(f)
	l.wmu.Unlock()
	if err != nil {
		l.fail()
	}
}

func (l *vayDotLink) close() {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	l.c.close()
}

// vayDohLink is DNS over HTTPS (https://host/path): POST application/dns-message, 16 queries at a time.
type vayDohLink struct {
	url      string
	client   *http.Client
	mu       sync.Mutex
	queue    fifo[[]byte]
	inFlight int
	fails    int
	closed   bool
	onResp   func([]byte)
	onFail   func()
}

const vayDohWorkers = 16

func newVayDohLink(u string, onResp func([]byte), onFail func()) (*vayDohLink, error) {
	if !strings.HasPrefix(strings.ToLower(u), "https://") {
		return nil, ajkErr("DoH resolver must be an https:// URL")
	}
	tr := &http.Transport{
		Proxy:               nil,
		MaxConnsPerHost:     vayDohWorkers,
		MaxIdleConnsPerHost: vayDohWorkers,
		ForceAttemptHTTP2:   true,
		TLSClientConfig:     &tls.Config{CurvePreferences: smallHelloCurves},
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     60 * time.Second,
	}
	return &vayDohLink{url: u, client: &http.Client{Timeout: 15 * time.Second, Transport: tr}, onResp: onResp, onFail: onFail}, nil
}

func (l *vayDohLink) send(q []byte) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	if l.queue.count() >= 64 { // drop the oldest query when saturated
		l.queue.pop()
	}
	l.queue.push(q)
	l.mu.Unlock()
	l.pump()
}

func (l *vayDohLink) pump() {
	for {
		l.mu.Lock()
		if l.closed || l.inFlight >= vayDohWorkers {
			l.mu.Unlock()
			return
		}
		q, ok := l.queue.pop()
		if !ok {
			l.mu.Unlock()
			return
		}
		l.inFlight++
		l.mu.Unlock()
		go l.do(q)
	}
}

func (l *vayDohLink) do(q []byte) {
	ok := false
	req, err := http.NewRequest("POST", l.url, bytes.NewReader(q))
	if err == nil {
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		if resp, err := l.client.Do(req); err == nil {
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, 65536))
			resp.Body.Close()
			if rerr == nil && resp.StatusCode == 200 {
				ok = true
				l.onResp(body)
			}
		}
	}
	l.mu.Lock()
	failed := false
	if ok {
		l.fails = 0
	} else {
		l.fails++
		failed = l.fails > 200
	}
	l.inFlight--
	c := l.closed
	l.mu.Unlock()
	if failed && !c {
		l.onFail()
		return
	}
	l.pump()
}

func (l *vayDohLink) close() {
	l.mu.Lock()
	l.closed = true
	l.queue.clear()
	l.mu.Unlock()
	l.client.CloseIdleConnections()
}

// ============================================================================================================ tunnel

type vayTunnel struct {
	session *vaySmuxSession
	kcp     *vayKcpConn
	link    vayLink
}

func (t *vayTunnel) alive() bool { return !t.session.isClosed() }

func (t *vayTunnel) close() {
	t.session.close()
	t.kcp.close()
	t.link.close()
}

// vayConnect builds a tunnel. target: "host[:port]" (UDP), "tls://host[:port]" (DoT) or "https://..." (DoH). kept: the VPN uses this server.
// opening gets the connection before the handshake: closing it ends the waiting.
func vayConnect(domainStr, record, pubkey, target string, kept func() bool, opening func(*vayKcpConn)) (*vayTunnel, error) {
	domain, err := vdParseName(domainStr)
	if err != nil {
		return nil, err
	}
	rtype, err := vdRecordType(record)
	if err != nil {
		return nil, err
	}
	pub := unhex32(pubkey)
	if pub == nil {
		return nil, ajkErr("VDNS public key must be 64 hex characters")
	}
	mtu := vdNameCapacity(domain, vayMaxQname, 0) - (vayClientIDLen + 1)
	if mtu < 25 {
		return nil, ajkErr("VDNS domain too long: KCP MTU would be " + strconv.Itoa(mtu))
	}
	cid := randBytes(vayClientIDLen)
	kcp := newVayKcpConn(randU32(), mtu)
	opening(kcp)
	var pmu sync.Mutex
	polls := 0
	var lastData time.Time // guarded by pmu
	getPolls := func() int { pmu.Lock(); defer pmu.Unlock(); return polls }

	onResp := func(b []byte) {
		resp, err := vdParseResponse(b)
		if err != nil {
			return
		}
		payload := vdPayload(resp, domain, rtype)
		if payload == nil {
			return
		}
		any := false
		for p := 0; p+2 <= len(payload); {
			n := int(payload[p])<<8 | int(payload[p+1])
			if p+2+n > len(payload) {
				break
			}
			kcp.input(payload[p+2 : p+2+n])
			p += 2 + n
			any = true
		}
		if any {
			pmu.Lock()
			lastData = time.Now()
			polls += vayPollCredits // ramp queries in flight while data flows
			if polls > vayPollLimit {
				polls = vayPollLimit
			}
			pmu.Unlock()
			kcp.kick()
		}
	}
	onFail := func() { kcp.close() }

	lower := strings.ToLower(target)
	var link vayLink
	switch {
	case strings.HasPrefix(lower, "https://"):
		link, err = newVayDohLink(target, onResp, onFail)
	case strings.HasPrefix(lower, "tls://") || strings.HasPrefix(lower, "dot://") || strings.HasPrefix(lower, "tcp-tls://"):
		rest := target[strings.Index(target, "://")+3:]
		h, port, ok := splitHostPort(rest, 853)
		if !ok {
			err = ajkErr("bad DoT resolver")
		} else {
			link, err = newVayDotLink(h, port, onResp, onFail)
		}
	default:
		h, port, ok := splitHostPort(target, 53)
		if !ok {
			err = ajkErr("bad VDNS resolver")
		} else {
			link, err = newVayUDPLink(h, port, onResp)
		}
	}
	if err != nil {
		kcp.close()
		return nil, err
	}

	// sender: one KCP packet per query, plus polls so the server can send us data
	go func() {
		delay := vayInitPoll
		var refilled time.Time
		for !kcp.isClosed() {
			if now := time.Now(); now.Sub(refilled) >= vayRefill {
				pmu.Lock()
				if polls < vayPollFloor && now.Sub(lastData) < vayFloorFor {
					polls = vayPollFloor // credits lost with dropped answers
					refilled = now
				}
				pmu.Unlock()
			}
			pkt := kcp.awaitOut(delay, func() bool { return getPolls() > 0 })
			p := getPolls()
			timer := pkt == nil && p == 0
			if p > 0 && !timer {
				pmu.Lock()
				if polls > 0 {
					polls--
				}
				pmu.Unlock()
			}
			if timer {
				delay *= 2
				if delay > vayMaxPoll {
					delay = vayMaxPoll
				}
			} else {
				delay = vayInitPoll
			}
			if kcp.isClosed() {
				break
			}
			raw := append([]byte(nil), cid...)
			if len(pkt) > 0 {
				raw = append(raw, byte(len(pkt)))
				raw = append(raw, pkt...)
			} else {
				raw = append(raw, randBytes(vayNonceLen)...)
			}
			q, err := vdBuildQuery(randIntn(0x10000), raw, domain, vayMaxQname, 0, rtype)
			if err != nil {
				break
			}
			link.send(q)
		}
		kcp.close()
		link.close()
	}()

	// Noise handshake, then smux
	ini, err := newNoiseInitiator(pub)
	if err == nil {
		var m1 []byte
		if m1, err = ini.firstMessage(); err == nil {
			err = vayWriteMsg(kcp, m1)
		}
	}
	if err != nil {
		kcp.close()
		link.close()
		return nil, err
	}
	m2, err := vayReadMsg(kcp, durSec(vayHandshakeTime))
	if err != nil {
		kcp.close()
		link.close()
		return nil, ajkErr("VDNS: handshake timed out (check the domain, the public key, the NS record and UDP 53)")
	}
	send, recv, err := ini.readSecond(m2)
	if err != nil {
		kcp.close()
		link.close()
		return nil, err
	}
	sess := newVaySmuxSession(kcp, send, recv, kept)
	return &vayTunnel{session: sess, kcp: kcp, link: link}, nil
}

// vaySlot is one server's shared tunnel, one smux stream per connection. Only those who want THIS server wait while it is opened: a dead one
// takes 15 s to give up, and held up every other server before.
type vaySlot struct {
	open sync.Mutex

	mu      sync.Mutex
	tunnel  *vayTunnel
	opening *vayKcpConn
	dropped bool
	over    bool // ... and nobody needs it any more: do not open another one
}

var vayDns = struct {
	mu    sync.Mutex
	slots map[string]*vaySlot
	kept  map[string]int // servers of a running VPN
}{slots: map[string]*vaySlot{}, kept: map[string]int{}}

func vayTarget(p *Profile) string {
	if r := strings.TrimSpace(p.Resolver); r != "" {
		return r
	}
	a := p.Address
	if strings.Contains(a, ":") && !strings.HasPrefix(a, "[") {
		a = "[" + a + "]"
	}
	return a + ":" + strconv.Itoa(p.Port)
}

func vayKey(p *Profile) string {
	return p.Host + "|" + p.PubKey + "|" + p.DnsType + "|" + vayTarget(p)
}

// vayKeep: a VPN runs through this server, its tunnel stays open. All others (ping tests) end when nobody has used them for a while.
func vayKeep(p *Profile) {
	vayDns.mu.Lock()
	vayDns.kept[vayKey(p)]++
	vayDns.mu.Unlock()
}

// vayRelease: that VPN ended or moved to another server. Only this server's tunnel is closed.
func vayRelease(p *Profile) {
	k := vayKey(p)
	vayDns.mu.Lock()
	vayDns.kept[k]--
	var s *vaySlot
	if vayDns.kept[k] <= 0 {
		delete(vayDns.kept, k)
		s = vayDns.slots[k]
		delete(vayDns.slots, k)
	}
	vayDns.mu.Unlock()
	if s != nil {
		s.drop(true)
	}
}

func vayIsKept(key string) bool {
	vayDns.mu.Lock()
	defer vayDns.mu.Unlock()
	return vayDns.kept[key] > 0
}

func vayOpen(p *Profile) (*vaySmuxStream, error) {
	key := vayKey(p)
	for attempt := 0; attempt < 3; attempt++ {
		vayDns.mu.Lock()
		s := vayDns.slots[key]
		if s == nil {
			s = &vaySlot{}
			vayDns.slots[key] = s
		}
		vayDns.mu.Unlock()
		t, err := s.get(p, key)
		if err != nil {
			return nil, err
		}
		if t == nil { // the network changed meanwhile: from the start
			continue
		}
		st, err := t.session.openStream()
		if err == nil {
			return st, nil
		}
		if errors.Is(err, errVayTooMany) { // busy, not broken: keep the tunnel for everyone else
			return nil, err
		}
		if t.alive() { // never tear down a working tunnel
			return nil, err
		}
		t.close()
	}
	return nil, ajkErr("VDNS: cannot open stream")
}

// get: the server's tunnel, opened when there is none. nil, nil = dropped meanwhile.
func (s *vaySlot) get(p *Profile, key string) (*vayTunnel, error) {
	s.open.Lock()
	defer s.open.Unlock()
	s.mu.Lock()
	t, dropped, over := s.tunnel, s.dropped, s.over
	s.mu.Unlock()
	if over {
		return nil, ajkErr("VDNS: closed")
	}
	if dropped {
		return nil, nil
	}
	if t != nil {
		if t.alive() {
			return t, nil
		}
		t.close()
	}
	n, err := vayConnect(p.Host, p.DnsType, p.PubKey, vayTarget(p), func() bool { return vayIsKept(key) }, func(k *vayKcpConn) {
		s.mu.Lock()
		s.opening = k
		gone := s.dropped
		s.mu.Unlock()
		if gone {
			k.close()
		}
	})
	s.mu.Lock()
	s.opening = nil
	s.tunnel = n
	dropped, over = s.dropped, s.over
	s.mu.Unlock()
	if dropped {
		if n != nil {
			n.close()
		}
		if over {
			return nil, ajkErr("VDNS: closed")
		}
		return nil, nil
	}
	return n, err
}

// drop closes the tunnel, also one that is just being opened. Never waits. over = the VPN or the test ended, else those who wait open a new one.
func (s *vaySlot) drop(over bool) {
	s.mu.Lock()
	s.dropped, s.over = true, over
	t, k := s.tunnel, s.opening
	s.mu.Unlock()
	if k != nil {
		k.close()
	}
	if t != nil {
		t.close()
	}
}

// vayReset drops every tunnel (network change); the next open builds a fresh one.
func vayReset() {
	vayDns.mu.Lock()
	all := vayDns.slots
	vayDns.slots = map[string]*vaySlot{}
	vayDns.mu.Unlock()
	for _, s := range all {
		s.drop(false)
	}
}

// vayResetUnused drops the tunnels no VPN runs through (tests).
func vayResetUnused(but *Profile) {
	var old []*vaySlot
	vayDns.mu.Lock()
	for k, s := range vayDns.slots {
		if vayDns.kept[k] <= 0 && (but == nil || k != vayKey(but)) {
			old = append(old, s)
			delete(vayDns.slots, k)
		}
	}
	vayDns.mu.Unlock()
	for _, s := range old {
		s.drop(true)
	}
}

// vayStream adapts a VayDNS smux stream to the stream the AJK channel reads and writes.
type vayStream struct {
	s   *vaySmuxStream
	buf []byte
	rmu sync.Mutex
}

func (v *vayStream) readFull(n int) ([]byte, error) {
	v.rmu.Lock()
	defer v.rmu.Unlock()
	o := make([]byte, 0, n)
	for len(o) < n {
		if len(v.buf) == 0 {
			want := n - len(o)
			if want < 16384 {
				want = 16384
			}
			d, err := v.s.read(want)
			if err != nil {
				return nil, err
			}
			if d == nil {
				return nil, errEOF
			}
			v.buf = d
		}
		k := n - len(o)
		if k > len(v.buf) {
			k = len(v.buf)
		}
		o = append(o, v.buf[:k]...)
		v.buf = v.buf[k:]
	}
	return o, nil
}

func (v *vayStream) write(b []byte) error { return v.s.write(b) }
func (v *vayStream) close()               { v.s.close() }
