package ajkcore

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"strings"
	"sync"
	"time"
)

// What the UDP packets look like on the way (Android: Look.java, QuicHello.java; rpanel: src/ajk/udplook.rs, same numbers). Some mobile
// networks look at the first few packets of a UDP connection and then stop it when they do not know the protocol. Each look puts a small,
// valid header of a well-known one in front; what is inside stays as it is, encrypted. 0 = none.
const (
	lookNone = iota
	lookQuic
	lookRtp
	lookDtls
	lookTurn
	lookCount
)

var lookName = [lookCount]string{"plain", "quic", "rtp", "dtls", "turn"}

// lookPath is one way: its numbers in the headers. Guarded by the link's lock, except look.
type lookPath struct {
	look    int
	id      [8]byte
	seq     uint32
	ts      uint32
	t0      time.Time
	greeted bool // its first packets, which carry nothing of ours, were sent
	heard   int  // came in on it
}

func newLookPath(look int) *lookPath {
	p := &lookPath{look: look, seq: uint32(randIntn(20000)), ts: randU32(), t0: time.Now()}
	copy(p.id[:], randBytes(8))
	return p
}

// hello is the packet a connection of this kind begins with, or nil.
func (p *lookPath) hello() []byte {
	switch p.look {
	case lookQuic:
		return quicHello(p.id[:])
	case lookRtp, lookTurn: // STUN binding request, as every call begins
		b := []byte{0, 1, 0, 8, 0x21, 0x12, 0xa4, 0x42}
		b = append(b, randBytes(12)...)
		return append(b, 0x80, 0x22, 0, 4, 'c', 'a', 'l', 'l') // SOFTWARE
	case lookDtls: // ClientHello as before the media of a call (WebRTC)
		b := make([]byte, 27, 25+63)
		b[0], b[1], b[2] = 0x16, 0xfe, 0xfd
		b[12] = 12 + 63
		b[13], b[16] = 1, 63 // handshake: client hello, one piece
		b[24] = 63
		b[25], b[26] = 0xfe, 0xfd
		b = append(b, randBytes(32)...)
		// no session, no cookie, 3 cipher suites, no compression, extensions: groups, srtp
		return append(b, 0, 0, 0, 6, 0xc0, 0x2b, 0xc0, 0x2f, 0x00, 0x9c, 1, 0, 0, 15, 0, 10, 0, 4, 0, 2, 0, 0x17, 0, 14, 0, 3, 0, 1, 0)
	}
	return nil
}

func (p *lookPath) wrap(d []byte) []byte {
	p.seq++
	b := make([]byte, 0, 13+len(d))
	switch p.look {
	case lookQuic:
		b = append(b, 0x40|d[0]&0x3f)
		b = append(b, p.id[:]...)
	case lookRtp:
		t := p.ts + uint32(time.Since(p.t0).Nanoseconds()/11_111) // 90 kHz, video
		b = append(b, 0x80, 96, byte(p.seq>>8), byte(p.seq), byte(t>>24), byte(t>>16), byte(t>>8), byte(t))
		b = append(b, p.id[:4]...)
	case lookDtls:
		b = append(b, 0x17, 0xfe, 0xfd, 0, 1, 0, 0, byte(p.seq>>24), byte(p.seq>>16), byte(p.seq>>8), byte(p.seq), byte(len(d)>>8), byte(len(d)))
	case lookTurn:
		b = append(b, 0x40, 1, byte(len(d)>>8), byte(len(d)))
	}
	return append(b, d...)
}

// lookStrip: where our packet begins in one from the server, -1 = it carries none.
func lookStrip(look int, b []byte) int {
	at := -1
	switch look {
	case lookQuic:
		if b[0]&0xc0 == 0x40 {
			at = 1
		} else if b[0]&0xf0 == 0xe0 { // the first ones: a "handshake" packet, see udplook.rs
			at = 17
		}
	case lookRtp:
		if b[0] == 0x80 {
			at = 12
		}
	case lookDtls:
		if b[0] == 0x17 {
			at = 13
		}
	case lookTurn:
		if b[0] == 0x40 {
			at = 4
		}
	default:
		at = 0
	}
	if at >= len(b) {
		return -1
	}
	return at
}

// quicLabel is TLS 1.3 HKDF-Expand-Label, up to 32 bytes.
func quicLabel(secret []byte, name string, n int) []byte {
	l := "tls13 " + name
	o := append([]byte{0, byte(n), byte(len(l))}, l...)
	return hmacSHA256(secret, append(o, 0, 1))[:n]
}

// quicHello is the first packet of a QUIC v1 connection (Initial, RFC 9001) with a TLS ClientHello, without a server name as for a server
// known by its IP address. It carries nothing of ours and our server ignores it.
func quicHello(dcid []byte) []byte {
	const size, head = 1200, 1 + 4 + 1 + 8 + 1 + 1 + 2 + 4 // head ends with the packet number, 4 bytes = 0
	unhex := func(s string) []byte { b, _ := hex.DecodeString(strings.ReplaceAll(s, " ", "")); return b }
	var e []byte
	ext := func(t int, d []byte) {
		e = append(e, byte(t>>8), byte(t), byte(len(d)>>8), byte(len(d)))
		e = append(e, d...)
	}
	ext(5, unhex("0100000000"))                                // status_request
	ext(10, unhex("0006001d00170018"))                         // groups: x25519, P-256, P-384
	ext(13, unhex("0012040308040401050308050501080606010201")) // signature algorithms
	ext(16, unhex("0003026833"))                               // ALPN h3
	ext(18, nil)
	ext(43, unhex("020304")) // TLS 1.3
	ext(45, unhex("0101"))
	ext(51, append(unhex("0024001d0020"), randBytes(32)...)) // key share
	// transport parameters: idle 30 s, 1472, windows as Hysteria has them (8 MB / 20 MB), 1024 streams, empty source id
	ext(57, unhex("010480007530 030245c0 040481400000 050480800000 060480800000 070480800000 08024400 09024400 0f00"))
	h := append([]byte{3, 3}, randBytes(32)...)
	h = append(h, 0) // no session id in QUIC
	h = append(h, unhex("0006130113021303")...)
	h = append(h, 1, 0, byte(len(e)>>8), byte(len(e)))
	h = append(h, e...)
	hello := append([]byte{1, 0, byte(len(h) >> 8), byte(len(h))}, h...)

	secret := quicLabel(hmacSHA256(unhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), dcid), "client in", 32)
	key, iv, hp := quicLabel(secret, "quic key", 16), quicLabel(secret, "quic iv", 12), quicLabel(secret, "quic hp", 16)
	p := make([]byte, head, size)
	p[0], p[4], p[5] = 0xc3, 1, 8
	copy(p[6:], dcid)
	n := size - head + 4
	p[16], p[17] = byte(0x40|n>>8), byte(n)
	plain := make([]byte, size-head-16) // CRYPTO frame, the rest is padding (0)
	plain[0], plain[2], plain[3] = 6, byte(0x40|len(hello)>>8), byte(len(hello))
	copy(plain[4:], hello)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil
	}
	p = gcm.Seal(p, iv, plain, p[:head])
	hb, err := aes.NewCipher(hp)
	if err != nil {
		return nil
	}
	var mask [16]byte
	hb.Encrypt(mask[:], p[head:head+16])
	p[0] ^= mask[0] & 0x0f
	for i := 0; i < 4; i++ {
		p[head-4+i] ^= mask[1+i]
	}
	return p
}

// clearLooks forgets every way's look.
func clearLooks(m *sync.Map) {
	m.Range(func(k, _ any) bool { m.Delete(k); return true })
}
