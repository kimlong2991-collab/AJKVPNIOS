package ajkcore

import (
	"bytes"
	"math/rand"
	"testing"

	"golang.org/x/crypto/chacha20"
)

func TestUDPPortRange(t *testing.T) {
	for s, want := range map[string][2]int{"1-65535": {1, 65535}, "10000\u201365535": {10000, 65535}, " 49152 - 65535 ": {49152, 65535}, "443": {443, 443},
		"": {7, 7}, "5-1": {7, 7}, "1-70000": {7, 7}, "x": {7, 7}} {
		p := Profile{Port: 7, Ports: s}
		if lo, hi := p.portRange(); lo != want[0] || hi != want[1] {
			t.Errorf("%q: %d-%d", s, lo, hi)
		}
	}
}

func TestUDPMask(t *testing.T) {
	key, p := randBytes(32), randBytes(60)
	want := append([]byte(nil), p...)
	tail := p[len(p)-16:]
	c, err := chacha20.NewUnauthenticatedCipher(key, tail[4:])
	if err != nil {
		t.Fatal(err)
	}
	c.SetCounter(uint32(tail[0]) | uint32(tail[1])<<8 | uint32(tail[2])<<16 | uint32(tail[3])<<24&0x7fffffff)
	tail[3] &= 0x7f // no overflow of the counter in the reference
	want[len(p)-13] &= 0x7f
	c.XORKeyStream(want[:12], want[:12])
	k := udpMaskKey(key)
	udpMask(&k, p)
	if !bytes.Equal(p, want) {
		t.Error("not one ChaCha20 block")
	}
}

func TestUDPLooks(t *testing.T) {
	d := randBytes(200)
	for k := lookQuic; k < lookCount; k++ {
		x := newLookPath(k)
		w := x.wrap(d)
		if k != lookQuic { // QUIC: the server's packets have a shorter header
			if at := lookStrip(k, w); at < 0 || !bytes.Equal(w[at:], d) {
				t.Errorf("%s: %d", lookName[k], at)
			}
		}
		if h := x.hello(); len(h) < 28 || k == lookQuic && len(h) != 1200 {
			t.Errorf("%s: hello of %d bytes", lookName[k], len(h))
		}
		if lookStrip(k, []byte{0xff}) >= 0 {
			t.Errorf("%s takes anything", lookName[k])
		}
	}
}

// Packets in any order, some twice, in pieces that overlap: the app gets every byte once and in order, and no memory is left.
func TestUDPReassembly(t *testing.T) {
	u := newUDPSess(udpCfg{maxPayload: 1372, firstWindow: udpFirstWindow, window: udpWindow, sessionCap: udpSessionCap, peerWindow: 1 << 20, idleUs: udpIdleUs,
		rttUs: 50_000}, 1_000_000, randBytes(8), [8]uint32{}, randBytes(32))
	data := randBytes(200_000)
	s := u.openStream()
	type part struct{ a, b int }
	var parts []part
	for a := 0; a < len(data); {
		n := 1 + rand.Intn(1300)
		parts = append(parts, part{a, min(len(data), a+n)})
		if rand.Intn(4) == 0 {
			parts = append(parts, part{max(0, a-rand.Intn(500)), min(len(data), a+n)})
		}
		a += n
	}
	rand.Shuffle(len(parts), func(i, j int) { parts[i], parts[j] = parts[j], parts[i] })
	var got []byte
	for _, p := range parts {
		u.onData(s.id, int64(p.a), data[p.a:p.b], p.b == len(data))
		for {
			d, st := u.read(s, 65536)
			if st != udpGot {
				break
			}
			got = append(got, d...)
		}
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("%d of %d bytes, or in the wrong order", len(got), len(data))
	}
	if _, st := u.read(s, 1); st != udpEOF || u.held != 0 {
		t.Errorf("end %d, held %d", st, u.held)
	}
}

func TestUDPAckRanges(t *testing.T) {
	u := &udpSess{}
	seen := map[int64]bool{}
	for _, i := range rand.Perm(400) {
		if i%7 != 0 {
			u.note(int64(i + 1))
			seen[int64(i+1)] = true
		}
	}
	for i, r := range u.ranges {
		if i > 0 && u.ranges[i-1].b <= r.a+1 {
			t.Fatal("ranges touch or are not sorted")
		}
		for n := r.b; n <= r.a; n++ {
			if !seen[n] {
				t.Fatal("never came:", n)
			}
			delete(seen, n)
		}
	}
	if len(seen) > 0 {
		t.Error("missing:", len(seen))
	}
}
