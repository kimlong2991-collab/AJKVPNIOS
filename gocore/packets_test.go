package ajkcore

import (
	"bytes"
	"encoding/binary"
	mrand "math/rand"
	"testing"
	"time"
)

// slowSum is the internet checksum the simple way.
func slowSum(b []byte) uint32 {
	s := uint32(0)
	for i := 0; i < len(b); i += 2 {
		s += uint32(b[i]) << 8
		if i+1 < len(b) {
			s += uint32(b[i+1])
		}
		s = s>>16 + s&0xffff
	}
	return s
}

func TestChecksum(t *testing.T) {
	b := make([]byte, 1500)
	for i := 0; i < 3000; i++ {
		mrand.Read(b)
		if i%7 == 0 {
			for j := range b {
				b[j] = 0xff
			}
		}
		n := mrand.Intn(len(b))
		acc := uint32(mrand.Intn(1 << 20))
		if got, want := csumFold(csumAdd(acc, b[:n])), csumFold(slowSum(b[:n])+acc); got != want && !(got|want == 0xffff && got&want == 0) {
			t.Fatalf("%d bytes: %x, want %x", n, got, want)
		}
	}
}

// Ping, IPv6 and strays: answered at once, so no app waits for a timeout.
func TestEnginePackets(t *testing.T) {
	out := make(chan []byte, 16)
	st := newNetStack(func(b []byte) { out <- b }, &echoUp{})
	defer st.stop()
	get := func(what string) []byte {
		t.Helper()
		select {
		case b := <-out:
			return b
		case <-time.After(time.Second):
			t.Fatal("no answer to", what)
			return nil
		}
	}
	const me, far = 0x0AE90002, 0x01020304
	p := make([]byte, 20+8+56)
	copy(p[20:], []byte{8, 0, 0, 0, 1, 2, 3, 4})
	mrand.Read(p[28:])
	ipHeader(p, len(p), 1, protoICMP, me, far)
	put16(p, 22, csumFold(slowSum(p[20:])))
	st.input(p)
	r := get("ping")
	if r[9] != protoICMP || r[20] != 0 || !bytes.Equal(r[24:], p[24:]) || csumFold(slowSum(r[20:])) != 0 || csumFold(slowSum(r[:20])) != 0 || u32(r, 12) != far || u32(r, 16) != me {
		t.Errorf("% x", r)
	}

	v6 := make([]byte, 40+20)
	v6[0], v6[6], v6[7] = 0x60, protoTCP, 64
	put16(v6, 4, 20)
	v6[8], v6[23], v6[24], v6[39] = 0xfd, 2, 0x20, 9
	st.input(v6)
	r = get("IPv6")
	if r[0]>>4 != 6 || r[6] != 58 || r[40] != 1 || !bytes.Equal(r[8:24], v6[24:40]) || !bytes.Equal(r[24:40], v6[8:24]) || !bytes.Equal(r[48:], v6) {
		t.Errorf("% x", r)
	}
	pseudo := append(append([]byte(nil), r[8:40]...), 0, 0, 0, byte(len(r)-40), 0, 0, 0, 58)
	if csumFold(slowSum(append(pseudo, r[40:]...))) != 0 {
		t.Error("ICMPv6 checksum")
	}
	v6[24] = 0xff // multicast: never answered
	st.input(v6)

	st.input(tcpPkt(tcpACK, 5000, 777, []byte("late"), nil)) // of a connection that is long gone
	r = get("a stray segment")
	if r[33]&tcpRST == 0 || u32(r, 24) != 777 {
		t.Errorf("% x", r)
	}
	// junk of every kind must not hurt
	for i := 0; i < 20000; i++ {
		b := make([]byte, mrand.Intn(120))
		mrand.Read(b)
		if len(b) > 24 {
			b[0] = []byte{0x45, 0x46, 0x60}[i%3]
			binary.BigEndian.PutUint16(b[2:], uint16(len(b)-i%2))
			b[9] = []byte{1, 6, 17}[i%3]
			if i%5 > 0 {
				b[6], b[7] = 0, 0
			}
			if b[9] == 17 && i%2 == 0 {
				continue
			}
			b[16] = 224 // no connections to anywhere
		}
		st.input(b)
		for len(out) > 0 {
			<-out
		}
	}
}
