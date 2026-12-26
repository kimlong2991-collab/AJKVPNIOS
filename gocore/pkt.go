package ajkcore

import (
	"encoding/binary"
	"math/bits"
)

// IPv4 / TCP / UDP byte helpers.
const (
	protoICMP = 1
	protoTCP = 6
	protoUDP = 17
	tcpFIN   = 0x01
	tcpSYN   = 0x02
	tcpRST   = 0x04
	tcpPSH   = 0x08
	tcpACK   = 0x10
)

// csumAdd adds b (as 16-bit words) to acc, eight bytes at a time: every byte of a download goes through here.
func csumAdd(acc uint32, b []byte) uint32 {
	s, c := uint64(acc), uint64(0)
	for ; len(b) >= 32; b = b[32:] {
		s, c = bits.Add64(s, binary.BigEndian.Uint64(b), c)
		s, c = bits.Add64(s, binary.BigEndian.Uint64(b[8:]), c)
		s, c = bits.Add64(s, binary.BigEndian.Uint64(b[16:]), c)
		s, c = bits.Add64(s, binary.BigEndian.Uint64(b[24:]), c)
	}
	for ; len(b) >= 8; b = b[8:] {
		s, c = bits.Add64(s, binary.BigEndian.Uint64(b), c)
	}
	var t [8]byte
	copy(t[:], b)
	s, c = bits.Add64(s, binary.BigEndian.Uint64(t[:]), c)
	s, c = bits.Add64(s, 0, c)
	s = s>>32 + s&0xffffffff
	s = s>>32 + s&0xffffffff
	s = s>>16 + s&0xffff
	return uint32(s)
}

func csumFold(acc uint32) int {
	for acc>>16 != 0 {
		acc = acc&0xffff + acc>>16
	}
	return int(^acc & 0xffff)
}

// ipHeader writes a 20 byte IPv4 header (DF set, TTL 64) and its checksum at offset 0.
func ipHeader(b []byte, totalLen, id, proto int, src, dst uint32) {
	ipHeaderFrag(b, totalLen, id, 0x4000, proto, src, dst)
}

func ipHeaderFrag(b []byte, totalLen, id, frag, proto int, src, dst uint32) {
	b[0], b[1] = 0x45, 0
	put16(b, 2, totalLen)
	put16(b, 4, id)
	put16(b, 6, frag)
	b[8], b[9] = 64, byte(proto)
	b[10], b[11] = 0, 0
	put32(b, 12, src)
	put32(b, 16, dst)
	put16(b, 10, csumFold(csumAdd(0, b[:20])))
}

// transportChecksum is the TCP / UDP checksum with the IPv4 pseudo header. The segment starts at offset 20.
func transportChecksum(b []byte, proto int, src, dst uint32, segLen int) int {
	acc := src>>16 + src&0xffff + dst>>16 + dst&0xffff + uint32(proto) + uint32(segLen)
	acc = csumAdd(acc, b[20:20+segLen])
	return csumFold(acc)
}
