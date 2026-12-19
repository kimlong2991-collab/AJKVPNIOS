package ajkcore

// IPv4 / TCP / UDP byte helpers.
const (
	protoTCP = 6
	protoUDP = 17
	tcpFIN   = 0x01
	tcpSYN   = 0x02
	tcpRST   = 0x04
	tcpPSH   = 0x08
	tcpACK   = 0x10
)

func csumAdd(acc uint32, b []byte) uint32 {
	n := len(b)
	i := 0
	for ; i+1 < n; i += 2 {
		acc += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if i < n {
		acc += uint32(b[i]) << 8
	}
	return acc
}

func csumFold(acc uint32) int {
	for acc>>16 != 0 {
		acc = acc&0xffff + acc>>16
	}
	return int(^acc & 0xffff)
}

// ipHeader writes a 20 byte IPv4 header (DF set, TTL 64) and its checksum at offset 0.
func ipHeader(b []byte, totalLen, id, proto int, src, dst uint32) {
	b[0], b[1] = 0x45, 0
	put16(b, 2, totalLen)
	put16(b, 4, id)
	put16(b, 6, 0x4000)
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
