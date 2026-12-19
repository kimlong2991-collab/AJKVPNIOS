package ajkcore

import (
	"strconv"
	"strings"
	"sync"
	"time"
)

// grpcStream is the V2RAY / AJK gRPC ("gun") transport: one bidirectional HTTP/2 stream, every message is a protobuf
// Hunk { bytes data = 1 }. h2 over TLS (ALPN) or h2c (cleartext).
type grpcStream struct {
	h2     *h2Conn
	inbox  *h2Inbox
	wmu    sync.Mutex
	cmu    sync.Mutex
	closed bool
	gbuf   []byte // partial gRPC message, touched by the read loop only
}

const (
	grpcSID        = 1
	grpcMaxMessage = 4 << 20
)

func openGrpc(p *Profile) (*grpcStream, error) {
	if h2 := takeH2(p); h2 != nil {
		if g, err := openGrpcOn(p, h2); err == nil {
			return g, nil
		} // closed in this moment: a new one
	}
	h2, err := dialH2(p)
	if err != nil {
		return nil, err
	}
	return openGrpcOn(p, h2)
}

func openGrpcOn(p *Profile, h2 *h2Conn) (*grpcStream, error) {
	service := strings.TrimSpace(p.Path)
	if service == "" || service == "/" {
		service = "//Tun" // empty serviceName: Xray dials "/" + "" + "/Tun"
	} else {
		if !strings.HasPrefix(service, "/") {
			service = "/" + service
		}
		service = strings.TrimRight(service, "/")
		low := strings.ToLower(service)
		if !strings.HasSuffix(low, "/tun") && !strings.HasSuffix(low, "/tunmulti") {
			service += "/Tun"
		}
	}
	scheme := "http"
	if p.isTLS() {
		scheme = "https"
	}
	authority := p.hostHeader()
	if (p.isTLS() && p.Port != 443) || (!p.isTLS() && p.Port != 80) {
		authority += ":" + strconv.Itoa(p.Port)
	}
	g := &grpcStream{h2: h2}
	g.inbox = newH2Inbox(30*time.Second, func(n int) { h2.credit(grpcSID, n) })
	h2.openStream(grpcSID)
	if err := h2.bind(g.gotData, g.gotHeaders, func(sid int, _ uint32) {
		if sid == grpcSID {
			go h2.fail(ajkErr("grpc rst_stream"))
		}
	}, nil, func(e error) { g.inbox.finish(e) }); err != nil {
		return nil, err
	}
	var hd []byte
	hd = append(hd, hpackLit(":method", "POST")...)
	hd = append(hd, hpackLit(":scheme", scheme)...)
	hd = append(hd, hpackLit(":path", service)...)
	hd = append(hd, hpackLit(":authority", authority)...)
	hd = append(hd, hpackLit("content-type", "application/grpc")...)
	hd = append(hd, hpackLit("te", "trailers")...)
	hd = append(hd, hpackLit("user-agent", "grpc-java-ajk/1.0")...)
	hd = append(hd, hpackLit("grpc-accept-encoding", "identity")...)
	if err := h2.sendHeaders(grpcSID, hd, false); err != nil {
		h2.close()
		return nil, err
	}
	return g, nil
}

func (g *grpcStream) gotHeaders(sid, status int, end bool) {
	if sid != grpcSID {
		return
	}
	if status > 0 && status != 200 {
		go g.h2.fail(ajkErr("grpc refused: HTTP " + strconv.Itoa(status) + " (check serviceName / host)"))
		return
	}
	if end {
		g.h2.closeStream(sid)
		g.inbox.finish(nil)
	}
}

func (g *grpcStream) gotData(sid int, payload []byte, flowLen int, end bool) {
	if sid != grpcSID {
		g.h2.credit(0, flowLen)
		return
	}
	var outs [][]byte
	if len(payload) > 0 {
		g.gbuf = append(g.gbuf, payload...)
		pos := 0
		for len(g.gbuf)-pos >= 5 {
			comp := g.gbuf[pos]
			mlen := int(u32(g.gbuf, pos+1))
			if mlen > grpcMaxMessage {
				go g.h2.fail(ajkErr("grpc message too large"))
				return
			}
			if len(g.gbuf)-pos-5 < mlen {
				break
			}
			if comp != 0 {
				go g.h2.fail(ajkErr("grpc compressed messages are not supported"))
				return
			}
			if mlen > 0 {
				outs = unwrapHunk(g.gbuf, pos+5, pos+5+mlen, outs)
			}
			pos += 5 + mlen
		}
		if pos > 0 {
			g.gbuf = append([]byte(nil), g.gbuf[pos:]...)
		}
	}
	if len(outs) == 0 {
		g.h2.credit(sid, flowLen) // nothing to wait for the app to read
	} else {
		for i, o := range outs {
			c := 0
			if i == len(outs)-1 {
				c = flowLen
			}
			g.inbox.push(o, c)
		}
	}
	if end {
		g.h2.closeStream(sid)
		g.inbox.finish(nil)
	}
}

// unwrapHunk: protobuf Hunk {bytes data = 1} or MultiHunk {repeated bytes data = 1}: every field-1 payload is data.
func unwrapHunk(b []byte, start, end int, out [][]byte) [][]byte {
	p := start
	for p < end {
		tag := int(b[p])
		p++
		switch wt := tag & 7; wt {
		case 2:
			ln, shift := 0, 0
			for {
				if p >= end {
					return out
				}
				c := int(b[p])
				p++
				ln |= (c & 0x7f) << shift
				shift += 7
				if c&0x80 == 0 || shift >= 35 {
					break
				}
			}
			if ln < 0 || p+ln > end {
				return out
			}
			if tag>>3 == 1 && ln > 0 {
				out = append(out, append([]byte(nil), b[p:p+ln]...))
			}
			p += ln
		case 0:
			for {
				if p >= end {
					return out
				}
				c := b[p]
				p++
				if c&0x80 == 0 {
					break
				}
			}
		case 5:
			p += 4
		case 1:
			p += 8
		default:
			return out
		}
	}
	return out
}

func (g *grpcStream) readFull(n int) ([]byte, error) { return g.inbox.readFull(n) }
func (g *grpcStream) readSome() ([]byte, error)      { return g.inbox.readSome() }

func (g *grpcStream) write(b []byte) error {
	g.cmu.Lock()
	cl := g.closed
	g.cmu.Unlock()
	if cl {
		return ajkErr("stream closed")
	}
	if len(b) == 0 {
		return nil
	}
	// Xray / v2ray "gun": gRPC message = 0 | len(4) | Hunk { 0x0a, varint(len), data }
	var vi []byte
	for v := len(b); ; v >>= 7 {
		if v < 0x80 {
			vi = append(vi, byte(v))
			break
		}
		vi = append(vi, byte(v&0x7f|0x80))
	}
	plen := 1 + len(vi) + len(b)
	msg := make([]byte, 0, 5+plen)
	msg = append(msg, 0)
	msg = append(msg, be32(plen)...)
	msg = append(msg, 0x0a)
	msg = append(msg, vi...)
	msg = append(msg, b...)
	g.wmu.Lock()
	defer g.wmu.Unlock()
	return g.h2.sendData(grpcSID, msg, false, nil)
}

func (g *grpcStream) close() {
	g.cmu.Lock()
	was := g.closed
	g.closed = true
	g.cmu.Unlock()
	if was {
		return
	}
	g.inbox.finish(nil)
	go func() {
		g.h2.sendEnd(grpcSID)
		g.h2.close()
	}()
}
