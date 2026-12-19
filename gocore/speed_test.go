package ajkcore

import (
	"errors"
	"testing"
	"time"
)

// fake server side: endless data
type fastTunnel struct{ closed chan struct{} }

func (t *fastTunnel) write(b []byte) error   { return nil }
func (t *fastTunnel) shutdownOutput() error  { return nil }
func (t *fastTunnel) awaitConnected() error  { return nil }
func (t *fastTunnel) read() ([]byte, error) {
	select {
	case <-t.closed:
		return nil, errors.New("closed")
	default:
	}
	return make([]byte, 16384), nil
}
func (t *fastTunnel) close() {}

type fastUp struct{ t *fastTunnel }

func (u *fastUp) openTCP(string, int) (tcpTunnel, error)     { return u.t, nil }
func (u *fastUp) openUDP(string, int) (udpTunnel, error)     { return nil, errors.New("no") }
func (u *fastUp) supportsCone() bool                         { return false }
func (u *fastUp) openCone([]byte) (*xudpConn, error)         { return nil, errors.New("no") }

// tcpSeg builds an app -> stack segment (10.233.0.2:40000 -> 1.2.3.4:443).
func tcpSeg(flags int, seq, ack uint32, wnd int, opts []byte) []byte {
	hl := 20 + len(opts)
	b := make([]byte, 20+hl)
	src, dst := u32([]byte{10, 233, 0, 2}, 0), u32([]byte{1, 2, 3, 4}, 0)
	ipHeader(b, len(b), 1, protoTCP, src, dst)
	put16(b, 20, 40000)
	put16(b, 22, 443)
	put32(b, 24, seq)
	put32(b, 28, ack)
	b[32] = byte(hl / 4 << 4)
	b[33] = byte(flags)
	put16(b, 34, wnd)
	copy(b[40:], opts)
	put16(b, 36, transportChecksum(b, protoTCP, src, dst, hl))
	return b
}

// One download through the stack to an app that ACKs every segment 25 ms later (iOS packet path) and
// offers a 4 MB window. Returns MB/s.
func downloadSpeed(t *testing.T, appScales bool) float64 {
	tun := &fastTunnel{closed: make(chan struct{})}
	var st *netStack
	type seg struct{ end uint32; at time.Time }
	acks := make(chan seg, 1<<16)
	var iss uint32
	got := make(chan uint32, 1)
	sink := func(b []byte) {
		if len(b) < 40 || b[9] != protoTCP {
			return
		}
		hl := int(b[32]>>4) * 4
		seq := u32(b, 24)
		fl := b[33]
		if fl&tcpSYN != 0 {
			select { case got <- seq: default: }
			return
		}
		n := len(b) - 20 - hl
		if n > 0 {
			acks <- seg{seq + uint32(n), time.Now()}
		}
	}
	st = newNetStack(sink, &fastUp{tun})
	var opts []byte
	wnd := 65535
	if appScales {
		opts = []byte{2, 4, 5, 180, 1, 3, 3, 7, 0, 0, 0, 0} // MSS 1460, NOP, wscale 7, padding
		wnd = 32768                                         // 32768 << 7 = 4 MB
	} else {
		opts = []byte{2, 4, 5, 180}
	}
	st.input(tcpSeg(tcpSYN, 1000, 0, 65535, opts))
	iss = <-got
	st.input(tcpSeg(tcpACK, 1001, iss+1, wnd, nil))
	start := time.Now()
	var delivered uint32
	deadline := start.Add(2 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case s := <-acks:
			if d := time.Until(s.at.Add(25 * time.Millisecond)); d > 0 {
				time.Sleep(d)
			}
			st.input(tcpSeg(tcpACK, 1001, s.end, wnd, nil))
			delivered = s.end - (iss + 1)
		case <-time.After(100 * time.Millisecond):
		}
	}
	close(tun.closed)
	st.stop()
	return float64(delivered) / time.Since(start).Seconds() / 1e6
}

func TestDownloadSpeedWindowScaling(t *testing.T) {
	old := downloadSpeed(t, false)
	scaled := downloadSpeed(t, true)
	t.Logf("app without window scaling: %.1f MB/s | with window scaling: %.1f MB/s", old, scaled)
	if scaled < 3*old {
		t.Fatalf("window scaling should be much faster: %.1f vs %.1f MB/s", scaled, old)
	}
}
