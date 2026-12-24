package ajkcore

import (
	"net"
	"sync/atomic"
	"syscall"
)

// Game / voice datagrams (every UDP port except DNS 53 and QUIC 443).
func isGamePort(port int) bool { return port != 53 && port != 443 }

// gameLive: game / voice flows open right now. While there are any, the pool of ready connections keeps fewer sockets:
// their TLS handshakes every few seconds are bursts on the same radio link the game uses.
var gameLive atomic.Int32

// datagrams of a game older than this are dropped instead of sent after a stall: a backlog of old positions only makes
// the new ones late ("ping" climbs and stays high).
const gameStaleMs = 400

// Seconds of unanswered data after which a dead connection is given up: a game reconnects at once, the rest survives a
// short tunnel / lift / cell change.
const (
	gameDropSec = 8
	connDropSec = 30
)

// rawConnOf finds the socket under a tunnel (nil: none yet, or one shared with other traffic).
func rawConnOf(x any) net.Conn {
	switch t := x.(type) {
	case *chanUDP:
		return rawConnOf(t.ch.s)
	case *v2UDP:
		return rawConnOf(t.v)
	case *xudpConn:
		return rawConnOf(t.v)
	case *directUDP:
		return t.c
	case *v2Conn:
		return rawConnOf(t.st)
	case *upgradeStream:
		return t.c.raw
	case *tcpStream:
		return t.c.raw
	case *wsStream:
		return t.c.raw
	case *grpcStream:
		return t.h2.tcp.raw
	case *v2XhttpStream:
		if t.h2 != nil {
			return t.h2.tcp.raw
		}
		if t.tcp != nil {
			return t.tcp.raw
		}
	}
	return nil
}

// markRealtime gives a game tunnel's socket iOS's low-delay service class: its packets leave before downloads in the
// phone's own queues and use the voice queue on Wi-Fi (WMM), where most ping spikes on a busy Wi-Fi come from.
func markRealtime(tunnel any) {
	if c, ok := tunnel.(*chanUDP); ok {
		if x, ok := c.ch.s.(*xhttpStream); ok {
			x.lowLatency()
			return
		}
	}
	markRealtimeConn(rawConnOf(tunnel))
}

// a game never has much on its way: a small send buffer keeps a stall short, instead of seconds of old packets that go
// out first when the link comes back.
const gameSendBuf = 64 << 10

func markRealtimeConn(c net.Conn) {
	if c == nil {
		return
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetWriteBuffer(gameSendBuf)
	}
	sc, ok := c.(syscall.Conn)
	if !ok {
		return
	}
	if rc, err := sc.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) { setRealtimeClass(fd); setDropTime(fd, gameDropSec) })
	}
}
