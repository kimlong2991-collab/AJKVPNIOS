package ajkcore

import (
	"context"
	"net"
	"sync"
	"time"
)

// Every open connection to a server. iOS ties a socket to the network it was opened on. After a change such a socket is dead but says
// so only after a long time, and so does a connect or a TLS handshake that was just running. dropConns ends them all at once.
var netConns = func() *connSet {
	s := &connSet{m: map[net.Conn]struct{}{}}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	return s
}()

type connSet struct {
	mu     sync.Mutex
	m      map[net.Conn]struct{}
	ctx    context.Context
	cancel context.CancelFunc
}

func (s *connSet) dial(addr string, d time.Duration) (net.Conn, error) {
	s.mu.Lock()
	epoch := s.ctx
	s.mu.Unlock()
	dl := net.Dialer{Timeout: d, KeepAlive: 30 * time.Second}
	c, err := dl.DialContext(epoch, "tcp", addr)
	if err != nil {
		if epoch.Err() != nil {
			return nil, ajkErr("the network changed")
		}
		return nil, err
	}
	s.mu.Lock()
	ok := s.ctx == epoch
	if ok {
		s.m[c] = struct{}{}
	}
	s.mu.Unlock()
	if !ok {
		c.Close()
		return nil, ajkErr("the network changed")
	}
	return c, nil
}

func (s *connSet) forget(c net.Conn) {
	s.mu.Lock()
	delete(s.m, c)
	s.mu.Unlock()
}

func (s *connSet) count() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.m) }

func (s *connSet) drop() {
	s.mu.Lock()
	old, cancel := s.m, s.cancel
	s.m = map[net.Conn]struct{}{}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.mu.Unlock()
	cancel()
	for c := range old {
		if t, ok := c.(*net.TCPConn); ok {
			_ = t.SetLinger(0) // nothing to flush into a dead network
		}
		c.Close()
	}
}
