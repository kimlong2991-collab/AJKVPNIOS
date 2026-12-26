package ajkcore

import (
	"errors"
	"strconv"
	"sync"
)

// ---- fake upstream: TCP echoes, UDP answers "re:" + datagram
type echoTCP struct {
	mu   sync.Mutex
	q    [][]byte
	eof  bool
	wake chan struct{}
}

func (t *echoTCP) write(b []byte) error {
	t.mu.Lock()
	t.q = append(t.q, b)
	t.mu.Unlock()
	select {
	case t.wake <- struct{}{}:
	default:
	}
	return nil
}
func (t *echoTCP) shutdownOutput() error {
	t.mu.Lock()
	t.eof = true
	t.mu.Unlock()
	t.write(nil)
	return nil
}
func (t *echoTCP) awaitConnected() error { return nil }
func (t *echoTCP) read() ([]byte, error) {
	for {
		t.mu.Lock()
		for len(t.q) > 0 {
			d := t.q[0]
			t.q = t.q[1:]
			if len(d) > 0 {
				t.mu.Unlock()
				return d, nil
			}
		}
		if t.eof {
			t.mu.Unlock()
			return nil, nil
		}
		t.mu.Unlock()
		<-t.wake
	}
}
func (t *echoTCP) close() {}

type echoUDP struct{ in chan []byte }

func (u *echoUDP) send(d []byte) error { u.in <- append([]byte("re:"), d...); return nil }
func (u *echoUDP) recv() ([]byte, error) {
	d, ok := <-u.in
	if !ok {
		return nil, nil
	}
	return d, nil
}
func (u *echoUDP) close() {}

type echoUp struct {
	mu   sync.Mutex
	tcp  []string
	udps int
}

func (u *echoUp) openTCP(h string, p int) (tcpTunnel, error) {
	u.mu.Lock()
	u.tcp = append(u.tcp, h+":"+strconv.Itoa(p))
	u.mu.Unlock()
	if p == 9 {
		return nil, errors.New("refused")
	}
	return &echoTCP{wake: make(chan struct{}, 1)}, nil
}
func (u *echoUp) openUDP(string, int) (udpTunnel, error) {
	u.mu.Lock()
	u.udps++
	u.mu.Unlock()
	return &echoUDP{in: make(chan []byte, 16)}, nil
}
func (u *echoUp) supportsCone() bool                 { return false }
func (u *echoUp) openCone([]byte) (*xudpConn, error) { return nil, errors.New("no") }
