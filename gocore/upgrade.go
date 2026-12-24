package ajkcore

import (
	"strings"
	"sync/atomic"
)

// upgradeStream is the HTTPUpgrade transport (AJK and V2RAY): an HTTP/1.1 upgrade, then the raw TCP / TLS connection
// without any extra framing. Same bytes as Android's HttpUpgradeStream.java.
type upgradeStream struct {
	c      *tcpConn
	closed atomic.Bool
}

func openUpgrade(p *Profile) (*upgradeStream, error) {
	t, err := transportConnect(p)
	if err != nil {
		return nil, err
	}
	path := p.Path
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	req := "GET " + path + " HTTP/1.1\r\nHost: " + p.hostHeader() + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
	if err := t.send(latin1Bytes(req)); err != nil {
		t.close()
		return nil, err
	}
	var head string
	if err := t.withDeadline(15, func() (e error) { head, e = t.readHead(); return }); err != nil {
		t.close()
		return nil, err
	}
	if !httpStatusIs(head, "101") {
		t.close()
		return nil, ajkErr("httpupgrade refused: " + headFirstLine(head))
	}
	return &upgradeStream{c: t}, nil
}

func (u *upgradeStream) readFull(n int) ([]byte, error) { return u.c.readFull(n) }
func (u *upgradeStream) readSome() ([]byte, error)      { return u.c.readSome(16384) }
func (u *upgradeStream) write(b []byte) error {
	if u.closed.Load() {
		return ajkErr("stream closed")
	}
	return u.c.send(b) // one Write per call: net.Conn / tls.Conn keep concurrent writes apart
}
func (u *upgradeStream) close() {
	if !u.closed.Swap(true) {
		go u.c.close() // TLS says goodbye first: on a dead path that may wait
	}
}

// tcpStream: V2RAY over plain TCP / TLS.
type tcpStream struct{ upgradeStream }

func openTCPStream(p *Profile) (*tcpStream, error) {
	t, err := transportConnect(p)
	if err != nil {
		return nil, err
	}
	return &tcpStream{upgradeStream{c: t}}, nil
}
