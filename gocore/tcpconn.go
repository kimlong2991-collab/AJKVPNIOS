package ajkcore

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// stream is the byte stream under the AJK channel (WebSocket, XHTTP, AJKDNS, gRPC, VDNS).
type stream interface {
	readFull(n int) ([]byte, error)
	write(b []byte) error
	close()
}

// chunkStream also hands out "whatever has arrived" (V2Conn needs this for plain VLESS).
type chunkStream interface {
	stream
	readSome() ([]byte, error)
}

type tlsSpec struct {
	sni      string
	insecure bool
	alpn     []string
}

// tcpConn is a buffered TCP (optionally TLS) connection on a BSD socket.
// Sockets of the network extension itself never go into its own tunnel, so no binding is needed.
type tcpConn struct {
	c      net.Conn
	raw    net.Conn
	r      *bufio.Reader
	closed atomic.Bool
	alpn   string
}

const tcpReadBuf = 16 * 1024

// curves without the post-quantum hybrid: iOS 26 style 1.8 KB ClientHellos (two TCP packets) are dropped by carrier
// filters that read the SNI from the first packet only (zero-rated "free host" plans, DPI). Without X25519MLKEM768
// the TLS 1.3 ClientHello fits one packet again, on every iOS version, so no TLS 1.2 fallback is needed.
var smallHelloCurves = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}

func openTCP(host string, port int, spec *tlsSpec, timeoutSec int) (*tcpConn, error) {
	if port <= 0 || port > 65535 {
		return nil, ajkErr("bad port")
	}
	h := stripBrackets(host)
	// resolve ourselves: the carrier DNS on mobile data may answer "no data" for the server name
	sniHost := ""
	if parseIPv4(h) == nil && !strings.Contains(h, ":") {
		if ip := resolveHost(h); ip != "" {
			sniHost = h
			h = ip
		}
	}
	to := timeoutSec
	if to < 5 {
		to = 5
	}
	raw, err := netConns.dial(net.JoinHostPort(h, strconv.Itoa(port)), time.Duration(to)*time.Second)
	if err != nil {
		if sniHost != "" {
			recheckHost(sniHost) // maybe the server moved
		}
		return nil, ajkErr(describeNetErr(err))
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		if rc, err := tc.SyscallConn(); err == nil {
			_ = rc.Control(func(fd uintptr) { setDropTime(fd, connDropSec) })
		}
	}
	t := &tcpConn{c: raw, raw: raw}
	if spec != nil {
		sni := spec.sni
		if sni == "" {
			sni = sniHost
		}
		cfg := &tls.Config{
			InsecureSkipVerify: spec.insecure,
			NextProtos:         spec.alpn,
			CurvePreferences:   smallHelloCurves,
			MinVersion:         tls.VersionTLS12,
			ClientSessionCache: tlsSessions(h, port, sni, spec),
		}
		if sni != "" {
			cfg.ServerName = sni // an IP literal is verified against the certificate's IP SANs and never sent as SNI
		} else {
			cfg.ServerName = h
		}
		tc := tls.Client(raw, cfg)
		_ = raw.SetDeadline(time.Now().Add(time.Duration(to) * time.Second))
		if err := tc.Handshake(); err != nil {
			raw.Close()
			netConns.forget(raw)
			return nil, ajkErr(describeTLSErr(err))
		}
		_ = raw.SetDeadline(time.Time{})
		t.c = tc
		t.alpn = tc.ConnectionState().NegotiatedProtocol
	}
	t.r = bufio.NewReaderSize(t.c, tcpReadBuf)
	return t, nil
}

// TLS sessions per server: a resumed handshake needs no certificate (3-5 KB less on every connection, and one round trip
// less with TLS 1.2). Kept apart by address, name, ALPN and "insecure", so a session is only used where it was made.
var tlsSess = struct {
	mu sync.Mutex
	m  map[string]tls.ClientSessionCache
}{m: map[string]tls.ClientSessionCache{}}

func tlsSessions(host string, port int, sni string, spec *tlsSpec) tls.ClientSessionCache {
	k := host + "|" + strconv.Itoa(port) + "|" + sni + "|" + strings.Join(spec.alpn, ",") + "|" + strconv.FormatBool(spec.insecure)
	tlsSess.mu.Lock()
	defer tlsSess.mu.Unlock()
	c := tlsSess.m[k]
	if c == nil {
		if len(tlsSess.m) >= 8 {
			tlsSess.m = map[string]tls.ClientSessionCache{}
		}
		c = tls.NewLRUClientSessionCache(4)
		tlsSess.m[k] = c
	}
	return c
}

// peerClosed: has the server closed this idle connection already? Looks at the socket without taking anything from it.
func (t *tcpConn) peerClosed() bool {
	if t.closed.Load() {
		return true
	}
	sc, ok := t.raw.(syscall.Conn)
	if !ok {
		return false
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return true
	}
	gone := false
	if rc.Read(func(fd uintptr) bool {
		var b [1]byte
		n, _, err := syscall.Recvfrom(int(fd), b[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
		if err == nil {
			gone = n == 0
		} else {
			gone = err != syscall.EAGAIN && err != syscall.EINTR
		}
		return true
	}) != nil {
		return true
	}
	return gone
}

func describeNetErr(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "Server timed out"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "Cannot resolve server address"
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "Server refused the connection (check address and port)"
	case errors.Is(err, syscall.ETIMEDOUT):
		return "Server timed out"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "Network unreachable"
	case errors.Is(err, syscall.ECONNRESET):
		return "Connection reset by the network"
	case errors.Is(err, io.EOF):
		return errEOF.Error()
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return "Network error (" + strconv.Itoa(int(errno)) + ")"
	}
	return "Network error (" + err.Error() + ")"
}

func describeTLSErr(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "Server timed out (TLS handshake)"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) {
		return "TLS error (connection closed during handshake: check SNI / port)"
	}
	return "TLS error (" + err.Error() + ")"
}

// readErr maps a read error: a closed connection is errEOF.
func (t *tcpConn) readErr(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || t.closed.Load() {
		return errEOF
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return ajkErr("Server did not answer in time")
	}
	return ajkErr(describeNetErr(err))
}

func (t *tcpConn) buffered() int { return t.r.Buffered() }

func (t *tcpConn) readFull(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(t.r, b); err != nil {
		return nil, t.readErr(err)
	}
	return b, nil
}

// readSome returns up to max bytes (at least one).
func (t *tcpConn) readSome(max int) ([]byte, error) {
	if t.r.Buffered() == 0 {
		if _, err := t.r.Peek(1); err != nil {
			return nil, t.readErr(err)
		}
	}
	n := t.r.Buffered()
	if n > max {
		n = max
	}
	b := make([]byte, n)
	_, _ = io.ReadFull(t.r, b) // all buffered: cannot fail
	return b, nil
}

func (t *tcpConn) readByte() (byte, error) {
	b, err := t.r.ReadByte()
	if err != nil {
		return 0, t.readErr(err)
	}
	return b, nil
}

// readHead reads an HTTP head including the blank line.
func (t *tcpConn) readHead() (string, error) {
	out := make([]byte, 0, 256)
	state := 0
	for {
		b, err := t.readByte()
		if err != nil {
			return "", err
		}
		out = append(out, b)
		if len(out) > 16384 {
			return "", ajkErr("HTTP header too large")
		}
		if b == 13 && (state == 0 || state == 2) {
			state++
		} else if b == 10 && (state == 1 || state == 3) {
			state++
			if state == 4 {
				return latin1String(out), nil
			}
		} else if b == 13 {
			state = 1
		} else {
			state = 0
		}
	}
}

func (t *tcpConn) readLine() (string, error) {
	out := make([]byte, 0, 32)
	for {
		b, err := t.readByte()
		if err != nil {
			return "", err
		}
		if b == 10 {
			return latin1String(out), nil
		}
		if b != 13 {
			out = append(out, b)
		}
		if len(out) > 4096 {
			return "", ajkErr("line too long")
		}
	}
}

func (t *tcpConn) send(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	if _, err := t.c.Write(b); err != nil {
		if t.closed.Load() {
			return ajkErr("stream closed")
		}
		return ajkErr(describeNetErr(err))
	}
	return nil
}

// withDeadline fails reads that take longer than sec (replacement of setSoTimeout).
func (t *tcpConn) withDeadline(sec float64, body func() error) error {
	_ = t.c.SetReadDeadline(time.Now().Add(durSec(sec)))
	err := body()
	_ = t.c.SetReadDeadline(time.Time{})
	return err
}

func (t *tcpConn) shutdownOutput() {
	if tc, ok := t.c.(*tls.Conn); ok {
		_ = tc.CloseWrite()
		return
	}
	if tc, ok := t.raw.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

func (t *tcpConn) close() {
	if t.closed.Swap(true) {
		return
	}
	netConns.forget(t.raw)
	_ = t.c.Close()
	if t.raw != t.c {
		_ = t.raw.Close()
	}
}

// ---------------------------------------------------------------------- HTTP helpers

func headFirstLine(head string) string {
	if i := strings.Index(head, "\r\n"); i >= 0 {
		return head[:i]
	}
	return head
}

func httpStatusIs(head, code string) bool { return strings.Contains(headFirstLine(head), " "+code) }

func httpHeader(head, name string) (string, bool) {
	for _, line := range strings.Split(head, "\r\n") {
		if c := strings.IndexByte(line, ':'); c > 0 && strings.EqualFold(strings.TrimSpace(line[:c]), name) {
			return strings.TrimSpace(line[c+1:]), true
		}
	}
	return "", false
}

func httpContentLength(head string) int {
	if v, ok := httpHeader(head, "content-length"); ok {
		n, _ := strconv.Atoi(v)
		return n
	}
	return 0
}

func httpSkipBody(c *tcpConn, head string) error {
	if httpStatusIs(head, "204") || httpStatusIs(head, "304") || httpStatusIs(head, "100") {
		return nil
	}
	if te, ok := httpHeader(head, "transfer-encoding"); ok && strings.Contains(strings.ToLower(te), "chunked") {
		for {
			line, err := c.readLine()
			if err != nil {
				return err
			}
			if semi := strings.IndexByte(line, ';'); semi >= 0 {
				line = line[:semi]
			}
			size, err := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
			if err != nil {
				return ajkErr("bad chunk size from proxy")
			}
			if size == 0 {
				for {
					l, err := c.readLine()
					if err != nil {
						return err
					}
					if l == "" {
						return nil
					}
				}
			}
			if _, err := c.readFull(int(size) + 2); err != nil {
				return err
			}
		}
	}
	n := httpContentLength(head)
	for n > 0 {
		k := n
		if k > 4096 {
			k = 4096
		}
		r, err := c.readSome(k)
		if err != nil {
			return err
		}
		n -= len(r)
	}
	return nil
}

// ---------------------------------------------------------------------- dialing

// dialLink is the raw connection of a profile; head is set when the WebSocket handshake went out inside the payload.
type dialLink struct {
	conn *tcpConn
	head string
	key  string
}

func transportConnect(p *Profile) (*tcpConn, error) {
	l, err := transportDial(p, "")
	if err != nil {
		return nil, err
	}
	return l.conn, nil
}

// transportConnectH2 is a TLS connection that must negotiate HTTP/2 (gRPC, XHTTP); never through the HTTP proxy.
func transportConnectH2(p *Profile) (*tcpConn, error) {
	c, err := openTCP(p.Address, p.Port, &tlsSpec{sni: p.serverName(), insecure: p.Insecure, alpn: []string{"h2"}}, 10)
	if err != nil {
		return nil, err
	}
	if c.alpn != "h2" {
		c.close()
		a := c.alpn
		if a == "" {
			a = "none"
		}
		return nil, ajkErr("server did not negotiate h2 (ALPN=" + a + "): gRPC / XHTTP need HTTP/2")
	}
	return c, nil
}

func transportDial(p *Profile, wsKey string) (*dialLink, error) {
	if !p.hasProxy() {
		var spec *tlsSpec
		if p.isTLS() {
			spec = &tlsSpec{sni: p.serverName(), insecure: p.Insecure}
		}
		c, err := openTCP(p.Address, p.Port, spec, 10)
		if err != nil {
			return nil, err
		}
		return &dialLink{conn: c}, nil
	}
	pp := p.proxyPort()
	if pp < 1 || pp > 65535 {
		return nil, ajkErr("Proxy port must be 1-65535")
	}
	raw, err := openTCP(p.proxyHost(), pp, nil, 10)
	if err != nil {
		return nil, err
	}
	link, err := proxyHandshake(p, raw, wsKey)
	if err != nil {
		raw.close()
		return nil, err
	}
	return link, nil
}

func proxyHandshake(p *Profile, raw *tcpConn, wsKey string) (*dialLink, error) {
	if !injectorActive(p) {
		target := p.Address
		if strings.Contains(target, ":") {
			target = "[" + target + "]"
		}
		target += ":" + strconv.Itoa(p.Port)
		req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\nProxy-Connection: keep-alive\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
		if err := raw.send(latin1Bytes(req)); err != nil {
			return nil, err
		}
		var h string
		err := raw.withDeadline(15, func() (e error) { h, e = raw.readHead(); return })
		if err != nil {
			return nil, err
		}
		first := headFirstLine(h)
		w := strings.SplitN(first, " ", 3)
		if len(w) < 2 || !strings.HasPrefix(w[1], "2") {
			return nil, ajkErr("proxy refused CONNECT: " + first)
		}
		return &dialLink{conn: raw}, nil
	}
	plan := injectorBuild(p, wsKey, wsKey != "" && !p.isTLS())
	for i, part := range plan.parts {
		if err := raw.send(part); err != nil {
			return nil, err
		}
		if i < len(plan.parts)-1 {
			time.Sleep(150 * time.Millisecond)
		}
	}
	front := plan.requests
	if plan.handshake {
		front--
	}
	last := ""
	err := raw.withDeadline(15, func() error {
		for i := 0; i < front; i++ {
			h, err := raw.readHead()
			if err != nil {
				return err
			}
			if httpStatusIs(h, "101") { // proxy switched to a plain tunnel already
				if plan.handshake {
					last = h
				}
				break
			}
			if err := httpSkipBody(raw, h); err != nil {
				return err
			}
		}
		if plan.handshake && last == "" {
			h, err := raw.readHead()
			if err != nil {
				return err
			}
			last = h
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &dialLink{conn: raw, head: last, key: plan.wsKey}, nil
}

// dialContextTimeout is a plain dial helper (DoH, clock) with an overall timeout.
func dialContextTimeout(network, addr string, d time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	var dl net.Dialer
	return dl.DialContext(ctx, network, addr)
}

// syncOnce runs f at most once (small helper for "first answer wins" code).
type syncOnce struct {
	mu   sync.Mutex
	done bool
}

func (o *syncOnce) claim() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.done {
		return false
	}
	o.done = true
	return true
}
