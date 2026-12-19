package ajkcore

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Minimal SOCKS5 client (RFC 1928 + username/password RFC 1929). TCP flows use CONNECT, UDP flows use UDP ASSOCIATE.

type socksBound struct {
	ip     []byte
	domain string
	port   int
}

// socksAddress is ATYP + address bytes: IPv4 / IPv6 literal, else a domain name (the proxy resolves it).
func socksAddress(host string) ([]byte, error) {
	h := stripBrackets(strings.TrimSpace(host))
	if v4 := parseIPv4(h); v4 != nil {
		return append([]byte{1}, v4...), nil
	}
	if strings.Contains(h, ":") {
		ip := net.ParseIP(h)
		if ip == nil {
			return nil, ajkErr("Bad destination host")
		}
		return append([]byte{4}, ip.To16()...), nil
	}
	d := []byte(h)
	if len(d) == 0 || len(d) > 255 {
		return nil, ajkErr("Bad destination host")
	}
	return append([]byte{3, byte(len(d))}, d...), nil
}

// socksAddressLength is the length of the ATYP + address + port block at off, or -1 when malformed.
func socksAddressLength(d []byte, off, end int) int {
	if off >= end {
		return -1
	}
	var n int
	switch d[off] {
	case 1:
		n = 1 + 4
	case 4:
		n = 1 + 16
	case 3:
		if off+1 >= end {
			return -1
		}
		n = 2 + int(d[off+1])
	default:
		return -1
	}
	n += 2
	if off+n <= end {
		return n
	}
	return -1
}

func socksLogin(p *Profile) (*tcpConn, error) {
	s, err := openTCP(p.Address, p.Port, nil, 10)
	if err != nil {
		return nil, err
	}
	user, pass := []byte(p.socksUser()), []byte(p.socksPass())
	creds := len(user) > 0 || len(pass) > 0
	hello := []byte{5, 1, 0}
	if creds {
		hello = []byte{5, 2, 2, 0}
	}
	if err := s.send(hello); err != nil {
		s.close()
		return nil, err
	}
	err = s.withDeadline(15, func() error {
		r, err := s.readFull(2)
		if err != nil {
			return err
		}
		if r[0] != 5 {
			return ajkErr("Not a SOCKS5 server")
		}
		method := int(r[1])
		if method == 0xff {
			if creds {
				return ajkErr("SOCKS5 server refused the login method")
			}
			return ajkErr("SOCKS5 server needs a username and password")
		}
		if method == 2 {
			if !creds {
				return ajkErr("SOCKS5 server needs a username and password")
			}
			b := append([]byte{1, byte(len(user))}, user...)
			b = append(b, byte(len(pass)))
			b = append(b, pass...)
			if err := s.send(b); err != nil {
				return err
			}
			a, err := s.readFull(2)
			if err != nil {
				return err
			}
			if a[1] != 0 {
				return ajkErr("SOCKS5 login failed (wrong username or password)")
			}
		} else if method != 0 {
			return ajkErr("SOCKS5 method " + strconv.Itoa(method) + " is not supported")
		}
		return nil
	})
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func socksRequest(s *tcpConn, cmd byte, host string, port int) (socksBound, error) {
	var r socksBound
	a, err := socksAddress(host)
	if err != nil {
		return r, err
	}
	b := append([]byte{5, cmd, 0}, a...)
	b = append(b, byte(port>>8), byte(port))
	if err := s.send(b); err != nil {
		return r, err
	}
	err = s.withDeadline(15, func() error {
		h, err := s.readFull(4)
		if err != nil {
			return err
		}
		if h[0] != 5 {
			return ajkErr("Not a SOCKS5 server")
		}
		rep := int(h[1])
		switch h[3] {
		case 1:
			r.ip, err = s.readFull(4)
		case 4:
			r.ip, err = s.readFull(16)
		case 3:
			var n []byte
			if n, err = s.readFull(1); err == nil {
				var d []byte
				d, err = s.readFull(int(n[0]))
				r.domain = string(d)
			}
		default:
			return ajkErr("SOCKS5 server sent an unknown address type")
		}
		if err != nil {
			return err
		}
		pt, err := s.readFull(2)
		if err != nil {
			return err
		}
		r.port = u16(pt, 0)
		if rep != 0 {
			return ajkErr(socksReplyText(rep))
		}
		return nil
	})
	return r, err
}

func socksReplyText(rep int) string {
	switch rep {
	case 1:
		return "SOCKS5: general server failure"
	case 2:
		return "SOCKS5: connection not allowed by the proxy"
	case 3:
		return "SOCKS5: network unreachable"
	case 4:
		return "SOCKS5: host unreachable"
	case 5:
		return "SOCKS5: connection refused"
	case 6:
		return "SOCKS5: TTL expired"
	case 7:
		return "SOCKS5: command not supported by the proxy"
	case 8:
		return "SOCKS5: address type not supported"
	}
	return "SOCKS5: error " + strconv.Itoa(rep)
}

// socksTCP is a connected SOCKS5 CONNECT socket.
type socksTCP struct{ s *tcpConn }

func (t *socksTCP) write(b []byte) error  { return t.s.send(b) }
func (t *socksTCP) shutdownOutput() error { t.s.shutdownOutput(); return nil }
func (t *socksTCP) awaitConnected() error { return nil }
func (t *socksTCP) read() ([]byte, error) {
	d, err := t.s.readSome(ajkMaxPayload)
	if isEOF(err) {
		return nil, nil
	}
	return d, err
}
func (t *socksTCP) close() { t.s.close() }

func socksOpenTCP(p *Profile, host string, port int) (tcpTunnel, error) {
	s, err := socksLogin(p)
	if err != nil {
		return nil, err
	}
	if _, err := socksRequest(s, 1, host, port); err != nil {
		s.close()
		return nil, err
	}
	return &socksTCP{s: s}, nil
}

// socksUDP is a UDP ASSOCIATE: control TCP connection + UDP socket to the relay.
type socksUDP struct {
	control   *tcpConn
	u         *net.UDPConn
	header    []byte
	closeOnce sync.Once
}

func socksOpenUDP(p *Profile, host string, port int) (udpTunnel, error) {
	s, err := socksLogin(p)
	if err != nil {
		return nil, err
	}
	b, err := socksRequest(s, 3, "0.0.0.0", 0)
	if err != nil {
		s.close()
		return nil, err
	}
	relay := p.Address
	if len(b.ip) == 4 && !(b.ip[0] == 0 && b.ip[1] == 0 && b.ip[2] == 0 && b.ip[3] == 0) && b.ip[0] != 127 {
		ip := b.ip
		private := ip[0] == 10 || (ip[0] == 172 && ip[1] >= 16 && ip[1] < 32) || (ip[0] == 192 && ip[1] == 168)
		if !private || parseIPv4(p.Address) == nil {
			relay = net.IP(ip).String()
		}
	} else if b.domain != "" {
		relay = b.domain
	}
	if parseIPv4(relay) == nil && !strings.Contains(relay, ":") {
		if ip := resolveHost(relay); ip != "" {
			relay = ip
		}
	}
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(stripBrackets(relay), strconv.Itoa(b.port)))
	if err != nil {
		s.close()
		return nil, ajkErr("SOCKS5 UDP relay unreachable")
	}
	u, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		s.close()
		return nil, ajkErr("SOCKS5 UDP relay unreachable")
	}
	a, err := socksAddress(host)
	if err != nil {
		u.Close()
		s.close()
		return nil, err
	}
	h := append([]byte{0, 0, 0}, a...)
	h = append(h, byte(port>>8), byte(port))
	t := &socksUDP{control: s, u: u, header: h}
	// the association lives as long as the control connection: when the proxy closes it, the relay is gone too
	go func() {
		_, _ = s.readSome(1)
		t.close()
	}()
	return t, nil
}

func (t *socksUDP) send(d []byte) error {
	if len(d) == 0 || len(d) > ajkMaxPayload {
		return nil
	}
	_, err := t.u.Write(append(append([]byte(nil), t.header...), d...))
	return err
}

func (t *socksUDP) recv() ([]byte, error) {
	buf := make([]byte, 65536)
	for {
		n, err := t.u.Read(buf)
		if err != nil {
			return nil, nil
		}
		b := buf[:n]
		if len(b) < 4 || b[2] != 0 {
			continue
		}
		k := socksAddressLength(b, 3, len(b))
		if k < 0 {
			continue
		}
		return append([]byte(nil), b[3+k:]...), nil
	}
}

func (t *socksUDP) close() {
	t.closeOnce.Do(func() {
		_ = t.u.SetDeadline(time.Now())
		t.u.Close()
		t.control.close()
	})
}
