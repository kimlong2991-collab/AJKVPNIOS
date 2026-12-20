package ajkcore

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Hotspot sharing (Settings > "Share VPN over Hotspot"), like V2Box's LAN proxy sharing.
//
// iOS gives a VPN app no control over Personal Hotspot traffic: depending on the iOS version and "Include All
// Networks" the guests' packets skip the tunnel, enter it, or are dropped, and an app cannot change that. A proxy
// on the iPhone always works: the guest (iPad, PC, another phone) sets HTTP proxy 172.20.10.1 port 1082 (or the
// automatic proxy URL http://172.20.10.1:1082/proxy.pac) and its apps go through this VPN.
//
// One port speaks HTTP proxy (CONNECT for HTTPS, plain GET/POST for HTTP), SOCKS5 (no login, TCP) and serves
// /proxy.pac. Only devices on the local network (hotspot / Wi-Fi: private addresses) are accepted.

const SharePort = 1082

type shareServer struct {
	up     upstream
	count  func(up, down int)
	ln     *net.TCPListener
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

func startShare(up upstream, count func(up, down int)) (*shareServer, error) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{Port: SharePort})
	if err != nil {
		return nil, err
	}
	s := &shareServer{up: up, count: count, ln: ln, conns: map[net.Conn]struct{}{}}
	go s.acceptLoop()
	return s, nil
}

func (s *shareServer) stop() {
	s.mu.Lock()
	s.closed = true
	cs := s.conns
	s.conns = map[net.Conn]struct{}{}
	s.mu.Unlock()
	s.ln.Close()
	for c := range cs {
		c.Close()
	}
}

// privateIP: hotspot (172.20.10.x), home Wi-Fi, USB / Bluetooth tethering.
func privateIP(ip net.IP) bool {
	v := ip.To4()
	if v == nil {
		return false
	}
	switch {
	case v[0] == 10, v[0] == 127, v[0] == 172 && v[1]&0xF0 == 16, v[0] == 192 && v[1] == 168, v[0] == 169 && v[1] == 254:
		return true
	}
	return false
}

func (s *shareServer) acceptLoop() {
	for {
		c, err := s.ln.AcceptTCP()
		if err != nil {
			s.mu.Lock()
			done := s.closed
			s.mu.Unlock()
			if done {
				return
			}
			time.Sleep(200 * time.Millisecond)
			continue
		}
		ra, _ := c.RemoteAddr().(*net.TCPAddr)
		if ra == nil || !privateIP(ra.IP) {
			c.Close()
			continue
		}
		s.mu.Lock()
		if s.closed || len(s.conns) >= 256 {
			s.mu.Unlock()
			c.Close()
			continue
		}
		s.conns[c] = struct{}{}
		s.mu.Unlock()
		c.SetNoDelay(true)
		go func() {
			defer func() {
				s.mu.Lock()
				delete(s.conns, c)
				s.mu.Unlock()
				c.Close()
			}()
			s.serve(c)
		}()
	}
}

func (s *shareServer) serve(c *net.TCPConn) {
	c.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReaderSize(c, 8<<10)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 5 {
		s.socks(c, br)
	} else {
		s.http(c, br)
	}
}

// ---------------------------------------------------------------- SOCKS5 (no login, CONNECT)

func (s *shareServer) socks(c *net.TCPConn, br *bufio.Reader) {
	h := make([]byte, 262)
	if _, err := io.ReadFull(br, h[:2]); err != nil {
		return
	}
	if _, err := io.ReadFull(br, h[:int(h[1])]); err != nil {
		return
	}
	c.Write([]byte{5, 0})
	if _, err := io.ReadFull(br, h[:4]); err != nil || h[0] != 5 {
		return
	}
	cmd, atyp := h[1], h[3]
	host := ""
	switch atyp {
	case 1:
		if _, err := io.ReadFull(br, h[:4]); err != nil {
			return
		}
		host = ipString(binary.BigEndian.Uint32(h))
	case 3:
		if _, err := io.ReadFull(br, h[:1]); err != nil {
			return
		}
		n := int(h[0])
		if _, err := io.ReadFull(br, h[:n]); err != nil {
			return
		}
		host = string(h[:n])
	case 4: // the tunnel is IPv4 only
		io.ReadFull(br, h[:18])
		socksRep(c, 8)
		return
	default:
		return
	}
	if _, err := io.ReadFull(br, h[:2]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(h))
	if cmd != 1 { // UDP: not over the hotspot proxy
		socksRep(c, 7)
		return
	}
	t, err := s.up.openTCP(host, port)
	if err != nil {
		socksRep(c, 5)
		return
	}
	socksRep(c, 0)
	s.pipe(c, br, t, nil)
}

// ---------------------------------------------------------------- HTTP proxy

func (s *shareServer) http(c *net.TCPConn, br *bufio.Reader) {
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.Fields(line)
	if len(parts) != 3 {
		return
	}
	method, target, proto := parts[0], parts[1], parts[2]
	// headers (kept for a plain HTTP request)
	var hdr []string
	hostHdr := ""
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return
		}
		t := strings.TrimRight(l, "\r\n")
		if t == "" {
			break
		}
		k := strings.ToLower(strings.TrimSpace(strings.SplitN(t, ":", 2)[0]))
		if k == "host" {
			hostHdr = strings.TrimSpace(t[strings.Index(t, ":")+1:])
		}
		if k == "proxy-connection" || k == "proxy-authorization" || k == "connection" || k == "keep-alive" {
			continue
		}
		hdr = append(hdr, t)
	}
	if method == "CONNECT" {
		host, port := shareHostPort(target, 443)
		t, err := s.up.openTCP(host, port)
		if err != nil {
			io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			return
		}
		io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		s.pipe(c, br, t, nil)
		return
	}
	if strings.HasPrefix(target, "/") { // a request to the proxy itself: the automatic proxy file
		s.pac(c, hostHdr)
		return
	}
	if !strings.HasPrefix(strings.ToLower(target), "http://") {
		io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	rest := target[7:]
	path := "/"
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest, path = rest[:i], rest[i:]
	}
	host, port := shareHostPort(rest, 80)
	t, err := s.up.openTCP(host, port)
	if err != nil {
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	// one request per connection: the next request may be for another site
	var b strings.Builder
	b.WriteString(method + " " + path + " " + proto + "\r\n")
	for _, h := range hdr {
		b.WriteString(h + "\r\n")
	}
	b.WriteString("Connection: close\r\n\r\n")
	s.pipe(c, br, t, []byte(b.String()))
}

func (s *shareServer) pac(c *net.TCPConn, hostHdr string) {
	h := hostHdr
	if h == "" {
		if la, ok := c.LocalAddr().(*net.TCPAddr); ok {
			h = la.IP.String() + ":" + strconv.Itoa(SharePort)
		}
	} else if !strings.Contains(h, ":") {
		h += ":" + strconv.Itoa(SharePort)
	}
	body := "function FindProxyForURL(url, host) {\n" +
		"  if (isPlainHostName(host) || shExpMatch(host, \"*.local\") || shExpMatch(host, \"172.20.10.*\")) return \"DIRECT\";\n" +
		"  return \"PROXY " + h + "; SOCKS " + h + "\";\n}\n"
	io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: "+
		strconv.Itoa(len(body))+"\r\nConnection: close\r\n\r\n"+body)
}

func shareHostPort(s string, def int) (string, int) {
	if strings.HasPrefix(s, "[") { // IPv6 literal: the tunnel is IPv4 only, let the dial fail
		if i := strings.Index(s, "]"); i > 0 {
			host, port := s[1:i], def
			if p, err := strconv.Atoi(strings.TrimPrefix(s[i+1:], ":")); err == nil {
				port = p
			}
			return host, port
		}
	}
	if i := strings.LastIndexByte(s, ':'); i > 0 {
		if p, err := strconv.Atoi(s[i+1:]); err == nil && p > 0 && p < 65536 {
			return s[:i], p
		}
	}
	return s, def
}

// pipe copies both ways until either side ends (half close kept, like the hev SOCKS server).
func (s *shareServer) pipe(c *net.TCPConn, br *bufio.Reader, t tcpTunnel, first []byte) {
	defer t.close()
	c.SetDeadline(time.Time{})
	if len(first) > 0 {
		if t.write(first) != nil {
			return
		}
		s.count(len(first), 0)
	}
	go func() { // guest -> server (bytes already buffered by the reader first)
		b := make([]byte, 16<<10)
		for {
			n, err := br.Read(b)
			if n > 0 {
				if t.write(append([]byte(nil), b[:n]...)) != nil {
					c.Close()
					return
				}
				s.count(n, 0)
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					t.shutdownOutput()
				} else {
					t.close()
				}
				return
			}
		}
	}()
	for { // server -> guest
		d, err := t.read()
		if err != nil {
			return
		}
		if d == nil {
			c.CloseWrite()
			c.SetReadDeadline(time.Now().Add(2 * time.Minute))
			io.Copy(io.Discard, c)
			return
		}
		if _, err := c.Write(d); err != nil {
			return
		}
		s.count(0, len(d))
	}
}

// ---------------------------------------------------------------- engine

// HotspotShare: the user turned on "Share VPN over Hotspot".
func (e *Engine) HotspotShare() bool { return e.cfg != nil && e.cfg.HotspotShare }

// startShareLocked starts the hotspot proxy when the user turned it on (e.mu held).
func (e *Engine) startShareLocked() {
	if !e.cfg.HotspotShare || e.share != nil || e.client == nil {
		return
	}
	st := e.stack
	count := func(up, down int) {
		if st != nil {
			if up > 0 {
				st.addUp(up)
			}
			if down > 0 {
				st.addDown(down)
			}
		}
	}
	if s, err := startShare(e.client, count); err == nil {
		e.share = s
	}
}
