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
	nm := int(h[1])
	if _, err := io.ReadFull(br, h[:nm]); err != nil {
		return
	}
	noAuth, pw := false, false
	for _, m := range h[:nm] {
		noAuth = noAuth || m == 0
		pw = pw || m == 2
	}
	switch {
	case noAuth:
		c.Write([]byte{5, 0})
	case pw: // a client that only offers a login (any name / password is fine on the hotspot)
		c.Write([]byte{5, 2})
		if _, err := io.ReadFull(br, h[:2]); err != nil { // version, name length
			return
		}
		if _, err := io.ReadFull(br, h[:int(h[1])]); err != nil { // name
			return
		}
		if _, err := io.ReadFull(br, h[:1]); err != nil { // password length
			return
		}
		if _, err := io.ReadFull(br, h[:int(h[0])]); err != nil { // password
			return
		}
		c.Write([]byte{1, 0})
	default:
		c.Write([]byte{5, 0xFF})
		return
	}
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
	if cmd == 3 { // UDP ASSOCIATE: games, video calls, QUIC
		s.associate(c, br)
		return
	}
	if cmd != 1 {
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

// ---------------------------------------------------------------- SOCKS5 UDP

// shareUDP: one destination of a UDP association, carried by its own tunnel UDP flow (games use the game pool).
type shareUDP struct {
	ch   chan []byte
	hdr  []byte // the SOCKS UDP header for answers: 0 0 0 ATYP ADDR PORT
	used atomicTime
}

type atomicTime struct {
	mu sync.Mutex
	t  time.Time
}

func (a *atomicTime) set(t time.Time) { a.mu.Lock(); a.t = t; a.mu.Unlock() }
func (a *atomicTime) get() time.Time  { a.mu.Lock(); defer a.mu.Unlock(); return a.t }

const (
	shareUDPIdle     = 2 * time.Minute
	shareUDPMaxFlows = 256
)

func (s *shareServer) associate(c *net.TCPConn, br *bufio.Reader) {
	la, _ := c.LocalAddr().(*net.TCPAddr)
	ra, _ := c.RemoteAddr().(*net.TCPAddr)
	if la == nil || ra == nil || la.IP.To4() == nil {
		socksRep(c, 1)
		return
	}
	// the relay on the same address the guest reached (172.20.10.1 on a hotspot)
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: la.IP})
	if err != nil {
		socksRep(c, 1)
		return
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	ip := la.IP.To4()
	c.Write([]byte{5, 0, 0, 1, ip[0], ip[1], ip[2], ip[3], byte(port >> 8), byte(port)})
	c.SetDeadline(time.Time{})

	var mu sync.Mutex
	flows := map[string]*shareUDP{}
	var peer *net.UDPAddr
	done := make(chan struct{})
	closeAll := func() {
		mu.Lock()
		for k, f := range flows {
			close(f.ch)
			delete(flows, k)
		}
		mu.Unlock()
	}
	defer closeAll()

	// answers: tunnel -> guest
	reply := func(f *shareUDP, d []byte) {
		mu.Lock()
		to := peer
		mu.Unlock()
		if to == nil {
			return
		}
		pc.WriteToUDP(append(append([]byte(nil), f.hdr...), d...), to)
		s.count(0, len(d))
	}
	open := func(key, host string, port int, f *shareUDP) {
		t, err := s.up.openUDP(host, port)
		if err != nil {
			mu.Lock()
			if flows[key] == f { // else it was already closed (idle / association ended)
				delete(flows, key)
				close(f.ch)
			}
			mu.Unlock()
			return
		}
		go func() {
			for {
				d, err := t.recv()
				if err != nil || d == nil {
					mu.Lock()
					if flows[key] == f {
						delete(flows, key)
						close(f.ch)
					}
					mu.Unlock()
					return
				}
				f.used.set(time.Now())
				reply(f, d)
			}
		}()
		for d := range f.ch {
			if t.send(d) != nil {
				break
			}
			s.count(len(d), 0)
		}
		t.close()
		for range f.ch {
		}
	}
	// idle flows go away (a game that stopped, finished DNS lookups)
	go func() {
		tk := time.NewTicker(20 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-done:
				return
			case now := <-tk.C:
				mu.Lock()
				for k, f := range flows {
					if now.Sub(f.used.get()) > shareUDPIdle {
						close(f.ch)
						delete(flows, k)
					}
				}
				mu.Unlock()
			}
		}
	}()
	// guest -> tunnel
	go func() {
		defer close(done)
		b := make([]byte, 64<<10)
		for {
			n, from, err := pc.ReadFromUDP(b)
			if err != nil {
				return
			}
			if !from.IP.Equal(ra.IP) || n < 10 || b[2] != 0 { // only the guest that asked; no fragments
				continue
			}
			var host string
			o := 4
			switch b[3] {
			case 1:
				host = ipString(binary.BigEndian.Uint32(b[4:8]))
				o = 8
			case 3:
				l := int(b[4])
				if 5+l+2 > n {
					continue
				}
				host = string(b[5 : 5+l])
				o = 5 + l
			default: // IPv6: the tunnel is IPv4 only
				continue
			}
			if o+2 > n {
				continue
			}
			dport := int(binary.BigEndian.Uint16(b[o : o+2]))
			hdrEnd := o + 2
			data := append([]byte(nil), b[hdrEnd:n]...)
			key := host + ":" + strconv.Itoa(dport)
			mu.Lock()
			peer = from
			f := flows[key]
			if f == nil {
				if len(flows) >= shareUDPMaxFlows {
					mu.Unlock()
					continue
				}
				f = &shareUDP{ch: make(chan []byte, 128), hdr: append([]byte{0, 0, 0}, b[3:hdrEnd]...)}
				flows[key] = f
				go open(key, host, dport, f)
			}
			f.used.set(time.Now())
			select {
			case f.ch <- data:
			default: // queue full: drop like a busy network would
			}
			mu.Unlock()
		}
	}()
	// the association lives as long as the guest keeps the TCP connection open
	io.Copy(io.Discard, br)
	pc.Close()
	<-done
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
