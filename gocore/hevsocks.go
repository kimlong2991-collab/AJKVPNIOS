package ajkcore

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Local SOCKS5 server for hev-socks5-tunnel (C + lwIP, MIT). hev reads the utun device itself (no packetFlow
// copies) and hands every TCP connection / UDP socket of the apps to this server on 127.0.0.1 (random login):
//
//	TCP CONNECT    -> the AJK tunnel (or direct for Apple / chat apps, exactly as the Go stack decides)
//	UDP ASSOCIATE  -> the Go stack's own UDP path: DNS proxy + cache, Apple / chat direct, QUIC policy, V2RAY XUDP
//	                  full cone, game flows and counters all stay the same. Each association gets a private source
//	                  address in 198.18.0.0/15; the stack's answers to it come back here instead of the device.

const (
	socksFakeNet  = 0xC6120000 // 198.18.0.0/15
	socksFakeMask = 0xFFFE0000
	socksFakePort = 4242
)

var socksLinger = 30 * time.Second

type socksServer struct {
	st     *netStack
	ln     *net.TCPListener
	user   string
	pass   string
	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
	assoc  map[uint32]*socksAssoc
	next   uint32
}

type socksAssoc struct {
	ip   uint32
	pc   *net.UDPConn
	mu   sync.Mutex
	peer *net.UDPAddr
}

var socksOf sync.Map // *netStack -> *socksServer

// StartSocks starts the server for hev; returns "port user password" ("" when not running).
func (e *Engine) StartSocks() string {
	e.mu.Lock()
	st := e.stack
	e.mu.Unlock()
	if st == nil {
		return ""
	}
	ss, err := newSocksServer(st)
	if err != nil {
		return ""
	}
	return strconv.Itoa(ss.ln.Addr().(*net.TCPAddr).Port) + " " + ss.user + " " + ss.pass
}

// SocksReachable: can this process reach its own server the way hev does (TCP login, then a UDP question answered
// locally)? Two tries of 1.5 s. Blocking.
func (e *Engine) SocksReachable() bool {
	e.mu.Lock()
	st := e.stack
	e.mu.Unlock()
	if st == nil {
		return false
	}
	v, ok := socksOf.Load(st)
	if !ok {
		return false
	}
	ss := v.(*socksServer)
	return ss.selfTest(1500*time.Millisecond) || ss.selfTest(1500*time.Millisecond)
}

func (ss *socksServer) selfTest(d time.Duration) bool {
	c, err := net.DialTimeout("tcp4", ss.ln.Addr().String(), d)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(d))
	w := append([]byte{5, 1, 2, 1, byte(len(ss.user))}, ss.user...)
	w = append(append(w, byte(len(ss.pass))), ss.pass...)
	w = append(w, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0) // UDP ASSOCIATE
	if _, err := c.Write(w); err != nil {
		return false
	}
	r := make([]byte, 14)
	if _, err := io.ReadFull(c, r); err != nil || r[5] != 0 {
		return false
	}
	u, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IP(r[8:12]), Port: int(binary.BigEndian.Uint16(r[12:]))})
	if err != nil {
		return false
	}
	defer u.Close()
	_ = u.SetDeadline(time.Now().Add(d))
	// an AAAA question is answered by the DNS proxy itself, nothing goes to the server
	q := []byte{0, 0, 0, 1, 8, 8, 8, 8, 0, 53, 0x61, 0x6a, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 28, 0, 1}
	if _, err := u.Write(q); err != nil {
		return false
	}
	b := make([]byte, 512)
	n, err := u.Read(b)
	return err == nil && n >= 22 && b[10] == 0x61 && b[11] == 0x6a
}

// StopSocks: hev did not start, the Go stack reads the device instead.
func (e *Engine) StopSocks() {
	e.mu.Lock()
	st := e.stack
	e.mu.Unlock()
	if st != nil {
		socksStop(st)
	}
}

func newSocksServer(st *netStack) (*socksServer, error) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	ss := &socksServer{st: st, ln: ln, user: "ajk" + hexOf(randBytes(6)), pass: hexOf(randBytes(16)),
		conns: map[net.Conn]struct{}{}, assoc: map[uint32]*socksAssoc{}}
	if old, ok := socksOf.Swap(st, ss); ok {
		old.(*socksServer).stop()
	}
	go ss.acceptLoop()
	return ss, nil
}

func hexOf(b []byte) string {
	const h = "0123456789abcdef"
	o := make([]byte, 0, len(b)*2)
	for _, c := range b {
		o = append(o, h[c>>4], h[c&15])
	}
	return string(o)
}

// hooks called by the Go stack
func socksUDPReply(st *netStack, fromIP uint32, fromPort int, toIP uint32, _ int, data []byte) bool {
	if toIP&socksFakeMask != socksFakeNet {
		return false
	}
	if v, ok := socksOf.Load(st); ok {
		v.(*socksServer).reply(toIP, fromIP, fromPort, data)
	}
	return true // never to the device: hev owns it
}

func socksReset(st *netStack) {
	if v, ok := socksOf.Load(st); ok {
		v.(*socksServer).resetTCP()
	}
}

func socksStop(st *netStack) {
	if v, ok := socksOf.LoadAndDelete(st); ok {
		v.(*socksServer).stop()
	}
}

func (ss *socksServer) acceptLoop() {
	for {
		c, err := ss.ln.AcceptTCP()
		if err != nil {
			ss.mu.Lock()
			closed := ss.closed
			ss.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond) // out of files for a moment. Ending here meant "connected" without internet for good
			continue
		}
		c.SetNoDelay(true)
		if !ss.track(c) {
			c.Close()
			return
		}
		go ss.serve(c)
	}
}

func (ss *socksServer) track(c net.Conn) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if ss.closed {
		return false
	}
	ss.conns[c] = struct{}{}
	return true
}

func (ss *socksServer) untrack(c net.Conn) {
	ss.mu.Lock()
	delete(ss.conns, c)
	ss.mu.Unlock()
	c.Close()
}

func (ss *socksServer) stop() {
	ss.mu.Lock()
	if ss.closed {
		ss.mu.Unlock()
		return
	}
	ss.closed = true
	cs := ss.conns
	as := ss.assoc
	ss.conns, ss.assoc = map[net.Conn]struct{}{}, map[uint32]*socksAssoc{}
	ss.mu.Unlock()
	ss.ln.Close()
	for c := range cs {
		c.Close()
	}
	for _, a := range as {
		a.pc.Close()
	}
}

// resetTCP: another network - app connections ride on tunnels of the old path, close them so apps reconnect now.
func (ss *socksServer) resetTCP() {
	ss.mu.Lock()
	cs := make([]net.Conn, 0, len(ss.conns))
	for c := range ss.conns {
		cs = append(cs, c)
	}
	ss.mu.Unlock()
	for _, c := range cs {
		c.Close()
	}
}

func (ss *socksServer) serve(c *net.TCPConn) {
	defer ss.untrack(c)
	c.SetDeadline(time.Now().Add(10 * time.Second))
	h := make([]byte, 262)
	if _, err := io.ReadFull(c, h[:2]); err != nil || h[0] != 5 {
		return
	}
	if _, err := io.ReadFull(c, h[:int(h[1])]); err != nil {
		return
	}
	hasPw := false
	for _, m := range h[:int(h[1])] {
		hasPw = hasPw || m == 2
	}
	if !hasPw {
		c.Write([]byte{5, 0xFF})
		return
	}
	c.Write([]byte{5, 2})
	if _, err := io.ReadFull(c, h[:2]); err != nil || h[0] != 1 {
		return
	}
	u := make([]byte, int(h[1]))
	if _, err := io.ReadFull(c, u); err != nil {
		return
	}
	if _, err := io.ReadFull(c, h[:1]); err != nil {
		return
	}
	p := make([]byte, int(h[0]))
	if _, err := io.ReadFull(c, p); err != nil {
		return
	}
	if string(u) != ss.user || string(p) != ss.pass {
		c.Write([]byte{1, 1})
		return
	}
	c.Write([]byte{1, 0})
	if _, err := io.ReadFull(c, h[:4]); err != nil || h[0] != 5 {
		return
	}
	cmd, atyp := h[1], h[3]
	var ip uint32
	host := ""
	switch atyp {
	case 1:
		if _, err := io.ReadFull(c, h[:4]); err != nil {
			return
		}
		ip = binary.BigEndian.Uint32(h)
		host = ipString(ip)
	case 3:
		if _, err := io.ReadFull(c, h[:1]); err != nil {
			return
		}
		n := int(h[0])
		if _, err := io.ReadFull(c, h[:n]); err != nil {
			return
		}
		host = string(h[:n])
	case 4: // the tunnel is IPv4 only: refuse at once so the app uses IPv4
		io.ReadFull(c, h[:16])
		io.ReadFull(c, h[:2])
		socksRep(c, 4)
		return
	default:
		return
	}
	if _, err := io.ReadFull(c, h[:2]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(h))
	c.SetDeadline(time.Time{})
	switch cmd {
	case 1:
		ss.connect(c, ip, host, port)
	case 3:
		ss.associate(c)
	default:
		socksRep(c, 7)
	}
}

func socksRep(c net.Conn, rep byte) {
	c.Write([]byte{5, rep, 0, 1, 0, 0, 0, 0, 0, 0})
}

func (ss *socksServer) connect(c *net.TCPConn, ip uint32, host string, port int) {
	st := ss.st
	var t tcpTunnel
	var err error
	direct := ip != 0 && st.direct.has(ip)
	if direct {
		t, err = dialDirectTCP(host, port) // Apple / chat apps on direct
	} else {
		t, err = st.up.openTCP(host, port)
	}
	if err != nil {
		socksRep(c, 5)
		return
	}
	defer t.close()
	socksRep(c, 0)
	var last atomic.Int64 // when something came down
	last.Store(nowMs())
	over := make(chan struct{})
	defer close(over)
	go func() { // app -> server
		b := make([]byte, 16<<10) // one TLS record; small: the extension has ~50 MB in all
		for {
			n, err := c.Read(b)
			if n > 0 {
				if t.write(append([]byte(nil), b[:n]...)) != nil { // a copy: a tunnel may keep the slice
					c.Close()
					return
				}
				st.addUp(n)
				if direct {
					st.directUp.Add(int64(n))
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					t.shutdownOutput()
					// The app has hung up. V2RAY has no way to tell the server, and a dead path never answers: such connections
					// stayed for good and used up the 200 the packet engine may have.
					for {
						select {
						case <-over:
							return
						case <-time.After(socksLinger / 3):
						}
						if nowMs()-last.Load() >= socksLinger.Milliseconds() {
							t.close()
							c.Close()
							return
						}
					}
				} else {
					t.close()
				}
				return
			}
		}
	}()
	for { // server -> app
		d, err := t.read()
		if err != nil {
			return
		}
		last.Store(nowMs())
		if d == nil {
			c.CloseWrite()
			// keep the connection until the app side finished too (half close)
			c.SetReadDeadline(time.Now().Add(2 * time.Minute))
			io.Copy(io.Discard, c)
			return
		}
		if _, err := c.Write(d); err != nil {
			return
		}
		st.addDown(len(d))
		if direct {
			st.directDown.Add(int64(len(d)))
		}
	}
}

// ---------------------------------------------------------------- UDP

func (ss *socksServer) associate(c *net.TCPConn) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		socksRep(c, 1)
		return
	}
	pc.SetReadBuffer(1 << 20)
	pc.SetWriteBuffer(1 << 20)
	a := &socksAssoc{pc: pc}
	ss.mu.Lock()
	if ss.closed {
		ss.mu.Unlock()
		pc.Close()
		return
	}
	for i := 0; i < 1<<17; i++ { // a free private address
		ss.next = (ss.next + 1) & ^uint32(socksFakeMask)
		if ss.next == 0 {
			continue
		}
		if _, used := ss.assoc[socksFakeNet|ss.next]; !used {
			a.ip = socksFakeNet | ss.next
			break
		}
	}
	if a.ip == 0 {
		ss.mu.Unlock()
		pc.Close()
		socksRep(c, 1)
		return
	}
	ss.assoc[a.ip] = a
	ss.mu.Unlock()
	lp := pc.LocalAddr().(*net.UDPAddr).Port
	c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(lp >> 8), byte(lp)})
	go ss.udpPump(a)
	io.Copy(io.Discard, c) // the association lives as long as this TCP connection
	ss.mu.Lock()
	if ss.assoc[a.ip] == a {
		delete(ss.assoc, a.ip)
	}
	ss.mu.Unlock()
	pc.Close()
	ss.st.closeSource(a.ip)
}

// udpPump: datagrams from hev ([RSV RSV FRAG ATYP DST.ADDR DST.PORT DATA]) into the Go stack.
func (ss *socksServer) udpPump(a *socksAssoc) {
	b := make([]byte, 65535)
	for {
		n, from, err := a.pc.ReadFromUDP(b)
		if err != nil {
			return
		}
		if n < 10 || b[2] != 0 || b[3] != 1 { // fragments, names and IPv6 are not used by hev here
			continue
		}
		a.mu.Lock()
		a.peer = from
		a.mu.Unlock()
		dst := binary.BigEndian.Uint32(b[4:])
		dport := int(binary.BigEndian.Uint16(b[8:]))
		ss.st.udpData(a.ip, socksFakePort, dst, dport, append([]byte(nil), b[10:n]...))
	}
}

func (ss *socksServer) reply(toIP, fromIP uint32, fromPort int, data []byte) {
	ss.mu.Lock()
	a := ss.assoc[toIP]
	ss.mu.Unlock()
	if a == nil {
		return
	}
	a.mu.Lock()
	peer := a.peer
	a.mu.Unlock()
	if peer == nil {
		return
	}
	o := make([]byte, 10+len(data))
	o[3] = 1
	binary.BigEndian.PutUint32(o[4:], fromIP)
	binary.BigEndian.PutUint16(o[8:], uint16(fromPort))
	copy(o[10:], data)
	a.pc.WriteToUDP(o, peer)
}

// closeSource: the app socket behind an association is gone - its UDP flows / cone end now, not after the idle time.
func (s *netStack) closeSource(ip uint32) {
	s.mu.Lock()
	var fs []*udpFlow
	var cs []*coneFlow
	for k, f := range s.udpFlows {
		if k.sip == ip {
			fs = append(fs, f)
		}
	}
	for k, c := range s.cones {
		if k.sip == ip {
			cs = append(cs, c)
		}
	}
	s.mu.Unlock()
	for _, f := range fs {
		f.close()
	}
	for _, c := range cs {
		c.close()
	}
}
