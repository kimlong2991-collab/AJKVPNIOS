package ajkcore

import (
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// udpPorts is the UDP side of the DNS server types (DNS, DNS2, VDNS): queries leave from several ports in turn, and the ports are changed
// all the time, like the queries of a normal DNS client do (Android: UdpPorts.java; comparing the ports with each other is new here).
//
// All traffic of a connection used to go through ONE port for as long as it was open. Many mobile networks slow such a long, busy UDP
// connection down to almost nothing after some megabytes or minutes. It then stayed slow whatever the app did, until airplane mode gave it
// new ports. An answer always comes back to the port its query left from, and the server knows its client by the number inside the packets,
// not by the port, so a change is not noticed by the connections of the apps.
type udpPorts struct {
	to *net.UDPAddr
	in func([]byte)

	answered atomic.Int64
	heardAt  atomic.Int64

	mu         sync.Mutex // all below
	ports      [portsN]*udpPort
	leaving    []*udpPort
	turn       int
	closed     bool
	renewedAt  int64
	again      int64
	good       int   // seconds without trouble since the last change
	most       int64 // what one port may carry; learned when a network slows ports down earlier
	windowAt   int64
	sent       int64
	sentBefore int64
	answeredAt int64
	sinceHeard int
	peak       int64 // most answers in a second since the last change
	comparedAt int64
}

type udpPort struct {
	c       *net.UDPConn
	born    int64
	until   int64
	most    int64 // bytes
	bytes   atomic.Int64
	got     atomic.Int64
	closeAt int64
	// since the ports were compared last (guarded by udpPorts.mu)
	sent, gotAt int64
}

const (
	portsN      = 4
	portAgeMs   = 30_000
	portBytes   = 8 << 20
	portBytes0  = 1 << 20
	portLinger  = 4000
	portsAgain0 = 2000 // answers are missing: not more often than this (it may simply be a weak signal), longer each time it did not help
	portsAgain1 = 30_000
)

func newUDPPorts(to *net.UDPAddr, in func([]byte)) (*udpPorts, error) {
	u := &udpPorts{to: to, in: in, again: portsAgain0, most: portBytes}
	u.heardAt.Store(monoMs())
	p, err := u.open(0) // no socket at all: say so now
	if err != nil {
		return nil, err
	}
	u.ports[0] = p
	return u, nil
}

// open: port number i. The first ones end at different times, so that never all of them are old at once.
func (u *udpPorts) open(i int) (*udpPort, error) {
	c, err := net.DialUDP("udp", nil, u.to)
	if err != nil {
		return nil, err
	}
	_ = c.SetReadBuffer(1 << 20)
	_ = c.SetWriteBuffer(512 << 10)
	now := monoMs()
	p := &udpPort{c: c, born: now, until: now + portAgeMs + int64(i)*(portAgeMs/portsN), most: u.most}
	if u.ports[i] == nil {
		p.most = u.most * int64(i+1) / portsN
	}
	go u.loop(p)
	return p, nil
}

func (u *udpPorts) loop(p *udpPort) {
	buf := make([]byte, 4096)
	for errs := 0; ; {
		n, err := p.c.Read(buf)
		if n > 0 {
			errs = 0
			p.bytes.Add(int64(n))
			p.got.Add(1)
			u.answered.Add(1)
			u.heardAt.Store(monoMs())
			u.in(buf[:n])
			continue
		}
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if errs++; errs > 3 && !errors.Is(err, syscall.ECONNREFUSED) { // its network is gone: the next query opens another
			u.broken(p)
			return
		}
		time.Sleep(50 * time.Millisecond) // ICMP unreachable: keep going
	}
}

func (u *udpPorts) send(d []byte) {
	t := monoMs()
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	u.watch(t)
	u.compare(t)
	for len(u.leaving) > 0 && u.leaving[0].closeAt <= t {
		u.leaving[0].c.Close()
		u.leaving = u.leaving[1:]
	}
	i := u.turn
	u.turn = (u.turn + 1) % portsN
	p := u.ports[i]
	if p == nil || t >= p.until || p.bytes.Load() > min(p.most, u.most) {
		if q, err := u.open(i); err == nil {
			u.leave(p, t)
			u.ports[i], p = q, q
		} else {
			for k := 0; p == nil && k < portsN; k++ {
				p = u.ports[k]
			}
			if p == nil {
				u.mu.Unlock()
				return
			}
		}
	}
	u.sent++
	p.sent++
	u.sinceHeard++
	u.mu.Unlock()
	p.bytes.Add(int64(len(d)))
	if _, err := p.c.Write(d); err != nil && !errors.Is(err, syscall.ENOBUFS) && !errors.Is(err, syscall.ECONNREFUSED) {
		u.broken(p)
	}
}

// watch: queries without answers, looked at once a second. Holds u.mu.
func (u *udpPorts) watch(t int64) {
	if t-u.windowAt < 1000 {
		return
	}
	now, heard := u.answered.Load(), u.heardAt.Load()
	got := now - u.answeredAt
	u.answeredAt = now
	// an answer may be held for ~0.6 s: compare with what was sent a second earlier as well
	n := min(u.sent, u.sentBefore)
	few := n >= 30 && got*10 < n*6
	silent := u.sinceHeard >= 4 && t-heard > 2500
	// Still busy, and only a fraction of what came a moment ago: all ports were slowed down together. (Or a download has just ended: then new
	// ports do no harm.)
	fell := n >= 100 && u.peak >= 300 && got*3 < u.peak
	u.peak = max(u.peak, got)
	u.sentBefore = 0
	if t-u.windowAt < 2000 {
		u.sentBefore = u.sent
	}
	u.sent, u.windowAt = 0, t
	if t-heard < 1000 {
		u.sinceHeard = 0
	}
	if few || silent || fell {
		u.lossy(t)
	} else {
		u.good++
	}
}

// compare: the ports are used in turn, so all get the same number of answers. One that gets far fewer is being slowed down by the network: it is
// replaced at once, and the others will not carry as much as it did. A weak signal hits all of them alike. Holds u.mu.
func (u *udpPorts) compare(t int64) {
	if t-u.comparedAt < 400 {
		return
	}
	u.comparedAt = t
	var n [portsN]int64
	best := int64(0)
	for i, p := range u.ports {
		if p != nil {
			now := p.got.Load()
			n[i] = now - p.gotAt
			p.gotAt = now
			best = max(best, n[i])
		}
	}
	for i, p := range u.ports {
		if p == nil {
			continue
		}
		sent := p.sent
		p.sent = 0
		if sent >= 30 && best >= 20 && n[i]*2 < best && t-p.born > 700 {
			u.learn(p.bytes.Load())
			if q, err := u.open(i); err == nil {
				u.leave(p, t)
				u.ports[i] = q
			}
		}
	}
}

// learn: a port was slowed down after b bytes.
func (u *udpPorts) learn(b int64) {
	if b > portBytes0 {
		u.most = max(portBytes0, min(u.most, b*7/10))
	}
}

// lossy: many packets are lost: from other ports it may work. Holds u.mu.
func (u *udpPorts) lossy(t int64) {
	if u.closed || t-u.renewedAt < u.again {
		return
	}
	var b int64
	for _, p := range u.ports {
		if p != nil {
			b = max(b, p.bytes.Load())
		}
	}
	if u.good >= 3 || b > portBytes0 { // the last change helped, for a while
		u.again = portsAgain0
		u.learn(b)
	} else {
		u.again = min(portsAgain1, u.again*2)
		u.most = portBytes
	}
	u.renewAll(t)
}

// renew: another network, or a new VPN connection.
func (u *udpPorts) renew() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.again, u.most = portsAgain0, portBytes
	if !u.closed {
		u.renewAll(monoMs())
	}
}

func (u *udpPorts) renewAll(t int64) {
	u.renewedAt, u.good, u.peak = t, 0, 0
	for i, p := range u.ports {
		u.leave(p, t)
		u.ports[i] = nil
	}
	u.sentBefore, u.sinceHeard = 0, 0
	u.heardAt.Store(t)
}

// leave: answers under way still arrive for a moment. Holds u.mu.
func (u *udpPorts) leave(p *udpPort, t int64) {
	if p == nil {
		return
	}
	p.closeAt = t + portLinger
	u.leaving = append(u.leaving, p)
	for len(u.leaving) > 12 {
		u.leaving[0].c.Close()
		u.leaving = u.leaving[1:]
	}
}

func (u *udpPorts) broken(p *udpPort) {
	u.mu.Lock()
	for i := range u.ports {
		if u.ports[i] == p {
			u.ports[i] = nil
		}
	}
	u.mu.Unlock()
	p.c.Close()
}

func (u *udpPorts) close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.closed = true
	for i, p := range u.ports {
		if p != nil {
			p.c.Close()
		}
		u.ports[i] = nil
	}
	for _, p := range u.leaving {
		p.c.Close()
	}
	u.leaving = nil
}

// ------------------------------------------------------------------ DNS / DNS2: one set of ports for all sessions

// dnsHub: the ports of one resolver + record type. Answers go to their session by the 4-byte number inside the packet, so sessions live on
// when the ports change. Before, every session had a socket of its own for its whole life.
type dnsHub struct {
	key   string
	qtype int
	ports *udpPorts
	users int
	sess  sync.Map // uint32 -> *dnsStream
}

var dnsHubs = struct {
	mu sync.Mutex
	m  map[string]*dnsHub
}{m: map[string]*dnsHub{}}

func joinHub(to *net.UDPAddr, d *dnsStream) (*dnsHub, error) {
	k := to.String() + "/" + strconv.Itoa(d.qtype)
	dnsHubs.mu.Lock()
	defer dnsHubs.mu.Unlock()
	h := dnsHubs.m[k]
	if h == nil {
		h = &dnsHub{key: k, qtype: d.qtype}
		var err error
		if h.ports, err = newUDPPorts(to, h.received); err != nil {
			return nil, err
		}
		dnsHubs.m[k] = h
	}
	h.users++
	h.sess.Store(binary.BigEndian.Uint32(d.sid), d)
	return h, nil
}

func (h *dnsHub) leave(d *dnsStream) {
	h.sess.CompareAndDelete(binary.BigEndian.Uint32(d.sid), d)
	dnsHubs.mu.Lock()
	defer dnsHubs.mu.Unlock()
	if h.users--; h.users > 0 {
		return
	}
	if dnsHubs.m[h.key] == h {
		delete(dnsHubs.m, h.key)
	}
	h.ports.close()
}

// renewDNSPorts: another network.
func renewDNSPorts() {
	dnsHubs.mu.Lock()
	defer dnsHubs.mu.Unlock()
	for _, h := range dnsHubs.m {
		h.ports.renew()
	}
}

func (h *dnsHub) received(b []byte) {
	if len(b) < 2 {
		return
	}
	raw := dsParseAnswer(b, h.qtype)
	if raw == nil {
		return
	}
	if h.qtype != qtNULL {
		var err error
		if raw, err = base64Decode(raw); err != nil {
			return
		}
	}
	p, err := dsParsePkt(raw)
	if err != nil {
		return
	}
	if v, ok := h.sess.Load(binary.BigEndian.Uint32(p.sid)); ok {
		d := v.(*dnsStream)
		d.onPacket(p, u16(b, 0))
		d.wake.set()
	}
}
