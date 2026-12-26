package ajkcore

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// dnsProxy carries DNS-over-UDP through one long-lived UDP association per resolver address.
// Replies are matched to queries by (transaction id + question). Oversized answers are truncated (TC bit) so the
// resolver retries over TCP. Cache: answers are kept for their TTL (clamped); expired positive answers are served
// instantly while a refresh runs in the background; identical questions in flight are coalesced.
const (
	dnsPendingMs   = 8000
	dnsMaxReply    = 1392  // tunnel MTU 1420 - 28: never a fragment
	dnsMaxEntries  = 1500
	dnsMinTTL      = 20
	dnsMaxTTL      = 1800
	dnsNegMin      = 10
	dnsNegMax      = 60
	dnsStaleMs     = 10 * 60 * 1000
	dnsHedgeMs     = 800   // slow answer: ask the other resolver (DNS 2) too
	dnsRetryMs     = 1200  // still nothing: send the same question again once
	dnsSuspectMs   = 1200  // nothing came back at all for this long: probe the tunnel
	dnsProbeFailMs = 1000  // probe unanswered for this long: tunnel is dead, rebuild it
	dnsKeepaliveMs = 25000 // idle tunnel: tiny query so NAT / CDN / server never time it out
	dnsKeepBusyMs  = 12000 // the same while the phone is in use: a dead tunnel is found before the next page needs it
	dnsBusyMs      = 90000 // in use = a lookup within this time
	dnsMaxTries    = 3
)

// doneFlag is shared by a question and its hedged copy so only the first answer is delivered.
type doneFlag struct {
	mu sync.Mutex
	v  bool
}

func (d *doneFlag) claim() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.v {
		return false
	}
	d.v = true
	return true
}

func (d *doneFlag) isDone() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.v }

type dnsPending struct {
	ip              uint32
	port            int
	from            uint32
	at              int64
	sentAt          int64
	tries           int
	retried, hedged bool
	probe           bool
	qk              string
	q               []byte
	done            *doneFlag
}

type dnsCacheEntry struct {
	resp       []byte
	at         int64
	expire     int64
	staleUntil int64
	extS       int64
}

type dnsWaiter struct {
	ip       uint32
	port     int
	dIP      uint32
	id0, id1 byte
	rd       byte
}

type dnsFlight struct {
	at    int64
	extra []dnsWaiter
}

type dnsProxy struct {
	failed atomic.Int32 // lookups in a row without any answer
	st         *netStack
	mu         sync.Mutex
	chans      map[uint32]*dnsChan
	stopped    bool
	cacheOn    bool
	noSvcb     bool // set before traffic flows
	cache      map[string]dnsCacheEntry
	cacheOrder []string
	flights    map[string]*dnsFlight
	refreshing map[string]int64
}

func newDNSProxy(st *netStack) *dnsProxy {
	return &dnsProxy{st: st, chans: map[uint32]*dnsChan{}, cacheOn: true, cache: map[string]dnsCacheEntry{},
		flights: map[string]*dnsFlight{}, refreshing: map[string]int64{}}
}

func (o *dnsProxy) setCache(on bool) {
	o.mu.Lock()
	o.cacheOn = on
	if !on {
		o.cache = map[string]dnsCacheEntry{}
		o.cacheOrder = nil
	}
	o.mu.Unlock()
}

// clear: answers looked up through another server may be the wrong ones here (each country gets its own addresses).
func (o *dnsProxy) clear() {
	o.mu.Lock()
	o.cache = map[string]dnsCacheEntry{}
	o.cacheOrder = nil
	o.mu.Unlock()
}

// openLimit: how long opening a DNS tunnel may take before another one is tried.
func (o *dnsProxy) openLimit() int64 {
	if u, ok := o.st.up.(*switchUp); ok {
		if c := u.cur.Load(); c != nil && smartSlow(&c.p) {
			return 20000
		}
	}
	return 6000
}

func (o *dnsProxy) isStopped() bool { o.mu.Lock(); defer o.mu.Unlock(); return o.stopped }

func (o *dnsProxy) warm(dIP uint32) {
	if !o.isStopped() {
		o.chanFor(dIP).warm()
	}
}

func (o *dnsProxy) query(cIP uint32, cPort int, dIP uint32, q []byte) {
	if len(q) < 12 || o.isStopped() {
		return
	}
	if dnsIsAAAA(q) { // tunnel is IPv4-only: no AAAA, apps use A records
		o.st.sendUDP(dIP, 53, cIP, cPort, dnsNoData(q))
		return
	}
	// Apple on direct: Apple names (push included) are resolved outside the tunnel, so notifications never wait on
	// it, and the answers' addresses are connected to directly. Off (zero-data users): through the tunnel like the rest.
	if (o.st.direct.isOn() && dnsIsAppleDirect(q)) || (o.st.direct.chatIsOn() && dnsIsChatDirect(q)) {
		o.direct(cIP, cPort, dIP, q)
		return
	}
	// QUIC is refused in the tunnel: HTTPS / SVCB records only tell browsers to try it first (and Safari waits for this
	// lookup before it connects). "No such record" at once: straight to TCP.
	if o.noSvcb && dnsIsSvcb(q) {
		o.st.sendUDP(dIP, 53, cIP, cPort, dnsNoData(q))
		return
	}
	o.mu.Lock()
	cacheOn := o.cacheOn
	o.mu.Unlock()
	qk := ""
	if cacheOn {
		qk = dnsKeyFor(q)
	}
	t := nowMs()
	if qk != "" {
		o.mu.Lock()
		e, hit := o.cache[qk]
		o.mu.Unlock()
		if hit {
			if t < e.expire {
				o.st.sendUDP(dIP, 53, cIP, cPort, dnsFromCache(e, q, t, false))
				return
			}
			if t < e.staleUntil { // expired: answer now, refresh behind the scenes
				o.st.sendUDP(dIP, 53, cIP, cPort, dnsFromCache(e, q, t, true))
				o.refresh(qk, dIP, q, t)
				return
			}
			o.mu.Lock()
			delete(o.cache, qk)
			o.mu.Unlock()
		}
		o.mu.Lock()
		if old := o.flights[qk]; old != nil && t-old.at < dnsPendingMs { // same question already asked upstream
			old.extra = append(old.extra, dnsWaiter{ip: cIP, port: cPort, dIP: dIP, id0: q[0], id1: q[1], rd: q[2] & 1})
			o.mu.Unlock()
			return
		}
		o.flights[qk] = &dnsFlight{at: t}
		o.mu.Unlock()
	}
	o.chanFor(dIP).query(cIP, cPort, q, qk)
}

// ------------------------------------------------------------------ Apple push (APNs) names: direct
//
// iOS delivers every notification (Telegram, Messenger ...) over one long-lived connection from the phone to Apple's
// push servers. Their addresses (17.0.0.0/8) already skip the tunnel, but the name lookup (*.push.apple.com) went
// THROUGH it: while the tunnel was slow or reconnecting (DNS transports, a network switch) the lookup failed, the phone
// could not reach Apple's push service, and notifications came late or not at all - "sometimes yes, sometimes no".
// These questions now go straight to the DNS server over the real network (the extension's own sockets bypass the
// tunnel); only when that fails is the tunnel asked, as before.

var dnsDirectPort = 53                           // tests use another port
var dnsDirectBackup = "8.8.8.8"                  // asked too when the app's DNS server does not answer quickly

func dnsQName(q []byte) string {
	var b strings.Builder
	pos := 12
	for pos < len(q) {
		l := int(q[pos])
		if l == 0 || l >= 0xc0 || pos+1+l > len(q) {
			break
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.Write(q[pos+1 : pos+1+l])
		pos += l + 1
	}
	return strings.ToLower(b.String())
}

func dnsIsApplePush(q []byte) bool {
	n := dnsQName(q)
	return n == "push.apple.com" || strings.HasSuffix(n, ".push.apple.com")
}

func (o *dnsProxy) direct(cIP uint32, cPort int, dIP uint32, q []byte) {
	q = append([]byte(nil), q...)
	go func() {
		servers := []string{ipString(dIP)}
		if dnsDirectBackup != "" && dnsDirectBackup != servers[0] {
			servers = append(servers, dnsDirectBackup)
		}
		got := make(chan []byte, len(servers))
		for i, srv := range servers {
			go func(i int, srv string) {
				if i > 0 {
					time.Sleep(400 * time.Millisecond) // the backup only when the first is slow
				}
				c, err := net.DialTimeout("udp", net.JoinHostPort(srv, strconv.Itoa(dnsDirectPort)), 2*time.Second)
				if err != nil {
					got <- nil
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err := c.Write(q); err != nil {
					got <- nil
					return
				}
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if err != nil {
						got <- nil
						return
					}
					if n >= 12 && buf[0] == q[0] && buf[1] == q[1] && buf[2]&0x80 != 0 && buf[3]&0x0f == 0 {
						got <- append([]byte(nil), buf[:n]...)
						return
					}
				}
			}(i, srv)
		}
		for range servers {
			if r := <-got; r != nil {
				o.st.direct.learn(r) // connections to these addresses go direct too
				if !o.isStopped() {
					o.st.sendUDP(dIP, 53, cIP, cPort, r)
				}
				return
			}
		}
		if !o.isStopped() { // no direct answer: the tunnel, as before
			o.chanFor(dIP).query(cIP, cPort, q, "")
		}
	}()
}

func (o *dnsProxy) chanFor(dIP uint32) *dnsChan {
	o.mu.Lock()
	defer o.mu.Unlock()
	if c := o.chans[dIP]; c != nil {
		return c
	}
	c := newDNSChan(o, dIP)
	o.chans[dIP] = c
	return c
}

func (o *dnsProxy) refresh(qk string, dIP uint32, q []byte, t int64) {
	o.mu.Lock()
	if x, ok := o.refreshing[qk]; ok && t-x < dnsPendingMs {
		o.mu.Unlock()
		return
	}
	o.refreshing[qk] = t
	o.mu.Unlock()
	c := append([]byte(nil), q...)
	id := randBytes(2)
	c[0], c[1] = id[0], id[1]
	o.chanFor(dIP).query(0, 0, c, qk)
}

func (o *dnsProxy) forget(keys []string) {
	if len(keys) == 0 {
		return
	}
	o.mu.Lock()
	for _, k := range keys {
		delete(o.flights, k)
		delete(o.refreshing, k)
	}
	o.mu.Unlock()
}

// tick runs every 250 ms: retries, hedging, dead-tunnel detection, keepalive.
func (o *dnsProxy) tick(t int64) {
	o.mu.Lock()
	if o.stopped {
		o.mu.Unlock()
		return
	}
	all := make([]*dnsChan, 0, len(o.chans))
	for _, c := range o.chans {
		all = append(all, c)
	}
	o.mu.Unlock()
	for _, c := range all {
		for _, p := range c.collectHedge(t) {
			for _, a := range all {
				if a != c && a.isUp() {
					if a.submitHedge(p) {
						c.markHedged(p)
					}
					break
				}
			}
		}
		c.tick(t)
	}
}

// resetAll: the phone changed network: every DNS tunnel is dead, rebuild them now.
func (o *dnsProxy) resetAll() {
	o.mu.Lock()
	if o.stopped {
		o.mu.Unlock()
		return
	}
	o.failed.Store(0)
	o.refreshing = map[string]int64{}
	o.flights = map[string]*dnsFlight{}
	all := make([]*dnsChan, 0, len(o.chans))
	for _, c := range o.chans {
		all = append(all, c)
	}
	o.mu.Unlock()
	for _, c := range all {
		c.rebuild(false)
	}
}

func (o *dnsProxy) shutdown() {
	o.mu.Lock()
	o.stopped = true
	all := o.chans
	o.chans = map[uint32]*dnsChan{}
	o.mu.Unlock()
	for _, c := range all {
		c.closeNow()
	}
}

// ------------------------------------------------------------------ keys / cache helpers

// dnsKeyOf is id + question section, used to pair a reply with its query.
func dnsKeyOf(d []byte) string {
	pos := 12
	for pos < len(d) {
		l := int(d[pos])
		if l == 0 {
			pos++
			break
		}
		if l >= 0xc0 {
			pos += 2
			break
		}
		pos += l + 1
	}
	end := pos + 4
	if end > len(d) {
		end = len(d)
	}
	if end < 12 {
		end = 12
		if end > len(d) {
			end = len(d)
		}
	}
	id := int(d[0])<<8 | int(d[1])
	start := 12
	if start > end {
		start = end
	}
	return strconv.Itoa(id) + ":" + string(d[start:end])
}

func dnsIsAAAA(d []byte) bool { return dnsQType(d) == 28 }

// dnsIsSvcb: SVCB (64) or HTTPS (65).
func dnsIsSvcb(d []byte) bool { t := dnsQType(d); return t == 64 || t == 65 }

// dnsQType: the type of a plain one-question query, -1 for anything else.
func dnsQType(d []byte) int {
	if len(d) < 17 || d[2]&0x80 != 0 || d[4] != 0 || d[5] != 1 {
		return -1
	}
	e := dnsQuestionEnd(d)
	if e < 16 || e > len(d) {
		return -1
	}
	return u16(d, e-4)
}

// dnsNoData: "the name exists, it has no record of this type".
func dnsNoData(q []byte) []byte {
	r := append([]byte(nil), q[:dnsQuestionEnd(q)]...)
	r[2] = 0x80 | (q[2] & 0x01)
	r[3] = 0x80 // RA=1, RCODE=0
	for i := 6; i < 12; i++ {
		r[i] = 0
	}
	r[4], r[5] = 0, 1
	return r
}

func dnsQuestionEnd(d []byte) int {
	pos := 12
	for pos < len(d) {
		l := int(d[pos])
		if l == 0 {
			pos++
			break
		}
		if l >= 0xc0 {
			pos += 2
			break
		}
		pos += l + 1
	}
	if pos+4 < len(d) {
		return pos + 4
	}
	return len(d)
}

func dnsSkipName(d []byte, start int) int {
	pos := start
	for pos < len(d) {
		l := int(d[pos])
		if l == 0 {
			return pos + 1
		}
		if l&0xc0 == 0xc0 {
			if pos+2 <= len(d) {
				return pos + 2
			}
			return -1
		}
		if l > 63 {
			return -1
		}
		pos += l + 1
	}
	return -1
}

// dnsQuestionKey is non-zero (end of the question) if q is a plain single-question query we can cache.
func dnsQuestionKey(q []byte) int {
	if len(q) < 17 || q[2]&0x80 != 0 || (q[2]>>3)&0xf != 0 {
		return 0
	}
	if u16(q, 4) != 1 || u16(q, 6) != 0 || u16(q, 8) != 0 {
		return 0
	}
	pos := 12
	for {
		if pos >= len(q) {
			return 0
		}
		l := int(q[pos])
		if l == 0 {
			pos++
			break
		}
		if l > 63 {
			return 0
		}
		pos += l + 1
	}
	if pos+4 > len(q) {
		return 0
	}
	if typ := u16(q, pos); typ == 251 || typ == 252 || typ == 255 { // IXFR / AXFR / ANY
		return 0
	}
	return pos + 4
}

func dnsKeyFor(q []byte) string {
	end := dnsQuestionKey(q)
	if end == 0 {
		return ""
	}
	s := make([]byte, 0, end-12+1)
	for _, c := range q[12:end] {
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		s = append(s, c)
	}
	if u16(q, 10) > 0 { // EDNS or not
		s = append(s, 'e')
	} else {
		s = append(s, 'n')
	}
	return string(s)
}

func (o *dnsProxy) store(qk string, d []byte, t int64) {
	if len(d) < 12 || len(d) > dnsMaxReply || d[2]&0x80 == 0 || d[2]&0x02 != 0 {
		return
	}
	rcode := int(d[3] & 0xf)
	if rcode != 0 && rcode != 3 { // never cache SERVFAIL / REFUSED
		return
	}
	if u16(d, 4) != 1 {
		return
	}
	an, ns, ar := u16(d, 6), u16(d, 8), u16(d, 10)
	pos := dnsSkipName(d, 12)
	if pos < 0 {
		return
	}
	pos += 4
	const big = int64(1) << 62
	posMin, negMin := big, big
	for i := 0; i < an+ns+ar; i++ {
		pos = dnsSkipName(d, pos)
		if pos < 0 || pos+10 > len(d) {
			return
		}
		typ := u16(d, pos)
		ttl := int64(u32(d, pos+4))
		if ttl > 0x7fffffff {
			ttl = 0
		}
		rd := u16(d, pos+8)
		pos += 10 + rd
		if pos > len(d) {
			return
		}
		if typ == 41 {
			continue
		}
		if i < an {
			posMin = min64(posMin, ttl)
		} else if i < an+ns {
			negMin = min64(negMin, ttl)
		}
	}
	positive := rcode == 0 && an > 0
	var ttl int64
	if positive {
		v := posMin
		if v == big {
			v = dnsMinTTL
		}
		ttl = max64(dnsMinTTL, min64(dnsMaxTTL, v))
	} else {
		v := negMin
		if v == big {
			v = dnsNegMax
		}
		ttl = max64(dnsNegMin, min64(dnsNegMax, v))
	}
	exp := t + ttl*1000
	base := negMin
	if positive {
		base = posMin
	}
	ext := int64(0)
	if base != big {
		ext = max64(0, ttl-base)
	}
	stale := exp
	if positive {
		stale = exp + dnsStaleMs
	}
	e := dnsCacheEntry{resp: append([]byte(nil), d...), at: t, expire: exp, staleUntil: stale, extS: ext}
	o.mu.Lock()
	if _, ok := o.cache[qk]; !ok {
		o.cacheOrder = append(o.cacheOrder, qk)
	}
	o.cache[qk] = e
	for len(o.cacheOrder) > dnsMaxEntries {
		delete(o.cache, o.cacheOrder[0])
		o.cacheOrder = o.cacheOrder[1:]
	}
	o.mu.Unlock()
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// dnsFromCache builds a cached answer for query q: new id, RD, original question case, TTLs counted down.
func dnsFromCache(e dnsCacheEntry, q []byte, t int64, stale bool) []byte {
	r := append([]byte(nil), e.resp...)
	r[0], r[1] = q[0], q[1]
	r[2] = r[2]&^1 | q[2]&1
	if qe := dnsQuestionKey(q); qe > 0 && qe <= len(r) {
		copy(r[12:qe], q[12:qe]) // keep 0x20 case of this client
	}
	elapsed := max64(0, (t-e.at)/1000)
	an, ns, ar := u16(r, 6), u16(r, 8), u16(r, 10)
	pos := dnsSkipName(r, 12)
	if pos < 0 {
		return r
	}
	pos += 4
	for i := 0; i < an+ns+ar; i++ {
		pos = dnsSkipName(r, pos)
		if pos < 0 || pos+10 > len(r) {
			break
		}
		if u16(r, pos) != 41 {
			ttl := int64(u32(r, pos+4))
			left := int64(5)
			if !stale {
				left = min64(max64(1, ttl+e.extS-elapsed), max64(1, (e.expire-t)/1000))
			}
			put32(r, pos+4, uint32(left))
		}
		pos += 10 + u16(r, pos+8)
	}
	return r
}

// ------------------------------------------------------------------ one UDP association per resolver

type dnsChan struct {
	o       *dnsProxy
	dIP     uint32
	mu      sync.Mutex
	tunnel  udpTunnel
	opening bool
	openNo  int   // the newest opening; an older one that still comes back is thrown away
	openAt  int64
	lastRx  int64
	lastTx  int64
	lastAsk int64 // the last question of an app
	queued  [][]byte
	pending map[string]*dnsPending
}

func newDNSChan(o *dnsProxy, d uint32) *dnsChan {
	n := nowMs()
	return &dnsChan{o: o, dIP: d, lastRx: n, lastTx: n, pending: map[string]*dnsPending{}}
}

// startLocked opens a tunnel; caller holds the lock.
func (c *dnsChan) startLocked() {
	c.opening = true
	c.openAt = nowMs()
	c.openNo++
	go c.openAndRead(c.openNo)
}

func (c *dnsChan) isUp() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.tunnel != nil }

func (c *dnsChan) warm() {
	c.mu.Lock()
	if c.tunnel != nil || c.opening {
		c.mu.Unlock()
		return
	}
	c.startLocked()
	c.mu.Unlock()
}

func (c *dnsChan) query(cIP uint32, cPort int, q []byte, qk string) {
	c.mu.Lock()
	c.lastAsk = nowMs()
	c.mu.Unlock()
	c.submit(&dnsPending{ip: cIP, port: cPort, from: c.dIP, at: nowMs(), qk: qk, q: q, done: &doneFlag{}})
}

// submitHedge: the same question already asked on another resolver's tunnel: ask here too, first answer wins.
func (c *dnsChan) submitHedge(x *dnsPending) bool {
	p := &dnsPending{ip: x.ip, port: x.port, from: x.from, at: x.at, qk: x.qk, q: x.q, done: x.done, hedged: true}
	c.mu.Lock()
	_, dup := c.pending[dnsKeyOf(p.q)]
	c.mu.Unlock()
	if dup {
		return false
	}
	c.submit(p)
	return true
}

func (c *dnsChan) markHedged(p *dnsPending) {
	c.mu.Lock()
	p.hedged = true
	c.mu.Unlock()
}

// pruneLocked drops expired entries; the caller passes the returned keys to o.forget after unlocking.
func (c *dnsChan) pruneLocked(t int64) []string {
	var keys []string
	for k, p := range c.pending {
		if t-p.at > dnsPendingMs {
			delete(c.pending, k)
			if p.ip != 0 && !p.done.isDone() {
				c.o.failed.Add(1)
			}
			if p.qk != "" && p.ip != 0 && !p.done.isDone() {
				keys = append(keys, p.qk)
			}
		}
	}
	return keys
}

func (c *dnsChan) submit(p *dnsPending) {
	t := nowMs()
	c.mu.Lock()
	gone := c.pruneLocked(t)
	p.sentAt = t
	p.tries++
	c.pending[dnsKeyOf(p.q)] = p
	tun := c.tunnel
	if tun == nil {
		c.queued = append(c.queued, p.q)
		if !c.opening {
			c.startLocked()
		}
		c.mu.Unlock()
		c.o.forget(gone)
		return
	}
	c.lastTx = t
	c.mu.Unlock()
	c.o.forget(gone)
	go func() {
		if tun.send(p.q) != nil {
			c.dropped(tun)
		}
	}()
}

// collectHedge: pending queries older than dnsHedgeMs that have a client waiting and were not asked elsewhere yet.
func (c *dnsChan) collectHedge(t int64) []*dnsPending {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*dnsPending
	for _, p := range c.pending {
		if !p.probe && p.ip != 0 && !p.hedged && !p.done.isDone() && t-p.sentAt >= dnsHedgeMs {
			out = append(out, p)
		}
	}
	return out
}

func dnsProbeQuery() []byte {
	q := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1} // ". IN NS"
	id := randBytes(2)
	q[0], q[1] = id[0], id[1]
	return q
}

func (c *dnsChan) tick(t int64) {
	var resend []*dnsPending
	needProbe, dead := false, false
	c.mu.Lock()
	gone := c.pruneLocked(t)
	if c.tunnel == nil {
		// Opening failed earlier, or hangs (a server or network that swallows everything): lookups are still wanted. One that hung
		// blocked every lookup of the phone until it gave up.
		if (!c.opening || t-c.openAt > c.o.openLimit()) && len(c.pending) > 0 {
			c.queued = c.queued[:0]
			for _, p := range c.pending {
				c.queued = append(c.queued, p.q)
				p.sentAt = t
			}
			c.startLocked()
		}
		c.mu.Unlock()
		c.o.forget(gone)
		return
	}
	var probe *dnsPending
	suspect := false
	keep := int64(dnsKeepaliveMs)
	if t-c.lastAsk < dnsBusyMs {
		keep = dnsKeepBusyMs
	}
	for _, p := range c.pending {
		if p.probe {
			probe = p
			continue
		}
		if c.lastRx < p.sentAt && t-p.sentAt >= dnsSuspectMs {
			suspect = true
		}
		if !p.retried && !p.done.isDone() && t-p.sentAt >= dnsRetryMs {
			resend = append(resend, p)
		}
	}
	if probe != nil {
		if c.lastRx < probe.sentAt && t-probe.sentAt >= dnsProbeFailMs {
			dead = true
		}
	} else if suspect || (len(c.pending) == 0 && t-max64(c.lastRx, c.lastTx) >= keep) {
		needProbe = true
	}
	for _, p := range resend {
		p.retried = true
	}
	c.mu.Unlock()
	c.o.forget(gone)
	if dead {
		c.rebuild(true)
		return
	}
	if needProbe {
		c.submit(&dnsPending{from: c.dIP, at: t, q: dnsProbeQuery(), probe: true, done: &doneFlag{}})
	}
	for _, p := range resend {
		c.resubmit(p)
	}
}

func (c *dnsChan) resubmit(p *dnsPending) {
	t := nowMs()
	c.mu.Lock()
	tun := c.tunnel
	if tun == nil {
		c.mu.Unlock()
		return
	}
	p.sentAt = t
	p.tries++
	c.lastTx = t
	c.mu.Unlock()
	go func() {
		if tun.send(p.q) != nil {
			c.dropped(tun)
		}
	}()
}

// rebuild throws the current tunnel away and opens a new one; queries still wanted are sent again on it.
func (c *dnsChan) rebuild(keepQueries bool) {
	if c.o.isStopped() {
		return
	}
	t := nowMs()
	var forgetKeys []string
	c.mu.Lock()
	old := c.tunnel
	c.tunnel = nil
	c.queued = nil
	for k, p := range c.pending {
		if !keepQueries || p.probe || p.tries >= dnsMaxTries || t-p.at > dnsPendingMs {
			delete(c.pending, k)
			if p.qk != "" && p.ip != 0 {
				forgetKeys = append(forgetKeys, p.qk)
			}
			continue
		}
		p.sentAt = t
		p.retried = false
		c.queued = append(c.queued, p.q)
	}
	c.lastRx, c.lastTx = t, t
	// after a network change also when one is being opened: that one belongs to the old network
	if !keepQueries || !c.opening && len(c.queued) > 0 {
		c.startLocked()
	}
	c.mu.Unlock()
	c.o.forget(forgetKeys)
	if old != nil {
		go old.close() // can wait on a dead path
	}
}

// dropped: writing to / reading from the current tunnel failed.
func (c *dnsChan) dropped(t udpTunnel) {
	c.mu.Lock()
	cur := c.tunnel == t
	c.mu.Unlock()
	if cur {
		c.rebuild(true)
	} else {
		t.close()
	}
}

func (c *dnsChan) openAndRead(no int) {
	t, err := c.o.st.up.openUDP(ipString(c.dIP), 53)
	if err != nil {
		c.mu.Lock()
		if no == c.openNo {
			c.opening = false
			c.queued = nil
		}
		c.mu.Unlock()
		return // tick() tries again while queries are still wanted
	}
	if c.o.isStopped() {
		c.mu.Lock()
		c.opening = false
		c.mu.Unlock()
		t.close()
		return
	}
	c.mu.Lock()
	if no != c.openNo {
		c.mu.Unlock()
		t.close()
		return
	}
	c.tunnel = t
	c.opening = false
	n := nowMs()
	c.lastRx, c.lastTx = n, n
	q := c.queued
	c.queued = nil
	c.mu.Unlock()
	func() {
		for _, d := range q {
			if t.send(d) != nil {
				return
			}
		}
		for {
			d, err := t.recv()
			if err != nil || d == nil {
				return
			}
			c.deliver(d)
		}
	}()
	c.mu.Lock()
	cur := c.tunnel == t
	c.mu.Unlock()
	if cur && !c.o.isStopped() {
		c.rebuild(true)
	} else {
		t.close()
	}
}

func (c *dnsChan) deliver(d []byte) {
	if len(d) < 12 {
		return
	}
	k := dnsKeyOf(d)
	c.mu.Lock()
	c.lastRx = nowMs()
	c.o.failed.Store(0)
	p := c.pending[k]
	delete(c.pending, k)
	c.mu.Unlock()
	if p == nil || !p.done.claim() { // unknown, or the other resolver answered first
		return
	}
	o := c.o
	t := nowMs()
	cut := false
	if len(d) > dnsMaxReply {
		qe := dnsQuestionEnd(d)
		tr := append([]byte(nil), d[:qe]...)
		tr[2] |= 0x02 // TC
		for i := 6; i < 12; i++ {
			tr[i] = 0
		}
		d = tr
		cut = true
	}
	if p.qk != "" {
		o.mu.Lock()
		cacheOn := o.cacheOn
		o.mu.Unlock()
		if !cut && cacheOn {
			o.store(p.qk, d, t)
		}
		o.mu.Lock()
		delete(o.refreshing, p.qk)
		f := o.flights[p.qk]
		delete(o.flights, p.qk)
		var ws []dnsWaiter
		if f != nil {
			ws = f.extra
			f.extra = nil
		}
		o.mu.Unlock()
		for _, w := range ws {
			cp := append([]byte(nil), d...)
			cp[0], cp[1] = w.id0, w.id1
			cp[2] = cp[2]&^1 | w.rd
			o.st.addDown(len(cp))
			o.st.sendUDP(w.dIP, 53, w.ip, w.port, cp)
		}
	}
	if p.ip == 0 { // background refresh / probe: nobody is waiting
		return
	}
	o.st.addDown(len(d))
	o.st.sendUDP(p.from, 53, p.ip, p.port, d)
}

func (c *dnsChan) closeNow() {
	c.mu.Lock()
	t := c.tunnel
	c.tunnel = nil
	c.mu.Unlock()
	if t != nil {
		t.close()
	}
}
