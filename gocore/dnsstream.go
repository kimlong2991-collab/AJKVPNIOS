package ajkcore

import (
	"errors"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// dnsStream is the AJKDNS / AJKDNS2 client stream: the AJK handshake / framing are unchanged, only the byte stream is DNS.
// Wire compatible with ajk/dns.py + ajk/dns2.py (port of DnsStream.java, same constants and loss recovery):
//
//	AJKDNS  (type=dns)   query <base32(sid|seq|ack|flags|data) in labels>.t.<zone>             TXT or DNSKEY
//	AJKDNS2 (type=dns2)  query <base32(sid|seq|ack|flags|data) in labels>.<tag>.<decoy domain> TXT or DNSKEY
//
// Reliable engine: cumulative ACK + SACK ranges, RACK loss detection, tail-loss probes, RTO as last resort,
// per chunk RTT samples, loss-rate based window, poll pipe sized from measured rate x RTT.
const (
	dsWindow    = 512
	dsCwnd0     = 24.0
	dsCwndMin   = 16.0
	dsBurst     = 32
	dsPipe      = 1024.0
	dsPipe0     = 16.0
	dsEdnsSize  = 1232
	dsMaxRetry  = 40
	dsLateMax   = 4096
	dsSackBlks  = 40
	dsRto0      = 0.50
	dsRtoMin    = 0.20
	dsRtoMax    = 2.0
	dsPoll      = 0.05
	dsHold      = 0.25
	dsStale     = 90.0 // silent this long: fail so the app opens a fresh connection (was 300 s: a dead one hung 5 minutes)
	dsLossCut   = 0.03
	dsCaGain    = 0.25
	dsMask      = 0xffffffff
	dsFlagData  = 0x01
	dsFlagAck   = 0x02
	dsFlagFin   = 0x04
	dsFlagSack  = 0x08
	dsInfl      = 0
	dsSacked    = 1
	dsLost      = 2
	qtTXT       = 16
	qtDNSKEY    = 48
	qtNULL      = 10 // raw bytes, no base64 (fastest)
	dnskeyProto = 3
	dnskeyAlgo  = 253
)

const dsB32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

var dsFakeHosts = []string{"googleapis.com", "gstatic.com", "cloudflare.com", "akamaiedge.net",
	"fastly.net", "msedge.net", "amazonaws.com", "office.net", "apple.com", "icloud.com"}

type dsRec struct {
	data  []byte
	sent  float64
	tries int
	state int
}

type dsOut struct {
	pkt  []byte
	txid int
}

type dsPacket struct {
	sid   []byte
	seq   int
	ack   int
	flags int
	data  []byte
}

type dnsStream struct {
	sid   []byte
	dns2  bool
	zone  string
	tag   string
	qtype int
	chunk int
	udp   *net.UDPConn
	m     monitor
	wake  *wakeFlag

	// guarded by m.mu
	rx                                      []byte
	rxNext                                  int
	late                                    map[int][]byte
	pending                                 map[int]*dsRec
	una, sndNew, txNext                     int
	inflight, nsack                         int
	rtq                                     intDeque
	hiSack                                  int
	cwnd, ssthresh                          float64
	srtt, rttvar, minRtt, minRttAt, rttFast float64
	rackSent                                float64
	reoN                                    int
	lastSpur                                float64
	sackPeer                                bool
	lastAck                                 float64
	backoff                                 int
	lastScan, lastProbe                     float64
	epStart                                 float64
	epAcked, epLost                         int
	rates                                   []float64
	dupAck, dups                            int
	pollTimes                               map[int]float64
	pollOrder                               []int
	txidNext                                int
	pollRtt, pollMin, pollMinAt             float64
	pipe, pipePeak, peakT, winT0, ratePrev  float64
	winCnt                                  int
	lastDataRx, lastPoll, lastAct           float64
	outbox                                  []dsOut
	eof, dead, closed, finSent              bool
	err                                     error
	lastRx                                  float64
}

func newDnsStream(p *Profile) (*dnsStream, error) {
	d := &dnsStream{dns2: p.isDns2(), wake: newWakeFlag()}
	var err error
	if d.dns2 {
		if d.tag, err = dsNormTag(p.Host); err != nil {
			return nil, err
		}
		d.chunk = dsMaxChunkDns2(d.tag)
	} else {
		if d.zone, err = dsNormZone(p.Host); err != nil {
			return nil, err
		}
		d.chunk = dsMaxChunk(d.zone)
	}
	switch strings.ToLower(p.DnsType) {
	case "dnskey":
		d.qtype = qtDNSKEY
	case "null":
		d.qtype = qtNULL
	default:
		d.qtype = qtTXT
	}
	addr := stripBrackets(strings.TrimSpace(p.dnsHost()))
	port := p.dnsPort()
	if addr == "" || port < 1 || port > 65535 {
		return nil, ajkErr("bad DNS resolver address")
	}
	ua, err := net.ResolveUDPAddr("udp", net.JoinHostPort(addr, strconv.Itoa(port)))
	if err != nil {
		return nil, ajkErr("bad DNS resolver address")
	}
	conn, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		return nil, ajkErr("DNS socket failed: " + describeNetErr(err))
	}
	_ = conn.SetReadBuffer(1 << 20)
	d.udp = conn
	d.sid = randBytes(4)
	t := nowSec()
	d.late = map[int][]byte{}
	d.pending = map[int]*dsRec{}
	d.hiSack = -1
	d.cwnd, d.ssthresh = dsCwnd0, dsWindow
	d.srtt, d.minRtt, d.rttFast = -1, -1, -1
	d.dupAck = -1
	d.pollTimes = map[int]float64{}
	d.txidNext = randIntn(0x10000)
	d.pollRtt, d.pollMin = -1, -1
	d.pipe = dsPipe0
	d.lastRx, d.lastAck, d.epStart, d.lastAct = t, t, t, t
	go d.recvLoop()
	go d.sendLoop()
	return d, nil
}

// ------------------------------------------------------------------ names

func dsNormZone(raw string) (string, error) {
	z := strings.Trim(strings.TrimSpace(raw), ".")
	bad := ajkErr("DNS zone is invalid (set host to the delegated zone)")
	if z == "" || len(z) > 200 || strings.Contains(z, "..") {
		return "", bad
	}
	for _, c := range z {
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return "", bad
		}
	}
	return strings.ToLower(z), nil
}

func dsNormTag(raw string) (string, error) {
	t := strings.ToLower(strings.TrimSpace(raw))
	ok := len(t) >= 3 && len(t) <= 16
	for _, c := range t {
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			ok = false
		}
	}
	if !ok {
		return "", ajkErr("AJKDNS2 tag is invalid (set Host to the tag from your link: 3-16 lowercase letters/digits)")
	}
	return t, nil
}

func ceilDiv(a, b int) int { return (a + b - 1) / b }

func dsMaxChunk(zone string) int {
	budget := 250 - len(zone) - 3
	for d := 120; d > 0; d-- {
		b := ((13+d)*8 + 4) / 5
		labels := (b + 59) / 60
		if b+labels-1 <= budget {
			return d
		}
	}
	return 16
}

func dsMaxChunkDns2(tag string) int {
	maxHost := 0
	for _, h := range dsFakeHosts {
		if len(h) > maxHost {
			maxHost = len(h)
		}
	}
	budget := 250 - len(tag) - (maxHost + 2) - 2
	for d := 120; d > 0; d-- {
		b := ceilDiv((13+d)*8, 5)
		labels := ceilDiv(b, 60)
		if b+labels-1 <= budget {
			return d
		}
	}
	return 16
}

func dsB32Encode(d []byte) []byte {
	sb := make([]byte, 0, (len(d)*8+4)/5)
	bits, nbits := 0, 0
	for _, b := range d {
		bits = (bits<<8 | int(b)) & 0xffffff
		nbits += 8
		for nbits >= 5 {
			nbits -= 5
			sb = append(sb, dsB32[(bits>>nbits)&31])
		}
	}
	if nbits > 0 {
		sb = append(sb, dsB32[(bits<<(5-nbits))&31])
	}
	return sb
}

func (d *dnsStream) qname(raw []byte) []byte {
	b := dsB32Encode(raw)
	if d.dns2 {
		for i, c := range b {
			if c >= 'A' && c <= 'Z' {
				b[i] = c + 32
			}
		}
	}
	sb := make([]byte, 0, len(b)+48)
	for i := 0; i < len(b); i += 60 {
		if i > 0 {
			sb = append(sb, '.')
		}
		e := i + 60
		if e > len(b) {
			e = len(b)
		}
		sb = append(sb, b[i:e]...)
	}
	if d.dns2 {
		sb = append(sb, '.')
		sb = append(sb, d.tag...)
		sb = append(sb, '.')
		sb = append(sb, dsFakeHosts[randIntn(len(dsFakeHosts))]...)
	} else {
		sb = append(sb, ".t."...)
		sb = append(sb, d.zone...)
	}
	return sb
}

func dsEncName(name []byte) ([]byte, error) {
	out := make([]byte, 0, len(name)+2)
	for _, label := range strings.Split(string(name), ".") {
		if label == "" {
			continue
		}
		if len(label) > 63 {
			return nil, ajkErr("DNS label too long")
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0), nil
}

func dsSkipName(d []byte, start int) (int, error) {
	off := start
	if off+1 < len(d) && d[off]&0xc0 == 0xc0 {
		return off + 2, nil
	}
	jumps := 0
	for {
		if off >= len(d) {
			return 0, ajkErr("bad DNS name")
		}
		n := int(d[off])
		if n&0xc0 == 0xc0 {
			if off+1 >= len(d) {
				return 0, ajkErr("bad DNS pointer")
			}
			off = (n&0x3f)<<8 | int(d[off+1])
			jumps++
			if jumps > 16 || off >= len(d) {
				return 0, ajkErr("bad DNS pointer")
			}
			continue
		}
		off++
		if n == 0 {
			return off, nil
		}
		if n&0xc0 != 0 || off+n > len(d) {
			return 0, ajkErr("bad DNS name")
		}
		off += n
	}
}

func (d *dnsStream) query(txid int, qname []byte) ([]byte, error) {
	name, err := dsEncName(qname)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 12+len(name)+4+11)
	put16(out, 0, txid&0xffff)
	put16(out, 2, 0x0100) // RD
	put16(out, 4, 1)      // QD
	put16(out, 10, 1)     // AR: EDNS0 OPT
	copy(out[12:], name)
	put16(out, 12+len(name), d.qtype)
	put16(out, 14+len(name), 1) // IN
	o := 16 + len(name)         // OPT: root, type 41, class = UDP size, ttl 0, rdlen 0
	out[o] = 0
	put16(out, o+1, 41)
	put16(out, o+3, dsEdnsSize)
	return out, nil
}

// parseAnswer returns the AJK packet text from the first usable answer, or nil when the DNS answer is not ours.
func (d *dnsStream) parseAnswer(b []byte) []byte {
	if len(b) < 12 {
		return nil
	}
	flags, qd, an := u16(b, 2), u16(b, 4), u16(b, 6)
	if flags&0x8000 == 0 || an < 1 {
		return nil
	}
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		if off, err = dsSkipName(b, off); err != nil {
			return nil
		}
		off += 4
	}
	for i := 0; i < an; i++ {
		if off, err = dsSkipName(b, off); err != nil {
			return nil
		}
		if off+10 > len(b) {
			return nil
		}
		typ, rdlen := u16(b, off), u16(b, off+8)
		off += 10
		end := off + rdlen
		if end > len(b) {
			end = len(b)
		}
		if typ == qtTXT && d.qtype == qtTXT && off < end {
			var txt []byte
			for o := off; o < end; {
				n := int(b[o])
				if o+1+n > end {
					break
				}
				txt = append(txt, b[o+1:o+1+n]...)
				o += 1 + n
			}
			if len(txt) > 0 {
				return txt
			}
		}
		if typ == qtDNSKEY && d.qtype == qtDNSKEY && off+4 < end && int(b[off+2]) == dnskeyProto && int(b[off+3]) == dnskeyAlgo {
			return append([]byte(nil), b[off+4:end]...)
		}
		if typ == qtNULL && d.qtype == qtNULL && off < end {
			return append([]byte(nil), b[off:end]...)
		}
		off = end
	}
	return nil
}

// ------------------------------------------------------------------ packets

func (d *dnsStream) mkpkt(seq, ack, flags int, data []byte) []byte {
	out := make([]byte, 13+len(data))
	copy(out, d.sid)
	put32(out, 4, uint32(seq&dsMask))
	put32(out, 8, uint32(ack&dsMask))
	out[12] = byte(flags)
	copy(out[13:], data)
	return out
}

func dsParsePkt(raw []byte) (dsPacket, error) {
	if len(raw) < 13 {
		return dsPacket{}, ajkErr("short AJKDNS packet")
	}
	return dsPacket{sid: raw[0:4], seq: int(u32(raw, 4)), ack: int(u32(raw, 8)), flags: int(raw[12]), data: raw[13:]}, nil
}

// ------------------------------------------------------------------ reliable engine (m.mu held)

func (d *dnsStream) onPacket(p dsPacket, txid int) {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if d.closed || d.dead || string(p.sid) != string(d.sid) {
		return
	}
	t := nowSec()
	var sack []byte
	if p.flags&dsFlagSack != 0 && p.flags&dsFlagData == 0 {
		sack = p.data
	}
	if len(sack) > 0 {
		d.sackPeer = true
	}
	if p.ack != 0 || len(sack) > 0 {
		d.onAck(p.ack, sack, t)
	}
	if p.flags&dsFlagData != 0 {
		d.lastDataRx, d.lastAct = t, t
		if p.seq == d.rxNext {
			d.rx = append(d.rx, p.data...)
			d.rxNext = (d.rxNext + 1) & dsMask
			for {
				nx, ok := d.late[d.rxNext]
				if !ok {
					break
				}
				delete(d.late, d.rxNext)
				d.rx = append(d.rx, nx...)
				d.rxNext = (d.rxNext + 1) & dsMask
			}
		} else if p.seq > d.rxNext && len(d.late) < dsLateMax {
			d.late[p.seq] = append([]byte(nil), p.data...)
		}
	}
	if p.flags&dsFlagFin != 0 {
		d.eof = true
	}
	d.lastRx = t
	d.afterAnswer(p.flags, txid, t)
	d.m.broadcastLocked()
}

func (d *dnsStream) got(r *dsRec, t float64, samples *[]float64) {
	if r.tries == 1 {
		*samples = append(*samples, r.sent)
		if r.sent > d.rackSent {
			d.rackSent = r.sent
		}
	} else if t-r.sent < 0.5*math.Max(d.minRtt, 0) {
		d.spurious(t)
	}
}

func (d *dnsStream) spurious(t float64) {
	if d.reoN < 6 {
		d.reoN++
	}
	d.lastSpur = t
}

func (d *dnsStream) srttOr(def float64) float64 {
	if d.srtt < 0 {
		return def
	}
	return d.srtt
}

func (d *dnsStream) onAck(ack int, sack []byte, t float64) bool {
	newly := 0
	var samples []float64
	top := ack
	if d.sndNew < top {
		top = d.sndNew
	}
	if top > d.una {
		for s := d.una; s < top; s++ {
			r, ok := d.pending[s]
			if !ok {
				continue
			}
			delete(d.pending, s)
			switch r.state {
			case dsInfl:
				d.inflight--
				newly++
				d.got(r, t, &samples)
			case dsLost:
				newly++
				d.spurious(t)
			default:
				d.nsack--
			}
		}
		d.una = top
	}
	if len(sack) > 0 {
		pos := ack
		for i := 0; i+1 < len(sack); i += 2 {
			start := pos + int(sack[i])
			end := start + int(sack[i+1])
			pos = end
			lo, hi := start, end
			if d.una > lo {
				lo = d.una
			}
			if d.sndNew < hi {
				hi = d.sndNew
			}
			for s := lo; s < hi; s++ {
				r, ok := d.pending[s]
				if !ok || r.state == dsSacked {
					continue
				}
				if r.state == dsInfl {
					d.inflight--
					d.got(r, t, &samples)
				} else {
					d.spurious(t)
				}
				r.state = dsSacked
				d.nsack++
				newly++
				if s > d.hiSack {
					d.hiSack = s
				}
			}
		}
	}
	if len(samples) > 0 {
		if d.sackPeer {
			for _, s := range samples {
				d.rttSample(t - s)
			}
		} else {
			mx := samples[0]
			for _, s := range samples {
				if s > mx {
					mx = s
				}
			}
			d.rttSample(t - mx)
		}
	}
	if newly > 0 {
		d.lastAck = t
		d.backoff = 0
		d.epAcked += newly
		d.dups = 0
		if float64(d.inflight+newly) >= 0.5*d.cwnd {
			qd := d.qdelay()
			base := math.Max(d.minRtt, 0)
			if d.cwnd < d.ssthresh {
				if qd > math.Max(0.008, base*0.25) {
					d.ssthresh = d.cwnd
				} else {
					d.cwnd = math.Min(dsWindow, d.cwnd+float64(newly))
				}
			} else if qd <= math.Max(0.02, base*0.5) {
				d.cwnd = math.Min(dsWindow, d.cwnd+float64(newly)*dsCaGain)
			}
		}
	} else if len(sack) == 0 && d.inflight > 0 {
		d.dupAckCheck(ack, t)
	}
	if len(sack) > 0 {
		d.detectLoss(t)
	}
	d.epoch(t)
	return newly > 0
}

func (d *dnsStream) dupAckCheck(ack int, t float64) {
	hole, ok := d.pending[d.una]
	if !ok || hole.state != dsInfl || ack != d.una {
		return
	}
	if ack == d.dupAck {
		d.dups++
		if d.dups >= 3 && t-hole.sent >= math.Max(0.04, 1.1*d.srttOr(dsRto0)+0.02) {
			hole.state = dsLost
			d.inflight--
			d.rtq.addLast(d.una)
			d.epLost++
			d.dups = 0
		}
	} else {
		d.dupAck = ack
		d.dups = 1
	}
}

func (d *dnsStream) reo() float64 {
	mr := d.minRtt
	if mr < 0 {
		mr = 0.02
	}
	base := mr / 4.0
	return math.Min(math.Max(0.004, base*float64(1+d.reoN)), math.Max(0.02, d.srttOr(0.02)))
}

func (d *dnsStream) detectLoss(t float64) {
	if d.hiSack <= d.una || d.rackSent <= 0 || t-d.lastScan < 0.002 {
		return
	}
	d.lastScan = t
	lim := d.rackSent - d.reo()
	lost := 0
	for s := d.una; s < d.hiSack; s++ {
		r, ok := d.pending[s]
		if !ok || r.state != dsInfl {
			continue
		}
		if r.sent > lim {
			if r.tries == 1 {
				break
			}
			continue
		}
		r.state = dsLost
		d.inflight--
		d.rtq.addLast(s)
		lost++
	}
	d.epLost += lost
}

func (d *dnsStream) epoch(t float64) {
	dt := t - d.epStart
	if dt < math.Max(0.03, d.srttOr(dsRto0)) {
		return
	}
	if d.reoN > 0 && t-d.lastSpur > 20*d.srttOr(dsRto0)+1.0 {
		d.reoN--
		d.lastSpur = t
	}
	tot := d.epAcked + d.epLost
	if d.epAcked >= 8 {
		d.rates = append(d.rates, float64(d.epAcked)/dt)
		if len(d.rates) > 6 {
			d.rates = d.rates[len(d.rates)-6:]
		}
	}
	base := math.Max(d.minRtt, 0)
	if tot >= 12 && float64(d.epLost)/float64(tot) > dsLossCut {
		rate := float64(d.epLost) / float64(tot)
		d.cwnd = math.Max(dsCwndMin, d.cwnd*(1.0-math.Min(0.5, rate)))
		d.ssthresh = d.cwnd
	} else if len(d.rates) > 0 && d.qdelay() > math.Max(0.012, base*0.3) {
		mx := 0.0
		for _, r := range d.rates {
			mx = math.Max(mx, r)
		}
		target := math.Max(dsCwndMin, mx*base*1.3+4)
		if d.cwnd > target {
			d.cwnd = math.Max(target, d.cwnd*0.7)
		}
		d.ssthresh = math.Min(d.ssthresh, d.cwnd)
	}
	d.epStart = t
	d.epAcked, d.epLost = 0, 0
}

func (d *dnsStream) pto() float64 {
	if d.srtt < 0 {
		return 0.35
	}
	return math.Max(0.06, 2*d.srtt+4*d.rttvar+0.03)
}

func (d *dnsStream) probe(t float64) {
	type pr struct {
		s int
		r *dsRec
	}
	var inf []pr
	for s := d.una; s < d.sndNew; s++ {
		if r, ok := d.pending[s]; ok && r.state == dsInfl {
			inf = append(inf, pr{s, r})
		}
	}
	n := len(inf)
	if n > 4 {
		n = 4
	}
	for k := 0; k < n; k++ {
		best := -1
		for j := range inf {
			if inf[j].r.state == dsInfl && (best < 0 || inf[j].r.sent < inf[best].r.sent) {
				best = j
			}
		}
		if best < 0 {
			break
		}
		inf[best].r.state = dsLost
		d.inflight--
		d.rtq.addFirst(inf[best].s)
	}
	d.lastProbe = t
}

func (d *dnsStream) onRto(t float64) {
	for s := d.una; s < d.sndNew; s++ {
		if r, ok := d.pending[s]; ok && r.state == dsInfl {
			r.state = dsLost
			d.inflight--
			d.rtq.addLast(s)
		}
	}
	if d.backoff < 4 {
		d.backoff++
	}
	d.lastAck = t
	d.ssthresh = math.Max(dsCwndMin, d.cwnd*0.8)
	d.cwnd = math.Max(dsCwndMin, d.cwnd*0.4)
}

func (d *dnsStream) rttSample(r float64) {
	if r < 0 {
		return
	}
	if d.srtt < 0 {
		d.srtt = r
		d.rttvar = r / 2
	} else {
		d.rttvar = 0.75*d.rttvar + 0.25*math.Abs(d.srtt-r)
		d.srtt = 0.875*d.srtt + 0.125*r
	}
	if d.rttFast < 0 {
		d.rttFast = r
	} else {
		d.rttFast = 0.7*d.rttFast + 0.3*r
	}
	t := nowSec()
	if d.minRtt < 0 || r < d.minRtt || t-d.minRttAt > 10.0 {
		d.minRtt = r
		d.minRttAt = t
	}
}

func (d *dnsStream) qdelay() float64 {
	if d.rttFast < 0 || d.minRtt < 0 {
		return 0
	}
	return math.Max(0, d.rttFast-d.minRtt)
}

func (d *dnsStream) rto() float64 {
	base := dsRto0
	if d.srtt >= 0 {
		base = math.Max(dsRtoMin, math.Min(dsRtoMax, d.srtt+math.Max(4*d.rttvar, 0.02)+0.03))
	}
	return math.Min(dsRtoMax*2, base*float64(int(1)<<d.backoff))
}

func (d *dnsStream) due(limit int, t float64) [][]byte {
	var out [][]byte
	if d.dead {
		return out
	}
	if d.inflight > 0 {
		idle := t - d.lastAck
		if idle >= d.rto() {
			d.onRto(t)
		} else if idle >= d.pto() && t-d.lastProbe >= d.pto() && d.rtq.empty() {
			d.probe(t)
		}
	}
	if d.hiSack > d.una {
		d.detectLoss(t)
	}
	for len(out) < limit {
		s, ok := d.rtq.peekFirst()
		if !ok {
			break
		}
		r, ok := d.pending[s]
		if !ok || r.state != dsLost {
			d.rtq.pollFirst()
			continue
		}
		if float64(d.inflight) >= d.cwnd && d.inflight > 0 {
			break
		}
		d.rtq.pollFirst()
		if r.tries >= dsMaxRetry {
			// only fatal when the peer has really gone quiet; while it still answers keep repairing
			if t-d.lastRx > 20.0 {
				d.failLocked("AJKDNS retransmit limit reached")
				return out
			}
			r.tries = dsMaxRetry - 10
		}
		if d.inflight == 0 {
			d.lastAck = t
		}
		r.state = dsInfl
		r.sent = t
		r.tries++
		d.inflight++
		out = append(out, d.mkpkt(s, d.rxNext, dsFlagData|dsFlagAck, r.data))
	}
	for d.sndNew < d.txNext && float64(d.inflight) < d.cwnd && len(out) < limit {
		s := d.sndNew
		r, ok := d.pending[s]
		if !ok {
			break
		}
		if d.inflight == 0 {
			d.lastAck = t
		}
		r.state = dsInfl
		r.sent = t
		r.tries = 1
		d.inflight++
		d.sndNew++
		out = append(out, d.mkpkt(s, d.rxNext, dsFlagData|dsFlagAck, r.data))
	}
	return out
}

func (d *dnsStream) sackPayload() []byte {
	if len(d.late) == 0 {
		return nil
	}
	keys := make([]int, 0, len(d.late))
	for k := range d.late {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	var out []byte
	pos, start, prev := d.rxNext, -1, -1
	blocks := 0
	for _, s := range keys {
		if start >= 0 && s == prev+1 && prev-start < 254 {
			prev = s
			continue
		}
		if start >= 0 {
			out = append(out, byte(start-pos), byte(prev-start+1))
			pos = prev + 1
			blocks++
			if blocks >= dsSackBlks {
				return out
			}
		}
		if s-pos > 255 {
			return out
		}
		start, prev = s, s
	}
	if start >= 0 {
		out = append(out, byte(start-pos), byte(prev-start+1))
	}
	return out
}

func (d *dnsStream) ackOnly() []byte {
	if sk := d.sackPayload(); len(sk) > 0 {
		return d.mkpkt(d.txNext, d.rxNext, dsFlagAck|dsFlagSack, sk)
	}
	return d.mkpkt(d.txNext, d.rxNext, dsFlagAck, nil)
}

func (d *dnsStream) pollsOut(t float64) int {
	rtt := d.pollRtt
	if rtt < 0 {
		rtt = 0.15
	}
	busy := t-d.lastDataRx < 0.5
	lim := t - (dsHold + 2*rtt + 0.1)
	if busy {
		lim = t - (2*rtt + 0.06)
	}
	for len(d.pollOrder) > 0 {
		first := d.pollOrder[0]
		tm, ok := d.pollTimes[first]
		if !ok {
			d.pollOrder = d.pollOrder[1:]
			continue
		}
		if tm >= lim {
			break
		}
		delete(d.pollTimes, first)
		d.pollOrder = d.pollOrder[1:]
	}
	return len(d.pollTimes)
}

func (d *dnsStream) newPoll(t float64) dsOut {
	d.txidNext = (d.txidNext + 1) & 0xffff
	// After 65536 polls the transaction id wraps. Reusing one still waiting gave the old queue slot a new time and kept
	// later expired polls counted as "in flight", so fewer polls went out the longer the connection ran.
	for i := 0; i < 64; i++ {
		if _, busy := d.pollTimes[d.txidNext]; !busy {
			break
		}
		d.txidNext = (d.txidNext + 1) & 0xffff
	}
	d.pollTimes[d.txidNext] = t
	d.pollOrder = append(d.pollOrder, d.txidNext)
	return dsOut{pkt: d.ackOnly(), txid: d.txidNext}
}

func (d *dnsStream) afterAnswer(flags, txid int, t float64) {
	t0, had := d.pollTimes[txid]
	delete(d.pollTimes, txid)
	if had && flags&dsFlagData != 0 {
		r := t - t0
		if d.pollRtt < 0 {
			d.pollRtt = r
		} else {
			d.pollRtt = 0.9*d.pollRtt + 0.1*math.Min(r, 2*d.pollRtt+0.05)
		}
		if d.pollMin < 0 || r < d.pollMin || t-d.pollMinAt > 10.0 {
			d.pollMin = r
			d.pollMinAt = t
		}
	}
	if flags&dsFlagData != 0 {
		d.lastPoll = t
		d.winCnt++
		pm := d.pollMin
		if pm < 0 {
			pm = 0.05
		}
		span := t - d.winT0
		if span >= math.Max(0.02, pm) {
			rate := float64(d.winCnt) / span
			best := math.Max(rate, 0.8*d.ratePrev)
			d.ratePrev = rate
			d.winT0 = t
			d.winCnt = 0
			tgt := 1.6*best*pm + 16.0
			d.pipePeak = math.Max(tgt, d.pipePeak*math.Pow(0.5, (t-d.peakT)/4.0))
			d.peakT = t
			d.pipe = math.Min(dsPipe, math.Max(dsPipe0, math.Max(tgt, 0.6*d.pipePeak)))
		}
		room := int(d.pipe) - d.pollsOut(t)
		for i := 0; i < room; i++ {
			d.outbox = append(d.outbox, d.newPoll(t))
		}
	}
	if len(d.late) > 0 && d.pollsOut(t) < 1 {
		d.outbox = append(d.outbox, d.newPoll(t))
	}
}

func (d *dnsStream) fail(e error) {
	d.m.mu.Lock()
	if d.err == nil {
		d.err = e
	}
	d.dead, d.eof = true, true
	d.m.broadcastLocked()
	d.m.mu.Unlock()
}

func (d *dnsStream) failLocked(msg string) {
	if d.err == nil {
		d.err = ajkErr(msg)
	}
	d.dead, d.eof = true, true
}

// pollGap: idle streams poll less, so many idle connections do not flood the resolver (which then rate-limits).
func (d *dnsStream) pollGap(t float64) float64 {
	idle := t - d.lastAct
	if idle < 5.0 {
		return dsPoll
	}
	if idle < 30.0 {
		return 0.10
	}
	return 0.20 // below HOLD: the server never waits long for a poll to answer
}

func (d *dnsStream) dueLocked() []dsOut {
	var out []dsOut
	if d.dead {
		return out
	}
	t := nowSec()
	for _, p := range d.due(dsBurst, t) {
		out = append(out, dsOut{pkt: p, txid: -1})
	}
	out = append(out, d.outbox...)
	d.outbox = d.outbox[:0]
	if t-d.lastDataRx > 2.0 {
		d.pipe = dsPipe0
	}
	if t-d.lastPoll >= d.pollGap(t) && d.pollsOut(t) < 2 {
		d.lastPoll = t
		out = append(out, d.newPoll(t))
	} else if len(d.late) > 0 && t-d.lastPoll >= 0.02 && d.pollsOut(t) < 2 {
		d.lastPoll = t
		out = append(out, d.newPoll(t))
	}
	if !d.finSent && d.closed {
		d.finSent = true
		out = append(out, dsOut{pkt: d.mkpkt(d.txNext, d.rxNext, dsFlagAck|dsFlagFin, nil), txid: -1})
	}
	if t-d.lastRx > dsStale {
		d.failLocked("AJKDNS peer is silent")
	}
	return out
}

// ------------------------------------------------------------------ io loops

func (d *dnsStream) sendOut(o dsOut) {
	txid := o.txid
	if txid < 0 {
		txid = randIntn(0x10000)
	}
	wire, err := d.query(txid, d.qname(o.pkt))
	if err != nil {
		d.fail(err)
		return
	}
	_, _ = d.udp.Write(wire)
}

func (d *dnsStream) sendLoop() {
	for {
		d.m.mu.Lock()
		if d.closed || d.dead {
			d.m.mu.Unlock()
			return
		}
		out := d.dueLocked()
		d.m.broadcastLocked()
		d.m.mu.Unlock()
		for _, o := range out {
			d.sendOut(o)
		}
		d.wake.wait(15 * time.Millisecond)
	}
}

func (d *dnsStream) recvLoop() {
	buf := make([]byte, 4096)
	for {
		n, err := d.udp.Read(buf)
		if err != nil {
			d.m.mu.Lock()
			c := d.closed
			d.m.mu.Unlock()
			if !c {
				if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EINTR) {
					time.Sleep(100 * time.Millisecond) // ICMP unreachable: keep going
					continue
				}
				d.fail(ajkErr("DNS receive failed: " + describeNetErr(err)))
			}
			return
		}
		d.handle(buf[:n])
	}
}

func (d *dnsStream) handle(b []byte) {
	if len(b) < 2 {
		return
	}
	txt := d.parseAnswer(b)
	if txt == nil {
		return
	}
	raw := txt
	if d.qtype != qtNULL {
		var err error
		if raw, err = base64Decode(txt); err != nil {
			return
		}
	}
	p, err := dsParsePkt(raw)
	if err != nil {
		return
	}
	d.onPacket(p, u16(b, 0))
	d.wake.set()
}

// ------------------------------------------------------------------ stream

func (d *dnsStream) readFull(n int) ([]byte, error) {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.waitLocked(func() bool { return len(d.rx) >= n || d.eof || d.dead || d.closed }, time.Time{})
	if len(d.rx) < n {
		if d.err != nil {
			return nil, d.err
		}
		return nil, errEOF
	}
	out := append([]byte(nil), d.rx[:n]...)
	d.rx = d.rx[n:]
	if len(d.rx) == 0 {
		d.rx = nil
	}
	d.m.broadcastLocked()
	return out, nil
}

func (d *dnsStream) write(b []byte) error {
	for i := 0; i < len(b); i += d.chunk {
		e := i + d.chunk
		if e > len(b) {
			e = len(b)
		}
		data := append([]byte(nil), b[i:e]...)
		d.m.mu.Lock()
		d.m.waitLocked(func() bool {
			return len(d.pending)-d.nsack < int(d.cwnd)+16 || d.dead || d.eof || d.closed
		}, time.Time{})
		if d.dead || d.eof || d.closed {
			err := d.err
			d.m.mu.Unlock()
			if err == nil {
				err = ajkErr("AJKDNS stream closed")
			}
			return err
		}
		d.pending[d.txNext] = &dsRec{data: data}
		d.txNext++
		d.lastAct = nowSec()
		d.m.broadcastLocked()
		d.m.mu.Unlock()
		d.wake.set()
	}
	return nil
}

func (d *dnsStream) close() {
	d.m.mu.Lock()
	if d.closed {
		d.m.mu.Unlock()
		return
	}
	d.closed = true
	var fin []byte
	if !d.finSent {
		d.finSent = true
		fin = d.mkpkt(d.txNext, d.rxNext, dsFlagAck|dsFlagFin, nil)
	}
	d.m.broadcastLocked()
	d.m.mu.Unlock()
	if fin != nil {
		d.sendOut(dsOut{pkt: fin, txid: -1})
	}
	d.wake.set()
	time.AfterFunc(50*time.Millisecond, func() { d.udp.Close() })
}
