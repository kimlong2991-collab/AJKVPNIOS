package ajkcore

import (
	"encoding/binary"
	"math"
	"net"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// Latency test while the VPN is connected (iOS: it runs inside the network extension, which has ~50 MB in total).
//
// A full test of a DNS / DNS2 / VDNS server opens a whole second DNS tunnel (login, mux, windows, goroutines). Several of
// them at once next to the running tunnel pushed the extension over its memory limit: iOS killed it, the VPN dropped
// and every server showed "Timeout". So while connected:
//   - DNS / DNS2 / VDNS over a UDP resolver: "DNS reach" - a few single queries in the transport's own format, the
//     best round trip of an answer that came from the tunnel server (NOERROR / NXDOMAIN; a resolver's SERVFAIL or
//     REFUSED means the server was not reached). No session, no goroutines.
//   - everything else (and VDNS over DoH / DoT): the normal test, at most two at a time, after freeing memory.

var tunnelPingSlots = make(chan struct{}, 2)

// PingInTunnel is Ping for a connected VPN (see above). Returns milliseconds.
func PingInTunnel(profileJSON string, timeoutMs int) (int, error) {
	p, err := decodeProfile(profileJSON)
	if err != nil {
		return 0, err
	}
	if timeoutMs <= 0 {
		timeoutMs = 8000
	}
	if p.isDnsLike() || (p.isVayDns() && vayUDPTarget(&p)) {
		return dnsReach(&p, time.Duration(timeoutMs)*time.Millisecond)
	}
	tunnelPingSlots <- struct{}{}
	defer func() { <-tunnelPingSlots }()
	debug.FreeOSMemory()
	defer debug.FreeOSMemory()
	return Ping(profileJSON, timeoutMs, "", "")
}

func vayUDPTarget(p *Profile) bool {
	t := strings.ToLower(vayTarget(p))
	return !(strings.HasPrefix(t, "https://") || strings.HasPrefix(t, "tls://") || strings.HasPrefix(t, "dot://") || strings.HasPrefix(t, "tcp-tls://"))
}

// dnsReach: best of 3 single queries (fresh names, so no resolver cache answers for the server).
func dnsReach(p *Profile, timeout time.Duration) (int, error) {
	host, port := p.dnsHost(), p.dnsPort()
	if p.isVayDns() {
		h, pt, ok := splitHostPort(vayTarget(p), 53)
		if !ok {
			return 0, ajkErr("bad VDNS resolver")
		}
		host, port = h, pt
	}
	host = stripBrackets(strings.TrimSpace(host))
	if host == "" || port < 1 || port > 65535 {
		return 0, ajkErr("bad DNS resolver address")
	}
	if net.ParseIP(host) == nil {
		ip := resolveHost(host)
		if ip == "" {
			return 0, ajkErr("cannot resolve " + host)
		}
		host = ip
	}
	conn, err := net.Dial("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return 0, ajkErr("DNS socket failed: " + describeNetErr(err))
	}
	defer conn.Close()
	per := timeout / 3
	if per < 2*time.Second {
		per = 2 * time.Second
	}
	if per > 4*time.Second {
		per = 4 * time.Second
	}
	end := time.Now().Add(timeout)
	best := math.MaxFloat64
	var last error = ajkErr("Server did not answer in time")
	buf := make([]byte, 4096)
	for i := 0; i < 3 && time.Now().Before(end); i++ {
		q, err := reachQuery(p)
		if err != nil {
			return 0, err
		}
		t0 := time.Now()
		if _, err := conn.Write(q); err != nil {
			last = ajkErr("DNS send failed: " + describeNetErr(err))
			continue
		}
		dl := t0.Add(per)
		if dl.After(end) {
			dl = end
		}
		_ = conn.SetReadDeadline(dl)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				break // this round timed out
			}
			if n < 12 || binary.BigEndian.Uint16(buf) != binary.BigEndian.Uint16(q) || buf[2]&0x80 == 0 {
				continue // not our answer
			}
			switch buf[3] & 0x0f {
			case 0, 3: // NOERROR / NXDOMAIN: the tunnel server answered
				if ms := float64(time.Since(t0).Microseconds()) / 1000; ms < best {
					best = ms
				}
			case 2:
				last = ajkErr("DNS resolver could not reach the server (SERVFAIL)")
			case 5:
				last = ajkErr("DNS resolver refused the query")
			default:
				last = ajkErr("DNS error " + strconv.Itoa(int(buf[3]&0x0f)))
			}
			break
		}
	}
	if best == math.MaxFloat64 {
		return 0, last
	}
	return int(math.Max(1, math.Round(best))), nil
}

// reachQuery builds one query the tunnel server itself must answer.
func reachQuery(p *Profile) ([]byte, error) {
	if p.isVayDns() {
		zone, err := dsNormZone(p.Host)
		if err != nil {
			return nil, err
		}
		label := strings.ToLower(string(dsB32Encode(randBytes(12))))
		d := &dnsStream{qtype: qtTXT}
		return d.query(randIntn(0x10000), []byte(label+"."+zone))
	}
	d := &dnsStream{dns2: p.isDns2(), sid: randBytes(4)}
	var err error
	if d.dns2 {
		d.tag, err = dsNormTag(p.Host)
	} else {
		d.zone, err = dsNormZone(p.Host)
	}
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(p.DnsType) {
	case "dnskey":
		d.qtype = qtDNSKEY
	case "null":
		d.qtype = qtNULL
	default:
		d.qtype = qtTXT
	}
	return d.query(randIntn(0x10000), d.qname(d.mkpkt(0, 0, dsFlagAck, nil)))
}
