package ajkcore

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

// fake resolver: answers with rcode; also checks the AJKDNS poll name decodes to a 13-byte packet
func reachServer(t *testing.T, rcode byte, check func(labels []string)) string {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			var labels []string
			for pos := 12; q[pos] != 0; pos += int(q[pos]) + 1 {
				labels = append(labels, string(q[pos+1:pos+1+int(q[pos])]))
			}
			if check != nil {
				check(labels)
			}
			time.Sleep(20 * time.Millisecond)
			r := append([]byte(nil), q...)
			r[2], r[3] = 0x81, 0x80|rcode
			pc.WriteTo(r, from)
		}
	}()
	return pc.LocalAddr().String()
}

func pj(p Profile) string { b, _ := json.Marshal(p); return string(b) }

func TestPingInTunnelDnsReach(t *testing.T) {
	addr := reachServer(t, 0, func(l []string) {
		idx := -1
		for i, x := range l {
			if x == "t" {
				idx = i
			}
		}
		if idx < 0 || strings.Join(l[idx+1:], ".") != "tun.example.com" {
			t.Errorf("bad zone %v", l)
			return
		}
		raw, err := base32Std(strings.Join(l[:idx], ""))
		if err != nil || len(raw) != 13 {
			t.Errorf("bad poll packet %v %d", err, len(raw))
		}
	})
	p := defaultProfile()
	p.Type, p.Host, p.Resolver = "dns", "tun.example.com", addr
	ms, err := PingInTunnel(pj(p), 3000)
	if err != nil || ms < 15 || ms > 500 {
		t.Fatalf("dns reach %d %v", ms, err)
	}
	// VDNS over UDP
	addr2 := reachServer(t, 3, func(l []string) {
		if strings.Join(l[len(l)-2:], ".") != "example.org" {
			t.Errorf("vdns zone %v", l)
		}
	})
	v := defaultProfile()
	v.Type, v.Host, v.Resolver, v.PubKey = "vaydns", "v.example.org", addr2, strings.Repeat("ab", 32)
	if ms, err := PingInTunnel(pj(v), 3000); err != nil || ms < 15 {
		t.Fatalf("vdns reach %d %v", ms, err)
	}
	// resolver could not reach the server
	addr3 := reachServer(t, 2, nil)
	p.Resolver = addr3
	if _, err := PingInTunnel(pj(p), 3000); err == nil || !strings.Contains(err.Error(), "SERVFAIL") {
		t.Fatalf("servfail: %v", err)
	}
	// nothing answers
	dead, _ := net.ListenPacket("udp", "127.0.0.1:0")
	da := dead.LocalAddr().String()
	dead.Close()
	p.Resolver = da
	t0 := time.Now()
	if _, err := PingInTunnel(pj(p), 2500); err == nil {
		t.Fatal("dead server answered")
	}
	if time.Since(t0) > 4*time.Second {
		t.Fatalf("timeout not kept: %v", time.Since(t0))
	}
}
