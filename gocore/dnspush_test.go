package ajkcore

import (
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func dnsQ(id uint16, name string, qtype uint16) []byte {
	q := []byte{byte(id >> 8), byte(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	return append(q, 0, byte(qtype>>8), byte(qtype), 0, 1)
}

// Apple push names are answered by the DNS server directly (outside the tunnel); other names are not.
func TestDNSApplePushDirect(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer pc.Close()
	var asked atomic.Int32
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			asked.Add(1)
			r := append([]byte(nil), b[:n]...)
			r[2], r[3] = 0x81, 0x80
			r[7] = 1 // one answer: 17.57.146.1
			r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 17, 57, 146, 1)
			pc.WriteTo(r, from)
		}
	}()
	old, oldB := dnsDirectPort, dnsDirectBackup
	dnsDirectPort, dnsDirectBackup = pc.LocalAddr().(*net.UDPAddr).Port, ""
	defer func() { dnsDirectPort, dnsDirectBackup = old, oldB }()

	cap := &capture{ch: make(chan []byte, 64)}
	st := newNetStack(cap.sink, newClient(defaultProfile()))
	dIP := u32([]byte{127, 0, 0, 1}, 0)
	cIP := u32([]byte{10, 233, 0, 2}, 0)

	if !dnsIsApplePush(dnsQ(1, "1-courier.push.apple.com", 1)) || !dnsIsApplePush(dnsQ(1, "PUSH.Apple.com", 1)) ||
		dnsIsApplePush(dnsQ(1, "push.apple.com.evil.net", 1)) || dnsIsApplePush(dnsQ(1, "apple.com", 1)) {
		t.Fatal("name match")
	}
	st.dns.query(cIP, 5353, dIP, dnsQ(0x1234, "1-courier.push.apple.com", 1))
	p := cap.next(t, func(b []byte) bool { return len(b) > 28 && b[9] == 17 })
	d := p[28:]
	if d[0] != 0x12 || d[1] != 0x34 || d[7] != 1 || !strings.Contains(string(d), string([]byte{17, 57, 146, 1})) {
		t.Fatalf("bad answer % x", d)
	}
	if asked.Load() != 1 {
		t.Fatalf("direct server asked %d times", asked.Load())
	}
	// a normal name never goes the direct way
	st.dns.query(cIP, 5353, dIP, dnsQ(0x2222, "www.google.com", 1))
	time.Sleep(300 * time.Millisecond)
	if asked.Load() != 1 {
		t.Fatal("normal name went direct")
	}
	// direct server dead: the push name falls back to the tunnel path (no crash, no hang)
	pc.Close()
	st.dns.query(cIP, 5353, dIP, dnsQ(0x3333, "api.push.apple.com", 1))
	time.Sleep(200 * time.Millisecond)
	st.dns.shutdown()
}
