package ajkcore

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/rand"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ------------------------------------------------------------------ crypto vectors

func TestBlake2s(t *testing.T) {
	cases := map[string]string{
		"":    "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9",
		"abc": "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
	}
	for in, want := range cases {
		if got := hex.EncodeToString(blake2s256([]byte(in))); got != want {
			t.Fatalf("blake2s(%q) = %s want %s", in, got, want)
		}
	}
	// multi-block input, split across parts
	long := bytes.Repeat([]byte("x"), 200)
	if !bytes.Equal(blake2s256(long), blake2s256(long[:7], long[7:130], long[130:])) {
		t.Fatal("blake2s parts")
	}
}

func TestKcpLoopback(t *testing.T) {
	a, b := newVayKcp(7, 200), newVayKcp(7, 200)
	a.setWindow(128, 128)
	b.setWindow(128, 128)
	msg := make([]byte, 50000)
	rand.Read(msg)
	a.send(msg)
	var got []byte
	r := rand.New(rand.NewSource(1))
	now := int32(0)
	for i := 0; i < 20000 && len(got) < len(msg); i++ {
		now += 10
		a.update(now)
		b.update(now)
		for _, p := range a.takeOutput() {
			if r.Intn(10) > 0 { // 10 % loss
				b.input(p)
			}
		}
		for _, p := range b.takeOutput() {
			if r.Intn(10) > 0 {
				a.input(p)
			}
		}
		got = append(got, b.recvAll()...)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("kcp: got %d of %d bytes", len(got), len(msg))
	}
}

func TestNoiseHandshakeShape(t *testing.T) {
	// responder written from the spec, to check the initiator's message flow and key split
	srvPriv := randBytes(32)
	srv, _ := ecdhX25519(srvPriv)
	ini, err := newNoiseInitiator(srv)
	if err != nil {
		t.Fatal(err)
	}
	m1, err := ini.firstMessage()
	if err != nil {
		t.Fatal(err)
	}
	// responder
	h := blake2s256([]byte("Noise_NK_25519_ChaChaPoly_BLAKE2s"))
	ck := h
	mix := func(d []byte) { h = blake2s256(h, d) }
	hk := func(ikm []byte) ([]byte, []byte) {
		tt := blake2sHMAC(ck, ikm)
		o1 := blake2sHMAC(tt, []byte{1})
		return o1, blake2sHMAC(tt, append(append([]byte(nil), o1...), 2))
	}
	mix([]byte("dnstt 2020-04-13"))
	mix(srv)
	re := m1[:32]
	mix(re)
	s1 := dhRaw(srvPriv, re)
	var k []byte
	ck, k = hk(s1)
	c := newNoiseCipher(k)
	if _, err := c.open(h, m1[32:]); err != nil {
		t.Fatal("responder could not open message 1:", err)
	}
	mix(m1[32:])
	ePriv := randBytes(32)
	ePub, _ := ecdhX25519(ePriv)
	mix(ePub)
	ck, k = hk(dhRaw(ePriv, re))
	c = newNoiseCipher(k)
	ct := c.seal(h, nil)
	m2 := append(append([]byte(nil), ePub...), ct...)
	send, recv, err := ini.readSecond(m2)
	if err != nil {
		t.Fatal(err)
	}
	i2r, r2i := hk(nil)
	srvRecv, srvSend := newNoiseCipher(i2r), newNoiseCipher(r2i)
	pt, err := srvRecv.open(nil, send.seal(nil, []byte("ping")))
	if err != nil || string(pt) != "ping" {
		t.Fatal("transport c->s", err)
	}
	pt, err = recv.open(nil, srvSend.seal(nil, []byte("pong")))
	if err != nil || string(pt) != "pong" {
		t.Fatal("transport s->c", err)
	}
}

func TestInjector(t *testing.T) {
	p := defaultProfile()
	p.Address, p.Host, p.Proxy, p.Path = "1.2.3.4", "cdn.example.com", "10.0.0.1:8080", "/ajk"
	p.Payload = "GET / HTTP/1.1[crlf]Host: [host][crlf][crlf][split]GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf]"
	plan := injectorBuild(&p, "KEY==", true)
	if plan.requests != 2 || !plan.handshake || len(plan.parts) != 2 {
		t.Fatalf("plan: %+v", plan)
	}
	last := string(plan.parts[1])
	if !strings.HasPrefix(last, "GET /ajk HTTP/1.1\r\n") || !strings.Contains(last, "Sec-WebSocket-Key: KEY==") || !strings.HasSuffix(last, "\r\n\r\n") {
		t.Fatalf("handshake part: %q", last)
	}
}

func TestDecodeConfigDefaults(t *testing.T) {
	c, err := decodeConfig(`{"profile":{"address":"a.b","type":"ws","secret":"s"},"dns":["1.1.1.1"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Mux || c.MuxSessions != 4 || !c.DNSCache || c.Congestion != 1 || c.Profile.Port != 80 || c.Profile.Path != "/ajk" {
		t.Fatalf("defaults: %+v", c)
	}
}

// ------------------------------------------------------------------ fake AJK server (WebSocket, plain + mux, VLESS)

type fakeServer struct {
	t       *testing.T
	secret  string
	echo    string // every TCP target goes here
	dns     string // every UDP target goes here
	noMux   bool
	ln      net.Listener
	uuid    []byte
	mu      sync.Mutex
	streams int
}

type srvWS struct {
	c   net.Conn
	r   *bufio.Reader
	cur []byte
	wmu sync.Mutex
	raw bool      // no WebSocket frames (HTTPUpgrade, XHTTP)
	out io.Writer // raw: where the answers go
}

func (w *srvWS) readFull(n int) ([]byte, error) {
	if w.raw {
		b := make([]byte, n)
		_, err := io.ReadFull(w.r, b)
		return b, err
	}
	out := make([]byte, 0, n)
	for len(out) < n {
		if len(w.cur) == 0 {
			h := make([]byte, 2)
			if _, err := io.ReadFull(w.r, h); err != nil {
				return nil, err
			}
			ln := int(h[1] & 0x7f)
			if ln == 126 {
				e := make([]byte, 2)
				io.ReadFull(w.r, e)
				ln = int(binary.BigEndian.Uint16(e))
			} else if ln == 127 {
				e := make([]byte, 8)
				io.ReadFull(w.r, e)
				ln = int(binary.BigEndian.Uint64(e))
			}
			mk := make([]byte, 4)
			if h[1]&0x80 != 0 {
				io.ReadFull(w.r, mk)
			}
			d := make([]byte, ln)
			if _, err := io.ReadFull(w.r, d); err != nil {
				return nil, err
			}
			for i := range d {
				d[i] ^= mk[i&3]
			}
			if h[0]&0x0f == 8 {
				return nil, io.EOF
			}
			w.cur = d
			continue
		}
		k := n - len(out)
		if k > len(w.cur) {
			k = len(w.cur)
		}
		out = append(out, w.cur[:k]...)
		w.cur = w.cur[k:]
	}
	return out, nil
}

func (w *srvWS) write(b []byte) error {
	if w.raw {
		w.wmu.Lock()
		defer w.wmu.Unlock()
		_, err := w.out.Write(b)
		return err
	}
	f := []byte{0x82}
	switch n := len(b); {
	case n < 126:
		f = append(f, byte(n))
	case n < 65536:
		f = append(f, 126, byte(n>>8), byte(n))
	default:
		f = append(f, 127)
		f = binary.BigEndian.AppendUint64(f, uint64(n))
	}
	w.wmu.Lock()
	defer w.wmu.Unlock()
	_, err := w.c.Write(append(f, b...))
	return err
}

func (w *srvWS) close() { w.c.Close() }

func newFakeServer(t *testing.T, noMux bool) *fakeServer {
	echo, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	udp, _ := net.ListenPacket("udp", "127.0.0.1:0")
	go func() { // tiny DNS answerer: A 1.2.3.4 for everything
		buf := make([]byte, 2048)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			e := dnsQuestionEnd(q)
			r := append([]byte(nil), q[:e]...)
			r[2] = 0x81
			r[3] = 0x80
			r[6], r[7] = 0, 1
			r[8], r[9], r[10], r[11] = 0, 0, 0, 0
			r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4)
			udp.WriteTo(r, from)
		}
	}()
	s := &fakeServer{t: t, secret: "s3cret", echo: echo.Addr().String(), dns: udp.LocalAddr().String(), noMux: noMux,
		uuid: []byte("0123456789abcdef")}
	s.ln, _ = net.Listen("tcp", "127.0.0.1:0")
	go http.Serve(s.ln, s)
	return s
}

func (s *fakeServer) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Sec-WebSocket-Key")
	hj, _ := w.(http.Hijacker)
	c, rw, _ := hj.Hijack()
	acc := base64.StdEncoding.EncodeToString(sha1Sum([]byte(key + wsGUID)))
	c.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + "\r\n\r\n"))
	ws := &srvWS{c: c, r: rw.Reader}
	if r.URL.Path == "/vless" {
		s.serveVless(ws)
		return
	}
	s.serveAjk(ws)
}

func (s *fakeServer) serveVless(ws *srvWS) {
	defer ws.close()
	h, err := ws.readFull(1 + 16 + 1)
	if err != nil || h[0] != 0 || !bytes.Equal(h[1:17], s.uuid) {
		return
	}
	rest, _ := ws.readFull(int(h[17]) + 1 + 2 + 1)
	cmd := rest[len(rest)-4]
	atyp := rest[len(rest)-1]
	switch atyp {
	case 1:
		ws.readFull(4)
	case 2:
		n, _ := ws.readFull(1)
		ws.readFull(int(n[0]))
	case 3:
		ws.readFull(16)
	}
	if cmd != 1 {
		return
	}
	tc, err := net.Dial("tcp", s.echo)
	if err != nil {
		return
	}
	defer tc.Close()
	ws.write([]byte{0, 0})
	go func() {
		buf := make([]byte, 16384)
		for {
			n, err := tc.Read(buf)
			if err != nil {
				return
			}
			ws.write(buf[:n])
		}
	}()
	for {
		d, err := ws.readFull(1)
		if err != nil {
			return
		}
		if len(ws.cur) > 0 {
			d = append(d, ws.cur...)
			ws.cur = nil
		}
		tc.Write(d)
	}
}

type srvChan struct {
	ws       *srvWS
	rx, tx   *aeadCipher
	rxn, txn uint64
	wmu      sync.Mutex
}

func (c *srvChan) recv() ([]byte, error) {
	h, err := c.ws.readFull(18)
	if err != nil {
		return nil, err
	}
	l, err := c.rx.open(c.rxn, h)
	if err != nil {
		return nil, err
	}
	c.rxn++
	n := int(l[0])<<8 | int(l[1])
	if n == 0 {
		return []byte{}, nil
	}
	b, err := c.ws.readFull(n + 16)
	if err != nil {
		return nil, err
	}
	d, err := c.rx.open(c.rxn, b)
	c.rxn++
	return d, err
}

func (c *srvChan) send(d []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var out []byte
	out = c.tx.seal(out, c.txn, []byte{byte(len(d) >> 8), byte(len(d))})
	c.txn++
	if len(d) > 0 {
		out = c.tx.seal(out, c.txn, d)
		c.txn++
	}
	return c.ws.write(out)
}

func (s *fakeServer) serveAjk(ws *srvWS) {
	defer ws.close()
	hello, err := ws.readFull(40)
	if err != nil {
		return
	}
	nonce, ts, tag := hello[:16], hello[16:24], hello[24:40]
	if !hmac.Equal(hmacSHA256([]byte(s.secret), append(append([]byte("AJK-auth"), nonce...), ts...))[:16], tag) {
		s.t.Error("bad hello tag")
		return
	}
	if d := int64(binary.BigEndian.Uint64(ts)) - time.Now().Unix(); d > 120 || d < -120 {
		s.t.Error("clock off")
		return
	}
	ch := &srvChan{ws: ws, rx: newAeadCipher(hkdf32([]byte(s.secret), nonce, "AJK c2s")),
		tx: newAeadCipher(hkdf32([]byte(s.secret), nonce, "AJK s2c"))}
	cmd, err := ch.recv()
	if err != nil || len(cmd) < 4 || cmd[0] != 1 {
		return
	}
	switch cmd[1] {
	case cmdTCP:
		tc, err := net.Dial("tcp", s.echo)
		if err != nil {
			ch.send([]byte{1})
			return
		}
		defer tc.Close()
		ch.send([]byte{0})
		go func() {
			buf := make([]byte, 16000)
			for {
				n, err := tc.Read(buf)
				if err != nil {
					ch.send(nil)
					return
				}
				ch.send(buf[:n])
			}
		}()
		for {
			d, err := ch.recv()
			if err != nil || len(d) == 0 {
				return
			}
			tc.Write(d)
		}
	case cmdUDP:
		uc, _ := net.Dial("udp", s.dns)
		defer uc.Close()
		ch.send([]byte{0})
		go func() {
			buf := make([]byte, 4096)
			for {
				n, err := uc.Read(buf)
				if err != nil {
					return
				}
				ch.send(buf[:n])
			}
		}()
		for {
			d, err := ch.recv()
			if err != nil || len(d) == 0 {
				return
			}
			uc.Write(d)
		}
	case cmdMux:
		if s.noMux {
			return // old server: closes without an answer
		}
		ch.send([]byte{0})
		s.serveMux(ch)
	}
}

func (s *fakeServer) serveMux(ch *srvChan) {
	type st struct {
		tc net.Conn
		uc net.Conn
	}
	streams := map[uint32]*st{}
	var mu sync.Mutex
	frame := func(typ byte, sid uint32, body []byte) {
		f := make([]byte, 5, 5+len(body))
		f[0] = typ
		binary.BigEndian.PutUint32(f[1:], sid)
		ch.send(append(f, body...))
	}
	for {
		f, err := ch.recv()
		if err != nil || len(f) == 0 {
			return
		}
		typ, sid, body := f[0], binary.BigEndian.Uint32(f[1:]), f[5:]
		switch typ {
		case muxOpenTCP, muxOpenUDP:
			s.mu.Lock()
			s.streams++
			s.mu.Unlock()
			x := &st{}
			var c net.Conn
			if typ == muxOpenTCP {
				c, err = net.Dial("tcp", s.echo)
				x.tc = c
			} else {
				c, err = net.Dial("udp", s.dns)
				x.uc = c
			}
			if err != nil {
				frame(muxOK, sid, []byte{1})
				continue
			}
			mu.Lock()
			streams[sid] = x
			mu.Unlock()
			frame(muxOK, sid, []byte{0})
			go func(c net.Conn, sid uint32) {
				buf := make([]byte, 8000)
				for {
					n, err := c.Read(buf)
					if err != nil {
						frame(muxFin, sid, nil)
						return
					}
					frame(muxData, sid, buf[:n])
				}
			}(c, sid)
		case muxData:
			mu.Lock()
			x := streams[sid]
			mu.Unlock()
			if x != nil {
				if x.tc != nil {
					x.tc.Write(body)
					frame(muxWnd, sid, be32(len(body)))
				} else {
					x.uc.Write(body)
				}
			}
		case muxPing:
			frame(muxPong, 0, body)
		case muxRst, muxFin:
			mu.Lock()
			if x := streams[sid]; x != nil && typ == muxFin && x.tc != nil {
				x.tc.(*net.TCPConn).CloseWrite()
			} else if x != nil && typ == muxRst {
				if x.tc != nil {
					x.tc.Close()
				} else {
					x.uc.Close()
				}
				delete(streams, sid)
			}
			mu.Unlock()
		}
	}
}

func (s *fakeServer) profile() Profile {
	p := defaultProfile()
	p.Address, p.Port, p.Secret, p.Type, p.Path = "127.0.0.1", s.port(), s.secret, "ws", "/ajk"
	return p
}

// ------------------------------------------------------------------ end to end

func echoThrough(t *testing.T, tun tcpTunnel, msg []byte) {
	t.Helper()
	if err := tun.awaitConnected(); err != nil {
		t.Fatal("connect:", err)
	}
	go tun.write(msg)
	var got []byte
	for len(got) < len(msg) {
		d, err := tun.read()
		if err != nil || d == nil {
			t.Fatalf("read after %d bytes: %v", len(got), err)
		}
		got = append(got, d...)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("echo mismatch")
	}
}

func TestClientWSPlainAndMux(t *testing.T) {
	for _, noMux := range []bool{true, false} {
		s := newFakeServer(t, noMux)
		c := newClient(s.profile())
		c.setMux(true, 2)
		msg := make([]byte, 200000)
		rand.Read(msg)
		tun, err := c.openTCP("93.184.216.34", 80)
		if err != nil {
			t.Fatal(err)
		}
		echoThrough(t, tun, msg)
		tun.close()
		ms, err := c.latency(5 * time.Second)
		if err != nil || ms < 1 {
			t.Fatalf("latency noMux=%v: %d %v", noMux, ms, err)
		}
		if !noMux && !c.muxActive() {
			t.Fatal("mux should be active")
		}
		if noMux && c.muxActive() {
			// a fresh tunnel per connection after two refusals
			tun2, err := c.openTCP("1.1.1.1", 443)
			if err != nil {
				t.Fatal(err)
			}
			tun2.close()
		}
		c.shutdown()
	}
}

func TestVless(t *testing.T) {
	s := newFakeServer(t, true)
	p := s.profile()
	p.Type, p.Proto, p.Net, p.Path = "v2ray", "vless", "ws", "/vless"
	p.Secret = hex.EncodeToString(s.uuid)
	c := newClient(p)
	tun, err := c.openTCP("example.com", 80)
	if err != nil {
		t.Fatal(err)
	}
	echoThrough(t, tun, []byte("hello vless"))
	tun.close()
}

// ------------------------------------------------------------------ netstack

type capture struct {
	ch chan []byte
}

func (c *capture) sink(b []byte) { c.ch <- append([]byte(nil), b...) }

func (c *capture) next(t *testing.T, pred func([]byte) bool) []byte {
	t.Helper()
	tm := time.After(5 * time.Second)
	for {
		select {
		case p := <-c.ch:
			if pred(p) {
				return p
			}
		case <-tm:
			t.Fatal("timeout waiting for a packet")
		}
	}
}

var devIP, remIP = ipU32([]byte{10, 233, 0, 2}), ipU32([]byte{93, 184, 216, 34})

func tcpPkt(flags int, seq, ack uint32, data []byte, opts []byte) []byte {
	th := 20 + len(opts)
	b := make([]byte, 20+th+len(data))
	ipHeader(b, len(b), 1, protoTCP, devIP, remIP)
	put16(b, 20, 40000)
	put16(b, 22, 80)
	put32(b, 24, seq)
	put32(b, 28, ack)
	b[32] = byte(th / 4 << 4)
	b[33] = byte(flags)
	put16(b, 34, 65535)
	copy(b[40:], opts)
	copy(b[20+th:], data)
	put16(b, 36, transportChecksum(b, protoTCP, devIP, remIP, th+len(data)))
	return b
}

func checkSum(t *testing.T, p []byte) {
	t.Helper()
	if csumFold(csumAdd(0, p[:20])) != 0 {
		t.Fatal("bad IP checksum")
	}
	src, dst := u32(p, 12), u32(p, 16)
	seg := u16(p, 2) - 20
	acc := src>>16 + src&0xffff + dst>>16 + dst&0xffff + uint32(p[9]) + uint32(seg)
	if csumFold(csumAdd(acc, p[20:20+seg])) != 0 {
		t.Fatal("bad transport checksum")
	}
}

func TestNetStackTCPAndDNS(t *testing.T) {
	s := newFakeServer(t, false)
	c := newClient(s.profile())
	c.setMux(false, 0) // as the app runs since 1.4.1
	cap := &capture{ch: make(chan []byte, 1024)}
	st := newNetStack(cap.sink, c)
	defer st.stop()

	// handshake
	st.input(tcpPkt(tcpSYN, 1000, 0, nil, []byte{2, 4, 0x05, 0xb4}))
	sa := cap.next(t, func(p []byte) bool { return p[9] == protoTCP && p[33]&(tcpSYN|tcpACK) == tcpSYN|tcpACK })
	checkSum(t, sa)
	iss := u32(sa, 24)
	if u32(sa, 28) != 1001 {
		t.Fatal("bad ack in SYN-ACK")
	}
	st.input(tcpPkt(tcpACK, 1001, iss+1, nil, nil))
	msg := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	st.input(tcpPkt(tcpACK|tcpPSH, 1001, iss+1, msg, nil))
	var got []byte
	next := iss + 1
	for len(got) < len(msg) {
		p := cap.next(t, func(p []byte) bool { return p[9] == protoTCP && u16(p, 2) > 40 })
		checkSum(t, p)
		if u32(p, 24) != next {
			t.Fatalf("seq %d want %d", u32(p, 24), next)
		}
		d := p[40:u16(p, 2)]
		got = append(got, d...)
		next += uint32(len(d))
		st.input(tcpPkt(tcpACK, 1001+uint32(len(msg)), next, nil, nil))
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo %q", got)
	}
	if st.upBytes.Load() < int64(len(msg)) || st.downBytes.Load() < int64(len(msg)) {
		t.Fatalf("byte counters up=%d down=%d", st.upBytes.Load(), st.downBytes.Load())
	}
	if st.activeFlows() != 1 {
		t.Fatal("flows")
	}

	// DNS A query -> proxied; AAAA -> answered locally
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	udpPkt := func(q []byte) []byte {
		b := make([]byte, 28+len(q))
		ipHeader(b, len(b), 2, protoUDP, devIP, ipU32([]byte{8, 8, 8, 8}))
		put16(b, 20, 5353)
		put16(b, 22, 53)
		put16(b, 24, 8+len(q))
		copy(b[28:], q)
		put16(b, 26, transportChecksum(b, protoUDP, devIP, ipU32([]byte{8, 8, 8, 8}), 8+len(q)))
		return b
	}
	st.input(udpPkt(q))
	r := cap.next(t, func(p []byte) bool { return p[9] == protoUDP })
	checkSum(t, r)
	ans := r[28:]
	if ans[0] != 0x12 || ans[1] != 0x34 || u16(ans, 6) != 1 || !bytes.HasSuffix(ans, []byte{1, 2, 3, 4}) {
		t.Fatalf("dns answer % x", ans)
	}
	// second time from the cache, with the new id
	q2 := append([]byte(nil), q...)
	q2[0], q2[1] = 0x55, 0x66
	st.input(udpPkt(q2))
	r = cap.next(t, func(p []byte) bool { return p[9] == protoUDP })
	if r[28] != 0x55 || r[29] != 0x66 {
		t.Fatal("cache id")
	}
	q6 := append([]byte(nil), q...)
	q6[len(q6)-3] = 28
	st.input(udpPkt(q6))
	r = cap.next(t, func(p []byte) bool { return p[9] == protoUDP })
	if u16(r[28:], 6) != 0 {
		t.Fatal("AAAA should be empty")
	}

	// FIN from the app: the flow ends cleanly
	st.input(tcpPkt(tcpFIN|tcpACK, 1001+uint32(len(msg)), next, nil, nil))
	cap.next(t, func(p []byte) bool { return p[9] == protoTCP && p[33]&tcpFIN != 0 })
}

func TestEngineAPI(t *testing.T) {
	s := newFakeServer(t, false)
	p := s.profile()
	pj, _ := json.Marshal(p)
	ms, err := Ping(string(pj), 5000, "device-12345", "Test iPhone")
	if err != nil || ms < 1 {
		t.Fatalf("Ping: %d %v", ms, err)
	}
	cfg := `{"profile":` + string(pj) + `,"dns":["8.8.8.8"],"mux":true,"muxSessions":2}`
	var mu sync.Mutex
	var batches [][]byte
	e, err := NewEngine(cfg, flowFunc(func(b []byte) { mu.Lock(); batches = append(batches, append([]byte(nil), b...)); mu.Unlock() }))
	if err != nil {
		t.Fatal(err)
	}
	if e.DnsServers() != "8.8.8.8" {
		t.Fatal("dns")
	}
	if err := e.Connect(); err != nil {
		t.Fatal(err)
	}
	e.Start()
	e.InputPackets(append([]byte{0, byte(len(tcpPkt(tcpSYN, 5, 0, nil, nil)))}, tcpPkt(tcpSYN, 5, 0, nil, nil)...))
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(batches)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if len(batches) == 0 {
		t.Fatal("no output batch")
	}
	b := batches[0]
	mu.Unlock()
	n := int(binary.BigEndian.Uint16(b))
	if n != len(b)-2 && n > len(b)-2 {
		t.Fatal("batch framing")
	}
	var o map[string]any
	if json.Unmarshal([]byte(e.Stats()), &o) != nil || o["transport"] != "ws+mux" {
		t.Fatalf("stats %s", e.Stats())
	}
	e.NetworkChanged()
	e.Stop()
	e.Stop()
}

func TestLockedErrorHidden(t *testing.T) {
	p := defaultProfile()
	p.Address, p.Port, p.Lock, p.Exp = "secret-host.example", 1, true, 1
	pj, _ := json.Marshal(p)
	e, err := NewEngine(`{"profile":`+string(pj)+`}`, flowFunc(func([]byte) {}))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Connect(); err == nil || strings.Contains(err.Error(), "secret-host") || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("got %v", err)
	}
}

type flowFunc func([]byte)

func (f flowFunc) WritePackets(b []byte) { f(b) }

var _ = strconv.Itoa

func ecdhX25519(priv []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

func dhRaw(priv, pub []byte) []byte {
	k, _ := ecdh.X25519().NewPrivateKey(priv)
	p, _ := ecdh.X25519().NewPublicKey(pub)
	s, _ := k.ECDH(p)
	return s
}

// ------------------------------------------------------------------ AJKDNS transport against a tiny echo server

func TestDnsStreamEcho(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer pc.Close()
	go func() {
		var expected, srvSeq uint32
		var pendingOut []byte
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			// question name -> labels before ".t.<zone>"
			var labels []string
			for pos := 12; q[pos] != 0; pos += int(q[pos]) + 1 {
				labels = append(labels, string(q[pos+1:pos+1+int(q[pos])]))
			}
			idx := 0
			for i, l := range labels {
				if l == "t" {
					idx = i
				}
			}
			enc := strings.Join(labels[:idx], "")
			raw, err := base32Std(enc)
			if err != nil || len(raw) < 13 {
				continue
			}
			sid, seq, flags := raw[:4], binary.BigEndian.Uint32(raw[4:]), raw[12]
			if flags&dsFlagData != 0 && seq == expected {
				pendingOut = append(pendingOut, raw[13:]...)
				expected++
			}
			pkt := append([]byte(nil), sid...)
			var data []byte
			fl := byte(dsFlagAck)
			if len(pendingOut) > 0 {
				k := len(pendingOut)
				if k > 150 {
					k = 150
				}
				data, pendingOut = pendingOut[:k], pendingOut[k:]
				fl |= dsFlagData
				pkt = binary.BigEndian.AppendUint32(pkt, srvSeq)
				srvSeq++
			} else {
				pkt = binary.BigEndian.AppendUint32(pkt, srvSeq)
			}
			pkt = binary.BigEndian.AppendUint32(pkt, expected)
			pkt = append(pkt, fl)
			pkt = append(pkt, data...)
			txt := []byte(base64.StdEncoding.EncodeToString(pkt))
			var rdata []byte
			for len(txt) > 0 {
				k := len(txt)
				if k > 255 {
					k = 255
				}
				rdata = append(rdata, byte(k))
				rdata = append(rdata, txt[:k]...)
				txt = txt[k:]
			}
			qe := dnsQuestionEnd(q[:len(q)-11]) // drop the OPT record
			r := append([]byte(nil), q[:qe]...)
			r[2], r[3] = 0x81, 0x80
			r[6], r[7], r[10], r[11] = 0, 1, 0, 0
			r = append(r, 0xc0, 12, 0, qtTXT, 0, 1, 0, 0, 0, 0, byte(len(rdata)>>8), byte(len(rdata)))
			r = append(r, rdata...)
			pc.WriteTo(r, from)
		}
	}()
	p := defaultProfile()
	p.Type, p.Host, p.Resolver, p.DnsType = "dns", "tun.example.com", pc.LocalAddr().String(), "txt"
	d, err := newDnsStream(&p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	msg := make([]byte, 6000)
	rand.Read(msg)
	go d.write(msg)
	got, err := d.readFull(len(msg))
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("dns echo: %v", err)
	}
}

func base32Std(s string) ([]byte, error) {
	var out []byte
	buf, bits := 0, 0
	for _, c := range strings.ToUpper(s) {
		i := strings.IndexRune(dsB32, c)
		if i < 0 {
			return nil, io.ErrUnexpectedEOF
		}
		buf = buf<<5 | i
		bits += 5
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(buf>>bits))
			buf &= 1<<bits - 1
		}
	}
	return out, nil
}
