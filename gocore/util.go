// Package ajkcore is the AJKVPN engine for iOS (Go port of the former Swift core in ios_overlay/Core).
//
// It is built with `gomobile bind` into Ajkcore.xcframework and linked into both the app (latency tests) and the
// PacketTunnel network extension (the VPN itself). The exported API lives in engine.go; everything else is internal.
package ajkcore

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------- errors

// errEOF is the clean end of a stream ("connection closed").
var errEOF = errors.New("connection closed")

func ajkErr(msg string) error { return errors.New(msg) }

func isEOF(err error) bool { return err != nil && err.Error() == errEOF.Error() }

// ---------------------------------------------------------------------- time

var startMono = time.Now()

// nowSec is a monotonic clock in seconds (like DispatchTime uptime in the Swift core).
func nowSec() float64 { return time.Since(startMono).Seconds() }

// nowMs is wall clock milliseconds.
func nowMs() int64 { return time.Now().UnixMilli() }

func durSec(s float64) time.Duration { return time.Duration(s * float64(time.Second)) }

// ---------------------------------------------------------------------- bytes

func u16(b []byte, o int) int         { return int(b[o])<<8 | int(b[o+1]) }
func u32(b []byte, o int) uint32      { return binary.BigEndian.Uint32(b[o:]) }
func put16(b []byte, o int, v int)    { b[o] = byte(v >> 8); b[o+1] = byte(v) }
func put32(b []byte, o int, v uint32) { binary.BigEndian.PutUint32(b[o:], v) }

func be32(v int) []byte { return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func randU32() uint32 { return binary.BigEndian.Uint32(randBytes(4)) }

// randIntn returns a uniform-enough value in [0, n).
func randIntn(n int) int {
	if n <= 1 {
		return 0
	}
	return int(binary.BigEndian.Uint64(randBytes(8)) % uint64(n))
}

// latin1 keeps every byte of an HTTP head as one rune (headers are bytes, not UTF-8).
func latin1String(b []byte) string {
	r := make([]rune, len(b))
	for i, x := range b {
		r[i] = rune(x)
	}
	return string(r)
}

func latin1Bytes(s string) []byte {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		out = append(out, byte(r))
	}
	return out
}

// base64Decode is lenient like the Swift / Java version (whitespace skipped, stops at '=').
func base64Decode(src []byte) ([]byte, error) {
	out := make([]byte, 0, len(src)*3/4)
	buf, bits := 0, 0
	for _, c := range src {
		if c == '=' {
			break
		}
		if c == '\r' || c == '\n' || c == ' ' || c == '\t' {
			continue
		}
		var v int
		switch {
		case c >= 'A' && c <= 'Z':
			v = int(c - 'A')
		case c >= 'a' && c <= 'z':
			v = int(c-'a') + 26
		case c >= '0' && c <= '9':
			v = int(c-'0') + 52
		case c == '+':
			v = 62
		case c == '/':
			v = 63
		default:
			return nil, ajkErr("bad base64 in DNS answer")
		}
		buf = (buf<<6 | v) & 0xffffff
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(buf>>bits))
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------- addresses

func parseIPv4(s string) []byte {
	p := strings.Split(s, ".")
	if len(p) != 4 {
		return nil
	}
	r := make([]byte, 4)
	for i, x := range p {
		if x == "" || len(x) > 3 {
			return nil
		}
		for _, c := range x {
			if c < '0' || c > '9' {
				return nil
			}
		}
		v, err := strconv.Atoi(x)
		if err != nil || v > 255 {
			return nil
		}
		r[i] = byte(v)
	}
	return r
}

func ipString(a uint32) string {
	return strconv.Itoa(int(a>>24&0xff)) + "." + strconv.Itoa(int(a>>16&0xff)) + "." +
		strconv.Itoa(int(a>>8&0xff)) + "." + strconv.Itoa(int(a&0xff))
}

func ipU32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }

func stripBrackets(h string) string {
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		return h[1 : len(h)-1]
	}
	return h
}

// ---------------------------------------------------------------------- monitor

// monitor is a mutex plus a broadcast channel: waiters can give up after a deadline or when a done channel closes.
// State is changed with mu held; call broadcastLocked() (mu held) or broadcast() after changing it.
type monitor struct {
	mu sync.Mutex
	ch chan struct{}
}

func (m *monitor) chLocked() chan struct{} {
	if m.ch == nil {
		m.ch = make(chan struct{})
	}
	return m.ch
}

func (m *monitor) broadcastLocked() {
	if m.ch != nil {
		close(m.ch)
		m.ch = nil
	}
}

func (m *monitor) broadcast() {
	m.mu.Lock()
	m.broadcastLocked()
	m.mu.Unlock()
}

// waitLocked blocks (mu held on entry and on return) until pred() holds or the deadline passes (zero = none).
// Returns pred().
func (m *monitor) waitLocked(pred func() bool, deadline time.Time) bool {
	for !pred() {
		c := m.chLocked()
		m.mu.Unlock()
		if deadline.IsZero() {
			<-c
		} else {
			d := time.Until(deadline)
			if d <= 0 {
				m.mu.Lock()
				return pred()
			}
			t := time.NewTimer(d)
			select {
			case <-c:
				t.Stop()
			case <-t.C:
			}
		}
		m.mu.Lock()
	}
	return true
}

// wakeFlag is a one-shot wake with timeout (replacement of wait(t) / notify).
type wakeFlag struct{ c chan struct{} }

func newWakeFlag() *wakeFlag { return &wakeFlag{c: make(chan struct{}, 1)} }

func (w *wakeFlag) set() {
	select {
	case w.c <- struct{}{}:
	default:
	}
}

func (w *wakeFlag) wait(timeout time.Duration) {
	t := time.NewTimer(timeout)
	select {
	case <-w.c:
		t.Stop()
	case <-t.C:
	}
}

// intDeque is a FIFO of ints with push at both ends (retransmit queue).
type intDeque struct {
	buf  []int
	head int
}

func (d *intDeque) empty() bool   { return d.head >= len(d.buf) }
func (d *intDeque) addLast(v int) { d.buf = append(d.buf, v) }
func (d *intDeque) addFirst(v int) {
	if d.head > 0 {
		d.head--
		d.buf[d.head] = v
		return
	}
	d.buf = append([]int{v}, d.buf...)
}
func (d *intDeque) peekFirst() (int, bool) {
	if d.head < len(d.buf) {
		return d.buf[d.head], true
	}
	return 0, false
}
func (d *intDeque) pollFirst() {
	if d.head >= len(d.buf) {
		return
	}
	d.head++
	if d.head > 1024 && d.head*2 > len(d.buf) {
		d.buf = append([]int(nil), d.buf[d.head:]...)
		d.head = 0
	}
}

// fifo is a queue with O(1) pops.
type fifo[T any] struct {
	a    []T
	head int
}

func (f *fifo[T]) count() int  { return len(f.a) - f.head }
func (f *fifo[T]) empty() bool { return f.head >= len(f.a) }
func (f *fifo[T]) push(v T)    { f.a = append(f.a, v) }
func (f *fifo[T]) last() (T, bool) {
	var z T
	if f.empty() {
		return z, false
	}
	return f.a[len(f.a)-1], true
}
func (f *fifo[T]) pop() (T, bool) {
	var z T
	if f.head >= len(f.a) {
		return z, false
	}
	v := f.a[f.head]
	f.a[f.head] = z
	f.head++
	if f.head > 256 && f.head*2 > len(f.a) {
		f.a = append([]T(nil), f.a[f.head:]...)
		f.head = 0
	}
	return v, true
}
func (f *fifo[T]) clear() { f.a = nil; f.head = 0 }

// withTimeout runs body in a goroutine and fails after d. A value that arrives too late goes to late (to close it).
func withTimeout[T any](d time.Duration, late func(T), body func() (T, error)) (T, error) {
	type res struct {
		v   T
		err error
	}
	ch := make(chan res, 1)
	var mu sync.Mutex
	done := false
	go func() {
		v, err := body()
		mu.Lock()
		gaveUp := done
		done = true
		mu.Unlock()
		if gaveUp {
			if err == nil && late != nil {
				late(v)
			}
			return
		}
		ch <- res{v, err}
	}()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case r := <-ch:
		return r.v, r.err
	case <-t.C:
		mu.Lock()
		if !done {
			done = true
			mu.Unlock()
			var z T
			return z, ajkErr("Server did not answer in time")
		}
		mu.Unlock()
		r := <-ch
		return r.v, r.err
	}
}
