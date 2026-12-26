package ajkcore

import (
	"math/bits"
	"sync"
	"sync/atomic"
)

// ring is a byte queue that starts small and grows to what is needed: a quiet connection costs nothing, a download gets
// a large buffer. Its memory counts against the budget of the whole stack.
type ring struct {
	b    []byte
	head int
	n    int
	used *atomic.Int64 // bytes held by all rings
}

const ringMin = 12 // 4 KB

var ringPools [20]sync.Pool // by power of two: a busy phone opens and closes connections all the time

func ringAlloc(need int) []byte {
	k := max(bits.Len(uint(need-1)), ringMin)
	if v, _ := ringPools[k].Get().(*[]byte); v != nil {
		return *v
	}
	return make([]byte, 1<<k)
}

func ringFree(b []byte) {
	if len(b) > 0 {
		ringPools[bits.Len(uint(len(b)-1))].Put(&b)
	}
}

func (r *ring) grow(need int) {
	if need <= len(r.b) {
		return
	}
	n := ringAlloc(need)
	x, y := r.get(0, r.n)
	copy(n[copy(n, x):], y)
	r.used.Add(int64(len(n) - len(r.b)))
	ringFree(r.b)
	r.b, r.head = n, 0
}

func (r *ring) push(d []byte) {
	if len(d) == 0 {
		return
	}
	r.grow(r.n + len(d))
	at := (r.head + r.n) & (len(r.b) - 1)
	copy(r.b, d[copy(r.b[at:], d):])
	r.n += len(d)
}

// get returns n bytes from offset off on, in up to two pieces.
func (r *ring) get(off, n int) ([]byte, []byte) {
	if n == 0 {
		return nil, nil
	}
	at := (r.head + off) & (len(r.b) - 1)
	first := min(n, len(r.b)-at)
	return r.b[at : at+first], r.b[:n-first]
}

func (r *ring) consume(n int) {
	r.n -= n
	if r.n == 0 {
		r.head = 0
	} else {
		r.head = (r.head + n) & (len(r.b) - 1)
	}
}

func (r *ring) clear() {
	r.used.Add(int64(-len(r.b)))
	ringFree(r.b)
	r.b, r.head, r.n = nil, 0, 0
}
