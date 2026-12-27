package ajkcore

import (
	"math"
	"math/rand"
	"sync"
	"sync/atomic"
)

// The ways to the server of the "UDP" type (Android: AjkUdp.Ports). A way = one of our sockets + one server port (slot << 16 | port), and
// for a mobile network each is a UDP connection of its own. Networks limit them in opposite manners, and a phone cannot ask which one applies:
//   - some cut every way after a little data (seen: some 100 KB) or time. A way must be left before that, for a new one;
//   - some allow only a few ways and drop the packets of all further ones. Then those that work must be kept;
//   - some end every way after a few packets: then each packet takes a new one ("spray").
//
// So: new ways are tested with a tiny packet first, and a way is given up only when a tested one is ready to replace it. How much a way may
// carry is learned: it is doubled while ways survive, and set below what one had carried when the network cut it. Every packet takes the
// next way. All of it is guarded by the link's lock.

const (
	udpSockets   = 4
	udpWayLeast  = 12 << 10
	udpWayFirst  = 32 << 10
	udpWayMost   = 4096 << 10
	udpWayOld    = 30_000_000
	udpSlice     = 10_000
	udpSpan      = 10
	udpSpans     = 30
	udpNewIn5Min = 60_000
	udpHour      = int64(3_600_000_000)
)

// What earlier sessions learned about the network, for the next one.
var udpMem struct {
	strikes atomic.Int32             // sessions and logins in a row that ended because nothing came back
	last    atomic.Pointer[[3]int64] // cut, longest age, when
	spray   atomic.Pointer[[2]int64] // packets per way, when: this network ends every way after a few packets
	look    atomic.Pointer[[2]int64] // look that the network lets through, when
	zone    atomic.Pointer[[4]int]   // lo, n, dlo, dn as a server said last

	mu     sync.Mutex
	made   [udpSpans]int // new ways lately
	span   int64
	pace   float64 // learned: new ways per second in the long run, 0 = not yet ...
	paceAt int64   // ... and until when it is not raised
}

// Large range: ports that networks and servers most often leave open; one of them is always among the first tried.
var udpUsual = []int{443, 20000, 4500, 3478, 8443, 500, 123}

type udpWayS struct {
	id          int
	born, bytes int64
	trial       bool
	rx, rxAt    int64 // packets that had come in on all ways when one came on this one
	tx          int   // ... and packets sent here since
	part        int64 // of the first ways each may carry a different part, so they do not all end at once
}

type udpSpare struct {
	way int
	at  int64
}

type udpMiss struct{ n, hits, at int64 }

type udpWays struct {
	lo, n     int
	dlo, dn   int   // ports of a large range that have a socket of their own at the server. Used first. dn = 0: none, or not reachable
	directOk  int64 // when one of them worked last
	begun     int64
	before0   int64
	began     int64
	echo      bool // the server answers a test on its way: only then a way counts as working
	spray     int  // a new way for every packet; so many answers may come on each. 0 = no
	noSpray   int64
	came      int64
	slot      [udpSockets]int // numbers of the sockets in use; one that is replaced gets a new one
	nextSlot  int
	good      []*udpWayS
	spare     []udpSpare // tested, not in use yet
	tests     []udpSpare // being tested, oldest first
	used      map[int]bool
	usedQ     udpDeque[int]
	before    []int // what worked before the last forget: tried again first
	cand      [udpSockets]int
	candAt    int64
	nextTest  int64
	wait      int64
	moveAt    int64
	failedN   int
	luck      float64
	misses    map[int]*udpMiss
	bad       map[int]int64
	hits      int64
	turn      int
	budget    int64 // bytes a way may carry
	cut       int64 // what the last way that was cut had carried ...
	cutUntil  int64 // ... believed until
	cutWait   int64
	cuts      int
	rolled    int
	trial     *udpWayS
	rate      float64
	rateAt    int64
	rateB     int64
	rtt       int64
	age       int64 // longest time a way is used; less when the network ends them earlier
	exhausted bool  // no unused way left on the sockets there are
	usual     int

	look      int       // what new ways look like
	looks     *sync.Map // way -> *lookPath; also read by the receivers
	looksN    int
	adoptedAt int64
	news      bool // told only now: this login began on other ports
	trialAt   int64
	checks    int   // checks of plain ways that failed ...
	alarms    int   // ... and times the server said that ways end early
	looksAt   int64 // until then the looks are not tried again

	allowed   float64
	allowedAt int64

	ups, downs         [64]int // packets sent / received in each of the last slices of time
	slice, got, busyAt int64
	have               int // unused ways the server should have now
	filledAt, doubtAt  int64
}

func newUDPWays(lo, hi int, now int64, looks *sync.Map) *udpWays {
	w := &udpWays{lo: lo, n: hi - lo + 1, used: map[int]bool{}, wait: 500_000, luck: 1, misses: map[int]*udpMiss{}, bad: map[int]int64{},
		budget: udpWayFirst, cut: udpNever, cutWait: 60_000_000, rtt: 100_000, age: udpWayOld, looks: looks}
	if w.n > 2000 {
		w.setDirect(max(lo, 20000), min(hi, 21999))
	}
	if l := udpMem.last.Load(); l != nil && now-l[2] < udpHour/2 {
		w.cut, w.age = l[0], l[1]
		if w.cut < udpNever {
			w.budget = max(udpWayLeast, min(udpWayFirst, w.cut*4/10))
			w.cutUntil = now + w.cutWait
		}
	}
	return w
}

func (w *udpWays) setDirect(a, b int) {
	if a >= w.lo && b < w.lo+w.n && b-a >= 63 {
		w.dlo, w.dn = a, b-a+1
	} else {
		w.dn = 0
	}
}

// path: how a way looks, nil = plain.
func (w *udpWays) path(way int) *lookPath {
	if x, ok := w.looks.Load(way); ok {
		return x.(*lookPath)
	}
	if w.look > 0 && w.spray == 0 && w.testing(way) >= 0 {
		if w.looksN++; w.looksN > 3000 {
			w.looksN = 0
			w.looks.Range(func(k, _ any) bool {
				if i := k.(int); !w.known(i) && w.testing(i) < 0 {
					w.looks.Delete(k)
				} else {
					w.looksN++
				}
				return true
			})
		}
		x := newLookPath(w.look)
		w.looks.Store(way, x)
		return x
	}
	return nil
}

func (w *udpWays) right(way int) bool {
	k := 0
	if x, ok := w.looks.Load(way); ok {
		k = x.(*lookPath).look
	}
	return k == w.look
}

func (w *udpWays) clearWays() {
	w.good, w.spare, w.tests = nil, nil, nil
	clear(w.misses)
}

// adopt: this look gets through: back to a few ways that are used again.
func (w *udpWays) adopt(k int, now int64) {
	w.look = k
	udpMem.look.Store(&[2]int64{int64(k), now})
	w.spray = 0
	udpMem.spray.Store(nil)
	w.clearWays()
	w.trial = nil
	w.budget, w.cut, w.age = udpWayFirst, udpNever, udpWayOld
	udpMem.last.Store(nil)
	w.begun, w.before0, w.began = now, w.came, 0
	w.adoptedAt = now
}

// many: a new way for every packet from now on.
func (w *udpWays) many(q int, now int64) {
	w.clearWays()
	w.got = 0
	w.spray = q
	udpMem.spray.Store(&[2]int64{int64(q), now})
}

func (w *udpWays) told(a, b int) {
	was := 0
	if w.dn > 0 {
		was = w.dlo
	}
	w.setDirect(a, b)
	udpMem.zone.Store(&[4]int{w.lo, w.n, w.dlo, w.dn})
	w.news = w.dn > 0 && w.dlo != was
}

func (w *udpWays) direct(way int) bool {
	p := way & 0xffff
	return w.dn == 0 || p >= w.dlo && p < w.dlo+w.dn
}

// renew: socket number k was replaced: its new number.
func (w *udpWays) renew(k int) int {
	w.nextSlot = w.nextSlot%32_000 + 1
	w.exhausted = false
	w.candAt = 0
	w.slot[k] = w.nextSlot
	return w.nextSlot
}

func (w *udpWays) has(port int) bool { return port >= w.lo && port < w.lo+w.n }

func (w *udpWays) any() int {
	if w.dn > 0 {
		return w.dlo + rand.Intn(w.dn)
	}
	return w.lo + rand.Intn(w.n)
}

func (w *udpWays) live(way int) bool {
	for _, s := range w.slot {
		if s == way>>16 {
			return true
		}
	}
	return false
}

func (w *udpWays) known(way int) bool {
	if w.find(way) >= 0 {
		return true
	}
	for _, x := range w.spare {
		if x.way == way {
			return true
		}
	}
	return false
}

func (w *udpWays) find(way int) int {
	for i, x := range w.good {
		if x.id == way {
			return i
		}
	}
	return -1
}

func (w *udpWays) testing(way int) int {
	for i, x := range w.tests {
		if x.way == way {
			return i
		}
	}
	return -1
}

func (w *udpWays) untest(way int) bool {
	i := w.testing(way)
	if i >= 0 {
		w.tests = append(w.tests[:i], w.tests[i+1:]...)
	}
	return i >= 0
}

func (w *udpWays) fresh(k int, now int64) int {
	for i := 0; i < 60; i++ {
		if k < 0 || i > 20 {
			k = rand.Intn(udpSockets)
		}
		port := w.any()
		way := w.slot[k]<<16 | port
		if w.bad[port] < now && !w.used[way] && w.testing(way) < 0 && !w.known(way) {
			return way
		}
	}
	w.exhausted = true
	return -1
}

// forget: not sure any more (another network, or silence): the old ways are asked first, together with a few new ones.
func (w *udpWays) forget() {
	// all at once silent: a dead spot, or each had what the network allows. Believing the second costs little: it grows again
	most := int64(0)
	for _, x := range w.good {
		most = max(most, x.bytes)
	}
	if most >= 8<<10 {
		w.budget = max(udpWayLeast, min(w.budget, most/2))
	}
	if len(w.good)+len(w.spare) > 0 {
		n := min(8, len(w.good)+len(w.spare))
		b := make([]int, 0, n)
		for _, x := range w.spare {
			if len(b) < n/2 || len(w.good) == 0 && len(b) < n {
				b = append(b, x.way)
			}
		}
		for i := len(w.good) - 1; i >= 0 && len(b) < n; i-- {
			b = append(b, w.good[i].id)
		}
		w.before = b
	}
	w.clearWays()
	clear(w.bad)
	w.trial = nil
	w.failedN = 0
	w.luck = 1
	w.wait = 500_000
	w.nextTest, w.candAt = 0, 0
}

// dropSlot: this socket is gone.
func (w *udpWays) dropSlot(s int) {
	g := w.good[:0]
	for _, x := range w.good {
		if x.id>>16 != s {
			g = append(g, x)
		}
	}
	w.good = g
	for _, l := range []*[]udpSpare{&w.spare, &w.tests} {
		k := (*l)[:0]
		for _, x := range *l {
			if x.way>>16 != s {
				k = append(k, x)
			}
		}
		*l = k
	}
	b := w.before[:0]
	for _, x := range w.before {
		if x>>16 != s {
			b = append(b, x)
		}
	}
	w.before = b
	w.candAt = 0
}

func (w *udpWays) want() int {
	// what is under way when a way is left still arrives there: enough ways that this is a small part of what one may carry
	least := udpSockets
	if w.budget < 512<<10 {
		least = 8
	}
	return max(least, min(32, int(w.rate*float64(w.rtt+60_000)/1e6*2/float64(w.budget))))
}

func (w *udpWays) leave(x *udpWayS) {
	if !w.used[x.id] {
		w.used[x.id] = true
		w.usedQ.push(x.id)
		if w.usedQ.len() > 4_000 {
			o, _ := w.usedQ.pop()
			delete(w.used, o)
		}
	}
	delete(w.misses, x.id)
	if x == w.trial {
		w.trial = nil
	}
}

func (w *udpWays) mayTry(now int64) bool {
	return w.budget < udpWayMost && (now >= w.cutUntil || w.budget*2 < w.cut/10*4)
}

func (w *udpWays) start(way int, now int64) *udpWayS {
	x := &udpWayS{id: way, born: now, rx: w.came, rxAt: now, part: 4}
	w.began++
	if !w.direct(way) || !w.right(way) {
		x.part = 0 // only until a direct one is there
	} else if w.trial == nil && w.mayTry(now) {
		w.trial = x
		x.trial = true
	}
	return x
}

func (w *udpWays) spent(x *udpWayS, now, part int64) bool {
	most, age := w.budget*x.part/4, w.age
	if x.trial {
		most = 4 * w.budget
	}
	if part > 1 {
		age = age * 3 / 5
	}
	return x.bytes >= most/part || now-x.born > age || !w.live(x.id)
}

func (w *udpWays) next(now int64) int {
	w.turn = (w.turn + 1) & 0xffffff
	if w.spray > 0 {
		w.upAt(now)
		w.ups[now/udpSlice%64]++
		w.have++
		w.filledAt = now
		udpMade(1, now)
		return w.slot[rand.Intn(udpSockets)]<<16 | (w.lo + rand.Intn(w.n))
	}
	if len(w.good) > 0 {
		i := w.turn % len(w.good)
		x := w.good[i]
		if w.spent(x, now, 1) {
			for len(w.spare) > 0 && now-w.spare[0].at > 15_000_000 { // tested too long ago
				w.spare = w.spare[1:]
			}
			if len(w.spare) > 0 {
				s := w.spare[0]
				w.spare = w.spare[1:]
				w.leave(x)
				w.rolled++
				x = w.start(s.way, now)
				w.good[i] = x
			} else if len(w.good) > w.want() && w.live(w.good[(i+1)%len(w.good)].id) {
				w.leave(x)
				w.good = append(w.good[:i], w.good[i+1:]...)
				x = w.good[i%len(w.good)]
			}
		}
		return x.id
	}
	if now > w.candAt {
		for i := range w.cand {
			c := w.fresh(i, now)
			if c < 0 || w.dn > 0 && i < udpSockets/2 { // should the direct ones be closed
				c = w.slot[i]<<16 | (w.lo + rand.Intn(w.n))
			}
			w.cand[i] = c
		}
		if w.n > 2000 {
			if w.usual++; w.usual%2 == 0 || w.dn == 0 {
				if u := udpUsual[w.usual/2%len(udpUsual)]; w.has(u) {
					w.cand[0] = w.slot[0]<<16 | u
				}
			}
		}
		w.candAt = now + 1_000_000
	}
	if len(w.before) > 0 {
		if w.turn&1 == 0 {
			return w.before[(w.turn>>1)%len(w.before)]
		}
		return w.cand[(w.turn>>1)%udpSockets]
	}
	return w.cand[w.turn%udpSockets]
}

// test: a way to try now with a small packet, or -1. Call until -1.
func (w *udpWays) test(now int64) int {
	if len(w.good) == 0 || w.spray > 0 {
		return -1
	}
	for len(w.tests) > 0 && now >= w.tests[0].at+1_000_000+2*w.rtt {
		way := w.tests[0].way
		w.tests = w.tests[1:]
		w.failed(now, way&0xffff)
	}
	if now < w.nextTest {
		return -1
	}
	need := w.want() - len(w.good) - len(w.spare)
	for _, x := range w.good {
		if w.spent(x, now, 3) {
			need++
		}
	}
	reserve := 2
	if w.budget < 512<<10 {
		reserve = 6
	}
	need = max(need, reserve-len(w.spare))
	if need <= 0 {
		return -1
	}
	// after many failures in a row: one at a time, and seldom
	most := 1
	if w.failedN < 24 {
		most = min(48, int(math.Ceil(float64(need)/math.Max(w.luck, .2))))
	}
	if len(w.tests) >= most {
		return -1
	}
	way := w.fresh(-1, now)
	if way >= 0 {
		w.tests = append(w.tests, udpSpare{way, now})
	}
	return way
}

func (w *udpWays) failed(now int64, port int) {
	w.luck *= .9
	if w.n > 1 && port >= 0 {
		if len(w.bad) > 5000 {
			clear(w.bad)
		}
		w.bad[port] = now + 60_000_000
	}
	w.failedN++
	if w.failedN >= 24 && w.dn > 0 && now > w.directOk+30_000_000 { // closed on the way: then the rest of the range
		w.dn, w.failedN, w.luck = 0, 0, 1
		return
	}
	if w.failedN >= 24 {
		w.nextTest = now + w.wait
		w.wait = min(60_000_000, w.wait*2)
	}
}

// heard: something came in on this way.
func (w *udpWays) heard(way, bytes int, now int64) {
	if way < 0 {
		return
	}
	w.came++
	if w.spray > 0 {
		w.got++
		return
	}
	if i := w.find(way); i >= 0 {
		x := w.good[i]
		x.rx, x.rxAt, x.tx = w.came, now, 0
		w.count(x, bytes, now)
		return
	}
	if len(w.good) == 0 || w.testing(way) >= 0 {
		w.proven(way, now)
	}
}

func (w *udpWays) sentOn(way, bytes int, now int64) {
	if i := w.find(way); i >= 0 {
		x := w.good[i]
		x.bytes += int64(bytes)
		x.tx++
		// it takes our packets, and all others get answers but this one: closed in the other direction
		if w.echo && x.tx >= 6 && w.came-x.rx > int64(max(24, 8*len(w.good))) && now > x.rxAt+2*w.rtt+200_000 && len(w.good) > 1 {
			w.ended(x, now)
		}
	}
	w.rateB += int64(bytes)
	w.tick(now)
}

func (w *udpWays) count(x *udpWayS, bytes int, now int64) {
	x.bytes += int64(bytes)
	w.rateB += int64(bytes)
	if x.bytes >= 4*w.budget && w.budget < udpWayMost { // it still works: twice that is safe, with room for what is under way
		if w.mayTry(now) {
			w.budget *= 2
			if w.budget > w.cut {
				w.cut = udpNever
			}
		}
		if w.trial != nil {
			w.trial.trial = false
		}
		w.trial = nil
	}
}

// rest: nothing going on: the newest few ways are enough to keep open.
func (w *udpWays) rest() {
	w.rate = 0
	for len(w.good) > udpSockets {
		w.leave(w.good[0])
		w.good = w.good[1:]
	}
	if n := len(w.spare) - udpSockets; n > 0 {
		w.spare = w.spare[n:]
	}
}

func (w *udpWays) tick(now int64) {
	if now-w.rateAt < 200_000 {
		return
	}
	r := float64(w.rateB) * 1e6 / float64(now-w.rateAt)
	if r > w.rate {
		w.rate = r
	} else {
		w.rate = w.rate*.7 + r*.3
	}
	w.rateAt = now
	w.rateB = 0
}

func (w *udpWays) proven(way int, now int64) {
	if !w.has(way&0xffff) || !w.live(way) {
		return
	}
	delete(w.misses, way)
	tested := w.untest(way)
	if w.dn > 0 && w.direct(way) {
		w.directOk = now
	}
	if tested {
		w.failedN = 0
		w.wait = 500_000
		w.luck = w.luck*.9 + .1
	}
	if w.known(way) || w.used[way] && len(w.good) > 0 {
		return
	}
	if len(w.good) < w.want() {
		x := w.start(way, now)
		if !x.trial && x.part > 0 {
			x.part = int64(1 + len(w.good)%4)
		}
		w.good = append(w.good, x)
	} else if tested && len(w.spare) < 48 {
		w.spare = append(w.spare, udpSpare{way, now})
	}
}

// ended: used, then nothing got through any more while the others work.
func (w *udpWays) ended(x *udpWayS, now int64) {
	if x.bytes < w.budget/4 && now-x.born > 1_500_000 { // hardly used and ended all the same: a matter of time
		w.cuts++
		w.age = max(1_000_000, min(w.age, (now-x.born)*6/10))
		udpMem.last.Store(&[3]int64{w.cut, w.age, now})
	} else if x.bytes >= 8<<10 { // the network cut it
		w.cuts++
		w.cut = min(w.cut, x.bytes)
		w.budget = max(udpWayLeast, min(w.budget, w.cut*4/10))
		w.cutUntil = now + w.cutWait
		w.cutWait = min(600_000_000, w.cutWait*2)
		udpMem.last.Store(&[3]int64{w.cut, w.age, now})
	} else if w.n > 1 {
		w.bad[x.id&0xffff] = now + 60_000_000
	}
	w.leave(x)
	if i := w.find(x.id); i >= 0 {
		w.good = append(w.good[:i], w.good[i+1:]...)
	}
	w.nextTest = min(w.nextTest, now+200_000)
}

// begin a login. The packets go to a few tested ways in turn, another port for each, and the ways are used again: a network's table of
// connections is not filled. Where every way ends after a few packets the server says so, and each packet takes a new way. After a session
// or login that got nothing back the other manner is tried.
func (w *udpWays) begin(now int64) {
	w.begun, w.before0, w.began = now, w.came, 0
	if z := udpMem.zone.Load(); z != nil && z[0] == w.lo && z[1] == w.n { // also when they were given up: another try
		w.dlo, w.dn = z[2], z[3]
	}
	w.look = 0
	if y := udpMem.look.Load(); y != nil && now-y[1] < 24*udpHour {
		w.look = int(y[0])
	}
	clearLooks(w.looks)
	x := udpMem.spray.Load()
	many := x != nil && now-x[1] < 6*udpHour
	w.spray = 0
	if w.n >= 16 && many == (udpMem.strikes.Load()%2 == 0) {
		w.spray = 2
		if x != nil {
			w.spray = int(x[0])
		}
	}
}

// over: the session ended.
func (w *udpWays) over(silent bool, now int64) {
	if silent {
		w.full(now)
	}
	if now-w.begun > 20_000_000 {
		udpMem.strikes.Store(0)
		if w.spray == 0 {
			udpMem.spray.Store(nil)
		}
	} else if silent && w.look > 0 { // it may not get through any more
		udpMem.look.Store(nil)
	} else if silent && !w.news {
		udpMem.strikes.Add(1)
	}
	w.news = false
}

// elsewhere: another network: what was good before says nothing.
func (w *udpWays) elsewhere(now int64) {
	w.begun, w.before0, w.began = now, w.came, 0
	w.trialAt, w.looksAt = 0, 0
}

// udpMade counts new ways and returns how many there were within five minutes. Networks remember every way for minutes and have room for
// only so many: then nothing at all gets through for a long time.
func udpMade(add int, now int64) int {
	m := &udpMem
	m.mu.Lock()
	defer m.mu.Unlock()
	s := now / 1_000_000 / udpSpan
	for i := max(m.span+1, s-udpSpans+1); i <= s; i++ {
		m.made[i%udpSpans] = 0
	}
	m.span = max(m.span, s)
	m.made[m.span%udpSpans] += add
	n := 0
	for _, x := range m.made {
		n += x
	}
	return n
}

// full: silence after very many ways: probably that was too much. Less from now on.
func (w *udpWays) full(now int64) {
	n := udpMade(0, now)
	m := &udpMem
	m.mu.Lock()
	defer m.mu.Unlock()
	if w.spray == 0 || n < 3_000 || now < m.paceAt-20_000_000 {
		return
	}
	// nobody says how many fit and how long each is kept; most often it is minutes
	if m.pace == 0 {
		m.pace = math.Max(100, float64(n)/60)
	} else {
		m.pace = math.Max(30, m.pace*.6)
	}
	m.paceAt = now + 60_000_000
	w.allowed = 0
}

// allow: so many new ways may be opened now: fast at first, slower the more there are.
func (w *udpWays) allow(want int, now int64) int {
	rate := math.Max(udpNewIn5Min/300.0, float64(udpNewIn5Min-udpMade(0, now))/10)
	m := &udpMem
	m.mu.Lock()
	if m.pace > 0 {
		rate = math.Min(rate, m.pace)
		if now > m.paceAt { // all well for a while
			m.pace *= 1.1
			m.paceAt = now + 15_000_000
		}
	}
	m.mu.Unlock()
	w.allowed = math.Min(256, w.allowed+float64(min(1_000_000, now-w.allowedAt))/1e6*rate)
	w.allowedAt = now
	k := int(math.Min(float64(want), w.allowed))
	w.allowed -= float64(k)
	return k
}

// asked: the server says how many packets of a way arrive. True = something changed.
func (w *udpWays) asked(q int, now int64) bool {
	// ways that carry this much are good enough (it may have seen a dead spot); and right after the other manner failed, wait
	if w.look > 0 && now < w.adoptedAt+3_000_000 {
		return false
	}
	if w.spray == 0 && (w.came-w.before0 > 40*(w.began+2) || udpMem.strikes.Load()%2 == 1 && now < w.begun+4_000_000) {
		return false
	}
	if w.n < 16 || q == 0 || q == 255 || now < w.noSpray || q == w.spray {
		return false
	}
	if w.spray == 0 {
		w.clearWays()
		w.got = 0
		if w.look > 0 { // it did not stay so
			w.look = 0
			clearLooks(w.looks)
			w.trialAt = now
		}
		udpMem.look.Store(nil)
	}
	w.spray = q
	udpMem.spray.Store(&[2]int64{int64(q), now})
	return true
}

// ---- a new way for every packet, and only a few answers on each: the server must have enough unused ways at any time

func (w *udpWays) upAt(now int64) {
	s := now / udpSlice
	for i := max(w.slice+1, s-63); i <= s; i++ {
		w.ups[i%64], w.downs[i%64] = 0, 0
	}
	w.slice = max(w.slice, s)
}

func (w *udpWays) sum(a *[64]int, us int64) int {
	n := 0
	for i, k := int64(0), min(63, us/udpSlice+1); i < k; i++ {
		n += a[(w.slice-i+64*4)%64]
	}
	return n
}

// left: the server had so many left half a round trip ago; what was on the way to it then comes on top.
func (w *udpWays) left(pool int, now int64) {
	w.upAt(now)
	w.have = pool + w.sum(&w.ups, w.rtt)
}

// gave: something for an app came in.
func (w *udpWays) gave(now int64) {
	w.upAt(now)
	w.downs[now/udpSlice%64]++
	w.busyAt = now
}

// lack: how many packets to send that are nothing but a way.
func (w *udpWays) lack(asks bool, lastRx, now int64) int {
	if w.spray == 0 {
		return 0
	}
	w.upAt(now)
	if asks {
		w.busyAt = now
	}
	busy := now-w.busyAt < 1_000_000
	if now-w.filledAt > 8_000_000 { // forgotten on the way by now
		w.have = 0
	}
	// asked for something and nothing comes: the answers may have used up the ways and got lost
	if t := 3*w.rtt + 100_000; busy && now-lastRx > t && now-w.doubtAt > t {
		w.doubtAt = now
		w.have = 0
	}
	want := 4
	if busy { // what comes in one round trip, four times: the speed may double within the next one
		want = min(4000, 64+4*w.sum(&w.downs, w.rtt+20_000)/max(1, w.spray))
	}
	return w.allow(max(0, min(64, want-w.have)), now)
}

func (w *udpWays) result(way int, arrived bool) {
	if w.spray > 0 {
		return
	}
	now := udpUs()
	if arrived {
		w.hits++
		delete(w.misses, way)
		if !w.echo && (len(w.good) == 0 || w.testing(way) >= 0) {
			w.proven(way, now)
		}
		return
	}
	if w.untest(way) {
		w.failed(now, way&0xffff)
		return
	}
	i := w.find(way)
	if i < 0 {
		return
	}
	m := w.misses[way]
	if m == nil {
		m = &udpMiss{hits: w.hits, at: now}
		w.misses[way] = m
	}
	// the others get through and this one stopped. The last one always stays.
	if m.n++; m.n >= 3 && now > m.at+150_000 && w.hits >= m.hits+2 && len(w.good) > 1 {
		w.ended(w.good[i], now)
	}
}
