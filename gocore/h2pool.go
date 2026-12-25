package ajkcore

import (
	"sync"
	"time"
)

// Ready HTTP/2 connections (TCP + TLS + HTTP/2 preface done) for V2RAY XHTTP / gRPC. Every app connection and every
// game socket has its own HTTP/2 connection; on mobile data the TCP and TLS round trips of each new one were the
// longest part of opening a page or joining a match. Each connection is still used by one app connection only.
type h2Pool struct {
	p       Profile // without its own pool: dialing never takes from it
	mu      sync.Mutex
	on      bool
	conns   []h2Warm
	filling int
	gen     int // counts resets: a connection dialed before the last one belongs to the old network
	lastUse time.Time
	noFill  time.Time
	early   int // ready connections the server closed unused, in a row
}

type h2Warm struct {
	h  *h2Conn
	at time.Time
}

const (
	h2PoolTarget = 2
	h2PoolTTL    = 20 * time.Second
	h2PoolActive = 45 * time.Second // refilled while the phone is in use; a sleeping phone's radio stays off
)

// h2Poolable: V2RAY xhttp (TLS) and gRPC, not through an HTTP proxy.
func h2Poolable(p *Profile) bool {
	if p.hasProxy() {
		return false
	}
	if p.Type == "grpc" {
		return true
	}
	return p.Type == "v2ray" && (p.Net == "grpc" || ((p.Net == "xhttp" || p.Net == "splithttp") && p.isTLS()))
}

// dialH2 opens a new HTTP/2 connection to the server, read loop running.
func dialH2(p *Profile) (*h2Conn, error) {
	var tcp *tcpConn
	var err error
	if p.isTLS() && !p.hasProxy() {
		tcp, err = transportConnectH2(p)
	} else {
		tcp, err = transportConnect(p) // h2c (or through the HTTP proxy)
	}
	if err != nil {
		return nil, err
	}
	h := newH2Conn(tcp)
	if err := h.start(); err != nil {
		tcp.close()
		return nil, err
	}
	return h, nil
}

// takeH2 is a ready connection of the profile's pool, nil when there is none.
func takeH2(p *Profile) *h2Conn {
	if p.h2 == nil {
		return nil
	}
	return p.h2.take()
}

func (o *h2Pool) take() *h2Conn {
	o.mu.Lock()
	o.lastUse = time.Now()
	o.pruneLocked()
	var h *h2Conn
	if n := len(o.conns); n > 0 {
		h = o.conns[n-1].h // the newest
		o.conns = o.conns[:n-1]
		o.early = 0
	}
	o.mu.Unlock()
	o.refill()
	return h
}

func (o *h2Pool) pruneLocked() {
	kept := o.conns[:0]
	for _, w := range o.conns {
		switch {
		case w.h.failureErr() != nil:
			o.early++
			if o.early >= 4 { // this server does not keep unused connections
				o.noFill = time.Now().Add(10 * time.Minute)
				o.early = 0
			}
		case time.Since(w.at) > h2PoolTTL:
			go w.h.close()
		default:
			kept = append(kept, w)
		}
	}
	o.conns = kept
}

func (o *h2Pool) refill() {
	o.mu.Lock()
	defer o.mu.Unlock()
	target := h2PoolTarget
	if gameLive.Load() > 0 {
		target = 1
	}
	if !o.on || time.Now().Before(o.noFill) {
		return
	}
	for n := target - len(o.conns) - o.filling; n > 0; n-- {
		o.filling++
		g := o.gen
		go func() {
			h, err := dialH2(&o.p)
			o.mu.Lock()
			if g == o.gen {
				o.filling--
			}
			keep := err == nil && o.on && g == o.gen
			if keep {
				o.conns = append(o.conns, h2Warm{h, time.Now()})
			} else if err != nil && g == o.gen {
				o.noFill = time.Now().Add(5 * time.Second)
			}
			o.mu.Unlock()
			if err == nil && !keep {
				h.close()
			}
		}()
	}
}

// maintain runs every 2 s (the client's keeper).
func (o *h2Pool) maintain() {
	o.mu.Lock()
	o.pruneLocked()
	busy := time.Since(o.lastUse) < h2PoolActive
	o.mu.Unlock()
	if busy {
		o.refill()
	}
}

func (o *h2Pool) enable() {
	o.mu.Lock()
	o.on = true
	o.lastUse = time.Now()
	o.mu.Unlock()
	o.refill()
}

// clear closes every ready connection (another network); off = and opens no more (VPN stopped).
func (o *h2Pool) clear(off bool) {
	o.mu.Lock()
	all := o.conns
	o.conns = nil
	o.gen++
	o.filling = 0
	o.noFill = time.Time{}
	if off {
		o.on = false
	}
	o.mu.Unlock()
	for _, w := range all {
		go w.h.close()
	}
}
