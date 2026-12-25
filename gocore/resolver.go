package ajkcore

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Server names are resolved without depending on the carrier DNS.
// Mobile data (5G / IPv6-only / NAT64 carriers) often answers "no data" for the system lookup while Wi-Fi works.
// Order: cache -> system lookup (IPv4, 4 s) -> DNS-over-HTTPS to 1.1.1.1 / 8.8.8.8 (by IP, no DNS needed) -> any family.

type resolvedEntry struct {
	ip string
	at time.Time
}

var resolver = struct {
	mu         sync.Mutex
	cache      map[string]resolvedEntry
	refreshing map[string]bool
}{cache: map[string]resolvedEntry{}, refreshing: map[string]bool{}}

const resolverTTL = 300 * time.Second

// forgetResolved: another network. Every address is looked up again there, but used meanwhile: the new network's DNS is often
// not ready in the first seconds, and waiting for it was a large part of "no internet after a change".
func forgetResolved() {
	resolver.mu.Lock()
	for k, e := range resolver.cache {
		e.at = time.Time{}
		resolver.cache[k] = e
	}
	resolver.mu.Unlock()
}

// recheckHost: nothing answered at this address (the server moved?): looked up again at the next connection.
func recheckHost(host string) {
	k := strings.ToLower(host)
	resolver.mu.Lock()
	if e, ok := resolver.cache[k]; ok {
		e.at = time.Time{}
		resolver.cache[k] = e
	}
	resolver.mu.Unlock()
}

// primeHost: the address from the last session, used until it is looked up again (at once, in the background).
func primeHost(host string) string {
	ip := lastHost(host)
	if ip == "" {
		return ""
	}
	k := strings.ToLower(host)
	resolver.mu.Lock()
	if _, ok := resolver.cache[k]; !ok {
		resolver.cache[k] = resolvedEntry{ip: ip}
	}
	resolver.mu.Unlock()
	return ip
}

// resolveHost: a cached name is answered at once; an expired one is refreshed in the background ("" = not found).
func resolveHost(host string) string {
	key := strings.ToLower(host)
	resolver.mu.Lock()
	hit, ok := resolver.cache[key]
	resolver.mu.Unlock()
	if ok {
		if time.Since(hit.at) < resolverTTL {
			return hit.ip
		}
		resolver.mu.Lock()
		goRefresh := !resolver.refreshing[key]
		resolver.refreshing[key] = true
		resolver.mu.Unlock()
		if goRefresh {
			go func() {
				fetchHost(host)
				resolver.mu.Lock()
				delete(resolver.refreshing, key)
				resolver.mu.Unlock()
			}()
		}
		return hit.ip // stale beats waiting
	}
	return fetchHost(host)
}

// fetchHost asks the system first and, when it is slow, the two DoH servers next to it: one after the other took up to 18 s on a
// network whose DNS does not answer. The first address wins. After 2.5 s without any, the last known one is used.
func fetchHost(host string) string {
	res := make(chan string, 1)
	go func() {
		ip := lookupRace(host)
		if ip != "" {
			resolver.mu.Lock()
			resolver.cache[strings.ToLower(host)] = resolvedEntry{ip: ip, at: time.Now()}
			resolver.mu.Unlock()
			rememberHost(host, ip)
		}
		res <- ip
	}()
	last := lastHost(host)
	if last == "" {
		return <-res
	}
	select {
	case ip := <-res:
		if ip != "" {
			return ip
		}
	case <-time.After(2500 * time.Millisecond):
	}
	return last
}

func lookupRace(host string) string {
	const n = 3
	got := make(chan string, n)
	start := []chan struct{}{make(chan struct{}), make(chan struct{})}
	go func() { got <- systemLookup(host, "ip4") }()
	for i, url := range []string{"https://1.1.1.1/dns-query?name=" + host + "&type=A", "https://8.8.8.8/resolve?name=" + host + "&type=A"} {
		go func(i int, url string) {
			select {
			case <-start[i]:
			case <-time.After(time.Duration(i+1) * 700 * time.Millisecond):
			}
			got <- dohLookup(host, url)
		}(i, url)
	}
	next := 0
	for i := 0; i < n; i++ {
		if ip := <-got; ip != "" {
			for ; next < len(start); next++ { // the waiting ones end; nobody reads their answer
				close(start[next])
			}
			return ip
		}
		if next < len(start) { // failed: the next one need not wait
			close(start[next])
			next++
		}
	}
	return systemLookup(host, "ip") // AAAA-only server / IPv6-only network
}

func systemLookup(host, network string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, network, host)
	if err != nil || len(ips) == 0 {
		return ""
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
	}
	return ips[0].String()
}

var dohClient = &http.Client{
	Timeout: 5 * time.Second,
	Transport: &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 4 * time.Second}).DialContext,
		TLSHandshakeTimeout: 4 * time.Second,
		TLSClientConfig:     &tls.Config{CurvePreferences: smallHelloCurves},
		DisableKeepAlives:   true,
	},
}

func dohLookup(host, url string) string {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("accept", "application/dns-json")
	resp, err := dohClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return ""
	}
	var o struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if json.Unmarshal(body, &o) != nil {
		return ""
	}
	for _, a := range o.Answer {
		if a.Type == 1 && parseIPv4(a.Data) != nil {
			return a.Data
		}
	}
	return ""
}
