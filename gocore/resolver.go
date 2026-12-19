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

// forgetResolved: the addresses of an old network mean nothing on a new one.
func forgetResolved() {
	resolver.mu.Lock()
	resolver.cache = map[string]resolvedEntry{}
	resolver.mu.Unlock()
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

func fetchHost(host string) string {
	ip := systemLookup(host, "ip4")
	if ip == "" {
		ip = dohLookup(host, "https://1.1.1.1/dns-query?name="+host+"&type=A")
	}
	if ip == "" {
		ip = dohLookup(host, "https://8.8.8.8/resolve?name="+host+"&type=A")
	}
	if ip == "" {
		ip = systemLookup(host, "ip") // AAAA-only server / IPv6-only network
	}
	if ip != "" {
		resolver.mu.Lock()
		resolver.cache[strings.ToLower(host)] = resolvedEntry{ip, time.Now()}
		resolver.mu.Unlock()
	}
	return ip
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
