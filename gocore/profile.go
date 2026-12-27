package ajkcore

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Profile is one server entry as the Flutter side sends it (parsing / link formatting lives in Dart: lib/profile.dart).
type Profile struct {
	Secret   string `json:"secret"`
	Proto    string `json:"proto"`
	Net      string `json:"net"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Type     string `json:"type"`
	Security string `json:"security"`
	Path     string `json:"path"`
	Host     string `json:"host"`
	SNI      string `json:"sni"`
	Insecure bool   `json:"insecure"`
	HostCDN  string `json:"hostcdn"`
	Proxy    string `json:"proxy"`
	Payload  string `json:"payload"`
	Resolver string `json:"resolver"`
	DnsType  string `json:"dnsType"`
	Name     string `json:"name"`
	Lock     bool   `json:"lock"`
	Exp      int64  `json:"exp"`
	Notice   bool   `json:"notice"`
	Bind     string `json:"bind"`
	// VDNS server public key (64 hex).
	PubKey string `json:"pubkey"`
	// UDP: the server's port range ("10000-65535", Port = the first one), the inbound's password, and the name the server must confirm at
	// login (name-cert-verify; empty = not checked).
	Ports  string `json:"ports"`
	Obfs   string `json:"obfs"`
	Verify string `json:"verify"`

	h2 *h2Pool // ready HTTP/2 connections of a running VPN (nil in latency tests)
}

func defaultProfile() Profile {
	return Profile{Proto: "vless", Net: "tcp", Port: 80, Type: "ws", Security: "none", Path: "/ajk", DnsType: "txt", Name: "AJK"}
}

func decodeProfile(js string) (Profile, error) {
	p := defaultProfile()
	if err := json.Unmarshal([]byte(js), &p); err != nil {
		return p, ajkErr("bad profile")
	}
	return p, nil
}

func (p *Profile) isTLS() bool     { return p.Security == "tls" }
func (p *Profile) isDns() bool     { return p.Type == "dns" }
func (p *Profile) isDns2() bool    { return p.Type == "dns2" }
func (p *Profile) isDnsLike() bool { return p.isDns() || p.isDns2() }
func (p *Profile) isSocks5() bool  { return p.Type == "socks5" }
func (p *Profile) isVayDns() bool  { return p.Type == "vaydns" || p.Type == "vdns" }
func (p *Profile) isUdp() bool     { return p.Type == "udp" }

// portRange is the first and last UDP port of the server.
func (p *Profile) portRange() (int, int) {
	s := strings.Map(func(r rune) rune {
		if r == '~' || r == ':' || r >= 0x2010 && r <= 0x2014 || r == 0x2212 { // dashes that keyboards and copied text have
			return '-'
		}
		return r
	}, p.Ports)
	a, b, two := strings.Cut(s, "-")
	lo, err := strconv.Atoi(strings.TrimSpace(a))
	hi := lo
	if err == nil && two {
		hi, err = strconv.Atoi(strings.TrimSpace(b))
	}
	if err != nil || lo < 1 || hi < lo || hi > 65535 {
		return p.Port, p.Port
	}
	return lo, hi
}
func (p *Profile) isV2() bool      { return p.Type == "v2ray" }

// needsClock: AJK hello and VMess carry the time; the server refuses a clock more than 120 s off (looks like a timeout).
func (p *Profile) needsClock() bool {
	if p.isV2() {
		return p.Proto == "vmess"
	}
	return !(p.isSocks5() || p.isVayDns())
}

func (p *Profile) hasProxy() bool { return strings.TrimSpace(p.Proxy) != "" }

func (p *Profile) socksUser() string {
	if i := strings.IndexByte(p.Secret, ':'); i >= 0 {
		return p.Secret[:i]
	}
	return p.Secret
}

func (p *Profile) socksPass() string {
	if i := strings.IndexByte(p.Secret, ':'); i >= 0 {
		return p.Secret[i+1:]
	}
	return ""
}

// hostHeader is the Host header / :authority. No host but TLS with an SNI: the SNI (same as Android).
func (p *Profile) hostHeader() string {
	if p.Host != "" {
		return p.Host
	}
	if p.isTLS() && p.SNI != "" {
		return p.SNI
	}
	return p.Address
}

func (p *Profile) serverName() string {
	if p.SNI != "" {
		return p.SNI
	}
	if p.Host != "" {
		return p.Host
	}
	return p.Address
}

// splitHostPort parses "host", "host:port", "[v6]" or "[v6]:port".
func splitHostPort(value string, defPort int) (string, int, bool) {
	x := strings.TrimSpace(value)
	if x == "" {
		return "", 0, false
	}
	var h, port string
	if strings.HasPrefix(x, "[") {
		e := strings.IndexByte(x, ']')
		if e < 0 {
			return "", 0, false
		}
		h = x[1:e]
		rest := x[e+1:]
		if strings.HasPrefix(rest, ":") {
			port = rest[1:]
		} else if rest != "" {
			return "", 0, false
		}
	} else if strings.Count(x, ":") == 1 {
		c := strings.IndexByte(x, ':')
		h, port = x[:c], x[c+1:]
	} else {
		h = x
	}
	h = strings.TrimSpace(h)
	if h == "" || strings.Contains(h, " ") {
		return "", 0, false
	}
	pn := defPort
	if ps := strings.TrimSpace(port); ps != "" {
		v, err := strconv.Atoi(ps)
		if err != nil {
			return "", 0, false
		}
		pn = v
	}
	if pn < 1 || pn > 65535 {
		return "", 0, false
	}
	return h, pn, true
}

func (p *Profile) dnsHost() string {
	if p.isDns() && strings.TrimSpace(p.Resolver) != "" {
		if h, _, ok := splitHostPort(p.Resolver, 53); ok {
			return h
		}
	}
	return strings.TrimSpace(p.Address)
}

func (p *Profile) dnsPort() int {
	if p.isDns() && strings.TrimSpace(p.Resolver) != "" {
		if _, port, ok := splitHostPort(p.Resolver, 53); ok {
			return port
		}
	}
	return p.Port
}

func (p *Profile) proxyHost() string {
	x := strings.TrimSpace(p.Proxy)
	if strings.HasPrefix(x, "[") {
		if e := strings.IndexByte(x, ']'); e >= 0 {
			return x[1:e]
		}
		return x[1:]
	}
	if c := strings.LastIndexByte(x, ':'); c >= 0 {
		return x[:c]
	}
	return x
}

func (p *Profile) proxyPort() int {
	x := strings.TrimSpace(p.Proxy)
	c := strings.LastIndexByte(x, ':')
	if c < 0 || strings.HasSuffix(x, "]") {
		return 80
	}
	v, err := strconv.Atoi(strings.TrimSpace(x[c+1:]))
	if err != nil {
		return -1
	}
	return v
}

// TunnelConfig is everything the tunnel needs, as one JSON blob (providerConfiguration["config"]).
type tunnelConfig struct {
	Profile         Profile  `json:"profile"`
	DNS             []string `json:"dns"`
	BypassLan       bool     `json:"bypassLan"`
	Congestion      int      `json:"congestion"`
	DNSCache        bool     `json:"dnsCache"`
	DeviceID        string   `json:"deviceId"`
	DeviceName      string   `json:"deviceName"`
	IncludeAll      bool     `json:"includeAll"`
	IncludeApns     bool     `json:"includeApns"`
	ChatDirect     bool     `json:"chatDirect"`
	IncludeCellular bool     `json:"includeCellular"`
	Mux             bool     `json:"mux"`
	MuxSessions     int      `json:"muxSessions"`
	Quic            bool     `json:"quic"`
	ServerID        string   `json:"serverId"`
	Warp            bool     `json:"warp"` // Cloudflare WARP: phone -> server -> WARP (warp.go)
}

// decodeConfig: missing keys (older app config) fall back to the defaults.
func decodeConfig(js string) (*tunnelConfig, error) {
	var raw struct {
		Profile json.RawMessage `json:"profile"`
	}
	if err := json.Unmarshal([]byte(js), &raw); err != nil || len(raw.Profile) == 0 {
		return nil, ajkErr("Bad VPN configuration")
	}
	c := &tunnelConfig{Congestion: 1, DNSCache: true, IncludeAll: true, Mux: true, MuxSessions: 4}
	if err := json.Unmarshal([]byte(js), c); err != nil {
		return nil, ajkErr("Bad VPN configuration")
	}
	p, err := decodeProfile(string(raw.Profile))
	if err != nil {
		return nil, ajkErr("Bad VPN configuration")
	}
	c.Profile = p
	return c, nil
}
