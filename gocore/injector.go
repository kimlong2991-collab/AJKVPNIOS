package ajkcore

import (
	"regexp"
	"strconv"
	"strings"
)

// Payload templates for "WebSocket + Proxy" (port of Injector.java). Placeholders: [crlf] [cr] [lf] [host] [hostcdn]
// [hostdomainvpscdn] [path] [port] [protocol] [ua] [key] [split].

const injectorUA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"
const splitMark = "\x00SPLIT\x00"

var (
	reTag     = regexp.MustCompile(`\[([A-Za-z_]+)\]`)
	reReqLine = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*\s+\S+\s+HTTP/\d(?:\.\d)?$`)
)

type injectPlan struct {
	parts     [][]byte
	requests  int
	handshake bool
	wsKey     string
}

func injectorActive(p *Profile) bool {
	return p.hasProxy() && strings.TrimSpace(p.Payload) != ""
}

func injectorRender(p *Profile, template, wsKey string) string {
	t := strings.ReplaceAll(template, "\r\n", "\n")
	t = strings.ReplaceAll(t, "\r", "\n")
	t = strings.ReplaceAll(t, `\r\n`, "\n")
	t = strings.ReplaceAll(t, `\n`, "\n")
	t = strings.ReplaceAll(t, "\n", "\r\n")
	return reTag.ReplaceAllStringFunc(t, func(m string) string {
		switch strings.ToLower(m[1 : len(m)-1]) {
		case "crlf":
			return "\r\n"
		case "cr":
			return "\r"
		case "lf":
			return "\n"
		case "split":
			return splitMark
		case "host":
			return p.hostHeader()
		case "hostcdn", "hostdomainvpscdn":
			if p.HostCDN == "" {
				return p.hostHeader()
			}
			return p.HostCDN
		case "path":
			return p.Path
		case "port":
			return strconv.Itoa(p.Port)
		case "protocol":
			return "HTTP/1.1"
		case "ua":
			return injectorUA
		case "key":
			return wsKey
		}
		return m
	})
}

func headerName(line string) string {
	c := strings.IndexByte(line, ':')
	if c <= 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(line[:c]))
}

func isUpgradeHead(head string) bool {
	lines := strings.Split(head, "\r\n")
	for _, l := range lines[1:] {
		if headerName(l) == "upgrade" {
			c := strings.IndexByte(l, ':')
			if strings.Contains(strings.ToLower(l[c+1:]), "websocket") {
				return true
			}
		}
	}
	return false
}

func injectorBuild(p *Profile, wsKey string, allowHandshake bool) injectPlan {
	text := injectorRender(p, p.Payload, wsKey)
	pieces := strings.Split(text, splitMark)
	all := ""
	var cuts []int
	for i, pc := range pieces {
		all += pc
		if i < len(pieces)-1 {
			cuts = append(cuts, len(all))
		}
	}
	full := all
	if !strings.HasSuffix(full, "\r\n\r\n") {
		if strings.HasSuffix(full, "\r\n") {
			full += "\r\n"
		} else {
			full += "\r\n\r\n"
		}
	}
	var heads []string
	rest := full
	for rest != "" {
		if i := strings.Index(rest, "\r\n\r\n"); i >= 0 {
			heads = append(heads, rest[:i])
			rest = rest[i+4:]
		} else {
			heads = append(heads, rest)
			break
		}
	}
	requests := 0
	for _, h := range heads {
		if reReqLine.MatchString(headFirstLine(h)) {
			requests++
		}
	}

	handshake := false
	key := wsKey
	if allowHandshake && wsKey != "" && len(heads) > 0 && isUpgradeHead(heads[len(heads)-1]) {
		last := heads[len(heads)-1]
		handshake = true
		lines := strings.Split(last, "\r\n")
		hasKey, hasVer := false, false
		for i, ln := range lines {
			if i == 0 {
				w := strings.Fields(ln)
				if len(w) == 3 && w[1] == "/" {
					lines[i] = w[0] + " " + p.Path + " " + w[2]
				}
				continue
			}
			switch headerName(ln) {
			case "sec-websocket-key":
				hasKey = true
				c := strings.IndexByte(ln, ':')
				key = strings.TrimSpace(ln[c+1:])
			case "sec-websocket-version":
				hasVer = true
			}
		}
		joined := strings.Join(lines, "\r\n")
		if !hasKey {
			joined += "\r\nSec-WebSocket-Key: " + wsKey
		}
		if !hasVer {
			joined += "\r\nSec-WebSocket-Version: 13"
		}
		start := len(full) - 4 - len(last)
		if start < 0 {
			start = 0
		}
		full = full[:start] + joined + "\r\n\r\n"
		kept := cuts[:0]
		for _, c := range cuts {
			if c <= start {
				kept = append(kept, c)
			}
		}
		cuts = kept
	}

	var parts [][]byte
	from := 0
	for _, c := range cuts {
		if c > from && c <= len(full) {
			parts = append(parts, latin1Bytes(full[from:c]))
			from = c
		}
	}
	if from < len(full) {
		parts = append(parts, latin1Bytes(full[from:]))
	}
	return injectPlan{parts: parts, requests: requests, handshake: handshake, wsKey: key}
}
