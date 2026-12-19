package ajkcore

import "testing"

func chatQ(name string) []byte {
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range splitDots(name) {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

func splitDots(s string) []string {
	var out []string
	st := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			out = append(out, s[st:i])
			st = i + 1
		}
	}
	return out
}

func TestChatDirectNames(t *testing.T) {
	for _, n := range []string{"g.whatsapp.net", "mmg.whatsapp.net", "edge-mqtt.facebook.com", "scontent.xx.fbcdn.net", "venus.web.telegram.org", "t.me", "www.messenger.com"} {
		if !dnsIsChatDirect(chatQ(n)) {
			t.Errorf("%s should be direct", n)
		}
	}
	for _, n := range []string{"google.com", "notfacebook.com", "telegram.org.evil.com", "apple.com"} {
		if dnsIsChatDirect(chatQ(n)) {
			t.Errorf("%s should NOT be direct", n)
		}
	}
}

func TestDirectSetSwitches(t *testing.T) {
	ans := func(ip [4]byte) []byte {
		a := chatQ("g.whatsapp.net")
		a[6], a[7] = 0, 1
		return append(a, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, ip[0], ip[1], ip[2], ip[3])
	}
	var d directSet
	d.setOn(false)
	d.setChat(true) // Apple off, chat on: learned chat addresses direct, Apple's 17/8 not
	d.learn(ans([4]byte{103, 1, 2, 3}))
	if !d.has(103<<24 | 1<<16 | 2<<8 | 3) {
		t.Error("learned chat address should be direct")
	}
	if d.has(17<<24 | 1) {
		t.Error("17/8 must follow the Apple switch")
	}
	var e directSet
	e.setOn(true) // Apple on, chat off: 17/8 direct, nothing else unless learned
	if !e.has(17<<24|1) || e.has(103<<24|1<<16|2<<8|3) {
		t.Error("apple-only switches wrong")
	}
	var f directSet // both off: nothing learned, nothing direct
	f.learn(ans([4]byte{103, 1, 2, 3}))
	if f.has(103<<24|1<<16|2<<8|3) || f.has(17<<24|1) {
		t.Error("both off must keep everything in the tunnel")
	}
}
