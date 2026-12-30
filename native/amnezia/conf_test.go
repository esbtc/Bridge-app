package main

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// Keys made up for the test, not anyone's.
var (
	testPrivate = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	testPublic  = base64.StdEncoding.EncodeToString([]byte("fedcba9876543210fedcba9876543210"))
	testShared  = base64.StdEncoding.EncodeToString([]byte("sharedsharedsharedsharedshared!!"))
)

func sample() string {
	return `# exported by the AmneziaVPN app
[Interface]
PrivateKey = ` + testPrivate + `
Address = 10.8.1.2/32, fd00::2/128
DNS = 1.1.1.1, 1.0.0.1
MTU = 1376
Jc = 4
Jmin = 40
Jmax = 70
S1 = 52
S2 = 0
H1 = 1528357821
H2 = 1847591234
H3 = 975318642
H4 = 1262735122
I1 = <b 0xc6000000010843290a47ba8ba2ed000044d0e3efd9326adb60561baa3bc4b52471b2d459ddcc9a508dffddc97e4d40d811>
ListenPort = 51820

[Peer]
PublicKey = ` + testPublic + `
PresharedKey = ` + testShared + `
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25 # keeps the NAT open
`
}

func TestParseAmneziaConfig(t *testing.T) {
	c, err := ParseConfig(sample())
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsAmnezia() || c.MTU != 1376 || len(c.Addresses) != 2 || c.Addresses[0].String() != "10.8.1.2/32" || len(c.DNS) != 2 {
		t.Fatalf("read wrongly: %+v", c)
	}
	p := c.Peers[0]
	if p.Endpoint != "vpn.example.com:51820" || p.Keepalive != "25" || len(p.AllowedIPs) != 2 || p.PresharedKey == nil {
		t.Fatalf("peer read wrongly: %+v", p)
	}
	u := c.UAPI([]string{"192.0.2.7:51820"})
	for _, want := range []string{
		"private_key=" + hex.EncodeToString([]byte("0123456789abcdef0123456789abcdef")) + "\n",
		"jc=4\njmin=40\njmax=70\ns1=52\nh1=1528357821\nh2=1847591234\nh3=975318642\nh4=1262735122\ni1=<b 0xc6",
		"public_key=" + hex.EncodeToString([]byte("fedcba9876543210fedcba9876543210")) + "\n",
		"preshared_key=",
		"endpoint=192.0.2.7:51820\n",
		"persistent_keepalive_interval=25\n",
		"allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("UAPI lacks %q:\n%s", want, u)
		}
	}
	// S2 = 0 is off, and ListenPort is wg-quick's own.
	if strings.Contains(u, "s2=") || strings.Contains(u, "listen") {
		t.Errorf("UAPI has what it shouldn't:\n%s", u)
	}
	// amneziawg-go takes the keys before the first peer.
	if strings.Index(u, "h4=") > strings.Index(u, "public_key=") {
		t.Errorf("obfuscation after the peer:\n%s", u)
	}
}

func TestParsePlainWireGuard(t *testing.T) {
	text := "[Interface]\nPrivateKey=" + testPrivate + "\nAddress=10.0.0.2\nJc = 0\n[Peer]\nPublicKey=" + testPublic + "\nEndpoint=203.0.113.1:443\n"
	c, err := ParseConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	if c.IsAmnezia() || c.MTU != 1280 || c.DNS[0].String() != "1.1.1.1" || c.Addresses[0].String() != "10.0.0.2/32" || len(c.Peers[0].AllowedIPs) != 2 {
		t.Fatalf("read wrongly: %+v", c)
	}
}

func TestParseRefusesBrokenConfig(t *testing.T) {
	for _, text := range []string{
		"[Interface]\nAddress=10.0.0.2/32\n[Peer]\nPublicKey=" + testPublic + "\nEndpoint=1.2.3.4:1\n",
		"[Interface]\nPrivateKey=" + testPrivate + "\nAddress=10.0.0.2/32\n",
		"[Interface]\nPrivateKey=short\nAddress=10.0.0.2/32\n",
		"[Interface]\nPrivateKey=" + testPrivate + "\nAddress=10.0.0.2/32\n[Peer]\nPublicKey=" + testPublic + "\nEndpoint=1.2.3.4\n",
	} {
		if _, err := ParseConfig(text); err == nil {
			t.Errorf("accepted %q", text)
		}
	}
}

func TestHandshakeDone(t *testing.T) {
	if handshakeDone("public_key=ab\nlast_handshake_time_sec=0\n") || !handshakeDone("last_handshake_time_sec=1735300000\n") {
		t.Fatal("handshake read wrongly")
	}
}

// Amnezia's own servers (Amnezia Free and Premium) send AWG 2's headers as ranges, S3 and S4, and
// may send AWG 3's settings and a keepalive range.
func TestParseAwg2And3Settings(t *testing.T) {
	hp := base64.StdEncoding.EncodeToString([]byte("headerprotectionheaderprotection"))
	text := "[Interface]\nPrivateKey = " + testPrivate + "\nAddress = 172.29.0.5/32\nJc = 3\nJmin = 10\nJmax = 50\n" +
		"S1 = 64\nS2 = 67\nS3 = 17\nS4 = 14\nH1 = 1083487391-1083521230\nH2 = 1610297734-1610330291\nH3 = 1924436102 - 1924461212\nH4 = 2116003578-2116024017\n" +
		"I1 = <r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>\nI2 =\n" +
		"HeaderProtectionKey = " + hp + "\nContentPaddingAddition = 0-32\nRekeyAfterTime = 100-140\nRandomTrailers = true\nDisableCookies = false\n" +
		"[Peer]\nPublicKey = " + testPublic + "\nEndpoint = 203.0.113.9:39431\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25-35\n"
	c, err := ParseConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	u := c.UAPI([]string{"203.0.113.9:39431"})
	for _, want := range []string{
		"s3=17\ns4=14\nh1=1083487391-1083521230\nh2=1610297734-1610330291\nh3=1924436102-1924461212\nh4=2116003578-2116024017\ni1=<r 2><b 0x8580",
		"header_protection_key=" + hex.EncodeToString([]byte("headerprotectionheaderprotection")) + "\n",
		"content_padding_addition=0-32\nrekey_after_time=100-140\nrandom_trailers=true\n",
		"persistent_keepalive_interval=25-35\n",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("UAPI lacks %q:\n%s", want, u)
		}
	}
	if strings.Contains(u, "disable_cookies") || strings.Contains(u, "i2=") {
		t.Errorf("UAPI has settings that are off:\n%s", u)
	}
	for _, bad := range []string{"H1 = 200-100", "H2 = 1-2-3", "H3 = abc", "PersistentKeepalive = 9-1", "HeaderProtectionKey = short", "RandomTrailers = maybe"} {
		text := "[Interface]\nPrivateKey=" + testPrivate + "\nAddress=10.0.0.2/32\n" + bad + "\n[Peer]\nPublicKey=" + testPublic + "\nEndpoint=1.2.3.4:5\n"
		if strings.HasPrefix(bad, "Persistent") {
			text = "[Interface]\nPrivateKey=" + testPrivate + "\nAddress=10.0.0.2/32\n[Peer]\nPublicKey=" + testPublic + "\nEndpoint=1.2.3.4:5\n" + bad + "\n"
		}
		if _, err := ParseConfig(text); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// A config with a second [Peer] (with narrower AllowedIPs, as a hostile vpn:// key could add) is refused, and so
// are control characters, unknown sections and AmneziaWG settings out of their bounds.
func TestHostileConfigsAreRefused(t *testing.T) {
	head := "[Interface]\nPrivateKey=" + testPrivate + "\nAddress=10.0.0.2/32\n"
	peer := "[Peer]\nPublicKey=" + testPublic + "\nEndpoint=1.2.3.4:5\n"
	for name, text := range map[string]string{
		"two peers":     head + peer + "[Peer]\nPublicKey=" + testPublic + "\nEndpoint=6.6.6.6:5\nAllowedIPs=8.8.8.8/32\n",
		"control char":  head + "Jc = 4\x00\n" + peer,
		"unknown":       head + "[Evil]\nx=1\n" + peer,
		"jc too big":    head + "Jc = 100000\n" + peer,
		"jmin > jmax":   head + "Jmin = 90\nJmax = 40\n" + peer,
		"s1 not number": head + "S1 = abc\n" + peer,
		"bad chain":     head + "I1 = <b 0x00\n" + peer,
	} {
		if _, err := ParseConfig(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseConfig(head + "Jc = 4\nJmin = 40\nJmax = 70\nI1 = <r 2><b 0x858000010001>\n" + peer); err != nil {
		t.Errorf("a normal AmneziaWG config was refused: %v", err)
	}
}
