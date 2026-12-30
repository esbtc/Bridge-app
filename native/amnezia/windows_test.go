package main

import "testing"

// The Windows helper checks AWG 3's bounds itself, like the app does at import.
func TestAwg3BoundsInHelper(t *testing.T) {
	base := "[Interface]\nPrivateKey = " + testPrivate + "\nAddress = 10.8.1.2/32\n"
	peer := "\n[Peer]\nPublicKey = " + testPrivate + "\nEndpoint = vpn.example.com:51820\n"
	for _, bad := range []string{
		"ContentPaddingAddition = 65536\n",
		"ContentPaddingAddition = 40-20\n",
		"RekeyAfterTime = 1000001\n",
		"MaxHandshakeAttempts = 100001\n",
		"Jc = 1-2\n",
	} {
		if _, err := ParseConfig(base + bad + peer); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	for _, good := range []string{
		"ContentPaddingAddition = 0-65535\n",
		"RekeyTimeout = 5\n",
		"HeaderProtectionKey =\nRandomTrailers =\nDisableCookies = false\n",
	} {
		if _, err := ParseConfig(base + good + peer); err != nil {
			t.Errorf("%q was refused: %v", good, err)
		}
	}
}

func TestDuplicateAndOffAndUnpadded(t *testing.T) {
	conf := "[Interface]\nPrivateKey = " + testPrivate + "\nAddress = 10.8.1.2/32\nMTU = 1280\nMTU = 1400\n\n[Peer]\nPublicKey = " + testPrivate + "\nEndpoint = vpn.example.com:51820\n"
	if _, err := ParseConfig(conf); err == nil {
		t.Error("a setting given twice was accepted")
	}
	// PersistentKeepalive = Off, and a key without its padding, as a hand-written config may have.
	unpadded := testPrivate[:len(testPrivate)-1]
	conf = "[Interface]\nPrivateKey = " + unpadded + "\nAddress = 10.8.1.2/32\n\n[Peer]\nPublicKey = " + testPrivate + "\nEndpoint = vpn.example.com:51820\nPersistentKeepalive = Off\n"
	if _, err := ParseConfig(conf); err != nil {
		t.Errorf("Off / unpadded key refused: %v", err)
	}
}

// Gateway proxies: https only, no userinfo, no localhost or private host.
func TestProxyURLUsable(t *testing.T) {
	for _, u := range []string{
		"https://proxy.example.com/",
		"https://8.8.8.8:8443/",
	} {
		if !proxyURLUsable(u) {
			t.Errorf("%s refused", u)
		}
	}
	for _, u := range []string{
		"http://proxy.example.com/",
		"https://user:pass@proxy.example.com/",
		"https://localhost/",
		"https://x.localhost/",
		"https://printer.local/",
		"https://127.0.0.1/",
		"https://192.168.1.1/",
		"https://10.0.0.5/",
		"https://[::1]/",
		"not a url",
		"",
	} {
		if proxyURLUsable(u) {
			t.Errorf("%s accepted", u)
		}
	}
}
