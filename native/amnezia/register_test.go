package main

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/curve25519"
)

// A server config as Amnezia's API sends it back, AWG 2 and 3 settings and all; made up for the test.
func apiServerJSON() map[string]any {
	last, _ := json.Marshal(map[string]any{
		"client_priv_key":       privateKeyPlaceholder,
		"client_ip":             "172.29.0.5/32",
		"server_pub_key":        testPublic,
		"psk_key":               testShared,
		"hostName":              "203.0.113.9",
		"port":                  39431,
		"allowed_ips":           []string{"0.0.0.0/0"},
		"persistent_keep_alive": "25-35",
		"Jc":                    "3", "Jmin": "10", "Jmax": "50", "S1": "64", "S2": "67", "S3": "17", "S4": "14",
		"H1": "1083487391-1083521230", "H2": "1610297734-1610330291", "H3": "1924436102-1924461212", "H4": "2116003578-2116024017",
		"I1": "<r 2><b 0x8580>",
	})
	return map[string]any{
		"name": "AmneziaFree IR", "description": "AmneziaFree for Iran", "dns1": "1.1.1.1", "dns2": "1.0.0.1",
		"hostName": "203.0.113.9", "config_version": 2, "defaultContainer": "amnezia-awg",
		"containers": []any{map[string]any{"container": "amnezia-awg", "awg": map[string]any{"last_config": string(last), "port": "39431"}}},
	}
}

func vpnLink(v any, framed bool) string {
	b, _ := json.Marshal(v)
	if framed {
		b = qCompress(b)
	}
	return "vpn://" + base64.RawURLEncoding.EncodeToString(b)
}

func TestDecodeVpnKey(t *testing.T) {
	want := map[string]any{"name": "AmneziaFree IR", "config_version": 1.0}
	b, _ := json.Marshal(want)
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	_, _ = w.Write(b)
	_ = w.Close()
	for what, text := range map[string]string{
		"qCompress":         vpnLink(want, true),
		"qCompress, padded": "vpn://" + base64.URLEncoding.EncodeToString(qCompress(b)),
		"plain zlib":        "vpn://" + base64.RawURLEncoding.EncodeToString(z.Bytes()),
		"plain JSON":        "vpn://" + base64.StdEncoding.EncodeToString(b),
		"no vpn://":         base64.RawURLEncoding.EncodeToString(qCompress(b)),
	} {
		got, err := decodeVpnKey(text)
		if err != nil || got["name"] != "AmneziaFree IR" {
			t.Errorf("%s: %v %v", what, got, err)
		}
	}
	if _, err := decodeVpnKey("vpn://bm90IGpzb24"); err == nil {
		t.Error("read a key that holds no JSON")
	}
}

type fakeGateway struct {
	t       *testing.T
	private *rsa.PrivateKey
	pem     string
	got     map[string]any
	reply   map[string]any // sent encrypted; nil sends the config
}

func newFakeGateway(t *testing.T) *fakeGateway {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return &fakeGateway{t: t, private: k, pem: strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))}
}

// ServeHTTP opens the request as the gateway would and answers in the same AES key.
func (f *fakeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/config" || r.Method != "POST" || r.Header.Get("X-Client-Request-ID") == "" || r.Header.Get("Content-Type") != "application/json" {
		f.t.Errorf("request %s %s %v", r.Method, r.URL.Path, r.Header)
	}
	var body map[string]string
	_ = json.NewDecoder(r.Body).Decode(&body)
	sealedKey, _ := base64.StdEncoding.DecodeString(body["key_payload"])
	keyJSON, err := rsa.DecryptPKCS1v15(rand.Reader, f.private, sealedKey)
	if err != nil {
		f.t.Fatalf("key_payload: %v", err)
	}
	var keys map[string]string
	_ = json.Unmarshal(keyJSON, &keys)
	key, _ := base64.StdEncoding.DecodeString(keys["aes_key"])
	iv, _ := base64.StdEncoding.DecodeString(keys["aes_iv"])
	salt, _ := base64.StdEncoding.DecodeString(keys["aes_salt"])
	if len(key) != 32 || len(iv) != 32 || len(salt) != 8 {
		f.t.Fatalf("key sizes %d %d %d", len(key), len(iv), len(salt))
	}
	sealed, _ := base64.StdEncoding.DecodeString(body["api_payload"])
	plain, ok := decryptCBC(sealed, key, iv)
	if !ok {
		f.t.Fatal("api_payload doesn't decrypt")
	}
	_ = json.Unmarshal(plain, &f.got)
	reply := f.reply
	if reply == nil {
		reply = map[string]any{"config": vpnLink(apiServerJSON(), true), "service_info": map[string]any{}}
	}
	out, _ := json.Marshal(reply)
	block, _ := aes.NewCipher(key)
	padded := pkcs7(out)
	cipher.NewCBCEncrypter(block, iv[:16]).CryptBlocks(padded, padded)
	_, _ = w.Write(padded)
}

func gatewayKey() map[string]any {
	return map[string]any{
		"config_version": 2, "name": "AmneziaFree IR",
		"api_config": map[string]any{"service_type": "amnezia-free", "service_protocol": "awg", "user_country_code": "ir"},
		"auth_data":  map[string]any{"api_key": "made-up-for-the-test"},
	}
}

func checkRegistered(t *testing.T, server map[string]any, private string) {
	t.Helper()
	last := server["containers"].([]any)[0].(map[string]any)["awg"].(map[string]any)["last_config"].(string)
	if strings.Contains(last, privateKeyPlaceholder) || !strings.Contains(last, private) {
		t.Fatalf("the private key isn't in the config: %s", last)
	}
}

func TestRegisterThroughGateway(t *testing.T) {
	f := newFakeGateway(t)
	srv := httptest.NewServer(f)
	defer srv.Close()
	r := &registrar{client: srv.Client(), uuid: "11111111-2222-4333-8444-555555555555", gateway: srv.URL + "/", pem: f.pem}
	server, private, err := r.register(context.Background(), gatewayKey(), attempt{})
	if err != nil {
		t.Fatal(err)
	}
	checkRegistered(t, server, private)
	// The public key sent is the private key's.
	k, _ := base64.StdEncoding.DecodeString(private)
	pub, _ := curve25519.X25519(k, curve25519.Basepoint)
	for field, want := range map[string]any{
		"public_key": base64.StdEncoding.EncodeToString(pub), "service_type": "amnezia-free", "service_protocol": "awg",
		"user_country_code": "ir", "os_version": "android", "cli_name": "AmneziaVPN", "app_version": gatewayAppVersion,
		"installation_uuid": r.uuid, "is_connect_event": true,
	} {
		if f.got[field] != want {
			t.Errorf("%s = %v, want %v", field, f.got[field], want)
		}
	}
	if a, _ := f.got["auth_data"].(map[string]any); a["api_key"] != "made-up-for-the-test" {
		t.Errorf("auth_data = %v", f.got["auth_data"])
	}
	if _, ok := f.got["server_country_code"]; ok {
		t.Error("an empty server_country_code was sent")
	}
}

func TestGatewayRefusals(t *testing.T) {
	for _, c := range []struct {
		reply map[string]any
		want  string
	}{
		{map[string]any{"http_status": 409, "message": "limit"}, "device limit"},
		{map[string]any{"http_status": 404, "message": "Account not found."}, "doesn't know"},
	} {
		f := newFakeGateway(t)
		f.reply = c.reply
		srv := httptest.NewServer(f)
		r := &registrar{client: srv.Client(), gateway: srv.URL + "/", pem: f.pem}
		_, _, err := r.register(context.Background(), gatewayKey(), attempt{})
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v", c.reply, err)
		}
	}
}

// The gateway is blocked (a filter's page instead), so the request goes to a proxy from the list in
// storage, encrypted with the gateway key's hash.
func TestGatewayProxies(t *testing.T) {
	// The fake proxy is a plain http server on this computer, which the real check refuses
	// (see TestProxyURLUsable); let it through here.
	oldCheck := proxyURLCheck
	proxyURLCheck = func(string) bool { return true }
	defer func() { proxyURLCheck = oldCheck }()
	f := newFakeGateway(t)
	proxySrv := httptest.NewServer(f)
	defer proxySrv.Close()
	blockedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(403)
		_, _ = io.WriteString(w, "<html>blocked</html>")
	}))
	defer blockedSrv.Close()
	h := sha512.Sum512([]byte(f.pem))
	list, _ := json.Marshal([]string{proxySrv.URL + "/"})
	block, _ := aes.NewCipher(h[:32])
	padded := pkcs7(list)
	cipher.NewCBCEncrypter(block, h[32:48]).CryptBlocks(padded, padded)
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/endpoints.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, base64.StdEncoding.EncodeToString(padded))
	}))
	defer storage.Close()
	r := &registrar{client: http.DefaultClient, gateway: blockedSrv.URL + "/", pem: f.pem, storages: []string{storage.URL + "/"}}
	server, private, err := r.register(context.Background(), gatewayKey(), attempt{})
	if err != nil {
		t.Fatal(err)
	}
	checkRegistered(t, server, private)

	// Nothing at all answers: another way may help.
	r = &registrar{client: http.DefaultClient, gateway: blockedSrv.URL + "/", pem: f.pem}
	_, _, err = r.register(context.Background(), gatewayKey(), attempt{})
	var u errUnreachable
	if !errors.As(err, &u) {
		t.Fatalf("not unreachable: %v", err)
	}
}

func TestRegisterLegacyKey(t *testing.T) {
	var got map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Api-Key made-up-key" || r.URL.Path != "/api/v1/request/awg/" {
			t.Errorf("request %s %v", r.URL.Path, r.Header)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_ = json.NewEncoder(w).Encode(map[string]any{"config": vpnLink(apiServerJSON(), true)})
	}))
	defer srv.Close()
	r := &registrar{client: srv.Client(), allowLocal: true}
	key := map[string]any{"config_version": 1.0, "api_endpoint": srv.URL + "/api/v1/request/awg/", "protocol": "awg", "name": "AmneziaFree IR", "api_key": "made-up-key"}
	server, private, err := r.register(context.Background(), key, attempt{})
	if err != nil {
		t.Fatal(err)
	}
	checkRegistered(t, server, private)
	if got["public_key"] == "" || got["public_key"] == nil {
		t.Fatalf("no public key sent: %v", got)
	}
	key["protocol"] = "cloak"
	if _, _, err := r.register(context.Background(), key, attempt{}); err == nil {
		t.Fatal("asked for a protocol that isn't supported")
	}
}

// The gateway asks for a captcha; the second try sends its answer, digits only, with the same key.
func TestGatewayCaptcha(t *testing.T) {
	f := newFakeGateway(t)
	f.reply = map[string]any{"http_status": 402, "captcha_id": "c-1", "captcha_image": "iVBORw0KGgo=", "hint": "digits"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	r := &registrar{client: srv.Client(), gateway: srv.URL + "/", pem: f.pem}
	_, private, err := r.register(context.Background(), gatewayKey(), attempt{})
	c, ok := err.(errCaptcha)
	if !ok || c.id != "c-1" || c.image != "iVBORw0KGgo=" || private == "" {
		t.Fatalf("%v %+v", err, c)
	}
	firstPublic := f.got["public_key"]
	f.reply = nil
	server, again, err := r.register(context.Background(), gatewayKey(), attempt{private: private, captchaID: c.id, solution: " ۱۲3４ "})
	if err != nil {
		t.Fatal(err)
	}
	checkRegistered(t, server, private)
	if again != private || f.got["public_key"] != firstPublic || f.got["captcha_id"] != "c-1" || f.got["captcha_solution"] != "1234" {
		t.Fatalf("second try sent %v", f.got)
	}
}

// A legacy key's API address must be https and out on the internet; its redirects stay on its host.
func TestLegacyEndpointIsChecked(t *testing.T) {
	r := &registrar{client: http.DefaultClient}
	for _, bad := range []string{
		"http://api.example.com/x", "https://127.0.0.1/x", "https://localhost/x", "https://10.0.0.1/x", "https://192.168.1.1/x",
		"https://169.254.169.254/latest", "https://[::1]/x", "https://[fe80::1]/x", "https://100.64.0.1/x", "https://user:pw@api.example.com/x", "file:///etc/passwd",
	} {
		if _, err := r.checkLegacyEndpoint(bad); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	if _, err := r.checkLegacyEndpoint("https://api.example.com/api/v1/request/awg/"); err != nil {
		t.Errorf("a normal address was refused: %v", err)
	}
	var hits int
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++ }))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, strings.Replace(other.URL, "127.0.0.1", "localhost", 1)+"/steal", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	r = &registrar{client: srv.Client(), allowLocal: true}
	if _, err := r.legacyConfig(context.Background(), srv.URL+"/x", "made-up-key", "pub"); err == nil || hits != 0 {
		t.Fatalf("a redirect to another host was followed (%v, %d)", err, hits)
	}
	for ip, want := range map[string]bool{"8.8.8.8": true, "10.1.2.3": false, "198.18.0.5": false, "100.100.1.1": false, "2001:4860::8888": true, "::1": false} {
		if publicAddress(net.ParseIP(ip)) != want {
			t.Errorf("publicAddress(%s) != %v", ip, want)
		}
	}
}

// The gateway client never follows a redirect to plain http, to this computer or its local
// network, or with userinfo; an https upgrade to a public host is fine, and hops are capped.
func TestGatewayRedirectIsChecked(t *testing.T) {
	via := []*http.Request{{}}
	for _, bad := range []string{
		"http://gw.example.com/v1/config", "http://127.0.0.1/v1/config",
		"https://127.0.0.1/v1/config", "https://10.0.0.1/x", "https://192.168.1.1/x",
		"https://169.254.169.254/latest", "https://[::1]/x", "https://localhost/x",
		"https://router.local/x", "https://host.internal/x", "https://user:pw@gw.example.com/x",
		"file:///etc/passwd",
	} {
		req, _ := http.NewRequest("POST", bad, nil)
		if err := checkGatewayRedirect(req, via); err == nil {
			t.Errorf("a redirect to %s was followed", bad)
		}
	}
	for _, good := range []string{"https://gw.example.com/v1/config", "https://203.0.113.9/v1/config"} {
		req, _ := http.NewRequest("POST", good, nil)
		if err := checkGatewayRedirect(req, via); err != nil {
			t.Errorf("a redirect to %s was refused: %v", good, err)
		}
	}
	req, _ := http.NewRequest("POST", "https://gw.example.com/v1/config", nil)
	if err := checkGatewayRedirect(req, []*http.Request{{}, {}, {}}); err == nil {
		t.Error("a fourth redirect hop was followed")
	}

	// Through the real client: a gateway answer bouncing the sealed request to a local
	// http address is not followed, and that address is never hit.
	var hits int
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++ }))
	defer local.Close()
	bouncer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, local.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer bouncer.Close()
	r, err := newRegistrar("", "11111111-2222-4333-8444-555555555555")
	if err != nil {
		t.Fatal(err)
	}
	r.gateway = bouncer.URL + "/"
	e, err := seal([]byte(`{}`), r.pem)
	if err != nil {
		t.Fatal(err)
	}
	if g := r.post(context.Background(), r.gateway, e); g.err == nil || hits != 0 {
		t.Fatalf("a redirect to a local http address was followed (%v, %d hits)", g.err, hits)
	}
}
