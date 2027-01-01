// AmneziaVPN's vpn:// keys whose connection comes from Amnezia's API (Amnezia Free from its Telegram
// bots, and Amnezia Premium): this computer makes its own WireGuard key, Amnezia's API is asked for a
// config for it, and the config comes back as another vpn:// payload. Done the way the AmneziaVPN
// app does it (github.com/amnezia-vpn/amnezia-client, GPL-3.0):
//
//   - config_version 2 ("api_config" and "auth_data"): Amnezia's gateway, its request and answer
//     encrypted as in client/core/controllers/gatewayController.cpp and common/crypto/cryptoUtils.cpp
//     of release 5.0.1.5, with its fall-back to the gateway's proxies listed in public storage;
//   - config_version 1 ("api_endpoint" and "api_key"): the older API the bots handed out, asked
//     straight as in client/core/controllers/apiController.cpp of release 4.8.0.5 and in
//     get_amnezia_free (codeberg.org/mark22k/get_amnezia_free).
//
// Self-hosted keys (containers with a ready last_config) need none of this; the app reads those itself.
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
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/net/proxy"
)

// The gateway the AmneziaVPN app is built with, and its public key (PROD_AGW_PUBLIC_KEY), as in its
// release 5.0.1.5; github.com/asciimoth/wgo (amnesia/defaults.go, MIT) pins the same. That the proxy
// lists in Amnezia's storage decrypt with this key's hash shows it is the gateway's real key.
const (
	gatewayURL = "http://gw.amnezia.org:80/"
	gatewayPEM = `-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAj5mxl/4DL3Sk89ntxs5G
X3JawGQWIoq6rvNkOzNGuNgedNS2+pi6hZl3Izl1Io9om4KiUlMT6mgLO1hTr9q+
s7CYhlvroFA7ErucF+9L+7FCt0Igi0kIK/R2/vxd/2HaUrorn/aSvvutkYwbfxqW
SwtzE+RuBeDWGvEt937OW0oqYONPYv9E4T56Dz/EZ6v2t8ejAnKLbGD/GocMmipK
7etFSiSMAB2RmaztqTq4NleBepfO80XpYlW9pCSXuHcE8wxHczkzxsbyMAMsG/K3
vUQY6qPtohqqzSSBwa/8u2ptNHBeor7l7DdYXeR/Nqcc4z92VUkZ5lOVR4evkS5V
/wQqp5tnOJEj3NjUhEhXFoNEapbZd1bh6iQoUk7jC1TdvKJ/nPKGZAsHRpr0rNKz
fx/N/Oo6lr2yh/+ps6VxTkbPmB6E85WOO3UvjImZUY0XQdBjWle/4iJLdEC77Nr0
jXhdgeypucy6jkB6iBHMeVMlrNMEV7UxoBR/cCNx55zu/8sml5ByiDvCDT7sRomN
NgVt5S/FaVjYuzFUifJ12ToChXFgESKFmuso7WluEaWvMIGREdrMrKQKHfYLOzWF
2B5ZJDqw4o03fU4J/6rw61M1b+rjVpXMjPnzc2A+RgcjTvXv955gfZkwe4lt5wk/
3j8zMVo3+zLrMTAaEeIUM0UCAwEAAQ==
-----END PUBLIC KEY-----`
	// The app's own name and version in the request, as the gateway knows them: the release whose
	// requests these follow.
	gatewayAppVersion = "5.0.1.5"
	gatewayAppName    = "AmneziaVPN"
	legacyAppVersion  = "4.8.0.5"
	// Where the app finds the gateway's proxies when the gateway itself is blocked (PROD_S3_ENDPOINT
	// and FALLBACK_S3_ENDPOINT of release 5.0.1.5).
	privateKeyPlaceholder = "$WIREGUARD_CLIENT_PRIVATE_KEY"
)

var proxyStorages = []string{
	"https://s3.eu-north-1.amazonaws.com/amnezia/",
	"https://storage.googleapis.com/lambda-list/",
	"https://amnzstrg01.blob.core.windows.net/lambda-list/",
	"https://objectstorage.eu-zurich-1.oraclecloud.com/n/zrhfyaq6qxvh/b/lambda-list/o/",
	"https://storage.mwsapis.ru/lambda-list/",
}

// errCaptcha: the gateway asks for the digits in a picture first; the same request is sent again
// with them and the same key (SubscriptionController::resolveUpdateServiceCaptcha).
type errCaptcha struct {
	id, image, hint, message string
}

func (e errCaptcha) Error() string { return "Amnezia asks for the digits in a picture (captcha)" }

// attempt carries what a second try needs: the same private key and the captcha's answer.
type attempt struct {
	private, captchaID, solution string
}

// normalizeSolution keeps the digits, full-width ones too, as normalizeCaptchaSolution does.
func normalizeSolution(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r >= 0xFF10 && r <= 0xFF19:
			b.WriteRune('0' + r - 0xFF10)
		case r >= 0x06F0 && r <= 0x06F9: // Persian digits, as a Persian keyboard types them
			b.WriteRune('0' + r - 0x06F0)
		case r >= 0x0660 && r <= 0x0669:
			b.WriteRune('0' + r - 0x0660)
		}
	}
	if b.Len() == 0 {
		return strings.TrimSpace(s)
	}
	return b.String()
}

// errUnreachable: nothing of Amnezia's answered, so another way to reach it may help.
type errUnreachable struct{ err error }

func (e errUnreachable) Error() string { return e.err.Error() }

// decodeVpnKey reads a vpn:// key: base64url (padding optional) of Qt's qCompress (four bytes of
// length, big-endian, then zlib), or of plain zlib, or of the JSON itself.
func decodeVpnKey(text string) (map[string]any, error) {
	body := strings.TrimSpace(text)
	body = strings.TrimSpace(strings.TrimPrefix(body, "vpn://"))
	var raw []byte
	if strings.HasPrefix(body, "{") {
		raw = []byte(body)
	} else {
		if i := strings.IndexByte(body, '#'); i >= 0 {
			body = body[:i]
		}
		clean := strings.Map(func(r rune) rune {
			switch r {
			case '-':
				return '+'
			case '_':
				return '/'
			case ' ', '\n', '\r', '\t', '=':
				return -1
			}
			return r
		}, body)
		b, err := base64.RawStdEncoding.DecodeString(clean)
		if err != nil {
			return nil, errors.New("this vpn:// key isn't base64")
		}
		raw = unpack(b)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, errors.New("this vpn:// key holds no AmneziaVPN config")
	}
	return out, nil
}

// unpack undoes qCompress, or plain zlib; anything else is returned as it is.
func unpack(b []byte) []byte {
	try := func(z []byte) []byte {
		r, err := zlib.NewReader(bytes.NewReader(z))
		if err != nil {
			return nil
		}
		out, err := io.ReadAll(io.LimitReader(r, 4<<20))
		if err != nil {
			return nil
		}
		return out
	}
	if len(b) > 4 {
		if out := try(b[4:]); out != nil {
			return out
		}
	}
	if out := try(b); out != nil {
		return out
	}
	return b
}

func newKeyPair() (private, public string, err error) {
	k := make([]byte, 32)
	if _, err = rand.Read(k); err != nil {
		return
	}
	k[0] &= 248
	k[31] = k[31]&127 | 64
	pub, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		return
	}
	return base64.StdEncoding.EncodeToString(k), base64.StdEncoding.EncodeToString(pub), nil
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case nil:
		return ""
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// registrar asks Amnezia's API; `client` goes straight or through another of Bridge's ways.
type registrar struct {
	client   *http.Client
	uuid     string
	gateway  string
	storages []string
	pem      string
	// legacy asks a config_version 1 key's own API: https only, never an address on this phone or its local
	// network (each address a name has is checked before it is dialled), no redirects to another host.
	legacy *http.Client
	// allowLocal lets tests use a server on this computer.
	allowLocal bool
}

func newRegistrar(via, uuid string) (*registrar, error) {
	var dial func(ctx context.Context, network, addr string) (net.Conn, error)
	if via != "" {
		var auth *proxy.Auth
		if localAuthOn() {
			// x/net/proxy offers no password and the password both; the port picks.
			auth = &proxy.Auth{User: localUser, Password: localPass}
		}
		d, err := proxy.SOCKS5("tcp", via, auth, &net.Dialer{Timeout: 15 * time.Second})
		if err != nil {
			return nil, err
		}
		dial = d.(proxy.ContextDialer).DialContext
	} else {
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := lookup(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("couldn't find %s: %v", host, err)
			}
			var d net.Dialer
			var last error
			for _, ip := range ips {
				c, err := d.DialContext(ctx, network, net.JoinHostPort(ip, port))
				if err == nil {
					return c, nil
				}
				last = err
			}
			return nil, last
		}
	}
	t := &http.Transport{DialContext: dial, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 30 * time.Second}
	safe := dial
	if via == "" {
		safe = publicDial
	}
	lt := &http.Transport{DialContext: safe, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 30 * time.Second}
	legacy := &http.Client{Transport: lt, Timeout: 40 * time.Second}
	// The gateway itself is asked over plain http (as the app does; the request is sealed), and
	// its proxies and the proxy-list storages over https. A redirect is a different matter: it
	// is never followed to plain http, to a host on this computer or its local network, or with
	// userinfo in it, so a filter's page or a tampered answer can't bounce the sealed request
	// (or the storage fetch) somewhere local. See checkGatewayRedirect.
	client := &http.Client{Transport: t, Timeout: 40 * time.Second, CheckRedirect: checkGatewayRedirect}
	return &registrar{client: client, legacy: legacy, uuid: uuid, gateway: gatewayURL, storages: proxyStorages, pem: gatewayPEM}, nil
}

// checkGatewayRedirect is the gateway client's redirect policy, mirroring the legacy client's
// restrictions where they make sense here: at most three hops, https only (a redirect may
// upgrade the gateway's http to https, never downgrade a proxy or storage fetch to http, and
// never move the sealed request to another plain-http host), no userinfo, and no host that is
// this computer or its local network by its look (localhost, *.local and friends, or a
// non-public address written out). A name that resolves to a private address is still
// possible, as with proxyURLUsable; the request itself is sealed either way.
func checkGatewayRedirect(next *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return errors.New("too many redirects")
	}
	u := next.URL
	if u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("the gateway sent it to an address that isn't followed")
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".lan") {
		return errors.New("the gateway sent it to this computer or its local network, which isn't followed")
	}
	if ip := net.ParseIP(host); ip != nil && !publicAddress(ip) {
		return errors.New("the gateway sent it to this computer or its local network, which isn't followed")
	}
	return nil
}

// publicAddress: whether an address is out on the internet, not this phone, its local network, or a reserved range.
func publicAddress(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		// 0/8, 100.64/10 (carrier NAT), 192.0.0/24, 198.18/15 (benchmarks, and sing-box's made-up answers), 240/4.
		switch {
		case v4[0] == 0, v4[0] == 100 && v4[1]&0xc0 == 64, v4[0] == 192 && v4[1] == 0 && v4[2] == 0,
			v4[0] == 198 && (v4[1] == 18 || v4[1] == 19), v4[0] >= 240:
			return false
		}
	}
	return true
}

// publicDial looks the name up and dials only its public addresses (see publicAddress).
func publicDial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := lookup(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("couldn't find %s: %v", host, err)
	}
	var d net.Dialer
	last := fmt.Errorf("%s is an address on this computer or its local network", host)
	for _, ip := range ips {
		if !publicAddress(net.ParseIP(ip)) {
			continue
		}
		c, err := d.DialContext(ctx, network, net.JoinHostPort(ip, port))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

// checkLegacyEndpoint: a config_version 1 key's API address must be https, with a host that isn't this phone or
// its local network by its look (names are checked again when they are looked up, in publicDial).
func (r *registrar) checkLegacyEndpoint(endpoint string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("this key's API address %q can't be used", endpoint)
	}
	if u.Scheme != "https" {
		return nil, errors.New("this key's API address isn't https, so it isn't used (its key would travel unencrypted)")
	}
	host := strings.ToLower(u.Hostname())
	if r.allowLocal {
		return u, nil
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return nil, errors.New("this key's API address is on this phone or its local network, so it isn't used")
	}
	if ip := net.ParseIP(host); ip != nil && !publicAddress(ip) {
		return nil, errors.New("this key's API address is on this phone or its local network, so it isn't used")
	}
	return u, nil
}

// register returns the server config Amnezia's API made for a new key of this phone's, with the
// private key in it, and that private key.
func (r *registrar) register(ctx context.Context, key map[string]any, again attempt) (map[string]any, string, error) {
	private, public, err := newKeyPair()
	if again.private != "" {
		private = again.private
		k, kerr := base64.StdEncoding.DecodeString(private)
		if kerr != nil || len(k) != 32 {
			return nil, "", errors.New("the key kept for the second try can't be read")
		}
		pub, _ := curve25519.X25519(k, curve25519.Basepoint)
		public, err = base64.StdEncoding.EncodeToString(pub), nil
	}
	if err != nil {
		return nil, "", err
	}
	var answer []byte
	apiConfig, _ := key["api_config"].(map[string]any)
	authData, _ := key["auth_data"].(map[string]any)
	switch {
	case apiConfig != nil && authData != nil:
		answer, err = r.gatewayConfig(ctx, apiConfig, authData, public, again)
	case str(key["api_endpoint"]) != "" && str(key["api_key"]) != "":
		if p := str(key["protocol"]); p != "" && p != "awg" {
			return nil, "", fmt.Errorf("this key is for Amnezia's %q protocol; only AmneziaWG (awg) is supported", p)
		}
		answer, err = r.legacyConfig(ctx, str(key["api_endpoint"]), str(key["api_key"]), public)
	default:
		return nil, "", errors.New("this vpn:// key has no AmneziaVPN server and no Amnezia API to ask")
	}
	if c, ok := err.(errCaptcha); ok {
		return nil, private, c
	}
	if err != nil {
		return nil, "", err
	}
	var reply map[string]any
	if json.Unmarshal(answer, &reply) != nil || str(reply["config"]) == "" {
		return nil, "", errors.New("Amnezia's API answered without a config")
	}
	server, err := decodeVpnKey(str(reply["config"]))
	if err != nil {
		return nil, "", err
	}
	// The key is in the config itself, where it was a placeholder.
	b, _ := json.Marshal(server)
	b = bytes.ReplaceAll(b, []byte(privateKeyPlaceholder), []byte(private))
	_ = json.Unmarshal(b, &server)
	return server, private, nil
}

// legacyConfig: config_version 1, a POST straight to the key's own API with its key.
func (r *registrar) legacyConfig(ctx context.Context, endpoint, apiKey, public string) ([]byte, error) {
	body, _ := json.Marshal(map[string]any{
		"public_key":        public,
		"os_version":        "android",
		"app_version":       legacyAppVersion,
		"installation_uuid": r.uuid,
	})
	u, err := r.checkLegacyEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("this key's API address %q can't be used", endpoint)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Api-Key "+apiKey)
	base := r.legacy
	if base == nil {
		base = r.client
	}
	client := *base
	host := u.Hostname()
	// A redirect may stay on the same host, over https; anywhere else the key isn't sent.
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		if next.URL.Scheme != "https" || !strings.EqualFold(next.URL.Hostname(), host) {
			return errors.New("the key's API sent it to another address, which isn't followed")
		}
		return nil
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, errUnreachable{fmt.Errorf("Amnezia's API didn't answer: %v", err)}
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if res.StatusCode/100 != 2 {
		return nil, fmt.Errorf("Amnezia's API refused the key (HTTP %d): %s", res.StatusCode, apiMessage(out))
	}
	return out, nil
}

func apiMessage(b []byte) string {
	var o map[string]any
	if json.Unmarshal(b, &o) == nil {
		for _, k := range []string{"message", "detail", "error"} {
			if m := str(o[k]); m != "" {
				return trim(m)
			}
		}
	}
	if bytes.Contains(b, []byte("<html")) || bytes.Contains(b, []byte("<HTML")) {
		return "a web page instead"
	}
	return trim(string(b))
}

func trim(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

// ---------- the gateway (config_version 2) ----------

type envelope struct {
	body      []byte
	key, iv   []byte
	requestID string
}

func uuid4() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func pkcs7(b []byte) []byte {
	n := aes.BlockSize - len(b)%aes.BlockSize
	return append(b, bytes.Repeat([]byte{byte(n)}, n)...)
}

func decryptCBC(data, key, iv []byte) ([]byte, bool) {
	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, false
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv[:aes.BlockSize]).CryptBlocks(out, data)
	n := int(out[len(out)-1])
	if n == 0 || n > aes.BlockSize || n > len(out) || !bytes.Equal(out[len(out)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
		return nil, false
	}
	return out[:len(out)-n], true
}

// seal makes the request body: the payload in AES-256-CBC, its key in RSA (PKCS#1 v1.5) for the gateway.
func seal(payload []byte, publicPEM string) (*envelope, error) {
	block, _ := pem.Decode([]byte(publicPEM))
	if block == nil {
		return nil, errors.New("the gateway's key can't be read")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("the gateway's key isn't RSA")
	}
	e := &envelope{key: make([]byte, 32), iv: make([]byte, 32), requestID: uuid4()}
	salt := make([]byte, 8)
	for _, b := range [][]byte{e.key, e.iv, salt} {
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
	}
	keyPayload, _ := json.Marshal(map[string]string{
		"aes_key":  base64.StdEncoding.EncodeToString(e.key),
		"aes_iv":   base64.StdEncoding.EncodeToString(e.iv),
		"aes_salt": base64.StdEncoding.EncodeToString(salt),
	})
	sealedKey, err := rsa.EncryptPKCS1v15(rand.Reader, pub, keyPayload)
	if err != nil {
		return nil, err
	}
	aesBlock, _ := aes.NewCipher(e.key)
	plain := pkcs7(payload)
	sealedPayload := make([]byte, len(plain))
	cipher.NewCBCEncrypter(aesBlock, e.iv[:aes.BlockSize]).CryptBlocks(sealedPayload, plain)
	e.body, _ = json.Marshal(map[string]string{
		"key_payload": base64.StdEncoding.EncodeToString(sealedKey),
		"api_payload": base64.StdEncoding.EncodeToString(sealedPayload),
	})
	return e, nil
}

// gatewayPayload is what the app sends for a connection (SubscriptionController::updateServiceFromGateway
// with GatewayPayloadBuilder): empty fields are left out.
func (r *registrar) gatewayPayload(apiConfig, authData map[string]any, public string, again attempt) []byte {
	p := map[string]any{
		"os_version":       "android",
		"app_version":      gatewayAppVersion,
		"cli_name":         gatewayAppName,
		"app_language":     "en",
		"service_type":     str(apiConfig["service_type"]),
		"service_protocol": "awg",
		"public_key":       public,
		"auth_data":        authData,
		"is_connect_event": true,
	}
	if r.uuid != "" {
		p["installation_uuid"] = r.uuid
	}
	if c := str(apiConfig["user_country_code"]); c != "" {
		p["user_country_code"] = c
	}
	if c := str(apiConfig["server_country_code"]); c != "" {
		p["server_country_code"] = c
	}
	if again.captchaID != "" {
		p["captcha_id"] = again.captchaID
		p["captcha_solution"] = normalizeSolution(again.solution)
	}
	b, _ := json.Marshal(p)
	return b
}

type gatewayReply struct {
	status    int
	body      []byte // decrypted when it could be
	decrypted bool
	err       error // the request itself failed
}

// gatewayClient is the client for the gateway, its proxies and the proxy-list storages, with
// the redirect policy on it even if the registrar was built without one.
func (r *registrar) gatewayClient() *http.Client {
	c := *r.client
	if c.CheckRedirect == nil {
		c.CheckRedirect = checkGatewayRedirect
	}
	return &c
}

func (r *registrar) post(ctx context.Context, base string, e *envelope) gatewayReply {
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimSuffix(base, "/")+"/v1/config", bytes.NewReader(e.body))
	if err != nil {
		return gatewayReply{err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Client-Request-ID", e.requestID)
	res, err := r.gatewayClient().Do(req)
	if err != nil {
		return gatewayReply{err: err}
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if plain, ok := decryptCBC(raw, e.key, e.iv); ok {
		return gatewayReply{status: res.StatusCode, body: plain, decrypted: true}
	}
	return gatewayReply{status: res.StatusCode, body: raw}
}

// blocked: as GatewayController::shouldBypassProxy, whether the answer looks like the gateway was
// never reached (so its proxies are tried) rather than the gateway's own answer.
func blocked(g gatewayReply) bool {
	if g.err != nil || !g.decrypted || bytes.Contains(g.body, []byte("html")) {
		return true
	}
	var o map[string]any
	_ = json.Unmarshal(g.body, &o)
	status, _ := o["http_status"].(float64)
	message := str(o["message"])
	switch int(status) {
	case 408, 409, 402:
		return false
	case 404:
		for _, known := range []string{"No active configuration found for", "No non-revoked public key found for", "Account not found.", "QR session not found", "Session not found"} {
			if bytes.Contains(g.body, []byte(known)) {
				return false
			}
		}
		return true
	case 501:
		return !bytes.Contains(g.body, []byte("client version update is required"))
	case 422:
		return message != "Failed to retrieve subscription information. Is it activated?"
	}
	return g.status >= 500
}

// answer turns the gateway's reply into the config, or the reason there is none
// (apiUtils::checkNetworkReplyErrors).
func answer(g gatewayReply) ([]byte, error) {
	var o map[string]any
	_ = json.Unmarshal(g.body, &o)
	status, _ := o["http_status"].(float64)
	message := str(o["message"])
	switch s := int(status); {
	case s == 429:
		return nil, errors.New("Amnezia's gateway says too many tries; try again later")
	case s == 409:
		return nil, errors.New("Amnezia's gateway says this key has reached its device limit")
	case s == 404:
		return nil, fmt.Errorf("Amnezia's gateway doesn't know this key: %s", trim(message))
	case s == 501:
		return nil, errors.New("Amnezia's gateway asks for a newer app")
	case s == 422:
		return nil, fmt.Errorf("Amnezia's gateway says the subscription isn't active: %s", trim(message))
	case s == 402:
		if id := str(o["captcha_id"]); id != "" && str(o["captcha_image"]) != "" {
			return nil, errCaptcha{id: id, image: str(o["captcha_image"]), hint: str(o["hint"]), message: message}
		}
		if strings.Contains(message, "captcha") || strings.Contains(message, "rate_limit_exceeded") {
			return nil, errors.New("Amnezia's gateway asks for a picture check (captcha) but sent no picture; try again later")
		}
		return nil, fmt.Errorf("Amnezia's gateway says the subscription isn't active: %s", trim(message))
	case s >= 300:
		return nil, fmt.Errorf("Amnezia's gateway refused (%d): %s", s, trim(message))
	}
	if g.status/100 != 2 {
		return nil, fmt.Errorf("Amnezia's gateway refused (HTTP %d): %s", g.status, apiMessage(g.body))
	}
	if !g.decrypted {
		return nil, errors.New("Amnezia's gateway answered with something that can't be read")
	}
	return g.body, nil
}

// proxyList reads the gateway's proxies from Amnezia's public storage: the list is AES-256-CBC with
// the key and IV from SHA-512 of the gateway's public key (decryptProxyUrlsPayload).
func (r *registrar) proxyList(ctx context.Context, serviceType, country string) []string {
	h := sha512.Sum512([]byte(r.pem))
	var names []string
	if serviceType != "" {
		names = append(names, base64.RawURLEncoding.EncodeToString([]byte("endpoints-"+serviceType+"-"+country))+".json")
	}
	names = append(names, "endpoints.json")
	for _, name := range names {
		for _, base := range r.storages {
			c, cancel := context.WithTimeout(ctx, 6*time.Second)
			req, _ := http.NewRequestWithContext(c, "GET", base+name, nil)
			res, err := r.gatewayClient().Do(req)
			if err != nil {
				cancel()
				continue
			}
			raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
			res.Body.Close()
			cancel()
			if res.StatusCode != 200 {
				continue
			}
			sealed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
			if err != nil {
				continue
			}
			plain, ok := decryptCBC(sealed, h[:32], h[32:48])
			if !ok {
				continue
			}
			var urls []string
			if json.Unmarshal(plain, &urls) == nil && len(urls) > 0 {
				// Only proxies that are safe to send the sealed request to (see proxyURLUsable);
				// at most six are tried.
				var usable []string
				for _, u := range urls {
					if proxyURLCheck(u) {
						usable = append(usable, u)
					}
				}
				if len(usable) > 6 {
					usable = usable[:6]
				}
				return usable
			}
		}
	}
	return nil
}

func (r *registrar) gatewayConfig(ctx context.Context, apiConfig, authData map[string]any, public string, again attempt) ([]byte, error) {
	if p := str(apiConfig["service_protocol"]); p != "" && p != "awg" {
		say("NOTE this key is set to %s; asking for AmneziaWG instead", p)
	}
	e, err := seal(r.gatewayPayload(apiConfig, authData, public, again), r.pem)
	if err != nil {
		return nil, err
	}
	g := r.post(ctx, r.gateway, e)
	if !blocked(g) {
		return answer(g)
	}
	why := "it didn't answer"
	if g.err != nil {
		why = g.err.Error()
	}
	say("NOTE Amnezia's gateway can't be reached (%s); trying its proxies", trim(why))
	// The same request, byte for byte, at each proxy, as the app does.
	for i, p := range r.proxyList(ctx, str(apiConfig["service_type"]), str(apiConfig["user_country_code"])) {
		if i >= 6 || ctx.Err() != nil {
			break
		}
		if pg := r.post(ctx, p, e); !blocked(pg) {
			return answer(pg)
		}
	}
	return nil, errUnreachable{errors.New("neither Amnezia's gateway nor its proxies answered")}
}

// qCompress packs as Qt does: the length, big-endian, then zlib.
func qCompress(b []byte) []byte {
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	_, _ = w.Write(b)
	_ = w.Close()
	out := make([]byte, 4, 4+z.Len())
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	return append(out, z.Bytes()...)
}

// proxyURLCheck is proxyURLUsable, swapped in tests whose fake proxy is on this computer.
var proxyURLCheck = proxyURLUsable

// proxyURLUsable: a gateway proxy from Amnezia's storage list is only used over https, with no
// userinfo and no localhost or private address as its host. Android takes the list as it comes;
// on Windows it is tightened on purpose, so a tampered list can't send the sealed request (or a
// connection) to something on this computer or its local network. A name that resolves to a
// private address is still possible; the request itself is sealed either way.
func proxyURLUsable(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return publicAddress(ip)
	}
	return true
}
