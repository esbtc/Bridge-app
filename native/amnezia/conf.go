package main

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Config is one AmneziaWG (or plain WireGuard) .conf: a plain WireGuard file is AmneziaWG with no
// obfuscation settings.
type Config struct {
	PrivateKey []byte
	Addresses  []netip.Prefix
	DNS        []netip.Addr
	MTU        int
	// Obfuscation are AmneziaWG's settings (Jc, Jmin, Jmax, S1-S4, H1-H4, I1-I5 and AWG 3's own),
	// as amneziawg-go's UAPI names them, in the order of obfuscationKeys.
	Obfuscation [][2]string
	Peers       []Peer
}

type Peer struct {
	PublicKey    []byte
	PresharedKey []byte
	Endpoint     string // host:port; the host may be a name
	AllowedIPs   []netip.Prefix
	// Keepalive is seconds, or a range of them ("25-35") as AWG 3 takes; "" is off.
	Keepalive string
}

// obfuscationKeys are the settings amneziawg-go takes, by their .conf name in lower case, in the
// order it is given them. H1-H4 may be ranges ("123-456"); I1-I5 are tag chains ("<b 0x..><r 16>").
var obfuscationKeys = []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5",
	// AWG 3 and 3.1 (amneziawg-go v3)
	"headerprotectionkey", "contentpaddingaddition", "rekeyaftertime", "rekeytimeout", "rejectaftertime",
	"keepalivetimeout", "maxhandshakeattempts", "randomtrailers", "disablecookies"}

// uapiNames are the UAPI's names for the AWG 3 settings; the older ones are the same in both.
var uapiNames = map[string]string{
	"headerprotectionkey":    "header_protection_key",
	"contentpaddingaddition": "content_padding_addition",
	"rekeyaftertime":         "rekey_after_time",
	"rekeytimeout":           "rekey_timeout",
	"rejectaftertime":        "reject_after_time",
	"keepalivetimeout":       "keepalive_timeout",
	"maxhandshakeattempts":   "max_handshake_attempts",
	"randomtrailers":         "random_trailers",
	"disablecookies":         "disable_cookies",
}

// rangeText checks a number or a range of them, "a" or "a-b" with a <= b.
func rangeText(what, v string) (string, error) {
	lo, hi, isRange := strings.Cut(strings.ReplaceAll(v, " ", ""), "-")
	a, err := strconv.ParseUint(lo, 10, 32)
	if err != nil {
		return "", fmt.Errorf("%s %q isn't a number or a range", what, v)
	}
	if !isRange {
		return lo, nil
	}
	b, err := strconv.ParseUint(hi, 10, 32)
	if err != nil || b < a {
		return "", fmt.Errorf("%s %q isn't a number or a range", what, v)
	}
	return lo + "-" + hi, nil
}

// IsAmnezia: whether any of AmneziaWG's own settings is on (else it is plain WireGuard).
func (c *Config) IsAmnezia() bool { return len(c.Obfuscation) > 0 }

func parseKey(what, v string) ([]byte, error) {
	// Padding optional, as the app's own checker allows: a hand-written key may leave it off.
	s := strings.TrimSpace(v)
	for len(s)%4 != 0 {
		s += "="
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("%s isn't a WireGuard key", what)
	}
	return b, nil
}

func parsePrefix(v string) (netip.Prefix, error) {
	v = strings.TrimSpace(v)
	if strings.Contains(v, "/") {
		p, err := netip.ParsePrefix(v)
		return p, err
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func list(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// ParseConfig reads a .conf as wg-quick and the AmneziaVPN app write it. Settings only wg-quick
// uses (ListenPort, Table, PostUp, SaveConfig...) are left out.
func ParseConfig(text string) (*Config, error) {
	if len(text) > 256*1024 {
		return nil, errors.New("the config is too large")
	}
	for _, r := range text {
		if (r < ' ' && r != '\n' && r != '\r' && r != '\t') || r == 0x7f {
			return nil, errors.New("the config has control characters in it")
		}
	}
	c := &Config{MTU: 1280}
	obf := map[string]string{}
	seen := map[string]bool{}
	section := ""
	var peer *Peer
	s := bufio.NewScanner(strings.NewReader(text))
	s.Buffer(make([]byte, 64*1024), 1<<20)
	for s.Scan() {
		line := s.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section != "interface" && section != "peer" {
				return nil, fmt.Errorf("the config has an unknown section [%s]", section)
			}
			if section == "peer" {
				c.Peers = append(c.Peers, Peer{})
				peer = &c.Peers[len(c.Peers)-1]
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("can't read the line %q", line)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		// The same setting twice is refused, as in the app (Address, DNS and AllowedIPs may repeat
		// and add up): which of two values the tunnel used must never be a guess.
		if section != "" && key != "address" && key != "dns" && key != "allowedips" {
			if seen[section+"."+key] {
				return nil, fmt.Errorf("the config sets %s twice", key)
			}
			seen[section+"."+key] = true
		}
		var err error
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				c.PrivateKey, err = parseKey("PrivateKey", value)
			case "address":
				for _, a := range list(value) {
					p, perr := parsePrefix(a)
					if perr != nil {
						return nil, fmt.Errorf("Address %q isn't an address", a)
					}
					c.Addresses = append(c.Addresses, p)
				}
			case "dns":
				for _, d := range list(value) {
					// Search domains may be listed too; only addresses are servers.
					if a, derr := netip.ParseAddr(d); derr == nil {
						c.DNS = append(c.DNS, a)
					}
				}
			case "mtu":
				c.MTU, err = strconv.Atoi(value)
				if err == nil && (c.MTU < 576 || c.MTU > 9000) {
					err = errors.New("MTU is out of range")
				}
			default:
				for _, k := range obfuscationKeys {
					if key == k && value != "" {
						obf[k] = value
					}
				}
				switch key {
				case "h1", "h2", "h3", "h4":
					// AWG 2: each header may be a range.
					if value != "" {
						obf[key], err = rangeText(strings.ToUpper(key), value)
					}
				case "headerprotectionkey":
					// The .conf has it in base64, as `awg genkey` makes it; the UAPI takes hex.
					// Empty means absent, like every other AmneziaWG setting.
					if value != "" {
						var b []byte
						if b, err = parseKey("HeaderProtectionKey", value); err == nil {
							obf[key] = hex.EncodeToString(b)
						}
					}
				case "randomtrailers", "disablecookies":
					if value != "" {
						var on bool
						if on, err = strconv.ParseBool(strings.ToLower(value)); err == nil {
							obf[key] = strconv.FormatBool(on)
						}
					}
				}
			}
		case "peer":
			switch key {
			case "publickey":
				peer.PublicKey, err = parseKey("PublicKey", value)
			case "presharedkey":
				peer.PresharedKey, err = parseKey("PresharedKey", value)
			case "endpoint":
				if _, _, serr := net.SplitHostPort(value); serr != nil {
					err = fmt.Errorf("Endpoint %q has no port", value)
				}
				peer.Endpoint = value
			case "allowedips":
				for _, a := range list(value) {
					p, perr := parsePrefix(a)
					if perr != nil {
						return nil, fmt.Errorf("AllowedIPs %q isn't a range", a)
					}
					peer.AllowedIPs = append(peer.AllowedIPs, p)
				}
			case "persistentkeepalive":
				if !strings.EqualFold(value, "off") && value != "" {
					peer.Keepalive, err = rangeText("PersistentKeepalive", value)
					if peer.Keepalive == "0" {
						peer.Keepalive = ""
					}
				}
			}
		}
		if err != nil {
			return nil, err
		}
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if c.PrivateKey == nil {
		return nil, errors.New("the config has no [Interface] PrivateKey")
	}
	if len(c.Addresses) == 0 {
		return nil, errors.New("the config has no [Interface] Address")
	}
	if len(c.Peers) == 0 {
		return nil, errors.New("the config has no [Peer]")
	}
	// One server per config: a second [Peer] (with narrower AllowedIPs, say) would take traffic the user can't see.
	if len(c.Peers) > 1 {
		return nil, errors.New("the config has more than one [Peer]; only one server per config is supported")
	}
	if err := checkObfuscation(obf); err != nil {
		return nil, err
	}
	for i := range c.Peers {
		p := &c.Peers[i]
		if p.PublicKey == nil || p.Endpoint == "" {
			return nil, errors.New("a [Peer] needs PublicKey and Endpoint")
		}
		if len(p.AllowedIPs) == 0 {
			p.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
		}
	}
	for _, k := range obfuscationKeys {
		v, ok := obf[k]
		// amneziawg-go refuses zero junk settings: zero means off, as in plain WireGuard. So are
		// AWG 3's switches when they are off.
		if !ok || ((k == "jc" || k == "jmin" || k == "jmax" || (len(k) == 2 && k[0] == 's')) && v == "0") || v == "false" {
			continue
		}
		name := k
		if n, ok := uapiNames[k]; ok {
			name = n
		}
		c.Obfuscation = append(c.Obfuscation, [2]string{name, v})
	}
	if len(c.DNS) == 0 {
		c.DNS = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	return c, nil
}

// UAPI is the config in amneziawg-go's own form; `endpoints` are the peers' addresses with each
// name already looked up (the UAPI takes addresses only).
func (c *Config) UAPI(endpoints []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", hex.EncodeToString(c.PrivateKey))
	for _, kv := range c.Obfuscation {
		fmt.Fprintf(&b, "%s=%s\n", kv[0], kv[1])
	}
	b.WriteString("replace_peers=true\n")
	for i, p := range c.Peers {
		fmt.Fprintf(&b, "public_key=%s\n", hex.EncodeToString(p.PublicKey))
		if p.PresharedKey != nil {
			fmt.Fprintf(&b, "preshared_key=%s\n", hex.EncodeToString(p.PresharedKey))
		}
		fmt.Fprintf(&b, "endpoint=%s\n", endpoints[i])
		if p.Keepalive != "" {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%s\n", p.Keepalive)
		}
		for _, a := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a.String())
		}
	}
	return b.String()
}

// numberLimits are the sane bounds of AmneziaWG's settings, AWG 3's own included: the same bounds
// the app checks at import, checked again here so the helper never trusts its caller.
var numberLimits = map[string][2]uint64{
	"jc": {0, 128}, "jmin": {0, 1280}, "jmax": {0, 1280},
	"s1": {0, 1500}, "s2": {0, 1500}, "s3": {0, 1500}, "s4": {0, 1500},
	"contentpaddingaddition": {0, 65535},
	"rekeyaftertime":         {0, 1_000_000}, "rekeytimeout": {0, 1_000_000},
	"rejectaftertime": {0, 1_000_000}, "keepalivetimeout": {0, 1_000_000},
	"maxhandshakeattempts": {0, 100_000},
}

// rangeLimits may be ranges ("25-35") as well as single numbers, within the same bounds.
var rangeLimits = map[string]bool{
	"contentpaddingaddition": true, "rekeyaftertime": true, "rekeytimeout": true,
	"rejectaftertime": true, "keepalivetimeout": true, "maxhandshakeattempts": true,
}

var tagChain = regexp.MustCompile(`^(?:\s*<[a-z]{1,3}(?:\s+[0-9A-Za-z]+)?>)+\s*$`)

// checkObfuscation refuses AmneziaWG settings out of their bounds, before amneziawg-go sees them.
func checkObfuscation(obf map[string]string) error {
	for k, lim := range numberLimits {
		v, ok := obf[k]
		if !ok {
			continue
		}
		lo, hi, isRange := strings.Cut(strings.ReplaceAll(strings.TrimSpace(v), " ", ""), "-")
		if isRange && !rangeLimits[k] {
			return fmt.Errorf("%s %q is out of range (%d-%d)", strings.ToUpper(k[:1])+k[1:], v, lim[0], lim[1])
		}
		for _, part := range []string{lo, hi} {
			if part == "" && !isRange {
				continue
			}
			n, err := strconv.ParseUint(part, 10, 32)
			if err != nil || n < lim[0] || n > lim[1] {
				return fmt.Errorf("%s %q is out of range (%d-%d)", strings.ToUpper(k[:1])+k[1:], v, lim[0], lim[1])
			}
		}
		if isRange {
			a, _ := strconv.ParseUint(lo, 10, 32)
			b, _ := strconv.ParseUint(hi, 10, 32)
			if b < a {
				return fmt.Errorf("%s %q is a range that ends before it starts", strings.ToUpper(k[:1])+k[1:], v)
			}
			obf[k] = lo + "-" + hi
		}
	}
	if a, b := obf["jmin"], obf["jmax"]; a != "" && b != "" {
		x, _ := strconv.ParseUint(a, 10, 32)
		y, _ := strconv.ParseUint(b, 10, 32)
		if y != 0 && x > y {
			return errors.New("Jmin is larger than Jmax")
		}
	}
	for _, k := range []string{"i1", "i2", "i3", "i4", "i5"} {
		if v, ok := obf[k]; ok && (len(v) > 16384 || !tagChain.MatchString(v)) {
			return fmt.Errorf("%s isn't an AmneziaWG tag chain", strings.ToUpper(k))
		}
	}
	return nil
}
