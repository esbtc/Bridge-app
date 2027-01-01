// Bulldozer's own client for AmneziaWG, and plain WireGuard, with a config of the user's own: it
// connects with amneziawg-go (github.com/amnezia-vpn/amneziawg-go, MIT), the WireGuard fork whose
// junk packets, padding and headers (Jc, Jmin, Jmax, S1-S4, H1-H4, I1-I5) make it look unlike
// WireGuard to filters, in its own network stack, and offers it as a local SOCKS5 port, like
// bulldozer-proton.exe. A plain WireGuard .conf is AmneziaWG with none of those settings. The same
// helper as the Android app's libamnezia.so, with the config and the key read from stdin instead
// of a file, so no private key sits in a plaintext file on disk.
//
//	bulldozer-awg.exe check    --conf -                     reads the config and says what it is
//	bulldozer-awg.exe connect  --conf - --port P [--relay HOST:PORT] [--dns A,B]
//	bulldozer-awg.exe register --key - [--via HOST:PORT] [--uuid U] [--dns A,B]
//	                       asks Amnezia's API for a config for an Amnezia Free or Premium vpn:// key
//	                       (register.go); --via is a local SOCKS5 port of another way to reach it
//
// --conf and --key also take a file name (tests, by hand); "-" reads stdin to the end.
// The local SOCKS port's user name and password come in BULLDOZER_SOCKS_USER/PASS, made fresh for
// each run by the app; connect refuses to offer the port without them unless --allow-noauth is
// given (tests only). Every line meant for Bulldozer starts with "BULLDOZER-AMNEZIA ".
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

func say(format string, a ...any) { fmt.Printf("BULLDOZER-AMNEZIA "+format+"\n", a...) }

func fail(err error) {
	say("ERROR %s", strings.ReplaceAll(err.Error(), "\n", " "))
	os.Exit(1)
}

func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func main() {
	if len(os.Args) < 2 {
		fail(errors.New("usage: bulldozer-awg.exe check|connect|register"))
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	file := fs.String("conf", "", "the AmneziaWG or WireGuard .conf")
	port := fs.Int("port", 0, "connect: local SOCKS5 port")
	dns := fs.String("dns", "", "DNS servers to fall back on, comma-separated")
	allowNoauth := fs.Bool("allow-noauth", false, "connect: offer the local SOCKS port without a password (tests only)")
	relay := fs.String("relay", "", "connect: a local SOCKS5 port (host:port) of another way that carries UDP; the tunnel's UDP goes through it")
	keyFile := fs.String("key", "", "register: a file with the vpn:// key")
	via := fs.String("via", "", "register: a local SOCKS5 port (host:port) to reach Amnezia's API through")
	uuid := fs.String("uuid", "", "register: this installation's id, as the AmneziaVPN app sends it")
	_ = fs.Parse(os.Args[2:])
	for _, d := range strings.Split(*dns, ",") {
		if d = strings.TrimSpace(d); d != "" {
			phoneDNS = append(phoneDNS, d)
		}
	}
	if cmd == "register" {
		runRegister(*keyFile, *via, *uuid)
		return
	}
	text, err := readInput(*file)
	if err != nil {
		fail(fmt.Errorf("can't read the config: %w", err))
	}
	c, err := ParseConfig(string(text))
	if err != nil {
		fail(err)
	}
	switch cmd {
	case "check":
		say("OK %s", jsonText(map[string]any{"amnezia": c.IsAmnezia(), "endpoint": c.Peers[0].Endpoint, "peers": len(c.Peers)}))
	case "connect":
		err = connect(c, *port, *relay, *allowNoauth)
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if err != nil {
		fail(err)
	}
}

// runRegister prints the server config made for this phone's new key, as base64 of
// {"server": …, "private_key": …}; "UNREACHABLE …" when nothing of Amnezia's answered, and
// "CAPTCHA <base64 of {captcha_id, captcha_image, hint, private_key}>" when the gateway asks for one.
//
// The file is the vpn:// key, or for the second try {"vpn_key", "private_key", "captcha_id",
// "captcha_solution"}.
func runRegister(file, via, uuid string) {
	text, err := readInput(file)
	if err != nil {
		fail(fmt.Errorf("can't read the key: %w", err))
	}
	var again attempt
	var second struct {
		VpnKey          string `json:"vpn_key"`
		PrivateKey      string `json:"private_key"`
		CaptchaID       string `json:"captcha_id"`
		CaptchaSolution string `json:"captcha_solution"`
	}
	if json.Unmarshal(text, &second) == nil && second.VpnKey != "" {
		text = []byte(second.VpnKey)
		again = attempt{private: second.PrivateKey, captchaID: second.CaptchaID, solution: second.CaptchaSolution}
	}
	key, err := decodeVpnKey(string(text))
	if err != nil {
		fail(err)
	}
	r, err := newRegistrar(via, uuid)
	if err != nil {
		fail(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	server, private, err := r.register(ctx, key, again)
	var unreachable errUnreachable
	var captcha errCaptcha
	if errors.As(err, &captcha) {
		out, _ := json.Marshal(map[string]any{"captcha_id": captcha.id, "captcha_image": captcha.image, "hint": captcha.hint, "message": captcha.message, "private_key": private})
		say("CAPTCHA %s", base64.StdEncoding.EncodeToString(out))
		os.Exit(3)
	}
	if errors.As(err, &unreachable) {
		say("UNREACHABLE %s", strings.ReplaceAll(err.Error(), "\n", " "))
		os.Exit(2)
	}
	if err != nil {
		fail(err)
	}
	out, _ := json.Marshal(map[string]any{"server": server, "private_key": private})
	say("CONFIG %s", base64.StdEncoding.EncodeToString(out))
}

// ---------- connecting ----------

// readInput reads the config or the key: "-" is stdin (how the app hands over secrets, so they
// never sit in a file), anything else a file name.
func readInput(name string) ([]byte, error) {
	if name == "-" {
		return io.ReadAll(io.LimitReader(os.Stdin, 5<<20))
	}
	return os.ReadFile(name)
}

func connect(c *Config, port int, relay string, allowNoauth bool) error {
	if port == 0 {
		return errors.New("--port is needed")
	}
	if !localAuthOn() && !allowNoauth {
		return errors.New("no local SOCKS password was given (BULLDOZER_SOCKS_USER/PASS); refusing to offer the port to every program on this PC")
	}
	if relay != "" {
		// Before anything else: a way that can't carry UDP would only make the server look dead.
		s, err := dialAssociate(relay)
		if err != nil {
			return fmt.Errorf("%s can't carry the tunnel's UDP: %v; pick a relay that carries UDP, like Free WARP or one of your own servers", relay, err)
		}
		s.close()
		say("NOTE the tunnel goes through %s", relay)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	t, err := open(ctx, c, relay)
	if err != nil {
		return err
	}
	go t.watchHandshake(ctx, relay != "")
	return t.serve(ctx, port)
}

// open brings the tunnel up in its own network stack.
func open(ctx context.Context, c *Config, relay string) (*tunnel, error) {
	endpoints := make([]string, len(c.Peers))
	alts := make([][]string, len(c.Peers))
	for i, p := range c.Peers {
		host, portText, _ := net.SplitHostPort(p.Endpoint)
		lc, cancel := context.WithTimeout(ctx, 20*time.Second)
		var ips []string
		var err error
		if relay != "" {
			// Through a relay the name is looked up through it too (DNS over HTTPS inside the relay), never on
			// this network, which would see the server's name and could answer with a made-up address.
			ips, err = lookupVia(lc, relay, host)
		} else {
			ips, err = lookup(lc, host)
		}
		cancel()
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("couldn't find the server %s: %v", host, err)
		}
		for _, ip := range ips {
			alts[i] = append(alts[i], net.JoinHostPort(ip, portText))
		}
		endpoints[i] = alts[i][0]
	}
	var local []netip.Addr
	for _, a := range c.Addresses {
		local = append(local, a.Addr())
	}
	tun, tnet, err := netstack.CreateNetTUN(local, c.DNS, c.MTU)
	if err != nil {
		return nil, err
	}
	bind := conn.NewDefaultBind()
	if relay != "" {
		bind = &socksBind{proxy: relay}
	}
	dev := device.NewDevice(tun, bind, device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet(c.UAPI(endpoints)); err != nil {
		dev.Close()
		return nil, fmt.Errorf("the config was refused: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	kind := "WireGuard"
	if c.IsAmnezia() {
		kind = "AmneziaWG"
	}
	say("SERVER %s", jsonText(map[string]any{"kind": kind, "endpoint": endpoints[0]}))
	return &tunnel{dev: dev, net: tnet, local: local, peerKeys: peerKeys(c), alts: alts}, nil
}

type tunnel struct {
	dev   *device.Device
	net   *netstack.Net
	local []netip.Addr
	// peerKeys are the peers' public keys (hex, as the UAPI takes them); alts every address their names had.
	peerKeys []string
	alts     [][]string
	// handshaked: the server has answered at least once. silent: NOHANDSHAKE was said and it
	// still hasn't. The SOCKS port reads both (socks.go): a tunnel known silent refuses new
	// connections at once instead of holding each one for the netstack's long dial timeout.
	handshaked atomic.Bool
	silent     atomic.Bool
	// lastDialNote throttles the dial-failure notes, so a dead tunnel doesn't flood the log.
	lastDialNote atomic.Int64
}

func peerKeys(c *Config) []string {
	out := make([]string, len(c.Peers))
	for i, p := range c.Peers {
		out[i] = hex.EncodeToString(p.PublicKey)
	}
	return out
}

// nextEndpoint moves each peer whose name had more than one address on to the next one, for a server that
// hasn't answered on the first; it says which address it moved to.
func (t *tunnel) nextEndpoint(round int) []string {
	var moved []string
	for i, a := range t.alts {
		if len(a) < 2 {
			continue
		}
		to := a[round%len(a)]
		if err := t.dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", t.peerKeys[i], to)); err == nil {
			moved = append(moved, to)
		}
	}
	return moved
}

// watchHandshake says when the server first answers. The SOCKS port is offered at once (READY),
// so a server that answers late still works, but silence is reported distinctly (NOHANDSHAKE)
// once every address has had its turn, and watching continues: a handshake that completes
// after that is still CONNECTED, and alternate addresses keep getting their turn meanwhile.
// Without this a filtered direct UDP path looks like a live tunnel that merely fails checks.
func (t *tunnel) watchHandshake(ctx context.Context, relayed bool) {
	wait := 20 * time.Second
	step := 7 * time.Second
	if relayed {
		wait = 30 * time.Second
		step = 10 * time.Second
	}
	most := 1
	for _, a := range t.alts {
		if len(a) > most {
			most = len(a)
		}
	}
	// Every address the server's name has gets its turn, each for `step`, before it is said to be silent.
	if d := time.Duration(most) * step; d > wait {
		wait = d
	}
	began := time.Now()
	round := 0
	saidSilent := false
	for ctx.Err() == nil {
		state, err := t.dev.IpcGet()
		if err == nil && handshakeDone(state) {
			t.handshaked.Store(true)
			t.silent.Store(false)
			say("CONNECTED")
			return
		}
		elapsed := time.Since(began)
		if !saidSilent && elapsed >= wait {
			saidSilent = true
			t.silent.Store(true)
			say("NOHANDSHAKE %d", int(wait.Seconds()))
		}
		if most > 1 && elapsed > time.Duration(round+1)*step {
			round++
			if moved := t.nextEndpoint(round); len(moved) > 0 {
				say("NOTE no answer yet; trying the server's next address %s", strings.Join(moved, ", "))
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// traffic is the tunnel's received/sent byte counts from the UAPI state. Received stuck
// near handshake size while sent grows means the server (or the path back) forwards nothing,
// however healthy the handshake looks.
func (t *tunnel) traffic() (rx, tx int64) {
	state, err := t.dev.IpcGet()
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(state, "\n") {
		if v, ok := strings.CutPrefix(line, "rx_bytes="); ok {
			rx, _ = strconv.ParseInt(v, 10, 64)
		}
		if v, ok := strings.CutPrefix(line, "tx_bytes="); ok {
			tx, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	return rx, tx
}

// handshakeDone: whether the UAPI state shows a handshake with any peer.
func handshakeDone(state string) bool {
	for _, line := range strings.Split(state, "\n") {
		if v, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok && v != "0" && v != "" {
			return true
		}
	}
	return false
}

func (t *tunnel) serve(ctx context.Context, port int) error {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.dev.Close()
		return err
	}
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	say("READY %d", port)
	for {
		c, err := l.Accept()
		if err != nil {
			t.dev.Close()
			return nil
		}
		go t.handle(ctx, c)
	}
}
