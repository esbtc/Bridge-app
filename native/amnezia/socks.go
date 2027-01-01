// The local SOCKS5 port, the tunnel through another way and the name lookups, as in native/proton.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// ---------- names ----------

// phoneDNS are DNS servers the app hands over (--dns), to fall back on after DNS-over-HTTPS.
// itself, which isn't there ("connection refused").
var phoneDNS []string

var dohServers = []string{"https://1.1.1.1/dns-query?name=%s&type=A", "https://8.8.8.8/resolve?name=%s&type=A", "https://1.0.0.1/dns-query?name=%s&type=A"}

// doh asks the DNS-over-HTTPS servers with `client`, in turn, for a name's IPv4 addresses.
func doh(ctx context.Context, client *http.Client, host string) ([]string, error) {
	var last error = errors.New("no answer")
	for _, u := range dohServers {
		req, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf(u, url.QueryEscape(host)), nil)
		req.Header.Set("Accept", "application/dns-json")
		res, err := client.Do(req)
		if err != nil {
			last = err
			continue
		}
		// Only a 200 answer is a DNS answer: an error page (a filter's, a captive portal's)
		// may still hold JSON with addresses in it, and none of them are to be dialled.
		if res.StatusCode != http.StatusOK {
			last = fmt.Errorf("DNS over HTTPS answered HTTP %d", res.StatusCode)
			res.Body.Close()
			continue
		}
		var a struct {
			Answer []struct {
				Type int
				Data string `json:"data"`
			}
		}
		err = json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&a)
		res.Body.Close()
		var ips []string
		for _, x := range a.Answer {
			if x.Type == 1 && net.ParseIP(x.Data) != nil {
				ips = append(ips, x.Data)
			}
		}
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if err != nil {
			last = err
		}
	}
	return nil, last
}

// lookupVia finds a name's addresses with DNS over HTTPS through the relay (a local SOCKS5 port), so neither
// the name nor the question is seen on this network; nothing is asked outside the relay.
func lookupVia(ctx context.Context, relay, host string) ([]string, error) {
	if net.ParseIP(host) != nil {
		return []string{host}, nil
	}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", relay)
		if err != nil {
			return nil, err
		}
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		if err := offerGreeting(c); err != nil {
			c.Close()
			return nil, err
		}
		h, portText, _ := net.SplitHostPort(address)
		ip := net.ParseIP(h).To4()
		port, _ := strconv.Atoi(portText)
		if ip == nil {
			c.Close()
			return nil, errors.New("DNS over HTTPS is asked by address only")
		}
		if _, err := c.Write(append(append([]byte{5, 1, 0, 1}, ip...), byte(port>>8), byte(port))); err != nil {
			c.Close()
			return nil, err
		}
		head := make([]byte, 4)
		if _, err := io.ReadFull(c, head); err != nil || head[1] != 0 {
			c.Close()
			return nil, fmt.Errorf("the relay refused the connection (%v)", err)
		}
		if _, err := readAddress(c, head[3]); err != nil {
			c.Close()
			return nil, err
		}
		_ = c.SetDeadline(time.Time{})
		return c, nil
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: dial, TLSHandshakeTimeout: 10 * time.Second}}
	return doh(ctx, client, host)
}

// lookup finds a name's addresses with DNS over HTTPS first (some networks answer blocked names with
// a made-up address), then with the DNS servers the app handed over.
func lookup(ctx context.Context, host string) ([]string, error) {
	if net.ParseIP(host) != nil {
		return []string{host}, nil
	}
	if ips, err := doh(ctx, &http.Client{Timeout: 6 * time.Second}, host); err == nil && len(ips) > 0 {
		return ips, nil
	}
	servers := phoneDNS
	if len(servers) == 0 {
		servers = []string{"1.1.1.1", "8.8.8.8"}
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		var last error
		for _, s := range servers {
			c, err := d.DialContext(ctx, network, net.JoinHostPort(s, "53"))
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}}
	return r.LookupHost(ctx, host)
}

// ---------- SOCKS5 ----------

// dialWait is how long one TCP connection into the tunnel may take to open. The netstack's
// own dial gives up only after ~20 s, so a tunnel that carries nothing held every app's
// connection for 20 s before the SOCKS refusal (code 5) reached it. 8 s is still generous
// for a slow relayed path. And once the server is known silent (NOHANDSHAKE said, still no
// handshake), a new connection is refused at once: nothing can pass until the server
// answers, and apps retrying get a fast, honest error instead of a 20 s hang. Watching
// continues meanwhile, so a late handshake reopens the port by itself.
func dialWait(silent, handshaked bool) (wait time.Duration, refuseAtOnce bool) {
	if silent && !handshaked {
		return 0, true
	}
	return 8 * time.Second, false
}

// noteDialFailure says why a connection into the tunnel failed, at most once per 30 s, with
// the handshake state: without it a log of SOCKS code 5 alone can't tell a server that never
// answered from one that handshook and then carried nothing.
func (t *tunnel) noteDialFailure(address string, err error) {
	now := time.Now().Unix()
	last := t.lastDialNote.Load()
	if now-last < 30 || !t.lastDialNote.CompareAndSwap(last, now) {
		return
	}
	rx, tx := t.traffic()
	say("NOTE dial %s through the tunnel failed (handshake done: %v, received %d bytes, sent %d bytes): %v", address, t.handshaked.Load(), rx, tx, err)
}

func (t *tunnel) handle(ctx context.Context, c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	b := make([]byte, 262)
	// Only Bulldozer gets in: its local password (localauth.go).
	if err := acceptGreeting(c); err != nil {
		return
	}
	if _, err := io.ReadFull(c, b[:4]); err != nil || b[0] != 5 {
		return
	}
	command := b[1]
	address, err := readAddress(c, b[3])
	if err != nil {
		return
	}
	switch command {
	case 1:
		wait, refuse := dialWait(t.silent.Load(), t.handshaked.Load())
		if refuse {
			t.noteDialFailure(address, errors.New("the server hasn't answered its handshake, so nothing can pass yet"))
			_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		dialCtx, cancel := context.WithTimeout(ctx, wait)
		up, err := t.net.DialContext(dialCtx, "tcp", address)
		cancel()
		if err != nil {
			t.noteDialFailure(address, err)
			_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		_ = c.SetDeadline(time.Time{})
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
		go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
		<-done
	case 3:
		t.associate(ctx, c)
	default:
		_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
	}
}

func readAddress(r io.Reader, kind byte) (string, error) {
	var host string
	switch kind {
	case 1, 4:
		ip := make([]byte, map[byte]int{1: 4, 4: 16}[kind])
		if _, err := io.ReadFull(r, ip); err != nil {
			return "", err
		}
		host = net.IP(ip).String()
	case 3:
		n := []byte{0}
		if _, err := io.ReadFull(r, n); err != nil {
			return "", err
		}
		name := make([]byte, n[0])
		if _, err := io.ReadFull(r, name); err != nil {
			return "", err
		}
		host = string(name)
	default:
		return "", errors.New("unknown address type")
	}
	p := make([]byte, 2)
	if _, err := io.ReadFull(r, p); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, fmt.Sprint(int(p[0])<<8|int(p[1]))), nil
}

// associate relays datagrams (calls, games, QUIC) while the SOCKS connection stays open.
func (t *tunnel) associate(ctx context.Context, c net.Conn) {
	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return
	}
	defer local.Close()
	// Bound to the tunnel's own address: with none, netstack picks no network protocol and panics ("invalid protocol number = 0").
	remote, err := t.net.ListenUDP(&net.UDPAddr{IP: t.udpAddress()})
	if err != nil {
		return
	}
	defer remote.Close()
	a := local.LocalAddr().(*net.UDPAddr)
	_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(a.Port >> 8), byte(a.Port)})
	_ = c.SetDeadline(time.Time{})
	var client atomic.Pointer[net.UDPAddr]
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, err := remote.ReadFrom(b)
			if err != nil {
				return
			}
			u, ok := from.(*net.UDPAddr)
			to := client.Load()
			if !ok || to == nil {
				continue
			}
			head := []byte{0, 0, 0, 1}
			ip := u.IP.To4()
			if ip == nil {
				head[3] = 4
				ip = u.IP.To16()
			}
			head = append(append(head, ip...), byte(u.Port>>8), byte(u.Port))
			_, _ = local.WriteToUDP(append(head, b[:n]...), to)
		}
	}()
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, err := local.ReadFromUDP(b)
			if err != nil {
				return
			}
			// Only the first sender (the program that asked, on this phone) is served; datagrams from anyone else
			// are dropped, so no other app can slip into the association.
			if !from.IP.IsLoopback() {
				continue
			}
			if !client.CompareAndSwap(nil, from) {
				if to := client.Load(); to == nil || !to.IP.Equal(from.IP) || to.Port != from.Port {
					continue
				}
			}
			if n < 4 || b[2] != 0 {
				continue
			}
			r := bytes.NewReader(b[3:n])
			kind, _ := r.ReadByte()
			address, err := readAddress(r, kind)
			if err != nil {
				continue
			}
			payload := b[n-r.Len() : n]
			host, portText, _ := net.SplitHostPort(address)
			ip := net.ParseIP(host)
			if ip == nil {
				c, cancel := context.WithTimeout(ctx, 5*time.Second)
				addrs, err := t.net.LookupContextHost(c, host)
				cancel()
				if err != nil || len(addrs) == 0 {
					continue
				}
				ip = net.ParseIP(addrs[0])
			}
			p, _ := strconv.Atoi(portText)
			_, _ = remote.WriteTo(payload, &net.UDPAddr{IP: ip, Port: p})
		}
	}()
	_, _ = io.Copy(io.Discard, c)
}

// ---------- the tunnel through another way (SOCKS5 UDP ASSOCIATE) ----------

// udpSession is one UDP ASSOCIATE (RFC 1928): the TCP connection that keeps it alive and the UDP
// socket that sends to the address the SOCKS server gave.
type udpSession struct {
	ctrl net.Conn
	udp  *net.UDPConn
	dead chan struct{}
	once sync.Once
}

func (s *udpSession) close() {
	s.once.Do(func() {
		close(s.dead)
		s.ctrl.Close()
		s.udp.Close()
	})
}

// dialAssociate asks the SOCKS5 port at proxy for a UDP relay.
func dialAssociate(proxy string) (*udpSession, error) {
	c, err := net.DialTimeout("tcp", proxy, 10*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if err := offerGreeting(c); err != nil {
		c.Close()
		return nil, err
	}
	// The address we'll send from isn't known yet: zeros, as RFC 1928 allows.
	if _, err := c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		c.Close()
		return nil, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		c.Close()
		return nil, err
	}
	if head[0] != 5 || head[1] != 0 {
		c.Close()
		return nil, fmt.Errorf("it refused UDP (reply %d)", head[1])
	}
	address, err := readAddress(c, head[3])
	if err != nil {
		c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	host, portText, _ := net.SplitHostPort(address)
	if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
		// "Send to the same place you reached me": the SOCKS server's own address.
		host, _, _ = net.SplitHostPort(proxy)
	}
	to, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, portText))
	if err != nil {
		c.Close()
		return nil, err
	}
	u, err := net.DialUDP("udp", nil, to)
	if err != nil {
		c.Close()
		return nil, err
	}
	s := &udpSession{ctrl: c, udp: u, dead: make(chan struct{})}
	go func() {
		// The relay lasts as long as this connection; when it ends, the session is over.
		_, _ = io.Copy(io.Discard, c)
		s.close()
	}()
	return s, nil
}

// relayEndpoint is a WireGuard server's address as seen through the relay.
type relayEndpoint struct{ ap netip.AddrPort }

func (e relayEndpoint) ClearSrc()           {}
func (e relayEndpoint) SrcToString() string { return "" }
func (e relayEndpoint) DstToString() string { return e.ap.String() }
func (e relayEndpoint) DstToBytes() []byte  { b, _ := e.ap.MarshalBinary(); return b }
func (e relayEndpoint) DstIP() netip.Addr   { return e.ap.Addr() }
func (e relayEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// socksBind is a conn.Bind that carries WireGuard's datagrams through a SOCKS5 port, opening the
// UDP relay again whenever it drops.
type socksBind struct {
	proxy string
	mu    sync.Mutex
	open  *bindRun
}

// bindRun is one Open..Close of the bind; its receive function ends when it is closed.
type bindRun struct {
	mu     sync.Mutex
	s      *udpSession
	closed bool
	done   chan struct{}
}

func (b *socksBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	r := &bindRun{done: make(chan struct{})}
	b.open = r
	return []conn.ReceiveFunc{func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		return b.receive(r, packets, sizes, eps)
	}}, 0, nil
}

func (b *socksBind) Close() error {
	b.mu.Lock()
	r := b.open
	b.open = nil
	b.mu.Unlock()
	if r != nil {
		r.mu.Lock()
		if !r.closed {
			r.closed = true
			close(r.done)
			if r.s != nil {
				r.s.close()
			}
		}
		r.mu.Unlock()
	}
	return nil
}

func (b *socksBind) current() *bindRun {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.open
}

// session returns the run's UDP relay, opening it (again) if needed.
func (b *socksBind) session(r *bindRun) (*udpSession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, net.ErrClosed
	}
	if r.s != nil {
		select {
		case <-r.s.dead:
			r.s = nil
		default:
			return r.s, nil
		}
	}
	s, err := dialAssociate(b.proxy)
	if err != nil {
		return nil, err
	}
	r.s = s
	return s, nil
}

func (b *socksBind) receive(r *bindRun, packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	buf := make([]byte, 65535)
	for {
		s, err := b.session(r)
		if errors.Is(err, net.ErrClosed) {
			return 0, net.ErrClosed
		}
		if err != nil {
			select {
			case <-r.done:
				return 0, net.ErrClosed
			case <-time.After(time.Second):
			}
			continue
		}
		n, err := s.udp.Read(buf)
		if err != nil {
			s.close()
			continue
		}
		// RSV RSV FRAG ATYP ADDR PORT DATA; fragments aren't used by anyone, so they're dropped.
		if n < 4 || buf[2] != 0 {
			continue
		}
		rd := bytes.NewReader(buf[3:n])
		kind, _ := rd.ReadByte()
		address, err := readAddress(rd, kind)
		if err != nil {
			continue
		}
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			continue
		}
		payload := buf[n-rd.Len() : n]
		if len(packets) == 0 || len(payload) > len(packets[0]) {
			continue
		}
		sizes[0] = copy(packets[0], payload)
		eps[0] = relayEndpoint{netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}
		return 1, nil
	}
}

func (b *socksBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	r := b.current()
	if r == nil {
		return net.ErrClosed
	}
	s, err := b.session(r)
	if err != nil {
		return err
	}
	to := ep.DstIP().Unmap()
	var port uint16
	if e, ok := ep.(relayEndpoint); ok {
		port = e.ap.Port()
	} else if ap, err := netip.ParseAddrPort(ep.DstToString()); err == nil {
		port = ap.Port()
	}
	head := []byte{0, 0, 0, 1}
	if to.Is6() {
		head[3] = 4
	}
	head = append(head, to.AsSlice()...)
	head = append(head, byte(port>>8), byte(port))
	for _, p := range bufs {
		if _, err := s.udp.Write(append(head[:len(head):len(head)], p...)); err != nil {
			s.close()
			return err
		}
	}
	return nil
}

func (b *socksBind) SetMark(uint32) error { return nil }
func (b *socksBind) BatchSize() int       { return 1 }

func (b *socksBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return relayEndpoint{netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}, nil
}

// udpAddress is the tunnel's own address that datagrams leave from: its IPv4 one when it has one.
func (t *tunnel) udpAddress() net.IP {
	for _, a := range t.local {
		if a.Is4() {
			return net.IP(a.AsSlice())
		}
	}
	return net.IP(t.local[0].AsSlice())
}
