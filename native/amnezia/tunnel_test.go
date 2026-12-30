package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"golang.org/x/crypto/curve25519"
)

func keyPair(seed byte) (private, public []byte) {
	private = make([]byte, 32)
	for i := range private {
		private[i] = seed + byte(i)
	}
	private[0] &= 248
	private[31] = private[31]&127 | 64
	public, _ = curve25519.X25519(private, curve25519.Basepoint)
	return
}

// TestTunnelOnThisMachine connects the client to an AmneziaWG server of the test's own, on
// 127.0.0.1, with the same obfuscation settings, and fetches a reply from a TCP port inside it.
func TestTunnelOnThisMachine(t *testing.T) {
	tunnelOnThisMachine(t, 51999,
		"jc=4\njmin=40\njmax=70\ns1=52\ns2=60\nh1=1528357821\nh2=1847591234\nh3=975318642\nh4=1262735122\n",
		`Jc = 4
Jmin = 40
Jmax = 70
S1 = 52
S2 = 60
H1 = 1528357821
H2 = 1847591234
H3 = 975318642
H4 = 1262735122
I1 = <b 0xc6000000010843290a47ba8ba2ed000044d0e3efd9326adb60561baa3bc4b52471b2d459ddcc9a508dffddc97e4d40d811><r 16>
`, "5")
}

// TestTunnelAwg2And3 does the same with what Amnezia's own servers may send: AWG 2's headers as
// ranges with S3 and S4, and AWG 3's header protection and a keepalive range.
func TestTunnelAwg2And3(t *testing.T) {
	hp := []byte("headerprotectionheaderprotection")
	tunnelOnThisMachine(t, 51998,
		"jc=3\njmin=10\njmax=50\ns1=64\ns2=67\ns3=17\ns4=14\nh1=1083487391-1083521230\nh2=1610297734-1610330291\nh3=1924436102-1924461212\nh4=2116003578-2116024017\nheader_protection_key="+hex.EncodeToString(hp)+"\n",
		`Jc = 3
Jmin = 10
Jmax = 50
S1 = 64
S2 = 67
S3 = 17
S4 = 14
H1 = 1083487391-1083521230
H2 = 1610297734-1610330291
H3 = 1924436102-1924461212
H4 = 2116003578-2116024017
I1 = <r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>
HeaderProtectionKey = `+base64.StdEncoding.EncodeToString(hp)+`
`, "4-6")
}

func tunnelOnThisMachine(t *testing.T, port int, obfuscation, clientObfuscation, keepalive string) {
	serverPrivate, serverPublic := keyPair(1)
	clientPrivate, clientPublic := keyPair(77)

	stun, snet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	server := device.NewDevice(stun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer server.Close()
	if err := server.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n%spublic_key=%s\nallowed_ip=10.9.0.2/32\n", hex.EncodeToString(serverPrivate), port, obfuscation, hex.EncodeToString(clientPublic))); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	l, err := snet.ListenTCP(&net.TCPAddr{IP: net.IPv4(10, 9, 0, 1), Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("hello through AmneziaWG"))
			c.Close()
		}
	}()

	c, err := ParseConfig(`[Interface]
PrivateKey = ` + base64.StdEncoding.EncodeToString(clientPrivate) + `
Address = 10.9.0.2/32
` + clientObfuscation + `[Peer]
PublicKey = ` + base64.StdEncoding.EncodeToString(serverPublic) + `
Endpoint = 127.0.0.1:` + fmt.Sprint(port) + `
AllowedIPs = 10.9.0.0/24
PersistentKeepalive = ` + keepalive + `
`)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tn, err := open(ctx, c, "")
	if err != nil {
		t.Fatal(err)
	}
	defer tn.dev.Close()
	up, err := tn.net.DialContext(ctx, "tcp", "10.9.0.1:80")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	got, _ := io.ReadAll(up)
	if string(got) != "hello through AmneziaWG" {
		t.Fatalf("got %q", got)
	}
	state, _ := tn.dev.IpcGet()
	if !handshakeDone(state) {
		t.Fatal("no handshake in the state")
	}
}
