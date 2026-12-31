package main

// Bulldozer's local SOCKS5 ports take a user name and password (RFC 1929), made at random for each run of the app
// and handed to its helper programs in their environment, never on the command line: another program on this PC
// can't use a port to send its traffic into a tunnel. The same pair is given to the ports this program goes
// through, when they ask for it.

import (
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"os"
)

var (
	localUser = os.Getenv("BULLDOZER_SOCKS_USER")
	localPass = os.Getenv("BULLDOZER_SOCKS_PASS")
	// The relay port this program goes through may ask for a different pair (another
	// AmneziaWG server carrying this one); without these, the local pair is offered.
	relayUser = os.Getenv("BULLDOZER_RELAY_USER")
	relayPass = os.Getenv("BULLDOZER_RELAY_PASS")
)

func relayAuth() (string, string) {
	if relayUser != "" && relayPass != "" {
		return relayUser, relayPass
	}
	return localUser, localPass
}

func localAuthOn() bool { return localUser != "" && localPass != "" }

// acceptGreeting is the server's side of the SOCKS5 greeting. With the password set, only a client that gives it
// gets in; without it (tests, old runs), any client does.
func acceptGreeting(c net.Conn) error {
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil {
		return err
	}
	if head[0] != 5 {
		return errors.New("not SOCKS5")
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return err
	}
	if !localAuthOn() {
		_, err := c.Write([]byte{5, 0})
		return err
	}
	offered := false
	for _, m := range methods {
		if m == 2 {
			offered = true
		}
	}
	if !offered {
		_, _ = c.Write([]byte{5, 0xff})
		return errors.New("the client gave no password")
	}
	if _, err := c.Write([]byte{5, 2}); err != nil {
		return err
	}
	ver := make([]byte, 2)
	if _, err := io.ReadFull(c, ver); err != nil {
		return err
	}
	if ver[0] != 1 {
		return errors.New("not RFC 1929")
	}
	user := make([]byte, ver[1])
	if _, err := io.ReadFull(c, user); err != nil {
		return err
	}
	n := make([]byte, 1)
	if _, err := io.ReadFull(c, n); err != nil {
		return err
	}
	pass := make([]byte, n[0])
	if _, err := io.ReadFull(c, pass); err != nil {
		return err
	}
	okUser := subtle.ConstantTimeCompare(user, []byte(localUser))
	okPass := subtle.ConstantTimeCompare(pass, []byte(localPass))
	if okUser&okPass != 1 {
		_, _ = c.Write([]byte{1, 1})
		return errors.New("wrong password")
	}
	_, err := c.Write([]byte{1, 0})
	return err
}

// offerGreeting is the client's side, towards another local SOCKS5 port: it offers no password and the password
// both, and answers whichever the port picks, so it works with Bulldozer's ports and with programs' that ask none.
func offerGreeting(c net.Conn) error {
	user, pass := relayAuth()
	hello := []byte{5, 1, 0}
	if user != "" && pass != "" {
		hello = []byte{5, 2, 0, 2}
	}
	if _, err := c.Write(hello); err != nil {
		return err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil {
		return err
	}
	if reply[0] != 5 {
		return errors.New("not SOCKS5")
	}
	switch reply[1] {
	case 0:
		return nil
	case 2:
		if user == "" || pass == "" || len(user) > 255 || len(pass) > 255 {
			return errors.New("it wants a password")
		}
		req := append([]byte{1, byte(len(user))}, user...)
		req = append(append(req, byte(len(pass))), pass...)
		if _, err := c.Write(req); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, reply); err != nil {
			return err
		}
		if reply[1] != 0 {
			return errors.New("it refused the password")
		}
		return nil
	default:
		return errors.New("it wants a password")
	}
}
