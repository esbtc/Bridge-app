package main

import (
	"net"
	"testing"
)

// The local port lets in only a client that gives Bulldozer's password; a client without it, or with a wrong
// one, is refused, and offerGreeting gives it.
func TestLocalPassword(t *testing.T) {
	oldUser, oldPass := localUser, localPass
	defer func() { localUser, localPass = oldUser, oldPass }()
	localUser, localPass = "bzuser", "secret-pass"
	try := func(client func(net.Conn) error) error {
		a, b := net.Pipe()
		done := make(chan error, 1)
		go func() { done <- acceptGreeting(a); a.Close() }()
		_ = client(b)
		b.Close()
		return <-done
	}
	if err := try(offerGreeting); err != nil {
		t.Fatalf("the right password was refused: %v", err)
	}
	noAuth := func(c net.Conn) error {
		_, err := c.Write([]byte{5, 1, 0})
		_, _ = c.Read(make([]byte, 2))
		return err
	}
	if err := try(noAuth); err == nil {
		t.Fatal("a client without the password got in")
	}
	wrong := func(c net.Conn) error {
		_, _ = c.Write([]byte{5, 1, 2})
		_, _ = c.Read(make([]byte, 2))
		_, err := c.Write([]byte{1, 6, 'b', 'z', 'u', 's', 'e', 'r', 5, 'w', 'r', 'o', 'n', 'g'})
		_, _ = c.Read(make([]byte, 2))
		return err
	}
	if err := try(wrong); err == nil {
		t.Fatal("a wrong password got in")
	}
}
