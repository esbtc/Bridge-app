package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A tunnel whose server never answered must not hold every connection for the netstack's
// ~20 s dial timeout before the SOCKS refusal: once silence is declared, refusals are
// immediate, and even before that a dial is capped well under 20 s.
func TestDialWait(t *testing.T) {
	if wait, refuse := dialWait(true, false); !refuse || wait != 0 {
		t.Fatalf("silent, no handshake: want immediate refusal, got wait=%v refuse=%v", wait, refuse)
	}
	if wait, refuse := dialWait(true, true); refuse || wait != 8*time.Second {
		t.Fatalf("handshake done after silence: want capped dial, got wait=%v refuse=%v", wait, refuse)
	}
	if wait, refuse := dialWait(false, false); refuse || wait != 8*time.Second {
		t.Fatalf("still waiting for the handshake: want capped dial, got wait=%v refuse=%v", wait, refuse)
	}
	if wait, refuse := dialWait(false, true); refuse || wait != 8*time.Second {
		t.Fatalf("healthy tunnel: want capped dial, got wait=%v refuse=%v", wait, refuse)
	}
}

// Only a 200 DoH answer is read: an error status carrying perfectly good-looking JSON
// addresses (a filter's or portal's page) must not hand back addresses to dial, and the
// next server is tried instead.
func TestDohChecksStatus(t *testing.T) {
	answer := `{"Answer":[{"type":1,"data":"203.0.113.7"}]}`
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, answer)
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, answer)
	}))
	defer good.Close()
	old := dohServers
	defer func() { dohServers = old }()

	dohServers = []string{bad.URL + "/dns-query?name=%s&type=A"}
	if ips, err := doh(context.Background(), http.DefaultClient, "example.com"); err == nil || len(ips) != 0 {
		t.Fatalf("a 403 answer was read: %v %v", ips, err)
	}
	dohServers = []string{bad.URL + "/dns-query?name=%s&type=A", good.URL + "/dns-query?name=%s&type=A"}
	ips, err := doh(context.Background(), http.DefaultClient, "example.com")
	if err != nil || len(ips) != 1 || ips[0] != "203.0.113.7" {
		t.Fatalf("the next server wasn't tried: %v %v", ips, err)
	}
}
