package main

import (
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
