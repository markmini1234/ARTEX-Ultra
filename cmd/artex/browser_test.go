package main

import (
	"context"
	"net"
	"testing"
	"time"
)

// TestBrowserURLIsDialable covers the wildcard binds: the address the server
// listens on is not necessarily an address a browser can open.
func TestBrowserURLIsDialable(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1:8787": "http://127.0.0.1:8787",
		":8787":          "http://127.0.0.1:8787",
		"0.0.0.0:9000":    "http://127.0.0.1:9000",
		"[::]:8787":      "http://127.0.0.1:8787",
		"[::1]:8787":     "http://[::1]:8787",
		"192.168.1.5:80": "http://192.168.1.5:80",
	}
	for addr, want := range cases {
		got, err := browserURL(addr)
		if err != nil {
			t.Errorf("browserURL(%q): %v", addr, err)
			continue
		}
		if got != want {
			t.Errorf("browserURL(%q) = %q, want %q", addr, got, want)
		}
	}
	if _, err := browserURL("no-port"); err == nil {
		t.Error("browserURL(\"no-port\") must fail: there is nothing to dial")
	}
}

// TestShouldOpenBrowser pins the default: a bare launch opens the console, an
// explicit -addr does not, and the flag can force either way.
func TestShouldOpenBrowser(t *testing.T) {
	cases := []struct {
		mode    string
		addrSet bool
		want    bool
	}{
		{"auto", false, true},
		{"auto", true, false},
		{"", false, true},
		{"always", true, true},
		{"never", false, false},
		{"off", false, false},
		{"yes", true, true},
	}
	for _, c := range cases {
		if got := shouldOpenBrowser(c.mode, c.addrSet); got != c.want {
			t.Errorf("shouldOpenBrowser(%q, %v) = %v, want %v", c.mode, c.addrSet, got, c.want)
		}
	}
}

// TestWaitListeningReturnsWhenServing checks the race guard actually waits for
// the listener instead of opening the browser early (or hanging forever).
func TestWaitListeningReturnsWhenServing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		waitListening(ctx, ln.Addr().String())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("waitListening did not return against a live listener")
	}
}
