package main

import (
	"context"
	"net"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// openBrowser opens the console URL in the operator's default browser.
//
// The server already serves the UI itself, so this is the only thing a
// "desktop" launch of the single binary needs: double-click artex.exe (or
// start.bat) and the console comes up instead of an empty terminal. It is
// best-effort on purpose - a headless server has no browser, and that must
// never take the backend down, so the caller only logs the error.
//
// The URL is passed as one argument to a fixed command per platform, never
// through a shell, so an address such as "127.0.0.1:8787" cannot turn into a
// second command.
func openBrowser(rawURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		// rundll32 needs no console window and does not wait for the browser.
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL)
	case "darwin":
		cmd = exec.Command("open", rawURL)
	default:
		cmd = exec.Command("xdg-open", rawURL)
	}
	return cmd.Start()
}

// browserURL turns the listen address into something a browser can open:
// a wildcard bind (":8787", "0.0.0.0:8787", "[::]:8787") is not dialable, so it
// is reached over loopback instead.
func browserURL(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	u := url.URL{Scheme: "http", Host: net.JoinHostPort(host, port)}
	return u.String(), nil
}

// waitListening blocks until addr accepts a TCP connection or ctx is done.
// ListenAndServe runs in another goroutine, so without this the browser could
// be launched before the socket is bound.
func waitListening(ctx context.Context, addr string) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	target := net.JoinHostPort(host, port)
	for {
		conn, err := net.DialTimeout("tcp", target, 500*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// shouldOpenBrowser reports whether -open-browser should act, given the flag's
// value and whether the user passed -addr explicitly.
//
// Default auto: open only when nobody chose an address, i.e. the plain
// double-click case. An operator who typed -addr (":8787" to serve the LAN,
// for example) is already at a terminal and does not want a browser spawned
// on the machine that happens to run the backend.
func shouldOpenBrowser(mode string, addrSet bool) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "always", "true", "1", "yes", "on":
		return true
	case "never", "false", "0", "no", "off":
		return false
	default: // "auto" or empty
		return !addrSet
	}
}
