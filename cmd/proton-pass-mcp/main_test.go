package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/cdp"
)

const session = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"status"}}
`

func runWith(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(context.Background(), args, strings.NewReader(session), &out, &errOut)
	return out.String(), errOut.String(), code
}

func TestOptionsOverrideTheDefaults(t *testing.T) {
	dir := t.TempDir()
	audit := filepath.Join(dir, "a", "audit.jsonl")
	out, _, code := runWith(t, "--config", filepath.Join(dir, "config.json"), "--audit-log", audit)
	if code != 0 || strings.Count(out, "\n") != 2 {
		t.Fatalf("%d %q", code, out)
	}
	data, err := os.ReadFile(audit)
	if err != nil || strings.Count(string(data), "\n") != 1 {
		t.Fatalf("%v %q", err, data)
	}
}

func TestDefaultLogPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if _, _, code := runWith(t); code != 0 {
		t.Fatal(code)
	}
	if _, err := os.Stat(filepath.Join(home, ".local", "state", "proton-pass-mcp", "audit.jsonl")); err != nil {
		t.Fatal(err)
	}
}

func TestMinOTPValidity(t *testing.T) {
	audit := filepath.Join(t.TempDir(), "audit.jsonl")
	for _, good := range []string{"4", "9", "20"} {
		if _, _, code := runWith(t, "--audit-log", audit, "--min-otp-validity", good); code != 0 {
			t.Errorf("%s refused", good)
		}
	}
	for _, bad := range []string{"3", "21", "0", "-5", "4.5", "x", "", "1e1", "+5", " 5"} {
		out, errOut, code := runWith(t, "--audit-log", audit, "--min-otp-validity", bad)
		if code != 2 || out != "" || !strings.Contains(errOut, "min-otp-validity") {
			t.Errorf("%q: %d %q %q", bad, code, out, errOut)
		}
	}
}

func TestBrowserOptionsExcludeEachOther(t *testing.T) {
	out, errOut, code := runWith(t, "--cdp-endpoint", "127.0.0.1:9222", "--browser-user-data-dir", t.TempDir())
	if code != 2 || out != "" || errOut == "" {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
}

func TestUnknownOptionsAndArgumentsAreRefused(t *testing.T) {
	for _, args := range [][]string{{"--nope"}, {"stray"}} {
		if out, _, code := runWith(t, args...); code != 2 || out != "" {
			t.Errorf("%v: %d %q", args, code, out)
		}
	}
}

// A malformed -cdp-endpoint stops the start with exit code 2 and a message, before anything is served.
func TestAMalformedCDPEndpointIsRefused(t *testing.T) {
	audit := filepath.Join(t.TempDir(), "audit.jsonl")
	for _, bad := range []string{"x", "127.0.0.1", ":9222", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:port", "ws://127.0.0.1:9222", "127.0.0.1:9222/x"} {
		out, errOut, code := runWith(t, "--audit-log", audit, "--cdp-endpoint", bad)
		if code != 2 || out != "" || !strings.Contains(errOut, "cdp-endpoint") {
			t.Errorf("%q: %d %q %q", bad, code, out, errOut)
		}
	}
}

// a loopback listener that counts the connections it accepts and drops them at once
func countingListener(t *testing.T) (addr string, port int, accepted func() int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback listener:", err)
	}
	t.Cleanup(func() { l.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			c.Close()
		}
	}()
	port = l.Addr().(*net.TCPAddr).Port
	return l.Addr().String(), port, func() int {
		for i := 0; i < 100 && n.Load() == 0; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		return int(n.Load())
	}
}

func openOf(t *testing.T, args ...string) func(string) error {
	t.Helper()
	o, code := parseArgs(args, io.Discard)
	if code != 0 {
		t.Fatalf("%v: %d", args, code)
	}
	open, err := browserOpener(o)
	if err != nil {
		t.Fatal(err)
	}
	return func(origin string) error { _, err := open(origin); return err }
}

func TestAnExplicitEndpointNeverReadsTheFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "local"))
	if dir := cdp.DefaultUserDataDir(runtime.GOOS, os.Getenv, home); dir != "" { // a file that would fail the call if it were read
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "DevToolsActivePort"), []byte("garbage"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	addr, _, accepted := countingListener(t)
	if err := openOf(t, "--cdp-endpoint", addr)("https://one.example.invalid"); err == nil {
		t.Error("a listener that is no browser was taken for one")
	}
	if accepted() == 0 {
		t.Error("the explicit endpoint was not used")
	}
}

func TestTheBrowserUserDataDirIsReadForTheFile(t *testing.T) {
	dir := t.TempDir()
	_, port, accepted := countingListener(t)
	file := filepath.Join(dir, "DevToolsActivePort")
	if err := os.WriteFile(file, []byte(fmt.Sprintf("%d\n/devtools/browser/abc\n", port)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := openOf(t, "--browser-user-data-dir", dir)("https://one.example.invalid"); err == nil {
		t.Error("a listener that is no browser was taken for one")
	}
	if accepted() == 0 {
		t.Error("the port of the file was not used")
	}
	// a malformed file fails the call: it never falls back to the default endpoint
	if err := os.WriteFile(file, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := openOf(t, "--browser-user-data-dir", dir)("https://one.example.invalid"); err == nil {
		t.Error("a malformed file was accepted")
	}
}

func TestTheMinimumOTPValidityReachesTheOptions(t *testing.T) {
	for args, want := range map[string]int{"": 4, "9": 9, "20": 20} {
		var list []string
		if args != "" {
			list = []string{"--min-otp-validity", args}
		}
		o, code := parseArgs(list, io.Discard)
		if code != 0 || o.minOTPValidity != want {
			t.Errorf("%q: %d %d", args, code, o.minOTPValidity)
		}
	}
}

func TestABadMinimumOTPValidityStopsTheStartWithAMessage(t *testing.T) {
	audit := filepath.Join(t.TempDir(), "audit.jsonl")
	for _, bad := range []string{"3", "21", "5.5", "abc", ""} {
		out, errOut, code := runWith(t, "--audit-log", audit, "--min-otp-validity", bad)
		if code != 2 || out != "" || !strings.Contains(errOut, "whole number of seconds from 4 to 20") {
			t.Errorf("%q: %d %q %q", bad, code, out, errOut)
		}
	}
}

// login and logout are subcommands only as the first argument, with the one option --config.
func TestLoginAndLogoutAreOnlySubcommandsAsTheFirstArgument(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "absent.json")
	for _, args := range [][]string{{"--config", cfg, "login"}, {"login", "extra"}, {"logout", "--audit-log", "x"}, {"login", "--nope"}} {
		out, errOut, code := runWith(t, args...)
		if code != 2 || out != "" || !strings.Contains(errOut, "unexpected argument") {
			t.Errorf("%v: %d %q %q", args, code, out, errOut)
		}
	}
	if _, errOut, _ := runWith(t, "--config", cfg, "login"); !strings.Contains(errOut, "unexpected argument") {
		t.Errorf("%q", errOut)
	}
	if out, errOut, code := runWith(t, "login", "--help"); code != 0 || out != "" || !strings.Contains(errOut, "-config") {
		t.Errorf("%d %q %q", code, out, errOut)
	}
}

// With a configuration that cannot be read the subcommand stops with the configuration's own text and creates nothing.
func TestLoginStopsOnAnUnusableConfiguration(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "absent.json")
	for _, verb := range []string{"login", "logout"} {
		out, errOut, code := runWith(t, verb, "--config", cfg)
		if code != 1 || out != "" || !strings.Contains(errOut, "configuration unusable") {
			t.Errorf("%s: %d %q %q", verb, code, out, errOut)
		}
	}
}
