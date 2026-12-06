package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
