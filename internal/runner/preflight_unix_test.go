//go:build linux || darwin

package runner

import (
	"os"
	"strings"
	"testing"
)

func TestPreflightNamesTheCheckThatRefuses(t *testing.T) {
	ws := newWorkspace(t)
	if got := Preflight(ws.exe, ws.session, ws.sha); got != "" {
		t.Fatalf("a good setup was refused: %q", got)
	}
	if got := Preflight(ws.exe, ws.session, strings.Repeat("0", 64)); got != CheckPinMismatch {
		t.Fatalf("hash: %q", got)
	}
	if err := os.Chmod(ws.exe, 0o777); err != nil {
		t.Fatal(err)
	}
	if got := Preflight(ws.exe, ws.session, ws.sha); got != CheckExecutable {
		t.Fatalf("executable: %q", got)
	}
	if err := os.Chmod(ws.exe, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ws.session, 0o750); err != nil {
		t.Fatal(err)
	}
	if got := Preflight(ws.exe, ws.session, ws.sha); got != CheckSessionDirectory {
		t.Fatalf("session directory: %q", got)
	}
}
