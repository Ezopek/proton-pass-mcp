//go:build !windows

package interactive

import "testing"

func TestRepairTextPrintsTheChmodCommandOnDarwin(t *testing.T) {
	want := "session_directory_refused; fix it with: chmod 700 '/tmp/s'"
	if got := repairText("darwin", "session_directory_refused", "/tmp/s"); got != want {
		t.Fatalf("%q", got)
	}
	if got := repairText("plan9", "session_directory_refused", "/tmp/s"); got != "unsupported_platform" {
		t.Fatalf("%q", got)
	}
}
