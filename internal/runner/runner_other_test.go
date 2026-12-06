//go:build !linux

package runner

import "testing"

// Before the Windows boundary exists (G11) every operation says so.
func TestTheBoundaryIsUnsupportedOffLinux(t *testing.T) {
	if _, err := New("/x", "/y", "", nil); err == nil || err.Error() != "unsupported_platform" {
		t.Fatalf("%v", err)
	}
	if out := new(Runner).ProbeVersion(0); out.Termination != "spawn_failed" {
		t.Fatal(out.Termination)
	}
}
