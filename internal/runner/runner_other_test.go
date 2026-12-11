//go:build !linux && !darwin && !windows

package runner

import "testing"

// Where there is no boundary every operation says so.
func TestTheBoundaryIsUnsupportedOffLinux(t *testing.T) {
	if _, err := New("/x", "/y", "", nil); err == nil || err.Error() != "unsupported_platform" {
		t.Fatalf("%v", err)
	}
}
