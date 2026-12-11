//go:build linux || darwin

package core_test

import (
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/core"
)

// The rig itself: the production path, the real adapter over the fake CLI.
func TestRigDiscoversTheActiveItemsOfAVaultAndReadsOneValue(t *testing.T) {
	r := newRig(t)
	got := r.discover(nil)
	wantTriple(t, got, core.Found)
	if n := len(got["matches"].([]map[string]any)); n != 2 {
		t.Fatalf("matches: %v", got)
	}
	r.writeConfig(twoVaults(true, true, []string{"login.password"}, nil))
	read := r.read(nil)
	wantTriple(t, read, core.OK)
	if read["value"] != sentinelPassword {
		t.Fatalf("%v", read)
	}
}
