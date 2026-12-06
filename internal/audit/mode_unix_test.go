//go:build !windows

package audit

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestTheLogIsPrivate(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	path := filepath.Join(t.TempDir(), "state", "audit.jsonl")
	if err := Append(path, rec("status")); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v %v", p, info.Mode().Perm(), err)
		}
	}
}
