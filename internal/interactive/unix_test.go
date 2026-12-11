//go:build !windows

package interactive_test

import (
	"fmt"
	"os"
	"syscall"
	"testing"
)

const repairWord = "chmod 700"

func makeTooOpen(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
}

func describeDirectory(t *testing.T, dir string) string {
	t.Helper()
	st, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprint(st.Mode())
}

// The directory and its missing parents are 0700 whatever the umask is.
func checkCreated(t *testing.T, dir string) {
	t.Helper()
	for _, p := range []string{dir, dir + "/.."} {
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v %v", p, st, err)
		}
	}
}

// An umask that removes owner bits would leave a directory made with mode 0700 unusable: the modes are set explicitly.
func TestTheUmaskDoesNotChangeTheCreatedModes(t *testing.T) {
	r := newRig(t)
	old := syscall.Umask(0o277)
	r.run("login", "") // the fake backend may fail to write its log under this umask; only the directories matter
	syscall.Umask(old)
	checkCreated(t, r.dir)
}
