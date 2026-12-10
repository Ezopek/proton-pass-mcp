//go:build windows

package core_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func icacls(t *testing.T, path string, args ...string) {
	t.Helper()
	if out, err := exec.Command("icacls", append([]string{path}, args...)...).CombinedOutput(); err != nil {
		t.Fatalf("icacls %v: %v\n%s", args, err, out)
	}
}

// refusedSessionFixture is the real failure: a parent folder carries a non-inherited grant for another principal (BUILTIN\Users,
// read), the session directory made in it inherits that grant, and so the runner refuses it. fix removes the inheritance and
// leaves the user, SYSTEM and Administrators only. The backend file is this test binary.
func refusedSessionFixture(t *testing.T) (exe, dir string, fix func()) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(base, "profile")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	icacls(t, parent, "/grant", "*S-1-5-32-545:(OI)(CI)(RX)")
	dir = filepath.Join(parent, "session")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if exe, err = filepath.EvalSymlinks(self); err != nil {
		t.Fatal(err)
	}
	tok, err := windows.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return exe, dir, func() {
		icacls(t, dir, "/inheritance:r", "/grant:r", "*"+u.User.Sid.String()+":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
	}
}
