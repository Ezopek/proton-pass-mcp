//go:build !windows

package interactive

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRepairTextPrintsTheChmodCommandOnDarwin(t *testing.T) {
	_, child := tree(t, 0o755, 0o755)
	want := "session_directory_refused; fix it with: chmod 700 '" + child + "'"
	if got := repairText("darwin", "session_directory_refused", "/tmp/exe", child); got != want {
		t.Fatalf("%q", got)
	}
	if got := repairText("plan9", "session_directory_refused", "/tmp/exe", child); got != "unsupported_platform" {
		t.Fatalf("%q", got)
	}
}

// tree makes root (0755) / parent / name, where parent has the given mode.
func tree(t *testing.T, parentMode, childMode os.FileMode) (parent, child string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	parent = filepath.Join(root, "p")
	child = filepath.Join(parent, "c")
	for _, d := range []struct {
		p string
		m os.FileMode
	}{{parent, parentMode}, {child, childMode}} {
		if err := os.Mkdir(d.p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d.p, d.m); err != nil {
			t.Fatal(err)
		}
	}
	return parent, child
}

func TestRepairTextNamesTheGroupWritableParentOfThePrivateSessionDirectory(t *testing.T) {
	parent, child := tree(t, 0o775, 0o700)
	got := repairText("linux", "session_directory_refused", "/nonexistent/exe", child)
	if !strings.Contains(got, "chmod go-w '"+parent+"'") || strings.Contains(got, "chmod 700") {
		t.Fatalf("%q", got)
	}
}

func TestRepairTextNamesTheGroupWritableParentOfTheBackendFile(t *testing.T) {
	parent, child := tree(t, 0o775, 0o700)
	exe := filepath.Join(child, "proton")
	got := repairText("linux", "executable_refused", exe, "/nonexistent/s")
	if !strings.HasPrefix(got, "executable_refused: ") || !strings.Contains(got, "chmod go-w '"+parent+"'") {
		t.Fatalf("%q", got)
	}
}

func TestRepairTextNamesTheSessionDirectoryItselfWhenItIsTooOpen(t *testing.T) {
	_, child := tree(t, 0o755, 0o755)
	want := "session_directory_refused; fix it with: chmod 700 '" + child + "'"
	if got := repairText("linux", "session_directory_refused", "/nonexistent/exe", child); got != want {
		t.Fatalf("%q", got)
	}
}

func TestRepairTextHasNoCommandForABackendFileWithSafeAncestors(t *testing.T) {
	_, child := tree(t, 0o755, 0o755)
	if got := repairText("linux", "executable_refused", filepath.Join(child, "proton"), "/x"); got != "executable_refused" {
		t.Fatalf("%q", got)
	}
}

func TestRepairTextHasNoCommandWhenTheSessionDirectoryItselfPasses(t *testing.T) {
	_, child := tree(t, 0o755, 0o700)
	if got := repairText("linux", "session_directory_refused", "/x", child); got != "session_directory_refused" {
		t.Fatalf("%q", got)
	}
}
