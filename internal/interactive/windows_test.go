//go:build windows

package interactive_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

const repairWord = "icacls"

// makeTooOpen creates the directory and gives Everyone full access to it.
func makeTooOpen(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("icacls", dir, "/grant", "*S-1-1-0:(OI)(CI)F").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v %s", err, out)
	}
}

func describeDirectory(t *testing.T, dir string) string {
	t.Helper()
	out, err := exec.Command("icacls", dir).CombinedOutput()
	if err != nil {
		t.Fatalf("icacls: %v %s", err, out)
	}
	return string(out)
}

// checkCreated: the new directory has a protected DACL, so nothing is inherited from the profile.
func checkCreated(t *testing.T, dir string) {
	t.Helper()
	out := describeDirectory(t, dir)
	if strings.Contains(out, "(I)") {
		t.Errorf("inherited entries: %s", out)
	}
}
