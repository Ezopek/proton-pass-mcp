//go:build !windows

package config

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO (or any other non-regular file) is refused without blocking.
func TestH1AFifoIsRefusedWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skip("no FIFOs here:", err)
	}
	done := make(chan error, 1)
	go func() { _, err := Load(path); done <- err }()
	select {
	case err := <-done:
		if !isConfigError(err) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Load blocked on a FIFO")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	write(t, path, raw(t, cfg(nil)))
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
}
