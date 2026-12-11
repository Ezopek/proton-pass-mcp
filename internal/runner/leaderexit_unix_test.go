//go:build linux || darwin

package runner

import (
	"os/exec"
	"testing"
	"time"
)

// The wait returns for a leader that exits at once and for one that exits later, and leaves it unreaped.
func TestWaitLeaderExitSeesTheExitWithoutReaping(t *testing.T) {
	for name, argv := range map[string][]string{"immediate": {"true"}, "later": {"sleep", "0.3"}} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(argv[0], argv[1:]...)
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { waitLeaderExit(cmd.Process.Pid); close(done) }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the wait did not return")
			}
			if err := cmd.Wait(); err != nil { // still ours to reap
				t.Fatal(err)
			}
		})
	}
}
