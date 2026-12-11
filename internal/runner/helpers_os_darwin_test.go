//go:build darwin

package runner

import (
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// pidState is the first letter of the state ps shows ("Z" for a zombie), "" when there is no such process.
func pidState(pid int) string {
	out, err := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output() // #nosec G204 -- a test helper: the pid is a number
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(out))
	if s == "" {
		return ""
	}
	return s[:1]
}

func isDead(pid int, within time.Duration) bool {
	end := time.Now().Add(within)
	for time.Now().Before(end) {
		if s := pidState(pid); s == "" || s == "Z" {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	s := pidState(pid)
	return s == "" || s == "Z"
}

// waitReaped waits until the process is gone: kill(pid, 0) still succeeds on an unreaped zombie.
func waitReaped(pid int, within time.Duration) bool {
	end := time.Now().Add(within)
	for time.Now().Before(end) {
		if syscall.Kill(pid, 0) == syscall.ESRCH {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return syscall.Kill(pid, 0) == syscall.ESRCH
}

// bumpCtime makes the change time later by a nanosecond.
func bumpCtime(s *syscall.Stat_t) { s.Ctimespec.Nsec++ }
