//go:build linux

package runner

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// -- process state ------------------------------------------------------------------------------------
func pidState(pid int) string {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return ""
	}
	s := string(data)
	return strings.Fields(s[strings.LastIndex(s, ")")+1:])[0]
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

func waitReaped(pid int, within time.Duration) bool {
	end := time.Now().Add(within)
	for time.Now().Before(end) {
		if _, err := os.Stat("/proc/" + strconv.Itoa(pid)); err != nil {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, err := os.Stat("/proc/" + strconv.Itoa(pid))
	return err != nil
}

// bumpCtime makes the change time later by a nanosecond.
func bumpCtime(s *syscall.Stat_t) { s.Ctim.Nsec++ }
