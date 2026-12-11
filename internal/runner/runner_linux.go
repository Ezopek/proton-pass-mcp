//go:build linux

package runner

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// fdDir lists this process's open descriptors.
const fdDir = "/proc/self/fd"

func statKey(st *syscall.Stat_t) [5]int64 {
	return [5]int64{int64(st.Dev), int64(st.Ino), st.Size, st.Mtim.Nano(), st.Ctim.Nano()} // #nosec G115 -- a change key: a wrapped value only makes two different files look alike when every other field also matches
}

// waitLeaderExit blocks until the process has exited, without reaping it: the group is killed before the reap.
// Any other failure of the wait counts as an exit.
func waitLeaderExit(pid int) {
	var info unix.Siginfo
	for {
		if err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil); err != syscall.EINTR {
			return
		}
	}
}
