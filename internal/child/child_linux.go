//go:build linux

package child

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// fdDir lists this process's open descriptors.
const fdDir = "/proc/self/fd"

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
