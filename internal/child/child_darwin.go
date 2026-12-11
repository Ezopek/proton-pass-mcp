//go:build darwin

package child

import "syscall"

// fdDir lists this process's open descriptors.
const fdDir = "/dev/fd"

// waitLeaderExit blocks until the process has exited, without reaping it: the group is killed before the reap.
// A kqueue watches the exit (no polling, no wait4). Any failure of the wait counts as an exit.
func waitLeaderExit(pid int) {
	syscall.ForkLock.RLock() // a process started concurrently must not inherit the kqueue
	kq, err := syscall.Kqueue()
	if err == nil {
		syscall.CloseOnExec(kq)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return
	}
	defer syscall.Close(kq)
	watch := []syscall.Kevent_t{{
		Ident: uint64(pid), Filter: syscall.EVFILT_PROC, Flags: syscall.EV_ADD | syscall.EV_ONESHOT, Fflags: syscall.NOTE_EXIT, // #nosec G115 -- a process id is positive
	}}
	for {
		_, err = syscall.Kevent(kq, watch, nil, nil)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil { // ESRCH: the leader, our unreaped child, has already exited
		return
	}
	var got [1]syscall.Kevent_t
	for {
		if _, err := syscall.Kevent(kq, nil, got[:], nil); err != syscall.EINTR {
			return
		}
	}
}
