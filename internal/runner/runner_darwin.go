//go:build darwin

package runner

import "syscall"

// fdDir lists this process's open descriptors.
const fdDir = "/dev/fd"

func statKey(st *syscall.Stat_t) [5]int64 {
	return [5]int64{int64(st.Dev), int64(st.Ino), st.Size, st.Mtimespec.Nano(), st.Ctimespec.Nano()} // #nosec G115 -- a change key: a wrapped value only makes two different files look alike when every other field also matches
}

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
