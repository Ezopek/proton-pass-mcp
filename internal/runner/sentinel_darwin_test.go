//go:build darwin

package runner

import "syscall"

// inheritedFDs lists the descriptors above 2 that the sentinel holds, with what each points to.
// Only files and devices count: the Go runtime's own kqueue and wake-up pipe are not inherited ones,
// and there is no /proc to tell them apart by, so a pipe inherited by mistake is not seen here.
func inheritedFDs() (fds []int, links []string) {
	for fd := 3; fd < 64; fd++ {
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil {
			continue
		}
		switch st.Mode & syscall.S_IFMT {
		case syscall.S_IFREG:
			fds, links = append(fds, fd), append(links, "file")
		case syscall.S_IFCHR:
			fds, links = append(fds, fd), append(links, "device")
		}
	}
	return fds, links
}
