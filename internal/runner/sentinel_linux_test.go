//go:build linux

package runner

import (
	"fmt"
	"os"
	"strings"
	"syscall"
)

// inheritedFDs lists the descriptors above 2 that the sentinel holds, with what each points to.
func inheritedFDs() (fds []int, links []string) {
	for fd := 3; fd < 64; fd++ {
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil {
			continue
		}
		// the Go runtime's own epoll and event descriptors, and the cgroup file it reads for GOMAXPROCS, are not inherited ones
		if link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd)); err == nil && !strings.HasPrefix(link, "anon_inode:") && !strings.HasPrefix(link, "/sys/fs/cgroup/") {
			fds = append(fds, fd)
			links = append(links, link)
		}
	}
	return fds, links
}
