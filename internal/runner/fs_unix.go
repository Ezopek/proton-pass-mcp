//go:build linux || darwin

package runner

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const hashChunkDefault = 1024 * 1024

// Replaceable by tests; production code never changes them.
var (
	geteuid   = os.Geteuid
	hashChunk = hashChunkDefault
	newHash   = func() hash.Hash { return sha256.New() }
)

func writableByOthers(mode uint32) bool {
	// A group equal to the caller's group is deliberately not private: nothing proves who else is a
	// member, and a member could replace the path between the hash check and the exec.
	return mode&0o022 != 0
}

// UnsafeAncestor returns the nearest ancestor directory of path that the ancestor rule refuses (writable by
// group or others, and not sticky), or "" when none does. Only the interactive commands use it, to tell the
// user which directory to repair; the checks themselves never return a path.
func UnsafeAncestor(path string) string {
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		var st syscall.Stat_t
		if syscall.Lstat(parent, &st) != nil {
			return ""
		}
		if st.Mode&syscall.S_IFMT == syscall.S_IFDIR && writableByOthers(uint32(st.Mode)) && st.Mode&syscall.S_ISVTX == 0 {
			return parent
		}
		if parent == filepath.Dir(parent) {
			return ""
		}
	}
}

// SessionDirectoryTooOpen reports whether path is a directory of the effective user whose mode is not 0700,
// which is what a chmod 700 repairs. Only the interactive commands use it, to decide whether to print that command.
func SessionDirectoryTooOpen(path string) bool {
	var st syscall.Stat_t
	if syscall.Lstat(path, &st) != nil {
		return false
	}
	return st.Mode&syscall.S_IFMT == syscall.S_IFDIR && int(st.Uid) == geteuid() && st.Mode&0o7777 != 0o700
}

func checkPathSyntax(path string) error {
	if path == "" || strings.ContainsRune(path, 0) || !strings.HasPrefix(path, "/") {
		return fail("path_unusable")
	}
	if filepath.Clean(path) != path {
		return fail("path_not_normalized")
	}
	if real, err := filepath.EvalSymlinks(path); err == nil {
		if real != path {
			return fail("path_not_real")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fail("path_unusable")
	}
	parent := path
	for {
		parent = filepath.Dir(parent)
		var st syscall.Stat_t
		if err := syscall.Lstat(parent, &st); err != nil {
			return fail("path_unusable")
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			return fail("path_unusable")
		}
		if writableByOthers(uint32(st.Mode)) && st.Mode&syscall.S_ISVTX == 0 {
			return fail("ancestor_writable")
		}
		if parent == "/" {
			return nil
		}
	}
}

// CheckPrivateDirectory checks the session directory: normalized, real, a directory (not a link)
// owned by the effective user, mode exactly 0700. It never changes the mode.
func CheckPrivateDirectory(path string) error {
	if err := checkPathSyntax(path); err != nil {
		return err
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		return fail("session_directory_unusable")
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR || int(st.Uid) != geteuid() {
		return fail("session_directory_unusable")
	}
	if st.Mode&0o7777 != 0o700 { // exactly rwx for the owner: no group or other bits, no setuid, setgid or sticky
		return fail("session_directory_mode")
	}
	return nil
}

// CheckExecutableFile checks a regular, non-link, owner-executable file owned by the effective user
// or root and not group- or other-writable, with safe ancestors.
func CheckExecutableFile(path string) error {
	_, err := checkExecutable(path)
	return err
}

func checkExecutable(path string) (*syscall.Stat_t, error) {
	if err := checkPathSyntax(path); err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		return nil, fail("executable_unusable")
	}
	if err := checkExecutableStat(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

func checkExecutableStat(st *syscall.Stat_t) error {
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || (int(st.Uid) != geteuid() && st.Uid != 0) {
		return fail("executable_unusable")
	}
	if writableByOthers(uint32(st.Mode)) || st.Mode&(syscall.S_ISUID|syscall.S_ISGID) != 0 || st.Mode&syscall.S_IXUSR == 0 {
		return fail("executable_mode") // group- or other-writable and setuid or setgid binaries are never run
	}
	return nil
}

// HashAndStat streams the SHA-256 of a file opened with O_NOFOLLOW and returns it with the fstat of
// the opened file. With a non-zero deadline the check happens between chunks and fails closed with
// the code "deadline".
func HashAndStat(path string, deadline time.Time) (string, *syscall.Stat_t, error) {
	if err := checkPathSyntax(path); err != nil {
		return "", nil, err
	}
	// O_NONBLOCK: a path swapped to a FIFO between the lstat and this open must not hang the caller.
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", nil, fail("executable_unreadable")
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return "", nil, fail("executable_unreadable")
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return "", nil, fail("executable_unusable")
	}
	digest := newHash()
	buf := make([]byte, hashChunk)
	for {
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return "", nil, fail("deadline")
		}
		n, err := syscall.Read(fd, buf)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return "", nil, fail("executable_unreadable")
		}
		if n == 0 {
			break
		}
		digest.Write(buf[:n])
	}
	return hex.EncodeToString(digest.Sum(nil)), &st, nil
}

// SHA256File is the hex SHA-256 of a file that is not reached through a symbolic link.
func SHA256File(path string) (string, error) {
	sum, _, err := HashAndStat(path, time.Time{})
	return sum, err
}
