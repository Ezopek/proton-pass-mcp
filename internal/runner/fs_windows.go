//go:build windows

package runner

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const hashChunkDefault = 1024 * 1024

// Replaceable by tests; production code never changes them.
var (
	hashChunk = hashChunkDefault
	newHash   = func() hash.Hash { return sha256.New() }
)

func isDriveLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// attributes are the file attributes of a path, without following a link.
func attributes(path string) (uint32, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.GetFileAttributes(p)
}

// currentUser is the SID of the process token's user.
func currentUser() (string, error) {
	t, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// describe reads the owner and the effective DACL of a file system object.
func describe(path string) (aclDescription, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return aclDescription{}, err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return aclDescription{}, errors.New("no owner")
	}
	d := aclDescription{Owner: owner.String()}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil { // no DACL, or a NULL one (everyone has every right)
		return d, nil
	}
	d.HasDACL = true
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return aclDescription{}, err
		}
		d.Entries = append(d.Entries, aclEntry{
			Type: ace.Header.AceType, Flags: ace.Header.AceFlags, Mask: uint32(ace.Mask),
			SID: (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String(),
		})
	}
	return d, nil
}

// aclAllows reads the object's access control list and asks the rule.
func aclAllows(role aclRole, path string) bool {
	user, err := currentUser()
	if err != nil {
		return false
	}
	d, err := describe(path)
	if err != nil {
		return false
	}
	return checkACL(role, user, d)
}

// checkPathSyntax admits only a clean, absolute path with a drive letter (no UNC, no device or
// stream syntax), without a link in it, and whose ancestors up to the drive root pass the ancestor rule.
// It does not look at the object itself.
func checkPathSyntax(path string) error {
	if path == "" || strings.ContainsRune(path, 0) || len(path) < 3 || !isDriveLetter(path[0]) || path[1] != ':' || path[2] != '\\' ||
		strings.ContainsRune(path[2:], ':') {
		return fail("path_unusable")
	}
	if filepath.Clean(path) != path {
		return fail("path_not_normalized")
	}
	if real, err := filepath.EvalSymlinks(path); err == nil {
		if !strings.EqualFold(real, path) {
			return fail("path_not_real")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fail("path_unusable")
	}
	for p := path; ; {
		parent := filepath.Dir(p)
		if parent == p {
			return nil
		}
		p = parent
		attr, err := attributes(p)
		if err != nil || attr&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return fail("path_unusable")
		}
		if attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fail("path_not_real")
		}
		if !aclAllows(roleAncestor, p) {
			return fail("ancestor_writable")
		}
	}
}

// UnsafeAncestor returns the nearest ancestor directory of path whose DACL the ancestor rule refuses, or ""
// when none does. Only the interactive commands use it, to tell the user which directory is the problem.
func UnsafeAncestor(path string) string {
	for p := path; ; {
		parent := filepath.Dir(p)
		if parent == p {
			return ""
		}
		p = parent
		if !aclAllows(roleAncestor, p) {
			return p
		}
	}
}

// SessionDirectoryTooOpen reports whether the DACL of the directory itself fails the session directory rule,
// which re-protecting that directory repairs. Only the interactive commands use it.
func SessionDirectoryTooOpen(path string) bool {
	attr, err := attributes(path)
	return err == nil && attr&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && !aclAllows(roleSessionDirectory, path)
}

// checkAncestor applies the ancestor rule to one directory (the tests check C:\ and C:\Users with it).
func checkAncestor(dir string) bool { return aclAllows(roleAncestor, dir) }

// CheckPrivateDirectory checks the session directory: a clean drive path, a real directory (not a
// link), and a DACL that gives no other principal than the user and the system principals any right to
// read or write its data. It never changes the DACL.
func CheckPrivateDirectory(path string) error {
	if err := checkPathSyntax(path); err != nil {
		return err
	}
	attr, err := attributes(path)
	if err != nil || attr&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fail("session_directory_unusable")
	}
	if !aclAllows(roleSessionDirectory, path) {
		return fail("session_directory_mode")
	}
	return checkBackendDirectory(filepath.Join(path, backendDirectoryName))
}

// backendDirectoryName is the directory the backend creates under its application-data directory:
// sessions, logs with their salt, and the update-check file live there.
const backendDirectoryName = "proton-cli"

// checkBackendDirectory applies the session directory rule to the whole backend directory, every
// directory and file in it, and refuses a link. A directory that does not exist yet passes.
func checkBackendDirectory(root string) error {
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	err := filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		attr, err := attributes(p)
		if err != nil || attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || !aclAllows(roleSessionDirectory, p) {
			return errors.New("refused")
		}
		return nil
	})
	if err != nil {
		return fail("session_directory_mode")
	}
	return nil
}

// CheckExecutableFile checks a regular, non-link file whose name ends in .exe, with a DACL that lets no
// other principal than the system principals write, delete or re-protect it, and with safe ancestors.
func CheckExecutableFile(path string) error {
	if err := checkPathSyntax(path); err != nil {
		return err
	}
	if !strings.HasSuffix(strings.ToLower(path), ".exe") {
		return fail("executable_unusable")
	}
	attr, err := attributes(path)
	if err != nil || attr&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return fail("executable_unusable")
	}
	if !aclAllows(roleBackendFile, path) {
		return fail("executable_mode")
	}
	return nil
}

// hashFile streams the SHA-256 of a regular file. With a non-zero deadline the check happens between
// chunks and fails closed with the code "deadline".
func hashFile(path string, deadline time.Time) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fail("executable_unreadable")
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return "", fail("executable_unusable")
	}
	digest := newHash()
	buf := make([]byte, hashChunk)
	for {
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return "", fail("deadline")
		}
		n, err := f.Read(buf)
		digest.Write(buf[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fail("executable_unreadable")
		}
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

// SHA256File is the hex SHA-256 of a file.
func SHA256File(path string) (string, error) {
	if err := checkPathSyntax(path); err != nil {
		return "", err
	}
	return hashFile(path, time.Time{})
}
