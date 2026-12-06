//go:build windows

package audit

import (
	"errors"
	"os"
)

// openAppend refuses a symbolic link or other reparse point at the path. The file's access
// control list is a later stage's concern (Windows privacy of the state files).
func openAppend(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeType != 0 {
		return nil, errors.New("audit log")
	}
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- the operator names the audit log on the command line
}
