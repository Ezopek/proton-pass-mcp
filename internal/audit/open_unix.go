//go:build !windows

package audit

import (
	"os"
	"syscall"
)

func openAppend(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0o600) // #nosec G304 -- the operator names the audit log on the command line; reading or appending to it is the purpose
}
