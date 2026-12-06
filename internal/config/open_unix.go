//go:build !windows

package config

import (
	"os"
	"syscall"
)

// openNonBlocking opens the file without ever blocking, so that a FIFO is judged (and refused)
// from its mode instead of hanging the call.
func openNonBlocking(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- the operator names the configuration file on the command line; reading or appending to it is the purpose
}
