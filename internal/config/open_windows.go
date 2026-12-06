//go:build windows

package config

import "os"

func openNonBlocking(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY, 0) // #nosec G304 -- the operator names the configuration file on the command line
}
