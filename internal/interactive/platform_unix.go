//go:build !windows

package interactive

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// createSessionDirectory creates the directory and every missing parent with mode 0700, set
// explicitly after the creation so that the umask cannot change it. An existing directory is never touched.
func createSessionDirectory(dir string) error {
	var missing []string
	for p := dir; ; p = filepath.Dir(p) {
		if _, err := os.Lstat(p); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		missing = append(missing, p)
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if err := os.Mkdir(missing[i], 0o700); err != nil {
			return err
		}
		if err := os.Chmod(missing[i], 0o700); err != nil { // #nosec G302 -- 0700 is the private mode of a directory, which needs the execute bit
			return err
		}
	}
	return nil
}

// repairCommand is the command that makes an existing directory private.
func repairCommand(dir string) string {
	return "chmod 700 '" + strings.ReplaceAll(dir, "'", `'\''`) + "'"
}

// ancestorCommand is the command that removes the group and other write bits of a parent directory.
func ancestorCommand(dir string) string {
	return "chmod go-w '" + strings.ReplaceAll(dir, "'", `'\''`) + "'"
}

// saveConsoleMode does nothing here: only Windows needs the console input mode put back.
func saveConsoleMode(io.Reader) func() { return func() {} }
