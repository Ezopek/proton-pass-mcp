//go:build windows

package community_test

const syntheticSession = `C:\syn\d1`

// The variables the child's environment sets to the session directory, and the others it carries:
// the real profile directories are never named, and SystemRoot is the one inherited value.
var (
	sessionVariables = []string{"APPDATA", "LOCALAPPDATA"}
	otherVariables   = []string{"SystemRoot"}
)
