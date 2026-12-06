//go:build windows

package community

import "os"

// platformEnvironment names the session directory as both application-data directories, so that the
// CLI keeps its session there and nothing in the user's real profile is read or written. SystemRoot
// is the one inherited value: Windows networking does not work without it.
func platformEnvironment(sessionDirectory string) map[string]string {
	return map[string]string{"APPDATA": sessionDirectory, "LOCALAPPDATA": sessionDirectory, "SystemRoot": os.Getenv("SystemRoot")}
}
