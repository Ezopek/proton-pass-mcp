//go:build !windows

package community

// platformEnvironment names the session directory as the home and the configuration directory.
func platformEnvironment(sessionDirectory string) map[string]string {
	return map[string]string{"HOME": sessionDirectory, "XDG_CONFIG_HOME": sessionDirectory}
}
