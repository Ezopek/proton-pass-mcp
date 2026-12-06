//go:build !windows

package community_test

const syntheticSession = "/syn/d1"

// The variables the child's environment sets to the session directory, and the others it carries.
var (
	sessionVariables = []string{"HOME", "XDG_CONFIG_HOME"}
	otherVariables   []string
)
