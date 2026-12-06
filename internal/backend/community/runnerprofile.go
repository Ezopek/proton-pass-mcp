package community

import "sort"

// RunnerProfile is the community profile as the runner reads it: the same three questions, with the
// environment as sorted KEY=VALUE entries.
type RunnerProfile struct{ Profile }

// Environment returns the child environment as KEY=VALUE entries.
func (p RunnerProfile) Environment(sessionDirectory string) []string {
	env := p.Profile.Environment(sessionDirectory)
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}
