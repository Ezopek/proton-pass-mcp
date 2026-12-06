package main

import (
	"io"
	"sort"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
	"github.com/Ezopek/proton-pass-mcp/internal/runner"
)

// communityProfile is the community backend's profile as the runner reads it: the same three
// questions, with the environment as KEY=VALUE entries.
type communityProfile struct{ community.Profile }

func (p communityProfile) Environment(sessionDirectory string) []string {
	env := p.Profile.Environment(sessionDirectory)
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

// backendBinding binds the real runner and the community adapter to the live port.
func backendBinding(stderr io.Writer) live.Binding {
	return live.Binding{
		NewRunner: func(executable, sessionDirectory, pin string) (contract.ProcessRunner, error) {
			return runner.New(executable, sessionDirectory, pin, communityProfile{})
		},
		NewAdapter: func(r contract.ProcessRunner) live.Adapter { return community.New(r) },
		Warn:       func(text string) { io.WriteString(stderr, text+"\n") },
	}
}
