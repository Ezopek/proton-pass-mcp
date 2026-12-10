package main

import (
	"io"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
	"github.com/Ezopek/proton-pass-mcp/internal/runner"
)

// backendBinding binds the real runner and the community adapter to the live port.
func backendBinding(stderr io.Writer) live.Binding {
	return live.Binding{
		NewRunner: func(executable, sessionDirectory, pin string) (contract.ProcessRunner, error) {
			return runner.New(executable, sessionDirectory, pin, community.RunnerProfile{})
		},
		Preflight:  runner.Preflight,
		NewAdapter: func(r contract.ProcessRunner) live.Adapter { return community.New(r) },
		Warn:       func(text string) { _, _ = io.WriteString(stderr, text+"\n") },
	}
}
