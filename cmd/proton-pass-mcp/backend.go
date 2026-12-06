package main

import (
	"errors"
	"io"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
)

// backendBinding names the real runner and adapter constructors. Until the runner and the adapter
// of the backend boundary are bound here, no backend process can be started: the factories refuse,
// which the port reports as spawn_failed.
func backendBinding(stderr io.Writer) live.Binding {
	return live.Binding{
		NewRunner: func(string, string, string) (contract.ProcessRunner, error) {
			return nil, errors.New("runner not bound")
		},
		NewAdapter: func(contract.ProcessRunner) live.Adapter { return nil },
		Warn:       func(text string) { io.WriteString(stderr, text+"\n") },
	}
}
