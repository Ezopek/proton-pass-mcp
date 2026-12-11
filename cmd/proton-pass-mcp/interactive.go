package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/Ezopek/proton-pass-mcp/internal/interactive"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
	"github.com/Ezopek/proton-pass-mcp/internal/runner"
)

// runInteractive is `proton-pass-mcp login` or `logout`: the only option is --config, with the
// server's default.
func runInteractive(verb string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("proton-pass-mcp "+verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	config := fs.String("config", defaultConfig, "operator configuration file")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		fmt.Fprintln(stderr, "unexpected argument")
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "unexpected argument")
		return 2
	}
	configPath, err := expand(*config)
	if err != nil {
		fmt.Fprintln(stderr, "configuration path:", err)
		return 2
	}
	return interactive.Run(verb, configPath, interactive.IO{Stdin: stdin, Stdout: stdout, Stderr: stderr},
		interactive.Deps{Pin: live.PlatformPin(), Preflight: runner.Preflight})
}
