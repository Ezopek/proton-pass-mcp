// Package interactive signs the bundled backend in and out of the server's own session directory:
// `proton-pass-mcp login` and `proton-pass-mcp logout`. It is a command-line path only. No MCP
// server or tool package imports it (a test checks that), and it takes no secret: the backend
// prompts on the caller's terminal and its output is passed through untouched.
package interactive

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sort"
	"syscall"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/config"
	"github.com/Ezopek/proton-pass-mcp/internal/runner"
)

// Verbs of the subcommands.
const (
	Login  = "login"
	Logout = "logout"
)

// IO is the caller's three streams. Stdin, Stdout and Stderr of the backend are these, with no copy
// when they are files.
type IO struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
}

// Deps is what the program supplies: the pin of the backend for this platform and the runner's
// pre-start checks.
type Deps struct {
	Pin       string
	Preflight func(executable, sessionDirectory, pin string) string
	// Interrupts delivers the caller's SIGINT while the backend runs; nil means the process's own.
	Interrupts <-chan os.Signal
}

// Run signs the backend in or out for the session named by the configuration file at configPath
// and returns the exit code of the program.
func Run(verb, configPath string, streams IO, d Deps) int {
	say := func(format string, a ...any) { fmt.Fprintf(streams.Stderr, format+"\n", a...) }
	snap, err := config.Load(configPath)
	if err != nil {
		say("%v", err)
		return 1
	}
	dir, exe := snap.Session.Directory, snap.Session.Executable
	say("session directory: %s", dir)
	_, statErr := os.Lstat(dir)
	missing := errors.Is(statErr, os.ErrNotExist)
	if missing && verb == Logout {
		say("nothing to sign out")
		return 0
	}
	if missing {
		if err := createSessionDirectory(dir); err != nil {
			say("cannot create the session directory: %v", err)
			return 1
		}
	}
	if code := d.Preflight(exe, dir, d.Pin); code != "" {
		say("refused: %s", repairText(runtime.GOOS, code, exe, dir))
		return 1
	}
	env := Environment(dir, os.Getenv)
	if verb == Logout {
		return runBackend(exe, []string{"account", "logout"}, env, streams, d)
	}
	if code := runBackend(exe, []string{"account", "login"}, env, streams, d); code != 0 {
		return code
	}
	if code := runBackend(exe, []string{"pass", "vaults", "list", "--output=json"}, env, streams, d); code != 0 {
		say("signed in, but listing the vaults failed")
		return code
	}
	return 0
}

// The variables that let the backend reach a desktop keyring on Linux.
var displayVariables = []string{"DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"}

// Environment is the server's environment for the backend, except that PROTON_NO_INPUT is absent
// (the backend may prompt), and that on Linux the display variables are copied from the caller, each only when set.
func Environment(sessionDirectory string, getenv func(string) string) []string {
	env := community.Profile{}.Environment(sessionDirectory)
	delete(env, "PROTON_NO_INPUT")
	if runtime.GOOS == "linux" {
		for _, k := range displayVariables {
			if v := getenv(k); v != "" {
				env[k] = v
			}
		}
	}
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

// repairText is the refusal code with what fixes it, which the program never runs. The text names the
// directory that failed the check: a refused ancestor, else the session directory itself.
func repairText(goos, code, exe, dir string) string {
	switch {
	case code != runner.CheckSessionDirectory && code != runner.CheckExecutable:
		return code
	case goos != "linux" && goos != "windows" && goos != "darwin":
		return "unsupported_platform"
	}
	path := dir
	if code == runner.CheckExecutable {
		path = exe
	}
	if a := runner.UnsafeAncestor(path); a != "" {
		if cmd := ancestorCommand(a); cmd != "" {
			return code + ": the parent directory " + a + " can be written by others; fix it with: " + cmd
		}
		return code + ": the parent directory " + a + " can be written by others; remove that access"
	}
	if code == runner.CheckSessionDirectory && runner.SessionDirectoryTooOpen(dir) {
		return code + "; fix it with: " + repairCommand(dir)
	}
	return code
}

// runBackend runs the backend with the caller's streams, no timeout and no buffering, and returns its exit code.
func runBackend(exe string, args, env []string, streams IO, d Deps) int {
	cmd := exec.Command(exe, args...) // #nosec G204 -- the executable is the configured, hash-pinned backend that Preflight just checked; the arguments are fixed
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, streams.Stdin, streams.Stdout, streams.Stderr
	sigs := d.Interrupts
	if sigs == nil {
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt)
		defer signal.Stop(c)
		sigs = c
	}
	restore := saveConsoleMode(streams.Stdin)
	defer restore()
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(streams.Stderr, "cannot start the backend: %v\n", err)
		return 1
	}
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-sigs:
				fmt.Fprintln(streams.Stderr, "interrupted; the backend decides when to stop, a second press is sometimes needed")
			case <-done:
				return
			}
		}
	}()
	err := cmd.Wait()
	close(done)
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		if c := ee.ExitCode(); c > 0 {
			return c
		}
	}
	return 1
}
