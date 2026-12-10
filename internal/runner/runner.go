package runner

import (
	"crypto/subtle"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// Limits and bounds of the boundary.
const (
	MaxStreamLimit    = 32 * 1024 * 1024
	MaxTimeoutCeiling = 3600 * time.Second
	DefaultMaxTimeout = 300 * time.Second
	DrainGrace        = time.Second // how long pipes may stay open after the leader has exited
	ReapBound         = time.Second // bound on the final wait after SIGKILL
	CallerGrace       = ReapBound + 500*time.Millisecond
	MaxActiveWorkers  = 16 // running plus abandoned workers, across every runner in this process
	MaxStdinBytes     = 1024 * 1024
	versionLimit      = 4096
)

// ConfigError is a configuration or refusal reason. It carries only a fixed code: no cause, no path, no output.
type ConfigError struct{ Code string }

func (e *ConfigError) Error() string { return e.Code }

func fail(code string) error { return &ConfigError{Code: code} }

// Profile is what the runner asks before it spawns: the admissible argv, stdin and environment of
// one backend CLI. The runner has no default profile.
type Profile interface {
	// ArgvAllowed is true only for the shapes the adapter can express; argv[0] must be the executable.
	ArgvAllowed(argv []string, executable string) bool
	// StdinFits is true when spec.Stdin is acceptable for spec.Argv.
	StdinFits(spec contract.ProcessSpec, executable string) bool
	// Environment is the complete child environment ("KEY=value"), built from the session directory and fixed constants.
	Environment(sessionDirectory string) []string
}

// Option configures New.
type Option func(*options)

type options struct{ maxTimeout time.Duration }

// WithMaxTimeout sets the most a call may ask for (default 300 s; at most one hour).
func WithMaxTimeout(d time.Duration) Option { return func(o *options) { o.maxTimeout = d } }

func isLimit(n int) bool { return n >= 0 && n <= MaxStreamLimit }

func isTimeout(d, maximum time.Duration) bool { return d > 0 && d <= maximum }

func refused() contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: contract.SpawnFailed, StdinWritten: true}
}

func timedOut() contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: contract.Timeout, StdinWritten: true}
}

func isPin(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Unwrap is nil: a ConfigError never carries a cause.
func (e *ConfigError) Unwrap() error { return nil }

// The codes of Preflight: which pre-start check refused.
const (
	CheckSessionDirectory = "session_directory_refused"
	CheckExecutable       = "executable_refused"
	CheckPinMismatch      = "executable_hash_mismatch"
)

// Preflight runs, without starting anything, the checks the runner makes before every start: the session
// directory (owner and DACL or mode, and on Windows the backend directory inside it), the executable
// file and its pinned hash. It returns "" when all pass, else the code of the first check that refused.
// It never changes a permission and never returns a path.
func Preflight(executable, sessionDirectory, sha256Pin string) string {
	if CheckPrivateDirectory(sessionDirectory) != nil {
		return CheckSessionDirectory
	}
	if CheckExecutableFile(executable) != nil {
		return CheckExecutable
	}
	sum, err := SHA256File(executable)
	if err != nil {
		return CheckExecutable
	}
	if !isPin(sha256Pin) || subtle.ConstantTimeCompare([]byte(sum), []byte(sha256Pin)) != 1 {
		return CheckPinMismatch
	}
	return ""
}
