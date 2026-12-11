//go:build !linux && !darwin && !windows

package runner

import (
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// Runner is not available on this platform (the boundary exists for Linux, macOS and Windows): every operation
// answers unsupported_platform or is refused.
type Runner struct{}

// New always fails with unsupported_platform.
func New(executable, sessionDirectory, sha256Pin string, profile Profile, opts ...Option) (*Runner, error) {
	return nil, fail("unsupported_platform")
}

func (*Runner) String() string { return "Runner()" }

// Run refuses every call.
func (*Runner) Run(contract.ProcessSpec) contract.ProcessOutcome { return refused() }

// ProbeVersion refuses every call.
func (*Runner) ProbeVersion(time.Duration) contract.ProcessOutcome { return refused() }

// CheckPrivateDirectory always fails with unsupported_platform.
func CheckPrivateDirectory(string) error { return fail("unsupported_platform") }

// CheckExecutableFile always fails with unsupported_platform.
func CheckExecutableFile(string) error { return fail("unsupported_platform") }

// SHA256File always fails with unsupported_platform.
func SHA256File(string) (string, error) { return "", fail("unsupported_platform") }
