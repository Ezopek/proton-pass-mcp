// Package child is the process boundary of run_with_secret: it starts the model's command and
// feeds its output to the masking sinks. Port of the Python server's child.py.
//
// The argv is started without a shell, in a session of its own (so a process group of its own),
// with all three standard streams piped or closed: the server's own stdin and stdout are the MCP
// transport and the child never sees them. The secret reaches it only on its stdin (the exact
// bytes, written beside the reads, then end of input) or in the one environment variable the
// caller names; the rest of the environment is inherited. The command is started at most once and
// never retried. There is no temporary file, no allowlist and no shell.
//
// On Windows the command is created suspended, put into a Job Object and then resumed, and the whole job is terminated on every way out.
//
// On Linux and macOS the whole group is killed with SIGKILL, before the leader is reaped (so the group id cannot have
// been reused), on every way out: on timeout, and also when the command has exited (a leftover
// background process would keep the value). Output is read to the end whatever the limits of the
// sinks are (a child that is not drained would block and end as a false timeout). After the leader
// has exited the pipes get DrainGrace more to reach end of file (a grandchild may hold them open).
// Nothing here carries output, the argument vector or an error text in an error, a log or a result.
package child

import "time"

// The termination words of a Result.
const (
	Exited      = "exited"
	Timeout     = "timeout"
	SpawnFailed = "spawn_failed"
)

const (
	// DrainGrace is how long the pipes may stay open after the leader has exited.
	DrainGrace = time.Second
	// ReapBound is the final wait after SIGKILL.
	ReapBound = 5 * time.Second
)

// Sink takes the raw chunks of one output stream as they come off the pipe.
type Sink interface {
	Feed(chunk []byte)
}

// Spec is one command to run.
type Spec struct {
	Argv []string
	// Stdin is sent as the child's standard input, then end of input. nil: the child's stdin is
	// /dev/null; non-nil and empty: end of input at once.
	Stdin []byte
	// EnvName, when not empty, is the one variable added to the inherited environment (it
	// replaces an inherited variable of the same name) with the value EnvValue.
	EnvName, EnvValue string
	// Dir is the working directory; empty is the server's own.
	Dir     string
	Timeout time.Duration
	// Out and Err take standard output and standard error.
	Out, Err Sink
}

// Result is what the boundary reports: Termination is Exited (ExitCode is set; a negative code is a
// signal), Timeout (the process existed and was not seen to finish) or SpawnFailed (nothing started).
type Result struct {
	Termination string
	ExitCode    *int
}

// Func is the process boundary as the tool takes it. Run is the production one; tests pass fakes.
type Func func(Spec) Result
