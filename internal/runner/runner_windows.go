//go:build windows

package runner

import (
	"crypto/subtle"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// workerSlots is the process-wide admission pool: a call that finds it full is refused. Tests replace it.
var workerSlots = make(chan struct{}, MaxActiveWorkers)

// Runner runs one pinned executable for the adapter. It holds no per-call state and is safe for concurrent calls.
type Runner struct {
	executable string
	session    string
	pin        string
	maxTimeout time.Duration
	profile    Profile
}

// New checks everything it can before any spawn and returns a runner for one executable and one session directory.
func New(executable, sessionDirectory, sha256Pin string, profile Profile, opts ...Option) (*Runner, error) {
	o := options{maxTimeout: DefaultMaxTimeout}
	for _, opt := range opts {
		opt(&o)
	}
	if profile == nil {
		return nil, fail("profile_invalid")
	}
	if err := CheckExecutableFile(executable); err != nil {
		return nil, err
	}
	if err := CheckPrivateDirectory(sessionDirectory); err != nil {
		return nil, err
	}
	if !isPin(sha256Pin) {
		return nil, fail("pin_invalid")
	}
	if !isTimeout(o.maxTimeout, MaxTimeoutCeiling) {
		return nil, fail("max_timeout_invalid")
	}
	return &Runner{executable: executable, session: sessionDirectory, pin: sha256Pin, maxTimeout: o.maxTimeout, profile: profile}, nil
}

// String is constant: it never shows a path.
func (*Runner) String() string { return "Runner()" }

// GoString is constant too, so that %#v never shows a path.
func (*Runner) GoString() string { return "Runner()" }

// Run runs one admissible spec. Anything that is not admissible is refused as SpawnFailed and nothing runs.
func (r *Runner) Run(spec contract.ProcessSpec) (out contract.ProcessOutcome) {
	defer func() {
		if recover() != nil {
			out = refused()
		}
	}()
	if spec.SessionDirectory != r.session || !r.profile.ArgvAllowed(spec.Argv, r.executable) ||
		!isLimit(spec.StdoutLimit) || !isLimit(spec.StderrLimit) || !isTimeout(spec.Timeout, r.maxTimeout) ||
		len(spec.Stdin) > MaxStdinBytes || !r.profile.StdinFits(spec, r.executable) {
		return refused()
	}
	return r.bounded(spec.Argv, spec.StdoutLimit, spec.StderrLimit, spec.Timeout, spec.Stdin)
}

// ProbeVersion runs (executable, "--version") with 4 KiB output limits. It is never reachable through Run.
func (r *Runner) ProbeVersion(timeout time.Duration) (out contract.ProcessOutcome) {
	defer func() {
		if recover() != nil {
			out = refused()
		}
	}()
	if !isTimeout(timeout, r.maxTimeout) {
		return refused()
	}
	return r.bounded([]string{r.executable, "--version"}, versionLimit, versionLimit, timeout, nil)
}

func (r *Runner) bounded(argv []string, outLimit, errLimit int, timeout time.Duration, stdin []byte) contract.ProcessOutcome {
	deadline := time.Now().Add(timeout)
	select { // running work fills the capacity: fail closed
	case workerSlots <- struct{}{}:
		defer func() { <-workerSlots }()
	default:
		return refused()
	}
	if err := CheckPrivateDirectory(r.session); err != nil {
		return refused()
	}
	if err := CheckExecutableFile(r.executable); err != nil {
		return refused()
	}
	digest, err := hashFile(r.executable, deadline)
	if err != nil {
		if ce, ok := err.(*ConfigError); ok && ce.Code == "deadline" {
			return timedOut() // verification used the budget: nothing started
		}
		return refused()
	}
	if subtle.ConstantTimeCompare([]byte(digest), []byte(r.pin)) != 1 {
		return refused()
	}
	return r.supervise(argv, outLimit, errLimit, deadline, stdin)
}

// supervise starts the process, puts it into a Job Object at once, watches it until it exits, the
// deadline passes or an output limit is crossed, and always kills the whole job before it returns.
// The job is assigned right after the start, which is enough for a backend that starts no
// processes of its own before its first output; a command a model chooses needs the job first (G13).
func (r *Runner) supervise(argv []string, outLimit, errLimit int, deadline time.Time, stdin []byte) contract.ProcessOutcome {
	env := r.profile.Environment(r.session)
	var closers []*os.File
	closeAll := func() {
		for _, f := range closers {
			_ = f.Close()
		}
	}
	pipe := func() (*os.File, *os.File, bool) {
		rd, wr, err := os.Pipe()
		if err != nil {
			return nil, nil, false
		}
		closers = append(closers, rd, wr)
		return rd, wr, true
	}
	outR, outW, ok1 := pipe()
	errR, errW, ok2 := pipe()
	if !ok1 || !ok2 {
		closeAll()
		return refused()
	}
	var stdinR, stdinW *os.File
	if len(stdin) > 0 {
		var ok bool
		if stdinR, stdinW, ok = pipe(); !ok {
			closeAll()
			return refused()
		}
	} else {
		devnull, err := os.Open(os.DevNull)
		if err != nil {
			closeAll()
			return refused()
		}
		closers = append(closers, devnull)
		stdinR = devnull
	}
	j, err := newJob()
	if err != nil {
		closeAll()
		return refused()
	}
	proc, err := os.StartProcess(argv[0], argv, &os.ProcAttr{
		Dir: r.session, Env: env, Files: []*os.File{stdinR, outW, errW},
		Sys: &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW, HideWindow: true},
	})
	// The child's ends are closed in the parent whatever happened.
	_ = stdinR.Close()
	_ = outW.Close()
	_ = errW.Close()
	if err != nil { // the start itself failed: nothing was started
		j.kill()
		closeAll()
		return refused()
	}

	var (
		verdict  string
		stdout   = &capture{limit: outLimit}
		stderr   = &capture{limit: errLimit}
		events   = make(chan eventKind, 8)
		exitCh   = make(chan *os.ProcessState, 1)
		wg       sync.WaitGroup
		feedDone atomic.Bool
		state    *os.ProcessState
	)
	go func() {
		ps, _ := proc.Wait()
		exitCh <- ps
		events <- evExit
	}()
	if err := j.assign(proc.Pid); err != nil { // not contained: stop it at once, as a call that was lost
		_ = proc.Kill()
		verdict = "timeout"
	}
	if verdict == "" {
		for _, rd := range []struct {
			f   *os.File
			cap *capture
			eof eventKind
		}{{outR, stdout, evOutEOF}, {errR, stderr, evErrEOF}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				readStream(rd.f, rd.cap, rd.eof, events)
			}()
		}
		if stdinW != nil { // a create's template: written in chunks beside the reads, so neither side can deadlock
			wg.Add(1)
			go func() {
				defer wg.Done()
				data := stdin
				for len(data) > 0 {
					n := min(len(data), chunk)
					w, err := stdinW.Write(data[:n])
					data = data[w:]
					if err != nil { // the child closed its end, possibly after a partial write
						_ = stdinW.Close()
						return
					}
				}
				feedDone.Store(true) // the pipe accepted every byte, not that the child consumed them
				_ = stdinW.Close()
			}()
		}
		openPipes, exited := 2, false
		var exitTime time.Time
		for verdict == "" && (openPipes > 0 || !exited) {
			end := deadline
			if exited {
				if e := exitTime.Add(DrainGrace); e.Before(end) {
					end = e
				}
			}
			wait := time.Until(end)
			if wait <= 0 {
				verdict = "timeout"
				break
			}
			timer := time.NewTimer(wait)
			select {
			case ev := <-events:
				timer.Stop()
				switch ev {
				case evExit:
					exited, exitTime = true, time.Now()
				case evLimit:
					verdict = "limit"
				default:
					openPipes--
				}
			case <-timer.C:
				verdict = "timeout"
			}
		}
	}
	// Always: kill the whole job, then wait (bounded) for the leader and the readers.
	j.kill()
	select {
	case state = <-exitCh:
	case <-time.After(reapWait):
		_ = proc.Kill()
	}
	closeAll()
	drained := make(chan struct{})
	go func() { wg.Wait(); close(drained) }()
	select {
	case <-drained:
	case <-time.After(DrainGrace): // a process that left the job still holds a pipe: take what was read
	}
	written := len(stdin) == 0 || feedDone.Load()
	so, se := stdout.snapshot(), stderr.snapshot()
	if verdict == "" && state != nil {
		code := state.ExitCode()
		return contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &code, Stdout: so, Stderr: se, StdinWritten: written}
	}
	if verdict == "" || verdict == "timeout" {
		return contract.ProcessOutcome{Termination: contract.Timeout, Stdout: so, Stderr: se, StdinWritten: written}
	}
	return contract.ProcessOutcome{Termination: contract.Limit, Stdout: so, Stderr: se, StdinWritten: written}
}

// reapWait is the bound on the wait for the leader after the job is killed.
var reapWait = ReapBound
