//go:build linux

package runner

import (
	"crypto/subtle"
	"io"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

const chunk = 65536

// slotPool is the process-wide admission pool; tests replace it.
type slotPool interface {
	TryAcquire() bool
	Release()
}

type chanPool chan struct{}

func (p chanPool) TryAcquire() bool {
	select {
	case p <- struct{}{}:
		return true
	default:
		return false
	}
}

func (p chanPool) Release() { <-p }

// Replaceable by tests; production code never changes them.
var (
	workerSlots  slotPool = make(chanPool, MaxActiveWorkers)
	reapWait              = ReapBound
	startProcess          = os.StartProcess
	killGroup             = func(pgid int) { _ = syscall.Kill(-pgid, syscall.SIGKILL) }
	hashFile              = HashAndStat
	startWorker           = func(f func()) error { go f(); return nil }
	// hooks, nil in production
	hookBeforeSupervise func(c *call, deadline time.Time)
	hookAfterStart      func() error
	hookAfterKill       func()
)

// Runner runs one pinned executable for the adapter. It holds no per-call state and is safe for concurrent calls.
type Runner struct {
	executable string
	session    string
	pin        string
	maxTimeout time.Duration
	profile    Profile
	cache      atomic.Pointer[digestEntry] // replaced as one value, never mutated
}

type digestEntry struct {
	key    [5]int64
	digest string
}

func statKey(st *syscall.Stat_t) [5]int64 {
	return [5]int64{int64(st.Dev), int64(st.Ino), st.Size, st.Mtim.Nano(), st.Ctim.Nano()} // #nosec G115 -- a change key: a wrapped value only makes two different files look alike when every other field also matches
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
	markInheritedCloseOnExec()
	return &Runner{executable: executable, session: sessionDirectory, pin: sha256Pin, maxTimeout: o.maxTimeout, profile: profile}, nil
}

// String is constant: it never shows a path.
func (*Runner) String() string { return "Runner()" }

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

// call is the per-call state shared by the caller and its single worker.
type call struct {
	mu        sync.Mutex
	abandoned bool
	pgid      int // published once the process exists; 0 when none or withdrawn
	spawned   bool
	outcome   *contract.ProcessOutcome
	done      chan struct{} // closed once the outcome is stored
	finished  chan struct{} // closed as the worker's very last act
	handedOff bool          // the leader outlived the reap bound: the slot is released when it is reaped
	reaped    bool
	state     *os.ProcessState
	stdin     []byte
	slots     slotPool
}

func (r *Runner) bounded(argv []string, outLimit, errLimit int, timeout time.Duration, stdin []byte) contract.ProcessOutcome {
	deadline := time.Now().Add(timeout)
	c := &call{done: make(chan struct{}), finished: make(chan struct{}), stdin: stdin, slots: workerSlots}
	if !c.slots.TryAcquire() { // running, abandoned or unreaped work fills the capacity: fail closed
		return refused()
	}
	if err := startWorker(func() { r.work(c, argv, outLimit, errLimit, deadline) }); err != nil {
		c.slots.Release() // the worker never ran: nothing was started
		return refused()
	}
	timer := time.NewTimer(time.Until(deadline.Add(CallerGrace)))
	select {
	case <-c.done:
	case <-timer.C:
	}
	timer.Stop()
	c.mu.Lock()
	out := c.outcome
	if out == nil {
		c.abandoned = true
		if c.pgid != 0 { // published and not yet killed by the worker: unreaped, so the pgid is ours
			killGroup(c.pgid)
		}
	}
	c.mu.Unlock()
	if out != nil {
		select { // the worker's last act is giving back (or handing over) its slot: wait for it
		case <-c.finished:
		case <-time.After(ReapBound):
		}
		return *out
	}
	return timedOut() // a late spawn may exist (the worker cleans it up), so never spawn_failed
}

func (r *Runner) work(c *call, argv []string, outLimit, errLimit int, deadline time.Time) {
	outcome := refused()
	defer func() {
		// The very last act: capacity comes back only now that everything is finished, and not at all
		// while the leader is still unreaped (then the reaper gives it back).
		c.mu.Lock()
		handed := c.handedOff
		c.mu.Unlock()
		if !handed {
			c.slots.Release()
		}
		close(c.finished)
	}()
	defer func() {
		if rec := recover(); rec != nil {
			c.mu.Lock()
			if c.spawned { // an unexpected failure after execution is never spawn_failed
				outcome = timedOut()
			} else {
				outcome = refused()
			}
			c.mu.Unlock()
		}
		c.mu.Lock()
		c.outcome = &outcome
		c.mu.Unlock()
		close(c.done)
	}()
	outcome = r.sequence(c, argv, outLimit, errLimit, deadline)
}

func (r *Runner) sequence(c *call, argv []string, outLimit, errLimit int, deadline time.Time) contract.ProcessOutcome {
	if err := CheckPrivateDirectory(r.session); err != nil {
		return refused()
	}
	if err := r.verifyExecutable(deadline); err != nil {
		if ce, ok := err.(*ConfigError); ok && ce.Code == "deadline" {
			return timedOut() // verification used the budget: nothing started
		}
		return refused()
	}
	if hookBeforeSupervise != nil {
		hookBeforeSupervise(c, deadline)
	}
	return r.supervise(c, argv, outLimit, errLimit, deadline)
}

func (r *Runner) verifyExecutable(deadline time.Time) error {
	st, err := checkExecutable(r.executable)
	if err != nil {
		return err
	}
	key := statKey(st)
	var digest string
	if cached := r.cache.Load(); cached != nil && cached.key == key {
		digest = cached.digest
	} else {
		sum, fst, err := hashFile(r.executable, deadline)
		if err != nil {
			return err
		}
		if err := checkExecutableStat(fst); err != nil {
			return err
		}
		if statKey(fst) != key {
			return fail("executable_changed")
		}
		digest = sum
		r.cache.Store(&digestEntry{key: key, digest: digest})
	}
	if subtle.ConstantTimeCompare([]byte(digest), []byte(r.pin)) != 1 {
		return fail("executable_hash_mismatch")
	}
	return nil
}

type capture struct {
	buf   []byte
	limit int
}

type eventKind int

const (
	evOutEOF eventKind = iota
	evErrEOF
	evLimit
	evExit
)

func (r *Runner) supervise(c *call, argv []string, outLimit, errLimit int, deadline time.Time) contract.ProcessOutcome {
	env := r.profile.Environment(r.session)
	c.mu.Lock() // the last refusal point: never start after the caller gave up or the budget is gone
	if c.abandoned || !time.Now().Before(deadline) {
		c.mu.Unlock()
		return timedOut()
	}
	c.mu.Unlock()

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
	if len(c.stdin) > 0 {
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
	proc, err := startProcess(argv[0], argv, &os.ProcAttr{
		Dir: "/", Env: env, Files: []*os.File{stdinR, outW, errW},
		Sys: &syscall.SysProcAttr{Setsid: true},
	})
	// The child's ends are closed in the parent whatever happened.
	_ = stdinR.Close()
	_ = outW.Close()
	_ = errW.Close()
	if err != nil { // the start itself failed: nothing was started
		closeAll()
		return refused()
	}

	var (
		verdict  string
		stdout   = &capture{limit: outLimit}
		stderr   = &capture{limit: errLimit}
		events   = make(chan eventKind, 8)
		wg       sync.WaitGroup
		feedDone atomic.Bool
		exited   bool
		code     int
		haveCode bool
	)
	func() {
		defer func() {
			if recover() != nil { // once the process exists a failure is "lost" (timeout), never spawn_failed
				verdict = "timeout"
			}
		}()
		c.mu.Lock() // publish at once: a caller that gives up can then kill the group
		c.pgid = proc.Pid
		c.spawned = true
		abandoned := c.abandoned
		c.mu.Unlock()
		if abandoned { // a late spawn that was returned is published here: this worker kills and reaps it below
			verdict = "timeout"
			return
		}
		if hookAfterStart != nil {
			if err := hookAfterStart(); err != nil {
				panic("hook")
			}
		}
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
		go func() { // the leader's exit, without reaping it: the group is killed before the reap
			var info unix.Siginfo
			for {
				err := unix.Waitid(unix.P_PID, proc.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
				if err == syscall.EINTR {
					continue
				}
				break
			}
			events <- evExit
		}()
		if stdinW != nil { // a create's template: written in chunks beside the reads, so neither side can deadlock
			wg.Add(1)
			go func() {
				defer wg.Done()
				data := c.stdin
				for len(data) > 0 {
					n := len(data)
					if n > chunk {
						n = chunk
					}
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
		openPipes := 2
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
	}()
	// Always: kill the owned group BEFORE reaping (an unreaped leader still reserves the pgid).
	func() {
		defer func() { _ = recover() }()
		state := r.killAndReap(c, proc)
		if state != nil {
			haveCode = true
			code = exitCode(state)
		}
	}()
	closeAll()
	wg.Wait()
	if hookAfterKill != nil {
		hookAfterKill()
	}
	written := len(c.stdin) == 0 || feedDone.Load()
	so, se := append([]byte(nil), stdout.buf...), append([]byte(nil), stderr.buf...)
	if verdict == "" && haveCode {
		return contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &code, Stdout: so, Stderr: se, StdinWritten: written}
	}
	if verdict == "" || verdict == "timeout" {
		return contract.ProcessOutcome{Termination: contract.Timeout, Stdout: so, Stderr: se, StdinWritten: written}
	}
	return contract.ProcessOutcome{Termination: contract.Limit, Stdout: so, Stderr: se, StdinWritten: written}
}

func exitCode(ps *os.ProcessState) int {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return -int(ws.Signal())
	}
	return ps.ExitCode()
}

// readStream reads one pipe into its capture until EOF or one byte over the limit.
func readStream(f *os.File, c *capture, eof eventKind, events chan<- eventKind) {
	tmp := make([]byte, chunk)
	for {
		room := c.limit + 1 - len(c.buf)
		if room > chunk {
			room = chunk
		}
		n, err := f.Read(tmp[:room])
		c.buf = append(c.buf, tmp[:n]...)
		if len(c.buf) > c.limit {
			events <- evLimit
			return
		}
		if err != nil {
			if err == io.EOF || n == 0 {
				events <- eof
				return
			}
			events <- eof
			return
		}
	}
}

// killAndReap kills the group, then waits for the leader for at most reapWait. A leader that
// survives keeps this call's slot until it is reaped.
func (r *Runner) killAndReap(c *call, proc *os.Process) *os.ProcessState {
	c.mu.Lock()
	c.pgid = 0 // the handle is withdrawn under the same lock: nothing is signalled after the reap
	killGroup(proc.Pid)
	c.mu.Unlock()
	done := make(chan struct{})
	go func() {
		ps, _ := proc.Wait()
		c.mu.Lock()
		c.reaped, c.state = true, ps
		handed := c.handedOff
		c.mu.Unlock()
		close(done)
		if handed {
			c.slots.Release()
		}
	}()
	select {
	case <-done:
	case <-time.After(reapWait):
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.reaped {
		c.handedOff = true
		return nil
	}
	return c.state
}

// GoString is constant too, so that %#v never shows a path.
func (*Runner) GoString() string { return "Runner()" }

// markInheritedCloseOnExec (called by every New) sets close-on-exec on every descriptor above 2 that this process inherited without it.
// Go opens its own descriptors close-on-exec and starts a child with exactly the descriptors it is told to pass,
// but a descriptor inherited from the parent of this process would otherwise reach the backend (Python closed
// them all at the spawn). Marking them changes nothing for this process.
func markInheritedCloseOnExec() {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return
	}
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil || fd < 3 {
			continue
		}
		if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil && flags&unix.FD_CLOEXEC == 0 {
			_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFD, flags|unix.FD_CLOEXEC)
		}
	}
}
