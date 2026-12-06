//go:build linux

package child

import (
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const chunk = 65536

const defaultPath = "/bin:/usr/bin" // os.defpath, which Python searches when the environment has no PATH

// Replaceable by tests; production code never changes it.
var reapBound = ReapBound

// Run starts spec.Argv and returns when it is over: see the package documentation.
func Run(spec Spec) (res Result) {
	markInheritedCloseOnExec()
	env := environment(spec)
	path, ok := lookPath(spec.Argv[0], env, spec.Dir)
	if !ok {
		return Result{Termination: SpawnFailed}
	}
	var closers []*os.File
	closeAll := func() {
		for _, f := range closers {
			_ = f.Close()
		}
	}
	pipe := func() (r, w *os.File, ok bool) {
		r, w, err := os.Pipe()
		if err != nil {
			return nil, nil, false
		}
		closers = append(closers, r, w)
		return r, w, true
	}
	outR, outW, ok1 := pipe()
	errR, errW, ok2 := pipe()
	if !ok1 || !ok2 {
		closeAll()
		return Result{Termination: SpawnFailed}
	}
	var stdinR, stdinW *os.File
	if spec.Stdin != nil {
		var ok bool
		if stdinR, stdinW, ok = pipe(); !ok {
			closeAll()
			return Result{Termination: SpawnFailed}
		}
	} else {
		devnull, err := os.Open(os.DevNull)
		if err != nil {
			closeAll()
			return Result{Termination: SpawnFailed}
		}
		closers = append(closers, devnull)
		stdinR = devnull
	}
	proc, err := os.StartProcess(path, spec.Argv, &os.ProcAttr{
		Dir: spec.Dir, Env: env, Files: []*os.File{stdinR, outW, errW},
		Sys: &syscall.SysProcAttr{Setsid: true},
	})
	// The child's ends are closed in the parent whatever happened.
	_ = stdinR.Close()
	_ = outW.Close()
	_ = errW.Close()
	if err != nil { // the start itself failed: nothing was started
		closeAll()
		return Result{Termination: SpawnFailed}
	}
	deadline := time.Now().Add(spec.Timeout)
	var (
		timedOut bool
		wg       sync.WaitGroup
		state    *os.ProcessState
	)
	// Once the process exists, every failure is "timeout" (its outcome is unknown), never spawn_failed.
	func() {
		defer func() {
			if recover() != nil {
				timedOut = true
			}
		}()
		pipeEOF := make(chan struct{}, 2)
		for _, rd := range []struct {
			f    *os.File
			sink Sink
		}{{outR, spec.Out}, {errR, spec.Err}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				drain(rd.f, rd.sink)
				pipeEOF <- struct{}{}
			}()
		}
		exitedCh := make(chan struct{})
		exited := exitedCh
		go func() { // the leader's exit, without reaping it: the group is killed before the reap
			var info unix.Siginfo
			for {
				err := unix.Waitid(unix.P_PID, proc.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
				if err == syscall.EINTR {
					continue
				}
				break
			}
			close(exitedCh)
		}()
		if stdinW != nil {
			wg.Add(1)
			go func() { // beside the reads, so that neither side can deadlock
				defer wg.Done()
				feed(stdinW, spec.Stdin)
			}()
		}
		openPipes := 2
		var exitedAt time.Time
		for {
			now := time.Now()
			if !now.Before(deadline) {
				timedOut = true
				return
			}
			end := deadline
			if exited == nil { // the leader has exited
				if openPipes == 0 || !now.Before(exitedAt.Add(DrainGrace)) {
					return
				}
				if e := exitedAt.Add(DrainGrace); e.Before(end) {
					end = e
				}
			}
			timer := time.NewTimer(end.Sub(now))
			select {
			case <-pipeEOF:
				openPipes--
			case <-exited: // a closed channel; once it is seen it is set to nil, which is never ready again
				exited, exitedAt = nil, time.Now()
			case <-timer.C:
			}
			timer.Stop()
		}
	}()
	// Always: kill the group BEFORE the reap (an unreaped leader still reserves the group id).
	_ = syscall.Kill(-proc.Pid, syscall.SIGKILL)
	reaped := make(chan struct{})
	go func() {
		state, _ = proc.Wait()
		close(reaped)
	}()
	select {
	case <-reaped:
	case <-time.After(reapBound):
		timedOut = true
	}
	closeAll() // unblocks every reader and the writer, which then end
	wg.Wait()
	if !timedOut {
		select {
		case <-reaped:
		default:
			timedOut = true
		}
	}
	if timedOut || state == nil {
		return Result{Termination: Timeout}
	}
	code := exitCode(state)
	return Result{Termination: Exited, ExitCode: &code}
}

// feed writes data to the child's stdin in chunks and closes it: a child that closed its end has
// all it will read, and the failed write ends the feed.
func feed(w *os.File, data []byte) {
	defer w.Close()
	for len(data) > 0 {
		n := min(len(data), chunk)
		written, err := w.Write(data[:n])
		data = data[written:]
		if err != nil {
			return
		}
	}
}

// drain reads one pipe to its end, whatever the sink keeps.
func drain(f *os.File, sink Sink) {
	buf := make([]byte, chunk)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			sink.Feed(append([]byte(nil), buf[:n]...))
		}
		if err != nil || (n == 0 && err == io.EOF) {
			return
		}
	}
}

func exitCode(ps *os.ProcessState) int {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return -int(ws.Signal())
	}
	return ps.ExitCode()
}

// environment is the inherited environment with the one variable of the spec put in place of any
// inherited variable of that name.
func environment(spec Spec) []string {
	inherited := os.Environ()
	if spec.EnvName == "" {
		return inherited
	}
	env := make([]string, 0, len(inherited)+1)
	for _, kv := range inherited {
		if !strings.HasPrefix(kv, spec.EnvName+"=") {
			env = append(env, kv)
		}
	}
	return append(env, spec.EnvName+"="+spec.EnvValue)
}

// lookPath resolves a program name as the operating system's exec does for Python: a name with a
// slash is used as it is (relative to the working directory the child starts in); another is
// searched in the PATH of the child's environment, an empty entry meaning the working directory.
func lookPath(name string, env []string, dir string) (string, bool) {
	if strings.Contains(name, "/") {
		return name, true
	}
	path := defaultPath
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			path = v
		}
	}
	for _, entry := range strings.Split(path, ":") {
		candidate := name
		if entry != "" {
			candidate = entry + "/" + name
		}
		check := candidate
		if !strings.HasPrefix(check, "/") && dir != "" {
			check = dir + "/" + check
		}
		if info, err := os.Stat(check); err == nil && !info.IsDir() && info.Mode().Perm()&0o111 != 0 {
			return candidate, true
		}
	}
	return "", false
}

// markInheritedCloseOnExec sets close-on-exec on every descriptor above 2 that this process
// inherited without it: Go starts a child with exactly the descriptors it is told to pass, but a
// descriptor inherited from this process's parent would otherwise be cut by nothing (Python
// closed them all at the spawn). It changes nothing for this process.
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
