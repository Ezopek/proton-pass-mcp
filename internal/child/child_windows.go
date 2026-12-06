//go:build windows

package child

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Replaceable by tests; production code never changes it.
var reapBound = ReapBound

// job is a Job Object that kills every process in it when it is terminated or closed. It has no
// JOB_OBJECT_LIMIT_BREAKAWAY_OK, so a process in it cannot leave it (CREATE_BREAKAWAY_FROM_JOB fails).
type job struct{ h windows.Handle }

func newJob() (*job, error) {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(h, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return &job{h: h}, nil
}

// assign puts the process with this id into the job.
func (j *job) assign(pid int) error {
	p, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid)) // #nosec G115 -- a process id is a positive 32-bit number
	if err != nil {
		return err
	}
	defer windows.CloseHandle(p)
	return windows.AssignProcessToJobObject(j.h, p)
}

// kill terminates every process of the job and closes it; the job is not usable afterwards.
func (j *job) kill() {
	_ = windows.TerminateJobObject(j.h, 1)
	_ = windows.CloseHandle(j.h)
}

// resume lets the one thread of a process that was created suspended run. The thread handle is not
// returned by os.StartProcess, so the thread is found by its owner: nothing else can exist yet.
func resume(pid int) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)
	var te windows.ThreadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	resumed := 0
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if te.OwnerProcessID != uint32(pid) { // #nosec G115 -- a process id is a positive 32-bit number
			continue
		}
		th, oerr := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, te.ThreadID)
		if oerr != nil {
			return oerr
		}
		_, rerr := windows.ResumeThread(th)
		_ = windows.CloseHandle(th)
		if rerr != nil {
			return rerr
		}
		resumed++
	}
	if resumed == 0 {
		return errors.New("no thread")
	}
	return nil
}

// lookPath resolves a program name as the Windows exec does: a name with a separator is used as it
// is (relative to the working directory the child starts in), another is searched on the PATH
// with the executable extensions.
func lookPath(name, dir string) (string, bool) {
	if strings.ContainsAny(name, `/\`) {
		p := name
		if !isAbs(p) && dir != "" {
			p = dir + `\` + p
		}
		if info, err := os.Stat(p); err != nil || info.IsDir() {
			return "", false
		}
		return name, true // StartProcess joins a relative name with the directory itself
	}
	p, err := exec.LookPath(name)
	if err != nil && !errors.Is(err, exec.ErrDot) {
		return "", false
	}
	return p, err == nil
}

func isAbs(p string) bool {
	return len(p) >= 2 && p[1] == ':' || strings.HasPrefix(p, `\\`)
}

// Run starts spec.Argv and returns when it is over: see the package documentation.
//
// The process is created suspended, put into a Job Object and only then resumed, so it has run no
// instruction, and started no process, before the job holds it: nothing it starts can be outside
// the job. The whole job is terminated on every way out.
func Run(spec Spec) (res Result) {
	path, ok := lookPath(spec.Argv[0], spec.Dir)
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
		nul, err := os.Open(os.DevNull)
		if err != nil {
			closeAll()
			return Result{Termination: SpawnFailed}
		}
		closers = append(closers, nul)
		stdinR = nul
	}
	j, err := newJob()
	if err != nil {
		closeAll()
		return Result{Termination: SpawnFailed}
	}
	proc, err := os.StartProcess(path, spec.Argv, &os.ProcAttr{
		Dir: spec.Dir, Env: environment(spec), Files: []*os.File{stdinR, outW, errW},
		Sys: &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED | windows.CREATE_NO_WINDOW, HideWindow: true},
	})
	// The child's ends are closed in the parent whatever happened.
	_ = stdinR.Close()
	_ = outW.Close()
	_ = errW.Close()
	if err != nil { // the start itself failed: nothing was started
		j.kill()
		closeAll()
		return Result{Termination: SpawnFailed}
	}
	// Nothing has run yet, so a failure up to the resume means the command never started.
	if j.assign(proc.Pid) != nil || resume(proc.Pid) != nil {
		j.kill()
		_ = proc.Kill()
		_, _ = proc.Wait()
		closeAll()
		return Result{Termination: SpawnFailed}
	}

	exitCh := make(chan *os.ProcessState, 1)
	go func() {
		ps, _ := proc.Wait()
		exitCh <- ps
	}()
	deadline := time.Now().Add(spec.Timeout)
	var (
		timedOut bool
		wg       sync.WaitGroup
		state    *os.ProcessState
	)
	// Once the process runs, every failure is "timeout" (its outcome is unknown), never spawn_failed.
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
		if stdinW != nil {
			wg.Add(1)
			go func() { // beside the reads, so that neither side can deadlock
				defer wg.Done()
				feed(stdinW, spec.Stdin)
			}()
		}
		exited := exitCh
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
			case state = <-exited:
				exited, exitedAt = nil, time.Now()
			case <-timer.C:
			}
			timer.Stop()
		}
	}()
	// Always: terminate the whole job, a process that was left behind included.
	j.kill()
	if state == nil && !timedOut {
		timedOut = true
	}
	if state == nil {
		select {
		case state = <-exitCh:
		case <-time.After(reapBound):
			timedOut = true
		}
	}
	closeAll() // unblocks every reader and the writer, which then end
	wg.Wait()
	if timedOut || state == nil {
		return Result{Termination: Timeout}
	}
	code := state.ExitCode()
	return Result{Termination: Exited, ExitCode: &code}
}
