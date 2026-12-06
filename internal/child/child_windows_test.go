//go:build windows

package child

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The command is a copy of this test binary: `<binary> __helper__ MODE`. It is no real program.
const helperWord = "__helper__"

func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == helperWord {
		os.Exit(helper(os.Args[2]))
	}
	os.Exit(m.Run())
}

// startSleeper starts a copy of this binary that sleeps, optionally trying to leave the job.
func startSleeper(breakaway bool) (*os.Process, error) {
	self, _ := os.Executable()
	nul, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	defer nul.Close()
	flags := uint32(windows.CREATE_NO_WINDOW)
	if breakaway {
		flags |= windows.CREATE_BREAKAWAY_FROM_JOB
	}
	return os.StartProcess(self, []string{self, helperWord, "sleep"}, &os.ProcAttr{
		Files: []*os.File{nul, nul, nul}, // the grandchild holds none of the pipes
		Sys:   &syscall.SysProcAttr{CreationFlags: flags},
	})
}

func helper(mode string) int {
	switch mode {
	case "sleep":
		time.Sleep(10 * time.Minute)
	case "background": // starts a grandchild at once, prints its id, exits
		p, err := startSleeper(false)
		if err != nil {
			fmt.Println("start failed")
			return 3
		}
		fmt.Println("grandchild", p.Pid)
	case "hang":
		p, err := startSleeper(false)
		if err != nil {
			return 3
		}
		fmt.Println("grandchild", p.Pid)
		time.Sleep(10 * time.Minute)
	case "breakaway": // tries to start a grandchild outside the job
		p, err := startSleeper(true)
		if err != nil {
			fmt.Println("breakaway refused")
			return 0
		}
		fmt.Println("grandchild", p.Pid)
	case "echo":
		b := new(bytes.Buffer)
		_, _ = b.ReadFrom(os.Stdin)
		fmt.Print("in:" + b.String() + " env:" + os.Getenv("G13_VALUE"))
	case "exit7":
		return 7
	}
	return 0
}

type sink struct {
	mu sync.Mutex
	b  []byte
}

func (s *sink) Feed(c []byte) { s.mu.Lock(); s.b = append(s.b, c...); s.mu.Unlock() }
func (s *sink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return string(s.b)
}

func run(t *testing.T, mode string, timeout time.Duration, edit func(*Spec)) (Result, *sink, *sink) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out, errs := &sink{}, &sink{}
	spec := Spec{Argv: []string{self, helperWord, mode}, Timeout: timeout, Out: out, Err: errs}
	if edit != nil {
		edit(&spec)
	}
	return Run(spec), out, errs
}

func grandchildPID(t *testing.T, out *sink) uint32 {
	t.Helper()
	f := strings.Fields(out.String())
	if len(f) != 2 || f[0] != "grandchild" {
		t.Fatalf("no grandchild reported: %q", out.String())
	}
	n, err := strconv.Atoi(f[1])
	if err != nil {
		t.Fatal(err)
	}
	return uint32(n)
}

// alive reports whether the process with this id still runs.
func alive(pid uint32) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	ev, _ := windows.WaitForSingleObject(h, 0)
	return ev == uint32(windows.WAIT_TIMEOUT)
}

func goneSoon(pid uint32) bool {
	for i := 0; i < 100; i++ {
		if !alive(pid) {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func TestAChildThatOutlivesItsLeaderDoesNotOutliveTheCall(t *testing.T) {
	for i := 0; i < 20; i++ { // the grandchild starts at the child's first instruction
		res, out, _ := run(t, "background", 20*time.Second, nil)
		if res.Termination != Exited || res.ExitCode == nil || *res.ExitCode != 0 {
			t.Fatalf("run %d: %+v", i, res)
		}
		if pid := grandchildPID(t, out); !goneSoon(pid) {
			t.Fatalf("run %d: grandchild %d outlived the call", i, pid)
		}
	}
}

func TestATimeoutKillsTheWholeJobAGrandchildIncluded(t *testing.T) {
	start := time.Now()
	res, out, _ := run(t, "hang", 2*time.Second, nil)
	if res.Termination != Timeout || res.ExitCode != nil {
		t.Fatalf("%+v", res)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
	if pid := grandchildPID(t, out); !goneSoon(pid) {
		t.Fatalf("grandchild %d outlived the timeout", pid)
	}
}

func TestAChildCannotBreakAwayFromTheJob(t *testing.T) {
	res, out, _ := run(t, "breakaway", 20*time.Second, nil)
	if res.Termination != Exited {
		t.Fatalf("%+v", res)
	}
	if strings.TrimSpace(out.String()) != "breakaway refused" {
		if pid := grandchildPID(t, out); !goneSoon(pid) {
			t.Fatalf("grandchild %d broke away and outlived the call", pid)
		}
	}
}

func TestStdinEnvironmentAndOutputReachTheCommand(t *testing.T) {
	res, out, _ := run(t, "echo", 20*time.Second, func(s *Spec) {
		s.Stdin = []byte("secret-bytes")
		s.EnvName, s.EnvValue = "G13_VALUE", "from-env"
	})
	if res.Termination != Exited || res.ExitCode == nil || *res.ExitCode != 0 {
		t.Fatalf("%+v", res)
	}
	if got := out.String(); got != "in:secret-bytes env:from-env" {
		t.Fatalf("got %q", got)
	}
}

func TestTheExitCodeIsReportedAsItIs(t *testing.T) {
	res, _, _ := run(t, "exit7", 20*time.Second, nil)
	if res.Termination != Exited || res.ExitCode == nil || *res.ExitCode != 7 {
		t.Fatalf("%+v", res)
	}
}

func TestAProgramThatDoesNotExistIsNotStarted(t *testing.T) {
	out, errs := &sink{}, &sink{}
	for _, argv := range [][]string{{"no-such-program-g13"}, {`C:\no\such\dir\x.exe`}} {
		res := Run(Spec{Argv: argv, Timeout: 5 * time.Second, Out: out, Err: errs})
		if res.Termination != SpawnFailed {
			t.Fatalf("%v: %+v", argv, res)
		}
	}
}
