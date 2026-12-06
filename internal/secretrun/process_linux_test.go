//go:build linux

package secretrun

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/child"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
)

// Translation of process_tests/test_run_with_secret.py: the decision code over the real process
// boundary, starting a synthetic command. The command is a copy of this test binary that acts as
// process_tests/fixtures/fake_child.py: `<binary> __fake_child__ RECORD SOURCE ACTION [ARG]`. It is
// not any real program and knows nothing of the server.

const fakeChildWord = "__fake_child__"

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == fakeChildWord {
		os.Exit(fakeProgram(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func appendRecord(path string, record map[string]any) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	line, _ := json.Marshal(record)
	_, _ = f.Write(append(line, '\n'))
}

// fakeProgram: SOURCE is "stdin" (read it to the end), "env:NAME" (take the variable; stdin is read to its end as well, so that
// a closed or empty stdin is seen) or "none" (read nothing). It first records its argv, its length and the SHA-256 of what it
// received (a hash is the only trace of the value that goes to a file), then does ACTION: echo, echo_err, split N, pad N,
// flood N, exit N, ignore, hang (start a grandchild that sleeps, then sleep) or background (start the grandchild, then exit).
func fakeProgram(args []string) int {
	if args[0] == "grandchild" {
		appendRecord(args[1], map[string]any{"event": "grandchild", "pid": os.Getpid()})
		time.Sleep(10 * time.Minute)
		return 0
	}
	record, source, action := args[0], args[1], args[2]
	var stdin []byte
	if source != "none" {
		stdin, _ = readAll(os.Stdin)
	}
	data := stdin
	if name, ok := strings.CutPrefix(source, "env:"); ok {
		data = []byte(os.Getenv(name))
	}
	sum := sha256.Sum256(data)
	var names []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "RWS_") {
			names = append(names, strings.SplitN(kv, "=", 2)[0])
		}
	}
	appendRecord(record, map[string]any{"event": "start", "argv": os.Args, "pid": os.Getpid(), "len": len(data), "sha256": hex.EncodeToString(sum[:]),
		"stdin_len": len(stdin), "env_names": names})
	arg := func() int { n, _ := strconv.Atoi(args[3]); return n }
	switch action {
	case "echo":
		os.Stdout.Write(data)
	case "echo_err":
		os.Stderr.Write(data)
	case "split":
		os.Stdout.Write(data[:arg()])
		time.Sleep(300 * time.Millisecond)
		os.Stdout.Write(data[arg():])
	case "pad":
		os.Stdout.Write([]byte(strings.Repeat(".", arg())))
		os.Stdout.Write(data)
		os.Stdout.Write([]byte(strings.Repeat("T", arg())))
	case "flood":
		block := []byte(strings.Repeat(".", 65536))
		for i := 0; i < arg()/65536; i++ {
			os.Stdout.Write(block)
		}
		os.Stdout.Write(data)
	case "exit":
		return arg()
	case "hang", "background":
		cmd := exec.Command(os.Args[0], fakeChildWord, "grandchild", record)
		_ = cmd.Start()
		for i := 0; i < 100; i++ { // the grandchild has said who it is before anything goes on
			if b, _ := os.ReadFile(record); strings.Contains(string(b), `"grandchild"`) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if action == "hang" {
			time.Sleep(10 * time.Minute)
		}
	}
	return 0
}

func readAll(f *os.File) ([]byte, error) {
	var out []byte
	buf := make([]byte, 65536)
	for {
		n, err := f.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			return out, nil
		}
	}
}

// The process cases.

const (
	value  = "  pass\x00word\t\n-SYNTHETIC-4f2a" // whitespace, a NUL and a newline in it: only the exact bytes are right
	envFit = "plain-SYNTHETIC-9c3d"              // fits an environment variable
)

type procCase struct {
	t      *testing.T
	record string
	reader *fakeReader
	env    Env
}

func newProc(t *testing.T, secret string) *procCase {
	t.Helper()
	r := &fakeReader{receipt: okRead(secret)}
	return &procCase{t: t, record: t.TempDir() + "/child-record.jsonl", reader: r,
		env: Env{Reader: r, Spawn: child.Run, Limits: limits, Now: time.Now}}
}

func (p *procCase) fake(source, action string, args ...any) []any {
	command := []any{os.Args[0], fakeChildWord, p.record, source, action}
	for _, a := range args {
		command = append(command, fmt.Sprint(a))
	}
	return command
}

func (p *procCase) run(command []any, overrides map[string]any) core.Receipt {
	p.t.Helper()
	arguments := with(overrides)
	arguments["command"] = command
	return Run(p.env, object(p.t, arguments))
}

func (p *procCase) records(event string) []map[string]any {
	var out []map[string]any
	data, _ := os.ReadFile(p.record)
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var r map[string]any
		if json.Unmarshal([]byte(line), &r) == nil && r["event"] == event {
			out = append(out, r)
		}
	}
	return out
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestStdinGetsExactlyTheBytesOfTheFieldThenEndOfInput(t *testing.T) {
	p := newProc(t, value)
	got := p.run(p.fake("stdin", "echo"), nil)
	if got["outcome"] != "ok" || got["code"] != "none" || got["exit_code"] != 0 {
		t.Fatal(got)
	}
	started := p.records("start")
	if len(started) != 1 || started[0]["len"] != float64(len(value)) || started[0]["sha256"] != sha(value) { // no newline added
		t.Fatal(started)
	}
	if got["stdout"] != "[masked]" || got["stderr"] != "" || got["masked_count"] != 1 || got["truncated"] != false {
		t.Fatal(got)
	}
}

func TestWithEnvTheNamedVariableHoldsTheValueAndStdinIsEmpty(t *testing.T) {
	p := newProc(t, envFit)
	got := p.run(p.fake("env:RWS_TOKEN", "echo"), map[string]any{"env": "RWS_TOKEN"})
	if got["outcome"] != "ok" || got["stdout"] != "[masked]" || got["masked_count"] != 1 {
		t.Fatal(got)
	}
	s := p.records("start")[0]
	if s["sha256"] != sha(envFit) || s["len"] != float64(len(envFit)) || s["stdin_len"] != 0.0 || fmt.Sprint(s["env_names"]) != "[RWS_TOKEN]" {
		t.Fatal(s)
	}
}

func TestTheRestOfTheEnvironmentIsInherited(t *testing.T) {
	t.Setenv("RWS_INHERITED", "1")
	p := newProc(t, envFit)
	p.run(p.fake("env:RWS_TOKEN", "echo"), map[string]any{"env": "RWS_TOKEN"})
	if names := fmt.Sprint(p.records("start")[0]["env_names"]); names != "[RWS_INHERITED RWS_TOKEN]" && names != "[RWS_TOKEN RWS_INHERITED]" {
		t.Fatal(names)
	}
}

func TestTheVariableReplacesAnInheritedOneOfTheSameName(t *testing.T) {
	t.Setenv("RWS_TOKEN", "inherited-SYNTHETIC")
	p := newProc(t, envFit)
	p.run(p.fake("env:RWS_TOKEN", "echo"), map[string]any{"env": "RWS_TOKEN"})
	if s := p.records("start")[0]; s["sha256"] != sha(envFit) || fmt.Sprint(s["env_names"]) != "[RWS_TOKEN]" {
		t.Fatal(s)
	}
}

func TestTheChildHasItsOwnSessionAndOnlyTheThreeStandardDescriptors(t *testing.T) {
	p := newProc(t, envFit)
	got := p.run([]any{"/bin/sh", "-c", `cat /proc/$$/stat; echo; ls /proc/$$/fd`}, nil)
	if got["outcome"] != "ok" {
		t.Fatal(got)
	}
	lines := strings.Split(got["stdout"].(string), "\n")
	stat := lines[0][strings.LastIndex(lines[0], ")")+2:]
	fields := strings.Fields(stat) // state ppid pgrp session ...
	pid := ""
	if _, err := fmt.Sscanf(lines[0], "%s", &pid); err != nil {
		t.Fatal(err)
	}
	if fields[2] != pid || fields[3] != pid { // the leader of its own group and session
		t.Errorf("pid %s pgrp %s session %s", pid, fields[2], fields[3])
	}
	if fields[2] == strconv.Itoa(syscall.Getpgrp()) {
		t.Error("the child shares the server's group")
	}
	for _, fd := range strings.Fields(strings.Join(lines[2:], " ")) {
		if n, _ := strconv.Atoi(fd); n > 2 && n != 255 { // 255 is a shell's own script descriptor
			t.Errorf("descriptor %s reached the child", fd)
		}
	}
}

func TestACommandThatNeverReadsALargeStdinDoesNotBlockTheServer(t *testing.T) {
	p := newProc(t, strings.Repeat("v", limits.ValueStdoutBytes-1))
	start := time.Now()
	got := p.run(p.fake("none", "ignore"), nil)
	if got["outcome"] != "ok" || got["exit_code"] != 0 || time.Since(start) > 10*time.Second {
		t.Fatal(got, time.Since(start))
	}
}

func TestTheValueSplitOverTwoWritesOfThePipeIsMaskedInStdoutAndStderr(t *testing.T) {
	for _, cut := range []int{1, 7, len(value) - 1} {
		p := newProc(t, value)
		got := p.run(p.fake("stdin", "split", cut), nil)
		if got["stdout"] != "[masked]" || got["masked_count"] != 1 {
			t.Errorf("cut %d: %v", cut, got)
		}
	}
	p := newProc(t, value)
	got := p.run(p.fake("stdin", "echo_err"), nil)
	if got["stdout"] != "" || got["stderr"] != "[masked]" || got["masked_count"] != 1 {
		t.Fatal(got)
	}
}

func TestAValueAcrossTheOutputLimitIsMaskedBeforeTheCut(t *testing.T) {
	limit := limits.CommandOutputBytes
	for _, size := range []int{limit - 4, limit - 8, limit - 20, limit} {
		p := newProc(t, value)
		got := p.run(p.fake("stdin", "pad", size), nil)
		want := (strings.Repeat(".", size) + "[masked]" + strings.Repeat("T", size))[:limit]
		if got["outcome"] != "ok" || got["truncated"] != true || got["masked_count"] != 1 || got["stdout"] != want ||
			strings.Contains(got["stdout"].(string), "pass") {
			t.Errorf("size %d: %v %v", size, got["outcome"], got["masked_count"])
		}
	}
}

func TestOutputFarOverTheLimitIsDrainedAndKeptToTheLimit(t *testing.T) {
	p := newProc(t, value)
	got := p.run(p.fake("stdin", "flood", 4*1024*1024), map[string]any{"timeout_s": 60})
	if got["outcome"] != "ok" || got["truncated"] != true || got["masked_count"] != 1 || len(got["stdout"].(string)) != limits.CommandOutputBytes {
		t.Fatal(got["outcome"], got["code"], got["truncated"], got["masked_count"], len(got["stdout"].(string)))
	}
}

func TestTheExitCodeOfTheCommandIsReportedAsItIs(t *testing.T) {
	p := newProc(t, value)
	if got := p.run(p.fake("stdin", "exit", 3), nil); got["outcome"] != "ok" || got["exit_code"] != 3 {
		t.Fatal(got)
	}
	if got := p.run([]any{"/bin/sh", "-c", "kill -9 $$"}, nil); got["outcome"] != "ok" || got["exit_code"] != -9 {
		t.Fatal(got)
	}
}

func TestAProgramThatDoesNotExistAndADirectoryThatDoesNotExistAreNotStarted(t *testing.T) {
	p := newProc(t, value)
	for _, c := range []struct {
		command   []any
		overrides map[string]any
	}{
		{[]any{"/nonexistent/program"}, nil},
		{[]any{"no-such-program-SYNTHETIC"}, nil},
		{p.fake("stdin", "echo"), map[string]any{"cwd": "/nonexistent"}},
	} {
		got := p.run(c.command, c.overrides)
		if got["outcome"] != "failed" || got["code"] != "spawn_failed" || got["exit_code"] != nil {
			t.Errorf("%v: %v", c.command[0], got)
		}
	}
	if len(p.records("start")) != 0 {
		t.Error("something started")
	}
}

func TestAProgramIsFoundOnThePathOfTheChildsEnvironmentAndTheRelativeOneInTheDirectory(t *testing.T) {
	p := newProc(t, envFit)
	if got := p.run([]any{"sh", "-c", "exit 4"}, nil); got["exit_code"] != 4 {
		t.Errorf("search in PATH: %v", got)
	}
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/prog", []byte("#!/bin/sh\nexit 5\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := p.run([]any{"./prog"}, map[string]any{"cwd": dir}); got["exit_code"] != 5 {
		t.Errorf("relative to the directory: %v", got)
	}
}

func TestATimeoutKillsTheWholeGroupAGrandchildIncludedAndStartsTheCommandOnce(t *testing.T) {
	p := newProc(t, value)
	start := time.Now()
	got := p.run(p.fake("stdin", "hang"), map[string]any{"timeout_s": 1.5})
	if time.Since(start) > 20*time.Second {
		t.Error("slow")
	}
	if got["outcome"] != "unknown" || got["code"] != "timeout" || got["exit_code"] != nil {
		t.Fatal(got)
	}
	started, grandchild := p.records("start"), p.records("grandchild")
	if len(started) != 1 || len(grandchild) != 1 {
		t.Fatal(started, grandchild)
	}
	if !gone(int(started[0]["pid"].(float64))) || !gone(int(grandchild[0]["pid"].(float64))) {
		t.Error("the command or its grandchild outlived the timeout")
	}
	if len(p.records("start")) != 1 {
		t.Error("started again")
	}
}

func TestAProcessLeftBehindByACommandThatHasExitedDoesNotOutliveTheCall(t *testing.T) {
	p := newProc(t, value)
	got := p.run(p.fake("stdin", "background"), nil)
	if got["outcome"] != "ok" || got["exit_code"] != 0 {
		t.Fatal(got)
	}
	grandchild := p.records("grandchild")
	if len(grandchild) != 1 || !gone(int(grandchild[0]["pid"].(float64))) {
		t.Fatal("a background process kept running with the value", grandchild)
	}
}

// gone: the process is not running (no such pid, or a zombie nobody has reaped yet).
func gone(pid int) bool {
	for i := 0; i < 100; i++ {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			return true
		}
		if rest := string(data[strings.LastIndex(string(data), ")")+2:]); strings.HasPrefix(rest, "Z") || strings.HasPrefix(rest, "X") {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}
