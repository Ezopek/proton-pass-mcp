//go:build linux || darwin

package runner

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// Translation of process_tests/test_runner_spawn.py: construction, path rules and the process boundary.

func TestValidRunnerAndConstantString(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	for _, s := range []string{r.String(), strings.TrimSpace(sprint(r)), fmt.Sprintf("%#v", r)} {
		if s != "Runner()" || strings.Contains(s, ws.base) {
			t.Fatalf("string %q", s)
		}
	}
}

func TestInvalidSessionDirectoriesAreRejectedNotRepaired(t *testing.T) {
	ws := newWorkspace(t)
	base := ws.base
	link := filepath.Join(base, "link")
	mustNil(t, os.Symlink(ws.session, link))
	mk := func(name string, mode os.FileMode) string {
		p := filepath.Join(base, name)
		mustNil(t, os.Mkdir(p, 0o700))
		mustNil(t, os.Chmod(p, mode))
		return p
	}
	loose, readable := mk("loose", 0o770), mk("readable", 0o750)
	sticky := mk("sticky", 0o700|os.ModeSticky) // exactly 0700 is required: no sticky, setgid or setuid bit either
	notdir := filepath.Join(base, "file")
	mustNil(t, os.WriteFile(notdir, []byte("x"), 0o700))
	cases := map[string]string{
		"sticky bit": sticky, "symlink": link, "mode 0770": loose, "mode 0750": readable, "relative": "session",
		"dotdot": ws.session + "/../session", "trailing slash": ws.session + "/", "file": notdir,
		"missing": filepath.Join(base, "missing"), "empty": "", "nul": ws.session + "\x00", "double slash": "/" + ws.session,
	}
	for name, path := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := New(ws.exe, path, ws.sha, testProfile{})
			code(t, err)
		})
	}
	for p, want := range map[string]os.FileMode{loose: 0o770, readable: 0o750} { // never chmod-ed
		if st, _ := os.Lstat(p); st.Mode().Perm() != want {
			t.Fatalf("%s mode changed to %v", p, st.Mode().Perm())
		}
	}
}

func TestSessionDirectoryAncestorWritabilityRules(t *testing.T) {
	ws := newWorkspace(t)
	outer := privateDir(t, filepath.Join(ws.base, "outer"))
	inner := privateDir(t, filepath.Join(outer, "inner"))
	mustNil(t, CheckPrivateDirectory(inner))
	// group- or other-writable without the sticky bit: always rejected. A group that happens to equal the
	// caller's group is NOT proof of a private group.
	for _, mode := range []os.FileMode{0o720, 0o770, 0o702, 0o707, 0o777} {
		mustNil(t, os.Chmod(outer, mode))
		if got := code(t, CheckPrivateDirectory(inner)); got != "ancestor_writable" {
			t.Fatalf("mode %o: %s", mode, got)
		}
	}
	mustNil(t, os.Chmod(outer, 0o777|os.ModeSticky)) // sticky world-writable (/tmp-like): accepted
	mustNil(t, CheckPrivateDirectory(inner))
	mustNil(t, os.Chmod(outer, 0o755)) // not writable by anyone else: accepted
	mustNil(t, CheckPrivateDirectory(inner))
	mustNil(t, os.Chmod(outer, 0o700))
}

func TestConfigErrorsCarryNoPathInTheirText(t *testing.T) {
	ws := newWorkspace(t)
	missing := filepath.Join(ws.base, "missing-"+secret)
	_, sumErr := SHA256File(missing)
	for _, err := range []error{CheckPrivateDirectory(missing), sumErr, CheckExecutableFile(missing)} {
		code(t, err)
		if text := err.Error() + sprintv(err) + sprint(err); strings.Contains(text, secret) || strings.Contains(text, ws.base) {
			t.Fatalf("error text names the path: %q", text)
		}
	}
}

func TestAForeignOwnerOfTheSessionDirectoryIsRefused(t *testing.T) {
	ws := newWorkspace(t)
	patch(t, &geteuid, func() int { return os.Geteuid() + 1 }) // the directory looks foreign-owned
	if got := code(t, CheckPrivateDirectory(ws.session)); got != "session_directory_unusable" {
		t.Fatal(got)
	}
}

func TestAForeignOwnerOfTheExecutableIsRefused(t *testing.T) {
	ws := newWorkspace(t)
	var real syscall.Stat_t
	mustNil(t, syscall.Lstat(ws.exe, &real))
	foreign := real
	foreign.Uid = uint32(os.Geteuid() + 1) // neither the euid nor root
	if got := code(t, checkExecutableStat(&foreign)); got != "executable_unusable" {
		t.Fatal(got)
	}
	root := real
	root.Uid = 0
	mustNil(t, checkExecutableStat(&root)) // root is fine
}

func TestPublicConfigErrorsHaveNoWrappedCause(t *testing.T) {
	ws := newWorkspace(t)
	missing := filepath.Join(ws.base, "missing-"+secret)
	newErr := func(exe, session string) error { _, err := New(exe, session, ws.sha, testProfile{}); return err }
	_, _, hashErr := HashAndStat(missing, time.Time{})
	_, _, dirErr := HashAndStat(ws.bin, time.Time{})
	sumErr := func() error { _, err := SHA256File(missing); return err }()
	calls := map[string]error{
		"CheckPrivateDirectory": CheckPrivateDirectory(missing), "CheckExecutableFile": CheckExecutableFile(missing),
		"SHA256File": sumErr, "HashAndStat": hashErr, "HashAndStat on a directory": dirErr,
		"unreal path":                           CheckPrivateDirectory(ws.session + "/../session"),
		"constructor with a missing executable": newErr(missing, ws.session),
		"constructor with a missing session":    newErr(ws.exe, missing),
	}
	for name, err := range calls {
		t.Run(name, func(t *testing.T) {
			ce, ok := err.(*ConfigError)
			if !ok {
				t.Fatalf("got %T", err)
			}
			if ce.Unwrap() != nil {
				t.Fatal("wraps a cause")
			}
		})
	}
}

func TestAnInvalidProfileIsRefused(t *testing.T) {
	ws := newWorkspace(t)
	_, err := New(ws.exe, ws.session, ws.sha, nil)
	if got := code(t, err); got != "profile_invalid" {
		t.Fatal(got)
	}
}

func TestInvalidExecutablesAreRejected(t *testing.T) {
	ws := newWorkspace(t)
	link := filepath.Join(ws.base, "exe-link")
	mustNil(t, os.Symlink(ws.exe, link))
	mk := func(name string, mode os.FileMode) string {
		p := filepath.Join(ws.bin, name)
		copyExe(t, p, mode)
		return p
	}
	writable, ownGroup, plain := mk("writable", 0o702), mk("own-group", 0o770), mk("plain", 0o600)
	setuid := mk("setuid", 0o700|os.ModeSetuid) // a setuid binary is never run
	cases := map[string]string{
		"setuid": setuid, "relative": "sentinel", "symlink": link, "other writable": writable, "not executable": plain,
		"missing": filepath.Join(ws.bin, "missing"), "directory": ws.bin,
		"unnormalized": ws.bin + "/./sentinel", "dotdot": ws.bin + "/../bin/sentinel",
	}
	for name, path := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := New(path, ws.session, ws.sha, testProfile{})
			code(t, err)
		})
	}
	for _, mode := range []os.FileMode{0o720, 0o770, 0o702, 0o707, 0o777} {
		mustNil(t, os.Chmod(ws.bin, mode))
		if got := code(t, CheckExecutableFile(ws.exe)); got != "ancestor_writable" {
			t.Fatalf("bin mode %o: %s", mode, got)
		}
	}
	mustNil(t, os.Chmod(ws.bin, 0o700))
	mustNil(t, CheckExecutableFile(ws.exe))
	// a group-writable executable is rejected even when the group equals the caller's group
	if got := code(t, CheckExecutableFile(ownGroup)); got != "executable_mode" {
		t.Fatal(got)
	}
	mustNil(t, os.Chmod(ownGroup, 0o750))
	mustNil(t, CheckExecutableFile(ownGroup)) // group-readable and executable but not writable: accepted
}

func TestInvalidPinsAndMaxTimeoutsAreRejected(t *testing.T) {
	ws := newWorkspace(t)
	for _, pin := range []string{"", strings.Repeat("A", 64), strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("g", 64)} {
		_, err := New(ws.exe, ws.session, pin, testProfile{})
		if got := code(t, err); got != "pin_invalid" {
			t.Fatalf("pin %q: %s", pin, got)
		}
	}
	for _, bad := range []time.Duration{0, -time.Second, MaxTimeoutCeiling + time.Second} {
		_, err := New(ws.exe, ws.session, ws.sha, testProfile{}, WithMaxTimeout(bad))
		if got := code(t, err); got != "max_timeout_invalid" {
			t.Fatalf("max %v: %s", bad, got)
		}
	}
}

func TestSHA256FileStreamsAndNeverFollowsSymlinks(t *testing.T) {
	ws := newWorkspace(t)
	if got, err := SHA256File(ws.exe); err != nil || got != ws.sha {
		t.Fatal(got, err)
	}
	link := filepath.Join(ws.bin, "to-exe")
	mustNil(t, os.Symlink(ws.exe, link))
	_, err := SHA256File(link)
	code(t, err)
}

// -- the process boundary ------------------------------------------------------------------------------
func TestSuccessReturnsExactBytesAndIsNeverContained(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	payload := "\x00\xff value \r\n\n\xc3\xa9"
	ws.scenario(map[string]any{"stdout": []byte(payload), "stderr": []byte("warn\n"), "exit": 0})
	out := ws.run(r)
	assertParts(t, out, exited(0, payload, "warn\n"))
}

func TestNonzeroAndSignalExitsAreExitedWithThatCode(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	ws.scenario(map[string]any{"exit": 3, "stderr": []byte("E\n")})
	assertParts(t, ws.run(r), exited(3, "", "E\n"))
	ws.scenario(map[string]any{"signal": 9})
	out := ws.run(r)
	if out.Termination != "exited" || out.ExitCode == nil || *out.ExitCode != -9 || out.Contained {
		t.Fatalf("%+v", out)
	}
}

func TestDefaultScenarioEchoesTheItemID(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	assertParts(t, ws.run(r, argvOf(viewArgv(ws.exe, "S-1", "a/b+c=d:e~f._-", "--field=password"))), exited(0, "VAL:a/b+c=d:e~f._-\n", ""))
	out := ws.run(r, argvOf(viewArgv(ws.exe, "-S", "-dash", "--field=password")))
	if string(out.Stdout) != "VAL:-dash\n" {
		t.Fatalf("%q", out.Stdout)
	}
	long := strings.Repeat("x", 512)
	out = ws.run(r, argvOf(viewArgv(ws.exe, "S-1", long, "--output=json")))
	if string(out.Stdout) != "VAL:"+long+"\n" {
		t.Fatal("long id")
	}
}

func TestOverflowIsLimitAndNeverExited(t *testing.T) {
	cases := map[string]struct {
		flood map[string]any
		opts  []specOpt
		out   int
		err   int
	}{
		"stdout": {map[string]any{"stream": "out", "bytes": 70000}, []specOpt{stdoutLimit(1000)}, 1000, 1 << 16},
		"stderr": {map[string]any{"stream": "err", "bytes": 70000}, []specOpt{stderrLimit(1000)}, 1 << 20, 1000},
		"both":   {map[string]any{"stream": "both", "bytes": 70000}, []specOpt{stdoutLimit(1000), stderrLimit(1000)}, 1000, 1000},
		"large":  {map[string]any{"stream": "out", "bytes": 3 << 20}, []specOpt{stdoutLimit(1 << 20)}, 1 << 20, 1 << 16},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			ws := newWorkspace(t)
			r := ws.runner()
			ws.scenario(map[string]any{"flood": c.flood, "record": "rec.json"})
			started := time.Now()
			out := ws.run(r, c.opts...)
			if time.Since(started) > 8*time.Second {
				t.Fatal("too slow")
			}
			if out.Termination != "limit" || out.ExitCode != nil || out.Contained {
				t.Fatalf("%+v", partsOf(out))
			}
			if len(out.Stdout) > c.out+1 || len(out.Stderr) > c.err+1 {
				t.Fatalf("kept %d and %d bytes", len(out.Stdout), len(out.Stderr))
			}
			if !isDead(ws.pid("rec.json", "pid"), 3*time.Second) {
				t.Fatal("the process survived")
			}
		})
	}
}

func TestExactLimitBoundary(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	for _, stream := range []string{"stdout", "stderr"} {
		for _, c := range []struct {
			size int
			want string
		}{{99, "exited"}, {100, "exited"}, {101, "limit"}} {
			ws.scenario(map[string]any{stream: bytes.Repeat([]byte("y"), c.size)})
			opt := stdoutLimit(100)
			if stream == "stderr" {
				opt = stderrLimit(100)
			}
			out := ws.run(r, opt)
			if out.Termination != c.want {
				t.Fatalf("%s %d: %s", stream, c.size, out.Termination)
			}
			if c.want == "exited" {
				got := out.Stdout
				if stream == "stderr" {
					got = out.Stderr
				}
				if len(got) != c.size {
					t.Fatalf("kept %d of %d", len(got), c.size)
				}
			}
		}
	}
	ws.scenario(map[string]any{})
	if out := ws.run(r, stdoutLimit(0), stderrLimit(0)); out.Termination != "exited" {
		t.Fatal(out.Termination)
	}
	ws.scenario(map[string]any{"stdout": []byte("z")})
	if out := ws.run(r, stdoutLimit(0)); out.Termination != "limit" {
		t.Fatal(out.Termination)
	}
}

func TestHangTimesOutWithinTheDeadlinePlusBoundedReap(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	ws.scenario(map[string]any{"sleep": 30, "record": "rec.json", "children": []any{map[string]any{"kind": "closed", "pidfile": "child.json"}}})
	started := time.Now()
	out := ws.run(r, timeoutOf(1500*time.Millisecond))
	if time.Since(started) > 4*time.Second {
		t.Fatal("too slow")
	}
	if out.Termination != "timeout" || out.ExitCode != nil || out.Contained {
		t.Fatalf("%+v", partsOf(out))
	}
	if !isDead(ws.pid("rec.json", "pid"), 3*time.Second) || !isDead(ws.pid("child.json", "pid"), 3*time.Second) { // same group
		t.Fatal("the group survived")
	}
}

func TestPipeHolderGetsAShortFiniteDrainGraceThenTimeout(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	ws.scenario(map[string]any{"stdout": []byte("partial"), "children": []any{map[string]any{"kind": "hold", "pidfile": "child.json"}}})
	started := time.Now()
	out := ws.run(r, timeoutOf(20*time.Second))
	if out.Termination != "timeout" || out.ExitCode != nil || out.Contained || time.Since(started) > 6*time.Second {
		t.Fatalf("%+v after %v", partsOf(out), time.Since(started))
	}
	if !isDead(ws.pid("child.json", "pid"), 3*time.Second) {
		t.Fatal("the pipe holder survived")
	}
}

func TestDescendantThatClosedItsPipesIsKilledAfterANormalExit(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	ws.scenario(map[string]any{"stdout": []byte("ok\n"), "children": []any{map[string]any{"kind": "closed", "pidfile": "child.json"}}})
	assertParts(t, ws.run(r), exited(0, "ok\n", ""))
	if !isDead(ws.pid("child.json", "pid"), 3*time.Second) {
		t.Fatal("the descendant survived")
	}
}

func TestSetsidEscapeeSurvivesAndContainmentStaysFalse(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	ws.scenario(map[string]any{"record": "rec.json", "stdout": []byte("ok\n"),
		"children": []any{map[string]any{"kind": "setsid", "pidfile": "child.json", "lifetime": 60}}})
	out := ws.run(r)
	child := ws.pid("child.json", "pid")
	t.Cleanup(func() { kill9(child) })
	assertParts(t, out, exited(0, "ok\n", "")) // residual: documented, not contained
	if ws.pid("child.json", "sid") != child || ws.pid("child.json", "pgid") == ws.pid("rec.json", "pgid") {
		t.Fatal("the child is not an escapee")
	}
	if s := pidState(child); s == "" || s == "Z" {
		t.Fatalf("the escapee is gone (%q)", s)
	}
}

func TestExceptionDuringSupervisionStillKillsAndReapsTheGroup(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	ws.scenario(map[string]any{"sleep": 30})
	spy := installSpy(t, 0)
	patch(t, &hookAfterStart, func() error { panic(secret) })
	out := ws.run(r)
	// the process did start, so it is reported as lost ("timeout"), never as "spawn_failed" (nothing ran)
	assertParts(t, out, timeoutParts)
	pids := spy.pidList()
	if len(pids) != 1 || !waitReaped(pids[0], 3*time.Second) {
		t.Fatalf("pids %v", pids)
	}
}

var hostile = map[string]string{
	"PROTON_PASS_KEY_PROVIDER": "env", "PROTON_PASS_ENCRYPTION_KEY": secret, "PASS_LOG_LEVEL": "trace", "RUST_LOG": "trace",
	"HTTP_PROXY": "http://127.0.0.1:1", "SSH_AUTH_SOCK": "/nonexistent", "XDG_RUNTIME_DIR": "/nonexistent",
	"XDG_CONFIG_HOME": "/nonexistent", "PROTON_PASS_SESSION_DIR": "/nonexistent", "HOME": "/nonexistent",
	"LD_PRELOAD": "/nonexistent", "PATH": "/nonexistent",
}

func TestChildEnvironmentIsExactlyTheProfilesWithAHostileParentEnvironment(t *testing.T) {
	// a descriptor inherited without close-on-exec, as a supervisor may leave one, must not reach the child
	leak, err := syscall.Open("/dev/null", syscall.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(leak) })
	ws := newWorkspace(t)
	r := ws.runner()
	for k, v := range hostile {
		t.Setenv(k, v)
	}
	ws.scenario(map[string]any{"record": "rec.json"})
	if out := ws.run(r); out.Termination != "exited" {
		t.Fatal(partsOf(out))
	}
	rec := ws.readJSON("rec.json")
	sd := ws.session
	env := rec["env"].(map[string]any)
	if len(env) != 3 || env["PROTON_PASS_SESSION_DIR"] != sd || env["PASS_LOG_LEVEL"] != "off" || env["HOME"] != sd {
		t.Fatalf("env %v", env)
	}
	argv := rec["argv"].([]any)
	for i, a := range defView(ws.exe)[1:] {
		if argv[i+1] != a {
			t.Fatalf("argv %v", argv)
		}
	}
	if rec["cwd"] != "/" || rec["stdin"] != "" { // stdin is closed (/dev/null): immediate EOF
		t.Fatalf("cwd %v stdin %q", rec["cwd"], rec["stdin"])
	}
	if fds := rec["fds"]; fds != nil && len(fds.([]any)) != 0 { // nothing inherited beyond 0, 1, 2
		t.Fatalf("fds %v %v", fds, rec["fd_links"])
	}
	if rec["pgid"] != rec["pid"] || rec["sid"] != rec["pid"] || int(rec["pgid"].(float64)) == syscall.Getpgrp() {
		t.Fatal("not an own session and group")
	}
}

func TestConcurrentCallsOnOneRunnerNeverMixValues(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	for round := 0; round < 2; round++ {
		results := make([]contract.ProcessOutcome, 12)
		var wg sync.WaitGroup
		for i := range results {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results[i] = ws.run(r, argvOf(viewArgv(ws.exe, "S-1", "I-"+itoa(i), "--field=password")))
			}()
		}
		wg.Wait()
		for i, out := range results {
			assertParts(t, out, exited(0, "VAL:I-"+itoa(i)+"\n", ""))
		}
	}
}

func TestWrongTimeoutBudgetIsEnforcedPerRunnerMaximum(t *testing.T) {
	ws := newWorkspace(t)
	short := ws.runner(WithMaxTimeout(2 * time.Second))
	assertRefused(t, ws.run(short, timeoutOf(3*time.Second)))
	if out := ws.run(short, timeoutOf(2*time.Second)); out.Termination != "exited" {
		t.Fatal(partsOf(out))
	}
}

func TestProbeVersionRunsOnlyTheVersionArgvWithSmallLimits(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	line := "Proton Pass CLI 1.2.3 (abcdef0)\n"
	ws.scenario(map[string]any{"version_stdout": []byte(line), "record": "rec.json"})
	assertParts(t, r.ProbeVersion(10*time.Second), exited(0, line, ""))
	argv := ws.readJSON("rec.json")["argv"].([]any)
	if len(argv) != 2 || argv[0] != ws.exe || argv[1] != "--version" {
		t.Fatalf("%v", argv)
	}
	ws.scenario(map[string]any{"version_stdout": bytes.Repeat([]byte("v"), 4097)})
	if out := r.ProbeVersion(10 * time.Second); out.Termination != "limit" {
		t.Fatal(out.Termination)
	}
	for _, bad := range []time.Duration{0, -time.Second, 301 * time.Second} {
		assertRefused(t, r.ProbeVersion(bad))
	}
}

func TestNoSentinelInStringErrorTextOrOutcomeFields(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	ws.scenario(map[string]any{"stdout": []byte(secret), "stderr": []byte(secret), "exit": 1})
	out := ws.run(r)
	if strings.Contains(sprint(r)+sprintv(r), secret) {
		t.Fatal("the runner shows the output")
	}
	if string(out.Stdout) != secret { // carried only in the byte fields
		t.Fatal("output lost")
	}
	patch(t, &hookAfterStart, func() error { panic(secret) })
	refusedOut := ws.run(r)
	if strings.Contains(sprintv(refusedOut), secret) {
		t.Fatal("a refusal carries text")
	}
}
