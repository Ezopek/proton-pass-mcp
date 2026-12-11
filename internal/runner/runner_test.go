//go:build linux || darwin

package runner

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// Translation of process_tests/test_runner.py: refusals, the finite time bound, post-spawn protection and stdin.

// -- refusals ------------------------------------------------------------------------------------------
func refusalSetup(t *testing.T) (*workspace, *Runner) {
	ws := newWorkspace(t)
	r := ws.runner()
	ws.scenario(map[string]any{"record": "ran.json", "stdout": []byte("never\n")})
	return ws, r
}

func assertNothingRan(t *testing.T, ws *workspace, out contract.ProcessOutcome) {
	t.Helper()
	assertRefused(t, out)
	if ws.exists("ran.json") {
		t.Fatal("the executable ran")
	}
}

func TestForeignExecutableAndSessionDirectory(t *testing.T) {
	ws, r := refusalSetup(t)
	other := filepath.Join(ws.bin, "other")
	copyExe(t, other, 0o700)
	assertNothingRan(t, ws, ws.run(r, argvOf(defView(other))))
	elsewhere := privateDir(t, filepath.Join(ws.base, "elsewhere"))
	assertNothingRan(t, ws, ws.run(r, sessionOf(elsewhere)))
	assertNothingRan(t, ws, ws.run(r, sessionOf(ws.session+"/")))
	assertNothingRan(t, ws, r.Run(contract.ProcessSpec{}))
}

func TestInvalidArgvShapesAndAlphabet(t *testing.T) {
	ws, r := refusalSetup(t)
	exe := ws.exe
	good := defView(exe)
	listing := listArgv(exe, "S-1")
	with := func(a []string, more ...string) []string { return append(append([]string{}, a...), more...) }
	cases := map[string][]string{
		"extra arg": with(good, "--x"), "command substitution": viewArgv(exe, "$(id)", "I-1", "--field=password"),
		"backtick": viewArgv(exe, "S-1", "`id`", "--field=password"), "newline": viewArgv(exe, "S\n1", "I-1", "--field=password"),
		"nul": viewArgv(exe, "S-1", "I\x001", "--field=password"), "semicolon": viewArgv(exe, "S-1", "a;b", "--field=password"),
		"space": viewArgv(exe, "S-1", "a b", "--field=password"), "unicode": viewArgv(exe, "S-1", "é", "--field=password"),
		"trailing newline": viewArgv(exe, "S-1", "I\n", "--field=password"),
		"too long id":      viewArgv(exe, "S-1", strings.Repeat("x", 513), "--field=password"),
		"empty id":         viewArgv(exe, "S-1", "", "--field=password"), "empty share": viewArgv(exe, "", "I-1", "--field=password"),
		"field slash": viewArgv(exe, "S-1", "I-1", "--field=a/b"), "field long": viewArgv(exe, "S-1", "I-1", "--field="+strings.Repeat("f", 65)),
		"field empty": viewArgv(exe, "S-1", "I-1", "--field="), "output text": viewArgv(exe, "S-1", "I-1", "--output=text"),
		"show secrets": viewArgv(exe, "S-1", "I-1", "--show-secrets"), "empty": {}, "login": {exe, "login"},
		"version via run": {exe, "--version"}, "bare exe": {exe},
		"split option":    {exe, "item", "list", "--share-id", "S-1", "--output=json"},
		"edit":            {exe, "item", "edit", "--share-id=S-1", "--output=json"},
		"swapped":         {exe, "item", "view", "--item-id=I-1", "--share-id=S-1", "--field=password"},
		"list with field": {exe, "item", "list", "--share-id=S-1", "--field=password"},
		"missing last":    good[:len(good)-1], "uppercase option": {exe, "item", "list", "--SHARE-ID=S-1", "--output=json"},
	}
	for name, argv := range cases {
		t.Run(name, func(t *testing.T) { assertNothingRan(t, ws, ws.run(r, argvOf(argv))) })
	}
	if out := ws.run(r, argvOf(listing)); out.Termination != "exited" { // the allowed shapes do run
		t.Fatal(partsOf(out))
	}
	if out := ws.run(r, argvOf(viewArgv(exe, "S-1", "I-1", "--output=json"))); out.Termination != "exited" {
		t.Fatal(partsOf(out))
	}
}

func TestInvalidLimitsAndTimeouts(t *testing.T) {
	ws, r := refusalSetup(t)
	for _, bad := range []int{-1, MaxStreamLimit + 1} {
		assertNothingRan(t, ws, ws.run(r, stdoutLimit(bad)))
		assertNothingRan(t, ws, ws.run(r, stderrLimit(bad)))
	}
	for _, bad := range []time.Duration{0, -time.Second, 300*time.Second + time.Millisecond, 1000000 * time.Second} {
		assertNothingRan(t, ws, ws.run(r, timeoutOf(bad)))
	}
	if out := ws.run(r, stdoutLimit(MaxStreamLimit), stderrLimit(0), timeoutOf(300*time.Second)); out.Termination != "exited" {
		t.Fatal(partsOf(out))
	}
}

func TestHashMismatchVanishedAndChangedBinary(t *testing.T) {
	ws, r := refusalSetup(t)
	other := sha256.Sum256([]byte("other"))
	wrong, err := New(ws.exe, ws.session, hex.EncodeToString(other[:]), testProfile{})
	mustNil(t, err)
	assertNothingRan(t, ws, wrong.Run(ws.spec()))
	if out := ws.run(r); out.Termination != "exited" { // the right pin runs (and fills the digest cache)
		t.Fatal(partsOf(out))
	}
	mustNil(t, os.Remove(filepath.Join(ws.session, "ran.json")))
	f, err := os.OpenFile(ws.exe, os.O_RDWR, 0) // same size, different content: the cache must not hide it
	mustNil(t, err)
	st, _ := f.Stat()
	last := make([]byte, 1)
	_, err = f.ReadAt(last, st.Size()-1)
	mustNil(t, err)
	last[0] ^= 1
	_, err = f.WriteAt(last, st.Size()-1)
	mustNil(t, err)
	mustNil(t, f.Close())
	assertNothingRan(t, ws, ws.run(r))
	mustNil(t, os.Remove(ws.exe))
	assertNothingRan(t, ws, ws.run(r))
}

func TestSessionDirectoryThatBecameInsecureOrASymlink(t *testing.T) {
	ws, r := refusalSetup(t)
	mustNil(t, os.Chmod(ws.session, 0o770))
	assertNothingRan(t, ws, ws.run(r))
	if st, _ := os.Lstat(ws.session); st.Mode().Perm() != 0o770 { // never chmod-ed by the runner
		t.Fatal("the mode was changed")
	}
	mustNil(t, os.Chmod(ws.session, 0o700))
	moved := ws.session + ".moved"
	mustNil(t, os.Rename(ws.session, moved))
	mustNil(t, os.Symlink(moved, ws.session))
	assertNothingRan(t, ws, ws.run(r))
	mustNil(t, os.Remove(ws.session))
	mustNil(t, os.Rename(moved, ws.session))
	if out := ws.run(r); out.Termination != "exited" {
		t.Fatal(partsOf(out))
	}
}

func TestSwapBetweenLstatAndOpenIsRefusedByThePostHashRecheck(t *testing.T) {
	ws, _ := refusalSetup(t)
	var real syscall.Stat_t
	mustNil(t, syscall.Lstat(ws.exe, &real))
	for name, change := range map[string]func(*syscall.Stat_t){
		"other inode":     func(s *syscall.Stat_t) { s.Ino++ },
		"setuid appeared": func(s *syscall.Stat_t) { s.Mode |= syscall.S_ISUID },
		"later ctime":     func(s *syscall.Stat_t) { bumpCtime(s) },
	} {
		t.Run(name, func(t *testing.T) {
			fresh := ws.runner() // empty digest cache
			fake := real
			change(&fake)
			patch(t, &hashFile, func(string, time.Time) (string, *syscall.Stat_t, error) { return ws.sha, &fake, nil })
			assertNothingRan(t, ws, fresh.Run(ws.spec()))
		})
	}
}

// -- finite caller time bound ---------------------------------------------------------------------------
type slowHash struct {
	hash.Hash
	pause time.Duration
}

func (s slowHash) Write(p []byte) (int, error) { time.Sleep(s.pause); return s.Hash.Write(p) }

func slowSha(t *testing.T, chunk int, pause time.Duration) {
	patch(t, &hashChunk, chunk)
	patch(t, &newHash, func() hash.Hash { return slowHash{sha256.New(), pause} })
}

func TestCallerGraceIsTheReapBoundPlusHalfASecond(t *testing.T) {
	if CallerGrace != ReapBound+500*time.Millisecond {
		t.Fatal(CallerGrace)
	}
}

func TestHashAndStatChecksTheDeadlineBetweenChunksAndFailsClosed(t *testing.T) {
	ws := newWorkspace(t)
	_, _, err := HashAndStat(ws.exe, time.Now().Add(-time.Second))
	if got := code(t, err); got != "deadline" {
		t.Fatal(got)
	}
	sum, _, err := HashAndStat(ws.exe, time.Now().Add(time.Minute))
	if err != nil || sum != ws.sha {
		t.Fatal(sum, err)
	}
	if sum, _, err := HashAndStat(ws.exe, time.Time{}); err != nil || sum != ws.sha { // no deadline: unchanged behaviour
		t.Fatal(sum, err)
	}
}

func TestSlowCooperativeHashingIsCutAtTheDeadlineAndNothingSpawns(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	spy := installSpy(t, 0)
	slowSha(t, 1<<16, 50*time.Millisecond)
	started := time.Now()
	out := ws.run(r, timeoutOf(time.Second))
	if time.Since(started) > bound(time.Second) {
		t.Fatal("not bounded")
	}
	assertParts(t, out, timeoutParts)
	if spy.count() != 0 {
		t.Fatal("spawned")
	}
}

func TestNonCooperativeBlockedVerificationIsBoundedAndNeverSpawnsAfterwards(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	gate, open := hold(t)
	entered := make(chan struct{}, 4)
	patch(t, &hashFile, func(p string, _ time.Time) (string, *syscall.Stat_t, error) {
		entered <- struct{}{}
		<-gate
		return HashAndStat(p, time.Time{}) // once released, verification completes normally and without a deadline
	})
	spy := installSpy(t, 0)
	started := time.Now()
	out := ws.run(r, timeoutOf(500*time.Millisecond))
	elapsed := time.Since(started)
	if len(entered) == 0 {
		t.Fatal("verification never started")
	}
	assertParts(t, out, timeoutParts)
	if elapsed > bound(500*time.Millisecond) {
		t.Fatal("not bounded")
	}
	open() // the lingering worker now returns: it must neither spawn nor leak
	time.Sleep(time.Second)
	if spy.count() != 0 {
		t.Fatal("spawned")
	}
}

func TestSlowSpawnReturnsTimeoutInBoundAndTheLateProcessIsKilledAndReaped(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	ws.scenario(map[string]any{"sleep": 30})
	timeout := 500 * time.Millisecond
	spy := installSpy(t, timeout+CallerGrace+3*time.Second)
	started := time.Now()
	out := ws.run(r, timeoutOf(timeout))
	elapsed := time.Since(started)
	assertParts(t, out, timeoutParts) // never spawn_failed: a spawn is coming
	if elapsed > bound(timeout) {
		t.Fatal("not bounded")
	}
	pid := spy.waitPid(8 * time.Second)
	if pid == 0 || !waitReaped(pid, 6*time.Second) {
		t.Fatalf("late pid %d", pid)
	}
	if spy.count() != 1 {
		t.Fatal(spy.count())
	}
}

func TestProbeVersionHasTheSameBoundAndCleansUpALateProcess(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	ws.scenario(map[string]any{"sleep": 30})
	timeout := 500 * time.Millisecond
	spy := installSpy(t, timeout+CallerGrace+3*time.Second)
	started := time.Now()
	out := r.ProbeVersion(timeout)
	assertParts(t, out, timeoutParts)
	if time.Since(started) > bound(timeout) {
		t.Fatal("not bounded")
	}
	pid := spy.waitPid(8 * time.Second)
	if pid == 0 || !waitReaped(pid, 6*time.Second) {
		t.Fatalf("late pid %d", pid)
	}
}

func TestProbeVersionWithSlowHashingNeverSpawns(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	spy := installSpy(t, 0)
	slowSha(t, 1<<16, 50*time.Millisecond)
	started := time.Now()
	out := r.ProbeVersion(time.Second)
	assertParts(t, out, timeoutParts)
	if time.Since(started) > bound(time.Second) || spy.count() != 0 {
		t.Fatal("not bounded or spawned")
	}
}

func TestPositiveControlSlowButInBudgetHashingStillSucceeds(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	st, _ := os.Stat(ws.exe)
	slowSha(t, int(st.Size())/8+1, 20*time.Millisecond) // about eight slow chunks
	out := ws.run(r, argvOf(viewArgv(ws.exe, "S-1", "I-9", "--field=password")), timeoutOf(20*time.Second))
	assertParts(t, out, exited(0, "VAL:I-9\n", ""))
}

func TestPositiveControlSlowButInBudgetSpawnStillSucceeds(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	spy := installSpy(t, 500*time.Millisecond)
	out := ws.run(r, argvOf(viewArgv(ws.exe, "S-1", "I-8", "--field=password")), timeoutOf(20*time.Second))
	assertParts(t, out, exited(0, "VAL:I-8\n", ""))
	if spy.count() != 1 {
		t.Fatal(spy.count())
	}
}

func TestTheSlotIsReleasedLastAfterTheOutcomeIsPublishedAndTheWorkerHasFinished(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	pool := newPool(2)
	patch[slotPool](t, &workerSlots, pool)
	var captured *call
	patch(t, &hookBeforeSupervise, func(c *call, _ time.Time) { captured = c })
	type seen struct{ outcome, done bool }
	var released []seen
	pool.onFree = func() {
		captured.mu.Lock()
		o := captured.outcome != nil
		captured.mu.Unlock()
		select {
		case <-captured.done:
			released = append(released, seen{o, true})
		default:
			released = append(released, seen{o, false})
		}
	}
	if out := ws.run(r); out.Termination != "exited" { // Run waits for the worker's last act
		t.Fatal(partsOf(out))
	}
	if len(released) != 1 || released[0] != (seen{true, true}) { // outcome stored and done set BEFORE the capacity came back
		t.Fatalf("%v", released)
	}
}

func TestAnUnreapedLeaderKeepsItsSlotUntilItIsReaped(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	patch[slotPool](t, &workerSlots, newPool(1))
	patch(t, &reapWait, 200*time.Millisecond)
	spy := installSpy(t, 0)
	var stuck atomic.Bool
	stuck.Store(true)
	realKill := killGroup
	patch(t, &killGroup, func(pgid int) { // the leader survives SIGKILL (stuck): the wait times out
		if !stuck.Load() {
			realKill(pgid)
		}
	})
	ws.scenario(map[string]any{"sleep": 30})
	out := ws.run(r, timeoutOf(500*time.Millisecond))
	assertParts(t, out, timeoutParts)
	pids := spy.pidList()
	if len(pids) != 1 {
		t.Fatal(pids)
	}
	leader := pids[0]
	if pidState(leader) != "S" { // genuinely alive and not reaped
		t.Fatalf("state %q", pidState(leader))
	}
	started := time.Now()
	assertRefused(t, ws.run(r, timeoutOf(500*time.Millisecond))) // the slot is still held by the unreaped leader
	if time.Since(started) > time.Second || spy.count() != 1 {
		t.Fatal("the refusal waited or a process started")
	}
	stuck.Store(false)
	mustNil(t, syscall.Kill(-leader, syscall.SIGKILL)) // now the leader really dies
	ws.noScenario()
	end := time.Now().Add(8 * time.Second)
	var result contract.ProcessOutcome
	for time.Now().Before(end) { // the reaper frees the slot as soon as the leader is gone
		if result = ws.run(r, timeoutOf(5*time.Second)); result.Termination == "exited" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if result.Termination != "exited" {
		t.Fatalf("capacity never came back: %+v", partsOf(result))
	}
	if pidState(leader) != "" { // reaped, not left a zombie
		t.Fatalf("state %q", pidState(leader))
	}
}

func TestAChildStartedButNotYetPublishedIsAVisibleLimitThatEndsWhenTheStartReturns(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	patch[slotPool](t, &workerSlots, newPool(1))
	gate, open := hold(t)
	var mu sync.Mutex
	var forked []int
	patch(t, &startProcess, func(name string, argv []string, attr *os.ProcAttr) (*os.Process, error) {
		p, err := os.StartProcess(name, argv, attr)
		if err == nil {
			mu.Lock()
			forked = append(forked, p.Pid)
			mu.Unlock()
			<-gate // the start "has not returned yet"
		}
		return p, err
	})
	t.Cleanup(func() { // never leaks a child, even when an assertion below fails
		mu.Lock()
		for _, pid := range forked {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		}
		mu.Unlock()
		open()
	})
	ws.scenario(map[string]any{"sleep": 30})
	started := time.Now()
	out := ws.run(r, timeoutOf(500*time.Millisecond))
	assertParts(t, out, timeoutParts) // an unknown outcome, not spawn_failed
	if time.Since(started) > bound(500*time.Millisecond) {
		t.Fatal("not bounded")
	}
	mu.Lock()
	pids := append([]int(nil), forked...)
	mu.Unlock()
	if len(pids) != 1 {
		t.Fatal(pids)
	}
	if s := pidState(pids[0]); s != "S" && s != "R" { // the limit: the unpublished child is alive and out of the caller's reach
		t.Fatalf("state %q", s)
	}
	assertRefused(t, ws.run(r, timeoutOf(500*time.Millisecond))) // and the stuck worker keeps its capacity slot
	open()                                                       // the start returns: the late child is published, killed and reaped by the worker
	if !waitReaped(pids[0], 6*time.Second) {
		t.Fatal("the late child was not reaped")
	}
	ws.noScenario()
	end := time.Now().Add(8 * time.Second)
	for {
		if ws.run(r, timeoutOf(5*time.Second)).Termination == "exited" {
			break // capacity came back once the worker had finished
		}
		if time.Now().After(end) {
			t.Fatal("capacity was never released")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestTheAdmissionPoolIsSharedByEveryRunnerInstance(t *testing.T) {
	if MaxActiveWorkers != 16 {
		t.Fatal(MaxActiveWorkers)
	}
	if _, ok := workerSlots.(chanPool); !ok || cap(workerSlots.(chanPool)) != MaxActiveWorkers {
		t.Fatal("the default pool is not the process-wide one")
	}
	ws, other := newWorkspace(t), newWorkspace(t)
	r1, r2 := ws.runner(), other.runner() // a second, independent instance
	gate, open := hold(t)
	entered := make(chan struct{}, 4)
	patch(t, &hashFile, func(p string, _ time.Time) (string, *syscall.Stat_t, error) {
		entered <- struct{}{}
		<-gate
		return HashAndStat(p, time.Time{})
	})
	spy := installSpy(t, 0)
	patch[slotPool](t, &workerSlots, newPool(1))
	go ws.run(r1, timeoutOf(200*time.Millisecond))
	select {
	case <-entered: // the only slot is held by a stuck worker of r1
	case <-time.After(5 * time.Second):
		t.Fatal("never entered")
	}
	time.Sleep(bound(200*time.Millisecond) + 500*time.Millisecond)
	assertRefused(t, other.run(r2, timeoutOf(200*time.Millisecond))) // the other instance shares the pool
	open()
	time.Sleep(500 * time.Millisecond)
	if spy.count() != 0 {
		t.Fatal("spawned")
	}
}

func TestCallerKillsAPublishedProcessWhenTheWorkerHangsAfterSpawn(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	gate, open := hold(t)
	ws.scenario(map[string]any{"sleep": 30})
	spy := installSpy(t, 0)
	patch(t, &hookAfterStart, func() error { <-gate; return nil }) // supervision hangs, non-cooperatively, after publication
	started := time.Now()
	out := ws.run(r, timeoutOf(500*time.Millisecond))
	assertParts(t, out, timeoutParts)
	if time.Since(started) > bound(500*time.Millisecond) {
		t.Fatal("not bounded")
	}
	pids := spy.pidList()
	if len(pids) != 1 || !isDead(pids[0], 3*time.Second) { // killed by the CALLER while the worker is still blocked
		t.Fatalf("pids %v", pids)
	}
	open()
	if !waitReaped(pids[0], 6*time.Second) { // the released worker then reaps it
		t.Fatal("not reaped")
	}
}

func TestAWorkerPausedBeforeTheStartNeverSpawnsOnceTheCallerAbandoned(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	spy := installSpy(t, 0)
	patch(t, &hookBeforeSupervise, func(c *call, _ time.Time) {
		for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			c.mu.Lock()
			a := c.abandoned
			c.mu.Unlock()
			if a {
				return
			}
		}
	})
	started := time.Now()
	out := ws.run(r, timeoutOf(500*time.Millisecond))
	assertParts(t, out, timeoutParts)
	if time.Since(started) > bound(500*time.Millisecond) {
		t.Fatal("not bounded")
	}
	time.Sleep(time.Second) // the released worker reaches the supervisor boundary and must refuse
	if spy.count() != 0 {
		t.Fatal("spawned")
	}
}

func TestAWorkerPausedBeforeTheStartNeverSpawnsOnceTheDeadlinePassed(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	spy := installSpy(t, 0)
	patch(t, &hookBeforeSupervise, func(_ *call, deadline time.Time) {
		for end := time.Now().Add(8 * time.Second); time.Now().Before(end) && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		}
	})
	out := ws.run(r, timeoutOf(500*time.Millisecond)) // the worker proceeds just after the deadline, before the caller gives up
	assertParts(t, out, timeoutParts)
	if spy.count() != 0 {
		t.Fatal("spawned")
	}
}

func TestStuckWorkersKeepTheirAdmissionSlotAndLaterCallsFailClosed(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	gate, open := hold(t)
	entered := make(chan struct{}, 8)
	patch(t, &hashFile, func(p string, _ time.Time) (string, *syscall.Stat_t, error) {
		entered <- struct{}{}
		<-gate
		return HashAndStat(p, time.Time{})
	})
	const slots = 3
	patch[slotPool](t, &workerSlots, newPool(slots))
	spy := installSpy(t, 0)
	results := make([]contract.ProcessOutcome, slots)
	var wg sync.WaitGroup
	for i := 0; i < slots; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); results[i] = ws.run(r, timeoutOf(200*time.Millisecond)) }()
	}
	for i := 0; i < slots; i++ {
		select {
		case <-entered: // every slot is held by a stuck worker
		case <-time.After(5 * time.Second):
			t.Fatal("a worker never entered")
		}
	}
	wg.Wait()
	for _, out := range results {
		assertParts(t, out, timeoutParts)
	}
	started := time.Now()
	assertRefused(t, ws.run(r, timeoutOf(200*time.Millisecond))) // the abandoned workers still occupy all slots
	if time.Since(started) > time.Second {
		t.Fatal("the refusal waited")
	}
	select {
	case <-entered:
		t.Fatal("a fourth worker was started")
	case <-time.After(300 * time.Millisecond):
	}
	open() // the stuck workers return, notice they were abandoned and release their slots
	end := time.Now().Add(8 * time.Second)
	for {
		if ws.run(r, timeoutOf(5*time.Second)).Termination == "exited" {
			break
		}
		if time.Now().After(end) {
			t.Fatal("capacity was never released")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if spy.count() != 1 {
		t.Fatal(spy.count())
	}
}

func TestHashAndStatRefusesAFifoAndADirectoryWithoutBlocking(t *testing.T) {
	ws := newWorkspace(t)
	fifo := filepath.Join(ws.base, "fifo")
	mustNil(t, syscall.Mkfifo(fifo, 0o600))
	for name, path := range map[string]string{"fifo": fifo, "directory": ws.bin} {
		t.Run(name, func(t *testing.T) {
			got := make(chan string, 1)
			go func() { _, _, err := HashAndStat(path, time.Time{}); got <- code(t, err) }()
			select {
			case c := <-got:
				if c != "executable_unusable" {
					t.Fatal(c)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("HashAndStat blocked")
			}
		})
	}
}

func TestFailureToStartTheWorkerIsSpawnFailedBecauseNothingRan(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	spy := installSpy(t, 0)
	patch[slotPool](t, &workerSlots, newPool(1))
	startWorkerReal := startWorker
	startWorker = func(func()) error { return os.ErrInvalid }
	out := ws.run(r)
	startWorker = startWorkerReal
	assertRefused(t, out)
	if spy.count() != 0 {
		t.Fatal("spawned")
	}
	// the admission slot taken for the failed start was given back: the single slot is usable again
	if out := ws.run(r, argvOf(viewArgv(ws.exe, "S-1", "I-3", "--field=password"))); string(out.Stdout) != "VAL:I-3\n" {
		t.Fatal(partsOf(out))
	}
	if spy.count() != 1 {
		t.Fatal(spy.count())
	}
}

// -- post-spawn protection ----------------------------------------------------------------------------
func TestFailuresRightAfterTheStartAreTimeoutsAndTheProcessIsKilledAndReaped(t *testing.T) {
	for name, mode := range map[string]string{"error": "error", "panic": "panic"} {
		t.Run(name, func(t *testing.T) {
			ws := newWorkspace(t)
			r := ws.runner()
			ws.scenario(map[string]any{"sleep": 30})
			spy := installSpy(t, 0)
			patch(t, &hookAfterStart, func() error {
				if mode == "panic" {
					panic(secret)
				}
				return os.ErrInvalid
			})
			started := time.Now()
			out := ws.run(r, timeoutOf(10*time.Second))
			assertParts(t, out, timeoutParts)
			if time.Since(started) > 5*time.Second || strings.Contains(sprintv(out), secret) {
				t.Fatal("slow or leaky")
			}
			pids := spy.pidList()
			if len(pids) != 1 || !waitReaped(pids[0], 3*time.Second) {
				t.Fatal(pids)
			}
			ws.noScenario()
			// the version probe takes the same path
			ws.scenario(map[string]any{"sleep": 30})
			spy2 := installSpy(t, 0)
			assertParts(t, r.ProbeVersion(10*time.Second), timeoutParts)
			if p := spy2.pidList(); len(p) != 1 || !waitReaped(p[0], 3*time.Second) {
				t.Fatal(p)
			}
		})
	}
}

func TestAnExceptionEscapingTheSupervisorIsTimeoutAfterSpawnAndSpawnFailedBefore(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	ws.scenario(map[string]any{"sleep": 30})
	spy := installSpy(t, 0)
	// the cleanup itself fails after the group was killed and reaped
	patch(t, &hookAfterKill, func() { panic(secret) })
	out := ws.run(r, timeoutOf(500*time.Millisecond))
	assertParts(t, out, timeoutParts) // a process ran: never spawn_failed
	if strings.Contains(sprintv(out), secret) {
		t.Fatal("leak")
	}
	if p := spy.pidList(); len(p) != 1 || !waitReaped(p[0], 3*time.Second) {
		t.Fatal(p)
	}
	hookAfterKill = nil
	patch(t, &hashFile, func(string, time.Time) (string, *syscall.Stat_t, error) { panic(secret) }) // an unexpected failure before any spawn
	assertRefused(t, ws.run(ws.runner()))
}

func TestAStartThatItselfFailsIsSpawnFailedBecauseNothingStarted(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	patch(t, &startProcess, func(string, []string, *os.ProcAttr) (*os.Process, error) { return nil, &os.PathError{Op: secret} })
	out := ws.run(r)
	assertRefused(t, out)
	if strings.Contains(sprintv(out), secret) {
		t.Fatal("leak")
	}
}

// -- create: the content travels on stdin only -----------------------------------------------------------
var payload = []byte(`{"title": "T-SENTINEL", "password": "PW-STDIN-SENTINEL"}`)

func create(ws *workspace, r *Runner, in []byte, kind string, opts ...specOpt) contract.ProcessOutcome {
	return ws.run(r, append([]specOpt{argvOf(createArgv(ws.exe, kind, "S-1")), stdinOf(in)}, opts...)...)
}

func TestTheWholePayloadReachesTheChildAndNothingElseChanges(t *testing.T) {
	for _, data := range [][]byte{payload, bytes.Repeat([]byte("x"), 1000), bytes.Repeat([]byte("y"), 700*1024), []byte("zażółć")} {
		ws := newWorkspace(t)
		r := ws.runner()
		ws.scenario(map[string]any{"record": "rec.json", "stdin_mode": "all", "stdout": []byte("{}\n")})
		out := create(ws, r, data, "login")
		if out.Termination != "exited" || out.ExitCode == nil || *out.ExitCode != 0 {
			t.Fatal(partsOf(out))
		}
		rec := ws.readJSON("rec.json")
		sum := sha256.Sum256(data)
		if int(rec["stdin_len"].(float64)) != len(data) || rec["stdin_sha256"] != hex.EncodeToString(sum[:]) {
			t.Fatalf("size %d: the child got %v bytes", len(data), rec["stdin_len"])
		}
		argv := rec["argv"].([]any)
		for i, a := range createArgv(ws.exe, "login", "S-1")[1:] {
			if argv[i+1] != a {
				t.Fatalf("argv %v", argv)
			}
		}
		env := rec["env"].(map[string]any)
		if len(env) != 3 || env["HOME"] != ws.session || env["PASS_LOG_LEVEL"] != "off" || env["PROTON_PASS_SESSION_DIR"] != ws.session {
			t.Fatalf("env %v", env)
		}
		if strings.Contains(sprintv(rec["argv"])+sprintv(env), "PW-STDIN") {
			t.Fatal("the payload is in argv or env")
		}
	}
}

func TestBothKindsAreAllowedAndNothingElseMayCarryStdin(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	ws.scenario(map[string]any{"record": "ran.json", "stdin_mode": "all", "stdout": []byte("{}\n")})
	for _, kind := range []string{"login", "note"} {
		if out := create(ws, r, payload, kind); out.Termination != "exited" {
			t.Fatal(partsOf(out))
		}
	}
	for name, argv := range map[string][]string{"list": listArgv(ws.exe, "S-1"), "field view": defView(ws.exe),
		"json view": viewArgv(ws.exe, "S-1", "I-1", "--output=json")} {
		t.Run(name, func(t *testing.T) {
			ws.scenario(map[string]any{"record": "ran.json", "stdout": []byte("never\n")})
			_ = os.Remove(filepath.Join(ws.session, "ran.json"))
			assertNothingRan(t, ws, ws.run(r, argvOf(argv), stdinOf(payload)))
		})
	}
}

func TestACreateWithoutAPayloadAndMalformedCreatesAreRefusedAndRunNothing(t *testing.T) {
	ws, r := refusalSetup(t)
	exe := ws.exe
	more := func(a []string, m ...string) []string { return append(append([]string{}, a...), m...) }
	bad := map[string][]string{
		"alias kind": createArgv(exe, "alias", "S-1"), "other flag": {exe, "item", "create", "login", "--share-id=S-1", "--from-template=file.json"},
		"an output flag the source does not give create": more(createArgv(exe, "login", "S-1"), "--output=json"),
		"old json form":         {exe, "item", "create", "login", "--share-id=S-1", "--from-template=-", "--output=json"},
		"missing template flag": {exe, "item", "create", "login", "--share-id=S-1"},
		"split option":          {exe, "item", "create", "login", "--share-id", "S-1", "--from-template=-"},
		"bad share":             createArgv(exe, "login", "S 1"), "title flag": {exe, "item", "create", "login", "--share-id=S-1", "--title=x"},
		"extra token": more(createArgv(exe, "login", "S-1"), "--x"),
		"update":      {exe, "item", "update", "--share-id=S-1", "--item-id=I-1", "--field=a=b"},
	}
	for name, argv := range bad {
		t.Run(name, func(t *testing.T) { assertRefused(t, ws.run(r, argvOf(argv), stdinOf(payload))) })
	}
	for name, in := range map[string][]byte{"empty": {}, "none": nil, "oversize": bytes.Repeat([]byte("z"), 1<<20+1)} {
		t.Run("stdin "+name, func(t *testing.T) { assertRefused(t, ws.run(r, argvOf(createArgv(exe, "login", "S-1")), stdinOf(in))) })
	}
	if ws.exists("ran.json") {
		t.Fatal("the executable ran")
	}
}

func TestThePayloadNeverAppearsInTheOutcomeOrTheRunner(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	ws.scenario(map[string]any{"stdin_mode": "all", "stdout": []byte("{}\n")})
	out := create(ws, r, payload, "login")
	if strings.Contains(sprintv(out)+sprintv(r), "PW-STDIN") {
		t.Fatal("the payload is shown")
	}
}

func TestAChildThatIgnoresOrClosesStdinDoesNotHangTheRunner(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	big := bytes.Repeat([]byte("q"), 1<<20) // the largest accepted template: far beyond the pipe buffer
	for _, mode := range []string{"close", ""} {
		doc := map[string]any{"stdout": []byte("{}\n")}
		if mode != "" {
			doc["stdin_mode"] = mode
		}
		ws.scenario(doc)
		started := time.Now()
		out := create(ws, r, big, "login")
		if out.Termination != "exited" || *out.ExitCode != 0 || time.Since(started) > 5*time.Second {
			t.Fatalf("%q: %+v after %v", mode, partsOf(out), time.Since(started))
		}
	}
}

func TestTheDeadlineStillBindsWhileTheChildDoesNotReadItsStdin(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	ws.scenario(map[string]any{"sleep": 30})
	started := time.Now()
	out := create(ws, r, bytes.Repeat([]byte("q"), 1<<20), "login", timeoutOf(time.Second))
	if out.Termination != "timeout" || time.Since(started) > 4*time.Second {
		t.Fatalf("%s after %v", out.Termination, time.Since(started))
	}
}

func TestTheOutcomeSaysWhetherThePipeAcceptedTheWholeTemplateAndNeverThatTheChildConsumedIt(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	big := bytes.Repeat([]byte("q"), 512*1024) // far beyond the 64 KiB pipe buffer, so an unread tail cannot be silently buffered
	ws.scenario(map[string]any{"stdin_mode": "all", "stdout": []byte("N-1\n")})
	if out := create(ws, r, big, "login"); out.Termination != "exited" || *out.ExitCode != 0 || !out.StdinWritten {
		t.Fatalf("%+v", out)
	}
	for _, mode := range []string{"close", ""} { // the child closes stdin unread, or never reads it: it exits 0 with the tail unsent
		doc := map[string]any{"stdout": []byte("N-1\n")}
		if mode != "" {
			doc["stdin_mode"] = mode
		}
		ws.scenario(doc)
		short := create(ws, r, big, "login")
		if short.Termination != "exited" || *short.ExitCode != 0 { // the exit status alone cannot tell
			t.Fatalf("%+v", short)
		}
		if short.StdinWritten {
			t.Fatalf("%q: reported as written", mode)
		}
	}
	// honest limit: a template that FITS the pipe buffer is accepted whole even if the child never reads it, so true is a
	// necessary condition for a proved create, not proof of consumption
	ws.scenario(map[string]any{"stdout": []byte("N-1\n")})
	if small := create(ws, r, []byte(`{"title": "t"}`), "login"); *small.ExitCode != 0 || !small.StdinWritten {
		t.Fatalf("%+v", small)
	}
	ws.scenario(map[string]any{"stdout": []byte("{}\n")}) // shapes without stdin have nothing left unwritten
	if out := ws.run(r, argvOf(listArgv(ws.exe, "S-1"))); !out.StdinWritten {
		t.Fatal("no stdin, yet not written")
	}
}

func TestATimeoutOrLimitWithAnUnsentTailReportsItToo(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	ws.scenario(map[string]any{"sleep": 30})
	slow := create(ws, r, bytes.Repeat([]byte("q"), 512*1024), "login", timeoutOf(time.Second))
	if slow.Termination != "timeout" || slow.StdinWritten {
		t.Fatalf("%+v", slow)
	}
	ws.scenario(map[string]any{"stdin_mode": "close", "flood": map[string]any{"stream": "out", "bytes": 4096}})
	flooded := create(ws, r, bytes.Repeat([]byte("q"), 512*1024), "login", stdoutLimit(1024))
	if flooded.Termination != "limit" || flooded.StdinWritten {
		t.Fatalf("%+v", flooded)
	}
}

func TestOutputLimitsStillBindWithAPayload(t *testing.T) {
	ws := newWorkspace(t)
	r := ws.runner()
	ws.scenario(map[string]any{"stdin_mode": "all", "flood": map[string]any{"stream": "out", "bytes": 4096}})
	if out := create(ws, r, payload, "login", stdoutLimit(1024)); out.Termination != "limit" {
		t.Fatal(out.Termination)
	}
}
