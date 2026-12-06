//go:build linux

package runner

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

const secret = "SECRET-SENTINEL-7f3a"

func TestMain(m *testing.M) {
	if isSentinel() {
		os.Exit(sentinelMain())
	}
	os.Exit(m.Run())
}

// patch replaces *p for the rest of the test.
func patch[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() {
		settleWorkers() // a worker abandoned by this test may still read the hook it is about to lose
		*p = old
	})
}

// settleWorkers waits (at most ten seconds) until no worker of the current pool is running. For the
// default pool it takes every slot and gives them back, which also orders the workers' last reads
// of the hooks before the caller's writes.
func settleWorkers() {
	end := time.Now().Add(10 * time.Second)
	switch p := workerSlots.(type) {
	case chanPool:
		taken := 0
		for taken < cap(p) && time.Now().Before(end) {
			if p.TryAcquire() {
				taken++
			} else {
				time.Sleep(10 * time.Millisecond)
			}
		}
		for ; taken > 0; taken-- {
			p.Release()
		}
	case *testPool:
		for time.Now().Before(end) {
			p.mu.Lock()
			idle := p.free == p.size
			p.mu.Unlock()
			if idle {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// -- a stand-in profile with the shapes the Python process tests use (not the backend's) -----------
var (
	idRE    = regexp.MustCompile(`^[A-Za-z0-9._~+/=:-]{1,512}$`)
	fieldRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

type testProfile struct{}

func opt(token, name string, re *regexp.Regexp) bool {
	v, ok := strings.CutPrefix(token, "--"+name+"=")
	return ok && re.MatchString(v)
}

func isCreate(argv []string, exe string) bool {
	return len(argv) == 6 && argv[0] == exe && argv[1] == "item" && argv[2] == "create" &&
		(argv[3] == "login" || argv[3] == "note") && argv[5] == "--from-template=-"
}

func (testProfile) ArgvAllowed(argv []string, exe string) bool {
	if len(argv) == 0 || argv[0] != exe {
		return false
	}
	rest := argv[1:]
	switch {
	case len(rest) == 4 && rest[0] == "item" && rest[1] == "list":
		return opt(rest[2], "share-id", idRE) && rest[3] == "--output=json"
	case len(rest) == 5 && rest[0] == "item" && rest[1] == "view":
		return opt(rest[2], "share-id", idRE) && opt(rest[3], "item-id", idRE) &&
			(rest[4] == "--output=json" || opt(rest[4], "field", fieldRE))
	case isCreate(argv, exe):
		return opt(rest[3], "share-id", idRE)
	}
	return false
}

func (testProfile) StdinFits(spec contract.ProcessSpec, exe string) bool {
	if isCreate(spec.Argv, exe) {
		return len(spec.Stdin) > 0 && len(spec.Stdin) <= MaxStdinBytes
	}
	return len(spec.Stdin) == 0
}

func (testProfile) Environment(session string) []string {
	return []string{"PROTON_PASS_SESSION_DIR=" + session, "PASS_LOG_LEVEL=off", "HOME=" + session}
}

// -- workspace --------------------------------------------------------------------------------------
type workspace struct {
	t                  *testing.T
	base, session, bin string
	exe, sha           string
}

func privateDir(t *testing.T, path string) string {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func copyExe(t *testing.T, dst string, mode os.FileMode) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dst, mode); err != nil {
		t.Fatal(err)
	}
}

func newWorkspace(t *testing.T) *workspace {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// t.TempDir is 0700 below a shared temp directory: the ancestors must be acceptable ones.
	ws := &workspace{t: t, base: base}
	ws.session = privateDir(t, filepath.Join(base, "session"))
	ws.bin = privateDir(t, filepath.Join(base, "bin"))
	ws.exe = filepath.Join(ws.bin, sentinelName)
	copyExe(t, ws.exe, 0o700)
	ws.sha, err = SHA256File(ws.exe)
	if err != nil {
		t.Fatal(err)
	}
	return ws
}

func (ws *workspace) scenario(doc map[string]any) {
	ws.t.Helper()
	doc = copyMap(doc)
	for _, k := range []string{"stdout", "stderr", "version_stdout"} {
		if v, ok := doc[k]; ok {
			doc[k] = base64.StdEncoding.EncodeToString(v.([]byte))
		}
	}
	data, _ := json.Marshal(doc)
	path := filepath.Join(ws.session, "scenario.json")
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
		ws.t.Fatal(err)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		ws.t.Fatal(err)
	}
}

func copyMap(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (ws *workspace) noScenario() { _ = os.Remove(filepath.Join(ws.session, "scenario.json")) }

func (ws *workspace) readJSON(name string) map[string]any {
	ws.t.Helper()
	data, err := os.ReadFile(filepath.Join(ws.session, name))
	if err != nil {
		ws.t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		ws.t.Fatal(err)
	}
	return m
}

func (ws *workspace) exists(name string) bool {
	_, err := os.Stat(filepath.Join(ws.session, name))
	return err == nil
}

func (ws *workspace) pid(name, key string) int { return int(ws.readJSON(name)[key].(float64)) }

func (ws *workspace) runner(opts ...Option) *Runner {
	ws.t.Helper()
	r, err := New(ws.exe, ws.session, ws.sha, testProfile{}, opts...)
	if err != nil {
		ws.t.Fatal(err)
	}
	return r
}

func listArgv(exe, share string) []string {
	return []string{exe, "item", "list", "--share-id=" + share, "--output=json"}
}

func viewArgv(exe, share, item, tail string) []string {
	return []string{exe, "item", "view", "--share-id=" + share, "--item-id=" + item, tail}
}

func defView(exe string) []string { return viewArgv(exe, "S-1", "I-1", "--field=password") }

func createArgv(exe, kind, share string) []string {
	return []string{exe, "item", "create", kind, "--share-id=" + share, "--from-template=-"}
}

type specOpt func(*contract.ProcessSpec)

func argvOf(a []string) specOpt         { return func(s *contract.ProcessSpec) { s.Argv = a } }
func stdoutLimit(n int) specOpt         { return func(s *contract.ProcessSpec) { s.StdoutLimit = n } }
func stderrLimit(n int) specOpt         { return func(s *contract.ProcessSpec) { s.StderrLimit = n } }
func timeoutOf(d time.Duration) specOpt { return func(s *contract.ProcessSpec) { s.Timeout = d } }
func sessionOf(p string) specOpt        { return func(s *contract.ProcessSpec) { s.SessionDirectory = p } }
func stdinOf(b []byte) specOpt          { return func(s *contract.ProcessSpec) { s.Stdin = b } }

func (ws *workspace) spec(opts ...specOpt) contract.ProcessSpec {
	s := contract.ProcessSpec{Argv: defView(ws.exe), SessionDirectory: ws.session, StdoutLimit: 1 << 20,
		StderrLimit: 1 << 16, Timeout: 10 * time.Second}
	for _, o := range opts {
		o(&s)
	}
	return s
}

func (ws *workspace) run(r *Runner, opts ...specOpt) contract.ProcessOutcome {
	return r.Run(ws.spec(opts...))
}

// -- assertions ---------------------------------------------------------------------------------------
type parts struct {
	Termination string
	ExitCode    string
	Stdout      string
	Stderr      string
	Contained   bool
}

func partsOf(o contract.ProcessOutcome) parts {
	code := "nil"
	if o.ExitCode != nil {
		code = strconv.Itoa(*o.ExitCode)
	}
	return parts{o.Termination, code, string(o.Stdout), string(o.Stderr), o.Contained}
}

func exited(code int, out, errOut string) parts {
	return parts{"exited", strconv.Itoa(code), out, errOut, false}
}

var refusedParts = parts{"spawn_failed", "nil", "", "", false}
var timeoutParts = parts{"timeout", "nil", "", "", false}

func assertParts(t *testing.T, got contract.ProcessOutcome, want parts) {
	t.Helper()
	if p := partsOf(got); p != want {
		t.Fatalf("outcome %+v, want %+v", p, want)
	}
}

func assertRefused(t *testing.T, got contract.ProcessOutcome) {
	t.Helper()
	assertParts(t, got, refusedParts)
}

func code(t *testing.T, err error) string {
	t.Helper()
	ce, ok := err.(*ConfigError)
	if !ok {
		t.Fatalf("got %v (%T), want a *ConfigError", err, err)
	}
	if ce.Error() != ce.Code || !regexp.MustCompile(`^[a-z_]+$`).MatchString(ce.Code) {
		t.Fatalf("code %q is not a fixed word", ce.Code)
	}
	return ce.Code
}

// -- process state ------------------------------------------------------------------------------------
func pidState(pid int) string {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return ""
	}
	s := string(data)
	return strings.Fields(s[strings.LastIndex(s, ")")+1:])[0]
}

func isDead(pid int, within time.Duration) bool {
	end := time.Now().Add(within)
	for time.Now().Before(end) {
		if s := pidState(pid); s == "" || s == "Z" {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	s := pidState(pid)
	return s == "" || s == "Z"
}

func waitReaped(pid int, within time.Duration) bool {
	end := time.Now().Add(within)
	for time.Now().Before(end) {
		if _, err := os.Stat("/proc/" + strconv.Itoa(pid)); err != nil {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, err := os.Stat("/proc/" + strconv.Itoa(pid))
	return err != nil
}

// spawnSpy replaces the start of the process: it counts calls, optionally sleeps first, then really starts.
type spawnSpy struct {
	mu    sync.Mutex
	delay time.Duration
	calls int
	pids  []int
}

func (s *spawnSpy) start(name string, argv []string, attr *os.ProcAttr) (*os.Process, error) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	p, err := os.StartProcess(name, argv, attr)
	if err == nil {
		s.mu.Lock()
		s.pids = append(s.pids, p.Pid)
		s.mu.Unlock()
	}
	return p, err
}

func (s *spawnSpy) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func (s *spawnSpy) pidList() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int(nil), s.pids...)
}

func (s *spawnSpy) waitPid(within time.Duration) int {
	end := time.Now().Add(within)
	for time.Now().Before(end) {
		if p := s.pidList(); len(p) > 0 {
			return p[0]
		}
		time.Sleep(20 * time.Millisecond)
	}
	return 0
}

func installSpy(t *testing.T, delay time.Duration) *spawnSpy {
	spy := &spawnSpy{delay: delay}
	patch(t, &startProcess, spy.start)
	return spy
}

// testPool is a slot pool with a small capacity that records releases.
type testPool struct {
	mu       sync.Mutex
	free     int
	size     int
	released []func() bool
	onFree   func()
}

func newPool(n int) *testPool { return &testPool{free: n, size: n} }

func (p *testPool) TryAcquire() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.free == 0 {
		return false
	}
	p.free--
	return true
}

func (p *testPool) Release() {
	if p.onFree != nil {
		p.onFree()
	}
	p.mu.Lock()
	p.free++
	p.mu.Unlock()
}

func hold(t *testing.T) (gate chan struct{}, open func()) {
	gate = make(chan struct{})
	var once sync.Once
	open = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(open)
	return
}

func kill9(pid int) { _ = syscall.Kill(pid, syscall.SIGKILL) }

func bound(timeout time.Duration) time.Duration { return timeout + CallerGrace + time.Second }

func mustNil(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func sprint(v any) string  { return fmt.Sprint(v) }
func sprintv(v any) string { return fmt.Sprintf("%+v %#v", v, v) }
func itoa(i int) string    { return strconv.Itoa(i) }
