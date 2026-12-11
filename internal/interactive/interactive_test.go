package interactive_test

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/interactive"
	"github.com/Ezopek/proton-pass-mcp/internal/runner"
)

// The stand-in backend is this test binary itself, run with the argv the program passes. It appends one
// JSON record per start (argv, environment, stdin) to a log in the session directory, prints a marker to
// standard output and exits with the code found in the file exit-<verb> of that directory.
type record struct {
	Args  []string
	Env   []string
	Stdin string
}

func TestMain(m *testing.M) {
	if len(os.Args) > 2 && (os.Args[1] == "account" || os.Args[1] == "pass") {
		os.Exit(fakeBackend())
	}
	os.Exit(m.Run())
}

func sessionVar() string {
	if runtime.GOOS == "windows" {
		return "APPDATA"
	}
	return "HOME"
}

func fakeBackend() int {
	dir := os.Getenv(sessionVar())
	in, _ := io.ReadAll(os.Stdin)
	line, _ := json.Marshal(record{Args: os.Args[1:], Env: os.Environ(), Stdin: string(in)})
	f, err := os.OpenFile(filepath.Join(dir, "fake.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return 99
	}
	f.Write(append(line, '\n'))
	f.Close()
	os.Stdout.WriteString("stdout of " + strings.Join(os.Args[1:], " ") + "\n")
	os.Stderr.WriteString("stderr of " + os.Args[1] + "\n")
	code := 0
	if b, err := os.ReadFile(filepath.Join(dir, "exit-"+os.Args[2])); err == nil {
		for _, c := range strings.TrimSpace(string(b)) {
			code = code*10 + int(c-'0')
		}
	}
	return code
}

type rig struct {
	t                     *testing.T
	config, dir, exe, pin string
	stdout, stderr        bytes.Buffer
}

func newRig(t *testing.T) *rig {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("the runner supports Linux and Windows only")
	}
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe) // the system's spelling, not an 8.3 name
	}
	if err != nil {
		t.Fatal(err)
	}
	pin, err := runner.SHA256File(exe)
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, exe: exe, pin: pin, dir: filepath.Join(root, "parent", "session"), config: filepath.Join(root, "config.json")}
	r.writeConfig(r.dir)
	return r
}

func (r *rig) writeConfig(dir string) {
	doc, _ := json.Marshal(map[string]any{
		"schema":  "protonpass-tools.config/v1",
		"session": map[string]any{"directory": dir, "type": "user", "executable": r.exe},
		"vaults":  map[string]any{"work": map[string]any{"vault_id": "V-1", "share_id": "S-1"}},
	})
	if err := os.WriteFile(r.config, doc, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) run(verb, stdin string) int {
	r.stdout.Reset()
	r.stderr.Reset()
	return interactive.Run(verb, r.config, interactive.IO{Stdin: strings.NewReader(stdin), Stdout: &r.stdout, Stderr: &r.stderr},
		interactive.Deps{Pin: r.pin, Preflight: runner.Preflight})
}

func (r *rig) records() []record {
	data, err := os.ReadFile(filepath.Join(r.dir, "fake.log"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		r.t.Fatal(err)
	}
	var out []record
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var rec record
		if err := json.Unmarshal([]byte(l), &rec); err != nil {
			r.t.Fatal(err)
		}
		out = append(out, rec)
	}
	return out
}

func (r *rig) setExit(verb string, code string) {
	if err := os.WriteFile(filepath.Join(r.dir, "exit-"+verb), []byte(code), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func TestLoginRunsExactlyAccountLoginThenTheVaultList(t *testing.T) {
	r := newRig(t)
	if code := r.run("login", "typed answer\n"); code != 0 {
		t.Fatalf("%d %s", code, r.stderr.String())
	}
	recs := r.records()
	if len(recs) != 2 {
		t.Fatalf("%d starts", len(recs))
	}
	if !reflect.DeepEqual(recs[0].Args, []string{"account", "login"}) {
		t.Errorf("argv %q", recs[0].Args)
	}
	if !reflect.DeepEqual(recs[1].Args, []string{"pass", "vaults", "list", "--output=json"}) {
		t.Errorf("argv %q", recs[1].Args)
	}
	if recs[0].Stdin != "typed answer\n" {
		t.Errorf("stdin %q", recs[0].Stdin)
	}
	if got := r.stdout.String(); got != "stdout of account login\nstdout of pass vaults list --output=json\n" {
		t.Errorf("stdout %q", got)
	}
	if !strings.Contains(r.stderr.String(), "session directory: "+r.dir) || !strings.Contains(r.stderr.String(), "stderr of account") {
		t.Errorf("stderr %q", r.stderr.String())
	}
}

func TestLogoutRunsExactlyAccountLogout(t *testing.T) {
	r := newRig(t)
	if code := r.run("login", ""); code != 0 {
		t.Fatal(code, r.stderr.String())
	}
	os.Remove(filepath.Join(r.dir, "fake.log"))
	if code := r.run("logout", "x\n"); code != 0 {
		t.Fatal(code, r.stderr.String())
	}
	recs := r.records()
	if len(recs) != 1 || !reflect.DeepEqual(recs[0].Args, []string{"account", "logout"}) || recs[0].Stdin != "x\n" {
		t.Fatalf("%+v", recs)
	}
}

func TestTheBackendExitCodeIsPassedThroughAndAFailedLoginListsNoVaults(t *testing.T) {
	r := newRig(t)
	if code := r.run("login", ""); code != 0 {
		t.Fatal(code)
	}
	r.setExit("login", "7")
	os.Remove(filepath.Join(r.dir, "fake.log"))
	if code := r.run("login", ""); code != 7 {
		t.Fatalf("login: %d", code)
	}
	if recs := r.records(); len(recs) != 1 {
		t.Errorf("the vault list ran after a failed login: %d starts", len(recs))
	}
	r.setExit("login", "0")
	r.setExit("logout", "3")
	if code := r.run("logout", ""); code != 3 {
		t.Fatalf("logout: %d", code)
	}
}

func TestAFailedVaultListIsReportedAndItsCodeReturned(t *testing.T) {
	r := newRig(t)
	r.run("login", "")
	r.setExit("vaults", "5")
	if code := r.run("login", ""); code != 5 || !strings.Contains(r.stderr.String(), "signed in, but listing the vaults failed") {
		t.Fatalf("%d %q", code, r.stderr.String())
	}
}

func TestAWrongPinIsRefusedBeforeTheBackendStarts(t *testing.T) {
	r := newRig(t)
	r.pin = strings.Repeat("0", 64)
	if code := r.run("login", ""); code != 1 || !strings.Contains(r.stderr.String(), runner.CheckPinMismatch) {
		t.Fatalf("%d %q", code, r.stderr.String())
	}
	if recs := r.records(); len(recs) != 0 {
		t.Fatalf("the backend started: %+v", recs)
	}
}

func TestLogoutWithoutADirectoryDoesNothing(t *testing.T) {
	r := newRig(t)
	if code := r.run("logout", ""); code != 0 || !strings.Contains(r.stderr.String(), "nothing to sign out") {
		t.Fatalf("%d %q", code, r.stderr.String())
	}
	if _, err := os.Lstat(r.dir); !os.IsNotExist(err) {
		t.Fatal("logout created the directory")
	}
}

func TestAMissingDirectoryIsCreatedAndPassesTheChecks(t *testing.T) {
	r := newRig(t)
	if code := r.run("login", ""); code != 0 {
		t.Fatalf("%d %s", code, r.stderr.String())
	}
	if code := runner.Preflight(r.exe, r.dir, r.pin); code != "" {
		t.Fatalf("preflight: %s", code)
	}
	checkCreated(t, r.dir)
}

func TestABadConfigurationStopsBeforeAnythingElse(t *testing.T) {
	r := newRig(t)
	os.WriteFile(r.config, []byte("{"), 0o600)
	if code := r.run("login", ""); code != 1 || !strings.Contains(r.stderr.String(), "configuration unusable") {
		t.Fatalf("%d %q", code, r.stderr.String())
	}
	if _, err := os.Lstat(r.dir); !os.IsNotExist(err) {
		t.Fatal("the directory was created")
	}
}

func TestATooOpenDirectoryIsRefusedWithTheRepairCommandAndLeftUnchanged(t *testing.T) {
	r := newRig(t)
	makeTooOpen(t, r.dir)
	before := describeDirectory(t, r.dir)
	if code := r.run("login", ""); code != 1 {
		t.Fatalf("%d %s", code, r.stderr.String())
	}
	if !strings.Contains(r.stderr.String(), runner.CheckSessionDirectory) || !strings.Contains(r.stderr.String(), repairWord) {
		t.Errorf("stderr %q", r.stderr.String())
	}
	if recs := r.records(); len(recs) != 0 {
		t.Errorf("the backend started: %+v", recs)
	}
	if after := describeDirectory(t, r.dir); after != before {
		t.Errorf("the directory changed: %q -> %q", before, after)
	}
}

func TestTheInteractiveEnvironmentIsTheServersExceptForInputAndDisplay(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	server := community.Profile{}.Environment(dir)
	delete(server, "PROTON_NO_INPUT")
	want := map[string]string{}
	for k, v := range server {
		want[k] = v
	}
	display := map[string]string{"DISPLAY": ":0", "WAYLAND_DISPLAY": "wayland-0", "XDG_RUNTIME_DIR": "/run/user/1", "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1/bus"}
	if runtime.GOOS == "linux" {
		for k, v := range display {
			want[k] = v
		}
	}
	get := func(k string) string { return display[k] }
	got := toMap(t, interactive.Environment(dir, get))
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%v\nwant %v", got, want)
	}
	if _, ok := got["PROTON_NO_INPUT"]; ok {
		t.Error("PROTON_NO_INPUT is set")
	}
	// a variable that is not set is not copied
	if g := toMap(t, interactive.Environment(dir, func(string) string { return "" })); !reflect.DeepEqual(g, server) {
		t.Errorf("%v\nwant %v", g, server)
	}
}

func TestTheBackendReceivesThatEnvironment(t *testing.T) {
	r := newRig(t)
	t.Setenv("PROTON_NO_INPUT", "1") // the caller's value is never inherited
	r.run("login", "")
	rec := r.records()[0]
	want := interactive.Environment(r.dir, os.Getenv)
	have := map[string]bool{}
	for _, e := range rec.Env {
		have[e] = true
	}
	for _, e := range want {
		if !have[e] {
			t.Errorf("missing %s", e)
		}
	}
	for _, e := range rec.Env {
		k, _, _ := strings.Cut(e, "=")
		if k == "PROTON_NO_INPUT" || k == "PATH" {
			t.Errorf("inherited %s", e)
		}
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The backend reads standard input to its end, so it is still running while the signal is delivered.
func TestAnInterruptWhileTheBackendRunsAddsANoteAndTheExitCodeIsTheBackends(t *testing.T) {
	r := newRig(t)
	r.run("login", "")
	r.setExit("login", "4")
	sigs := make(chan os.Signal, 1)
	pr, pw := io.Pipe()
	var out, errOut lockedBuffer
	result := make(chan int, 1)
	go func() {
		result <- interactive.Run("login", r.config, interactive.IO{Stdin: pr, Stdout: &out, Stderr: &errOut},
			interactive.Deps{Pin: r.pin, Preflight: runner.Preflight, Interrupts: sigs})
	}()
	sigs <- syscall.SIGINT
	for i := 0; i < 500 && !strings.Contains(errOut.String(), "second press"); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(errOut.String(), "second press") {
		t.Errorf("no note: %q", errOut.String())
	}
	pw.Close()
	if code := <-result; code != 4 {
		t.Fatalf("%d", code)
	}
}

func toMap(t *testing.T, env []string) map[string]string {
	t.Helper()
	m := map[string]string{}
	for _, e := range env {
		k, v, ok := strings.Cut(e, "=")
		if !ok {
			t.Fatalf("entry %q", e)
		}
		m[k] = v
	}
	if !sort.StringsAreSorted(env) {
		t.Error("not sorted")
	}
	return m
}

// On a platform the runner does not support, the command ends at the pre-start check and says why.
func TestAnUnsupportedPlatformEndsAtThePreStartCheck(t *testing.T) {
	if runtime.GOOS == "linux" || runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		t.Skip("supported platform")
	}
	root := t.TempDir()
	cfg := filepath.Join(root, "config.json")
	doc := `{"schema":"protonpass-tools.config/v1","session":{"directory":"` + filepath.Join(root, "s") +
		`","type":"user","executable":"` + filepath.Join(root, "x") + `"},"vaults":{"work":{"vault_id":"V-1","share_id":"S-1"}}}`
	if err := os.WriteFile(cfg, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := interactive.Run("login", cfg, interactive.IO{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut},
		interactive.Deps{Pin: strings.Repeat("0", 64), Preflight: runner.Preflight})
	if code != 1 || !strings.Contains(errOut.String(), "unsupported_platform") || out.Len() != 0 {
		t.Fatalf("%d %q %q", code, out.String(), errOut.String())
	}
}
