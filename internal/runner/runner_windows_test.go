//go:build windows

package runner

import (
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// The stand-in backend is this test binary itself, started with one of these as its first argument.
// It is never built or copied into a temporary directory: Windows cannot delete a running .exe.
const (
	roleParent = "sentinel-parent" // starts a child that outlives it, prints the child's id
	roleSleep  = "sentinel-sleep"  // does nothing for ten minutes
	roleEnv    = "sentinel-env"    // prints its environment
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case roleSleep:
			time.Sleep(10 * time.Minute)
			os.Exit(0)
		case roleParent:
			child := exec.Command(os.Args[0], roleSleep)
			if err := child.Start(); err != nil {
				os.Exit(3)
			}
			os.Stdout.WriteString(strconv.Itoa(child.Process.Pid) + "\n")
			if len(os.Args) > 2 && os.Args[2] == "hang" {
				time.Sleep(10 * time.Minute)
			}
			os.Exit(0)
		case roleEnv:
			env := os.Environ()
			sort.Strings(env)
			os.Stdout.WriteString(strings.Join(env, "\n"))
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

type testProfile struct{ session string }

func (testProfile) ArgvAllowed(argv []string, executable string) bool {
	return len(argv) >= 2 && argv[0] == executable && strings.HasPrefix(argv[1], "sentinel-")
}
func (testProfile) StdinFits(spec contract.ProcessSpec, _ string) bool { return len(spec.Stdin) == 0 }
func (p testProfile) Environment(session string) []string {
	return []string{"APPDATA=" + session, "LOCALAPPDATA=" + session, "SystemRoot=" + os.Getenv("SystemRoot")}
}

// realPath is the path as the system spells it (a temporary directory may be named in its 8.3 form).
func realPath(t *testing.T, p string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

func testExecutable(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return realPath(t, exe)
}

// icacls runs the system tool on a path with the given arguments (SIDs are written as *S-1-...).
func icacls(t *testing.T, path string, args ...string) {
	t.Helper()
	if out, err := exec.Command("icacls", append([]string{path}, args...)...).CombinedOutput(); err != nil {
		t.Fatalf("icacls %v: %v\n%s", args, err, out)
	}
}

// privateDirectory is a new session directory whose DACL holds only the user and the system principals.
func privateDirectory(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(realPath(t, t.TempDir()), "session")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	user, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	icacls(t, dir, "/inheritance:r", "/grant:r", "*"+user+":(OI)(CI)F", "*"+sidSystem+":(OI)(CI)F", "*"+sidAdministrators+":(OI)(CI)F")
	return dir
}

func newTestRunner(t *testing.T, pin string) (*Runner, string) {
	t.Helper()
	exe := testExecutable(t)
	if pin == "" {
		var err error
		if pin, err = SHA256File(exe); err != nil {
			t.Fatal(err)
		}
	}
	session := privateDirectory(t)
	r, err := New(exe, session, pin, testProfile{session})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r, session
}

func run(r *Runner, session string, timeout time.Duration, args ...string) contract.ProcessOutcome {
	return r.Run(contract.ProcessSpec{
		Argv: append([]string{testExecutableUnchecked()}, args...), SessionDirectory: session,
		StdoutLimit: 1 << 16, StderrLimit: 1 << 16, Timeout: timeout,
	})
}

func testExecutableUnchecked() string {
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)
	return exe
}

// waitGone reports whether the process with this id ends within the time (or does not exist).
func waitGone(pid int, within time.Duration) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return err == windows.ERROR_INVALID_PARAMETER // no such process
	}
	defer windows.CloseHandle(h)
	ev, _ := windows.WaitForSingleObject(h, uint32(within.Milliseconds()))
	return ev == windows.WAIT_OBJECT_0
}

func childPid(t *testing.T, out contract.ProcessOutcome) int {
	t.Helper()
	pid, err := strconv.Atoi(strings.TrimSpace(string(out.Stdout)))
	if err != nil || pid <= 0 {
		t.Fatalf("no child id in %q (termination %s)", out.Stdout, out.Termination)
	}
	return pid
}

func TestTheBackendsChildProcessesAreKilledWithTheJobWhenTheBackendExits(t *testing.T) {
	r, session := newTestRunner(t, "")
	out := run(r, session, 20*time.Second, roleParent)
	if out.Termination != contract.Exited || out.ExitCode == nil || *out.ExitCode != 0 {
		t.Fatalf("%+v", out)
	}
	if pid := childPid(t, out); !waitGone(pid, 10*time.Second) {
		t.Fatalf("the child %d survived the job", pid)
	}
}

func TestTheBackendsChildProcessesAreKilledWithTheJobOnTheDeadline(t *testing.T) {
	r, session := newTestRunner(t, "")
	start := time.Now()
	out := run(r, session, 2*time.Second, roleParent, "hang")
	if out.Termination != contract.Timeout {
		t.Fatalf("%+v", out)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
	if pid := childPid(t, out); !waitGone(pid, 10*time.Second) {
		t.Fatalf("the child %d survived the job", pid)
	}
}

func TestTheChildSeesTheSessionDirectoryAsItsApplicationDataAndNothingOfTheParent(t *testing.T) {
	r, session := newTestRunner(t, "")
	t.Setenv("PPM_PARENT_ONLY", "leaked")
	out := run(r, session, 20*time.Second, roleEnv)
	if out.Termination != contract.Exited {
		t.Fatalf("%+v", out)
	}
	text := string(out.Stdout)
	for _, want := range []string{"APPDATA=" + session, "LOCALAPPDATA=" + session} {
		if !strings.Contains(text, want+"\n") && !strings.HasSuffix(text, want) {
			t.Fatalf("%q is missing from %q", want, text)
		}
	}
	if strings.Contains(text, "PPM_PARENT_ONLY") || strings.Contains(strings.ToUpper(text), "\nPATH=") {
		t.Fatalf("the parent's environment reached the child: %q", text)
	}
}

func TestAnExecutableWhoseHashIsNotThePinIsNeverRun(t *testing.T) {
	r, session := newTestRunner(t, strings.Repeat("0", 64))
	if out := run(r, session, 20*time.Second, roleParent); out.Termination != contract.SpawnFailed || len(out.Stdout) != 0 {
		t.Fatalf("%+v", out)
	}
}

func TestASessionDirectoryWithALooseACLIsRefused(t *testing.T) {
	dir := privateDirectory(t)
	if err := CheckPrivateDirectory(dir); err != nil {
		t.Fatalf("the private directory was refused: %v", err)
	}
	icacls(t, dir, "/grant", "*S-1-5-32-545:(OI)(CI)R") // BUILTIN\Users: read
	err := CheckPrivateDirectory(dir)
	if ce, ok := err.(*ConfigError); !ok || ce.Code != "session_directory_mode" {
		t.Fatalf("got %v", err)
	}
	if _, err := New(testExecutable(t), dir, strings.Repeat("0", 64), testProfile{dir}); err == nil {
		t.Fatal("a runner was made for a loose directory")
	}
}

func TestALooseACLInsideTheBackendDirectoryIsRefused(t *testing.T) {
	dir := privateDirectory(t)
	if err := CheckPrivateDirectory(dir); err != nil {
		t.Fatalf("the private directory was refused: %v", err)
	}
	logs := filepath.Join(dir, "proton-cli", "logs")
	if err := os.MkdirAll(logs, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"salt", "update-check.json"} {
		if err := os.WriteFile(filepath.Join(filepath.Dir(logs), name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(logs, "salt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivateDirectory(dir); err != nil {
		t.Fatalf("a private backend directory was refused: %v", err)
	}
	for _, target := range []string{logs, filepath.Join(logs, "salt"), filepath.Join(dir, "proton-cli", "update-check.json")} {
		icacls(t, target, "/grant", "*S-1-5-32-545:R") // BUILTIN\Users: read
		err := CheckPrivateDirectory(dir)
		if ce, ok := err.(*ConfigError); !ok || ce.Code != "session_directory_mode" {
			t.Fatalf("%s: got %v", filepath.Base(target), err)
		}
		icacls(t, target, "/remove", "*S-1-5-32-545")
	}
}

func TestASessionDirectoryThatIsALinkIsRefused(t *testing.T) {
	dir := privateDirectory(t)
	link := filepath.Join(filepath.Dir(dir), "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, dir).CombinedOutput(); err != nil {
		t.Skipf("no junction: %v %s", err, out)
	}
	if err := CheckPrivateDirectory(link); err == nil {
		t.Fatal("a junction was accepted")
	}
}

func TestAnExecutableThatOthersMayWriteIsRefused(t *testing.T) {
	dir := privateDirectory(t)
	exe := filepath.Join(dir, "backend.exe")
	if err := os.WriteFile(exe, []byte("not a program"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckExecutableFile(exe); err != nil {
		t.Fatalf("a private file was refused: %v", err)
	}
	icacls(t, exe, "/grant", "*S-1-5-32-545:W")
	if err := CheckExecutableFile(exe); err == nil || err.Error() != "executable_mode" {
		t.Fatalf("got %v", err)
	}
	other := filepath.Join(dir, "backend.txt")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckExecutableFile(other); err == nil || err.Error() != "executable_unusable" {
		t.Fatalf("a file without the .exe suffix: %v", err)
	}
}

func TestPathsThatAreNotDrivePathsAreRefused(t *testing.T) {
	for _, p := range []string{``, `relative\x.exe`, `\\host\share\x.exe`, `\\?\C:\x.exe`, `C:x.exe`, `C:\a\..\x.exe`, `C:\x.exe:stream`, `C:/x.exe`} {
		if err := CheckExecutableFile(p); err == nil {
			t.Fatalf("%q was accepted", p)
		}
	}
}

// The default ACLs of the system drive's root and of its Users directory must pass the ancestor rule,
// or no path under them could be used.
func TestTheDefaultACLsOfTheDriveRootAndTheUsersDirectoryPass(t *testing.T) {
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	for _, dir := range []string{drive + `\`, drive + `\Users`} {
		if !checkAncestor(dir) {
			d, _ := describe(dir)
			t.Errorf("%s was refused: %+v", dir, d)
		}
	}
}
