//go:build linux || darwin

package boundary

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/qualification"
	"github.com/Ezopek/proton-pass-mcp/internal/runner"
)

const sentinelVersion = "Proton Pass CLI 1.2.3 (abcdef0)\n"

type prober struct {
	r       *runner.Runner
	timeout time.Duration
}

func (p prober) ProbeVersion() contract.ProcessOutcome { return p.r.ProbeVersion(p.timeout) }

func host(timeout time.Duration) qualification.Host {
	return qualification.Host{
		CheckExecutableFile: runner.CheckExecutableFile,
		HashAndStat: func(path string) (string, int64, error) {
			digest, st, err := runner.HashAndStat(path, time.Time{})
			if err != nil {
				return "", 0, err
			}
			return digest, st.Size, nil
		},
		NewRunner: func(path, dir, pin string) (qualification.VersionProber, error) {
			r, err := runner.New(path, dir, pin, community.RunnerProfile{})
			if err != nil {
				return nil, err
			}
			return prober{r, timeout}, nil
		},
	}
}

func TestInspectObservesSizeAndHashWithoutExecuting(t *testing.T) {
	ws := newWorkspace(t)
	if err := os.WriteFile(filepath.Join(ws.session, "want_ran"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	facts, err := qualification.InspectExecutable(host(time.Second), ws.exe)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(ws.exe)
	if facts.Path != ws.exe || facts.Size != st.Size() || facts.SHA256 != ws.sha {
		t.Fatalf("%+v", facts)
	}
	if ws.exists("ran.json") {
		t.Fatal("inspect executed the file")
	}
}

func TestInspectErrorsCarryOnlyACode(t *testing.T) {
	ws := newWorkspace(t)
	missing := filepath.Join(ws.base, "missing-SECRET-SENTINEL-7f3a")
	_, err := qualification.InspectExecutable(host(time.Second), missing)
	ce, ok := err.(*runner.ConfigError)
	if !ok || err.Error() != ce.Code || strings.Contains(err.Error(), "SECRET") || ce.Unwrap() != nil {
		t.Fatalf("%#v", err)
	}
}

func TestInspectRefusesUnusablePaths(t *testing.T) {
	ws := newWorkspace(t)
	link := filepath.Join(ws.base, "link")
	if err := os.Symlink(ws.exe, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"sentinel", link, filepath.Join(ws.bin, "missing"), ws.bin, ""} {
		if _, err := qualification.InspectExecutable(host(time.Second), p); err == nil {
			t.Errorf("%q was accepted", p)
		}
	}
}

func TestProbeRunsThePinnedBinaryInTheCallersDirectoryAndLeavesItUntouched(t *testing.T) {
	ws := newWorkspace(t)
	if err := os.Remove(filepath.Join(ws.session, "state.json")); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(ws.session, "marker.txt")
	if err := os.WriteFile(marker, []byte("keep me"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(marker, 0o640); err != nil {
		t.Fatal(err)
	}
	h := host(5 * time.Second)
	facts, _ := qualification.InspectExecutable(h, ws.exe)
	out := qualification.ProbeVersion(h, facts, ws.session)
	if string(out) != sentinelVersion {
		t.Fatalf("%q", out)
	}
	entries, _ := os.ReadDir(ws.session)
	if len(entries) != 1 || entries[0].Name() != "marker.txt" {
		t.Fatalf("the directory changed: %v", entries)
	}
	data, _ := os.ReadFile(marker)
	st, _ := os.Stat(marker)
	dst, _ := os.Stat(ws.session)
	if string(data) != "keep me" || st.Mode().Perm() != 0o640 || dst.Mode().Perm() != 0o700 {
		t.Fatal("the marker or the directory mode changed")
	}
}

func TestProbeWithAnInsecureOrUnusableDirectoryIsNilAndChangesNothing(t *testing.T) {
	ws := newWorkspace(t)
	loose := filepath.Join(ws.base, "loose")
	sticky := filepath.Join(ws.base, "sticky")
	for _, d := range []string{loose, sticky} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "want_ran"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(loose, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sticky, 0o700|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(ws.base, "link")
	if err := os.Symlink(ws.session, link); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(ws.base, "plain-file")
	if err := os.WriteFile(plain, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(ws.base, "missing")
	h := host(5 * time.Second)
	facts, _ := qualification.InspectExecutable(h, ws.exe)
	cases := map[string]string{"mode 0770": loose, "sticky": sticky, "symlink": link, "relative": "session", "file": plain, "missing": missing, "empty": ""}
	for name, dir := range cases {
		if out := qualification.ProbeVersion(h, facts, dir); out != nil {
			t.Errorf("%s: %q", name, out)
		}
	}
	for _, d := range []string{loose, sticky} {
		if _, err := os.Lstat(filepath.Join(d, "ran.json")); err == nil {
			t.Errorf("%s: the stand-in ran", d)
		}
	}
	for d, mode := range map[string]os.FileMode{loose: 0o770, sticky: 0o700 | os.ModeSticky} {
		st, _ := os.Lstat(d)
		if st.Mode()&(os.ModePerm|os.ModeSticky) != mode {
			t.Errorf("%s was chmod-ed to %v", d, st.Mode())
		}
	}
	if _, err := os.Lstat(missing); err == nil {
		t.Fatal("the missing directory was created")
	}
}

func TestProbeIgnoresAHostileTmpdir(t *testing.T) {
	ws := newWorkspace(t)
	hostile := privateDir(t, filepath.Join(ws.base, "hostile-tmp"))
	for _, k := range []string{"TMPDIR", "TEMP", "TMP"} {
		t.Setenv(k, hostile)
	}
	h := host(5 * time.Second)
	facts, _ := qualification.InspectExecutable(h, ws.exe)
	if string(qualification.ProbeVersion(h, facts, ws.session)) != sentinelVersion {
		t.Fatal("no version")
	}
	if entries, _ := os.ReadDir(hostile); len(entries) != 0 {
		t.Fatalf("the probe used TMPDIR: %v", entries)
	}
	t.Setenv("TMPDIR", filepath.Join(ws.base, "does-not-exist"))
	if string(qualification.ProbeVersion(h, facts, ws.session)) != sentinelVersion {
		t.Fatal("no version with a missing TMPDIR")
	}
}

func TestProbeReturnsStdoutOnlyForExitZero(t *testing.T) {
	ws := newWorkspace(t)
	h := host(1500 * time.Millisecond)
	facts, _ := qualification.InspectExecutable(h, ws.exe)
	for name, sc := range map[string]map[string]any{
		"exit 4": scripted(nil, 4), "flood": {"flood": 10000, "exit": 0}, "hang": {"sleep": 30, "exit": 0},
	} {
		ws.state(map[string]any{"version": sc})
		if out := qualification.ProbeVersion(h, facts, ws.session); out != nil {
			t.Errorf("%s: %q", name, out)
		}
	}
	ws.state(map[string]any{})
	if string(qualification.ProbeVersion(h, facts, ws.session)) != sentinelVersion {
		t.Fatal("exit 0 gave no version")
	}
}

func TestProbeWithAWrongHashPinExecutesNothing(t *testing.T) {
	ws := newWorkspace(t)
	if err := os.WriteFile(filepath.Join(ws.session, "want_ran"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	facts := qualification.ExecutableFacts{Path: ws.exe, Size: 1, SHA256: strings.Repeat("0", 64)}
	if out := qualification.ProbeVersion(host(5*time.Second), facts, ws.session); out != nil {
		t.Fatalf("%q", out)
	}
	if ws.exists("ran.json") {
		t.Fatal("a binary with another digest ran")
	}
}
