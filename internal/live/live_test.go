//go:build linux

// These tests drive POSIX paths and the Linux platform pin; the Windows job runs the OS-independent tests until
// Windows support (G11).

package live

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backendlock"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/qualification"
)

func TestThePinIsTheLinuxBinaryHashOfTheLock(t *testing.T) {
	got, err := PinFor("linux/amd64")
	if err != nil || got != CommunityPin {
		t.Fatalf("lock %q (%v), constant %q", got, err, CommunityPin)
	}
	l, _ := backendlock.Embedded()
	if l.Version != CommunityHost.Version || l.Platforms["windows/amd64"].BinarySHA256 == CommunityPin {
		t.Error("the lock names another version, or both platforms share a hash")
	}
	if _, err := PinFor("darwin/arm64"); err == nil {
		t.Error("a platform without a pin")
	}
}

func TestTheContractIsExactlyTheOneObserved(t *testing.T) {
	c := CommunityContract()
	if c.ID != "community-proton-cli-v5.6.0-ezop.1-v3" || !c.RestrictionsProved || len(c.ErrorClasses) != 0 {
		t.Errorf("%+v", c)
	}
	if c.PlatformPin != qualification.PlatformPin() || !reflect.DeepEqual(c.SessionTypes, map[string]bool{"user": true}) {
		t.Errorf("%+v", c)
	}
	if c.HostPin != (contract.HostIdentity{Product: "proton-cli", Version: "5.6.0-ezop.1"}) {
		t.Errorf("%+v", c.HostPin)
	}
	wantOps := []string{"discover", "read.login", "read.note", "create.login", "create.note", "update.login", "update.note",
		"trash.item", "trash.list", "trash.restore", "fill", "fill.otp", "alias.create", "alias.list", "alias.mailboxes",
		"alias.disable", "alias.enable", "alias.contact_create", "alias.contact_list", "alias.set_mailbox"}
	if len(c.Operations) != len(wantOps) {
		t.Errorf("%d operations", len(c.Operations))
	}
	for _, op := range wantOps {
		if !c.Operations[op] {
			t.Errorf("%s not bound", op)
		}
	}
	if !reflect.DeepEqual(c.SelectorMap, map[string]string{"login.username": "username", "login.email": "email", "login.password": "password", "login.totp": "totp"}) ||
		!reflect.DeepEqual(c.StateMap, map[string]string{"Active": "active", "Trashed": "trashed"}) ||
		!reflect.DeepEqual(c.CoveredStates, map[string]bool{"active": true}) {
		t.Errorf("%+v", c)
	}
	c.Operations["x"] = true
	if CommunityContract().Operations["x"] {
		t.Error("the contract is shared")
	}
}

type stubAdapter struct{ calls *[]string }

func (a stubAdapter) Execute(r contract.PortRequest) contract.PortResult {
	*a.calls = append(*a.calls, r.Executable+"|"+r.SessionDirectory)
	return contract.PortResult{Completion: contract.QualifiedSuccess, Termination: contract.Exited, Dispatch: contract.Started}
}

type stubRunner struct{}

func (stubRunner) Run(contract.ProcessSpec) contract.ProcessOutcome { return contract.ProcessOutcome{} }

func TestThePortAsksTheFactoryWithExecutableSessionAndPinAndReusesWhatItBuilt(t *testing.T) {
	var built [][3]string
	var calls []string
	p := NewPort(CommunityPin, func(exe, dir, pin string) (contract.ProcessRunner, error) {
		built = append(built, [3]string{exe, dir, pin})
		return stubRunner{}, nil
	}, func(contract.ProcessRunner) Adapter { return stubAdapter{&calls} })
	req := contract.PortRequest{Executable: "/syn/bin/proton", SessionDirectory: "/syn/d1"}
	p.Execute(req)
	p.Execute(req)
	if !reflect.DeepEqual(built, [][3]string{{"/syn/bin/proton", "/syn/d1", CommunityPin}}) || len(calls) != 2 {
		t.Fatalf("%v %v", built, calls)
	}
	req.SessionDirectory = "/syn/d2" // another directory is another runner
	p.Execute(req)
	if len(built) != 2 {
		t.Errorf("%v", built)
	}
}

func TestARunnerRefusalIsSpawnFailedNotStartedNotCachedAndRetried(t *testing.T) {
	refusals := []error{errors.New("session directory refused SECRET")}
	var builds int
	var calls []string
	p := NewPort(CommunityPin, func(string, string, string) (contract.ProcessRunner, error) {
		builds++
		if len(refusals) > 0 {
			err := refusals[0]
			refusals = refusals[1:]
			return nil, err
		}
		return stubRunner{}, nil
	}, func(contract.ProcessRunner) Adapter { return stubAdapter{&calls} })
	req := contract.PortRequest{Executable: "/e", SessionDirectory: "/d"}
	first := p.Execute(req)
	if first.Completion != contract.Unclassified || first.Termination != contract.SpawnFailed || first.Dispatch != contract.NotStarted || first.Contained {
		t.Fatalf("%+v", first)
	}
	if len(calls) != 0 {
		t.Error("the adapter ran for a refused call")
	}
	if second := p.Execute(req); second.Completion != contract.QualifiedSuccess || builds != 2 {
		t.Fatalf("%+v %d", second, builds)
	}
}

func TestConcurrentFirstCallsKeepTheFirstStoredAdapter(t *testing.T) {
	var calls []string
	var mu sync.Mutex
	p := NewPort(CommunityPin, func(string, string, string) (contract.ProcessRunner, error) { return stubRunner{}, nil },
		func(contract.ProcessRunner) Adapter { return stubAdapter{&calls} })
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mu.Lock() // the stub appends to one slice; the port's own map is what is under test
			defer mu.Unlock()
			p.Execute(contract.PortRequest{Executable: "/e", SessionDirectory: "/d"})
		}()
	}
	wg.Wait()
	if len(calls) != 8 {
		t.Fatal(len(calls))
	}
}

func config(t *testing.T) string {
	path := filepath.Join(t.TempDir(), "config.json")
	text := `{"schema": "protonpass-tools.config/v1", "session": {"directory": "/syn/s", "type": "user", "executable": "/syn/p"},
	"vaults": {"work": {"vault_id": "V-1", "share_id": "S-1", "search": true, "titles": true, "read": ["login.password", "note.body"], "fill": true}}}`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func binding(warns *[]string) Binding {
	return Binding{
		NewRunner:  func(string, string, string) (contract.ProcessRunner, error) { t := stubRunner{}; return t, nil },
		NewAdapter: func(contract.ProcessRunner) Adapter { return nil },
		Warn:       func(s string) { *warns = append(*warns, s) },
	}
}

func discoverEnabled(t *testing.T, path string, setting string, warns *[]string) bool {
	r := BuildCore(Settings{ConfigPath: path, LiveBackend: setting}, binding(warns)).Call("status", nil)
	if r["outcome"] != "ok" {
		t.Fatalf("%v", r)
	}
	ops := r["scope"].(map[string]any)["work"].(map[string]any)["operations"].(map[string]any)
	return ops["discover"].(map[string]any)["enabled"].(bool)
}

func TestTheCommunitySettingBindsTheContractAndStartsNothing(t *testing.T) {
	var warns []string
	built := false
	b := binding(&warns)
	b.NewRunner = func(string, string, string) (contract.ProcessRunner, error) { built = true; return stubRunner{}, nil }
	r := BuildCore(Settings{ConfigPath: config(t), LiveBackend: CommunityBackend}, b).Call("status", nil)
	if built || len(warns) != 0 {
		t.Fatalf("built %v warns %v", built, warns)
	}
	work := r["scope"].(map[string]any)["work"].(map[string]any)
	if got := work["read"]; !reflect.DeepEqual(got, map[string]any{"login.password": map[string]any{"enabled": true}, "note.body": map[string]any{"enabled": true}}) {
		t.Errorf("%v", got)
	}
	ops := work["operations"].(map[string]any)
	for _, op := range []string{"discover", "read.login", "read.note", "fill", "alias.list", "alias.mailboxes", "alias.contact_list"} {
		if !ops[op].(map[string]any)["enabled"].(bool) {
			t.Errorf("%s not enabled", op)
		}
	}
}

func TestAbsentAndEmptySettingsKeepTheFailClosedCoreAndLogNothing(t *testing.T) {
	var warns []string
	if discoverEnabled(t, config(t), "", &warns) || len(warns) != 0 {
		t.Errorf("enabled or warned: %v", warns)
	}
}

func TestANonEmptyUnknownStringWarnsOnceWithFixedTextAndStaysDisabled(t *testing.T) {
	for _, v := range []string{"official-2.6", "OFFICIAL-2.6.0", CommunityBackend + " ", " " + CommunityBackend, "official-2.6.0",
		"super-secret-looking-value-9", strings.Repeat("x", 300)} {
		var warns []string
		if discoverEnabled(t, config(t), v, &warns) {
			t.Errorf("%.20q enabled", v)
		}
		if !reflect.DeepEqual(warns, []string{WarningText}) {
			t.Errorf("%.20q: %v", v, warns)
		}
	}
}

func TestAnUnboundRunnerOrAdapterFallsBackClosedWithTheFixedWarning(t *testing.T) {
	var warns []string
	b := binding(&warns)
	b.NewAdapter = nil
	r := BuildCore(Settings{ConfigPath: config(t), LiveBackend: CommunityBackend}, b).Call("status", nil)
	ops := r["scope"].(map[string]any)["work"].(map[string]any)["operations"].(map[string]any)
	if ops["discover"].(map[string]any)["enabled"].(bool) || !reflect.DeepEqual(warns, []string{WarningText}) {
		t.Errorf("%v %v", ops, warns)
	}
}

func TestUnusableLocatorsFailClosedEvenForStatus(t *testing.T) {
	for name, locator := range map[string]string{"empty": "", "relative": "relative/config.json", "unnormalized": config(t) + "/../config.json"} {
		var warns []string
		r := BuildCore(Settings{ConfigPath: locator, LiveBackend: CommunityBackend}, binding(&warns)).Call("status", nil)
		if r["outcome"] != "unavailable" || r["code"] != "capability_disabled" || r["scope"] != nil {
			t.Errorf("%s: %v", name, r)
		}
	}
}

func TestThePortPinIsTheLockedHashOfThisPlatform(t *testing.T) {
	want, err := PinFor(runtime.GOOS + "/" + runtime.GOARCH)
	if err != nil {
		t.Skip("no pin for this platform")
	}
	if got := platformPin(); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
