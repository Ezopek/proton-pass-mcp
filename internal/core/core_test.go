package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

const sessionJSON = `{"directory": "/syn/session", "type": "user", "executable": "/syn/bin/proton"}`

type nopPort struct{}

func (nopPort) Execute(contract.PortRequest) contract.PortResult { return contract.PortResult{} }

func writeConfig(t *testing.T, vaults string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	text := `{"schema": "protonpass-tools.config/v1", "session": ` + sessionJSON + `, "vaults": ` + vaults + `}`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func searchVault() string {
	return `{"example-vault": {"vault_id": "V-1", "share_id": "S-1", "search": true, "titles": false, "read": []}}`
}

func vaultJSON(extra string) string {
	return `{"example-vault": {"vault_id": "V-1", "share_id": "S-1", "search": false, "titles": false, "read": []` + extra + `}}`
}

func testContract() (*contract.Contract, contract.HostIdentity) {
	host := contract.HostIdentity{Product: "p", Version: "1"}
	return &contract.Contract{ID: "c", SessionTypes: map[string]bool{"user": true}, HostPin: host, PlatformPin: [2]string{"linux", "x86_64"},
		Operations:  map[string]bool{"discover": true, "read.login": true, "read.note": true, "fill": true},
		SelectorMap: map[string]string{"login.password": "password"}}, host
}

func bound(path string) *Core {
	c, host := testContract()
	pin := [2]string{"linux", "x86_64"}
	return New(Options{Host: &host, ConfigLocator: path, Port: nopPort{}, Contracts: []*contract.Contract{c}, PlatformPin: &pin})
}

func scopeOf(t *testing.T, r Receipt) map[string]any {
	t.Helper()
	if r["outcome"] != "ok" || r["code"] != "none" {
		t.Fatalf("%v", r)
	}
	return r["scope"].(map[string]any)["example-vault"].(map[string]any)
}

func opNames(scope map[string]any) []string {
	var names []string
	for k := range scope["operations"].(map[string]any) {
		names = append(names, k)
	}
	return names
}

func enabled(scope map[string]any, op string) bool {
	return scope["operations"].(map[string]any)[op].(map[string]any)["enabled"].(bool)
}

func TestStatusReportsTheScopeAndNoValue(t *testing.T) {
	skipOffLinux(t)
	path := writeConfig(t, `{"example-vault": {"vault_id": "V-1", "share_id": "S-1", "search": true, "titles": true, "read": ["login.password"], "fill": true}}`)
	r := bound(path).Call("status", map[string]any{})
	scope := scopeOf(t, r)
	if scope["titles"] != true {
		t.Error("titles")
	}
	got := opNames(scope)
	want := []string{"discover", "read.login", "fill", "alias.list", "alias.mailboxes", "alias.contact_list"}
	if !sameSet(got, want) {
		t.Errorf("operations %v", got)
	}
	if !enabled(scope, "fill") {
		t.Error("fill not bound")
	}
	if !reflect.DeepEqual(scope["read"], map[string]any{"login.password": map[string]any{"enabled": true}}) {
		t.Errorf("read %v", scope["read"])
	}
	text, _ := json.Marshal(r)
	for _, id := range []string{"V-1", "S-1"} { // ids from the file are not part of the scope
		if strings.Contains(string(text), id) {
			t.Errorf("%s leaked", id)
		}
	}
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]bool{}
	for _, x := range a {
		m[x] = true
	}
	for _, x := range b {
		if !m[x] {
			return false
		}
	}
	return true
}

func TestFillAndFillOTPAreOffUnlessTheFileTurnsThemOn(t *testing.T) {
	skipOffLinux(t)
	for extra, want := range map[string][]string{
		``:                                 nil,
		`, "fill": true`:                   {"fill"},
		`, "fill": true, "fill_otp": true`: {"fill", "fill.otp"},
		`, "fill_otp": true`:               nil,
		`, "fill": true, "fill_www": true, "fill_formless": true`: {"fill", "fill.www", "fill.formless"},
	} {
		scope := scopeOf(t, bound(writeConfig(t, vaultJSON(extra))).Call("status", nil))
		if !sameSet(opNames(scope), want) {
			t.Errorf("%s: %v want %v", extra, opNames(scope), want)
		}
	}
}

func TestStatusTakesNoArguments(t *testing.T) {
	r := bound(writeConfig(t, vaultJSON(``))).Call("status", map[string]any{"vault": "example-vault"})
	if r["outcome"] != "denied" || r["code"] != "invalid_request" || r["next_action"] != "correct_request" {
		t.Fatalf("%v", r)
	}
	if _, has := r["scope"]; has {
		t.Error("scope")
	}
}

func TestAChangeToTheFileTakesEffectOnTheNextCall(t *testing.T) {
	skipOffLinux(t)
	path := writeConfig(t, vaultJSON(``))
	c := bound(path)
	if _, ok := c.Call("status", nil)["scope"].(map[string]any)["example-vault"]; !ok {
		t.Fatal("first")
	}
	other := `{"schema": "protonpass-tools.config/v1", "session": ` + sessionJSON + `, "vaults": {"other-vault": {"vault_id": "V-2", "share_id": "S-2", "search": false, "titles": false, "read": []}}}`
	if err := os.WriteFile(path, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Call("status", nil)["scope"].(map[string]any)["other-vault"]; !ok {
		t.Fatal("second")
	}
}

func TestWithoutAPortOrAHostNothingIsEnabledAndStatusStillAnswers(t *testing.T) {
	path := writeConfig(t, `{"example-vault": {"vault_id": "V-1", "share_id": "S-1", "search": true, "titles": true, "read": ["login.password", "login.email", "note.body"]}}`)
	want := map[string]any{
		"titles": true,
		"operations": map[string]any{
			"alias.list":         map[string]any{"enabled": false, "reason_required": false},
			"alias.contact_list": map[string]any{"enabled": false, "reason_required": false},
			"alias.mailboxes":    map[string]any{"enabled": false, "reason_required": false},
			"discover":           map[string]any{"enabled": false, "reason_required": false},
			"read.login":         map[string]any{"enabled": false, "reason_required": false},
			"read.note":          map[string]any{"enabled": false, "reason_required": false},
		},
		"read": map[string]any{"login.email": map[string]any{"enabled": false}, "login.password": map[string]any{"enabled": false},
			"note.body": map[string]any{"enabled": false}},
	}
	for name, c := range map[string]*Core{
		"nothing": New(Options{ConfigLocator: path}),
		"no port": func() *Core {
			k, h := testContract()
			return New(Options{Host: &h, ConfigLocator: path, Contracts: []*contract.Contract{k}})
		}(),
		"no host": func() *Core {
			k, _ := testContract()
			return New(Options{ConfigLocator: path, Port: nopPort{}, Contracts: []*contract.Contract{k}})
		}(),
	} {
		if got := scopeOf(t, c.Call("status", nil)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestAContractThatDoesNotFitTheSessionHostOrPlatformBindsNothing(t *testing.T) {
	path := writeConfig(t, searchVault())
	k, host := testContract()
	other := contract.HostIdentity{Product: "p", Version: "2"}
	aarch := [2]string{"linux", "aarch64"}
	x86 := [2]string{"linux", "x86_64"}
	two := *k
	for name, o := range map[string]Options{
		"host":     {Host: &other, Contracts: []*contract.Contract{k}, PlatformPin: &x86},
		"platform": {Host: &host, Contracts: []*contract.Contract{k}, PlatformPin: &aarch},
		"two":      {Host: &host, Contracts: []*contract.Contract{k, &two}, PlatformPin: &x86},
	} {
		o.ConfigLocator, o.Port = path, nopPort{}
		if enabled(scopeOf(t, New(o).Call("status", nil)), "discover") {
			t.Errorf("%s: bound", name)
		}
	}
}

func TestUnusableLocatorsAndFilesFailClosedEvenForStatus(t *testing.T) {
	good := writeConfig(t, vaultJSON(``))
	for name, locator := range map[string]string{"missing": "", "relative": "relative/config.json", "unnormalized": good + "/../config.json",
		"absent file": filepath.Join(t.TempDir(), "none.json")} {
		r := bound(locator).Call("status", nil)
		if r["outcome"] != "unavailable" || r["code"] != "capability_disabled" || r["next_action"] != "inspect_capability" {
			t.Errorf("%s: %v", name, r)
		}
		if _, has := r["scope"]; has {
			t.Errorf("%s: scope", name)
		}
	}
}

func TestEveryOtherOperationFailsClosedUntilItsStageAndUnknownOnesAreDenied(t *testing.T) {
	c := bound(writeConfig(t, searchVault()))
	for _, op := range []string{"discover", "read.login", "read.note", "fill", "trash.list", "alias.create"} {
		r := c.Call(op, map[string]any{})
		if r["operation"] != op || r["outcome"] != "unavailable" || r["code"] != "capability_disabled" {
			t.Errorf("%s: %v", op, r)
		}
	}
	r := c.Call("nope", nil)
	if r["operation"] != "unknown" || r["outcome"] != "denied" || r["code"] != "unknown_operation" {
		t.Errorf("%v", r)
	}
}

func TestTheReceiptShape(t *testing.T) {
	now := time.Date(2026, 12, 6, 1, 2, 3, 0, time.UTC)
	c := New(Options{Now: func() time.Time { return now }})
	r := c.Call("status", nil)
	want := Receipt{"schema": "v1", "operation": "status", "outcome": "unavailable", "code": "capability_disabled",
		"next_action": "inspect_capability", "observed_at": "2026-12-06T01:02:03Z"}
	if !reflect.DeepEqual(r, want) {
		t.Errorf("%v", r)
	}
	if f := c.FailureReceipt("bogus"); f["operation"] != "unknown" || f["code"] != "capability_disabled" {
		t.Errorf("%v", f)
	}
}

// skipOffLinux: these tests drive POSIX paths and the Linux platform pin; the Windows job runs the
// OS-independent tests until Windows support (G11).
func skipOffLinux(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only until Windows support")
	}
}
