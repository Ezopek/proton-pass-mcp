//go:build linux || darwin

package mcp

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/fill"
)

// Translation of tests/test_login_totp.py: `login.totp`, the current TOTP code as a readable field of `read.login` and `run_with_secret`,
// over the fake community CLI. HARNESS ONLY, synthetic data. What is decided here: the vault's `read` list gates the field before the
// backend is asked, an item that is no login or has no seed is `no_totp` before the code is asked for, the 4 s rule (one wait for the
// next code) holds, and the seed is in no result or argv.
//
// Not translated here: Python's `Read.test_the_plain_read_role_never_returns_the_seed` is the adapter's own rule, covered by
// internal/backend/community TestTheTotpSeedAndForeignSelectorsAreNotAReadValue. The class RunWithSecret ran `run_with_secret` with a
// FakeChild directly; here it goes through the MCP tool over the real core with a recorded process boundary (the generic parts of the tool
// are those of runwithsecret_test.go and internal/secretrun).

var (
	fillNoTOTP = fill.Triple{"unavailable", "no_totp", "correct_request"}
	fillDenied = fill.Triple{"denied", "scope_denied", "contact_operator"}
	totpWork   = map[string]any{"read": []any{"login.totp"}, "titles": true}
	totpArgs   = map[string]any{"vault": "work", "item_id": "L-1", "field": "login.totp"}
)

// totpRig is the Python TotpFieldCase: `work` reads login.totp and has titles; a fake clock the core's waits move.
type totpRig struct {
	*harness
	cli     *fakecli.Fake
	cfgPath string
	login   fakecli.Doc
	now     time.Duration
	sleeps  []time.Duration
}

func newTotpRig(t *testing.T, minOTP int) *totpRig {
	t.Helper()
	h := newHarness(t)
	dir := t.TempDir()
	cli := fakecli.New(toolExe)
	cli.AddVault("S-1", "V-1")
	cli.AddVault("S-2", "V-2")
	r := &totpRig{harness: h, cli: cli, cfgPath: filepath.Join(dir, "config.json"), now: 1000 * time.Second}
	r.login = cli.AddItem(fillLogin("S-1", "L-1", nil))
	cli.AddItem(fillLogin("S-1", "L-2", map[string]any{"name": "Other", "urls": []any{"https://other.example.invalid"}}))
	cli.AddItem(fakecli.SeedLogin("S-1", "N-1", map[string]any{"type": "note", "urls": nil}))
	cli.AddItem(fillLogin("S-2", "X-1", map[string]any{"name": "Home one", "urls": []any{fillOrigin}}))
	r.configure(totpWork)
	r.useCore(minOTP)
	t.Cleanup(func() { // the seed is in no argv
		for _, c := range cli.Calls {
			if strings.Contains(strings.Join(c.Argv, " "), fillSeed) {
				t.Error("the seed is in an argv")
			}
		}
	})
	return r
}

func (r *totpRig) useCore(minOTP int) {
	r.core = newFillCore(r.cli, r.cfgPath, func() time.Duration { return r.now },
		func(d time.Duration) { r.sleeps = append(r.sleeps, d); r.now += d }, minOTP)
}

func (r *totpRig) configure(work map[string]any) {
	r.t.Helper()
	writeConfigDoc(r.t, r.cfgPath, configDocument(map[string]any{"work": fillVault("V-1", "S-1", work), "home": fillVault("V-2", "S-2", map[string]any{})}))
}

// read is read.login of the field; titleCheck names L-2 with its title instead of skipping the entry-title rule.
func (r *totpRig) read(titleCheck bool, over map[string]any) core.Receipt {
	args := map[string]any{}
	for k, v := range totpArgs {
		args[k] = v
	}
	for k, v := range over {
		args[k] = v
	}
	if !titleCheck {
		return r.core.CallWith("read.login", args, core.CallOptions{Untitled: true})
	}
	args["item_id"], args["item_title"] = "L-2", "Other"
	return r.core.Call("read.login", args)
}

func (r *totpRig) hasVerb(verb string) bool {
	for _, v := range r.cli.Verbs() {
		if v == verb {
			return true
		}
	}
	return false
}

// answers makes each `items totp` call give the next (code, seconds left); the last one repeats. It returns the count of such calls.
func (r *totpRig) answers(list ...[2]any) *int {
	seen := new(int)
	r.cli.OnCall = func(verb string) {
		if verb != "totp" {
			return
		}
		*seen++
		i := *seen
		if i > len(list) {
			i = len(list)
		}
		r.cli.TOTPAnswer = map[string]any{"code": list[i-1][0], "expires_in_seconds": list[i-1][1]}
	}
	return seen
}

func asJSON(v any) string { data, _ := json.Marshal(v); return string(data) }

// ---- Read ----

func TestTheCodeIsTheValueAfterItemsGetAndItemsTotpAndTheSeedIsNot(t *testing.T) {
	r := newTotpRig(t, 0)
	rc := r.read(false, nil)
	if rc["outcome"] != "ok" || rc["code"] != "none" || rc["value"] != fillCode {
		t.Fatalf("%v", rc)
	}
	wantEq(t, r.cli.Verbs(), []string{"vaults", "get", "vaults", "totp"}, "verbs")
	if s := asJSON(rc); strings.Contains(s, fillSeed) || strings.Contains(s, "otpauth") {
		t.Errorf("the seed is in the receipt: %s", s)
	}
}

func TestReadLoginWithTheItemTitleReturnsTheCodeToo(t *testing.T) {
	r := newTotpRig(t, 0)
	rc := r.read(true, nil)
	if rc["outcome"] != "ok" || rc["value"] != fillCode {
		t.Errorf("%v", rc)
	}
}

func TestASeedInATotpCustomFieldCounts(t *testing.T) {
	r := newTotpRig(t, 0)
	r.login["totp"] = ""
	r.login["fields"] = []any{map[string]any{"name": "2fa", "value": "otpauth://totp/X?secret=" + fillSeed, "type": "totp"}}
	if got := r.read(false, nil)["value"]; got != fillCode {
		t.Errorf("%v", got)
	}
}

func TestALoginWithoutASeedIsNoTotpAndTheCodeIsNeverAskedFor(t *testing.T) {
	r := newTotpRig(t, 0)
	r.login["totp"], r.login["fields"] = "", []any{}
	rc := r.read(false, nil)
	if got := tripleOf(rc); got != fillNoTOTP {
		t.Errorf("%v", rc)
	}
	if _, has := rc["value"]; has || r.hasVerb("totp") {
		t.Errorf("a value or a code request: %v %v", rc, r.cli.Verbs())
	}
}

func TestAnItemOfAnotherTypeIsNoTotp(t *testing.T) {
	r := newTotpRig(t, 0)
	if got := tripleOf(r.read(false, map[string]any{"item_id": "N-1"})); got != fillNoTOTP {
		t.Errorf("%v", got)
	}
	if r.hasVerb("totp") {
		t.Error("a code was asked for")
	}
}

func TestAnItemThatDoesNotExistIsNotNoTotp(t *testing.T) {
	r := newTotpRig(t, 0)
	rc := r.read(false, map[string]any{"item_id": "MISSING"})
	if rc["code"] == "no_totp" || rc["outcome"] != "unavailable" {
		t.Errorf("%v", rc)
	}
	if r.hasVerb("totp") {
		t.Error("a code was asked for")
	}
}

func TestWithoutLoginTotpOnTheReadListTheBackendIsNotAsked(t *testing.T) {
	r := newTotpRig(t, 0)
	r.configure(map[string]any{"read": []any{"login.password"}, "titles": true})
	if got := tripleOf(r.read(false, nil)); got != fillDenied {
		t.Errorf("%v", got)
	}
	if len(r.cli.Calls) != 0 {
		t.Error("the backend was asked")
	}
}

func TestLoginTotpAloneDoesNotGrantThePassword(t *testing.T) {
	r := newTotpRig(t, 0)
	if got := tripleOf(r.read(false, map[string]any{"field": "login.password"})); got != fillDenied {
		t.Errorf("%v", got)
	}
	if len(r.cli.Calls) != 0 {
		t.Error("the backend was asked")
	}
}

func TestTheReadListLosingTheEntryAfterTheItemWasReadStopsTheCode(t *testing.T) {
	r := newTotpRig(t, 0)
	r.cli.OnCall = func(verb string) {
		if verb == "get" {
			r.configure(map[string]any{"read": []any{"login.password"}, "titles": true})
		}
	}
	rc := r.read(false, nil)
	if got := tripleOf(rc); got != fillDenied {
		t.Errorf("%v", got)
	}
	if _, has := rc["value"]; has {
		t.Error("a value")
	}
}

// ---- Wait ----

func TestAShortCodeIsDroppedAndTheNextOneReturnedAfterOneWait(t *testing.T) {
	r := newTotpRig(t, 0)
	seen := r.answers([2]any{"111111", 2}, [2]any{"222222", 25})
	rc := r.read(false, nil)
	if rc["outcome"] != "ok" || rc["value"] != "222222" {
		t.Fatalf("%v", rc)
	}
	wantEq(t, r.sleeps, []time.Duration{2500 * time.Millisecond}, "sleeps")
	if *seen != 2 {
		t.Errorf("%d code requests", *seen)
	}
	if strings.Contains(asJSON(rc), "111111") {
		t.Error("the dropped code is in the receipt")
	}
}

func TestExactlyTheThresholdIsEnough(t *testing.T) {
	r := newTotpRig(t, 0)
	r.answers([2]any{"111111", 4})
	if got := r.read(false, nil)["value"]; got != "111111" {
		t.Errorf("%v", got)
	}
	if len(r.sleeps) != 0 {
		t.Errorf("slept %v", r.sleeps)
	}
}

func TestASecondShortCodeIsOtpExpiringAndNothingIsReturned(t *testing.T) {
	r := newTotpRig(t, 0)
	seen := r.answers([2]any{"111111", 2}, [2]any{"222222", 3})
	rc := r.read(false, nil)
	if got := tripleOf(rc); got != fillExpiring {
		t.Errorf("%v", rc)
	}
	if _, has := rc["value"]; has {
		t.Error("a value")
	}
	if *seen != 2 {
		t.Errorf("%d code requests", *seen)
	}
}

func TestTheSettingMovesTheThreshold(t *testing.T) {
	r := newTotpRig(t, 10)
	r.answers([2]any{"111111", 9}, [2]any{"222222", 25})
	if got := r.read(false, nil)["value"]; got != "222222" {
		t.Errorf("%v", got)
	}
	if len(r.sleeps) != 1 {
		t.Errorf("slept %v", r.sleeps)
	}
}

// ---- RunWithSecret (through the MCP tool) ----

func runTotp(r *totpRig, child *recorder, over map[string]any) (map[string]any, bool) {
	args := map[string]any{"vault": "work", "item_id": "L-1", "field": "login.totp", "command": []string{"tool"}}
	for k, v := range over {
		args[k] = v
	}
	r.spawn = child.run
	return call(r.harness, args)
}

func TestTheCodeGoesOnStdinAndIsMaskedInTheOutput(t *testing.T) {
	r := newTotpRig(t, 0)
	child := &recorder{out: fillCode} // a command that prints the stdin it was given
	rc, _ := runTotp(r, child, nil)
	if rc["outcome"] != "ok" || rc["code"] != "none" {
		t.Fatalf("%v", rc)
	}
	if string(child.starts[0].Stdin) != fillCode {
		t.Errorf("stdin %q", child.starts[0].Stdin)
	}
	if rc["stdout"] != "[masked]" || rc["masked_count"] != float64(1) {
		t.Errorf("%v", rc)
	}
	if s := asJSON(rc); strings.Contains(s, fillCode) || strings.Contains(s, fillSeed) {
		t.Error("a value in the receipt")
	}
	if strings.Contains(strings.Join(child.starts[0].Argv, " "), fillCode) {
		t.Error("the code is in the argv")
	}
}

func TestTheCodeCanBeDeliveredInAVariable(t *testing.T) {
	r := newTotpRig(t, 0)
	child := &recorder{}
	runTotp(r, child, map[string]any{"env": "OTP"})
	if len(child.starts) != 1 || child.starts[0].EnvName != "OTP" || child.starts[0].EnvValue != fillCode {
		t.Errorf("%+v", child.starts)
	}
}

func TestAnItemWithoutASeedIsNoTotpAndNoCommandStarts(t *testing.T) {
	r := newTotpRig(t, 0)
	r.login["totp"], r.login["fields"] = "", []any{}
	child := &recorder{}
	rc, _ := runTotp(r, child, nil)
	if got := tripleOf(rc); got != fillNoTOTP {
		t.Errorf("%v", rc)
	}
	if len(child.starts) != 0 {
		t.Error("a command started")
	}
}

func TestWithoutLoginTotpOnTheReadListTheResultIsScopeDeniedAndTheBackendIsNotAsked(t *testing.T) {
	r := newTotpRig(t, 0)
	r.configure(map[string]any{"read": []any{"login.password"}})
	child := &recorder{}
	rc, _ := runTotp(r, child, nil)
	if got := tripleOf(rc); got != fillDenied {
		t.Errorf("%v", rc)
	}
	if len(child.starts) != 0 || len(r.cli.Calls) != 0 {
		t.Errorf("%d starts, %d backend calls", len(child.starts), len(r.cli.Calls))
	}
}

func TestAnExpiringCodeWaitsOnceAndTheCommandGetsTheNextOne(t *testing.T) {
	r := newTotpRig(t, 0)
	r.answers([2]any{"111111", 1}, [2]any{"222222", 25})
	child := &recorder{}
	rc, _ := runTotp(r, child, nil)
	if rc["code"] != "none" {
		t.Fatalf("%v", rc)
	}
	if string(child.starts[0].Stdin) != "222222" {
		t.Errorf("stdin %q", child.starts[0].Stdin)
	}
	if len(r.sleeps) != 1 {
		t.Errorf("slept %v", r.sleeps)
	}
}

func TestAnExpiringCodeThatCannotBeReplacedStartsNoCommand(t *testing.T) {
	r := newTotpRig(t, 0)
	r.cli.TOTPAnswer = map[string]any{"code": "111111", "expires_in_seconds": 1}
	child := &recorder{}
	rc, _ := runTotp(r, child, nil)
	if got := tripleOf(rc); got != fillExpiring {
		t.Errorf("%v", rc)
	}
	if len(child.starts) != 0 {
		t.Error("a command started")
	}
}
