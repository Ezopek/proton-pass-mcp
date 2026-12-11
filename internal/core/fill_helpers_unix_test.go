//go:build linux || darwin

// Helpers of the translated fill tests (tests/test_fill.py, tests/test_fill_www.py, tests/test_formless.py). They sit on the
// shared rig of rig_linux_test.go: the Python FillCase is flCase, a core over the real community adapter and the fake CLI with
// the fill fixture (logins L-1, L-2, a note-shaped N-1 in work, X-1 in home).

package core_test

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
)

const (
	flPW     = "SYNTHETIC-FILL-PASSWORD-7c2e"
	flSeed   = "SYNTHETICFILLSEEDJBSWY3DPEHPK3PXP"
	flUser   = "fill-user@example.invalid"
	flOrigin = "https://one.example.invalid"
	// flWWW is the page of the www tests; the saved logins of the fixture have flOrigin, its bare-host twin.
	flWWW = "https://www.one.example.invalid"
)

var (
	flNoMatch          = core.NoMatchingLogin
	flChanged          = core.SnapshotChanged
	flExpiring         = core.OTPExpiring
	flPermissionDenied = core.PermissionDenied
	flFieldMissing     = core.FieldMissing
	flAmbiguous        = core.Ambiguous
	flScopeDenied      = core.ScopeDenied
	flScopeFail        = core.ScopeFailure
	flFormNot          = core.FormNotSubmittable

	flDate = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`)
)

// flNone is a flag set that is given and empty (Python's `home={}`); a nil map means "the class default".
var flNone = map[string]any{}

// flLogin is fill_login: a login with the fixture's username, password, URLs and a seed.
func flLogin(share, item string, over map[string]any) fakecli.Doc {
	doc := fakecli.SeedLogin(share, item, map[string]any{"username": flUser, "email": "", "password": flPW,
		"urls": []any{flOrigin, "https://two.example.invalid/login"},
		"totp": "otpauth://totp/Synthetic:me?secret=" + flSeed + "&digits=6", "fields": []any{}})
	for k, v := range over {
		doc[k] = v
	}
	return doc
}

func flUpdate(doc fakecli.Doc, over map[string]any) {
	for k, v := range over {
		doc[k] = v
	}
}

func flURLs(urls ...string) []any {
	out := make([]any, len(urls))
	for i, u := range urls {
		out[i] = u
	}
	return out
}

// flVault is the module's vault(): search, titles and read off, flags merged over.
func flVault(vaultID, shareID string, flags map[string]any) map[string]any {
	return vaultEntry(vaultID, shareID, false, false, nil, flags)
}

func flConfigDoc(work, home map[string]any) map[string]any {
	return configDoc(map[string]any{"work": flVault("V-1", "S-1", work), "home": flVault("V-2", "S-2", home)}, "/syn/d1", "user")
}

// flClock is the fake clock that also records the sleeps of the core (Python's FakeClock).
type flClock struct {
	fakeClock
	sleeps []time.Duration
}

func (c *flClock) Sleep(d time.Duration) {
	c.sleeps = append(c.sleeps, d)
	c.fakeClock.Advance(d)
}

func flSecs(f float64) time.Duration { return time.Duration(f * float64(time.Second)) }

// flCase is Python's FillCase.
type flCase struct {
	t        *testing.T
	cli      *fakecli.Fake
	cfgPath  string
	clock    *flClock
	core     *core.Core
	login    fakecli.Doc
	work     map[string]any
	home     map[string]any
	receipts []core.Receipt
}

var flDefaultWork = map[string]any{"fill": true, "fill_otp": true}

// newFlCase is FillCase.setUp with the class's WORK and HOME flags (nil work: the default WORK).
func newFlCase(t *testing.T, work, home map[string]any) *flCase {
	t.Helper()
	if work == nil {
		work = flDefaultWork
	}
	if home == nil {
		home = flNone
	}
	c := &flCase{t: t, cli: fakecli.New(exe), cfgPath: filepath.Join(t.TempDir(), "config.json"), clock: &flClock{}, work: work, home: home}
	c.cli.AddVault("S-1", "V-1")
	c.cli.AddVault("S-2", "V-2")
	c.login = c.cli.AddItem(flLogin("S-1", "L-1", nil))
	c.cli.AddItem(flLogin("S-1", "L-2", map[string]any{"name": "Other", "urls": flURLs("https://other.example.invalid")}))
	c.cli.AddItem(fakecli.SeedLogin("S-1", "N-1", map[string]any{"type": "note", "urls": nil}))
	c.cli.AddItem(flLogin("S-2", "X-1", map[string]any{"name": "Home one", "urls": flURLs(flOrigin)}))
	c.configure(nil, nil)
	c.newCore(nil)
	t.Cleanup(c.tearDown)
	return c
}

// configure writes the configuration; a nil flag set is the class's default one.
func (c *flCase) configure(work, home map[string]any) {
	if work == nil {
		work = c.work
	}
	if home == nil {
		home = c.home
	}
	writeConfigFile(c.t, c.cfgPath, flConfigDoc(work, home))
}

// newCore makes the core again (the Python new_core); change adjusts the options before.
func (c *flCase) newCore(change func(*core.Options)) *core.Core {
	host := live.CommunityHost
	o := core.Options{Host: &host, ConfigLocator: c.cfgPath, PlatformPin: &linuxPin, Port: community.New(c.cli),
		Contracts: []*contract.Contract{live.CommunityContract()}, Mono: c.clock.Mono, Sleep: c.clock.Sleep}
	if change != nil {
		change(&o)
	}
	c.core = core.New(o)
	return c.core
}

// limits is the default limits changed by f.
func flLimits(f func(*contract.Limits)) contract.Limits {
	l := contract.DefaultLimits()
	f(&l)
	return l
}

func (c *flCase) withLimits(f func(*contract.Limits)) *core.Core {
	return c.newCore(func(o *core.Options) { o.Limits = flLimits(f) })
}

// args is the request of fill() with the helper's defaults; over replaces keys, rdDel removes one.
func flArgs(over map[string]any) map[string]any {
	return rdArgs(map[string]any{"origin": flOrigin, "vault": "work", "username": true, "password": true, "otp": false}, over)
}

func (c *flCase) fill(over map[string]any) core.Receipt {
	c.t.Helper()
	receipt := c.core.Call("fill", flArgs(over))
	c.receipts = append(c.receipts, receipt)
	return receipt
}

func (c *flCase) verbs() []string { return c.cli.Verbs() }

func (c *flCase) count(verb string) int {
	n := 0
	for _, v := range c.verbs() {
		if v == verb {
			n++
		}
	}
	return n
}

func (c *flCase) did(verb string) bool { return c.count(verb) > 0 }

func (c *flCase) clear() { c.cli.Calls, c.cli.SessionDirs = nil, nil }

func (c *flCase) item(share, id string) fakecli.Doc { return c.cli.Items[fakecli.Ref{share, id}] }

// tearDown is FillCase.tearDown: no secret in argv or stdin, none in a receipt but the credentials of an ok one, and no
// credentials in a refusal. (The Python log records have no counterpart: the Go core logs nothing.)
func (c *flCase) tearDown() {
	t := c.t
	var argv []string
	for _, call := range c.cli.Calls {
		argv = append(argv, strings.Join(call.Argv, " ")+string(call.Stdin))
	}
	joined := strings.Join(argv, " ")
	for _, secret := range []string{flPW, flSeed, flUser, "246810"} {
		if strings.Contains(joined, secret) {
			t.Errorf("a secret is in argv or stdin: %q", secret)
		}
	}
	for _, receipt := range c.receipts {
		shown := map[string]any{}
		for k, v := range receipt {
			shown[k] = v
		}
		if receipt["outcome"] == "ok" {
			delete(shown, "credentials")
		}
		text, _ := json.Marshal(shown)
		for _, secret := range []string{flPW, flSeed, "246810"} {
			if strings.Contains(string(text), secret) {
				t.Errorf("a secret in a receipt: %v", shown)
			}
		}
		if receipt["outcome"] != "ok" {
			if _, has := receipt["credentials"]; has {
				t.Errorf("credentials in a refusal: %v", receipt)
			}
		}
	}
}

func (c *flCase) wantTriple(r core.Receipt, want core.Triple) {
	c.t.Helper()
	wantTriple(c.t, r, want)
}

func (c *flCase) wantCode(r core.Receipt, code string) {
	c.t.Helper()
	if r["code"] != code {
		c.t.Fatalf("code %v, want %s: %v", r["code"], code, r)
	}
}

func (c *flCase) wantOutcomeCode(r core.Receipt, outcome, code string) {
	c.t.Helper()
	if r["outcome"] != outcome || r["code"] != code {
		c.t.Fatalf("receipt %v, want %s/%s", r, outcome, code)
	}
}

func (c *flCase) wantNoCredentials(r core.Receipt) {
	c.t.Helper()
	if _, has := r["credentials"]; has {
		c.t.Fatalf("credentials in %v", r)
	}
}

func (c *flCase) wantCredentials(r core.Receipt, want map[string]any) {
	c.t.Helper()
	if !reflect.DeepEqual(r["credentials"], want) {
		c.t.Fatalf("credentials %v, want %v (%v)", r["credentials"], want, r)
	}
}

func (c *flCase) wantVerbs(want ...string) {
	c.t.Helper()
	if !reflect.DeepEqual(c.verbs(), want) {
		c.t.Fatalf("verbs %v, want %v", c.verbs(), want)
	}
}

func (c *flCase) wantNoCalls() {
	c.t.Helper()
	if len(c.cli.Calls) != 0 {
		c.t.Fatalf("a process started: %v", c.verbs())
	}
}

func (c *flCase) wantNoVerb(verb string) {
	c.t.Helper()
	if c.did(verb) {
		c.t.Fatalf("unexpected %q among %v", verb, c.verbs())
	}
}

func (c *flCase) wantSleeps(want ...time.Duration) {
	c.t.Helper()
	if len(c.clock.sleeps) != len(want) || (len(want) > 0 && !reflect.DeepEqual(c.clock.sleeps, want)) {
		c.t.Fatalf("sleeps %v, want %v", c.clock.sleeps, want)
	}
}

// flStatusOps is the "operations" object of a vault of the status receipt.
func (c *flCase) statusOps(vault string) map[string]any {
	c.t.Helper()
	scope := c.core.Call("status", map[string]any{})["scope"].(map[string]any)
	return scope[vault].(map[string]any)["operations"].(map[string]any)
}

// onVerb runs f before the n-th (1-based) call of verb is answered (the Python change_at helper).
func (c *flCase) onVerb(verb string, nth int, f func()) {
	seen := 0
	c.cli.OnCall = func(called string) {
		if called == verb {
			seen++
			if seen == nth {
				f()
			}
		}
	}
}

// flFailed is a process that exited 1 with a short error text.
func flFailed() contract.ProcessOutcome { return dscExit(1, "error") }

// flUncontained is a runner that reports no containment (the real runner on a platform without it).
type flUncontained struct{ inner contract.ProcessRunner }

func (u flUncontained) Run(spec contract.ProcessSpec) contract.ProcessOutcome {
	out := u.inner.Run(spec)
	out.Contained = false
	return out
}

// flTampered is the community adapter with the value of one role replaced: an answer of a port the adapter itself would never give.
type flTampered struct {
	inner core.Port
	role  string
	value any
}

func (p flTampered) Execute(req contract.PortRequest) contract.PortResult {
	res := p.inner.Execute(req)
	if req.Role == p.role {
		res.Value = p.value
	}
	return res
}
