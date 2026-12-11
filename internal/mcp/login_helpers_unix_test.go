//go:build linux || darwin

package mcp

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/cdp"
	"github.com/Ezopek/proton-pass-mcp/internal/cdp/cdptest"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/fill"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
	"github.com/Ezopek/proton-pass-mcp/internal/qualification"
)

// Helpers of the tests of the login tool (tests/test_login.py and the tests that import it): the real server, the real core, the real
// community adapter over the fake CLI, the real CDP client over the in-memory DevTools endpoint of cdptest. HARNESS ONLY, synthetic
// data: no browser, JavaScript or host runs, so what the page scripts do in Chromium is not shown here.

const (
	fillPW     = "SYNTHETIC-FILL-PASSWORD-7c2e"
	fillSeed   = "SYNTHETICFILLSEEDJBSWY3DPEHPK3PXP"
	fillUser   = "fill-user@example.invalid"
	fillOrigin = "https://one.example.invalid"
	fillCode   = "246810"
)

// The triples of the core's refusals (tests/test_fill.py); the tool's own are fill.BrowserRequired and the rest.
var (
	fillNoMatch          = fill.Triple{"not_found", "no_matching_login", "correct_request"}
	fillChanged          = fill.Triple{"denied", "snapshot_changed", "none"}
	fillExpiring         = fill.Triple{"unavailable", "otp_expiring", "none"}
	fillPermissionDenied = fill.Triple{"denied", "permission_denied", "contact_operator"}
	fillFieldMissing     = fill.Triple{"unavailable", "field_missing", "correct_request"}
	fillAmbiguous        = fill.Triple{"ambiguous", "none", "narrow_scope"}
	fillUpstream         = fill.Triple{"unavailable", "upstream_unavailable", "contact_operator"}
)

func tripleOf(rc msg) fill.Triple { return fill.Triple{rc["outcome"], rc["code"], rc["next_action"]} }

// fillLogin is the login of the fixtures: the page's origin and a second URL, a username, a password and a seed.
func fillLogin(share, item string, over map[string]any) fakecli.Doc {
	doc := fakecli.SeedLogin(share, item, map[string]any{"username": fillUser, "email": "", "password": fillPW,
		"urls": []any{fillOrigin, "https://two.example.invalid/login"}, "totp": "otpauth://totp/Synthetic:me?secret=" + fillSeed + "&digits=6",
		"fields": []any{}})
	for k, v := range over {
		doc[k] = v
	}
	return doc
}

// fillVault is a vault entry of the configuration with every permission off unless the flags say otherwise.
func fillVault(vaultID, shareID string, flags map[string]any) map[string]any {
	m := map[string]any{"vault_id": vaultID, "share_id": shareID, "search": false, "titles": false, "read": []any{}}
	for k, v := range flags {
		m[k] = v
	}
	return m
}

// fillFlags is the `work` vault of the Python FillCase: fill and fill_otp.
func fillFlags() map[string]any { return map[string]any{"fill": true, "fill_otp": true} }

// formlessFlags is the Python FLAGS of tests/test_formless.py.
func formlessFlags() map[string]any {
	return map[string]any{"fill": true, "fill_otp": true, "titles": true, "fill_formless": true}
}

// newFillCore is a core over the community adapter on the fake CLI, with the clock, the sleep and the TOTP minimum of the caller.
func newFillCore(cli *fakecli.Fake, locator string, mono func() time.Duration, sleep func(time.Duration), minOTP int) *core.Core {
	host := live.CommunityHost
	pin := qualification.PlatformPin()
	return core.New(core.Options{Host: &host, ConfigLocator: locator, Port: community.New(cli),
		Contracts: []*contract.Contract{live.CommunityContract()}, PlatformPin: &pin, Mono: mono, Sleep: sleep, MinOTPValiditySeconds: minOTP})
}

// loginRig is the Python LoginCase: the MCP server with the real core over the fake CLI, and a fake browser with one tab on the origin.
type loginRig struct {
	*harness
	cli     *fakecli.Fake
	cfgPath string
	clock   *monoClock
	browser *cdptest.Browser
	tab     *cdptest.Tab
	page    *cdptest.Page
	login   fakecli.Doc // the item L-1: a test changes it in place
	raw     []string    // every reply the server gave
	id      int
}

func newLoginRig(t *testing.T) *loginRig {
	t.Helper()
	oldWait, oldPoll := fill.SubmitWait, fill.Poll // the wait for a navigation that does not come, shortened
	fill.SubmitWait, fill.Poll = 30*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { fill.SubmitWait, fill.Poll = oldWait, oldPoll })
	h := newHarness(t)
	dir := t.TempDir()
	cli := fakecli.New(toolExe)
	cli.AddVault("S-1", "V-1")
	cli.AddVault("S-2", "V-2")
	r := &loginRig{harness: h, cli: cli, cfgPath: dir + "/config.json", clock: &monoClock{}, browser: cdptest.NewBrowser()}
	r.login = cli.AddItem(fillLogin("S-1", "L-1", nil))
	cli.AddItem(fillLogin("S-1", "L-2", map[string]any{"name": "Other", "urls": []any{"https://other.example.invalid"}}))
	cli.AddItem(fakecli.SeedLogin("S-1", "N-1", map[string]any{"type": "note", "urls": nil}))
	cli.AddItem(fillLogin("S-2", "X-1", map[string]any{"name": "Home one", "urls": []any{fillOrigin}}))
	r.configure(nil, nil)
	h.core = communityCore(cli, r.cfgPath, r.clock)
	r.page = cdptest.NewPage(fillOrigin)
	r.tab = r.browser.AddTab(r.page, "", "")
	open, err := cdp.MakeOpenPage(cdp.DefaultEndpoint, r.browser.Connect, "")
	if err != nil {
		t.Fatal(err)
	}
	h.open = fill.FromCDP(open)
	t.Cleanup(r.leakCheck)
	return r
}

// configure writes the file: nil is the Python default (work: fill and fill_otp; home: nothing), an empty map is a vault with no flag.
func (r *loginRig) configure(work, home map[string]any) {
	r.t.Helper()
	if work == nil {
		work = fillFlags()
	}
	if home == nil {
		home = map[string]any{}
	}
	writeConfigDoc(r.t, r.cfgPath, configDocument(map[string]any{"work": fillVault("V-1", "S-1", work), "home": fillVault("V-2", "S-2", home)}))
}

// rawCall is one tools/call of the login tool: the reply as the server gave it, kept for the sweep.
func (r *loginRig) rawCall(arguments any) msg {
	r.t.Helper()
	r.id++
	reply := r.exchange(rpc(r.id, "tools/call", msg{"name": "login", "arguments": arguments}))[0]
	data, _ := json.Marshal(reply)
	r.raw = append(r.raw, string(data))
	return reply
}

// callLogin is the tool with these arguments (nil: the page's origin) and its result; isError must say what the outcome says.
func (r *loginRig) callLogin(args map[string]any) msg {
	r.t.Helper()
	if args == nil {
		args = map[string]any{"origin": fillOrigin}
	}
	reply := r.rawCall(args)
	result := receipt(r.t, reply)
	if isErr := reply["result"].(msg)["isError"].(bool); isErr != (result["outcome"] != "ok") {
		r.t.Errorf("isError %v for %v", isErr, result)
	}
	return result
}

// audit is the lines of the audit log, none when the file does not exist.
func (r *loginRig) audit() []map[string]any {
	r.t.Helper()
	if _, err := os.Stat(r.auditPath); err != nil {
		return nil
	}
	return r.auditLines()
}

func (r *loginRig) written() []map[string]any { return r.browser.SessionScripts("write") }

func (r *loginRig) verbs() []string { return r.cli.Verbs() }

func (r *loginRig) hasVerb(verb string) bool {
	for _, v := range r.verbs() {
		if v == verb {
			return true
		}
	}
	return false
}

// refused: the result is this triple and nothing reached the page: no value written, nothing submitted.
func (r *loginRig) refused(result msg, want fill.Triple) {
	r.t.Helper()
	if got := tripleOf(result); got != want {
		r.t.Errorf("got %v, want %v: %v", got, want, result)
	}
	if len(r.page.DOM) != 0 {
		r.t.Errorf("a refusal wrote into the page: %v", r.page.DOM)
	}
	if n := len(r.written()); n != 0 {
		r.t.Errorf("a refusal wrote into the page: %d write calls", n)
	}
	if r.page.Submits != 0 {
		r.t.Errorf("a refusal submitted the page")
	}
}

func (r *loginRig) expect(result msg, want fill.Triple) {
	r.t.Helper()
	if got := tripleOf(result); got != want {
		r.t.Errorf("got %v, want %v: %v", got, want, result)
	}
}

// plan is the argument of the nth write call: nonce, origin and values.
func plan(call map[string]any) map[string]any {
	return call["arguments"].([]any)[0].(map[string]any)["value"].(map[string]any)
}

// navigateOnSubmit is a form that leads to a new document on the same origin.
func (r *loginRig) navigateOnSubmit() {
	r.page.OnSubmit = func(p *cdptest.Page) { p.Navigate(fillOrigin) }
}

// keyEvents are the Input.dispatchKeyEvent calls of every session of the browser.
func (r *loginRig) keyEvents() []map[string]any {
	var out []map[string]any
	for _, c := range r.browser.Sessions {
		for _, call := range c.Calls {
			if call.Method == "Input.dispatchKeyEvent" {
				out = append(out, call.Params)
			}
		}
	}
	return out
}

// leakCheck: a value is in the page only through the one write call; no result, audit line, argv or other CDP message holds one, and
// no connection was left open.
func (r *loginRig) leakCheck() {
	var all strings.Builder
	for _, raw := range r.raw {
		all.WriteString(raw)
	}
	if data, err := os.ReadFile(r.auditPath); err == nil {
		all.Write(data)
	}
	for _, m := range r.browser.Messages() { // the values travel in the write call only
		if params, _ := m["params"].(map[string]any); m["method"] == "Runtime.callFunctionOn" && params["functionDeclaration"] == fill.WriteJS {
			continue
		}
		data, _ := json.Marshal(m)
		all.Write(data)
	}
	for _, c := range r.cli.Calls {
		all.WriteString(strings.Join(c.Argv, " "))
	}
	for _, secret := range []string{fillPW, fillSeed, fillUser, fillCode} {
		if strings.Contains(all.String(), secret) {
			r.t.Errorf("a value outside the one write call: %q", secret)
		}
	}
	if r.browser.CloseCount() != len(r.browser.Sockets()) {
		r.t.Errorf("a connection was left open: %d closed of %d", r.browser.CloseCount(), len(r.browser.Sockets()))
	}
}

// failOnAttach makes the capture of every attach answer this method or script kind with an error.
func (r *loginRig) failOnAttach(kind string, err error) {
	r.browser.OnAttach = func(_ string, c *cdptest.Capture) { c.Errors[kind] = err }
}

var errBoom = errors.New("boom")
