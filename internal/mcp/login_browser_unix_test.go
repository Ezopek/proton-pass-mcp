//go:build linux || darwin

package mcp

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/cdp/cdptest"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/fill"
)

// Translation of the core-facing parts of tests/test_browser_fill.py: the classes Login, Totp, Refusals, BetweenInspectionAndWrite and
// WriteFailures where they use the real core and the fake community CLI, here through the MCP server and the real CDP client over the
// in-memory DevTools endpoint. The page-facing parts (the final check, the write replies, the inspection shapes, the page scripts as
// text) are internal/fill's tests over a scripted core; they are not repeated here.

// sessionMethods are the CDP commands of the only session, in order.
func (r *loginRig) sessionMethods() []string {
	out := []string{}
	for _, c := range r.browser.Sessions {
		for _, call := range c.Calls {
			out = append(out, call.Method)
		}
	}
	return out
}

func (r *loginRig) clearContexts() []any {
	out := []any{}
	for _, c := range r.browser.SessionScripts("clear") {
		out = append(out, c["executionContextId"])
	}
	return out
}

// ---- Login ----

func TestEveryResultNamesItsSchemaAndOperation(t *testing.T) {
	r := newLoginRig(t)
	for _, result := range []msg{r.callLogin(nil), r.callLogin(map[string]any{})} { // a login and an invalid request
		if result["schema"] != "v1" || result["operation"] != "login" {
			t.Errorf("%v", result)
		}
	}
}

func TestANamedItemIsUsedWhenItIsACandidate(t *testing.T) {
	r := newLoginRig(t)
	r.cli.AddItem(fillLogin("S-1", "L-3", map[string]any{"name": "Second", "urls": []any{fillOrigin}, "password": "second-password"}))
	r.configure(map[string]any{"fill": true, "fill_otp": true, "titles": true}, nil)
	if outcome := r.callLogin(nil)["outcome"]; outcome != "ambiguous" {
		t.Fatalf("%v", outcome)
	}
	result := r.callLogin(map[string]any{"origin": fillOrigin, "item_id": "L-1", "item_title": "Synthetic login"})
	if result["outcome"] != "ok" {
		t.Fatalf("%v", result)
	}
	if got := plan(r.written()[0])["values"].(map[string]any)["password"]; got != fillPW {
		t.Errorf("password %v", got)
	}
}

func TestAnAmbiguityReturnsCandidatesAndWritesNothing(t *testing.T) {
	r := newLoginRig(t)
	r.cli.AddItem(fillLogin("S-1", "L-3", map[string]any{"name": "Second", "urls": []any{fillOrigin}}))
	result := r.callLogin(nil)
	r.refused(result, fillAmbiguous)
	wantEq(t, result["candidates"], []msg{{"vault": "work", "item_id": "L-1"}, {"vault": "work", "item_id": "L-3"}}, "candidates")
	if result["submitted"] != false || len(result["filled"].([]any)) != 0 {
		t.Errorf("a refusal says that nothing was typed or submitted: %v", result)
	}
}

func TestAPageWithoutAFormIsRefusedBeforeASecretIsAskedFor(t *testing.T) {
	r := newLoginRig(t)
	r.page.HasForm = false // a single-page app whose button submits by script: there is no form to submit
	r.refused(r.callLogin(nil), fill.FormNotSubmittable)
	if len(r.cli.Calls) != 0 {
		t.Error("an item was listed or read")
	}
	wantEq(t, r.sessionMethods(), []string{"Page.getFrameTree", "Page.createIsolatedWorld", "Runtime.callFunctionOn"}, "commands")
}

func TestAUsernameOnlyStepIsFilledAndSubmitted(t *testing.T) {
	r := newLoginRig(t)
	r.page.SetFields("username")
	result := r.callLogin(nil)
	wantEq(t, result["filled"], []string{"username"}, "filled")
	if result["submitted"] != true {
		t.Errorf("%v", result)
	}
}

func TestAnItemWithoutAPasswordForAPageWithAPasswordFieldTypesNothing(t *testing.T) {
	r := newLoginRig(t)
	r.login["password"] = ""
	r.refused(r.callLogin(nil), fillFieldMissing)
}

// ---- Totp ----

func newTotpPageRig(t *testing.T) *loginRig {
	t.Helper()
	r := newLoginRig(t)
	r.page.SetFields("username", "password", "otp")
	return r
}

func TestTheCodeFieldOnTheSamePageIsTypedInTheSameCallAndNeverReturned(t *testing.T) {
	r := newTotpPageRig(t)
	r.navigateOnSubmit()
	result := r.callLogin(nil)
	if result["outcome"] != "ok" || result["submitted"] != true {
		t.Fatalf("%v", result)
	}
	wantEq(t, result["filled"], []string{"username", "password", "otp"}, "filled")
	wantEq(t, plan(r.written()[0])["values"], map[string]any{"username": fillUser, "password": fillPW, "otp": fillCode}, "values")
	if !r.hasVerb("totp") {
		t.Error("the code was not asked for")
	}
}

func TestALaterCodeStepRunsTheFullCheckAgainAndTypesOnlyTheCode(t *testing.T) {
	r := newTotpPageRig(t)
	r.page.SetFields("otp")
	r.navigateOnSubmit()
	result := r.callLogin(nil)
	wantEq(t, result["filled"], []string{"otp"}, "filled")
	if result["submitted"] != true {
		t.Errorf("%v", result)
	}
	wantEq(t, plan(r.written()[0])["values"], map[string]any{"otp": fillCode}, "values")
	wantEq(t, r.verbs()[:4], []string{"vaults", "list", "vaults", "get"}, "verbs") // list and get again, then the code
}

func TestACodeStepOnAnotherOriginIsRefusedAndTheCodeIsNeverFetched(t *testing.T) {
	r := newTotpPageRig(t)
	r.page.SetFields("otp")
	r.page.Origin = "https://login.other.example.invalid"
	r.refused(r.callLogin(map[string]any{"origin": r.page.Origin}), fillNoMatch)
	if r.hasVerb("totp") {
		t.Error("the code was asked for")
	}
}

func TestACodeFieldWithoutFillOtpIsRefusedBeforeAnyItemIsReadAndNothingIsTyped(t *testing.T) {
	r := newTotpPageRig(t)
	r.configure(map[string]any{"fill": true}, nil)
	r.refused(r.callLogin(nil), fillPermissionDenied)
	if r.hasVerb("get") || r.hasVerb("totp") {
		t.Errorf("%v", r.verbs())
	}
}

func TestACodeStepWithoutFillOtpIsRefusedTheSameWay(t *testing.T) {
	r := newTotpPageRig(t)
	r.configure(map[string]any{"fill": true}, nil)
	r.page.SetFields("otp")
	r.refused(r.callLogin(nil), fillPermissionDenied)
	if r.hasVerb("get") || r.hasVerb("totp") {
		t.Errorf("%v", r.verbs())
	}
}

func TestAnItemWithoutASeedForAPageWithACodeFieldTypesNothingAndAsksForNoCode(t *testing.T) {
	r := newTotpPageRig(t)
	r.login["totp"] = ""
	r.refused(r.callLogin(nil), fillFieldMissing)
	if r.hasVerb("totp") {
		t.Error("the code was asked for")
	}
}

func TestACodeAboutToExpireIsRefusedWithNothingTyped(t *testing.T) {
	r := newTotpPageRig(t)
	r.cli.TOTPAnswer = map[string]any{"code": fillCode, "expires_in_seconds": 2}
	r.refused(r.callLogin(nil), fillExpiring)
}

// ---- Refusals ----

func TestWithoutFillInTheConfigurationNothingTouchesThePage(t *testing.T) {
	r := newLoginRig(t)
	r.configure(map[string]any{"search": true, "read": []any{"login.password"}}, nil)
	r.refused(r.callLogin(nil), fill.ScopeDenied)
	if len(r.browser.Sockets()) != 0 || len(r.cli.Calls) != 0 {
		t.Error("the page or the backend was touched")
	}
}

func TestAVaultThatHasNoFillIsNeverASourceOfTheLogin(t *testing.T) {
	r := newLoginRig(t)
	r.configure(map[string]any{"fill": false}, map[string]any{"fill": false}) // no vault has fill: the same refusal, before any tab is opened
	r.refused(r.callLogin(nil), fill.ScopeDenied)
	if len(r.browser.Sockets()) != 0 {
		t.Error("a tab was opened")
	}
}

func TestWithoutABackendTheToolFailsClosedBeforeThePage(t *testing.T) {
	r := newLoginRig(t)
	r.core = core.New(core.Options{ConfigLocator: r.cfgPath})
	result := r.callLogin(nil)
	if result["outcome"] != "unavailable" || result["code"] != "capability_disabled" {
		t.Errorf("%v", result)
	}
	if len(r.browser.Sockets()) != 0 {
		t.Error("a tab was opened")
	}
}

func TestWithoutAConfigurationFileItFailsClosed(t *testing.T) {
	r := newLoginRig(t)
	writeRawConfig(t, r.cfgPath, []byte("{"))
	r.refused(r.callLogin(nil), fill.Disabled)
	if len(r.browser.Sockets()) != 0 {
		t.Error("a tab was opened")
	}
}

func TestTheInputIsClosed(t *testing.T) {
	o := fillOrigin
	r := newLoginRig(t)
	// The values that are not an object (a list, a text) are a protocol error of the server, tested in TestTheInputIsClosedThroughTheServer.
	for _, args := range []map[string]any{{"url": o}, {"selector": "#password"}, {"value": fillPW}, {"endpoint": "ws://x"}, {}, {"item_id": "L-1"},
		{"origin": o, "vault": "work"}, {"origin": o, "item_id": ""}, {"origin": o, "item_id": 5}, {"origin": o, "item_id": "L-1"},
		{"origin": o, "item_title": "Synthetic login"}, {"origin": o, "item_id": "L-1", "item_title": ""}, {"origin": o, "item_id": "L-1", "item_title": 5},
		{"origin": o, "item_id": "", "item_title": "Synthetic login"}, {"origin": o, "submit": true}, {"origin": o, "url": o}, {"origin": o + "/"},
		{"origin": o + "/login"}, {"origin": "https://One.example.invalid"}, {"origin": "one.example.invalid"}, {"origin": "null"},
		{"origin": 5}, {"origin": nil}, {"origin": []any{o}}} {
		result := r.callLogin(args)
		if result["outcome"] != "denied" || result["code"] != "invalid_request" {
			t.Errorf("%v: %v", args, result)
		}
	}
	if len(r.browser.Sockets()) != 0 || len(r.cli.Calls) != 0 {
		t.Error("a bad request reached the page or the backend")
	}
}

func TestATabThatIsNotOnTheRequestedOriginIsOriginChangedAndNeverReachesItemsGet(t *testing.T) {
	for _, moved := range []string{"https://evil.example.invalid", fillOrigin + ":8443", "http://one.example.invalid", "https://one.example.invalid.evil.test"} {
		t.Run(moved, func(t *testing.T) {
			r := newLoginRig(t)
			r.tab.URL = fillOrigin + "/login" // the tab was chosen by this address, then it moved on
			r.page.Origin = moved
			r.refused(r.callLogin(nil), fill.OriginChanged)
			if len(r.cli.Calls) != 0 {
				t.Error("the backend was asked")
			}
		})
	}
}

func TestAnOriginWithoutASavedLoginFindsNoneAndNeverReachesItemsGet(t *testing.T) {
	r := newLoginRig(t)
	other := "https://nobody.example.invalid"
	r.page.Origin = other
	r.refused(r.callLogin(map[string]any{"origin": other}), fillNoMatch)
	if r.hasVerb("get") {
		t.Error("an item was read")
	}
}

func TestPageTextCannotNameAnotherItemTheModelCannotEither(t *testing.T) {
	r := newLoginRig(t)
	r.refused(r.callLogin(map[string]any{"origin": fillOrigin, "item_id": "X-1", "item_title": "Home one"}), fillNoMatch) // an item of a vault without fill
	if r.hasVerb("get") {
		t.Error("an item was read")
	}
}

func TestAnOpaqueOriginNamesNoSite(t *testing.T) {
	r := newLoginRig(t)
	r.tab.URL = fillOrigin + "/login"
	r.page.Origin = "null"
	r.refused(r.callLogin(nil), fill.OriginChanged)
	if len(r.cli.Calls) != 0 {
		t.Error("the backend was asked")
	}
}

func TestAFormWhoseActionHasAnotherOriginIsOriginChangedBeforeAnySecretIsReadOrValueTyped(t *testing.T) {
	r := newLoginRig(t)
	r.page.ActionSame = false
	r.refused(r.callLogin(nil), fill.OriginChanged)
	if len(r.cli.Calls) != 0 {
		t.Error("the backend was asked")
	}
	wantEq(t, r.sessionMethods(), []string{"Page.getFrameTree", "Page.createIsolatedWorld", "Runtime.callFunctionOn"}, "commands")
}

func TestAListenerThatMovesTheActionWhileTypingStopsTheTypingAndIsOriginChangedNotSuccess(t *testing.T) {
	r := newLoginRig(t)
	r.page.FlipActionAfter = "username"
	result := r.callLogin(nil)
	r.expect(result, fill.OriginChanged)
	if _, has := result["filled"]; has {
		t.Error("a refusal after the typing began names what was filled")
	}
	wantEq(t, r.page.DOM, map[string]string{"username": fillUser}, "the password was never written; the identifier stays, as after any submit")
	if r.page.Submits != 0 || len(r.browser.SessionScripts("clear")) != 1 {
		t.Errorf("submits %d, clear scripts %d", r.page.Submits, len(r.browser.SessionScripts("clear")))
	}
}

func TestAFocusListenerThatMovesTheActionStopsTheTypingBeforeTheValueIsSet(t *testing.T) {
	for kind, dom := range map[string]map[string]string{"password": {"username": fillUser}, "username": {}} {
		t.Run(kind, func(t *testing.T) {
			r := newLoginRig(t)
			r.page.FlipActionOnFocus = kind
			result := r.callLogin(nil)
			if result["outcome"] != "denied" || result["code"] != "origin_changed" {
				t.Errorf("%v", result)
			}
			wantEq(t, r.page.DOM, dom, "the value of the field whose focus moved the action was never set")
			if r.page.Submits != 0 {
				t.Error("submitted")
			}
		})
	}
}

func TestAListenerThatMovesTheActionAfterTheLastFieldIsOriginChangedToo(t *testing.T) {
	r := newLoginRig(t)
	r.page.FlipActionAfter = "password"
	result := r.callLogin(nil)
	if result["outcome"] != "denied" || result["code"] != "origin_changed" {
		t.Errorf("%v", result)
	}
	if r.page.Submits != 0 {
		t.Error("submitted")
	}
	wantEq(t, r.page.DOM, map[string]string{"username": fillUser}, "the password typed was cleared by the final check")
}

func TestAMovedActionAndAFailedFinalCheckIsCleanupUnverified(t *testing.T) {
	r := newLoginRig(t)
	r.page.FlipActionAfter = "password"
	r.page.Sticky = []string{"password"}
	if code := r.callLogin(nil)["code"]; code != "cleanup_unverified" {
		t.Errorf("%v", code)
	}
}

func TestAPageWithNoFieldsGetsNoSecretRead(t *testing.T) {
	r := newLoginRig(t)
	r.page.SetFields() // an iframe-only or passkey-only page looks like this
	r.refused(r.callLogin(nil), fill.NoFields)
	if len(r.cli.Calls) != 0 {
		t.Error("the backend was asked")
	}
}

func TestAHandleThatIsNoLongerValidIsBrowserRequiredWithoutReadingASecret(t *testing.T) {
	r := newLoginRig(t)
	r.browser.OnAttach = func(_ string, c *cdptest.Capture) { c.Valid = false }
	r.refused(r.callLogin(nil), fill.BrowserRequired)
	if len(r.cli.Calls) != 0 {
		t.Error("the backend was asked")
	}
}

func TestACDPErrorDuringTheInspectionIsBrowserRequiredAndItsTextIsDropped(t *testing.T) {
	for _, kind := range []string{"inspect", "Page.getFrameTree", "Page.createIsolatedWorld"} {
		t.Run(kind, func(t *testing.T) {
			r := newLoginRig(t)
			r.failOnAttach(kind, errors.New("boom "+fillPW))
			r.refused(r.callLogin(nil), fill.BrowserRequired)
			if len(r.cli.Calls) != 0 {
				t.Error("the backend was asked")
			}
		})
	}
	t.Run("late answer", func(t *testing.T) { // the answer does not come within the allowance
		old := fill.CDPTimeout
		fill.CDPTimeout = 100 * time.Millisecond
		t.Cleanup(func() { fill.CDPTimeout = old })
		r := newLoginRig(t)
		r.browser.MessageHook = func(_ *cdptest.Sock, m map[string]any) []byte {
			if m["method"] == "Runtime.callFunctionOn" {
				return []byte{} // no answer at all
			}
			return nil
		}
		r.refused(r.callLogin(nil), fill.BrowserRequired)
		if len(r.cli.Calls) != 0 {
			t.Error("the backend was asked")
		}
	})
}

func TestABackendErrorIsTheCoresFixedRefusalAndNothingIsTyped(t *testing.T) {
	r := newLoginRig(t)
	r.cli.Faults["get"] = cliFail(1, "error "+fillPW)
	r.refused(r.callLogin(nil), fillUpstream)
}

// ---- BetweenInspectionAndWrite ----

func TestANavigationAfterTheInspectionDestroysTheContextAndNothingIsWrittenButACDPErrorIsUnknown(t *testing.T) {
	r := newLoginRig(t)
	r.cli.OnCall = func(verb string) { // same origin, new document
		if verb == "get" {
			r.page.Navigate(fillOrigin)
		}
	}
	result := r.callLogin(nil) // a destroyed context and a lost answer look alike: no refusal is claimed
	if result["outcome"] != "uncertain_write" || result["code"] != "commit_unknown" {
		t.Errorf("%v", result)
	}
	if len(r.page.DOM) != 0 {
		t.Errorf("%v", r.page.DOM)
	}
	if n := len(r.written()); n != 1 { // the write was attempted and the host refused it
		t.Errorf("%d write calls", n)
	}
	wantEq(t, r.clearContexts(), []any{float64(2)}, "the new document was read back too")
	if r.page.Submits != 0 {
		t.Error("submitted")
	}
}

func TestANavigationToAnotherOriginWritesNothingEither(t *testing.T) {
	r := newLoginRig(t)
	r.cli.OnCall = func(verb string) {
		if verb == "get" {
			r.page.Navigate("https://evil.example.invalid")
		}
	}
	if code := r.callLogin(nil)["code"]; code != "commit_unknown" {
		t.Errorf("%v", code)
	}
	if len(r.page.DOM) != 0 {
		t.Errorf("%v", r.page.DOM)
	}
}

func TestTheWriteScriptChecksNonceAndOriginItselfWhenTheContextSurvives(t *testing.T) {
	r := newLoginRig(t)
	r.cli.OnCall = func(verb string) {
		if verb == "get" {
			r.page.Origin = "https://evil.example.invalid" // the context is not destroyed, the document is another
		}
	}
	if code := r.callLogin(nil)["code"]; code != "origin_changed" {
		t.Errorf("%v", code)
	}
	if len(r.page.DOM) != 0 {
		t.Errorf("%v", r.page.DOM)
	}
	r.page.Origin = fillOrigin
	r.cli.OnCall = func(verb string) {
		if verb == "get" {
			r.page.Nonce = "forged"
		}
	}
	if code := r.callLogin(nil)["code"]; code != "origin_changed" {
		t.Errorf("%v", code)
	}
	if len(r.page.DOM) != 0 {
		t.Errorf("%v", r.page.DOM)
	}
}

func TestASnapshotChangeBetweenTheListingAndTheGetWritesNothing(t *testing.T) {
	r := newLoginRig(t)
	r.cli.OnCall = func(verb string) {
		if verb == "get" {
			r.login["revision"] = 9
		}
	}
	r.refused(r.callLogin(nil), fillChanged)
}

func TestAVaultRepointedOrFillSwitchedOffAfterTheInspectionWritesNothing(t *testing.T) {
	r := newLoginRig(t)
	r.cli.OnCall = func(verb string) {
		if verb == "list" {
			r.configure(map[string]any{"fill": false}, nil)
		}
	}
	r.refused(r.callLogin(nil), fill.ScopeDenied)
}

func TestTheConnectionDroppingBeforeTheWriteIsCleanupUnverified(t *testing.T) {
	r := newLoginRig(t)
	var capture *cdptest.Capture
	r.browser.OnAttach = func(_ string, c *cdptest.Capture) { capture = c }
	r.cli.OnCall = func(verb string) {
		if verb == "get" {
			capture.Valid = false
		}
	}
	result := r.callLogin(nil) // the write call was made: whether the page took it is unknown, and the handle cannot say
	r.expect(result, fill.CleanupUnverified)
	if len(r.page.DOM) != 0 { // the handle refused the write
		t.Errorf("%v", r.page.DOM)
	}
}

// ---- WriteFailures (the first three; the fourth is a scripted core and stays in internal/fill) ----

// replaceWrite makes the answer of the write script this reply (nil proceed: the page is not touched).
func (r *loginRig) replaceWrite(value map[string]any, exception string, touchPage bool) {
	r.browser.OnAttach = func(_ string, c *cdptest.Capture) {
		c.Around = func(method, kind string, _ map[string]any, proceed func() (map[string]any, error)) (map[string]any, error) {
			if kind != "write" {
				return proceed()
			}
			if touchPage {
				if _, err := proceed(); err != nil {
					return nil, err
				}
			}
			if exception != "" {
				return map[string]any{"id": 9, "result": map[string]any{"exceptionDetails": map[string]any{"text": "Uncaught " + exception},
					"result": map[string]any{"type": "object"}}}, nil
			}
			return map[string]any{"id": 9, "result": map[string]any{"result": map[string]any{"type": "object", "value": value}}}, nil
		}
	}
}

func TestAMalformedWriteReplyIsARefusal(t *testing.T) {
	r := newLoginRig(t)
	r.replaceWrite(map[string]any{"code": "ok", "filled": "all"}, "", true)
	if code := r.callLogin(nil)["code"]; code != "origin_changed" {
		t.Errorf("%v", code)
	}
}

func TestAPageExceptionInTheScriptIsUnknownWithAFixedCode(t *testing.T) {
	r := newLoginRig(t)
	r.replaceWrite(nil, fillPW, false)
	result := r.callLogin(nil) // the script may have typed before it threw
	if result["outcome"] != "uncertain_write" || result["code"] != "commit_unknown" {
		t.Errorf("%v", result)
	}
	if s, _ := json.Marshal(result); strings.Contains(string(s), fillPW) {
		t.Error("the text of the exception is in the result")
	}
}

func TestNothingThePageCouldFillIsNoFields(t *testing.T) {
	r := newLoginRig(t)
	r.page.SetFields("username", "password")
	r.replaceWrite(map[string]any{"code": "ok", "filled": []any{}, "submitted": false}, "", false)
	if code := r.callLogin(nil)["code"]; code != "no_fields" {
		t.Errorf("%v", code)
	}
}
