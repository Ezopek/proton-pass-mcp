package fill_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/cdp"
	"github.com/Ezopek/proton-pass-mcp/internal/cdp/cdptest"
	"github.com/Ezopek/proton-pass-mcp/internal/fill"
)

// The login tool over a fake CDP handle and a scripted core. HARNESS ONLY, synthetic data: cdptest models one page in Go and answers by
// which page script was sent; no browser, JavaScript or host runs here, so what the real scripts do in Chromium is not shown (that is the
// live acceptance run). The core's own rules (selection, snapshot, permissions) are tested with the core; here the core is a script.
// Port of the page-facing part of tests/test_browser_fill.py and tests/test_formless.py.

const (
	pw     = "SYNTHETIC-FILL-PASSWORD-7c2e"
	seed   = "SYNTHETICFILLSEEDJBSWY3DPEHPK3PXP"
	user   = "fill-user@example.invalid"
	origin = "https://one.example.invalid"
	code   = "246810"
)

type scriptedCore struct {
	status map[string]any
	// fill answers the fill operation; nil: the login of the fixture for the fields asked for.
	fill  func(args map[string]any) map[string]any
	calls []string
	args  []map[string]any
	// onFill runs when the fill operation is called (a page that changes while the secret is read).
	onFill func()
	// missing lists the kinds the item has no value for.
	missing map[string]bool
}

func enabledStatus() map[string]any {
	return map[string]any{"outcome": "ok", "scope": map[string]any{"work": map[string]any{"operations": map[string]any{"fill": map[string]any{"enabled": true}}}}}
}

func (c *scriptedCore) Call(operation string, args map[string]any) map[string]any {
	c.calls = append(c.calls, operation)
	c.args = append(c.args, args)
	if operation == "status" {
		return c.status
	}
	if c.onFill != nil {
		c.onFill()
	}
	if c.fill != nil {
		return c.fill(args)
	}
	values := map[string]any{}
	for kind, v := range map[string]string{"username": user, "password": pw, "otp": code} {
		if args[kind] == true {
			if c.missing[kind] {
				return map[string]any{"outcome": "unavailable", "code": "field_missing", "next_action": "correct_request"}
			}
			values[kind] = v
		}
	}
	return map[string]any{"outcome": "ok", "code": "none", "next_action": "none", "credentials": values, "vault": "work", "item_id": "L-1"}
}

func (c *scriptedCore) fills() int {
	n := 0
	for _, op := range c.calls {
		if op == "fill" {
			n++
		}
	}
	return n
}

type harness struct {
	t       *testing.T
	page    *cdptest.Page
	capture *cdptest.Capture
	core    *scriptedCore
	sleeps  []time.Duration
	results []string
	sleep   func(time.Duration)
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	oldWait, oldPoll, oldLimit := fill.SubmitWait, fill.Poll, fill.CheckLimit
	t.Cleanup(func() { fill.SubmitWait, fill.Poll, fill.CheckLimit = oldWait, oldPoll, oldLimit })
	h := &harness{t: t, page: cdptest.NewPage(origin), core: &scriptedCore{status: enabledStatus(), missing: map[string]bool{}}}
	h.capture = cdptest.NewCapture(h.page)
	h.sleep = func(d time.Duration) { h.sleeps = append(h.sleeps, d) }
	t.Cleanup(h.leakCheck)
	return h
}

func (h *harness) tool(args map[string]any) fill.Result {
	h.t.Helper()
	if args == nil {
		args = map[string]any{"origin": origin}
	}
	return h.run(args, h.capture.Open)
}

func (h *harness) run(args map[string]any, open fill.OpenPage) fill.Result {
	h.t.Helper()
	result := fill.Login(h.core, args, open, h.sleep)
	raw, err := json.Marshal(result)
	if err != nil {
		h.t.Fatal(err)
	}
	h.results = append(h.results, string(raw))
	return result
}

func triple(r fill.Result) fill.Triple { return fill.Triple{r["outcome"], r["code"], r["next_action"]} }

func (h *harness) expect(r fill.Result, want fill.Triple) {
	h.t.Helper()
	if triple(r) != want {
		h.t.Fatalf("result %v; want %v", r, want)
	}
}

// refused: a refusal before the write wrote nothing and checked nothing.
func (h *harness) refused(r fill.Result, want fill.Triple) {
	h.t.Helper()
	h.expect(r, want)
	if len(h.page.DOM) != 0 {
		h.t.Error("a refusal wrote into the page")
	}
	if n := len(h.capture.Scripts("write")); n != 0 {
		h.t.Errorf("%d write calls", n)
	}
	if n := len(h.capture.Scripts("clear")); n != 0 {
		h.t.Errorf("a refusal before the write has nothing to check: %d clears", n)
	}
	for _, key := range []string{"filled", "submitted"} {
		if v, ok := r[key]; ok && !reflect.DeepEqual(v, []any{}) && v != false {
			h.t.Errorf("%s = %v", key, v)
		}
	}
}

// leakCheck: no secret outside the one write call, and none in the results.
func (h *harness) leakCheck() {
	everything := h.capture.TextOutsideWrites() + strings.Join(h.results, " ")
	for _, secret := range []string{pw, seed, code} {
		if strings.Contains(everything, secret) {
			h.t.Errorf("a secret outside the one write call")
		}
	}
	for _, raw := range h.results {
		var r map[string]any
		_ = json.Unmarshal([]byte(raw), &r)
		for _, key := range []string{"credentials", "password", "username", "urls", "url", "seed", "otp"} {
			if _, ok := r[key]; ok {
				h.t.Errorf("result has %q", key)
			}
		}
		if strings.Contains(raw, user) || strings.Contains(raw, "example.invalid") {
			h.t.Errorf("result holds a value: %s", raw)
		}
	}
	for _, params := range h.capture.Scripts("write") {
		if strings.Contains(params["functionDeclaration"].(string), pw) {
			h.t.Error("the values travel only as the argument of the write")
		}
	}
}

func kinds(h *harness) []string {
	var out []string
	for _, c := range h.capture.Calls {
		if c.Method == "Runtime.callFunctionOn" {
			out = append(out, "x")
		}
	}
	return out
}

func methods(h *harness) []string {
	var out []string
	for _, c := range h.capture.Calls {
		out = append(out, c.Method)
	}
	return out
}

func ctxIDs(scripts []map[string]any) []float64 {
	var out []float64
	for _, s := range scripts {
		out = append(out, s["executionContextId"].(float64))
	}
	return out
}

func fillFields(h *harness, kind ...string) { h.page.SetFields(kind...) }

func strs(v any) []string {
	var out []string
	for _, e := range v.([]any) {
		out = append(out, e.(string))
	}
	return out
}

// -- Login -----------------------------------------------------------------------------------------------------------------------------

func TestALoginIsWrittenAndSubmittedAndTheModelGetsFixedWordsOnly(t *testing.T) {
	h := newHarness(t)
	h.page.OnSubmit = func(p *cdptest.Page) { p.Navigate(origin) } // the form navigates
	r := h.tool(nil)
	h.expect(r, fill.OK)
	if !reflect.DeepEqual(strs(r["filled"]), []string{"username", "password"}) || r["submitted"] != true {
		t.Errorf("filled/submitted: %v", r)
	}
	keys := map[string]bool{}
	for k := range r {
		keys[k] = true
	}
	for _, k := range []string{"schema", "operation", "outcome", "code", "next_action", "observed_at", "filled", "submitted", "vault", "item_id"} {
		if !keys[k] {
			t.Errorf("missing %q", k)
		}
		delete(keys, k)
	}
	if len(keys) != 0 {
		t.Errorf("extra keys %v", keys)
	}
	if r["vault"] != "work" || r["item_id"] != "L-1" {
		t.Error("the chosen vault and item")
	}
	if h.page.Submits != 1 || !reflect.DeepEqual(h.capture.Captured, []string{origin}) || h.capture.Closed != 1 {
		t.Errorf("submits %d, captured %v, closed %d", h.page.Submits, h.capture.Captured, h.capture.Closed)
	}
	writes := h.capture.Scripts("write")
	if len(writes) != 1 {
		t.Fatalf("%d writes", len(writes))
	}
	plan := writes[0]["arguments"].([]any)[0].(map[string]any)["value"].(map[string]any)
	if !reflect.DeepEqual(plan["values"], map[string]any{"username": user, "password": pw}) || plan["origin"] != origin || len(plan) != 3 {
		t.Errorf("plan %v", plan)
	}
	if ctxIDs(writes)[0] != 1 {
		t.Error("write context")
	}
	clears := h.capture.Scripts("clear")
	if !reflect.DeepEqual(ctxIDs(clears), []float64{2}) {
		t.Errorf("the page left the document: the new one is read in a new world: %v", ctxIDs(clears))
	}
	if got := methods(h)[:3]; !reflect.DeepEqual(got, []string{"Page.getFrameTree", "Page.createIsolatedWorld", "Runtime.callFunctionOn"}) {
		t.Errorf("%v", got)
	}
	inspect := h.capture.Scripts("inspect")[0]["arguments"].([]any)[0].(map[string]any)["value"]
	if inspect != plan["nonce"] {
		t.Error("the nonce that was set is the one the write presents")
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(plan["nonce"].(string)) {
		t.Errorf("nonce %v", plan["nonce"])
	}
	if !reflect.DeepEqual(clears[0]["arguments"].([]any)[0].(map[string]any)["value"], map[string]any{"nonce": plan["nonce"]}) {
		t.Error("the final check finds the inspection's elements by the nonce")
	}
	for _, to := range h.capture.Timeouts {
		if to.Kind == "write" && to.Timeout != fill.WriteTimeout {
			t.Errorf("the write must not outlive the code's validity margin: %v", to.Timeout)
		}
	}
	if len(h.sleeps) == 0 || h.sleeps[0] != fill.Poll {
		t.Errorf("sleeps %v", h.sleeps)
	}
}

func TestEveryResultNamesItsSchemaAndOperation(t *testing.T) {
	h := newHarness(t)
	for _, r := range []fill.Result{h.tool(nil), h.tool(map[string]any{})} {
		if r["schema"] != "v1" || r["operation"] != "login" {
			t.Errorf("%v", r)
		}
	}
}

func TestTheCoreGetsTheStatusGateAndTheFillOperationAndNoValue(t *testing.T) {
	h := newHarness(t)
	h.tool(nil)
	if !reflect.DeepEqual(h.core.calls, []string{"status", "fill"}) {
		t.Errorf("%v", h.core.calls)
	}
	request := h.core.args[1]
	if !reflect.DeepEqual(request, map[string]any{"origin": origin, "username": true, "password": true, "otp": false}) {
		t.Errorf("fill request %v", request)
	}
}

func TestANamedItemIsPassedOnWithItsTitle(t *testing.T) {
	h := newHarness(t)
	r := h.tool(map[string]any{"origin": origin, "item_id": "L-1", "item_title": "Synthetic login"})
	h.expect(r, fill.OK)
	request := h.core.args[1]
	if request["item_id"] != "L-1" || request["item_title"] != "Synthetic login" {
		t.Errorf("%v", request)
	}
}

func TestAnAmbiguityReturnsCandidatesAndWritesNothing(t *testing.T) {
	h := newHarness(t)
	h.core.fill = func(map[string]any) map[string]any {
		return map[string]any{"outcome": "ambiguous", "code": "none", "next_action": "narrow_scope",
			"candidates": []any{map[string]any{"vault": "work", "item_id": "L-1"}, map[string]any{"vault": "work", "item_id": "L-3"}}}
	}
	r := h.tool(nil)
	h.refused(r, fill.Triple{"ambiguous", "none", "narrow_scope"})
	want := []any{map[string]any{"vault": "work", "item_id": "L-1"}, map[string]any{"vault": "work", "item_id": "L-3"}}
	if !reflect.DeepEqual(r["candidates"], want) {
		t.Errorf("%v", r["candidates"])
	}
	if !reflect.DeepEqual(r["filled"], []any{}) || r["submitted"] != false {
		t.Error("a refusal says that nothing was typed or submitted")
	}
}

func TestAPageWithoutAFormIsRefusedBeforeASecretIsAskedFor(t *testing.T) {
	h := newHarness(t)
	h.page.HasForm = false // a single-page app whose button submits by script: there is no form to submit
	h.refused(h.tool(nil), fill.FormNotSubmittable)
	if h.core.fills() != 0 {
		t.Error("an item was read")
	}
	if !reflect.DeepEqual(methods(h), []string{"Page.getFrameTree", "Page.createIsolatedWorld", "Runtime.callFunctionOn"}) {
		t.Errorf("%v", methods(h))
	}
}

func TestAUsernameOnlyStepIsFilledAndSubmitted(t *testing.T) {
	h := newHarness(t)
	fillFields(h, "username")
	r := h.tool(nil)
	if !reflect.DeepEqual(strs(r["filled"]), []string{"username"}) || r["submitted"] != true {
		t.Errorf("%v", r)
	}
}

func TestAnItemWithoutAPasswordForAPageWithAPasswordFieldTypesNothing(t *testing.T) {
	h := newHarness(t)
	h.core.missing["password"] = true
	h.refused(h.tool(nil), fill.Triple{"unavailable", "field_missing", "correct_request"})
}

func TestACodeFieldIsTypedInTheSameCallAndNeverReturned(t *testing.T) {
	h := newHarness(t)
	fillFields(h, "username", "password", "otp")
	r := h.tool(nil)
	h.expect(r, fill.OK)
	plan := h.capture.Scripts("write")[0]["arguments"].([]any)[0].(map[string]any)["value"].(map[string]any)
	if !reflect.DeepEqual(plan["values"], map[string]any{"username": user, "password": pw, "otp": code}) {
		t.Errorf("%v", plan["values"])
	}
	if !reflect.DeepEqual(strs(r["filled"]), []string{"username", "password", "otp"}) {
		t.Errorf("%v", r["filled"])
	}
}

func TestACoreRefusalIsCopiedWithTheOriginHintsAndNothingIsTyped(t *testing.T) {
	h := newHarness(t)
	h.core.fill = func(map[string]any) map[string]any {
		return map[string]any{"outcome": "not_found", "code": "no_matching_login", "next_action": "correct_request",
			"near_origin": "https://www.twin.example.test", "matched_origin": "not an origin"}
	}
	r := h.tool(nil)
	h.expect(r, fill.Triple{"not_found", "no_matching_login", "correct_request"})
	if r["near_origin"] != "https://www.twin.example.test" {
		t.Error("the near origin is passed on")
	}
	if _, ok := r["matched_origin"]; ok {
		t.Error("a hint that is no origin is dropped")
	}
	if len(h.capture.Scripts("write")) != 0 {
		t.Error("written")
	}
}

func TestAMatchedOriginIsReportedOnSuccess(t *testing.T) {
	h := newHarness(t)
	h.core.fill = func(map[string]any) map[string]any {
		return map[string]any{"outcome": "ok", "code": "none", "next_action": "none", "vault": "work", "item_id": "L-1",
			"matched_origin": "https://www.twin.example.test", "credentials": map[string]string{"username": user, "password": pw}}
	}
	r := h.tool(nil)
	h.expect(r, fill.OK)
	if r["matched_origin"] != "https://www.twin.example.test" {
		t.Errorf("%v", r)
	}
}

// -- FinalCheck: every branch after the first write ends in a read-back of the current top-level document --------------------------------

func (h *harness) assertUnverified(r fill.Result, known map[string]any) {
	h.t.Helper()
	h.expect(r, fill.CleanupUnverified)
	got := map[string]any{}
	for _, k := range []string{"filled", "submitted"} {
		if v, ok := r[k]; ok {
			got[k] = v
		}
	}
	if len(known) == 0 && len(got) != 0 || len(known) != 0 && !reflect.DeepEqual(normalize(got), normalize(known)) {
		h.t.Errorf("known %v; want %v", got, known)
	}
	if _, ok := r["vault"]; ok {
		h.t.Error("a vault in an unverified result")
	}
}

func normalize(m map[string]any) map[string]any {
	raw, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

func both() map[string]any {
	return map[string]any{"filled": []any{"username", "password"}, "submitted": true}
}

func TestASubmitThatChangesNothingClearsThePasswordAndTheCodeButKeepsTheUsername(t *testing.T) {
	h := newHarness(t)
	fillFields(h, "username", "password", "otp")
	r := h.tool(nil) // no OnSubmit: a wrong password or a single-page app, the same document stays
	if r["outcome"] != "ok" || r["submitted"] != true {
		t.Fatalf("%v", r)
	}
	if len(h.capture.Scripts("clear")) != 1 || !reflect.DeepEqual(h.page.DOM, map[string]string{"username": user}) {
		t.Errorf("dom %v", h.page.DOM)
	}
	if len(h.sleeps) != int(fill.SubmitWait/fill.Poll) {
		t.Errorf("sleeps %d", len(h.sleeps))
	}
}

func TestANavigationAfterTheSubmitIsNoticedByTheDocumentIdentityAndTheNewDocumentIsReadInANewWorld(t *testing.T) {
	h := newHarness(t)
	h.page.OnSubmit = func(p *cdptest.Page) { p.Navigate("") }
	h.expect(h.tool(nil), fill.OK)
	if !reflect.DeepEqual(ctxIDs(h.capture.Scripts("clear")), []float64{2}) || len(h.sleeps) != 1 {
		t.Errorf("%v %d", ctxIDs(h.capture.Scripts("clear")), len(h.sleeps))
	}
}

// A slow sign-in page keeps the password in the field while its own submit runs, and leaves the document after about 6 s (virtual time: the sleep is faked).
func slowSubmit(h *harness, navigateAt time.Duration) *time.Duration {
	var clock time.Duration
	navigated := false
	h.sleep = func(d time.Duration) {
		h.sleeps = append(h.sleeps, d)
		clock += d
		if navigateAt > 0 && clock >= navigateAt && !navigated {
			navigated = true
			h.page.Navigate("")
		}
	}
	return &clock
}

func TestASlowSubmitThatLeavesTheDocumentAfterSixSecondsIsOk(t *testing.T) {
	h := newHarness(t)
	clock := slowSubmit(h, 6*time.Second)
	h.expect(h.tool(nil), fill.OK)
	if *clock < 6*time.Second || *clock >= fill.SubmitWait {
		t.Errorf("waited %v", *clock)
	}
}

func TestASlowSubmitThatNeverLeavesTheDocumentIsStillCleanupUnverified(t *testing.T) {
	h := newHarness(t)
	h.page.Sticky = []string{"password"} // the busy form keeps the password
	clock := slowSubmit(h, 0)
	h.assertUnverified(h.tool(nil), both())
	if *clock != fill.SubmitWait {
		t.Errorf("waited %v", *clock)
	}
}

func TestANewDocumentThatSendsThePasswordBackHasItCleared(t *testing.T) {
	h := newHarness(t)
	h.page.OnSubmit = func(p *cdptest.Page) { p.Navigate(""); p.DOM = map[string]string{"password": pw} }
	r := h.tool(nil)
	if r["outcome"] != "ok" || r["submitted"] != true || len(h.page.DOM) != 0 || len(h.capture.Scripts("clear")) != 1 {
		t.Errorf("%v %v", r, h.page.DOM)
	}
}

func TestAValueThatComesBackAfterTheClearingIsCleanupUnverified(t *testing.T) {
	h := newHarness(t)
	h.page.Sticky = []string{"password"} // a framework writes its state back into the field
	h.assertUnverified(h.tool(nil), both())
}

func TestANewDocumentThatNeverGetsReadyIsReadUntilCheckLimitAndIsNotVerified(t *testing.T) {
	h := newHarness(t)
	h.page.OnSubmit = func(p *cdptest.Page) { p.Navigate(""); p.Ready = false }
	h.assertUnverified(h.tool(nil), both())
	var total time.Duration
	for _, d := range h.sleeps {
		if d > fill.Poll {
			t.Errorf("sleep %v", d)
		}
		total += d
	}
	if total <= fill.SubmitWait || total > fill.CheckLimit { // past SubmitWait, never past the limit
		t.Errorf("slept %v, the limit is %v", total, fill.CheckLimit)
	}
}

func TestANewDocumentThatGetsReadyAfterSubmitWaitButBeforeCheckLimitIsOk(t *testing.T) {
	h := newHarness(t)
	h.page.OnSubmit = func(p *cdptest.Page) { p.Navigate(""); p.Ready = false }
	var clock time.Duration
	h.sleep = func(d time.Duration) {
		h.sleeps = append(h.sleeps, d)
		clock += d
		if clock >= fill.SubmitWait+5*time.Second {
			h.page.Ready = true
		}
	}
	h.expect(h.tool(nil), fill.OK)
	if clock <= fill.SubmitWait || clock >= fill.CheckLimit {
		t.Errorf("waited %v", clock)
	}
}

func TestADocumentReplacedWithoutASubmitIsReadInANewWorld(t *testing.T) {
	h := newHarness(t)
	h.page.Vanish = "password" // nothing is submitted: the check does not wait, it only compares the document identity
	trees := 0
	h.capture.Before = func(method, _ string) {
		if method == "Page.getFrameTree" {
			trees++
			if trees == 2 { // the first read is the inspection, the second the final check
				h.page.Navigate("")
			}
		}
	}
	r := h.tool(nil)
	if r["outcome"] != "ok" || !reflect.DeepEqual(strs(r["filled"]), []string{"username"}) || r["submitted"] != false {
		t.Errorf("%v", r)
	}
	if !reflect.DeepEqual(ctxIDs(h.capture.Scripts("clear")), []float64{2}) {
		t.Errorf("%v", ctxIDs(h.capture.Scripts("clear")))
	}
}

func TestACDPErrorWhileClearingIsCleanupUnverifiedAndItsTextIsDropped(t *testing.T) {
	h := newHarness(t)
	h.capture.Errors["clear"] = errors.New("boom " + pw)
	h.assertUnverified(h.tool(nil), both())
	if strings.Contains(h.results[len(h.results)-1], pw) {
		t.Error("text kept")
	}
}

func TestAPageExceptionInTheClearingScriptIsCleanupUnverified(t *testing.T) {
	h := newHarness(t)
	h.capture.Around = func(method, kind string, _ map[string]any, proceed func() (map[string]any, error)) (map[string]any, error) {
		if kind == "clear" {
			return map[string]any{"id": 9.0, "result": map[string]any{"exceptionDetails": map[string]any{"text": "Uncaught " + pw}, "result": map[string]any{"type": "object"}}}, nil
		}
		return proceed()
	}
	h.assertUnverified(h.tool(nil), both())
}

func TestADroppedConnectionWhileWaitingIsCleanupUnverified(t *testing.T) {
	h := newHarness(t)
	h.page.OnSubmit = func(*cdptest.Page) { h.capture.Valid = false }
	h.assertUnverified(h.tool(nil), both())
	if len(h.capture.Scripts("clear")) != 0 {
		t.Error("a clear ran")
	}
}

func TestACDPErrorWhileWaitingForTheDocumentIsCleanupUnverified(t *testing.T) {
	h := newHarness(t)
	h.page.OnSubmit = func(*cdptest.Page) { h.capture.Errors["Page.getFrameTree"] = errors.New("x") }
	h.assertUnverified(h.tool(nil), both())
}

func TestAFieldThatVanishesWhileTheValuesAreTypedIsNotSubmittedAndTheRestIsChecked(t *testing.T) {
	h := newHarness(t)
	h.page.Vanish = "password" // a listener of the page removes the field once the username was typed
	r := h.tool(nil)
	if r["outcome"] != "ok" || !reflect.DeepEqual(strs(r["filled"]), []string{"username"}) || r["submitted"] != false || h.page.Submits != 0 {
		t.Errorf("%v", r)
	}
	if len(h.capture.Scripts("clear")) != 1 || len(h.sleeps) != 0 {
		t.Errorf("nothing was submitted: no wait for a navigation: %d", len(h.sleeps))
	}
}

func TestAFieldThatVanishesAndCannotBeCheckedIsCleanupUnverified(t *testing.T) {
	h := newHarness(t)
	h.page.Vanish = "password"
	h.capture.Errors["clear"] = errors.New("x")
	h.assertUnverified(h.tool(nil), map[string]any{"filled": []any{"username"}, "submitted": false})
}

func TestACDPErrorAtTheWriteIsUnknownAndCheckedToo(t *testing.T) {
	h := newHarness(t)
	h.capture.Errors["write"] = errors.New("Cannot find context " + pw + code)
	r := h.tool(nil) // the page may have taken the write before the answer was lost: not a refusal
	h.expect(r, fill.Uncertain)
	if _, ok := r["filled"]; ok {
		t.Error("filled")
	}
	if _, ok := r["submitted"]; ok {
		t.Error("submitted")
	}
	if len(h.capture.Scripts("clear")) != 1 {
		t.Error("not checked")
	}
}

func TestALostAnswerAfterThePageTookTheWriteIsUnknownAndThePageIsCleared(t *testing.T) {
	h := newHarness(t)
	h.capture.Around = func(method, kind string, _ map[string]any, proceed func() (map[string]any, error)) (map[string]any, error) {
		reply, err := proceed() // the page ran the script: typed, submitted, and a document that echoes the password came back
		if kind == "write" {
			h.page.Navigate("")
			h.page.DOM = map[string]string{"password": pw}
			return nil, errors.New("connection closed")
		}
		return reply, err
	}
	r := h.tool(nil)
	h.expect(r, fill.Uncertain)
	if _, ok := r["filled"]; ok {
		t.Error("filled")
	}
	if len(h.page.DOM) != 0 {
		t.Errorf("dom %v", h.page.DOM)
	}
}

func TestACDPErrorAtTheWriteAndAFailedCheckIsCleanupUnverifiedWithNothingKnown(t *testing.T) {
	h := newHarness(t)
	h.capture.Errors["write"], h.capture.Errors["clear"] = errors.New("x"), errors.New("y")
	h.assertUnverified(h.tool(nil), nil) // neither filled nor submitted is claimed
}

func (h *harness) timeoutAfterThePageTookTheWrite() {
	h.capture.Around = func(method, kind string, _ map[string]any, proceed func() (map[string]any, error)) (map[string]any, error) {
		reply, err := proceed()
		if kind == "write" {
			return nil, cdp.ErrTimeout
		}
		return reply, err
	}
}

func TestAWriteThatTimesOutIsUnknownAndTheFieldsAreChecked(t *testing.T) {
	h := newHarness(t)
	fillFields(h, "username", "password", "otp")
	h.timeoutAfterThePageTookTheWrite()
	r := h.tool(nil)
	h.expect(r, fill.Uncertain)
	if _, ok := r["submitted"]; ok {
		t.Error("submitted")
	}
	if len(h.capture.Scripts("clear")) != 1 || !reflect.DeepEqual(h.page.DOM, map[string]string{"username": user}) {
		t.Errorf("dom %v", h.page.DOM)
	}
	if len(h.sleeps) != int(fill.SubmitWait/fill.Poll) {
		t.Errorf("whether it was submitted is unknown: the page gets the wait: %d", len(h.sleeps))
	}
}

func TestAWriteThatTimesOutAndASubmitThatLandsLateIsCheckedInTheNewDocument(t *testing.T) {
	h := newHarness(t)
	h.sleep = func(d time.Duration) {
		h.sleeps = append(h.sleeps, d)
		if len(h.sleeps) == 3 && h.page.Loader == 1 { // the response arrives after the timeout, during the wait
			h.page.Navigate("")
			h.page.DOM = map[string]string{"password": pw}
		}
	}
	h.timeoutAfterThePageTookTheWrite()
	r := h.tool(nil)
	if r["outcome"] != "uncertain_write" || r["code"] != "commit_unknown" {
		t.Errorf("%v", r)
	}
	if len(h.page.DOM) != 0 || !reflect.DeepEqual(ctxIDs(h.capture.Scripts("clear")), []float64{2}) || len(h.sleeps) != 3 {
		t.Errorf("%v %v %d", h.page.DOM, ctxIDs(h.capture.Scripts("clear")), len(h.sleeps))
	}
}

func TestAWriteThatTimesOutAndAFailedCheckIsCleanupUnverified(t *testing.T) {
	h := newHarness(t)
	h.timeoutAfterThePageTookTheWrite()
	h.capture.Errors["clear"] = errors.New("x")
	h.assertUnverified(h.tool(nil), nil)
}

func TestTheFinalCheckRunsEvenWhenTheWriteStepItselfPanics(t *testing.T) {
	h := newHarness(t)
	h.capture.Around = func(method, kind string, _ map[string]any, proceed func() (map[string]any, error)) (map[string]any, error) {
		if kind == "write" {
			panic("bug")
		}
		return proceed()
	}
	r := h.tool(nil)
	if len(h.capture.Scripts("clear")) != 1 { // the deferred check ran before the fixed answer
		t.Error("no final check")
	}
	if r["outcome"] == "ok" {
		t.Errorf("%v", r)
	}
}

// -- Refusals --------------------------------------------------------------------------------------------------------------------------

func TestWithoutFillInTheConfigurationNothingTouchesThePage(t *testing.T) {
	h := newHarness(t)
	h.core.status = map[string]any{"outcome": "ok", "scope": map[string]any{"work": map[string]any{"operations": map[string]any{}}}}
	h.refused(h.tool(nil), fill.ScopeDenied)
	if len(h.capture.Captured) != 0 || len(h.capture.Calls) != 0 || h.core.fills() != 0 {
		t.Error("the page was touched")
	}
}

func TestAStatusThatIsNotOKOrAVaultWithoutOperationsEndsTheCallBeforeAnyTab(t *testing.T) {
	enabled := map[string]any{"work": map[string]any{"operations": map[string]any{"fill": map[string]any{"enabled": true}}}}
	for name, c := range map[string]struct {
		status map[string]any
		want   fill.Triple
	}{
		"not ok":           {map[string]any{"outcome": "unavailable", "scope": enabled}, fill.Disabled},
		"scope no map":     {map[string]any{"outcome": "ok", "scope": "work"}, fill.Disabled},
		"no operations":    {map[string]any{"outcome": "ok", "scope": map[string]any{"work": map[string]any{}}}, fill.ScopeDenied},
		"fill not enabled": {map[string]any{"outcome": "ok", "scope": map[string]any{"work": map[string]any{"operations": map[string]any{"fill": map[string]any{"enabled": false}}}}}, fill.Disabled},
	} {
		h := newHarness(t)
		h.core.status = c.status
		h.expect(h.tool(nil), c.want)
		if len(h.capture.Captured) != 0 {
			t.Errorf("%s: a tab was opened", name)
		}
	}
}

func TestTheInputIsClosed(t *testing.T) {
	const o = origin
	bad := []any{
		map[string]any{"url": o}, map[string]any{"selector": "#password"}, map[string]any{"value": pw}, map[string]any{"endpoint": "ws://x"},
		map[string]any{}, map[string]any{"item_id": "L-1"}, map[string]any{"origin": o, "vault": "work"}, map[string]any{"origin": o, "item_id": ""},
		map[string]any{"origin": o, "item_id": 5.0}, map[string]any{"origin": o, "item_id": "L-1"},
		map[string]any{"origin": o, "item_title": "Synthetic login"}, map[string]any{"origin": o, "item_id": "L-1", "item_title": ""},
		map[string]any{"origin": o, "item_id": "L-1", "item_title": 5.0}, map[string]any{"origin": o, "item_id": "", "item_title": "Synthetic login"},
		map[string]any{"origin": o, "submit": true}, map[string]any{"origin": o, "url": o}, map[string]any{"origin": o + "/"},
		map[string]any{"origin": o + "/login"}, map[string]any{"origin": "https://One.example.invalid"}, map[string]any{"origin": "one.example.invalid"},
		map[string]any{"origin": "null"}, map[string]any{"origin": 5.0}, map[string]any{"origin": nil}, map[string]any{"origin": []any{o}}, nil,
	}
	h := newHarness(t)
	for _, args := range bad {
		var m map[string]any
		if args != nil {
			m = args.(map[string]any)
		}
		r := h.run(m, h.capture.Open)
		if r["outcome"] != "denied" || r["code"] != "invalid_request" {
			t.Errorf("%v: %v", args, r)
		}
	}
	if len(h.capture.Calls) != 0 || len(h.capture.Captured) != 0 || len(h.core.calls) != 0 {
		t.Error("a bad request reached the page or the core")
	}
}

func TestATabThatIsNotOnTheRequestedOriginIsOriginChangedAndNeverReachesTheCore(t *testing.T) {
	for _, moved := range []string{"https://evil.example.invalid", origin + ":8443", "http://one.example.invalid", "https://one.example.invalid.evil.test", "null"} {
		h := newHarness(t)
		h.page.Origin = moved // the tab moved on after it was chosen
		h.refused(h.tool(nil), fill.OriginChanged)
		if h.core.fills() != 0 {
			t.Errorf("%s: the core was asked", moved)
		}
	}
}

func TestAFormWhoseActionHasAnotherOriginIsOriginChangedBeforeAnySecretIsRead(t *testing.T) {
	h := newHarness(t)
	h.page.ActionSame = false
	h.refused(h.tool(nil), fill.OriginChanged)
	if h.core.fills() != 0 || len(methods(h)) != 3 {
		t.Errorf("fills %d, calls %v", h.core.fills(), methods(h))
	}
}

func TestAFormWhoseActionChangedAfterTheInspectionIsRefusedByTheWriteScriptAndNothingIsWritten(t *testing.T) {
	h := newHarness(t)
	h.core.onFill = func() { h.page.ActionSame = false }
	r := h.tool(nil)
	h.expect(r, fill.OriginChanged)
	if len(h.page.DOM) != 0 || h.page.Submits != 0 || len(h.capture.Scripts("clear")) != 0 {
		t.Error("the script said it wrote nothing")
	}
}

func TestAListenerThatMovesTheActionWhileTypingStopsTheTypingAndIsOriginChangedNotSuccess(t *testing.T) {
	h := newHarness(t)
	h.page.FlipActionAfter = "username"
	r := h.tool(nil)
	h.expect(r, fill.OriginChanged)
	if _, ok := r["filled"]; ok {
		t.Error("filled")
	}
	if !reflect.DeepEqual(h.page.DOM, map[string]string{"username": user}) || h.page.Submits != 0 || len(h.capture.Scripts("clear")) != 1 {
		t.Errorf("the password was never written; the identifier stays: %v", h.page.DOM)
	}
}

func TestAFocusListenerThatMovesTheActionStopsTheTypingBeforeTheValueIsSet(t *testing.T) {
	for kind, dom := range map[string]map[string]string{"password": {"username": user}, "username": {}} {
		h := newHarness(t)
		h.page.FlipActionOnFocus = kind
		r := h.tool(nil)
		h.expect(r, fill.OriginChanged)
		if !reflect.DeepEqual(h.page.DOM, dom) || h.page.Submits != 0 {
			t.Errorf("%s: dom %v", kind, h.page.DOM)
		}
	}
}

func TestAListenerThatMovesTheActionAfterTheLastFieldIsOriginChangedToo(t *testing.T) {
	h := newHarness(t)
	h.page.FlipActionAfter = "password"
	h.expect(h.tool(nil), fill.OriginChanged)
	if h.page.Submits != 0 || !reflect.DeepEqual(h.page.DOM, map[string]string{"username": user}) {
		t.Errorf("the password typed was cleared by the final check: %v", h.page.DOM)
	}
}

func TestAMovedActionAndAFailedFinalCheckIsCleanupUnverified(t *testing.T) {
	h := newHarness(t)
	h.page.FlipActionAfter = "password"
	h.page.Sticky = []string{"password"}
	if h.tool(nil)["code"] != "cleanup_unverified" {
		t.Error("code")
	}
}

func TestTwoTabsWithTheOriginAreAmbiguousTabAndNoPageScriptRuns(t *testing.T) {
	h := newHarness(t)
	r := h.run(map[string]any{"origin": origin}, func(string) (fill.Page, error) { return nil, cdp.ErrAmbiguousTab })
	h.expect(r, fill.AmbiguousTab)
	if len(r) != 6 || h.core.fills() != 0 {
		t.Errorf("%v", r)
	}
}

func TestAPageWithNoFieldsGetsNoSecretRead(t *testing.T) {
	h := newHarness(t)
	h.page.Fields = map[string]bool{} // an iframe-only or passkey-only page looks like this
	h.refused(h.tool(nil), fill.NoFields)
	if h.core.fills() != 0 {
		t.Error("a secret was asked for")
	}
}

func TestNoBrowserOrAnUnattachedPageIsBrowserRequired(t *testing.T) {
	for _, failure := range []error{errors.New("no running browser supervisor"), cdp.ErrNoTab, cdp.ErrTimeout, cdp.ErrCDP} {
		h := newHarness(t)
		h.capture.Fail = failure
		h.refused(h.tool(nil), fill.BrowserRequired)
		if h.core.fills() != 0 {
			t.Error("a secret was asked for")
		}
	}
}

func TestAHandleThatIsNoLongerValidIsBrowserRequiredWithoutReadingASecret(t *testing.T) {
	h := newHarness(t)
	h.capture.Valid = false
	h.refused(h.tool(nil), fill.BrowserRequired)
	if h.core.fills() != 0 {
		t.Error("a secret was asked for")
	}
}

func TestACDPErrorDuringTheInspectionIsBrowserRequiredAndItsTextIsDropped(t *testing.T) {
	for _, failing := range []string{"inspect", "Page.getFrameTree", "Page.createIsolatedWorld"} {
		for _, err := range []error{errors.New("boom " + pw), cdp.ErrTimeout} {
			h := newHarness(t)
			h.capture.Errors[failing] = err
			h.refused(h.tool(nil), fill.BrowserRequired)
			if h.core.fills() != 0 {
				t.Error("a secret was asked for")
			}
		}
	}
}

// -- Between the inspection and the write -----------------------------------------------------------------------------------------------

func TestANavigationAfterTheInspectionDestroysTheContextAndNothingIsWrittenButACDPErrorIsUnknown(t *testing.T) {
	h := newHarness(t)
	h.core.onFill = func() { h.page.Navigate(origin) } // same origin, new document
	r := h.tool(nil)                                   // a destroyed context and a lost answer look alike: no refusal is claimed
	if r["outcome"] != "uncertain_write" || r["code"] != "commit_unknown" {
		t.Errorf("%v", r)
	}
	if len(h.page.DOM) != 0 || len(h.capture.Scripts("write")) != 1 || h.page.Submits != 0 {
		t.Error("state")
	}
	if !reflect.DeepEqual(ctxIDs(h.capture.Scripts("clear")), []float64{2}) {
		t.Errorf("the new document was read back too: %v", ctxIDs(h.capture.Scripts("clear")))
	}
}

func TestANavigationToAnotherOriginWritesNothingEither(t *testing.T) {
	h := newHarness(t)
	h.core.onFill = func() { h.page.Navigate("https://evil.example.invalid") }
	if h.tool(nil)["code"] != "commit_unknown" || len(h.page.DOM) != 0 {
		t.Error("state")
	}
}

func TestTheWriteScriptChecksNonceAndOriginItselfWhenTheContextSurvives(t *testing.T) {
	h := newHarness(t)
	h.core.onFill = func() { h.page.Origin = "https://evil.example.invalid" } // the context is not destroyed, the document is another
	if h.tool(nil)["code"] != "origin_changed" || len(h.page.DOM) != 0 {
		t.Error("origin")
	}
	h.page.Origin = origin
	h.core.onFill = func() { h.page.Nonce = "forged" }
	if h.tool(nil)["code"] != "origin_changed" || len(h.page.DOM) != 0 {
		t.Error("nonce")
	}
}

func TestACoreRefusalAfterTheInspectionWritesNothing(t *testing.T) {
	h := newHarness(t)
	h.core.fill = func(map[string]any) map[string]any {
		return map[string]any{"outcome": "denied", "code": "snapshot_changed", "next_action": "none"}
	}
	h.refused(h.tool(nil), fill.Triple{"denied", "snapshot_changed", "none"})
}

func TestTheConnectionDroppingBeforeTheWriteIsCleanupUnverified(t *testing.T) {
	h := newHarness(t)
	h.core.onFill = func() { h.capture.Valid = false }
	h.expect(h.tool(nil), fill.CleanupUnverified) // the write call was made: whether the page took it is unknown, and the handle cannot say
	if len(h.page.DOM) != 0 {
		t.Error("the handle refused the write")
	}
}

// -- Write failures and replies ---------------------------------------------------------------------------------------------------------

func scriptValue(value map[string]any) map[string]any {
	return map[string]any{"id": 9.0, "result": map[string]any{"result": map[string]any{"type": "object", "value": value}}}
}

func (h *harness) replaceKind(kind string, reply func() (map[string]any, error)) {
	h.capture.Around = func(method, k string, _ map[string]any, proceed func() (map[string]any, error)) (map[string]any, error) {
		if k == kind {
			return reply()
		}
		return proceed()
	}
}

func TestAMalformedWriteReplyIsARefusal(t *testing.T) {
	h := newHarness(t)
	h.replaceKind("write", func() (map[string]any, error) { return scriptValue(map[string]any{"code": "ok", "filled": "all"}), nil })
	if h.tool(nil)["code"] != "origin_changed" {
		t.Error("code")
	}
}

func TestAPageExceptionInTheScriptIsUnknownWithAFixedCode(t *testing.T) {
	h := newHarness(t)
	h.replaceKind("write", func() (map[string]any, error) {
		return map[string]any{"id": 9.0, "result": map[string]any{"exceptionDetails": map[string]any{"text": "Uncaught " + pw}, "result": map[string]any{"type": "object"}}}, nil
	})
	r := h.tool(nil) // the script may have typed before it threw
	if r["outcome"] != "uncertain_write" || r["code"] != "commit_unknown" {
		t.Errorf("%v", r)
	}
}

func TestNothingThePageCouldFillIsNoFields(t *testing.T) {
	h := newHarness(t)
	h.replaceKind("write", func() (map[string]any, error) {
		return scriptValue(map[string]any{"code": "ok", "filled": []any{}, "submitted": false}), nil
	})
	if h.tool(nil)["code"] != "no_fields" {
		t.Error("code")
	}
}

type brokenCore struct{}

func (brokenCore) Call(string, map[string]any) map[string]any { panic("EXC " + pw) }

func TestAnUnexpectedPanicInsideTheToolIsAFixedReceipt(t *testing.T) {
	h := newHarness(t)
	r := fill.Login(brokenCore{}, map[string]any{"origin": origin}, h.capture.Open, h.sleep)
	if r["outcome"] != "unavailable" || r["code"] != "capability_disabled" {
		t.Errorf("%v", r)
	}
	if raw, _ := json.Marshal(r); strings.Contains(string(raw), pw) {
		t.Error("text kept")
	}
}

func TestAScriptThatWroteNothingIsNotCheckedAndOneThatMayHaveIs(t *testing.T) {
	for _, c := range []string{"nonce", "origin", "form"} {
		h := newHarness(t)
		h.capture.WriteReply = func(*cdptest.Page, map[string]any) map[string]any { return map[string]any{"code": c} }
		r := h.tool(nil)
		h.expect(r, fill.OriginChanged)
		if len(h.capture.Scripts("clear")) != 0 {
			t.Errorf("%s: the script said it wrote nothing", c)
		}
	}
	h := newHarness(t)
	h.capture.WriteReply = func(*cdptest.Page, map[string]any) map[string]any {
		return map[string]any{"code": "action", "filled": []any{"username"}}
	}
	if h.tool(nil)["code"] != "origin_changed" || len(h.capture.Scripts("clear")) != 1 {
		t.Error("a script that stopped after typing is checked")
	}
}

func TestAReplyOfTheWrongShapeMayHaveTypedAndIsChecked(t *testing.T) {
	for _, reply := range []map[string]any{
		{"code": "ok", "filled": []any{"username"}, "submitted": "yes"},
		{"code": "ok", "filled": "username", "submitted": true},
		{"code": "ok", "filled": []any{"username"}},
	} {
		h := newHarness(t)
		h.capture.WriteReply = func(*cdptest.Page, map[string]any) map[string]any { return reply }
		if h.tool(nil)["code"] != "origin_changed" || len(h.capture.Scripts("clear")) != 1 {
			t.Errorf("%v", reply)
		}
	}
}

func TestAReplyOfTheWrongShapeToTheInspectionIsBrowserRequiredAndAsksForNothing(t *testing.T) {
	good := func() map[string]any {
		return map[string]any{"origin": origin, "fields": map[string]any{"username": true, "password": true, "otp": false}, "form": true, "action": true, "formless": false}
	}
	for name, change := range map[string]map[string]any{
		"int field":    {"fields": map[string]any{"username": 1.0, "password": true, "otp": false}},
		"missing kind": {"fields": map[string]any{"username": true, "password": true}},
		"list":         {"fields": []any{"username"}},
		"string":       {"fields": "username"},
		"form str":     {"form": "yes"},
		"form int":     {"form": 1.0},
		"action str":   {"action": "yes"},
		"action nil":   {"action": nil},
		"no formless":  {"formless": nil},
	} {
		h := newHarness(t)
		reply := good()
		for k, v := range change {
			reply[k] = v
		}
		h.capture.InspectReply = func(*cdptest.Page, string) map[string]any { return reply }
		h.refused(h.tool(nil), fill.BrowserRequired)
		if h.core.fills() != 0 {
			t.Errorf("%s: asked for a secret", name)
		}
	}
}

// -- A page without a <form> ---------------------------------------------------------------------------------------------------------------

func keysSent(h *harness) []string {
	var out []string
	for _, c := range h.capture.Calls {
		if c.Method == "Input.dispatchKeyEvent" {
			out = append(out, c.Params["type"].(string))
		}
	}
	return out
}

func formlessHarness(t *testing.T) *harness {
	h := newHarness(t)
	h.page.MakeFormless(true)
	h.page.OnSubmit = func(p *cdptest.Page) { p.Navigate(origin) }
	return h
}

func TestTheOneButtonIsClickedAndNoKeyIsSent(t *testing.T) {
	h := formlessHarness(t)
	r := h.tool(nil)
	h.expect(r, fill.OK)
	if h.page.Submits != 1 || h.page.Enters != 0 || len(keysSent(h)) != 0 {
		t.Errorf("submits %d, enters %d", h.page.Submits, h.page.Enters)
	}
	if h.core.args[1]["formless"] != true {
		t.Error("the core is told the page has no form")
	}
}

func TestWithoutOneButtonATrustedEnterIsSentOnTheLastFieldAndThatIsTheOnlySubmit(t *testing.T) {
	h := formlessHarness(t)
	h.page.Button = false
	r := h.tool(nil)
	if r["outcome"] != "ok" || r["submitted"] != true || h.page.Submits != 1 || h.page.Enters != 1 {
		t.Fatalf("%v", r)
	}
	if !reflect.DeepEqual(keysSent(h), []string{"keyDown", "keyUp"}) {
		t.Errorf("%v", keysSent(h))
	}
	var sent []map[string]any
	for _, c := range h.capture.Calls {
		if c.Method == "Input.dispatchKeyEvent" {
			sent = append(sent, c.Params)
		}
	}
	if sent[0]["key"] != "Enter" || sent[0]["code"] != "Enter" || sent[0]["windowsVirtualKeyCode"] != 13.0 || sent[0]["text"] != "\r" {
		t.Errorf("%v", sent[0])
	}
	if _, ok := sent[1]["text"]; ok {
		t.Error("the key-up has no text")
	}
}

func TestTheEnterIsNotSentWhenTheWriteCallHasUsedItsTime(t *testing.T) {
	old := fill.WriteTimeout
	fill.WriteTimeout = 20 * time.Millisecond
	t.Cleanup(func() { fill.WriteTimeout = old })
	h := formlessHarness(t)
	h.page.Button = false
	h.capture.Around = func(method, kind string, _ map[string]any, proceed func() (map[string]any, error)) (map[string]any, error) {
		if kind == "write" {
			time.Sleep(40 * time.Millisecond)
		}
		return proceed()
	}
	r := h.tool(nil)
	if r["outcome"] != "ok" || r["submitted"] != false || len(keysSent(h)) != 0 || h.page.Enters != 0 {
		t.Errorf("%v", r)
	}
	if len(h.capture.Scripts("clear")) != 1 {
		t.Error("the clean-up ran")
	}
}

func TestALostEnterIsCommitUnknownAndTheCleanUpRuns(t *testing.T) {
	h := formlessHarness(t)
	h.page.Button = false
	h.capture.Errors["Input.dispatchKeyEvent"] = errors.New("gone")
	r := h.tool(nil)
	h.expect(r, fill.Uncertain)
	if len(h.capture.Scripts("clear")) != 1 {
		t.Error("the clean-up ran")
	}
}

func TestAPageWithFieldsBothInAFormAndOutsideItIsFormNotSubmittable(t *testing.T) {
	h := formlessHarness(t)
	h.page.Formless = false // the inspection found fields in no one form and not all without a form
	h.refused(h.tool(nil), fill.FormNotSubmittable)
	if h.core.fills() != 0 {
		t.Error("an item was read")
	}
}

func TestAFieldThatGainsAFormWhileTypingEndsOriginChangedWithoutAClickOrAKey(t *testing.T) {
	for _, button := range []bool{true, false} {
		h := formlessHarness(t)
		h.page.Button, h.page.FlipActionAfter = button, "username"
		r := h.tool(nil)
		h.expect(r, fill.OriginChanged)
		if h.page.Submits != 0 || len(keysSent(h)) != 0 || !reflect.DeepEqual(h.page.DOM, map[string]string{"username": user}) {
			t.Errorf("button %v: %v", button, h.page.DOM)
		}
	}
}

func TestTheCleanUpRunsAfterAnEnterOnAPageThatStays(t *testing.T) {
	h := formlessHarness(t)
	h.page.Button = false
	h.page.OnSubmit = nil // a single-page app: the document does not change
	r := h.tool(nil)
	if r["outcome"] != "ok" || r["submitted"] != true || !reflect.DeepEqual(h.page.DOM, map[string]string{"username": user}) {
		t.Errorf("the password was cleared; the identifier stays: %v %v", r, h.page.DOM)
	}
}

// -- The page scripts, as text: what is pinned is that one rule text serves the inspection and the clean-up --------------------------------

func TestEveryInputAndChangeEventOfTheWriteAndTheCleanUpCrossesShadowRoots(t *testing.T) {
	re := regexp.MustCompile(`new Event\(([^)]*)\)`)
	for _, script := range []string{fill.WriteJS, fill.ClearJS} {
		var names []string
		for _, m := range re.FindAllStringSubmatch(script, -1) {
			names = append(names, strings.SplitN(m[1], ",", 2)[0])
			if !strings.Contains(m[1], "bubbles: true") || !strings.Contains(m[1], "composed: true") {
				t.Errorf("event %q", m[1])
			}
		}
		if len(names) != 2 || !((names[0] == `"input"` && names[1] == `"change"`) || (names[0] == `"change"` && names[1] == `"input"`)) {
			t.Errorf("%v", names)
		}
	}
}

func between(s, from, to string) string {
	i := strings.Index(s, from)
	if i < 0 {
		return ""
	}
	rest := s[i:]
	return rest[:strings.Index(rest, to)]
}

func TestOnePredicateTextIsPastedIntoTheInspectionAndTheCleanUp(t *testing.T) {
	rules := fill.CodeRulesJS()
	if strings.Contains(fill.InspectJS+fill.ClearJS, "/*CODE_RULES*/") {
		t.Error("placeholder left")
	}
	for _, script := range []string{fill.InspectJS, fill.ClearJS} {
		if !strings.Contains(script, rules) || strings.Count(script, "function nameClass(") != 1 {
			t.Error("rules")
		}
	}
	if strings.Contains(fill.WriteJS, rules) {
		t.Error("the write script has the rules")
	}
}

func TestTheCleanUpChoosesByTheSameFunctionsAsTheInspectionAndTracksEveryBox(t *testing.T) {
	secretish := between(fill.ClearJS, "function secretish", "function scan")
	inspect := strings.Replace(fill.InspectJS, fill.CodeRulesJS(), "", 1)
	for _, call := range []string{"shortCode(el)", "namedCode(el)"} {
		if !strings.Contains(secretish, call) || !strings.Contains(inspect, call) {
			t.Errorf("%s", call)
		}
	}
	if strings.Contains(secretish, "boxMember") || !strings.Contains(fill.ClearJS, "concat(st.boxes || [])") {
		t.Error("boxes")
	}
}

func TestTheRuleTextHasTheWordsTheDesignNamesAndTheExclusions(t *testing.T) {
	rules := fill.CodeRulesJS()
	for _, w := range []string{"totp", "2fa", "mfa", "onetimecode", "twofactor", "verificationcode", "otpattempt", "passcode", "token", "pin", "backup", "recovery",
		"sms", "email", "captcha", "coupon"} {
		if !strings.Contains(rules, fmt.Sprintf("%q", w)) {
			t.Errorf("%s", w)
		}
	}
	if !strings.Contains(rules, "el.maxLength === -1") || !strings.Contains(rules, "el.maxLength <= 10") {
		t.Error("lengths")
	}
}

func TestTheExclusionsStopTheShortNumericRuleTooButNotADeclaredOneTimeCode(t *testing.T) {
	rules := fill.CodeRulesJS()
	if strings.Count(rules, "function excludedName(") != 1 || !strings.Contains(rules, `if (excludedName(el)) return "";`) ||
		!strings.Contains(rules, "(hasCodeHint(el) || !excludedName(el))") || strings.Count(rules, `"backup"`) != 1 {
		t.Error("exclusions")
	}
}

func TestAMaskedFieldWithAStrongCodeNameIsNotThePasswordButAWeakNameKeepsItOne(t *testing.T) {
	if !strings.Contains(fill.CodeRulesJS(), `el.type === "password" && !hasCodeHint(el) && nameClass(el) === "strong"`) ||
		!strings.Contains(fill.InspectJS, "!maskedCode(el)") {
		t.Error("masked")
	}
}

func TestAUsernameOnlyStepTakesAFieldByAWholeTokenOfItsNameOrIDAndNeverASearchField(t *testing.T) {
	inspect := strings.Replace(fill.InspectJS, fill.CodeRulesJS(), "", 1)
	for _, want := range []string{`["user", "username", "login", "email", "identifier"].indexOf(w) >= 0`, `nameTokens(a || "")`,
		`w === "search" || w === "query" || w === "q"`, "!searchLike(el) && !codeNamed(el)",
		"texts.filter(function (el) { return !searchLike(el) && (el.type", `n.localName === "search"`,
		`getAttribute("role") || "").toLowerCase() === "search"`, "n.parentNode || n.host"} {
		if !strings.Contains(inspect, want) {
			t.Errorf("missing %q", want)
		}
	}
	codeNamed := strings.SplitN(inspect, "function codeNamed", 2)[1]
	if strings.Contains(strings.SplitN(codeNamed, "var passwords", 2)[0], "nameClass") {
		t.Error("nameClass leaves e-mail and SMS codes out")
	}
}

func TestTheNameRuleDecidesOnlyWhenNoDeclaredUsernameFieldExistsAndOneFieldMatches(t *testing.T) {
	for _, want := range []string{"var byName2 = named2.length ? [] : texts.filter(userByName);", "if (named2.length === 1) user = named2[0];",
		"else if (!named2.length && byName2.length === 1) user = byName2[0];"} {
		if !strings.Contains(fill.InspectJS, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestTheWriteScriptTypesNothingUnlessTheBoxCountIsTheCodeLength(t *testing.T) {
	w := fill.WriteJS
	if !strings.Contains(w, "g.length === plan.values[kinds[i]].length") ||
		strings.Index(w, `if (!whole()) return { code: "form" };`) > strings.Index(w, "setter.call(el") {
		t.Error("boxes")
	}
}

func TestOneTimeCodeFieldsThatBelongToARowOfBoxesSelectTheRow(t *testing.T) {
	for _, want := range []string{"groups.filter(function (g) { return g.some(function (el) { return coded.indexOf(el) >= 0; }); })",
		"else if (coded.length === 1) otp = coded[0];", "coded.every(function (el) { return own[0].indexOf(el) >= 0; })"} {
		if !strings.Contains(fill.InspectJS, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestTheCleanUpNeverTakesAnUntrackedFieldForABoxByItsShape(t *testing.T) {
	if strings.Contains(strings.Replace(fill.ClearJS, fill.CodeRulesJS(), "", 1), "boxMember(el)") {
		t.Error("boxMember")
	}
}

func TestTheOwnerOfAFieldIsReadThroughThePrototypeGetterNeverAsElForm(t *testing.T) {
	getter := `Object.getOwnPropertyDescriptor(tag === "input" ? HTMLInputElement.prototype : HTMLButtonElement.prototype, "form").get.call(el)`
	re := regexp.MustCompile(`\b(el|pass|found\[0\]|groups\[0\]\[0\])\.form\b`)
	for _, script := range []string{fill.InspectJS, fill.WriteJS} {
		if !strings.Contains(script, getter) || re.MatchString(strings.ReplaceAll(script, "(not el.form)", "")) {
			t.Error("owner")
		}
	}
}

func TestTheWriteScriptChecksForAnOwnerBeforeEachFieldAndBeforeTheClick(t *testing.T) {
	w := fill.WriteJS
	if !strings.Contains(w, "if (formless) return groups.every(") ||
		strings.Index(w, "if (!sameAction()) { moved = true; return; }") > strings.Index(w, "setter.call(el") ||
		strings.Index(w, "usable(st.button)") > strings.Index(w, "st.button.click()") {
		t.Error("order")
	}
}

func TestAnExcludedWordRemovesAControlBeforeTheExplicitSubmitRule(t *testing.T) {
	find := fill.InspectJS[strings.Index(fill.InspectJS, "function findButton"):]
	if strings.Index(find, "!excluded(c)") > strings.Index(find, `=== "submit"`) {
		t.Error("order")
	}
}

func TestTheButtonWordsAreEnglishOnlyAndWholeWords(t *testing.T) {
	for _, w := range []string{"login", "signin", "continue", "next", "verify", "confirm", "google", "register", "forgot", "show", "hide", "delete"} {
		if !strings.Contains(fill.InspectJS, fmt.Sprintf("%q", w)) {
			t.Errorf("%s", w)
		}
	}
	for _, w := range []string{"zaloguj", "dalej", "potwierd", "kontynuuj", "anuluj", "wstecz"} {
		if strings.Contains(strings.ToLower(fill.InspectJS), w) {
			t.Errorf("%s", w)
		}
	}
	if !strings.Contains(fill.InspectJS, "function inList(list) { return function (w) { return list.indexOf(w) >= 0; }; }") {
		t.Error("words are compared whole")
	}
}

func TestTheInspectionHasASecondPassForACodeStepOverTheOldSignInForm(t *testing.T) {
	js := fill.InspectJS
	for _, word := range []string{"inert", `"aria-hidden") === "true"`, "dialog:modal", `"aria-modal") === "true"`, "elementFromPoint", "label.control === el",
		"function attempt(skip)", "again.otp && (again.one || again.formless)"} {
		if !strings.Contains(js, word) {
			t.Errorf("the inspection lacks %q", word)
		}
	}
	// the "behind the dialog" predicate is used only inside the branch that runs after a first result of neither one form nor no form
	branch := strings.Index(js, "if (res.found.length && !res.one && !(res.formless && res.found.length > 0))")
	if branch < 0 || strings.Count(js, "visible(el) && behind(el, open)") != 1 || strings.Index(js, "visible(el) && behind(el, open)") < branch {
		t.Error("the second pass is not behind the condition of a refusal")
	}
	// the write and the final check are the same scripts: only the inspection changed
	for _, name := range []string{"inert", "elementFromPoint"} {
		if strings.Contains(fill.WriteJS, name) || strings.Contains(fill.ClearJS, name) {
			t.Errorf("%s leaked into the write or the final check", name)
		}
	}
}

func TestABlockedSubmissionIsTheRightRefusalWithoutFilledOrSubmittedAndTheCheckDoesNotWait(t *testing.T) {
	for reason, want := range map[string]fill.Triple{"origin": fill.OriginChanged, "get": fill.FormNotSubmittable, "other": fill.OriginChanged} {
		h := newHarness(t)
		h.capture.WriteReply = func(p *cdptest.Page, _ map[string]any) map[string]any {
			p.DOM = map[string]string{"password": pw} // typed, then the native submission was cancelled
			return map[string]any{"code": "blocked", "reason": reason}
		}
		r := h.tool(nil)
		h.expect(r, want)
		for _, key := range []string{"filled", "submitted"} {
			if _, ok := r[key]; ok {
				t.Errorf("%s: %s in a refusal", reason, key)
			}
		}
		if len(h.capture.Scripts("clear")) != 1 || len(h.sleeps) != 0 || len(h.page.DOM) != 0 || h.page.Submits != 0 {
			t.Errorf("%s: cleared at once, no wait: clears %d, sleeps %d, dom %v", reason, len(h.capture.Scripts("clear")), len(h.sleeps), h.page.DOM)
		}
	}
}

func TestTheWriteCallAwaitsThePromiseOfTheScriptAndALostAnswerIsStillUnknown(t *testing.T) {
	h := newHarness(t)
	h.page.OnSubmit = func(p *cdptest.Page) { p.Navigate(origin) }
	h.expect(h.tool(nil), fill.OK)
	for _, kind := range []string{"inspect", "write", "clear"} {
		for _, params := range h.capture.Scripts(kind) {
			if params["awaitPromise"] != true || params["returnByValue"] != true {
				t.Errorf("%s: awaitPromise %v", kind, params["awaitPromise"])
			}
		}
	}
	if !strings.HasPrefix(fill.WriteJS, "async function (plan)") {
		t.Error("the write script is asynchronous")
	}
	lost := newHarness(t)
	lost.capture.Errors["write"] = errors.New("Execution context was destroyed")
	lost.expect(lost.tool(nil), fill.Uncertain)
}

func TestTheWriteScriptClicksTheOnlySubmitButtonUnderOneGuardAndTheExclusionsAreShared(t *testing.T) {
	w := fill.WriteJS
	for _, want := range []string{"!excluded(el)", `watch.addEventListener("submit", guard, false)`, `watch.removeEventListener("submit", guard, false)`,
		"button.click()", "form.requestSubmit()", "Date.now() + 1000", "pause(50)", "form.getRootNode()"} {
		if !strings.Contains(w, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(fill.InspectJS, "var EXCLUDED") != strings.Contains(w, "var EXCLUDED") {
		t.Error("both scripts take the list from the shared part")
	}
	if strings.Index(w, `watch.addEventListener("submit"`) > strings.Index(w, "button.click()") {
		t.Error("the listener is added before the click")
	}
}

// -- A slow browser call in the final check ----------------------------------------------------------------------------------------------

// afterTheWrite makes the first n calls of the method that come after the write call time out (the page answers late, as a busy host
// does); onTimeout runs at each of them. With n < 0 every such call times out.
func afterTheWrite(h *harness, method string, n int, delay time.Duration, onTimeout func()) {
	written := false
	h.capture.Around = func(m, kind string, _ map[string]any, proceed func() (map[string]any, error)) (map[string]any, error) {
		if kind == "write" {
			written = true
		}
		if written && (m == method || kind == method) && n != 0 {
			n--
			time.Sleep(delay)
			if onTimeout != nil {
				onTimeout()
			}
			return nil, cdp.ErrTimeout
		}
		return proceed()
	}
}

func (h *harness) wroteOnce() {
	h.t.Helper()
	if n := len(h.capture.Scripts("write")); n != 1 || h.core.fills() != 1 {
		h.t.Errorf("the write ran %d times, the core was asked %d times", n, h.core.fills())
	}
	if h.page.Submits != 1 {
		h.t.Errorf("submitted %d times", h.page.Submits)
	}
}

func TestAFrameCallThatTimesOutOnceInTheFinalCheckIsTriedAgainAndTheResultIsOK(t *testing.T) {
	h := newHarness(t)
	fillFields(h, "username", "password", "otp")
	afterTheWrite(h, "Page.getFrameTree", 1, 0, nil)
	r := h.tool(nil)
	h.expect(r, fill.OK)
	if r["submitted"] != true || len(h.capture.Scripts("clear")) != 1 || !reflect.DeepEqual(h.page.DOM, map[string]string{"username": user}) {
		t.Errorf("%v %v", r, h.page.DOM)
	}
	h.wroteOnce()
}

func TestAClearingCallThatTimesOutOnceIsTriedAgainAndTheReadBackDecides(t *testing.T) {
	h := newHarness(t)
	fillFields(h, "username", "password", "otp")
	afterTheWrite(h, "clear", 1, 0, nil)
	h.expect(h.tool(nil), fill.OK)
	if len(h.capture.Scripts("clear")) != 2 || !reflect.DeepEqual(h.page.DOM, map[string]string{"username": user}) {
		t.Errorf("%d %v", len(h.capture.Scripts("clear")), h.page.DOM)
	}
	h.wroteOnce()
}

func TestAPageThatNeverAnswersEndsAtTheLimitAsCleanupUnverified(t *testing.T) {
	for _, method := range []string{"Page.getFrameTree", "clear"} {
		h := newHarness(t)
		fill.CheckLimit, fill.Poll, fill.SubmitWait = 300*time.Millisecond, 20*time.Millisecond, 100*time.Millisecond
		h.sleep = func(d time.Duration) { h.sleeps = append(h.sleeps, d); time.Sleep(d) }
		afterTheWrite(h, method, -1, 15*time.Millisecond, nil)
		started := time.Now()
		h.assertUnverified(h.tool(nil), both())
		if took := time.Since(started); took > fill.CheckLimit+100*time.Millisecond {
			t.Errorf("%s: the check took %v, the limit is %v", method, took, fill.CheckLimit)
		}
		h.wroteOnce()
	}
}

func TestADocumentThatChangesDuringASlowCallIsReadInItsNewWorld(t *testing.T) {
	h := newHarness(t)
	fillFields(h, "username", "password", "otp")
	afterTheWrite(h, "Page.getFrameTree", 1, 0, func() { h.page.Navigate("") })
	h.expect(h.tool(nil), fill.OK)
	if !reflect.DeepEqual(ctxIDs(h.capture.Scripts("clear")), []float64{2}) {
		t.Errorf("%v", ctxIDs(h.capture.Scripts("clear")))
	}
	h.wroteOnce()
}

func TestADocumentThatChangesDuringASlowClearingCallIsNotReadInTheOldWorld(t *testing.T) {
	h := newHarness(t)
	fillFields(h, "username", "password", "otp")
	afterTheWrite(h, "clear", 1, 0, func() { h.page.Navigate("") })
	h.expect(h.tool(nil), fill.OK)
	if got := ctxIDs(h.capture.Scripts("clear")); !reflect.DeepEqual(got, []float64{1, 2}) {
		t.Errorf("%v", got)
	}
	h.wroteOnce()
}
