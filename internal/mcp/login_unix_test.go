//go:build linux || darwin

package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/cdp/cdptest"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/fill"
)

// Translation of tests/test_login.py: the login tool end to end (the MCP server, the real CDP client and the fake community CLI, with an
// in-memory DevTools endpoint). The rules of the tool one by one: item choice, tab choice, the form's action, the permission gate and the
// permissions read on every call, every result code, the tool description and the audit line. Synthetic data only; no browser, JavaScript
// or network.

func keysOf(m map[string]any) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func wantKeys(t *testing.T, m map[string]any, want ...string) {
	t.Helper()
	sort.Strings(want)
	if got := keysOf(m); !reflect.DeepEqual(got, want) {
		t.Errorf("keys %v, want %v", got, want)
	}
}

// ---- Success ----

func TestALoginIsFilledAndSubmittedAndTheModelGetsAFixedCodeAndOpaqueIDsOnly(t *testing.T) {
	r := newLoginRig(t)
	r.navigateOnSubmit()
	result := r.callLogin(nil)
	r.expect(result, fill.OK)
	wantEq(t, result["filled"], []string{"username", "password"}, "filled")
	if result["submitted"] != true || result["vault"] != "work" || result["item_id"] != "L-1" {
		t.Errorf("%v", result)
	}
	wantKeys(t, result, "schema", "operation", "outcome", "code", "next_action", "observed_at", "filled", "submitted", "vault", "item_id")
	if result["operation"] != "login" {
		t.Errorf("operation %v", result["operation"])
	}
	p := plan(r.written()[0])
	wantEq(t, p["values"], map[string]any{"username": fillUser, "password": fillPW}, "values")
	if p["origin"] != fillOrigin {
		t.Errorf("origin %v", p["origin"])
	}
}

func TestTheAuditHasOneLinePerCallWithTheChosenIDsOnSuccessAndNoValue(t *testing.T) {
	r := newLoginRig(t)
	r.navigateOnSubmit()
	r.callLogin(nil)
	r.callLogin(map[string]any{"origin": "https://nobody.example.invalid"})
	r.callLogin(map[string]any{})
	lines := r.audit()
	var got [][5]any
	for _, l := range lines {
		got = append(got, [5]any{l["tool"], l["vault"], l["item_id"], l["outcome"], l["code"]})
	}
	want := [][5]any{{"login", "work", "L-1", "ok", "none"}, {"login", nil, nil, "unavailable", "browser_required"},
		{"login", nil, nil, "denied", "invalid_request"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	for _, l := range lines {
		wantKeys(t, l, "tool", "vault", "item_id", "outcome", "code", "time")
	}
	data, err := os.ReadFile(r.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"example.invalid", fillPW, fillUser, "origin"} {
		if strings.Contains(string(data), word) {
			t.Errorf("%q is in the audit log", word)
		}
	}
}

func TestTheToolDescriptionAndSchema(t *testing.T) {
	r := newLoginRig(t)
	_, tools := r.toolListOf()
	tool := tools["login"]
	description := tool["description"].(string)
	for _, s := range []string{"never returned", "close the tab", "ambiguous_tab",
		"item_id and item_title set to one candidate's item id and title, copied exactly",
		"A candidate listed without a title key cannot be chosen: tell the user."} {
		if !strings.Contains(description, s) {
			t.Errorf("the description lacks %q", s)
		}
	}
	want := msg{"type": "object", "required": []any{"origin"}, "additionalProperties": false, "properties": msg{
		"origin":     msg{"type": "string", "description": "scheme://host[:port] of the open login page"},
		"item_id":    msg{"type": "string", "description": "one candidate item id from an ambiguous result"},
		"item_title": msg{"type": "string", "description": "that candidate's title, copied exactly; required with item_id"}}}
	if !same(tool["inputSchema"], want) {
		t.Errorf("schema %v", tool["inputSchema"])
	}
}

// toolListOf is tools/list by name through the rig's server.
func (r *loginRig) toolListOf() ([]string, map[string]msg) {
	r.t.Helper()
	r.id++
	reply := r.exchange(rpc(r.id, "tools/list", nil))[0]
	data, _ := json.Marshal(reply)
	r.raw = append(r.raw, string(data))
	var names []string
	by := map[string]msg{}
	for _, x := range reply["result"].(msg)["tools"].([]any) {
		tm := x.(msg)
		names = append(names, tm["name"].(string))
		by[tm["name"].(string)] = tm
	}
	return names, by
}

func TestTheInputIsClosedThroughTheServer(t *testing.T) {
	for i, args := range []map[string]any{{}, {"item_id": "L-1"}, {"origin": fillOrigin, "item_id": "L-1"},
		{"origin": fillOrigin, "item_title": "Synthetic login"}, {"origin": fillOrigin, "vault": "work"}, {"origin": fillOrigin + "/path"},
		{"origin": 5}} {
		t.Run(fmt.Sprintf("case %d", i), func(t *testing.T) {
			r := newLoginRig(t)
			r.refused(r.callLogin(args), fill.InvalidRequest)
		})
	}
	r := newLoginRig(t)
	reply := r.rawCall("x") // not an object: a protocol error, logged under its name
	if code := reply["error"].(msg)["code"]; code != float64(-32602) {
		t.Errorf("code %v", code)
	}
	if n := len(r.browser.Sockets()); n != 0 {
		t.Errorf("no tab was looked at, %d connections", n)
	}
	lines := r.audit()
	if len(lines) == 0 || lines[len(lines)-1]["tool"] != "login" {
		t.Errorf("%v", lines)
	}
}

// ---- ItemChoice ----

func (r *loginRig) addSecond() {
	r.cli.AddItem(fillLogin("S-1", "L-3", map[string]any{"name": "Second work login", "urls": []any{fillOrigin}, "password": "second-password"}))
}

func TestSeveralItemsWithTheOriginAreAmbiguousWithIDsAndASecondCallNamesOne(t *testing.T) {
	r := newLoginRig(t)
	r.addSecond()
	result := r.callLogin(nil)
	r.refused(result, fillAmbiguous)
	wantEq(t, result["candidates"], []msg{{"vault": "work", "item_id": "L-1"}, {"vault": "work", "item_id": "L-3"}}, "candidates")
	if r.browser.CloseCount() != len(r.browser.Sockets()) {
		t.Error("a connection was left open")
	}
	r.configure(map[string]any{"fill": true, "fill_otp": true, "titles": true}, nil) // an item is chosen by its id and title
	named := r.callLogin(map[string]any{"origin": fillOrigin, "item_id": "L-3", "item_title": "Second work login"})
	if named["outcome"] != "ok" || named["item_id"] != "L-3" {
		t.Fatalf("%v", named)
	}
	if got := plan(r.written()[0])["values"].(map[string]any)["password"]; got != "second-password" {
		t.Errorf("password %v", got)
	}
	var pairs [][2]any
	for _, l := range r.audit() {
		pairs = append(pairs, [2]any{l["code"], l["item_id"]})
	}
	if !reflect.DeepEqual(pairs, [][2]any{{"none", nil}, {"none", "L-3"}}) {
		t.Errorf("%v", pairs)
	}
}

func TestTheCandidatesCarryTitlesWhereTheVaultHasTitles(t *testing.T) {
	r := newLoginRig(t)
	r.addSecond()
	r.configure(map[string]any{"fill": true, "fill_otp": true, "titles": true}, nil)
	result := r.callLogin(nil)
	var titles []any
	for _, c := range result["candidates"].([]any) {
		titles = append(titles, c.(msg)["title"])
	}
	if !reflect.DeepEqual(titles, []any{"Synthetic login", "Second work login"}) {
		t.Errorf("%v", titles)
	}
	if data, _ := json.Marshal(result); strings.Contains(string(data), fillPW) {
		t.Error("the password is in the result")
	}
}

func TestANamedItemThatIsNotACandidateFindsNoLoginAndReadsNoSecret(t *testing.T) {
	for _, itemID := range []string{"L-2", "N-1", "X-9"} { // another origin, a note, no such item
		t.Run(itemID, func(t *testing.T) {
			r := newLoginRig(t)
			r.refused(r.callLogin(map[string]any{"origin": fillOrigin, "item_id": itemID, "item_title": "Synthetic login"}), fillNoMatch)
			if r.hasVerb("get") {
				t.Error("an item was read")
			}
		})
	}
}

func TestAnOriginWithoutASavedLoginFindsNone(t *testing.T) {
	r := newLoginRig(t)
	other := "https://nobody.example.invalid"
	r.browser.AddTab(cdptest.NewPage(other), "", "")
	r.refused(r.callLogin(map[string]any{"origin": other}), fillNoMatch)
	if r.hasVerb("get") {
		t.Error("an item was read")
	}
}

// ---- TabChoice ----

func TestSeveralTabsWithTheOriginAreAmbiguousTabAndNoScriptRunsAndNothingIsRead(t *testing.T) {
	r := newLoginRig(t)
	r.browser.AddTab(cdptest.NewPage(fillOrigin), "", "")
	result := r.callLogin(nil)
	r.refused(result, fill.AmbiguousTab)
	wantKeys(t, result, "schema", "operation", "outcome", "code", "next_action", "observed_at")
	if len(r.browser.Sessions) != 0 {
		t.Error("a tab was attached")
	}
	if len(r.cli.Calls) != 0 {
		t.Error("the backend was asked")
	}
	var got [][2]any
	for _, l := range r.audit() {
		got = append(got, [2]any{l["outcome"], l["code"]})
	}
	if !reflect.DeepEqual(got, [][2]any{{"ambiguous", "ambiguous_tab"}}) {
		t.Errorf("%v", got)
	}
}

func TestClosingTheLeftOverTabMakesTheNextCallWork(t *testing.T) {
	r := newLoginRig(t)
	extra := r.browser.AddTab(cdptest.NewPage(fillOrigin), "", "")
	if code := r.callLogin(nil)["code"]; code != "ambiguous_tab" {
		t.Fatalf("%v", code)
	}
	var rest []*cdptest.Tab
	for _, tab := range r.browser.Tabs {
		if tab != extra {
			rest = append(rest, tab)
		}
	}
	r.browser.Tabs = rest
	r.navigateOnSubmit()
	if outcome := r.callLogin(nil)["outcome"]; outcome != "ok" {
		t.Errorf("%v", outcome)
	}
}

func TestNoTabWithTheOriginIsBrowserRequired(t *testing.T) {
	r := newLoginRig(t)
	r.browser.Tabs = nil
	r.browser.AddTab(cdptest.NewPage("https://elsewhere.example.invalid"), "", "")
	r.refused(r.callLogin(nil), fill.BrowserRequired)
	if len(r.cli.Calls) != 0 {
		t.Error("the backend was asked")
	}
}

func TestNoBrowserIsBrowserRequired(t *testing.T) {
	r := newLoginRig(t)
	r.browser.RefuseConnect = errors.New("refused at 127.0.0.1:9222")
	result := r.callLogin(nil)
	r.refused(result, fill.BrowserRequired)
	if data, _ := json.Marshal(result); strings.Contains(string(data), "127.0.0.1") {
		t.Error("the endpoint is in the result")
	}
}

func TestAnEndpointThatDoesNotSpeakCDPIsBrowserRequired(t *testing.T) {
	r := newLoginRig(t)
	r.browser.AcceptWrong = true
	r.refused(r.callLogin(nil), fill.BrowserRequired)
}

func TestATabThatNavigatedAwayBeforeTheInspectionIsOriginChanged(t *testing.T) {
	r := newLoginRig(t)
	r.browser.OnAttach = func(string, *cdptest.Capture) { r.page.Navigate("https://elsewhere.example.invalid") }
	r.refused(r.callLogin(nil), fill.OriginChanged)
	if len(r.cli.Calls) != 0 {
		t.Error("the backend was asked")
	}
}

// ---- FormAction ----

func TestAFormThatPostsToAnotherOriginIsOriginChangedAndNothingIsReadOrWritten(t *testing.T) {
	r := newLoginRig(t)
	r.page.ActionSame = false
	r.refused(r.callLogin(nil), fill.OriginChanged)
	if len(r.cli.Calls) != 0 {
		t.Error("the backend was asked")
	}
	if len(r.browser.SessionScripts("clear")) != 0 {
		t.Error("the final check ran")
	}
}

func TestAnActionChangedAfterTheInspectionIsRefusedByTheWriteScript(t *testing.T) {
	r := newLoginRig(t)
	r.cli.OnCall = func(verb string) {
		if verb == "get" {
			r.page.ActionSame = false
		}
	}
	result := r.callLogin(nil)
	r.expect(result, fill.OriginChanged)
	if len(r.page.DOM) != 0 || r.page.Submits != 0 {
		t.Errorf("%v %d", r.page.DOM, r.page.Submits)
	}
	if n := len(r.written()); n != 1 {
		t.Errorf("the script was sent and answered that it wrote nothing: %d", n)
	}
	if len(r.browser.SessionScripts("clear")) != 0 {
		t.Error("the final check ran")
	}
}

func TestTheScriptsResolveTheActionThroughThePrototypeGetterAndCompareOrigins(t *testing.T) {
	for _, script := range []string{fill.InspectJS, fill.WriteJS} {
		for _, s := range []string{`Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action").get.call(form)`, "new URL(",
			".origin === location.origin"} {
			if !strings.Contains(script, s) {
				t.Errorf("the script lacks %q", s)
			}
		}
		if strings.Contains(strings.ReplaceAll(script, "not form.action", ""), "form.action") {
			t.Error("a script reads form.action")
		}
	}
}

// ---- Permissions ----

func TestFillIsOffByDefaultAndNothingTouchesTheBrowser(t *testing.T) {
	r := newLoginRig(t)
	r.configure(map[string]any{}, map[string]any{})
	r.refused(r.callLogin(nil), fill.ScopeDenied)
	if len(r.browser.Sockets()) != 0 || len(r.cli.Calls) != 0 {
		t.Error("the browser or the backend was touched")
	}
}

func TestAVaultWithOtherPermissionsButNotFillIsRefusedBeforeTheBrowser(t *testing.T) {
	r := newLoginRig(t)
	r.configure(map[string]any{"search": true, "titles": true, "read": []any{"login.password"}}, map[string]any{})
	r.refused(r.callLogin(nil), fill.ScopeDenied)
	if len(r.browser.Sockets()) != 0 {
		t.Error("the browser was touched")
	}
}

func TestTheFileIsReadOnEveryCall(t *testing.T) {
	r := newLoginRig(t)
	r.navigateOnSubmit()
	if outcome := r.callLogin(nil)["outcome"]; outcome != "ok" {
		t.Fatalf("%v", outcome)
	}
	writes := len(r.written())
	r.configure(map[string]any{"fill": false}, nil)
	result := r.callLogin(nil)
	if result["outcome"] != "denied" || result["code"] != "scope_denied" {
		t.Errorf("%v", result)
	}
	if len(r.written()) != writes {
		t.Error("a value was written")
	}
	r.configure(map[string]any{"fill": true}, nil)
	r.page.Navigate(fillOrigin)
	if outcome := r.callLogin(nil)["outcome"]; outcome != "ok" {
		t.Errorf("%v", outcome)
	}
	writeRawConfig(t, r.cfgPath, []byte("{"))
	result = r.callLogin(nil)
	if result["outcome"] != "unavailable" || result["code"] != "capability_disabled" {
		t.Errorf("%v", result)
	}
	if len(r.written()) != writes+1 {
		t.Errorf("%d write calls, want %d", len(r.written()), writes+1)
	}
}

func TestACodeFieldWithoutFillOTPIsRefusedAfterTheInspectionWithNothingReadOrTyped(t *testing.T) {
	r := newLoginRig(t)
	r.configure(map[string]any{"fill": true}, nil)
	r.page.SetFields("username", "password", "otp")
	r.refused(r.callLogin(nil), fillPermissionDenied)
	if r.hasVerb("get") || r.hasVerb("totp") {
		t.Errorf("an item or a code was read: %v", r.verbs())
	}
}

func TestACodeFieldWithFillOTPIsTypedInTheSameCall(t *testing.T) {
	r := newLoginRig(t)
	r.page.SetFields("username", "password", "otp")
	r.navigateOnSubmit()
	result := r.callLogin(nil)
	if result["outcome"] != "ok" {
		t.Fatalf("%v", result)
	}
	wantEq(t, result["filled"], []string{"username", "password", "otp"}, "filled")
	if got := plan(r.written()[0])["values"].(map[string]any)["otp"]; got != fillCode {
		t.Errorf("otp %v", got)
	}
}

func TestWithoutABackendTheToolFailsClosedBeforeTheBrowser(t *testing.T) {
	r := newLoginRig(t)
	r.core = core.New(core.Options{ConfigLocator: r.cfgPath}) // no host identity and no port
	r.refused(r.callLogin(nil), fill.Triple{"unavailable", "capability_disabled", "inspect_capability"})
	if len(r.browser.Sockets()) != 0 {
		t.Error("the browser was touched")
	}
}

// ---- ResultCodes: every result code of the tool, through the whole stack ----

func TestEveryCodeIsReachedAndCarriesNoValueSelectorOrPageContent(t *testing.T) {
	type scenario struct {
		name   string
		setup  func(r *loginRig, args *map[string]any)
		expect fill.Triple
	}
	scenarios := []scenario{
		{"ok", func(r *loginRig, _ *map[string]any) { r.navigateOnSubmit() }, fill.OK},
		{"ambiguous", func(r *loginRig, _ *map[string]any) {
			r.cli.AddItem(fillLogin("S-1", "L-3", map[string]any{"name": "Second", "urls": []any{fillOrigin}}))
		}, fillAmbiguous},
		{"ambiguous_tab", func(r *loginRig, _ *map[string]any) { r.browser.AddTab(cdptest.NewPage(fillOrigin), "", "") }, fill.AmbiguousTab},
		{"browser_required", func(r *loginRig, _ *map[string]any) { r.browser.Tabs = nil }, fill.BrowserRequired},
		{"no_fields", func(r *loginRig, _ *map[string]any) { r.page.SetFields() }, fill.NoFields},
		{"no_matching_login", func(r *loginRig, args *map[string]any) {
			*args = map[string]any{"origin": fillOrigin, "item_id": "nope", "item_title": "x"}
		}, fillNoMatch},
		{"origin_changed", func(r *loginRig, _ *map[string]any) { r.page.ActionSame = false }, fill.OriginChanged},
		{"invalid_request", func(r *loginRig, args *map[string]any) { *args = map[string]any{"origin": "not an origin"} }, fill.InvalidRequest},
		{"scope_denied", func(r *loginRig, _ *map[string]any) { r.configure(map[string]any{}, map[string]any{}) }, fill.ScopeDenied},
		{"capability_disabled", func(r *loginRig, _ *map[string]any) { writeRawConfig(r.t, r.cfgPath, []byte("{")) }, fill.Disabled},
		{"form_not_submittable", func(r *loginRig, _ *map[string]any) { r.page.HasForm = false }, fill.FormNotSubmittable},
		{"commit_unknown", func(r *loginRig, _ *map[string]any) { r.failOnAttach("write", errors.New("x")) }, fill.Uncertain},
		{"cleanup_unverified", func(r *loginRig, _ *map[string]any) { r.page.Sticky = []string{"password"} }, fill.CleanupUnverified},
		{"permission_denied", func(r *loginRig, _ *map[string]any) {
			r.configure(map[string]any{"fill": true}, nil)
			r.page.SetFields("username", "password", "otp")
		}, fillPermissionDenied},
		{"field_missing", func(r *loginRig, _ *map[string]any) { r.login["password"] = "" }, fillFieldMissing},
		{"snapshot_changed", func(r *loginRig, _ *map[string]any) {
			r.cli.OnCall = func(verb string) {
				if verb == "get" {
					r.login["revision"] = 9
				}
			}
		}, fillChanged},
		{"otp_expiring", func(r *loginRig, _ *map[string]any) {
			r.page.SetFields("username", "password", "otp")
			r.cli.TOTPAnswer = map[string]any{"code": fillCode, "expires_in_seconds": 2}
		}, fillExpiring},
	}
	seen := map[fill.Triple]bool{}
	allowed := []string{"schema", "operation", "outcome", "code", "next_action", "observed_at", "filled", "submitted", "vault", "item_id", "candidates"}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			r := newLoginRig(t) // a fresh page, browser and CLI for each scenario
			var args map[string]any
			sc.setup(r, &args)
			result := r.callLogin(args)
			r.expect(result, sc.expect)
			seen[sc.expect] = true
			for k := range result {
				ok := false
				for _, a := range allowed {
					ok = ok || a == k
				}
				if !ok {
					t.Errorf("an unexpected key %q", k)
				}
			}
			data, _ := json.Marshal(result)
			for _, text := range []string{fillPW, fillUser, fillSeed, "example.invalid", "#password", "input"} {
				if strings.Contains(string(data), text) {
					t.Errorf("%q is in the result", text)
				}
			}
		})
	}
	for _, want := range []fill.Triple{fill.BrowserRequired, fill.NoFields, fill.AmbiguousTab, fill.OriginChanged, fill.InvalidRequest, fill.ScopeDenied,
		fill.Disabled, fill.FormNotSubmittable, fill.Uncertain, fill.CleanupUnverified, fill.OK, fillAmbiguous} {
		if !seen[want] {
			t.Errorf("a result triple that no scenario reaches: %v", want)
		}
	}
}
