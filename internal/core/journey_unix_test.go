//go:build linux || darwin

// Translations of tests/test_journey.py (G2 and F1): handler -> core -> adapter -> fake CLI -> mock API. The Python suite runs it
// over the official adapter; here it is the production path (the community adapter over the fake CLI). The synthetic API
// consumer and its mock transport are test helpers of this file.

package core_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
)

const (
	gdApiURL    = "https://api.synthetic.invalid/v1/whoami"
	gdBearer    = "Bearer " + sentinelPassword
	gdSUsername = "SYNTHETIC-USERNAME-SENTINEL-1c2d"
	sEmail      = "SYNTHETIC-EMAIL-SENTINEL-3e4f"
	gdSTotp     = "SYNTHETIC-TOTP-SENTINEL-5a6b"
	gdSCustom   = "SYNTHETIC-CUSTOM-SENTINEL-7c8d"
	gdSAttach   = "SYNTHETIC-ATTACH-SENTINEL-9e0f"
	gdSTitle    = "SYNTHETIC-TITLE-SENTINEL-2b3c"
	gdSStderr   = "SYNTHETIC-STDERR-SENTINEL-4d5e"
)

var gdAllSentinels = []string{gdSUsername, sEmail, sentinelPassword, sentinelNote, gdSTotp, gdSCustom, gdSAttach, gdSTitle, gdSStderr}

// gdContaining reports which sentinels a text holds, except the allowed ones.
func gdContaining(text string, allow ...string) []string {
	var found []string
	for _, s := range gdAllSentinels {
		skip := false
		for _, a := range allow {
			skip = skip || a == s
		}
		if !skip && strings.Contains(text, s) {
			found = append(found, s)
		}
	}
	return found
}

// gdMockRequest and gdMockTransport: the transport answers 200 if the Authorization header matches, else 401.
type gdMockRequest struct {
	method, url string
	headers     map[string]string
}

type gdMockTransport struct {
	expected string
	requests []gdMockRequest
}

func (m *gdMockTransport) send(r gdMockRequest) int {
	m.requests = append(m.requests, r)
	if r.headers["Authorization"] == m.expected {
		return 200
	}
	return 401
}

// gdConsumerResult is what the consumer returns: the API status and the read outcome, never the value.
type gdConsumerResult struct {
	APIStatus *int
	Outcome   *string
	Code      *string
}

// gdRunConsumer calls a read handler (arguments in, JSON text out) and, on ok, sends a gdBearer request to the transport.
func gdRunConsumer(handler func(map[string]any) string, args map[string]any, tr *gdMockTransport) gdConsumerResult {
	var receipt map[string]any
	if err := json.Unmarshal([]byte(handler(args)), &receipt); err != nil || receipt == nil { // valid JSON that is no object is garbage too
		return gdConsumerResult{}
	}
	text := func(key string) *string {
		if s, ok := receipt[key].(string); ok {
			return &s
		}
		return nil
	}
	result := gdConsumerResult{Outcome: text("outcome"), Code: text("code")}
	if result.Outcome != nil && *result.Outcome == "ok" {
		value, _ := receipt["value"].(string)
		status := tr.send(gdMockRequest{"GET", gdApiURL, map[string]string{"Authorization": "Bearer " + value}})
		result.APIStatus = &status
	}
	return result
}

func gdLoginArgs(vault, item string) map[string]any {
	return map[string]any{"vault": vault, "item_id": item, "field": "login.password"}
}

// gdJsonHandler is the harness' tool handler: JSON out, a fixed failure receipt if the core raised; reads are untitled (the value
// read run_with_secret uses).
func gdJsonHandler(c *core.Core, operation string) func(map[string]any) string {
	return func(args map[string]any) (out string) {
		defer func() {
			if recover() != nil {
				out = `{"outcome": "unavailable", "code": "capability_disabled"}`
			}
		}()
		receipt := c.CallWith(operation, args, core.CallOptions{Untitled: strings.HasPrefix(operation, "read.")})
		data, _ := json.Marshal(receipt)
		return string(data)
	}
}

type gdCountingPort struct {
	inner core.Port
	reqs  []contract.PortRequest
}

func (p *gdCountingPort) Execute(r contract.PortRequest) contract.PortResult {
	p.reqs = append(p.reqs, r)
	return p.inner.Execute(r)
}

// gdJourneyRig is the Python Journey case: work reads password and username, home reads email.
func gdJourneyRig(t *testing.T) (*rig, *gdCountingPort) {
	t.Helper()
	r := newRig(t)
	r.writeConfig(twoVaults(false, true, []string{"login.password", "login.username"}, []string{"login.email"}))
	counting := &gdCountingPort{inner: r.port}
	r.opts.Port = counting
	r.rebuild()
	return r, counting
}

func gdStatusOf(res gdConsumerResult) (status int, outcome, code string) {
	status = -1
	if res.APIStatus != nil {
		status = *res.APIStatus
	}
	if res.Outcome != nil {
		outcome = *res.Outcome
	}
	if res.Code != nil {
		code = *res.Code
	}
	return
}

func gdWantResult(t *testing.T, res gdConsumerResult, status int, outcome, code string) {
	t.Helper()
	if s, o, c := gdStatusOf(res); s != status || o != outcome || c != code {
		t.Fatalf("consumer result (%d, %q, %q), want (%d, %q, %q)", s, o, c, status, outcome, code)
	}
}

// Python: Journey.test_G2_registered_handler_to_mock_api_returns_200. The Python core logs one record (read.login); the Go core
// logs nothing, so that last assertion is not translated.
func TestG2RegisteredHandlerToMockApiReturns200(t *testing.T) {
	r, counting := gdJourneyRig(t)
	tr := &gdMockTransport{expected: gdBearer}
	res := gdRunConsumer(gdJsonHandler(r.core, "read.login"), gdLoginArgs("work", "I-1"), tr)
	gdWantResult(t, res, 200, "ok", "none")
	// the real path was traversed: handler -> core -> community adapter -> fake CLI
	if len(counting.reqs) != 1 || counting.reqs[0].Role != "read" {
		t.Fatalf("port requests %+v", counting.reqs)
	}
	if got := strings.Join(r.verbs(), ","); got != "vaults,get" {
		t.Fatalf("verbs %s", got)
	}
	get := r.cli.Calls[1].Argv
	if get[len(get)-1] != "S-1/I-1" || !gdContains(get, "--output=json") {
		t.Fatalf("argv %v", get)
	}
	if len(tr.requests) != 1 {
		t.Fatalf("%d requests", len(tr.requests))
	}
	req := tr.requests[0]
	if req.method != "GET" || req.url != gdApiURL || len(req.headers) != 1 || req.headers["Authorization"] != gdBearer {
		t.Fatalf("request %+v", req)
	}
}

// Python: Journey.test_G2_wrong_value_gets_401.
func TestG2WrongValueGets401(t *testing.T) {
	r, _ := gdJourneyRig(t)
	tr := &gdMockTransport{expected: "Bearer some-other-value"}
	gdWantResult(t, gdRunConsumer(gdJsonHandler(r.core, "read.login"), gdLoginArgs("work", "I-1"), tr), 401, "ok", "none")
	if len(tr.requests) != 1 {
		t.Fatalf("%d requests", len(tr.requests))
	}
}

// Python: Journey.test_G2_refused_or_failed_reads_never_reach_the_transport. The official fake CLI qualifies "no such item in the
// share" by an error class (field_missing); the community contract has no error classes, so the failed `items get` of an item of
// another share or of an unknown item is upstream_unavailable.
func TestG2RefusedOrFailedReadsNeverReachTheTransport(t *testing.T) {
	for _, tc := range []struct {
		name, vault, item, outcome, code string
	}{
		{"unconfigured vault", "ghost", "I-1", "denied", "scope_denied"},
		{"item of another share", "work", "I-4", "unavailable", "upstream_unavailable"},
		{"unknown item", "work", "nope", "unavailable", "upstream_unavailable"},
		{"invalid item id", "work", "", "denied", "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := gdJourneyRig(t)
			tr := &gdMockTransport{expected: gdBearer}
			gdWantResult(t, gdRunConsumer(gdJsonHandler(r.core, "read.login"), gdLoginArgs(tc.vault, tc.item), tr), -1, tc.outcome, tc.code)
			if len(tr.requests) != 0 {
				t.Fatal("the transport was reached")
			}
		})
	}
}

// Python: Journey.test_G2_session_and_port_failures_never_reach_the_transport. The session states locked, expired and unknown
// are knobs of the official fake CLI (its error classes); the community contract has none, so only the port failures remain.
func TestG2SessionAndPortFailuresNeverReachTheTransport(t *testing.T) {
	for name, f := range map[string]contract.ProcessOutcome{
		"timeout with a value": gdFault(contract.Timeout, nil, sentinelPassword+"\n", ""),
		"oversize":             gdFault(contract.Limit, nil, "", ""),
		"junk":                 gdFault(contract.Exited, gdIntp(0), "junk", ""),
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := gdJourneyRig(t)
			tr := &gdMockTransport{expected: gdBearer}
			r.cli.Faults["get"] = f
			res := gdRunConsumer(gdJsonHandler(r.core, "read.login"), gdLoginArgs("work", "I-1"), tr)
			if res.APIStatus != nil || len(tr.requests) != 0 {
				t.Fatalf("the transport was reached: %+v", res)
			}
		})
	}
}

// Python: Journey.test_G2_read_permission_removed_between_calls_is_honored_by_the_consumer.
func TestG2ReadPermissionRemovedBetweenCallsIsHonoredByTheConsumer(t *testing.T) {
	r, _ := gdJourneyRig(t)
	tr := &gdMockTransport{expected: gdBearer}
	handler := gdJsonHandler(r.core, "read.login")
	if res := gdRunConsumer(handler, gdLoginArgs("work", "I-1"), tr); res.APIStatus == nil || *res.APIStatus != 200 {
		t.Fatalf("%+v", res)
	}
	r.writeConfig(twoVaults(false, true, []string{"login.username"}, nil))
	if res := gdRunConsumer(handler, gdLoginArgs("work", "I-1"), tr); res.APIStatus != nil {
		t.Fatalf("%+v", res)
	}
	if len(tr.requests) != 1 {
		t.Fatalf("%d requests", len(tr.requests))
	}
}

// Python: Journey.test_G2_default_core_is_fail_closed_for_the_consumer.
func TestG2DefaultCoreIsFailClosedForTheConsumer(t *testing.T) {
	r, _ := gdJourneyRig(t)
	c := live.BuildCore(live.Settings{ConfigPath: r.cfgPath}, live.Binding{})
	tr := &gdMockTransport{expected: gdBearer}
	gdWantResult(t, gdRunConsumer(gdJsonHandler(c, "read.login"), gdLoginArgs("work", "I-1"), tr), -1, "unavailable", "capability_disabled")
	if len(tr.requests) != 0 || len(r.cli.Calls) != 0 {
		t.Fatal("the transport or a process was reached")
	}
}

// Python: Journey.test_G2_consumer_result_never_contains_the_value.
func TestG2ConsumerResultNeverContainsTheValue(t *testing.T) {
	r, _ := gdJourneyRig(t)
	res := gdRunConsumer(gdJsonHandler(r.core, "read.login"), gdLoginArgs("work", "I-1"), &gdMockTransport{expected: gdBearer})
	data, _ := json.Marshal(res)
	var keys map[string]any
	_ = json.Unmarshal(data, &keys)
	if len(keys) != 3 || len(gdContaining(string(data))) != 0 {
		t.Fatalf("%s", data)
	}
}

// Python: Journey.test_G2_consumer_tolerates_a_handler_that_returns_garbage.
func TestG2ConsumerToleratesAHandlerThatReturnsGarbage(t *testing.T) {
	tr := &gdMockTransport{expected: gdBearer}
	garbage := []string{"not json", "", "[]x", "[]", "null", "5", "1.5", `"x"`, "true", "false", `[{"outcome": "ok", "value": "v"}]`}
	for _, raw := range garbage {
		handler := func(map[string]any) string { return raw }
		for name, args := range map[string]map[string]any{"login": gdLoginArgs("work", "I-1"), "note": {"vault": "work", "item_id": "I-1"}} {
			if res := gdRunConsumer(handler, args, tr); res.APIStatus != nil || res.Outcome != nil || res.Code != nil {
				t.Errorf("%s %q: %+v", name, raw, res)
			}
		}
	}
	if len(tr.requests) != 0 {
		t.Fatal("the transport was reached")
	}
}

// ---- F1 -------------------------------------------------------------------------------------------------------------

// gdSentinelRig is the Python Sentinels case: work reads the password, home reads the email; every unselected field of the
// items holds a sentinel. I-5 (home) has the title sentinel for a title.
func gdSentinelRig(t *testing.T) (*rig, *gdMockTransport) {
	t.Helper()
	r := newRig(t)
	loaded := func(share, id, title string) fakecli.Doc {
		return fakecli.SeedLogin(share, id, map[string]any{"name": title, "username": gdSUsername, "email": sEmail, "password": sentinelPassword,
			"note": sentinelNote, "totp": "otpauth://totp/x?secret=" + gdSTotp,
			"fields":      []any{map[string]any{"name": "custom", "value": gdSCustom, "type": "hidden"}},
			"attachments": []any{map[string]any{"id": "att-1", "name": gdSAttach}}})
	}
	r.cli.AddItem(loaded("S-1", "I-1", "Alpha"))
	r.cli.AddItem(loaded("S-2", "I-4", "Alpha"))
	r.cli.AddItem(loaded("S-2", "I-5", gdSTitle))
	r.writeConfig(twoVaults(false, true, []string{"login.password"}, []string{"login.email"}))
	r.rebuild()
	return r, &gdMockTransport{expected: gdBearer}
}

// drive is a broad adversarial sweep through the handlers (every row's flavour); it returns every raw answer.
func (r *rig) gdDrive(t *testing.T, tr *gdMockTransport) []string {
	t.Helper()
	status := gdJsonHandler(r.core, "status")
	discover := gdJsonHandler(r.core, "discover")
	read := gdJsonHandler(r.core, "read.login")
	disc := func(over map[string]any) map[string]any {
		return merged(map[string]any{"mode": "enumerate", "vaults": []any{"work"}, "projection": "id_type", "limit": 5}, over)
	}
	var results []string
	for _, c := range []struct {
		h    func(map[string]any) string
		args map[string]any
	}{
		{status, map[string]any{}},
		{discover, disc(map[string]any{"vaults": []any{"work", "home"}, "limit": 50})},
		{discover, disc(map[string]any{"projection": "id_type_title", "limit": 50})}, // titles off: refused
		{discover, disc(map[string]any{"mode": "title_exact", "vaults": []any{"home"}, "query": gdSTitle, "reason": gdSUsername})},
		{discover, disc(map[string]any{"mode": "item_id_exact", "query": "I-1", "reason": sentinelNote})},
		{discover, disc(map[string]any{"share_id": gdSCustom})},
		{read, gdLoginArgs("work", "I-1")},
		{read, merged(gdLoginArgs("work", "I-1"), map[string]any{"field": "login.username"})}, // not permitted
		{read, merged(gdLoginArgs("work", "I-1"), map[string]any{"reason": gdSTotp})},
		{read, merged(gdLoginArgs("home", "I-4"), map[string]any{"field": "login.email"})},
		{read, gdLoginArgs("work", "I-4")},
		{read, merged(gdLoginArgs("work", "I-1"), map[string]any{"field": "note.body"})},
	} {
		results = append(results, c.h(c.args))
	}
	panicOnce := false
	r.cli.OnCall = func(string) {
		if panicOnce {
			panicOnce = false
			panic(gdSStderr)
		}
	}
	for _, f := range []struct {
		name  string
		fault *contract.ProcessOutcome
	}{
		{"junk", gdPtr(gdFault(contract.Exited, gdIntp(0), "junk "+gdSStderr, ""))},
		{"exit 1", gdPtr(gdFault(contract.Exited, gdIntp(1), "", gdSStderr))},
		{"raises", nil},
		{"timeout", gdPtr(gdFault(contract.Timeout, nil, "", gdSStderr))},
	} {
		for _, step := range []struct {
			verb string
			h    func(map[string]any) string
			args map[string]any
		}{{"get", read, gdLoginArgs("work", "I-1")}, {"list", discover, disc(nil)}} {
			if f.fault != nil {
				r.cli.Faults[step.verb] = *f.fault
			} else {
				panicOnce = true
			}
			results = append(results, step.h(step.args))
			delete(r.cli.Faults, step.verb)
			panicOnce = false
		}
	}
	r.cli.OnCall = nil
	gdRunConsumer(read, gdLoginArgs("work", "I-1"), tr)
	return results
}

func gdPtr[T any](v T) *T { return &v }

func gdArgvText(r *rig) string {
	var all []string
	for _, c := range r.cli.Calls {
		all = append(all, strings.Join(c.Argv, " "))
	}
	return strings.Join(all, " ")
}

// Python: Sentinels.test_F1_no_unselected_sentinel_in_any_result_log_argv_or_transport. The log half has no Go counterpart (the
// core logs nothing; the server's audit line is covered in internal/mcp).
func TestF1NoUnselectedSentinelInAnyResultLogArgvOrTransport(t *testing.T) {
	r, tr := gdSentinelRig(t)
	results := r.gdDrive(t, tr)
	selectedAllowed := []string{sentinelPassword, sEmail} // values legitimately selected in the sweep above
	if leaked := gdContaining(strings.Join(results, " "), selectedAllowed...); len(leaked) != 0 {
		t.Fatalf("leaked %v", leaked)
	}
	if leaked := gdContaining(gdArgvText(r)); len(leaked) != 0 {
		t.Fatalf("argv leaked %v", leaked)
	}
	// the selected values appear only where authorized
	for _, raw := range results {
		var receipt map[string]any
		if json.Unmarshal([]byte(raw), &receipt) != nil {
			t.Fatalf("not a receipt: %s", raw)
		}
		value, has := receipt["value"]
		if !has {
			continue
		}
		if receipt["outcome"] != "ok" || (value != sentinelPassword && value != sEmail) {
			t.Fatalf("a value in %v", receipt)
		}
		delete(receipt, "value")
		rest, _ := json.Marshal(receipt)
		if leaked := gdContaining(string(rest)); len(leaked) != 0 {
			t.Fatalf("the rest of a read leaked %v", leaked)
		}
	}
	// transport: only the Authorization header carries the value
	if len(tr.requests) != 1 {
		t.Fatalf("%d requests", len(tr.requests))
	}
	req := tr.requests[0]
	if len(req.headers) != 1 || req.headers["Authorization"] != gdBearer || len(gdContaining(req.method+req.url)) != 0 {
		t.Fatalf("request %+v", req)
	}
}

// Python: Sentinels.test_F1_stderr_sentinel_in_every_upstream_failure_stays_out_of_everything.
func TestF1StderrSentinelInEveryUpstreamFailureStaysOutOfEverything(t *testing.T) {
	r, tr := gdSentinelRig(t)
	text := strings.Join(r.gdDrive(t, tr), " ")
	if strings.Contains(text, gdSStderr) || strings.Contains(text, "FAKE_UNKNOWN_FAILURE") {
		t.Fatal("the stderr sentinel is in a receipt")
	}
}

// Python: Sentinels.test_F1_title_sentinel_only_where_titles_are_configured_and_requested.
func TestF1TitleSentinelOnlyWhereTitlesAreConfiguredAndRequested(t *testing.T) {
	r, _ := gdSentinelRig(t)
	discover := gdJsonHandler(r.core, "discover")
	args := func(projection string, vaults ...any) map[string]any {
		return map[string]any{"mode": "enumerate", "vaults": vaults, "projection": projection, "limit": 50}
	}
	if out := discover(args("id_type_title", "home")); !strings.Contains(out, gdSTitle) { // titles on for home and requested
		t.Fatalf("no title: %s", out)
	}
	for _, c := range []map[string]any{args("id_type", "home"), args("id_type", "work"), args("id_type_title", "work")} {
		if out := discover(c); strings.Contains(out, gdSTitle) {
			t.Fatalf("a title in %s", out)
		}
	}
}

// Python: Sentinels.test_F1_whole_item_output_is_never_requested. The community CLI reads one item with `items get` (the
// selected item's JSON); a login read is never the CLI's field mode.
func TestF1WholeItemOutputIsNeverRequested(t *testing.T) {
	r, tr := gdSentinelRig(t)
	results := r.gdDrive(t, tr)
	for _, c := range r.cli.Calls {
		if fakecli.Verb(c.Argv) != "get" {
			continue
		}
		if !gdContains(c.Argv, "--output=json") {
			t.Errorf("argv %v", c.Argv)
		}
		for _, a := range c.Argv {
			if strings.HasPrefix(a, "--field") {
				t.Errorf("argv %v", c.Argv)
			}
		}
	}
	if leaked := gdContaining(strings.Join(results, " "), sentinelPassword, sEmail); len(leaked) != 0 {
		t.Fatalf("leaked %v", leaked)
	}
}

// Python: Sentinels.test_F1_exceptions_and_refusals_carry_no_secret_bearing_chains.
func TestF1ExceptionsAndRefusalsCarryNoSecretBearingChains(t *testing.T) {
	r := newRig(t)
	boom := newScripted()
	boom.Panic = true
	r.opts.Port = boom
	r.rebuild()
	for _, receipt := range []core.Receipt{r.callUntitled("read.login", gdLoginArgs("work", "I-1")), r.discover(nil)} {
		shown, _ := json.Marshal(receipt)
		if len(gdContaining(string(shown))) != 0 || strings.Contains(string(shown), "misbehaving") || strings.Contains(string(shown), "goroutine") {
			t.Fatalf("%s", shown)
		}
	}
}

// Python: Sentinels.test_F1_sentinel_set_is_what_the_fake_actually_holds: guard against a vacuous sweep.
func TestF1SentinelSetIsWhatTheFakeActuallyHolds(t *testing.T) {
	r, _ := gdSentinelRig(t)
	argv, err := community.BuildGetArgv(exe, "S-1", "I-1")
	if err != nil {
		t.Fatal(err)
	}
	out := r.cli.Run(contract.ProcessSpec{Argv: argv, SessionDirectory: "/syn/d1", StdoutLimit: 1 << 20, StderrLimit: 1 << 16})
	whole := string(out.Stdout)
	for _, s := range []string{gdSUsername, sEmail, sentinelPassword, sentinelNote, gdSTotp, gdSCustom, gdSAttach} {
		if !strings.Contains(whole, s) {
			t.Errorf("%q is not in the fake's item", s)
		}
	}
	if len(gdAllSentinels) != 9 {
		t.Fatalf("%d sentinels", len(gdAllSentinels))
	}
}
