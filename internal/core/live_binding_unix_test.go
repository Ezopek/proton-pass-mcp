//go:build linux || darwin

// Translations of the parts of tests/test_live.py that are about the core's binding and the community contract. The rest of
// that file pins the official reference backend (not ported: its contract, pin, runner factory, `official-2.6.0` setting and
// the coverage-unknown semantics of its empty covered_states) and is "not translated" in docs/port-parity.md.
//
// The Python suite wraps the official adapter; here the same journeys run through live.BuildCore over the community adapter and
// the fake CLI, which is the production path.

package core_test

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
)

// gdLiveRig is a core built by live.BuildCore over the rig's fake CLI. runnerBuilds records every (executable, directory, pin).
type gdLiveRig struct {
	*rig
	runnerBuilds [][3]string
	warnings     []string
	refuse       []error // the next constructions fail with these
}

func gdNewLiveRig(t *testing.T) *gdLiveRig {
	t.Helper()
	l := &gdLiveRig{rig: newRig(t)}
	l.writeConfig(configDoc(map[string]any{
		"work": vaultEntry("V-1", "S-1", true, true, []string{"login.password", "login.username", "note.body"}, nil),
		"home": vaultEntry("V-2", "S-2", true, true, nil, nil),
	}, "/syn/d1", "user"))
	return l
}

func (l *gdLiveRig) binding() live.Binding {
	return live.Binding{
		NewRunner: func(executable, directory, pin string) (contract.ProcessRunner, error) {
			l.runnerBuilds = append(l.runnerBuilds, [3]string{executable, directory, pin})
			if len(l.refuse) > 0 {
				err := l.refuse[0]
				l.refuse = l.refuse[1:]
				return nil, err
			}
			return l.cli, nil
		},
		NewAdapter: func(r contract.ProcessRunner) live.Adapter { return community.New(r) },
		Warn:       func(text string) { l.warnings = append(l.warnings, text) },
	}
}

func (l *gdLiveRig) build(setting string) *core.Core {
	return live.BuildCore(live.Settings{ConfigPath: l.cfgPath, LiveBackend: setting}, l.binding())
}

func gdDiscoverArgs(over map[string]any) map[string]any {
	return merged(map[string]any{"mode": "enumerate", "vaults": []any{"work"}, "projection": "id_type", "limit": 100}, over)
}

func gdUntitled() core.CallOptions { return core.CallOptions{Untitled: true} }

func gdFault(termination string, exit *int, stdout, stderr string) contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: termination, ExitCode: exit, Stdout: []byte(stdout), Stderr: []byte(stderr), Contained: true, StdinWritten: true}
}

func gdIntp(i int) *int { return &i }

// ---- DefaultDisabled --------------------------------------------------------------------------------------------------

// Python: DefaultDisabled.test_absent_empty_unknown_and_non_string_settings_keep_the_fail_closed_core_without_importing_the_live_module.
// The non-string settings cannot be expressed (Settings.LiveBackend is a string); "without importing the module" becomes: the
// runner and adapter factories are never called.
func TestAbsentEmptyUnknownAndNonStringSettingsKeepTheFailClosedCoreWithoutImportingTheLiveModule(t *testing.T) {
	for _, value := range []string{"", "official-2.6", "OFFICIAL-2.6.0", " official-2.6.0", "official-2.6.0 ", "official-2.6.0\n", "live", "1",
		"official-2.6.0", live.CommunityBackend + " ", strings.ToUpper(live.CommunityBackend)} {
		t.Run(strings.TrimSpace(value), func(t *testing.T) {
			l := gdNewLiveRig(t)
			b := l.binding()
			b.NewRunner = func(string, string, string) (contract.ProcessRunner, error) {
				t.Error("a runner was asked for")
				return nil, nil
			}
			b.NewAdapter = func(contract.ProcessRunner) live.Adapter { t.Error("an adapter was asked for"); return nil }
			c := live.BuildCore(live.Settings{ConfigPath: l.cfgPath, LiveBackend: value}, b)
			status := c.Call("status", map[string]any{})
			wantTriple(t, status, core.OK)
			wantTriple(t, c.Call("discover", gdDiscoverArgs(nil)), core.Disabled)
			wantTriple(t, c.CallWith("read.login", map[string]any{"vault": "work", "item_id": "I-1", "field": "login.password"}, gdUntitled()), core.Disabled)
			wantTriple(t, c.CallWith("read.note", map[string]any{"vault": "work", "item_id": "I-2"}, gdUntitled()), core.Disabled)
			if len(l.cli.Calls) != 0 {
				t.Fatal("a process ran")
			}
			for key, v := range status["scope"].(map[string]any) {
				for op, entry := range v.(map[string]any)["operations"].(map[string]any) {
					if entry.(map[string]any)["enabled"] == true {
						t.Errorf("%s/%s is enabled", key, op)
					}
				}
			}
		})
	}
}

// Python: DefaultDisabled.test_non_string_and_absent_and_empty_settings_log_nothing. Only the absent and empty settings can be
// expressed: no warning goes out.
func TestNonStringAndAbsentAndEmptySettingsLogNothing(t *testing.T) {
	l := gdNewLiveRig(t)
	l.build("")
	l.build("")
	if len(l.warnings) != 0 {
		t.Fatalf("warnings %v", l.warnings)
	}
}

// ---- EnabledWiring ----------------------------------------------------------------------------------------------------

// Python: EnabledWiring.test_a_runner_construction_refusal_is_upstream_unavailable_not_cached_and_retried_on_the_next_call.
func TestARunnerConstructionRefusalIsUpstreamUnavailableNotCachedAndRetriedOnTheNextCall(t *testing.T) {
	l := gdNewLiveRig(t)
	l.refuse = []error{gdErrString("session directory refused")}
	c := l.build(live.CommunityBackend)
	first := c.Call("discover", gdDiscoverArgs(nil))
	wantTriple(t, first, core.UpstreamUnavailable)
	if shown, _ := json.Marshal(first); strings.Contains(string(shown), "refused") {
		t.Fatalf("the refusal text is shown: %s", shown)
	}
	if len(l.cli.Calls) != 0 {
		t.Fatal("nothing runs for the refused call")
	}
	second := c.Call("discover", gdDiscoverArgs(nil))
	wantTriple(t, second, core.Found) // the community listing is complete for active items
	if len(l.runnerBuilds) != 2 {     // the failure was not cached
		t.Fatalf("builds %v", l.runnerBuilds)
	}
	if got := l.cli.Verbs(); strings.Join(got, ",") != "vaults,list" {
		t.Fatalf("verbs %v", got)
	}
}

type gdErrString string

func (e gdErrString) Error() string { return string(e) }

// Python: EnabledWiring.test_a_failed_cli_operation_is_never_retried.
func TestAFailedCliOperationIsNeverRetried(t *testing.T) {
	l := gdNewLiveRig(t)
	c := l.build(live.CommunityBackend)
	l.cli.Faults["vaults"] = gdFault(contract.Exited, gdIntp(1), "", "")
	wantTriple(t, c.Call("discover", gdDiscoverArgs(nil)), core.UpstreamUnavailable)
	if len(l.cli.Calls) != 1 { // one process for the failed call, no second attempt
		t.Fatalf("%d processes", len(l.cli.Calls))
	}
}

// ---- DiscoveryMatrix --------------------------------------------------------------------------------------------------

type gdPortFault struct {
	name   string
	verb   string
	result contract.ProcessOutcome
}

// gdListFaults are the process-level failures of Python's DiscoveryMatrix and ExactQueryOutcomes.
func gdListFaults() []gdPortFault {
	return []gdPortFault{
		{"non-zero exit", "list", gdFault(contract.Exited, gdIntp(1), "", "")},
		{"timeout", "list", gdFault(contract.Timeout, nil, "", "")},
		{"malformed output", "list", gdFault(contract.Exited, gdIntp(0), "not json", "")},
		{"oversize output", "list", gdFault(contract.Limit, nil, "", "")},
		{"spawn failure", "list", gdFault(contract.SpawnFailed, nil, "", "")},
	}
}

const gdStderrSentinel = "SYNTHETIC-STDERR-SENTINEL-77aa"

// Python: DiscoveryMatrix.test_every_port_level_failure_ends_as_the_fixed_upstream_receipt_without_text.
// On the official backend (uncontained runner) every failure is upstream_unavailable. Through the community adapter the runner
// is contained, so, exactly as the Python core's judge does for a contained process, a timeout or an oversize output is the
// resource_limit refusal that names its limit, and a body the adapter cannot read (malformed output, a row of an unknown state,
// a row of another share) is schema_mismatch (test_search_trash.py asserts the latter for the community backend).
func TestEveryPortLevelFailureEndsAsTheFixedUpstreamReceiptWithoutText(t *testing.T) {
	row := func(item, share string, state any) string {
		return `{"items":[{"id":"` + share + `/` + item + `","share_id":"` + share + `","item_id":"` + item + `","revision":1,"state":` + gdStateText(state) + `,"type":"login","name":"T"}],"count":1,"total":1}`
	}
	cases := append(gdListFaults(),
		gdPortFault{"unknown state token", "list", gdFault(contract.Exited, gdIntp(0), row("I-000", "S-1", 9), "")},
		gdPortFault{"foreign share row", "list", gdFault(contract.Exited, gdIntp(0), row("I-X", "S-9", 1), "")})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := gdNewLiveRig(t)
			c := l.build(live.CommunityBackend)
			withStderr := tc.result
			withStderr.Stderr = []byte(gdStderrSentinel)
			l.cli.Faults[tc.verb] = withStderr
			receipt := c.Call("discover", gdDiscoverArgs(nil))
			got := triple(receipt)
			if got != core.UpstreamUnavailable && got != core.SchemaMismatch && got != core.ResourceIncomplete {
				t.Fatalf("%v", receipt)
			}
			if m := receipt["matches"].([]map[string]any); len(m) != 0 {
				t.Fatalf("matches %v", m)
			}
			if shown, _ := json.Marshal(receipt); strings.Contains(string(shown), gdStderrSentinel) {
				t.Fatal("stderr text in the receipt")
			}
		})
	}
}

func gdStateText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// ---- ReadMatrix -------------------------------------------------------------------------------------------------------

// Python: ReadMatrix.test_login_password_returns_only_the_selected_value.
func TestLoginPasswordReturnsOnlyTheSelectedValue(t *testing.T) {
	l := gdNewLiveRig(t)
	c := l.build(live.CommunityBackend)
	receipt := c.CallWith("read.login", map[string]any{"vault": "work", "item_id": "I-1", "field": "login.password"}, gdUntitled())
	wantTriple(t, receipt, core.OK)
	if receipt["value"] != sentinelPassword {
		t.Fatalf("%v", receipt)
	}
	rest := map[string]any{}
	for k, v := range receipt {
		if k != "value" {
			rest[k] = v
		}
	}
	shown, _ := json.Marshal(rest)
	for _, other := range []string{"user@example.invalid", "mail@example.invalid", "login note", "otpauth://", "custom-colliding-password", "att-1", "old-password"} {
		if strings.Contains(string(shown), other) {
			t.Errorf("%q in the receipt", other)
		}
	}
	last := l.cli.Calls[len(l.cli.Calls)-1].Argv
	if last[len(last)-3] != "--output=json" && !gdContains(last, "--output=json") { // the selected item's JSON, never --field
		t.Errorf("argv %v", last)
	}
	for _, a := range last {
		if strings.HasPrefix(a, "--field") {
			t.Errorf("argv has %s", a)
		}
	}
}

func gdContains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// gdNarrowed is the community contract with the selectors given (the official contract binds only the password).
func gdNarrowed(selectors map[string]string) *contract.Contract {
	k := live.CommunityContract()
	k.SelectorMap = selectors
	return k
}

// Python: ReadMatrix.test_other_login_selectors_are_capability_disabled_or_scope_denied_and_start_nothing.
// The community contract binds username, email and totp, so the gate is shown with a contract that maps only the password.
func TestOtherLoginSelectorsAreCapabilityDisabledOrScopeDeniedAndStartNothing(t *testing.T) {
	r := gdNewLiveRig(t).rig
	r.opts.Contracts = []*contract.Contract{gdNarrowed(map[string]string{"login.password": "password"})}
	r.rebuild()
	username := r.callUntitled("read.login", map[string]any{"vault": "work", "item_id": "I-1", "field": "login.username"})
	email := r.callUntitled("read.login", map[string]any{"vault": "work", "item_id": "I-1", "field": "login.email"})
	wantTriple(t, username, core.Disabled) // listed in read, not in the contract's map
	wantTriple(t, email, core.ScopeDenied) // not listed in read
	if len(r.cli.Calls) != 0 {
		t.Fatal("a process ran")
	}
}

// Python: ReadMatrix.test_note_read_returns_only_the_builtin_note.
func TestNoteReadReturnsOnlyTheBuiltinNote(t *testing.T) {
	l := gdNewLiveRig(t)
	c := l.build(live.CommunityBackend)
	receipt := c.CallWith("read.note", map[string]any{"vault": "work", "item_id": "I-2"}, gdUntitled())
	wantTriple(t, receipt, core.OK)
	if receipt["value"] != sentinelNote {
		t.Fatalf("%v", receipt)
	}
	delete(receipt, "value")
	shown, _ := json.Marshal(receipt)
	for _, other := range []string{sentinelPassword, "otpauth://", "custom note field"} {
		if strings.Contains(string(shown), other) {
			t.Errorf("%q in the receipt", other)
		}
	}
}

// Python: ReadMatrix.test_a_foreign_item_a_wrong_type_item_and_read_failures_give_no_value. The community adapter answers a
// wrong-type item and an unknown item with field_missing, a foreign-share item with schema_mismatch and, because its runner
// is contained, a timeout with resource_limit; the official adapter answers all of them upstream_unavailable.
func TestAForeignItemAWrongTypeItemAndReadFailuresGiveNoValue(t *testing.T) {
	foreign := map[string]any{"share_id": "S-9", "item_id": "I-2", "type": "note", "revision": 1, "state": 1, "name": "x", "note": sentinelNote}
	foreignJSON, _ := json.Marshal(foreign)
	type tc struct {
		name  string
		op    string
		args  map[string]any
		fault *contract.ProcessOutcome
		want  []core.Triple
	}
	noteArgs := map[string]any{"vault": "work", "item_id": "I-2"}
	gdLoginArgs := func(id string) map[string]any {
		return map[string]any{"vault": "work", "item_id": id, "field": "login.password"}
	}
	exit1, timeout, foreignOutcome := gdFault(contract.Exited, gdIntp(1), "", ""), gdFault(contract.Timeout, nil, "", ""), gdFault(contract.Exited, gdIntp(0), string(foreignJSON), "")
	cases := []tc{
		{"foreign item json", "read.note", noteArgs, &foreignOutcome, []core.Triple{core.UpstreamUnavailable, core.SchemaMismatch}},
		{"login item on the note path", "read.note", map[string]any{"vault": "work", "item_id": "I-1"}, nil, []core.Triple{core.UpstreamUnavailable, core.FieldMissing}},
		{"non-zero exit", "read.login", gdLoginArgs("I-1"), &exit1, []core.Triple{core.UpstreamUnavailable}},
		{"timeout", "read.login", gdLoginArgs("I-1"), &timeout, []core.Triple{core.UpstreamUnavailable, core.ResourceUnavailable}},
		{"unknown item", "read.login", gdLoginArgs("I-NOPE"), nil, []core.Triple{core.UpstreamUnavailable, core.FieldMissing}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := gdNewLiveRig(t)
			core := l.build(live.CommunityBackend)
			if c.fault != nil {
				l.cli.Faults["get"] = *c.fault
			}
			receipt := core.CallWith(c.op, c.args, gdUntitled())
			ok := false
			for _, w := range c.want {
				ok = ok || triple(receipt) == w
			}
			if !ok {
				t.Fatalf("%v, want one of %v", receipt, c.want)
			}
			if _, has := receipt["value"]; has {
				t.Fatal("a value")
			}
		})
	}
}

// Python: ReadMatrix.test_a_wrong_binary_or_platform_or_session_type_never_starts_a_process.
func TestAWrongBinaryOrPlatformOrSessionTypeNeverStartsAProcess(t *testing.T) {
	l := gdNewLiveRig(t)
	l.refuse = []error{gdErrString("hash mismatch")}
	refused := l.build(live.CommunityBackend)
	wantTriple(t, refused.Call("discover", gdDiscoverArgs(nil)), core.UpstreamUnavailable)

	wrongPlatform := core.New(core.Options{Host: &live.CommunityHost, ConfigLocator: l.cfgPath, Port: l.port,
		Contracts: []*contract.Contract{live.CommunityContract()}, PlatformPin: &[2]string{"plan9", "vax"}})
	wantTriple(t, wrongPlatform.Call("discover", gdDiscoverArgs(nil)), core.Disabled)

	l.writeConfig(configDoc(map[string]any{"work": vaultEntry("V-1", "S-1", true, true, []string{"login.password"}, nil)}, "/syn/d1", "agent"))
	wrongType := l.build(live.CommunityBackend)
	wantTriple(t, wrongType.Call("discover", gdDiscoverArgs(nil)), core.Disabled)
	if len(l.cli.Calls) != 0 {
		t.Fatal("a process ran")
	}
}

// ---- RegressionProtection ---------------------------------------------------------------------------------------------

// Python: RegressionProtection.test_login_email_in_the_read_list_is_capability_disabled_and_starts_no_process.
func TestLoginEmailInTheReadListIsCapabilityDisabledAndStartsNoProcess(t *testing.T) {
	l := gdNewLiveRig(t)
	r := l.rig
	r.writeConfig(configDoc(map[string]any{"work": vaultEntry("V-1", "S-1", true, true, []string{"login.password", "login.email"}, nil)}, "/syn/d1", "user"))
	r.opts.Contracts = []*contract.Contract{gdNarrowed(map[string]string{"login.password": "password"})}
	r.rebuild()
	email := r.callUntitled("read.login", map[string]any{"vault": "work", "item_id": "I-1", "field": "login.email"})
	wantTriple(t, email, core.Disabled) // listed in read, but not in the contract's selector map
	if _, has := email["value"]; has || len(r.cli.Calls) != 0 {
		t.Fatalf("a value or a process: %v", email)
	}
	read := r.core.Call("status", map[string]any{})["scope"].(map[string]any)["work"].(map[string]any)["read"].(map[string]any)
	if read["login.email"].(map[string]any)["enabled"] != false || read["login.password"].(map[string]any)["enabled"] != true {
		t.Fatalf("%v", read)
	}
	password := r.callUntitled("read.login", map[string]any{"vault": "work", "item_id": "I-1", "field": "login.password"})
	wantTriple(t, password, core.OK) // the listed supported field still reads
}

// Python: RegressionProtection.test_changing_the_session_directory_on_the_same_port_builds_a_distinct_runner.
func TestChangingTheSessionDirectoryOnTheSamePortBuildsADistinctRunner(t *testing.T) {
	l := gdNewLiveRig(t)
	c := l.build(live.CommunityBackend)
	c.Call("discover", gdDiscoverArgs(nil))
	c.Call("discover", gdDiscoverArgs(nil))
	pin, err := live.PinFor(runtime.GOOS + "/" + runtime.GOARCH) // the lock's hash for this platform (CommunityPin on linux/amd64)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.runnerBuilds) != 1 || l.runnerBuilds[0] != [3]string{exe, "/syn/d1", pin} { // same key: one runner
		t.Fatalf("builds %v", l.runnerBuilds)
	}
	l.writeConfig(configDoc(map[string]any{
		"work": vaultEntry("V-1", "S-1", true, true, []string{"login.password", "login.username", "note.body"}, nil),
	}, "/syn/d2", "user"))
	wantTriple(t, c.Call("discover", gdDiscoverArgs(nil)), core.Found)
	want := [][3]string{{exe, "/syn/d1", pin}, {exe, "/syn/d2", pin}}
	if len(l.runnerBuilds) != 2 || l.runnerBuilds[0] != want[0] || l.runnerBuilds[1] != want[1] {
		t.Fatalf("builds %v", l.runnerBuilds)
	}
	c.Call("discover", gdDiscoverArgs(nil))
	if len(l.runnerBuilds) != 2 { // the new key is cached too
		t.Fatalf("builds %v", l.runnerBuilds)
	}
	if len(l.cli.Verbs()) != 8 { // four discoveries of two processes each (vaults, list)
		t.Fatalf("%d processes: %v", len(l.cli.Calls), l.cli.Verbs())
	}
}

// ---- ExactQueryOutcomes -----------------------------------------------------------------------------------------------

// Python: ExactQueryOutcomes.test_a_true_upstream_failure_during_an_exact_query_is_never_reported_as_absence.
func TestATrueUpstreamFailureDuringAnExactQueryIsNeverReportedAsAbsence(t *testing.T) {
	queries := []map[string]any{{"mode": "item_id_exact", "query": "I-NO-SUCH"}, {"mode": "title_exact", "projection": "id_type_title", "query": "T-NO-SUCH"}}
	for _, args := range queries {
		for _, f := range gdListFaults() {
			t.Run(args["mode"].(string)+"/"+f.name, func(t *testing.T) {
				l := gdNewLiveRig(t)
				c := l.build(live.CommunityBackend)
				l.cli.Faults[f.verb] = f.result
				receipt := c.Call("discover", gdDiscoverArgs(args))
				got := triple(receipt)
				if got != core.UpstreamUnavailable && got != core.SchemaMismatch && got != core.ResourceIncomplete {
					// malformed output is schema_mismatch; a timeout or an oversize output of a contained runner names its limit
					t.Fatalf("%v", receipt)
				}
				if m := receipt["matches"].([]map[string]any); len(m) != 0 {
					t.Fatalf("matches %v", m)
				}
				switch receipt["outcome"] {
				case "found", "not_found", "ambiguous":
					t.Fatalf("a failure reported as %v", receipt["outcome"])
				case "incomplete":
					if receipt["code"] != "resource_limit" || receipt["coverage"].(map[string]any)["complete"] != false {
						t.Fatalf("an incomplete answer that is no named limit: %v", receipt)
					}
				}
			})
		}
	}
}
