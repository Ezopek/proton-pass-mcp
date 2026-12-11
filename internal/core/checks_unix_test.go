//go:build linux || darwin

// Translations of tests/test_core_checks.py (B3, J1 and the operation-independent parts of the check order) and of
// tests/test_build_core.py. The Python core logs one record per call; the Go core has none (the server's audit line
// replaces it, see internal/mcp), so the logging tests are not translated.

package core_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
)

func gdSet(words ...string) map[string]bool {
	m := map[string]bool{}
	for _, w := range words {
		m[w] = true
	}
	return m
}

var (
	gdVocabOutcomes = gdSet("ok", "denied", "unavailable", "not_found", "found", "ambiguous", "incomplete", "failed", "uncertain_write", "unknown")
	gdVocabCodes    = gdSet("none", "unknown_operation", "invalid_request", "invalid_reason", "scope_denied",
		"capability_disabled", "permission_denied", "session_unavailable", "upstream_unavailable",
		"schema_mismatch", "field_missing", "resource_limit", "coverage_unknown", "upstream_rejected", "commit_unknown",
		"browser_required", "no_matching_login", "no_fields", "origin_changed", "snapshot_changed", "otp_expiring",
		"title_mismatch", "title_not_unique", "form_not_submittable", "mailbox_not_unique", "no_totp", "spawn_failed", "timeout",
		"session_directory_refused", "executable_refused", "executable_hash_mismatch")
	gdVocabNext = gdSet("none", "correct_request", "contact_operator", "inspect_capability", "narrow_scope", "fix_permissions", "reinstall_backend")
)

var gdObservedAtShape = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)

var gdReceiptKeys = []string{"schema", "operation", "outcome", "code", "next_action", "observed_at"}

func gdKeysOf(r core.Receipt) []string {
	var keys []string
	for k := range r {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func gdSortedWith(base []string, more ...string) []string {
	out := append(append([]string{}, base...), more...)
	sort.Strings(out)
	return out
}

func gdEqualStrings(a, b []string) bool { return strings.Join(a, "\x00") == strings.Join(b, "\x00") }

func gdAssertShape(t *testing.T, r core.Receipt, operation string) {
	t.Helper()
	if r["schema"] != "v1" || r["operation"] != operation || !gdObservedAtShape.MatchString(r["observed_at"].(string)) {
		t.Fatalf("receipt shape: %v", r)
	}
}

// Python: Vocabulary.test_contracts_vocabulary_equals_the_independent_design_sets is not translated (the Go port has no
// OUTCOMES/CODES/NEXT_ACTIONS constants to compare); the receipt side of it is the next test.

// Python: Vocabulary.test_every_triple_the_core_and_the_harness_can_emit_is_in_the_vocabulary. The triples are the Triple
// values of the package's own source (parsed, so a new one is checked without editing this test).
func TestEveryTripleTheCoreAndTheHarnessCanEmitIsInTheVocabulary(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "core.go", nil, 0)
	if err != nil {
		t.Fatalf("the core source is not next to the test: %v", err)
	}
	found := 0
	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if id, ok := lit.Type.(*ast.Ident); !ok || id.Name != "Triple" {
			return true
		}
		var parts []string
		for _, e := range lit.Elts {
			if b, ok := e.(*ast.BasicLit); ok {
				parts = append(parts, strings.Trim(b.Value, `"`))
			}
		}
		if len(parts) != 3 {
			t.Errorf("a triple of %d parts at %v", len(parts), fset.Position(lit.Pos()))
			return true
		}
		found++
		if !gdVocabOutcomes[parts[0]] || !gdVocabCodes[parts[1]] || !gdVocabNext[parts[2]] {
			t.Errorf("triple %v is outside the vocabulary", parts)
		}
		return true
	})
	if found < 10 {
		t.Fatalf("only %d triples found", found)
	}
}

// Python: UnknownOperation.test_B3_unknown_operations_are_denied_without_dispatch_or_echo. The Python names that are not
// strings (None, 5, a list, bytes) cannot be expressed in Go (Call takes a string).
func TestB3UnknownOperationsAreDeniedWithoutDispatchOrEcho(t *testing.T) {
	r := newRig(t)
	forbidden := &forbiddenPort{t: t}
	r.opts.Port = forbidden
	r.rebuild()
	names := []string{"nope", "", "STATUS", "status ", "read_login", "protonpass_status", "exists", "read.notes", "READ.NOTE",
		"read.note ", "read_note", "protonpass_read_note", "create.logins", "CREATE.LOGIN", "update.login ", "create.alias",
		"delete.login", "export", "discover\n", "../etc/passwd", "UNKNOWN-OP-SENTINEL"}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			receipt := r.core.Call(name, map[string]any{"vaults": []any{"work"}, "reason": "SENTINEL-REASON"})
			wantTriple(t, receipt, core.UnknownOperation)
			gdAssertShape(t, receipt, "unknown")
			shown, _ := json.Marshal(receipt)
			if strings.Contains(string(shown), "SENTINEL") {
				t.Fatalf("an echo: %s", shown)
			}
		})
	}
	if forbidden.calls != 0 {
		t.Fatal("the port was used")
	}
}

// Python: UnknownOperation.test_B3_unknown_operation_is_independent_of_configuration_state.
func TestB3UnknownOperationIsIndependentOfConfigurationState(t *testing.T) {
	c := core.New(core.Options{})
	wantTriple(t, c.Call("nope", map[string]any{}), core.UnknownOperation) // no snapshot is needed to refuse it
}

// Python: StatusShape.test_status_takes_no_arguments_not_even_reason. The Python argument values that are not mappings
// (None, a list, a string, 0 ...) cannot be passed to the Go core (Call takes a map); a nil map is "no arguments".
func TestStatusTakesNoArgumentsNotEvenReason(t *testing.T) {
	r := newRig(t)
	r.opts.Port = &forbiddenPort{t: t}
	c := r.rebuild()
	wantTriple(t, c.Call("status", map[string]any{}), core.OK)
	for _, args := range []map[string]any{{"reason": "why"}, {"x": 1}, {"vault": "work"}} {
		receipt := c.Call("status", args)
		wantTriple(t, receipt, core.InvalidRequest)
		if _, has := receipt["scope"]; has {
			t.Fatalf("a scope in a refusal: %v", receipt)
		}
	}
}

// Python: StatusShape.test_shape_failure_precedes_snapshot_so_it_needs_no_valid_config.
func TestShapeFailurePrecedesSnapshotSoItNeedsNoValidConfig(t *testing.T) {
	c := core.New(core.Options{})
	wantTriple(t, c.Call("status", map[string]any{"x": 1}), core.InvalidRequest)
	wantTriple(t, c.Call("status", map[string]any{}), core.Disabled)
}

type gdEvil struct{}

func (gdEvil) String() string { panic("String must not be called") }
func (gdEvil) Error() string  { panic("Error must not be called") }

// Python: StatusShape.test_core_call_never_raises_on_hostile_input. The Go hostile values: a 5000-deep map, a value whose
// methods panic, unsupported types, NaN, invalid UTF-8.
func TestCoreCallNeverRaisesOnHostileInput(t *testing.T) {
	r := newRig(t)
	deep := map[string]any{}
	cur := deep
	for i := 0; i < 5000; i++ {
		next := map[string]any{}
		cur["a"] = next
		cur = next
	}
	hostile := map[string]map[string]any{
		"deep":           deep,
		"evil in list":   {"vaults": []any{gdEvil{}}},
		"evil scalar":    {"vault": gdEvil{}},
		"nan":            {"a": math.NaN()},
		"inf":            {"limit": math.Inf(1)},
		"lone surrogate": {"vault": "\xed\xa0\x80"},
		"invalid utf8":   {"vault": "\xff\xfe"},
		"channel":        {"vault": make(chan int)},
		"func":           {"vault": func() {}},
		"nil list":       {"vaults": []any(nil)},
		"typed nil":      {"vault": (*int)(nil)},
	}
	for _, op := range []string{"status", "discover", "read.login", "nope"} {
		for name, args := range hostile {
			t.Run(op+"/"+name, func(t *testing.T) {
				receipt := r.core.Call(op, args)
				if !gdVocabOutcomes[receipt["outcome"].(string)] {
					t.Fatalf("outcome outside the vocabulary: %v", receipt["outcome"])
				}
			})
		}
	}
}

// Python: StatusShape.test_vocabulary_is_the_closed_fixed_set.
func TestVocabularyIsTheClosedFixedSet(t *testing.T) {
	r := newRig(t)
	type call struct {
		op   string
		args map[string]any
	}
	for _, c := range []call{{"status", map[string]any{}}, {"status", map[string]any{"a": 1}}, {"nope", map[string]any{}},
		{"discover", map[string]any{}}, {"read.login", map[string]any{}}} {
		receipt := r.core.Call(c.op, c.args)
		if !gdVocabOutcomes[receipt["outcome"].(string)] || !gdVocabCodes[receipt["code"].(string)] || !gdVocabNext[receipt["next_action"].(string)] {
			t.Errorf("%s: %v", c.op, receipt)
		}
	}
}

// Python: StatusShape.test_receipt_envelope_keys_and_timestamp_format.
func TestReceiptEnvelopeKeysAndTimestampFormat(t *testing.T) {
	r := newRig(t)
	receipt := r.core.Call("status", map[string]any{})
	if got := gdKeysOf(receipt); !gdEqualStrings(got, gdSortedWith(gdReceiptKeys, "scope")) {
		t.Fatalf("keys %v", got)
	}
	gdAssertShape(t, receipt, "status")
	refusal := r.core.Call("status", map[string]any{"x": 1})
	if got := gdKeysOf(refusal); !gdEqualStrings(got, gdSortedWith(gdReceiptKeys)) {
		t.Fatalf("refusal keys %v", got)
	}
}

// Python: Logging.test_J1_internal_failure_still_emits_exactly_one_record_and_no_exception_text. Only the receipt half is
// translated (the Go core logs nothing): a contract that makes the core panic gives the fixed disabled receipt and no text.
func TestJ1InternalFailureAnswersTheFixedReceiptAndNoExceptionText(t *testing.T) {
	r := newRig(t)
	r.opts.Contracts = []*contract.Contract{nil} // a nil contract panics when the core reads it
	c := r.rebuild()
	receipt := c.Call("status", map[string]any{})
	wantTriple(t, receipt, core.Disabled)
	gdAssertShape(t, receipt, "status")
	shown, _ := json.Marshal(receipt)
	if strings.Contains(string(shown), "nil pointer") || strings.Contains(string(shown), "runtime") {
		t.Fatalf("exception text: %s", shown)
	}
}

// ---- tests/test_build_core.py -------------------------------------------------------------------------------------

func gdDefaultCore(path string) *core.Core {
	return live.BuildCore(live.Settings{ConfigPath: path}, live.Binding{})
}

// Python: DefaultCore.test_G1_status_ok_with_everything_disabled_and_discover_read_fail_closed.
func TestG1StatusOkWithEverythingDisabledAndDiscoverReadFailClosed(t *testing.T) {
	r := newRig(t)
	r.writeConfig(configDoc(map[string]any{
		"work": vaultEntry("V-1", "S-1", true, true, []string{"login.password", "login.email", "note.body"}, nil),
	}, "/syn/d1", "user"))
	c := gdDefaultCore(r.cfgPath)
	receipt := c.Call("status", map[string]any{})
	wantTriple(t, receipt, core.OK)
	if receipt["operation"] != "status" {
		t.Fatalf("%v", receipt)
	}
	off := map[string]any{"enabled": false, "reason_required": false}
	want := map[string]any{"work": map[string]any{
		"titles": true,
		"operations": map[string]any{"alias.list": off, "alias.contact_list": off, "alias.mailboxes": off, "discover": off,
			"read.login": off, "read.note": off},
		"read": map[string]any{"login.email": map[string]any{"enabled": false}, "login.password": map[string]any{"enabled": false},
			"note.body": map[string]any{"enabled": false}},
	}}
	gotJSON, _ := json.Marshal(receipt["scope"])
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("scope %s", gotJSON)
	}
	untitled := core.CallOptions{Untitled: true}
	for name, got := range map[string]core.Receipt{
		"discover":   c.Call("discover", map[string]any{"mode": "enumerate", "vaults": []any{"work"}, "projection": "id_type", "limit": 5}),
		"read.login": c.CallWith("read.login", map[string]any{"vault": "work", "item_id": "I-1", "field": "login.password"}, untitled),
		"read.note":  c.CallWith("read.note", map[string]any{"vault": "work", "item_id": "I-2"}, untitled),
	} {
		wantTriple(t, got, core.Disabled)
		if _, has := got["value"]; has {
			t.Errorf("%s: a value", name)
		}
	}
	if len(r.cli.Calls) != 0 {
		t.Fatal("a process ran")
	}
}

// Python: DefaultCore.test_G1_unusable_locators_fail_closed_even_for_status. The Python locators None and 7 are not strings.
func TestG1UnusableLocatorsFailClosedEvenForStatus(t *testing.T) {
	r := newRig(t)
	for name, locator := range map[string]string{"empty": "", "relative": "relative/config.json", "unnormalized": r.cfgPath + "/../config.json"} {
		t.Run(name, func(t *testing.T) {
			receipt := gdDefaultCore(locator).Call("status", map[string]any{})
			wantTriple(t, receipt, core.Disabled)
			if _, has := receipt["scope"]; has {
				t.Fatalf("a scope: %v", receipt)
			}
		})
	}
}
