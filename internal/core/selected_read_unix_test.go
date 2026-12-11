//go:build linux || darwin

// Translation of tests/test_selected_read.py: the process-local selected read. The Go port has no consumer entry point of its
// own (Python's read_selected); it is the untitled core call it wraps, so the tests run that call (rdRig.selected) and assert the
// receipt where Python asserted SelectedReadError's outcome and code. What belongs to the Python entry point alone (the exception
// class, build_core, the module's attributes) is not translated.

package core_test

import (
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
)

func newSrRig(t *testing.T) *rdRig {
	t.Helper()
	x := newRdRig(t)
	x.writeConfig(rdConfig("/syn/d1", "user", rdStrings("login.password", "login.username", "note.body"), rdStrings("login.email")))
	return x
}

// selected is read_selected: the one core call for the field (read.note for the note body), without an item_title.
func (x *rdRig) selected(vault string, itemID any, field string) core.Receipt {
	x.t.Helper()
	operation, args := "read.login", map[string]any{"vault": vault, "item_id": itemID, "field": field}
	if field == "note.body" {
		operation, args = "read.note", map[string]any{"vault": vault, "item_id": itemID}
	}
	return x.readOn(x.core, operation, args)
}

// selectedValue is read_selected returning: an ok receipt with a string value.
func (x *rdRig) selectedValue(t *testing.T, vault string, itemID any, field string) string {
	t.Helper()
	receipt := x.selected(vault, itemID, field)
	value, isString := receipt["value"].(string)
	if receipt["outcome"] != "ok" || !isString {
		t.Fatalf("no value: %v", receipt)
	}
	return value
}

// selectedRefused is read_selected raising before any runner call: the fixed outcome and code, and nothing dispatched.
func (x *rdRig) selectedRefused(t *testing.T, vault string, itemID any, field string) core.Receipt {
	t.Helper()
	receipt := x.selected(vault, itemID, field)
	if _, has := receipt["value"]; has || receipt["outcome"] == "ok" {
		t.Fatalf("not refused: %v", receipt)
	}
	if x.calls() != 0 || x.port.count() != 0 {
		t.Fatalf("something reached the runner: %v", x.cli.Verbs())
	}
	return receipt
}

func rdOutcomeCode(r core.Receipt) [2]string {
	return [2]string{r["outcome"].(string), r["code"].(string)}
}

// ---- Returns ------------------------------------------------------------------------------------------------------------

func TestEachFieldReturnsExactlyItsValue(t *testing.T) {
	x := newSrRig(t)
	x.cli.AddItem(fakecli.SeedNote("S-1", "I-6", map[string]any{"note": "  note body \n"}))
	for _, c := range []struct{ vault, item, field, expected string }{
		{"work", "I-1", "login.password", sentinelPassword},
		{"work", "I-1", "login.username", rdUsername},
		{"home", "I-4", "login.email", rdEmail},
		{"work", "I-6", "note.body", "  note body \n"},
	} {
		t.Logf("field %s", c.field)
		if got := x.selectedValue(t, c.vault, c.item, c.field); got != c.expected {
			t.Fatalf("value %q, want %q", got, c.expected)
		}
	}
}

func TestTheValueKeepsLeadingAndTrailingWhitespace(t *testing.T) {
	x := newSrRig(t)
	for _, value := range []string{" lead", "trail ", "  both  ", "ends\n", "\nstarts", "\r\n", "tab\t", "é "} {
		t.Logf("value %q", value)
		x.setPassword(value)
		if got := x.selectedValue(t, "work", "I-1", "login.password"); got != value {
			t.Fatalf("value %q, want %q", got, value)
		}
	}
}

func TestTheNoteBodyIsReturnedWhole(t *testing.T) {
	x := newSrRig(t)
	for _, note := range []string{" lead\n", "trail \r\n", "a\n\nb\n", "zażółć \U0001f511 "} {
		t.Logf("note %q", note)
		x.cli.Items[fakecli.Ref{"S-1", "I-2"}]["note"] = note
		if got := x.selectedValue(t, "work", "I-2", "note.body"); got != note {
			t.Fatalf("note %q, want %q", got, note)
		}
	}
}

func TestTheSameArgvAsTheToolPath(t *testing.T) {
	x := newSrRig(t)
	x.selectedValue(t, "work", "I-1", "login.password")
	got := x.getArgvs()
	if len(got) != 1 || strings.Join(got[0], "\x00") != strings.Join(rdGetArgv("S-1", "I-1"), "\x00") {
		t.Fatalf("argv %v", got)
	}
	rdVerbs(t, x.rig, "vaults", "get")
}

// ---- Refusals -----------------------------------------------------------------------------------------------------------

func TestVaultDenialRefusesBeforeAnyRunnerCall(t *testing.T) {
	x := newSrRig(t)
	for _, vault := range []string{"ghost", "WORK", "V-1", ""} {
		t.Logf("vault %q", vault)
		if got := rdOutcomeCode(x.selectedRefused(t, vault, "I-1", "login.password")); got != [2]string{"denied", "scope_denied"} {
			t.Fatalf("%v", got)
		}
	}
}

func TestFieldDenialRefusesBeforeAnyRunnerCall(t *testing.T) {
	x := newSrRig(t)
	for _, c := range []struct{ vault, item, field, code string }{
		{"work", "I-1", "login.email", "scope_denied"}, // known selector, not enabled here
		{"home", "I-1", "login.password", "scope_denied"},
		{"home", "I-5", "note.body", "scope_denied"},
		{"work", "I-1", "login.totp", "scope_denied"}, // a readable selector, not enabled here
		{"work", "I-1", "login.totp ", "invalid_request"},
		{"work", "I-1", "", "invalid_request"},
	} {
		t.Logf("%v", c)
		if got := x.selectedRefused(t, c.vault, c.item, c.field)["code"]; got != c.code {
			t.Fatalf("code %v, want %s", got, c.code)
		}
	}
}

func TestThePermissionIsReadFromTheCurrentFileOnEachCall(t *testing.T) {
	x := newSrRig(t)
	if x.selectedValue(t, "work", "I-1", "login.password") != sentinelPassword {
		t.Fatal("first read")
	}
	x.reset()
	x.writeConfig(rdConfig("/syn/d1", "user", rdStrings("login.username"), nil))
	if got := x.selectedRefused(t, "work", "I-1", "login.password")["code"]; got != "scope_denied" {
		t.Fatalf("code %v", got)
	}
	x.writeConfig(rdConfig("/syn/d1", "user", rdStrings("login.password"), nil))
	if x.selectedValue(t, "work", "I-1", "login.password") != sentinelPassword {
		t.Fatal("last read")
	}
}

func TestAnItemOfAnotherVaultOrUnknownIDIsRefused(t *testing.T) {
	x := newSrRig(t)
	for _, c := range [][3]string{{"home", "I-1", "login.email"}, {"work", "I-4", "login.password"}, {"work", "NOPE", "login.password"}} {
		t.Logf("%v", c)
		receipt := x.selected(c[0], c[1], c[2])
		if outcome := receipt["outcome"]; outcome != "unavailable" && outcome != "denied" {
			t.Fatalf("receipt %v", receipt)
		}
		if _, has := receipt["value"]; has {
			t.Fatalf("a value: %v", receipt)
		}
	}
}

func TestTheWrongTypeIsRefused(t *testing.T) {
	x := newSrRig(t)
	for _, c := range [][2]string{{"I-2", "login.password"}, {"I-1", "note.body"}} { // a note read as a login, a login read as a note
		t.Logf("%v", c)
		x.setPassword(sentinelPassword)
		receipt := x.selected("work", c[0], c[1])
		if receipt["code"] != "field_missing" {
			t.Fatalf("receipt %v", receipt)
		}
		if _, has := receipt["value"]; has {
			t.Fatalf("a value: %v", receipt)
		}
	}
}

func TestBadIDsAreInvalidRequests(t *testing.T) {
	x := newSrRig(t)
	for _, id := range []any{"", "a\nb", strings.Repeat("x", 513), 5, nil} {
		t.Logf("item id %.20v", id)
		if got := x.selectedRefused(t, "work", id, "login.password")["code"]; got != "invalid_request" {
			t.Fatalf("code %v", got)
		}
	}
}

// ---- NoLeaks ------------------------------------------------------------------------------------------------------------

// Python also asserted the core's own log record and its keys; the Go core has no logger (the audit line is internal/audit's),
// so what stays is the receipt, argv and stdin.
func TestAReturnedValueIsInNoLogAndNoArgv(t *testing.T) {
	x := newSrRig(t)
	receipt := x.selected("work", "I-1", "login.password")
	rdValue(t, receipt, sentinelPassword)
	rdNotContains(t, rdShown(receipt), sentinelPassword)
	for _, c := range x.cli.Calls {
		rdNotContains(t, strings.Join(c.Argv, " ")+string(c.Stdin), sentinelPassword)
	}
}

// Python asserted the text and fields of SelectedReadError; the receipt is what a Go consumer sees: a refusal has only the six
// fixed keys, and nothing of the item, the vault name, the id or the CLI.
func TestExceptionTextCarriesOnlyTheFixedOutcomeAndCode(t *testing.T) {
	x := newSrRig(t)
	x.cli.Items[fakecli.Ref{"S-1", "I-2"}]["note"] = "NOTE-SECRET-SENTINEL"
	x.setPassword(sentinelPassword)
	for _, c := range []struct{ vault, item, field string }{
		{"ghost", "I-1", "login.password"}, {"work", "I-2", "login.password"}, {"work", "NOPE", "login.password"},
		{"work", "I-1", "login.email"}, {"work", "I-1", "note.body"},
	} {
		t.Logf("%v", c)
		receipt := x.selected(c.vault, c.item, c.field)
		rdKeySet(t, receipt, "schema", "operation", "outcome", "code", "next_action", "observed_at")
		rdNotContains(t, rdShown(receipt), sentinelPassword, "NOTE-SECRET-SENTINEL", rdUsername, "ghost", "NOPE")
	}
	for _, c := range x.cli.Calls {
		text := strings.Join(c.Argv, " ") + string(c.Stdin)
		rdNotContains(t, text, sentinelPassword, "NOTE-SECRET-SENTINEL")
	}
}

// ---- Bootstrap ----------------------------------------------------------------------------------------------------------

// Python's build_core with no usable setting; Go's counterpart is a core with no host identity and no port (the settings of the
// binary are the cmd tests'). The warning record and the module's attributes are Python's own.
func TestWithoutABackendEveryReadFailsClosedAndNothingIsLogged(t *testing.T) {
	x := newSrRig(t)
	for name, c := range map[string]*core.Core{
		"a missing file":      core.New(core.Options{ConfigLocator: "/syn/none.json"}),
		"no locator":          core.New(core.Options{}),
		"a valid file":        x.build(func(o *core.Options) { o.Host, o.Port = nil, nil }),
		"a file, no contract": x.build(func(o *core.Options) { o.Contracts = nil }),
	} {
		t.Logf("case %s", name)
		receipt := x.readOn(c, "read.login", rdReadArgs(nil))
		rdDenied(t, receipt, core.Disabled)
	}
	if x.calls() != 0 {
		t.Fatalf("a process ran: %v", x.cli.Verbs())
	}
}
