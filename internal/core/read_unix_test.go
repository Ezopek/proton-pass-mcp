//go:build linux || darwin

// Translation of tests/test_read.py: the selected login read through the real core, the community adapter and the fake CLI (the
// production path), and through a scripted port where the test is about how the core judges a port result. The official adapter's
// own argv and JSON view are not ported; where the Python test asserted them, the community adapter's equivalent is asserted.

package core_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
)

const rdCollision = "COLLISION-SECRET-4f2a"

var rdReadKeys = []string{"schema", "operation", "outcome", "code", "next_action", "observed_at", "value"}

// rdAwkward reads every value back byte for byte.
func rdAwkward(t *testing.T, x *rdRig, values []string) {
	t.Helper()
	for _, value := range values {
		t.Logf("value %.40q", value)
		x.setPassword(value)
		receipt := x.read(nil)
		rdValue(t, receipt, value)
		rdKeySet(t, receipt, rdReadKeys...)
		rdShape(t, receipt, "read.login")
	}
}

// ---- SelectedValue ------------------------------------------------------------------------------------------------------

func TestA4ValueIsByteExactForAwkwardValues(t *testing.T) {
	x := newRdRig(t)
	rdAwkward(t, x, []string{
		"plain", " leading", "trailing ", "  both  ", "has\rcr", "\r", "trailing-cr\r", "line1\nline2", "ends\n", "\n", "\n\n\n",
		"mixed \r\n crlf \r\n", "zażółć gęślą jaźń", "\U0001f511 key", "é (nfd)", "é (nfc)", "tab\there", "nul\x00inside",
		"'quotes' \"double\" `tick` $dollar \\back", "", "   ", strings.Repeat("x", 1000),
	})
}

func TestA4ExactArgvAndSpecForARead(t *testing.T) {
	x := newRdRig(t)
	x.read(nil)
	if got := x.getArgvs(); len(got) != 1 || strings.Join(got[0], " ") != strings.Join(rdGetArgv("S-1", "I-1"), " ") {
		t.Fatalf("argv %v", got)
	}
	req := x.port.requests()[0]
	if req.SessionDirectory != "/syn/d1" || req.StdoutBudget != 1024*1024 || req.StderrBudget != 64*1024 { // the item budget
		t.Fatalf("request %+v", req)
	}
	if req.Remaining <= 0 || req.Remaining > 60*time.Second {
		t.Fatalf("remaining %v", req.Remaining)
	}
	for _, dir := range x.cli.SessionDirs {
		if dir != "/syn/d1" {
			t.Fatalf("session directories %v", x.cli.SessionDirs)
		}
	}
}

func TestA4EachSelectorUsesOnlyItsOwnTokenAndNeverFallsBack(t *testing.T) {
	x := newRdRig(t)
	for _, c := range []struct{ vault, item, field, share, expected string }{
		{"work", "I-1", "login.password", "S-1", sentinelPassword},
		{"work", "I-1", "login.username", "S-1", rdUsername},
		{"home", "I-4", "login.email", "S-2", rdEmail},
	} {
		t.Logf("field %s", c.field)
		x.reset()
		receipt := x.read(map[string]any{"vault": c.vault, "item_id": c.item, "field": c.field})
		rdValue(t, receipt, c.expected)
		if x.port.count() != 1 || x.gets() != 1 {
			t.Fatalf("dispatches %d, gets %d", x.port.count(), x.gets())
		}
		for _, argv := range x.getArgvs() { // the selector picks a key of the JSON, never a CLI token
			if argv[len(argv)-1] != c.share+"/"+c.item || len(argv) != 7 {
				t.Fatalf("argv %v", argv)
			}
			for _, a := range argv {
				if strings.HasPrefix(a, "--field") {
					t.Fatalf("a field token in %v", argv)
				}
			}
		}
	}
}

func TestA4ItemIDStartingWithADashIsASingleTokenOption(t *testing.T) {
	x := newRdRig(t)
	x.cli.AddItem(fakecli.SeedLogin("S-1", "-rf", map[string]any{"password": "dash-item-pw"}))
	x.cli.AddItem(fakecli.SeedLogin("S-1", "--field=email", map[string]any{"password": "inject-pw"}))
	for _, c := range [][2]string{{"-rf", "dash-item-pw"}, {"--field=email", "inject-pw"}} {
		t.Logf("item %s", c[0])
		x.reset()
		rdValue(t, x.read(map[string]any{"item_id": c[0]}), c[1])
		got := x.getArgvs()
		if len(got) != 1 || strings.Join(got[0], "\x00") != strings.Join(rdGetArgv("S-1", c[0]), "\x00") {
			t.Fatalf("argv %v", got)
		}
	}
}

// The community adapter takes an id of the CLI's alphabet only (URL-safe base64, 1 to 128 characters); anything else never
// reaches a process. The Python test read the official adapter's wider "legal" ids.
func TestA4UnusualButLegalItemIDs(t *testing.T) {
	x := newRdRig(t)
	for _, id := range []string{strings.Repeat("a", 128), "-", "_", "=", "Zm9v==", "x-Y_z=="} {
		t.Logf("id %.20s", id)
		x.cli.AddItem(fakecli.SeedLogin("S-1", id, map[string]any{"password": "ok-" + id[:1]}))
		rdValue(t, x.read(map[string]any{"item_id": id}), "ok-"+id[:1])
	}
	x.reset()
	for _, id := range []string{"with space", "uniçode", strings.Repeat("a", 512), strings.Repeat("a", 129), "=/+base64==", "../x", "$(x)"} {
		t.Logf("id %.20s", id)
		receipt := x.read(map[string]any{"item_id": id})
		rdDenied(t, receipt, core.UpstreamUnavailable)
		if x.calls() != 0 {
			t.Fatalf("a process for an id outside the CLI's alphabet: %v", x.cli.Verbs())
		}
	}
}

func rdLimitCases(t *testing.T, x *rdRig) {
	t.Helper()
	x.setPassword(strings.Repeat("p", 64*1024-1)) // plus the LF: exactly 64 KiB
	if got := x.read(nil)["value"].(string); len(got) != 64*1024-1 {
		t.Fatalf("length %d", len(got))
	}
	x.setPassword(strings.Repeat("p", 64*1024))
	rdDenied(t, x.read(nil), core.ResourceUnavailable)
	x.setPassword(strings.Repeat("é", 32*1024)) // 64 KiB of UTF-8 plus LF: one byte too many; bytes, not characters
	rdDenied(t, x.read(nil), core.ResourceUnavailable)
	x.setPassword(strings.Repeat("é", 32*1024-1) + "x") // exactly 64 KiB with the LF
	if got := x.read(nil)["value"].(string); !strings.HasSuffix(got, "x") {
		t.Fatal("the value at the limit was not delivered")
	}
}

func TestA4ValueAtTheSelectedValueLimitIsDeliveredOneByteMoreIsNot(t *testing.T) {
	x := newRdRig(t)
	x.setPassword(strings.Repeat("p", 64*1024-1))
	if got := x.read(nil)["value"].(string); len(got) != 64*1024-1 {
		t.Fatalf("length %d", len(got))
	}
	x.setPassword(strings.Repeat("p", 64*1024))
	rdDenied(t, x.read(nil), core.ResourceUnavailable)
}

func TestA4ValueAppearsOnlyInTheValueField(t *testing.T) {
	x := newRdRig(t)
	receipt := x.read(nil)
	rdValue(t, receipt, sentinelPassword)
	rdNotContains(t, rdShown(receipt), sentinelPassword)
	for _, c := range x.cli.Calls { // the recorded argv and stdin: Go's counterpart of the Python log records and specs
		rdNotContains(t, strings.Join(c.Argv, " ")+string(c.Stdin), sentinelPassword)
	}
}

func TestA4MultibyteValueLimitIsInBytes(t *testing.T) {
	x := newRdRig(t)
	x.setPassword(strings.Repeat("é", 32*1024)) // 64 KiB of UTF-8 plus LF: one byte too many
	rdDenied(t, x.read(nil), core.ResourceUnavailable)
	x.setPassword(strings.Repeat("é", 32*1024-1) + "x") // exactly 64 KiB with the LF
	if got := x.read(nil)["value"].(string); got[len(got)-1] != 'x' {
		t.Fatal("not delivered")
	}
}

// ---- ScopeAndShape ------------------------------------------------------------------------------------------------------

// refused is a read that must be refused with want, and must dispatch nothing.
func (x *rdRig) refused(t *testing.T, want core.Triple, over map[string]any) core.Receipt {
	t.Helper()
	receipt := x.read(over)
	rdDenied(t, receipt, want)
	if x.calls() != 0 || x.port.count() != 0 {
		t.Fatalf("%v dispatched: %v", over, x.cli.Verbs())
	}
	return receipt
}

func TestB1UnconfiguredVaultAndFieldNotInRead(t *testing.T) {
	x := newRdRig(t)
	receipt := x.refused(t, core.ScopeDenied, map[string]any{"vault": "ghost-vault-sentinel"})
	rdNotContains(t, rdShown(receipt), "ghost")
	x.refused(t, core.ScopeDenied, map[string]any{"vault": "WORK"})
	x.refused(t, core.ScopeDenied, map[string]any{"vault": "V-1"})
	x.refused(t, core.ScopeDenied, map[string]any{"vault": ""})
	x.refused(t, core.ScopeDenied, map[string]any{"vault": "home", "field": "login.password"}) // configured field of another vault
	x.refused(t, core.ScopeDenied, map[string]any{"vault": "work", "field": "login.email"})    // known selector, not enabled for this vault
}

func TestB1SearchPermissionIsNotReadPermissionAndViceVersa(t *testing.T) {
	x := newRdRig(t)
	x.writeConfig(rdConfig("/syn/d1", "user", nil, nil)) // work searchable, nothing readable
	x.refused(t, core.ScopeDenied, nil)
	x.writeConfig(configDoc(map[string]any{
		"work": vaultEntry("V-1", "S-1", false, false, rdStrings("login.password"), nil),
		"home": vaultEntry("V-2", "S-2", true, true, nil, nil),
	}, "/syn/d1", "user"))
	wantTriple(t, x.read(nil), core.OK) // a read-only vault is readable without search
}

func TestB1ScopeIsReadFromTheCurrentFile(t *testing.T) {
	x := newRdRig(t)
	wantTriple(t, x.read(nil), core.OK)
	x.reset() // `refused` asserts zero dispatches from here on
	x.writeConfig(rdConfig("/syn/d1", "user", rdStrings("login.username"), nil))
	x.refused(t, core.ScopeDenied, map[string]any{"field": "login.password"})
	x.writeConfig(rdConfig("/syn/d1", "user", rdStrings("login.password"), nil))
	wantTriple(t, x.read(nil), core.OK)
}

func TestB2UnknownAndUpstreamArgumentsForReads(t *testing.T) {
	x := newRdRig(t)
	for _, extra := range []map[string]any{{"share_id": "S-1"}, {"vault_id": "V-1"}, {"title": "Alpha"}, {"uri": "https://x.invalid"},
		{"show_secrets": true}, {"mode": "enumerate"}, {"fields": []any{"login.password"}}, {"unknown": 1}} {
		t.Logf("extra %v", extra)
		x.refused(t, core.InvalidRequest, extra)
	}
}

func TestB2NotesAndUnknownSelectorsAreInvalidBeforeScope(t *testing.T) {
	x := newRdRig(t)
	for _, field := range []string{"note.body", "note.text", "login.totp ", "login.url", "login", "password", "LOGIN.PASSWORD",
		"login.password ", "", "custom.x", "login.password\n"} {
		t.Logf("field %q", field)
		x.refused(t, core.InvalidRequest, map[string]any{"field": field})
	}
}

func TestB2WrongJSONTypesAndNull(t *testing.T) {
	x := newRdRig(t)
	for _, key := range []string{"vault", "item_id", "field"} {
		for _, value := range []any{1, 1.5, true, false, nil, []any{"x"}, map[string]any{"a": 1}, []byte("x")} {
			t.Logf("%s = %#v", key, value)
			x.refused(t, core.InvalidRequest, map[string]any{key: value})
		}
	}
}

func TestB2MissingRequiredKeysForReads(t *testing.T) {
	x := newRdRig(t)
	for _, key := range []string{"vault", "item_id", "field"} {
		t.Logf("missing %s", key)
		x.refused(t, core.InvalidRequest, map[string]any{key: rdDel})
	}
}

func TestB2ItemIDBoundsAndForbiddenCharacters(t *testing.T) {
	x := newRdRig(t)
	x.refused(t, core.InvalidRequest, map[string]any{"item_id": ""})
	x.refused(t, core.InvalidRequest, map[string]any{"item_id": strings.Repeat("x", 513)})
	x.refused(t, core.InvalidRequest, map[string]any{"item_id": strings.Repeat("é", 257)})
	x.refused(t, core.InvalidRequest, map[string]any{"item_id": "bad\xed\xa0\x80"}) // a lone surrogate, as UTF-8 bytes: not strict UTF-8
	for _, ch := range []string{"\x00", "\n", "\r", "\t", "\x7f", "\u0085", "\u200b", "\u202e", "\ufeff", "\u2028", "\u2029"} {
		t.Logf("char %q", ch)
		x.refused(t, core.InvalidRequest, map[string]any{"item_id": "I" + ch + "1"})
	}
}

// A Go call takes a map, so "not a dict" is a nil or an empty map; the other Python kinds (a list, a string, a number, a tuple)
// cannot be passed.
func TestB2ArgumentsThatAreNotADictAndOversize(t *testing.T) {
	x := newRdRig(t)
	for _, args := range []map[string]any{nil, {}} {
		wantTriple(t, x.finish("read.login", args, x.core.Call("read.login", args)), core.InvalidRequest)
	}
	big := map[string]any{"vault": strings.Repeat("x", 20000), "item_id": "I-1", "field": "login.password"}
	wantTriple(t, x.finish("read.login", big, x.core.Call("read.login", big)), core.InvalidRequest) // the titled call, as the Python test made it
	x.refused(t, core.InvalidRequest, map[string]any{"vault": strings.Repeat("x", 20000)})          // the untitled one: only the size is wrong
	if x.calls() != 0 {
		t.Fatalf("calls %v", x.cli.Verbs())
	}
}

func TestB4ReasonIsValidatedThenDiscardedForReads(t *testing.T) {
	x := newRdRig(t)
	for _, reason := range []string{"", strings.Repeat("x", 257), "line\nbreak", "nul\x00", "\u200b", "\u2028", "c1\u0085"} {
		t.Logf("reason %.12q", reason)
		x.refused(t, core.InvalidReason, map[string]any{"reason": reason})
	}
	x.refused(t, core.InvalidRequest, map[string]any{"reason": 5})
	receipt := x.read(map[string]any{"reason": "REASON-SENTINEL " + rdUsername})
	wantTriple(t, receipt, core.OK)
	if x.port.count() != 1 {
		t.Fatalf("dispatches %d", x.port.count())
	}
	for _, c := range x.cli.Calls {
		rdNotContains(t, strings.Join(c.Argv, " ")+string(c.Stdin), "REASON-SENTINEL")
	}
	rdNotContains(t, rdShown(receipt), "REASON-SENTINEL")
}

func TestB4ReasonDoesNotWidenScope(t *testing.T) {
	x := newRdRig(t)
	x.refused(t, core.ScopeDenied, map[string]any{"field": "login.email", "reason": "operator approved login.email"})
}

func TestDisabledReadWithoutEligibleBackend(t *testing.T) {
	x := newRdRig(t)
	discoverOnly := rdClassedContract()
	discoverOnly.ErrorClasses = nil
	discoverOnly.Operations = map[string]bool{"discover": true}
	noPassword := rdClassedContract()
	noPassword.ErrorClasses = nil
	noPassword.SelectorMap = map[string]string{"login.username": "username"}
	other := rdClassedContract()
	other.ErrorClasses = nil
	other.ID = "other-v0"
	cores := map[string]*core.Core{
		"no host identity": x.build(func(o *core.Options) { o.Host = nil }),
		"no port":          x.build(func(o *core.Options) { o.Port = nil }),
		"discover only":    x.build(func(o *core.Options) { o.Contracts = []*contract.Contract{discoverOnly} }),
		"no password":      x.build(func(o *core.Options) { o.Contracts = []*contract.Contract{noPassword} }),
		"two contracts": x.build(func(o *core.Options) {
			o.Contracts = append(o.Contracts, other)
		}),
	}
	for name, c := range cores {
		t.Logf("case %s", name)
		receipt := x.readOn(c, "read.login", rdReadArgs(nil))
		rdDenied(t, receipt, core.Disabled)
		if _, has := receipt["coverage"]; has {
			t.Fatalf("coverage in %v", receipt)
		}
	}
	if x.calls() != 0 || x.port.count() != 0 {
		t.Fatalf("dispatched %v", x.cli.Verbs())
	}
}

// ---- Unresolved (D2) ----------------------------------------------------------------------------------------------------

// The community CLI has no error classes: an item it cannot find is an unproved failure (upstream_unavailable), where the
// official CLI's own "not found" class gave field_missing.
func TestD2ItemOfAnotherShareIsFieldMissingWithNoFallback(t *testing.T) {
	x := newRdRig(t)
	receipt := x.read(map[string]any{"item_id": "I-4"}) // belongs to the home share, requested through the work key
	rdDenied(t, receipt, core.UpstreamUnavailable)
	got := x.getArgvs()
	if len(got) != 1 || strings.Join(got[0], "\x00") != strings.Join(rdGetArgv("S-1", "I-4"), "\x00") {
		t.Fatalf("argv %v", got)
	}
}

func TestD2UnknownItemMissingFieldAndWrongType(t *testing.T) {
	x := newRdRig(t)
	x.setPassword(nil) // a login whose builtin key is null is a malformed document, no longer the CLI's own "field missing" error
	x.cli.AddItem(fakecli.SeedNote("S-1", "N-1", nil))
	for _, c := range []struct {
		id       string
		expected core.Triple
	}{{"I-1", core.SchemaMismatch}, {"N-1", core.FieldMissing}, {"nope", core.UpstreamUnavailable}, {"Alpha", core.UpstreamUnavailable}} {
		t.Logf("item %s", c.id) // a title is not an id: no title fallback
		x.reset()
		rdDenied(t, x.read(map[string]any{"item_id": c.id}), c.expected)
		if x.port.count() != 1 || x.gets() != 1 {
			t.Fatalf("one dispatch, no retry, no other selector: %d, %v", x.port.count(), x.cli.Verbs())
		}
	}
}

func TestD2MissingFieldDoesNotFallBackToAnotherSelector(t *testing.T) {
	x := newRdRig(t)
	x.setPassword(nil)
	rdDenied(t, x.read(nil), core.SchemaMismatch)
	rdVerbs(t, x.rig, "vaults", "get")
}

// ---- SelectedItemJson ---------------------------------------------------------------------------------------------------

func TestALoginReadIsOneSelectedItemJSONViewAndNeverAFieldView(t *testing.T) {
	x := newRdRig(t)
	receipt := x.read(nil)
	rdValue(t, receipt, sentinelPassword)
	got := x.getArgvs()
	if len(got) != 1 || strings.Join(got[0], "\x00") != strings.Join(rdGetArgv("S-1", "I-1"), "\x00") || len(x.cli.Verbs()) != 2 {
		t.Fatalf("argv %v, verbs %v", got, x.cli.Verbs())
	}
	req := x.port.requests()[0]
	if req.SessionDirectory != "/syn/d1" || req.StdoutBudget != 1024*1024 || req.StderrBudget != 64*1024 {
		t.Fatalf("request %+v", req)
	}
	for _, a := range got[0] {
		if strings.HasPrefix(a, "--field") {
			t.Fatalf("a field view: %v", got[0])
		}
	}
}

// rdPrepend puts custom fields in front of the item's own, as the upstream resolver would see them.
func rdPrepend(doc fakecli.Doc, fields ...map[string]any) {
	list := make([]any, 0, len(fields))
	for _, f := range fields {
		list = append(list, f)
	}
	doc["fields"] = append(list, doc["fields"].([]any)...)
}

func TestEachLoginSelectorReadsOnlyItsOwnBuiltinKeyAndASameNamedCustomFieldNeverShadowsIt(t *testing.T) {
	x := newRdRig(t)
	for _, c := range []struct{ vault, item, field, key, expected string }{
		{"work", "I-1", "login.password", "password", sentinelPassword},
		{"work", "I-1", "login.username", "username", rdUsername},
		{"home", "I-4", "login.email", "email", rdEmail},
	} {
		t.Logf("field %s", c.field)
		share := "S-1"
		if c.vault == "home" {
			share = "S-2"
		}
		var shadows []map[string]any
		for _, name := range []string{c.key, strings.ToUpper(c.key), strings.ToUpper(c.key[:1]) + c.key[1:], "login." + c.key} {
			shadows = append(shadows, map[string]any{"name": name, "value": rdCollision, "type": "text"})
		}
		rdPrepend(x.cli.Items[fakecli.Ref{share, c.item}], shadows...)
		x.reset()
		receipt := x.read(map[string]any{"vault": c.vault, "item_id": c.item, "field": c.field})
		rdValue(t, receipt, c.expected)
		if x.port.count() != 1 {
			t.Fatalf("dispatches %d", x.port.count())
		}
		rdNotContains(t, rdShown(receipt), rdCollision)
	}
}

func TestACustomFieldOfEveryKindNamedPasswordNeverShadowsTheBuiltin(t *testing.T) {
	x := newRdRig(t)
	for _, c := range []struct {
		kind  string
		value any
	}{{"text", rdCollision}, {"hidden", rdCollision}, {"totp", rdCollision}, {"timestamp", 7}} {
		t.Logf("kind %s", c.kind)
		rdPrepend(x.item(), map[string]any{"name": "password", "value": c.value, "type": c.kind})
		rdValue(t, x.read(nil), sentinelPassword)
	}
}

func TestAnEmptyBuiltinPasswordStaysEmptyAndNeverFallsBackToACustomField(t *testing.T) {
	x := newRdRig(t)
	x.setPassword("")
	rdPrepend(x.item(), map[string]any{"name": "password", "value": rdCollision, "type": "text"})
	receipt := x.read(nil)
	rdValue(t, receipt, "")
	rdNotContains(t, rdShown(receipt), rdCollision)
	delete(x.item(), "password") // the CLI omits an empty string altogether
	rdValue(t, x.read(nil), "")
}

func TestValueIsByteExactForAwkwardValues(t *testing.T) {
	x := newRdRig(t)
	rdAwkward(t, x, []string{"plain", " lead", "trail ", "cr\r", "\r\n", "line1\nline2", "ends\n", "\n", "zażółć", "\U0001f511 key", "é (nfd)",
		"nul\x00inside", "'q' \"d\" `t` $d \\b", "", "   ", strings.Repeat("x", 1000), `{"password": "json-looking"}`})
}

func TestATrashedLoginPassesValidationAsBefore(t *testing.T) {
	x := newRdRig(t)
	x.item()["state"] = 2
	rdValue(t, x.read(nil), sentinelPassword)
}

// rdOtherItem is an item of another type than a login that carries a password and a password-named custom field.
func rdOtherItem(id, typ string, extra map[string]any) fakecli.Doc {
	doc := fakecli.Doc{"share_id": "S-1", "item_id": id, "revision": 1, "state": 1, "type": typ, "name": "Other",
		"fields": []any{map[string]any{"name": "password", "value": rdCollision, "type": "text"}}}
	for k, v := range extra {
		doc[k] = v
	}
	return doc
}

func TestAnItemOfAnotherTypeIsFieldMissingEvenIfItExposesAPasswordOrAPasswordNamedCustomField(t *testing.T) {
	x := newRdRig(t)
	for name, c := range map[string]struct {
		typ   string
		extra map[string]any
	}{
		"wifi with a password": {"wifi", map[string]any{"ssid": "net", "password": "WIFI-SECRET-77"}},
		"note":                 {"note", map[string]any{"password": "OTHER-TYPE-SECRET", "note": "n"}},
		"alias":                {"alias", map[string]any{"password": "OTHER-TYPE-SECRET", "alias": "a@alias.example.invalid"}},
		"credit card":          {"credit-card", map[string]any{"number": "OTHER-TYPE-SECRET", "password": "OTHER-TYPE-SECRET"}},
		"identity":             {"identity", map[string]any{"password": "OTHER-TYPE-SECRET", "identity": map[string]any{"password": "OTHER-TYPE-SECRET"}}},
		"ssh key":              {"ssh-key", map[string]any{"private_key": "OTHER-TYPE-SECRET"}},
		"custom item":          {"custom", map[string]any{"password": "OTHER-TYPE-SECRET"}},
	} {
		t.Logf("case %s", name)
		x.cli.AddItem(rdOtherItem("O-1", c.typ, c.extra))
		x.reset()
		receipt := x.read(map[string]any{"item_id": "O-1"})
		rdDenied(t, receipt, core.FieldMissing)
		if x.port.count() != 1 {
			t.Fatalf("dispatches %d", x.port.count())
		}
		rdNotContains(t, rdShown(receipt), rdCollision, "WIFI-SECRET-77", "OTHER-TYPE-SECRET")
	}
}

func TestRealItemsOfOtherTypesThatExposeAPasswordAreFieldMissingNotTheirPassword(t *testing.T) {
	x := newRdRig(t)
	x.cli.AddItem(rdOtherItem("W-1", "wifi", map[string]any{"password": "WIFI-SECRET-77"}))
	x.cli.AddItem(fakecli.SeedNote("S-1", "N-1", map[string]any{"password": "OTHER-TYPE-SECRET"}))
	x.cli.AddItem(fakecli.SeedAlias("S-1", "A-1", "a@alias.example.invalid", "enabled", nil, map[string]any{"password": "OTHER-TYPE-SECRET"}))
	for _, id := range []string{"W-1", "N-1", "A-1"} {
		t.Logf("item %s", id)
		x.reset()
		receipt := x.read(map[string]any{"item_id": id})
		rdDenied(t, receipt, core.FieldMissing)
		if x.port.count() != 1 {
			t.Fatalf("dispatches %d", x.port.count())
		}
		rdNotContains(t, rdShown(receipt), "WIFI-SECRET", "OTHER-TYPE")
	}
}

func TestAReturnedItemWithAnotherIdentityIsAScopeFailureJudgedBeforeTheType(t *testing.T) {
	x := newRdRig(t)
	fresh := func() fakecli.Doc {
		return x.cli.AddItem(fakecli.SeedLogin("S-1", "I-1", map[string]any{"name": "Alpha", "password": sentinelPassword}))
	}
	for _, c := range []struct{ name, key, value string }{
		{"item id", "item_id", "I-9"}, {"share id", "share_id", "S-9"}, {"the other configured share", "share_id", "S-2"},
		{"id case", "item_id", "i-1"}, {"id padded", "item_id", "I-1 "},
	} {
		t.Logf("case %s", c.name)
		fresh()[c.key] = c.value
		x.reset()
		rdDenied(t, x.read(nil), core.ScopeFailure)
		if x.port.count() != 1 {
			t.Fatalf("dispatches %d", x.port.count())
		}
		t.Logf("case %s, foreign and another type", c.name)
		doc := fresh()
		doc[c.key], doc["type"], doc["password"] = c.value, "wifi", "WIFI-SECRET-77"
		x.reset()
		receipt := x.read(nil)
		rdDenied(t, receipt, core.ScopeFailure)
		rdNotContains(t, rdShown(receipt), "WIFI-SECRET-77")
	}
	fresh()
	t.Log("case vault id") // the vault is bound by the listing of vaults that comes first: the item is never asked for
	x.cli.Vaults[0]["vault_id"] = "V-9"
	x.reset()
	rdDenied(t, x.read(nil), core.ScopeFailure)
	rdVerbs(t, x.rig, "vaults")
}

func TestAMissingOrMalformedBuiltinKeyIsASchemaFailureAndNeverAFallback(t *testing.T) {
	x := newRdRig(t)
	cases := []struct {
		name   string
		mutate func(fakecli.Doc)
	}{
		{"key null", func(d fakecli.Doc) { d["password"] = nil }},
		{"key number", func(d fakecli.Doc) { d["password"] = 5 }},
		{"key list", func(d fakecli.Doc) { d["password"] = []any{"x"} }},
		{"key object", func(d fakecli.Doc) { d["password"] = map[string]any{"v": "x"} }},
		{"key bool", func(d fakecli.Doc) { d["password"] = false }},
		{"only a differently cased key", func(d fakecli.Doc) { d["Password"] = d["password"]; delete(d, "password") }},
	}
	for _, c := range cases {
		t.Logf("case %s", c.name)
		doc := x.cli.AddItem(fakecli.SeedLogin("S-1", "I-1", map[string]any{"name": "Alpha", "password": sentinelPassword}))
		c.mutate(doc)
		rdPrepend(doc, map[string]any{"name": "password", "value": rdCollision, "type": "text"})
		x.reset()
		receipt := x.read(nil)
		rdDenied(t, receipt, core.SchemaMismatch)
		if x.port.count() != 1 {
			t.Fatalf("dispatches %d", x.port.count())
		}
		rdNotContains(t, rdShown(receipt), rdCollision)
	}
	// the community CLI omits an empty string: an absent key is an empty value, never the custom field's
	doc := x.cli.AddItem(fakecli.SeedLogin("S-1", "I-1", map[string]any{"name": "Alpha"}))
	delete(doc, "password")
	rdPrepend(doc, map[string]any{"name": "password", "value": rdCollision, "type": "text"})
	receipt := x.read(nil)
	rdValue(t, receipt, "")
}

// rdServe queues one raw stdout for the next `items get`, reads, and checks the refusal and its single dispatch.
func (x *rdRig) served(t *testing.T, want core.Triple, raw []byte, contained bool) core.Receipt {
	t.Helper()
	x.reset()
	x.cli.Faults["get"] = rdOutcome(raw, contained)
	receipt := x.read(nil)
	if x.port.count() != 1 {
		t.Fatalf("exactly one dispatch, no retry, no other path: %d", x.port.count())
	}
	rdDenied(t, receipt, want)
	rdNotContains(t, rdShown(receipt), rdCollision, "WIFI-SECRET-77", "OTHER-TYPE-SECRET")
	return receipt
}

func TestIllFormedDocumentsAreSchemaFailuresWithNoValueAndOneDispatch(t *testing.T) {
	x := newRdRig(t)
	good := x.rawGet("S-1", "I-1")
	swap := func(old, new string) []byte { return bytes.Replace(good, []byte(old), []byte(new), 1) }
	for _, c := range []struct {
		name string
		raw  []byte
	}{
		{"not json", []byte("nope\n")}, {"empty", nil}, {"no trailing LF", good[:len(good)-1]}, {"two LF", append(append([]byte{}, good...), '\n')},
		{"trailing data", append(append([]byte{}, good...), "{}\n"...)}, {"invalid utf-8", swap("Alpha", "\xff\xfe")},
		{"duplicate key", swap(`"state": 1`, `"state": 1, "state": 1`)}, {"NaN", swap(`"urls": [`, `"x": NaN, "urls": [`)},
		{"float", swap(`"attachments": [`, `"attachments": [1.5, `)}, {"array top", []byte("[]\n")}, {"string top", []byte("\"x\"\n")},
	} {
		t.Logf("case %s", c.name)
		if bytes.Equal(c.raw, good) {
			t.Fatal("the damage did not change the document")
		}
		x.served(t, core.SchemaMismatch, c.raw, true)
	}
}

// The community document is flat: its "content variants" are the type word and the closed key set.
func TestUnknownOrIllFormedContentVariantsAreSchemaFailures(t *testing.T) {
	x := newRdRig(t)
	for _, c := range []struct {
		name   string
		mutate func(fakecli.Doc)
		want   core.Triple
	}{
		{"type null", func(d fakecli.Doc) { d["type"] = nil }, core.SchemaMismatch},
		{"type number", func(d fakecli.Doc) { d["type"] = 5 }, core.SchemaMismatch},
		{"type list", func(d fakecli.Doc) { d["type"] = []any{} }, core.SchemaMismatch},
		{"no type", func(d fakecli.Doc) { delete(d, "type") }, core.SchemaMismatch},
		{"unknown key", func(d fakecli.Doc) { d["surprise"] = "x" }, core.SchemaMismatch},
		{"unknown type word", func(d fakecli.Doc) { d["type"] = "passkey" }, core.FieldMissing},
		{"type upper case", func(d fakecli.Doc) { d["type"] = "LOGIN" }, core.FieldMissing},
	} {
		t.Logf("case %s", c.name)
		c.mutate(x.cli.AddItem(fakecli.SeedLogin("S-1", "I-1", map[string]any{"name": "Alpha", "password": sentinelPassword})))
		x.reset()
		rdDenied(t, x.read(nil), c.want)
		if x.port.count() != 1 {
			t.Fatalf("dispatches %d", x.port.count())
		}
	}
}

func TestTextEncodingInsideTheJSON(t *testing.T) {
	x := newRdRig(t)
	good := x.rawGet("S-1", "I-1")
	plain := []byte(`"password": "` + sentinelPassword + `"`)
	pair := []byte(`"password": "😀"`) // a valid surrogate pair escape is one character
	raw := bytes.Replace(good, plain, pair, 1)
	if !bytes.Contains(raw, pair) {
		t.Fatal("the password was not found in the document")
	}
	x.cli.Faults["get"] = rdOutcome(raw, true)
	rdValue(t, x.read(nil), "\U0001f600")
	lone := bytes.Replace(good, plain, []byte(`"password": "\ud800"`), 1) // a lone surrogate is not representable as strict UTF-8
	x.served(t, core.SchemaMismatch, lone, true)
}

func TestTheValueLimitIsUnchanged65535BytesDeliveredAndOneMoreIsNot(t *testing.T) {
	rdLimitCases(t, newRdRig(t))
}

func TestADocumentOverTheItemBudgetIsAResourceLimitWithNoValue(t *testing.T) {
	x := newRdRig(t)
	x.cli.Faults["get"] = rdOutcome(bytes.Repeat([]byte("x"), 1024*1024+1), true)
	rdDenied(t, x.read(nil), core.ResourceUnavailable)
}

func TestUnselectedItemContentNeverLeaves(t *testing.T) {
	// the title, the note, the seed, the custom fields, the attachment and every other login key are in the document
	x := newRdRig(t)
	receipt := x.read(nil)
	rdValue(t, receipt, sentinelPassword)
	unselected := []string{"Alpha", rdUsername, rdEmail, "login note", "JBSWY3DPEHPK3PXP", "custom-colliding-password", "second-colliding",
		"custom note field", "KRSXG5CTMVRXEZLU", "file.txt", "pk-user", "one.example.invalid"}
	rdNotContains(t, rdShown(receipt), unselected...)
	for _, c := range x.cli.Calls {
		rdNotContains(t, strings.Join(c.Argv, " ")+string(c.Stdin), unselected...)
	}
}

func TestFailuresCarryNoPayloadInReceiptsOrLogs(t *testing.T) {
	x := newRdRig(t)
	good := x.rawGet("S-1", "I-1")
	for _, raw := range [][]byte{[]byte("{" + sentinelPassword + "\n"), bytes.Replace(good, []byte(`"item_id": "I-1"`), []byte(`"item_id": "I-9"`), 1)} {
		x.cli.Faults["get"] = rdOutcome(raw, true)
		receipt := x.read(nil)
		if _, has := receipt["value"]; has {
			t.Fatalf("a value: %v", receipt)
		}
		rdNotContains(t, rdShown(receipt), sentinelPassword)
	}
}

func TestProcessFailuresStayAsBeforeAndAreNeverRetriedOnAnotherPath(t *testing.T) {
	x := newRdRig(t)
	for _, c := range []struct {
		name     string
		fault    contract.ProcessOutcome
		expected core.Triple
	}{
		{"exit 1", rdExit(1, "", "", true), core.UpstreamUnavailable},
		{"timeout", rdEnded(contract.Timeout, "", true), core.ResourceUnavailable},
		{"spawn failed", rdEnded(contract.SpawnFailed, "", true), core.UpstreamUnavailable},
	} {
		t.Logf("case %s", c.name)
		x.reset()
		x.cli.Faults["get"] = c.fault
		rdDenied(t, x.read(nil), c.expected)
		rdVerbs(t, x.rig, "vaults", "get")
	}
}

func TestAnItemIDStartingWithADashIsStillASingleTokenOptionOnTheJSONView(t *testing.T) {
	x := newRdRig(t)
	x.cli.AddItem(fakecli.SeedLogin("S-1", "-rf", map[string]any{"password": "dash-item-pw"}))
	x.cli.AddItem(fakecli.SeedLogin("S-1", "--output=json", map[string]any{"password": "inject-pw"}))
	for _, c := range [][2]string{{"-rf", "dash-item-pw"}, {"--output=json", "inject-pw"}} {
		t.Logf("item %s", c[0])
		x.reset()
		rdValue(t, x.read(map[string]any{"item_id": c[0]}), c[1])
		got := x.getArgvs()
		if len(got) != 1 || strings.Join(got[0], "\x00") != strings.Join(rdGetArgv("S-1", c[0]), "\x00") {
			t.Fatalf("argv %v", got)
		}
	}
}

func TestScriptedPortResultsForALoginReadFollowTheJSONAccounting(t *testing.T) {
	x := newRdRig(t)
	receipt, port := x.scripted(rdReadResult("pw"))
	rdValue(t, receipt, "pw")
	req := port.Requests[0]
	if req.Role != "read" || *req.SelectorID != "login.password" || *req.VaultID != "V-1" || req.StdoutBudget != 1024*1024 {
		t.Fatalf("request %+v", req)
	}
	// a value spelled as a JSON string literal consumed at least its bytes plus the two quotes; the old field framing (+1 LF) cannot be a JSON read
	for _, consumed := range []int{len("pw") + 1, 1} {
		receipt, _ = x.scripted(rdReadResult("pw", rdConsumed(consumed, 0)))
		rdDenied(t, receipt, core.SchemaMismatch)
	}
	for completion, expected := range map[string]core.Triple{contract.Unresolved: core.FieldMissing, contract.ScopeMismatch: core.ScopeFailure,
		contract.Malformed: core.SchemaMismatch} {
		receipt, _ = x.scripted(contract.PortResult{Completion: completion, Termination: contract.Exited, Contained: true, ConsumedStdout: 10})
		rdDenied(t, receipt, expected)
	}
}

// ---- Sessions -----------------------------------------------------------------------------------------------------------

// scriptedClasses serves the rig's core from a scripted port under a contract that names error classes (the community contract
// has none).
func (x *rdRig) scriptedClasses(results ...contract.PortResult) (*core.Core, *scriptedPort) {
	p := newScripted(results...)
	return x.build(func(o *core.Options) { o.Port, o.Contracts = p, []*contract.Contract{rdClassedContract()} }), p
}

func TestE1LockedAndExpired(t *testing.T) {
	x := newRdRig(t)
	c, p := x.scriptedClasses(rdClassed("session_locked"), rdClassed("session_expired"))
	for _, state := range []string{"locked", "expired"} {
		t.Logf("state %s", state)
		rdDenied(t, x.readOn(c, "read.login", rdReadArgs(nil)), core.SessionUnavailable)
	}
	if len(p.Requests) != 2 {
		t.Fatalf("dispatches %d", len(p.Requests))
	}
}

func TestE2UnknownSessionIsUpstreamAndStderrStaysOut(t *testing.T) {
	x := newRdRig(t)
	x.cli.Faults["get"] = rdExit(1, "", "SYNTHETIC-STDERR-SENTINEL", true)
	receipt := x.read(nil)
	rdDenied(t, receipt, core.UpstreamUnavailable)
	rdNotContains(t, rdShown(receipt), "SYNTHETIC-STDERR-SENTINEL")
}

func TestPermissionAndOtherClasses(t *testing.T) {
	x := newRdRig(t)
	c, _ := x.scriptedClasses(rdClassed("permission_denied"), rdClassed("other_failure"), rdClassed("item_not_found"), rdClassed("no_such_class"))
	for _, want := range []core.Triple{core.PermissionDenied, core.UpstreamUnavailable, core.FieldMissing, core.UpstreamUnavailable} {
		rdDenied(t, x.readOn(c, "read.login", rdReadArgs(nil)), want)
	}
}

func TestE3ReadsOnlyEverRunItemView(t *testing.T) {
	x := newRdRig(t)
	x.read(nil)
	x.cli.Faults["get"] = rdExit(1, "", "locked", true)
	x.read(nil)
	x.cli.Faults["get"] = rdExit(1, "", "unknown", true)
	x.read(nil)
	for _, c := range x.cli.Calls {
		verb := fakecli.Verb(c.Argv)
		if verb != "vaults" && verb != "get" {
			t.Fatalf("a read ran %v", c.Argv)
		}
		if verb == "get" && (c.Argv[2] != "items" || len(c.Argv) != 7) {
			t.Fatalf("argv %v", c.Argv)
		}
	}
	if x.port.count() != 3 || x.gets() != 3 || x.calls() != 6 { // no unlock, renew, login or retry between them
		t.Fatalf("dispatches %d, calls %v", x.port.count(), x.cli.Verbs())
	}
}

// ---- PortResults --------------------------------------------------------------------------------------------------------

func TestI1LimitAndTimeoutDeliverNothingEvenIfTheOutputLooksValid(t *testing.T) {
	x := newRdRig(t)
	good := sentinelPassword + "\n"
	for _, c := range []struct {
		name  string
		fault contract.ProcessOutcome
	}{
		{"limit", rdEnded(contract.Limit, good, true)},
		{"timeout", rdEnded(contract.Timeout, good, true)},
		{"oversize stdout", rdOutcome(bytes.Repeat([]byte("x"), 1024*1024+1), true)},
		{"oversize stderr", rdExit(0, good, strings.Repeat("e", 64*1024+1), true)},
	} {
		t.Logf("case %s", c.name)
		x.cli.Faults["get"] = c.fault
		rdDenied(t, x.read(nil), core.ResourceUnavailable)
	}
}

func TestI1SpawnFailureAndRunnerExceptionAreUpstream(t *testing.T) {
	x := newRdRig(t)
	x.cli.Faults["get"] = rdEnded(contract.SpawnFailed, "", true)
	rdDenied(t, x.read(nil), core.UpstreamUnavailable)
	x.cli.OnCall = func(verb string) {
		if verb == "get" {
			panic("EXC-SENTINEL " + sentinelPassword)
		}
	}
	receipt := x.read(nil)
	rdDenied(t, receipt, core.UpstreamUnavailable)
	rdNotContains(t, rdShown(receipt), "EXC-SENTINEL")
}

func TestI1MalformedAndUnclassifiedOutput(t *testing.T) {
	x := newRdRig(t)
	for _, c := range []struct {
		fault    contract.ProcessOutcome
		expected core.Triple
	}{
		{rdExit(0, "no-delimiter", "", true), core.SchemaMismatch},
		{rdExit(0, "", "", true), core.SchemaMismatch},
		{rdExit(0, "\xff\xfe\n", "", true), core.SchemaMismatch},
		{rdExit(7, "", "???", true), core.UpstreamUnavailable},
		{rdExit(1, "", "FAKE_SESSION_LOCKED", true), core.UpstreamUnavailable}, // not a class of the contract: unclassified
	} {
		x.cli.Faults["get"] = c.fault
		rdDenied(t, x.read(nil), c.expected)
	}
}

// companion section 5: a selected read whose own process exited within limits and fully validated
func TestI1ContainedFalseWithValidatedOutputStillDeliversTheValue(t *testing.T) {
	x := newRdRig(t)
	x.cli.Faults["get"] = rdOutcome(x.rawGet("S-1", "I-1"), false)
	rdValue(t, x.read(nil), sentinelPassword)
}

func TestI1ContainedFalseWithoutValidatedOutputIsUpstream(t *testing.T) {
	x := newRdRig(t)
	for _, fault := range []contract.ProcessOutcome{
		rdOutcome([]byte("garbage"), false), rdEnded(contract.Timeout, "", false), rdEnded(contract.Limit, "v\n", false),
		rdOutcome(bytes.Repeat([]byte("x"), 1024*1024+1), false), rdExit(1, "", "FAKE_SESSION_LOCKED\n", false), rdEnded(contract.SpawnFailed, "", false),
	} {
		x.cli.Faults["get"] = fault
		rdDenied(t, x.read(nil), core.UpstreamUnavailable)
	}
}

func TestI1NothingIsRetried(t *testing.T) {
	x := newRdRig(t)
	for _, fault := range []contract.ProcessOutcome{rdEnded(contract.Timeout, "", true), rdOutcome([]byte("garbage"), true), rdEnded(contract.SpawnFailed, "", true)} {
		x.reset()
		x.cli.Faults["get"] = fault
		x.read(nil)
		if x.port.count() != 1 || x.gets() != 1 {
			t.Fatalf("dispatches %d, calls %v", x.port.count(), x.cli.Verbs())
		}
	}
}

func TestI1TheCoreNeverExposesAValueFromANonSuccessPortResult(t *testing.T) {
	x := newRdRig(t)
	class := "session_locked"
	for _, c := range []struct {
		name   string
		result contract.PortResult
	}{
		{"malformed/exited", contract.PortResult{Completion: contract.Malformed, Termination: contract.Exited, Contained: true, ConsumedStdout: 1, Value: sentinelPassword}},
		{"unclassified/exited", contract.PortResult{Completion: contract.Unclassified, Termination: contract.Exited, Contained: true, ConsumedStdout: 1, Value: sentinelPassword}},
		{"qualified_success/limit", contract.PortResult{Completion: contract.QualifiedSuccess, Termination: contract.Limit, Contained: true, ConsumedStdout: 1, Value: sentinelPassword}},
		{"qualified_success/timeout", contract.PortResult{Completion: contract.QualifiedSuccess, Termination: contract.Timeout, Contained: true, ConsumedStdout: 1, Value: sentinelPassword}},
		{"qualified_error/exited", contract.PortResult{Completion: contract.QualifiedError, Termination: contract.Exited, Contained: true, ConsumedStdout: 1, ErrorClass: &class, Value: sentinelPassword}},
		{"beyond its own budget", contract.PortResult{Completion: contract.QualifiedSuccess, Termination: contract.Exited, Contained: true, ConsumedStdout: 1_000_000_000, Value: sentinelPassword}},
		{"no value", contract.PortResult{Completion: contract.QualifiedSuccess, Termination: contract.Exited, Contained: true, ConsumedStdout: 1, Value: nil}},
		{"an int value", contract.PortResult{Completion: contract.QualifiedSuccess, Termination: contract.Exited, Contained: true, ConsumedStdout: 1, Value: 5}},
	} {
		t.Logf("result %s", c.name)
		receipt, _ := x.scripted(c.result)
		if _, has := receipt["value"]; has || receipt["outcome"] == "ok" {
			t.Fatalf("exposed: %v", receipt)
		}
	}
}

func TestI1TheCoreRechecksStderrAndValueSizeAgainstItsOwnBudgets(t *testing.T) {
	x := newRdRig(t)
	for name, result := range map[string]contract.PortResult{
		"stderr over budget":                     rdReadResult(sentinelPassword, rdConsumed(5, 64*1024+1)),
		"value larger than the stdout budget":    rdReadResult(strings.Repeat("p", 64*1024), rdConsumed(1, 0)),
		"multibyte value larger than the budget": rdReadResult(strings.Repeat("é", 32*1024), rdConsumed(1, 0)),
	} {
		t.Logf("case %s", name)
		receipt, _ := x.scripted(result)
		rdDenied(t, receipt, core.ResourceUnavailable)
	}
	// the value's literal in the JSON takes its bytes plus two quotes; exactly at the value cap and the stderr budget is within them
	receipt, _ := x.scripted(rdReadResult(strings.Repeat("p", 64*1024-1), rdConsumed(64*1024+1, 64*1024)))
	if got, _ := receipt["value"].(string); len(got) != 64*1024-1 {
		t.Fatalf("receipt %v", receipt)
	}
}

// Only the two counts of a Go PortResult can be garbage: the other Python kinds (None, a string, a dict, an object, a None or float
// or bool count, a non-bool containment) are not representable in its types.
func TestI1APortThatReturnsGarbageIsUpstreamUnavailableAndExposesNoValue(t *testing.T) {
	x := newRdRig(t)
	for name, bad := range map[string]contract.PortResult{
		"negative stdout": rdReadResult(sentinelPassword, rdConsumed(-1, 0)),
		"negative stderr": rdReadResult(sentinelPassword, rdConsumed(5, -1)),
	} {
		t.Logf("case %s", name)
		receipt, _ := x.scripted(bad)
		rdDenied(t, receipt, core.UpstreamUnavailable)
		rdNotContains(t, rdShown(receipt), sentinelPassword)
	}
}

func TestI1APortThatRaisesIsUpstreamWithoutText(t *testing.T) {
	x := newRdRig(t)
	p := &rdRaising{}
	c := x.build(func(o *core.Options) { o.Port = p })
	receipt := x.readOn(c, "read.login", rdReadArgs(nil))
	rdDenied(t, receipt, core.UpstreamUnavailable)
	rdNotContains(t, rdShown(receipt), "EXC-SENTINEL")
}

// ---- Deadline -----------------------------------------------------------------------------------------------------------

// runWith serves one result from a port that takes advance seconds, on a clock that moves step seconds at every read.
func (x *rdRig) runWith(result contract.PortResult, advance, step float64) (core.Receipt, *scriptedPort) {
	clock := newRdClock(seconds(step))
	p := newScripted(result)
	p.OnCall = func(index int, _ contract.PortRequest) {
		if index == 0 {
			clock.Advance(seconds(advance))
		}
	}
	c := x.build(func(o *core.Options) { o.Port, o.Mono, o.Sleep = p, clock.Mono, clock.Sleep })
	return x.readOn(c, "read.login", rdReadArgs(nil)), p
}

func TestI1ALateFullyQualifiedReadDeliversNothing(t *testing.T) {
	x := newRdRig(t)
	receipt, p := x.runWith(rdReadResult(sentinelPassword), 61.0, 0)
	rdDenied(t, receipt, core.ResourceUnavailable)
	if len(p.Requests) != 1 {
		t.Fatalf("requests %d", len(p.Requests))
	}
}

func TestI1TheDeadlineIsExclusiveAtRemainingZero(t *testing.T) {
	x := newRdRig(t)
	receipt, _ := x.runWith(rdReadResult(sentinelPassword), 59.999, 0)
	rdValue(t, receipt, sentinelPassword)
	receipt, _ = x.runWith(rdReadResult(sentinelPassword), 60.0, 0)
	rdDenied(t, receipt, core.ResourceUnavailable)
}

func TestI1ALateReadThatAlsoLostContainmentKeepsTheContainmentPrecedence(t *testing.T) {
	x := newRdRig(t)
	receipt, _ := x.runWith(rdReadResult(sentinelPassword, rdLost), 61.0, 0)
	rdDenied(t, receipt, core.UpstreamUnavailable)
}

func TestI1ANonPositiveRemainingTimeIsNeverDispatched(t *testing.T) {
	x := newRdRig(t)
	for _, step := range []float64{15, 20, 25, 30} { // on-time steps legitimately deliver the value
		t.Logf("step %v", step)
		_, p := x.runWith(rdReadResult(sentinelPassword), 0, step)
		if step < 30 && len(p.Requests) == 0 {
			t.Fatal("the read is dispatched while time remains")
		}
		for _, req := range p.Requests { // at step 30 the allowance is already 0: nothing may be dispatched
			if req.Remaining <= 0 || req.Remaining > 60*time.Second {
				t.Fatalf("remaining %v", req.Remaining)
			}
		}
	}
}

func TestI1AnAlreadyExpiredBudgetIsRefusedBeforeThePort(t *testing.T) {
	x := newRdRig(t)
	clock := newRdClock(0)
	p := newScripted(rdReadResult(sentinelPassword))
	limits := contract.DefaultLimits()
	limits.WallClock = 0
	c := x.build(func(o *core.Options) { o.Port, o.Mono, o.Sleep, o.Limits = p, clock.Mono, clock.Sleep, limits })
	rdDenied(t, x.readOn(c, "read.login", rdReadArgs(nil)), core.ResourceUnavailable)
	if len(p.Requests) != 0 {
		t.Fatalf("requests %d", len(p.Requests))
	}
}

// ---- ValueFraming -------------------------------------------------------------------------------------------------------

func TestA4ExactlyFramedValuesAreDeliveredUnchanged(t *testing.T) {
	x := newRdRig(t)
	for _, value := range []string{"", "plain", "  spaced  ", "ééé", "zażółć \U0001f511", "in\nner\r\n", "\n", "\r", "zero\u200bwidth", "\ufeffbom",
		"nul\x00in", strings.Repeat("p", 64*1024-1), strings.Repeat("é", 32*1024-1) + "x"} {
		t.Logf("value %.30q", value)
		receipt, _ := x.scripted(rdReadResult(value))
		rdValue(t, receipt, value)
	}
}

func TestA4AFullyQualifiedValueAfterLostContainmentStillStands(t *testing.T) {
	x := newRdRig(t)
	receipt, _ := x.scripted(rdReadResult("kept value", rdLost))
	rdValue(t, receipt, "kept value")
}

// A Go string cannot hold a lone surrogate, so each one is the UTF-8 bytes the encoding would give it: not strict UTF-8.
func TestI1LoneSurrogatesAreNotARepresentableValue(t *testing.T) {
	x := newRdRig(t)
	for _, value := range []string{"\xed\xa0\x80", "\xed\xb0\x80", "ok\xed\xa0\x80", "x\xed\xb0\x80y", "\xed\xa0\xbd\xed\xb8\x80"} {
		t.Logf("value %q", value) // a UTF-16 pair as two lone halves is still unrepresentable
		receipt, _ := x.scripted(rdReadResult(value, rdConsumed(10, 0)))
		rdDenied(t, receipt, core.SchemaMismatch)
		receipt, _ = x.scripted(rdReadResult(value, rdConsumed(10, 0), rdLost))
		rdDenied(t, receipt, core.UpstreamUnavailable)
	}
}

func TestI1ConsumptionMustCoverTheUTF8BytesPlusTheTwoQuotes(t *testing.T) {
	x := newRdRig(t)
	for _, c := range []struct {
		name, value string
		consumed    int
	}{{"longer than the literal needs (escapes, other keys)", "secret", 9}, {"far longer but within the budget", "secret", 9000},
		{"empty value, just the quotes", "", 2}} {
		t.Logf("case %s", c.name)
		receipt, _ := x.scripted(rdReadResult(c.value, rdConsumed(c.consumed, 0)))
		wantTriple(t, receipt, core.OK)
	}
	for _, c := range []struct {
		name, value string
		consumed    int
	}{
		{"zero consumption", "secret", 0}, {"short by one", "secret", 7}, {"the old field framing", "secret", 7},
		{"empty value without the quotes", "", 0}, {"empty value one byte", "", 1},
		{"multibyte counted as characters", "ééé", 4}, {"multibyte counted as bytes with one quote", "ééé", 7},
	} {
		t.Logf("case %s", c.name)
		receipt, _ := x.scripted(rdReadResult(c.value, rdConsumed(c.consumed, 0)))
		rdDenied(t, receipt, core.SchemaMismatch)
		needle := c.value
		if needle == "" {
			needle = "\x00"
		}
		rdNotContains(t, rdShown(receipt), needle)
		receipt, _ = x.scripted(rdReadResult(c.value, rdConsumed(c.consumed, 0), rdLost))
		rdDenied(t, receipt, core.UpstreamUnavailable)
	}
}

func TestI1OverBudgetStaysResourceLimitBeforeFramingIsJudged(t *testing.T) {
	x := newRdRig(t)
	for _, result := range []contract.PortResult{
		rdReadResult(strings.Repeat("p", 64*1024), rdConsumed(64*1024+1, 0)),
		rdReadResult(strings.Repeat("é", 32*1024), rdConsumed(1, 0)),
		rdReadResult("x", rdConsumed(1024*1024+1, 0)), // the item budget
	} {
		receipt, _ := x.scripted(result)
		rdDenied(t, receipt, core.ResourceUnavailable)
	}
}

func TestI1NonStrValuesAndOtherCompletionsRemainFailClosed(t *testing.T) {
	x := newRdRig(t)
	for _, value := range []any{nil, 5, []byte("secret"), []string{"x"}} {
		result := rdReadResult("x", rdConsumed(2, 0))
		result.Value = value
		receipt, _ := x.scripted(result)
		rdDenied(t, receipt, core.SchemaMismatch)
	}
}

// ---- Concurrency --------------------------------------------------------------------------------------------------------

func (x *rdRig) setDir(directory, sessionType string) {
	x.writeConfig(rdConfig(directory, sessionType, rdStrings("login.password", "login.username"), nil))
}

// bgRead runs a read on the rig's core in the background; join it with joinRead.
func (x *rdRig) bgRead(c *core.Core) *rdBackground {
	return rdGo(func() core.Receipt {
		return c.CallWith("read.login", rdReadArgs(nil), core.CallOptions{Untitled: true})
	})
}

func (x *rdRig) joinRead(t *testing.T, b *rdBackground) core.Receipt {
	t.Helper()
	return x.finish("read.login", rdReadArgs(nil), b.join(t))
}

func TestI3ReadOnANewDirectoryCompletesWhileTheOldDirectoryReadIsBlocked(t *testing.T) {
	x := newRdRig(t)
	gate := x.port.gate(0)
	defer gate.Release()
	x.setDir("/syn/d1", "user")
	a := x.bgRead(x.core)
	gate.waitEntered(t)
	x.setDir("/syn/d2", "user")
	wantTriple(t, x.read(nil), core.OK)
	if got := x.port.sessions(); len(got) != 2 || got[1] != "/syn/d2" {
		t.Fatalf("sessions %v", got)
	}
	if !a.alive() {
		t.Fatal("the blocked read finished")
	}
	x.setDir("/syn/d1", "user")
	c := x.bgRead(x.core)
	time.Sleep(300 * time.Millisecond)
	if x.port.count() != 2 {
		t.Fatalf("C waits behind A on the same declared directory: %d dispatches", x.port.count())
	}
	gate.Release()
	wantTriple(t, x.joinRead(t, a), core.OK)
	wantTriple(t, x.joinRead(t, c), core.OK)
	if got := strings.Join(x.port.sessions(), " "); got != "/syn/d1 /syn/d2 /syn/d1" {
		t.Fatalf("sessions %v", got)
	}
}

func TestD3ConfigChangesWhileWaitingForTheSlotAreRefusedBeforeThePortCall(t *testing.T) {
	x := newRdRig(t)
	remap := func() {
		cfg := rdConfig("/syn/d1", "user", rdStrings("login.password"), nil)
		cfg["vaults"].(map[string]any)["work"].(map[string]any)["share_id"] = "S-9"
		x.writeConfig(cfg)
	}
	withoutWork := func() {
		cfg := rdConfig("/syn/d1", "user", rdStrings("login.password"), nil)
		delete(cfg["vaults"].(map[string]any), "work")
		x.writeConfig(cfg)
	}
	for _, c := range []struct {
		name     string
		change   func()
		expected core.Triple
	}{
		{"pair remapped", remap, core.ScopeDenied},
		{"field permission removed", func() { x.writeConfig(rdConfig("/syn/d1", "user", rdStrings("login.username"), nil)) }, core.ScopeDenied},
		{"vault removed", withoutWork, core.ScopeDenied},
		{"session directory changed", func() { x.setDir("/syn/d9", "user") }, core.Disabled},
		{"session type changed", func() { x.setDir("/syn/d1", "pat") }, core.Disabled},
		{"file invalid", func() { writeConfigRaw(t, x.cfgPath, []byte("{")) }, core.Disabled},
	} {
		t.Logf("case %s", c.name)
		x.reset()
		x.setDir("/syn/d1", "user")
		gate := x.port.gate(0)
		a := x.bgRead(x.core)
		gate.waitEntered(t)
		b := x.bgRead(x.core) // waits for the /syn/d1 slot, bound to the old file
		time.Sleep(200 * time.Millisecond)
		c.change()
		gate.Release()
		wantTriple(t, x.joinRead(t, a), core.OK)
		rdDenied(t, x.joinRead(t, b), c.expected)
		if x.port.count() != 1 {
			t.Fatalf("the waiting read must not reach the port: %d dispatches", x.port.count())
		}
	}
}

func TestI2FifthConcurrentReadIsRefusedAndSlotsAreReleasedAfterwards(t *testing.T) {
	x := newRdRig(t)
	gate := x.port.gate(0)
	defer gate.Release()
	calls := []*rdBackground{x.bgRead(x.core)}
	gate.waitEntered(t)
	for i := 0; i < 3; i++ {
		calls = append(calls, x.bgRead(x.core))
	}
	time.Sleep(300 * time.Millisecond)
	rdDenied(t, x.read(nil), core.ResourceUnavailable)
	if x.port.count() != 1 {
		t.Fatalf("dispatches %d", x.port.count())
	}
	gate.Release()
	for _, call := range calls {
		wantTriple(t, x.joinRead(t, call), core.OK)
	}
	wantTriple(t, x.read(nil), core.OK)
}

func TestI2SlotWaitExpiryForARead(t *testing.T) {
	x := newRdRig(t)
	limits := contract.DefaultLimits()
	limits.WallClock = 400 * time.Millisecond
	c := x.build(func(o *core.Options) { o.Limits = limits })
	gate := x.port.gate(0)
	defer gate.Release()
	a := x.bgRead(c)
	gate.waitEntered(t)
	started := time.Now()
	rdDenied(t, x.readOn(c, "read.login", rdReadArgs(nil)), core.ResourceUnavailable)
	if elapsed := time.Since(started); elapsed < 300*time.Millisecond {
		t.Fatalf("the slot wait ended after %v", elapsed)
	}
	if x.port.count() != 1 {
		t.Fatalf("dispatches %d", x.port.count())
	}
	gate.Release()
	a.join(t)
}

func TestDiscoveryAndReadShareTheSameDirectorySlotAndCap(t *testing.T) {
	x := newRdRig(t)
	gate := x.port.gate(0)
	defer gate.Release()
	args := map[string]any{"mode": "enumerate", "vaults": []any{"work"}, "projection": "id_type", "limit": 50}
	a := rdGo(func() core.Receipt { return x.core.Call("discover", args) })
	gate.waitEntered(t)
	b := x.bgRead(x.core)
	time.Sleep(300 * time.Millisecond)
	if x.port.count() != 1 { // the read waits behind the discovery on /syn/d1
		t.Fatalf("dispatches %d", x.port.count())
	}
	gate.Release()
	wantTriple(t, x.finish("discover", args, a.join(t)), core.Found)
	wantTriple(t, x.joinRead(t, b), core.OK)
}
