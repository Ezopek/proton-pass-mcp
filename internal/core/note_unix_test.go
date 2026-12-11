//go:build linux || darwin

// Translation of tests/test_note.py (rows N1-N9 of the Python suite): the offline selected-item note read, over the real
// community adapter and the fake CLI, or over a scripted port where the test is about how the core judges a result.

package core_test

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
)

var gbAwkwardNotes = []string{
	"plain", " leading", "trailing ", "  both  ", "has\rcr", "\r", "line1\nline2", "ends\n", "\n", "\n\n\n", "\nstarts",
	"crlf\r\nline two\r\n", "zażółć gęślą jaźń", "\U0001f511 key \U0001f600", "é (nfd)", "é (nfc)", "tab\there",
	"nul\x00inside", "quote\" back\\ slash/ ", "\u2029 para sep", "\x7f del", "\u200bzero\u200dwidth",
	"\ufeffbom inside", "", "   ", strings.Repeat("x", 1000), `{"note": "json-looking"}`, "</script>\u0000\u001f", "%s %d {0} ${x}",
}

func TestN1ValueIsByteExactForAwkwardNotes(t *testing.T) {
	for i, value := range gbAwkwardNotes {
		t.Run(fmt.Sprintf("%02d", i), func(t *testing.T) {
			r := gbNoteRig(t)
			gbItem(r, "S-1", "I-2")["note"] = value
			receipt := gbReadNoteKeep(r, nil)
			wantTriple(t, receipt, core.OK)
			if receipt["value"] != value {
				t.Fatalf("value %q, want %q", receipt["value"], value)
			}
			gbKeys(t, receipt, gbReadKeys...)
			if receipt["schema"] != "v1" || receipt["operation"] != "read.note" {
				t.Fatalf("%v", receipt)
			}
		})
	}
}

func TestN1ExactJSONArgvAndSpecForANoteRead(t *testing.T) {
	r := gbNoteRig(t)
	tap := &gbTap{inner: r.port}
	r.port = tap
	r.rebuild()
	wantTriple(t, gbReadNoteKeep(r, nil), core.OK)
	gbVerbs(t, r.cli, "vaults", "get")
	gbEqual(t, r.cli.Calls[1].Argv, gbGetNote) // the one item JSON view: no field mode, no secrets flag
	for _, dir := range r.cli.SessionDirs {
		if dir != "/syn/d1" {
			t.Fatalf("session directory %q", dir)
		}
	}
	reqs := tap.requests()
	if len(reqs) != 1 {
		t.Fatalf("%d port requests", len(reqs))
	}
	q := reqs[0]
	if q.SessionDirectory != "/syn/d1" || q.StdoutBudget != 1024*1024 || q.StderrBudget != 64*1024 {
		t.Fatalf("spec %+v", q)
	}
	if q.Remaining <= 0 || q.Remaining > 60*time.Second {
		t.Fatalf("remaining %v", q.Remaining)
	}
	gbNotIn(t, "argv", gbArgvText(r.cli), "--field", "--show-secrets")
}

func TestN1ItemIDStartingWithADashIsASingleTokenOption(t *testing.T) {
	r := gbNoteRig(t)
	for _, id := range []string{"-rf", "--output=json", "--field=password"} {
		t.Run(id, func(t *testing.T) {
			r.cli.AddItem(fakecli.SeedNote("S-1", id, map[string]any{"note": "dash-note"}))
			r.cli.Calls = nil
			receipt := gbReadNoteKeep(r, map[string]any{"item_id": id})
			wantTriple(t, receipt, core.OK)
			if receipt["value"] != "dash-note" {
				t.Fatalf("%v", receipt)
			}
			gbEqual(t, r.cli.Calls[len(r.cli.Calls)-1].Argv, []string{exe, "pass", "items", "get", "--output=json", "--", "S-1/" + id})
		})
	}
}

func TestN1TheSecondVaultUsesItsOwnBoundShare(t *testing.T) {
	r := gbNoteRig(t)
	r.cli.AddItem(fakecli.SeedNote("S-2", "H-note", map[string]any{"note": "home-note"}))
	receipt := gbReadNoteKeep(r, map[string]any{"vault": "home", "item_id": "H-note"})
	wantTriple(t, receipt, core.OK)
	if receipt["value"] != "home-note" {
		t.Fatalf("%v", receipt)
	}
	gbEqual(t, r.cli.Calls[len(r.cli.Calls)-1].Argv, []string{exe, "pass", "items", "get", "--output=json", "--", "S-2/H-note"})
}

// The Go core has no logger: where Python asserted that the log record holds no note, the receipt and the argv and stdin the
// fake CLI recorded hold none.
func TestN1LogRecordIsTheStandardOneWithOperationReadNote(t *testing.T) {
	r := gbNoteRig(t)
	receipt := gbReadNoteKeep(r, nil)
	wantTriple(t, receipt, core.OK)
	if receipt["operation"] != "read.note" {
		t.Fatalf("%v", receipt)
	}
	gbNotIn(t, "the receipt", gbJSON(gbWithout(receipt, "value")), sentinelNote)
	gbNotIn(t, "the recorded argv and stdin", gbArgvText(r.cli), sentinelNote)
}

func TestN1TheNoteAppearsOnlyInTheValueField(t *testing.T) {
	r := gbNoteRig(t)
	receipt := gbReadNoteKeep(r, nil)
	if receipt["value"] != sentinelNote {
		t.Fatalf("%v", receipt)
	}
	gbNotIn(t, "the receipt", gbJSON(gbWithout(receipt, "value")), sentinelNote)
	gbNotIn(t, "the recorded calls", gbArgvText(r.cli), sentinelNote)
}

// ---- N2: scope, request shape -----------------------------------------------------------------------------------

func TestN2ConfigAcceptsNoteBodyAndStatusListsReadNote(t *testing.T) {
	r := gbNoteRig(t)
	g := gbDefault()
	g.workRead, g.homeRead = []string{"note.body"}, []string{"login.password"}
	r.gbUseConfig(g)
	scope := r.call("status", map[string]any{})["scope"].(map[string]any)
	gbEqual(t, gbOpNames(t, scope, "work"), []string{"discover", "read.note"})
	work := scope["work"].(map[string]any)
	gbEqual(t, work["operations"].(map[string]any)["read.note"], map[string]any{"enabled": true, "reason_required": false})
	gbEqual(t, work["read"], map[string]any{"note.body": map[string]any{"enabled": true}})
	gbEqual(t, gbOpNames(t, scope, "home"), []string{"alias.contact_list", "alias.list", "alias.mailboxes", "discover", "read.login"}) // home has titles
	g.workRead = []string{"login.password", "note.body"}
	r.gbUseConfig(g)
	scope = r.call("status", map[string]any{})["scope"].(map[string]any)
	gbEqual(t, gbOpNames(t, scope, "work"), []string{"discover", "read.login", "read.note"})
	read := scope["work"].(map[string]any)["read"].(map[string]any)
	gbEqual(t, len(read), 2)
	if read["login.password"] == nil || read["note.body"] == nil {
		t.Fatalf("%v", read)
	}
}

func TestN2ANoteIsReadableOnlyWhereNoteBodyIsConfigured(t *testing.T) {
	r := gbNoteRig(t)
	g := gbDefault()
	g.workRead, g.homeRead = []string{"login.password", "login.username"}, []string{}
	r.gbUseConfig(g)
	gbRefused(t, r, core.ScopeDenied, nil)
	gbRefused(t, r, core.ScopeDenied, map[string]any{"vault": "home", "item_id": "I-5"})
	gbRefused(t, r, core.ScopeDenied, map[string]any{"vault": "ghost-vault-sentinel"})
	gbNotIn(t, "the refusal", gbJSON(gbReadNote(r, map[string]any{"vault": "ghost-vault-sentinel"})), "ghost")
}

func TestN2SearchPermissionIsNotNotePermissionAndViceVersa(t *testing.T) {
	r := gbNoteRig(t)
	g := gbDefault()
	g.workRead, g.workSearch = []string{}, true
	r.gbUseConfig(g)
	gbRefused(t, r, core.ScopeDenied, nil)
	g.workRead, g.workSearch = []string{"note.body"}, false
	r.gbUseConfig(g)
	wantTriple(t, gbReadNote(r, nil), core.OK) // a note-only vault is readable without search
}

func TestN2LoginPermissionDoesNotReadNotesAndNotePermissionDoesNotReadLogins(t *testing.T) {
	r := gbNoteRig(t)
	g := gbDefault()
	g.workRead = []string{"note.body"}
	r.gbUseConfig(g)
	gbDenied(t, gbReadLogin(r, nil), core.ScopeDenied) // read.login password, not configured
	gbNoCalls(t, r.cli)
	g.workRead = []string{"login.password"}
	r.gbUseConfig(g)
	gbRefused(t, r, core.ScopeDenied, nil)
}

func TestN2ReadLoginStillRefusesTheNoteSelector(t *testing.T) {
	r := gbNoteRig(t)
	for _, field := range []string{"note.body", "note.text", "note", "NOTE.BODY"} {
		t.Run(field, func(t *testing.T) { gbDenied(t, gbReadLogin(r, map[string]any{"field": field}), core.InvalidRequest) })
	}
	gbNoCalls(t, r.cli)
}

func TestN2ScopeIsReadFromTheCurrentFile(t *testing.T) {
	r := gbNoteRig(t)
	wantTriple(t, gbReadNote(r, nil), core.OK)
	r.cli.Calls = nil
	g := gbDefault()
	g.workRead = []string{"login.password"}
	r.gbUseConfig(g)
	gbRefused(t, r, core.ScopeDenied, nil)
	r.gbUseConfig(gbDefault())
	wantTriple(t, gbReadNote(r, nil), core.OK)
}

func TestN2UnknownAndUpstreamArgumentsAreInvalid(t *testing.T) {
	r := gbNoteRig(t)
	for _, extra := range []map[string]any{{"field": "note.body"}, {"share_id": "S-1"}, {"vault_id": "V-1"}, {"title": "Alpha"},
		{"uri": "https://x.invalid"}, {"show_secrets": true}, {"mode": "enumerate"}, {"name": "note"}, {"fields": []any{"note.body"}},
		{"unknown": 1}} {
		t.Run(gbJSON(extra), func(t *testing.T) { gbRefused(t, r, core.InvalidRequest, extra) })
	}
}

func TestN2WrongJSONTypesAndNull(t *testing.T) {
	r := gbNoteRig(t)
	for _, key := range []string{"vault", "item_id"} {
		for i, value := range []any{1, 1.5, true, false, nil, []any{"x"}, map[string]any{"a": 1}, []byte("x")} {
			t.Run(fmt.Sprintf("%s_%d", key, i), func(t *testing.T) {
				args := map[string]any{"vault": "work", "item_id": "I-2"}
				args[key] = value // a present null stays a null: only a missing key is removed
				gbDenied(t, r.callUntitled("read.note", args), core.InvalidRequest)
				gbNoCalls(t, r.cli)
			})
		}
	}
}

func TestN2MissingRequiredKeys(t *testing.T) {
	r := gbNoteRig(t)
	for _, key := range []string{"vault", "item_id"} {
		t.Run(key, func(t *testing.T) { gbRefused(t, r, core.InvalidRequest, map[string]any{key: nil}) })
	}
}

func TestN2ItemIDBoundsAndForbiddenCharacters(t *testing.T) {
	r := gbNoteRig(t)
	gbRefused(t, r, core.InvalidRequest, map[string]any{"item_id": ""})
	gbRefused(t, r, core.InvalidRequest, map[string]any{"item_id": strings.Repeat("x", 513)})
	gbRefused(t, r, core.InvalidRequest, map[string]any{"item_id": strings.Repeat("é", 257)}) // 514 bytes
	gbRefused(t, r, core.InvalidRequest, map[string]any{"item_id": "bad\xed\xa0\x80"})        // a lone surrogate is not UTF-8 in Go
	for _, ch := range []rune{0, '\n', '\r', '\t', 0x7f, 0x85, 0x200B, 0x202E, 0xFEFF, 0x2028, 0x2029} {
		t.Run(fmt.Sprintf("%#x", ch), func(t *testing.T) {
			gbRefused(t, r, core.InvalidRequest, map[string]any{"item_id": "I" + string(ch) + "2"})
		})
	}
}

// Python also passed a list, a string and a number as the arguments; a Go call takes a map, so a nil map and an empty one stand for them.
func TestN2ArgumentsThatAreNotADictAndOversize(t *testing.T) {
	r := gbNoteRig(t)
	wantTriple(t, r.call("read.note", nil), core.InvalidRequest)
	wantTriple(t, r.call("read.note", map[string]any{}), core.InvalidRequest)
	wantTriple(t, r.call("read.note", map[string]any{"vault": strings.Repeat("x", 20000), "item_id": "I-2"}), core.InvalidRequest)
	gbNoCalls(t, r.cli)
}

func TestN2ReasonIsValidatedThenDiscardedAndConfersNoAuthority(t *testing.T) {
	r := gbNoteRig(t)
	for i, reason := range []string{"", strings.Repeat("x", 257), "line\nbreak", "nul\x00", "\u200b", "\u2028", "c1\u0085"} {
		t.Run(fmt.Sprint(i), func(t *testing.T) { gbRefused(t, r, core.InvalidReason, map[string]any{"reason": reason}) })
	}
	gbRefused(t, r, core.InvalidRequest, map[string]any{"reason": 5})
	receipt := gbReadNote(r, map[string]any{"reason": "REASON-SENTINEL " + gbUser})
	wantTriple(t, receipt, core.OK)
	if n := gbCount(r.cli, "get"); n != 1 {
		t.Fatalf("%d item reads", n)
	}
	gbNotIn(t, "argv and stdin", gbArgvText(r.cli), "REASON-SENTINEL", gbUser)
	gbNotIn(t, "the receipt", gbJSON(gbWithout(receipt, "value")), "REASON-SENTINEL")
	r.cli.Calls = nil
	g := gbDefault()
	g.workRead = []string{"login.password"}
	r.gbUseConfig(g)
	gbRefused(t, r, core.ScopeDenied, map[string]any{"reason": "operator approved note.body"})
}

// ---- N3: binding ------------------------------------------------------------------------------------------------

func TestN3EveryOtherItemTypeIsFieldMissingAndNeverLeaksItsContent(t *testing.T) {
	r := gbNoteRig(t)
	for _, typ := range []string{"login", "alias", "credit-card", "identity", "ssh-key", "wifi", "custom"} {
		t.Run(typ, func(t *testing.T) {
			id := "T-" + typ
			doc := fakecli.SeedNote("S-1", id, map[string]any{"type": typ, "note": "NOT-THE-NOTE-" + typ}) // every type has a builtin note
			if typ == "alias" {
				doc = fakecli.SeedAlias("S-1", id, "a@alias.example.invalid", "enabled", nil, map[string]any{"note": "NOT-THE-NOTE-" + typ})
			}
			r.cli.AddItem(doc)
			r.cli.Calls = nil
			receipt := gbReadNote(r, map[string]any{"item_id": id})
			gbDenied(t, receipt, core.FieldMissing)
			if n := gbCount(r.cli, "get"); n != 1 {
				t.Fatalf("%d item reads: one dispatch, no retry, no other path", n)
			}
			gbNotIn(t, "the receipt", gbJSON(receipt), "NOT-THE-NOTE")
		})
	}
}

func TestN3AReturnedItemWithAnotherIdentityIsAScopeFailure(t *testing.T) {
	for name, over := range map[string]map[string]any{
		"item id": {"item_id": "I-9"}, "share id": {"share_id": "S-9"}, "the other configured share": {"share_id": "S-2"},
		"id case": {"item_id": "i-2"}, "id padded": {"item_id": "I-2 "},
	} {
		t.Run(name, func(t *testing.T) {
			r := gbNoteRig(t)
			gbServed(t, r, core.ScopeFailure, gbNoteGet(over))
		})
	}
	// The community item document carries no vault id: the vault is bound by the `vaults list` step before the item is read.
	for name, vaultID := range map[string]string{"vault id": "V-9", "the other configured vault": "V-2"} {
		t.Run(name, func(t *testing.T) {
			r := gbNoteRig(t)
			r.cli.Vaults[0]["vault_id"] = vaultID
			gbDenied(t, gbReadNote(r, nil), core.ScopeFailure)
			gbVerbs(t, r.cli, "vaults")
		})
	}
}

func TestN3SchemaIsJudgedBeforeIdentityIncludingTheNoteUnitPayload(t *testing.T) {
	r := gbNoteRig(t)
	identities := map[string]map[string]any{"item id": {"item_id": "I-9"}, "share id": {"share_id": "S-9"}}
	for payloadName, payload := range map[string]any{"object": map[string]any{}, "false": false, "list": []any{}, "zero": 0} {
		malformed := func(over map[string]any) []byte {
			doc := gbNoteDoc(over)
			doc["note"] = payload // the community's note is text; anything else is a schema failure
			return gbPrinted(doc)
		}
		t.Run("malformed payload, matching identity/"+payloadName, func(t *testing.T) { gbServed(t, r, core.SchemaMismatch, malformed(nil)) })
		for name, mismatch := range identities {
			t.Run("malformed payload, mismatched "+name+"/"+payloadName, func(t *testing.T) { gbServed(t, r, core.SchemaMismatch, malformed(mismatch)) })
		}
	}
	for name, mismatch := range identities { // well-formed foreign items stay scope failures
		t.Run("well-formed foreign "+name, func(t *testing.T) { gbServed(t, r, core.ScopeFailure, gbNoteGet(mismatch)) })
	}
	r.cli.Faults["get"] = gbRaw(gbNoteGet(nil))
	if got := gbReadNoteKeep(r, nil)["value"]; got != sentinelNote { // and the valid note is still delivered
		t.Fatalf("value %v", got)
	}
}

func TestN3IdentityIsJudgedBeforeType(t *testing.T) {
	r := gbNoteRig(t)
	gbServed(t, r, core.ScopeFailure, gbNoteGet(map[string]any{"item_id": "I-9", "type": "login", "password": gbPass}))
}

// Python: field_missing, from the reference adapter's FAKE_ITEM_NOT_IN_SHARE stderr line. The community contract has no error
// classes, so the CLI's failure for an item that is not there is an unproved read, upstream_unavailable.
func TestN3AnItemIDOfAnotherShareIsAQualifiedItemNotResolved(t *testing.T) {
	r := gbNoteRig(t)
	gbDenied(t, gbReadNote(r, map[string]any{"item_id": "I-4"}), core.UpstreamUnavailable) // a home-share item through the work key
	gbEqual(t, r.cli.Calls[len(r.cli.Calls)-1].Argv, []string{exe, "pass", "items", "get", "--output=json", "--", "S-1/I-4"})
}

func TestN3ItemStateIsValidatedNotFiltered(t *testing.T) {
	for name, state := range map[string]any{"Deleted": "Deleted", "active": "active", "null": nil, "float": 1.5} {
		t.Run(name, func(t *testing.T) {
			r := gbNoteRig(t)
			doc := gbNoteDoc(nil)
			doc["state"] = state
			gbServed(t, r, core.SchemaMismatch, gbPrinted(doc))
		})
	}
	r := gbNoteRig(t)
	gbItem(r, "S-1", "I-2")["state"] = 2                             // Trashed
	if got := gbReadNoteKeep(r, nil)["value"]; got != sentinelNote { // a trashed note passes, as a login read does
		t.Fatalf("value %v", got)
	}
}

// ---- N4: the builtin note only ---------------------------------------------------------------------------------

func TestN4CustomFieldsNamedLikeANoteAreNeverSelected(t *testing.T) {
	r := gbNoteRig(t)
	names := []string{"note", "NoTe", "NOTE", "Section.note", "note.body", "Note ", " note", "notes"}
	for _, kind := range []string{"text", "hidden", "totp"} {
		for _, name := range names {
			for _, c := range [][2]string{{"builtin-A", "builtin-A"}, {"builtin-A", "custom-B"}, {"", "custom-B"}} {
				builtin, custom := c[0], c[1]
				doc := gbItem(r, "S-1", "I-2")
				doc["note"] = builtin
				doc["fields"] = []any{map[string]any{"name": name, "value": custom, "type": kind}, map[string]any{"name": "other", "value": gbCustom, "type": "text"}}
				receipt := gbReadNoteKeep(r, nil)
				wantTriple(t, receipt, core.OK)
				if receipt["value"] != builtin {
					t.Fatalf("%s %q builtin %q custom %q: value %q", kind, name, builtin, custom, receipt["value"])
				}
			}
		}
	}
}

func TestN4ATimestampCustomFieldAndManyCustomFieldsDoNotMatter(t *testing.T) {
	r := gbNoteRig(t)
	doc := gbItem(r, "S-1", "I-2")
	doc["note"] = "the builtin"
	fields := []any{map[string]any{"name": "note", "value": "1700000000", "type": "timestamp"}}
	for i := 0; i < 50; i++ {
		fields = append(fields, map[string]any{"name": "note", "value": fmt.Sprintf("dup-%d", i), "type": "text"})
	}
	doc["fields"] = fields
	if got := gbReadNoteKeep(r, nil)["value"]; got != "the builtin" {
		t.Fatalf("value %v", got)
	}
}

func TestN4AnEmptyBuiltinNoteIsASuccessfulEmptyStringNeverAFallback(t *testing.T) {
	r := gbNoteRig(t)
	doc := gbItem(r, "S-1", "I-2")
	doc["note"] = ""
	doc["fields"] = []any{map[string]any{"name": "note", "value": "custom-must-not-win", "type": "text"}}
	receipt := gbReadNoteKeep(r, nil)
	wantTriple(t, receipt, core.OK)
	if receipt["value"] != "" {
		t.Fatalf("%v", receipt)
	}
	if n := gbCount(r.cli, "get"); n != 1 {
		t.Fatalf("%d item reads: no second call, no fallback", n)
	}
}

func TestN4ACustomItemSectionFieldNamedNoteDoesNotTurnACustomItemIntoANote(t *testing.T) {
	r := gbNoteRig(t)
	r.cli.AddItem(fakecli.SeedNote("S-1", "C-1", map[string]any{"type": "custom", "note": "custom item note",
		"fields": []any{map[string]any{"name": "note", "value": "section field", "type": "text"}}}))
	gbDenied(t, gbReadNote(r, map[string]any{"item_id": "C-1"}), core.FieldMissing)
}

// Python: an absent builtin note is a schema failure (the official JSON always carries the key). The community CLI omits an
// empty note from its JSON, so an absent key is the empty note; a null or mistyped one is still a schema failure.
func TestN4AbsentNullOrMistypedBuiltinNoteIsASchemaFailure(t *testing.T) {
	for name, note := range map[string]any{"null": nil, "int": 5, "bool": false, "list": []any{"x"}, "object": map[string]any{"Text": "x"}} {
		t.Run(name, func(t *testing.T) {
			r := gbNoteRig(t)
			doc := gbNoteDoc(nil)
			doc["note"] = note
			receipt := gbServed(t, r, core.SchemaMismatch, gbPrinted(doc))
			gbNotIn(t, "the receipt", gbJSON(receipt), sentinelNote)
		})
	}
	r := gbNoteRig(t) // absent, with a custom `note` field present: the empty builtin note, never the custom one
	doc := gbItem(r, "S-1", "I-2")
	delete(doc, "note")
	doc["fields"] = []any{map[string]any{"name": "note", "value": "custom-must-not-win", "type": "text"}}
	receipt := gbReadNoteKeep(r, nil)
	wantTriple(t, receipt, core.OK)
	if receipt["value"] != "" {
		t.Fatalf("%v", receipt)
	}
}

// ---- N5: strict UTF-8, one JSON document, exact schema paths -------------------------------------------------------

// gbReplaceOnce is a textual edit of the printed document; the anchor must exist or the case would be vacuous.
func gbReplaceOnce(t *testing.T, good, old, repl string) []byte {
	t.Helper()
	if !strings.Contains(good, old) {
		t.Fatalf("anchor %q is not in the document", old)
	}
	return []byte(strings.Replace(good, old, repl, 1))
}

func TestN5RawStdoutDefectsAreSchemaFailuresWithNoValue(t *testing.T) {
	good := string(gbNoteGet(nil))
	data := []byte(good)
	if !strings.HasSuffix(good, "}\n") || !strings.HasPrefix(good, "{") {
		t.Fatal("the printed document is not one object and a line feed")
	}
	dup := func(old, repl string) []byte { return gbReplaceOnce(t, good, old, repl) }
	cases := map[string][]byte{
		"empty": {}, "only a newline": []byte("\n"), "garbage": []byte("not json\n"), "truncated": data[:len(data)/2],
		"invalid utf-8 in a value": dup(`"name": "Memo"`, "\"name\": \"Me\xffmo\""),
		"invalid utf-8 lead byte":  append([]byte{0xff}, data...), "bom": append([]byte{0xef, 0xbb, 0xbf}, data...),
		"no trailing LF": data[:len(data)-1], "two trailing LFs": append(append([]byte{}, data...), '\n'),
		"crlf ending":              append(append([]byte{}, data[:len(data)-1]...), '\r', '\n'),
		"trailing space before LF": append(append([]byte{}, data[:len(data)-1]...), ' ', '\n'),
		"trailing data":            append(append([]byte{}, data...), "{}\n"...), "trailing garbage": append(append([]byte{}, data[:len(data)-1]...), "x\n"...),
		"leading newline": append([]byte{'\n'}, data...), "leading space": append([]byte{' '}, data...),
		"two documents":   append(append(append([]byte{}, data[:len(data)-1]...), '\n'), data...),
		"top level array": []byte("[]\n"), "top level string": []byte("\"x\"\n"), "top level null": []byte("null\n"), "top level number": []byte("5\n"),
		"top level empty object":                   []byte("{}\n"),
		"duplicate top key":                        append([]byte(strings.TrimSuffix(good, "\n}\n")), []byte(",\n  \"type\": \"note\"\n}\n")...),
		"duplicate item id with a different value": dup(`"item_id": "I-2",`, `"item_id": "I-9", "item_id": "I-2",`),
		"duplicate share id":                       dup(`"share_id": "S-1",`, `"share_id": "S-1", "share_id": "S-1",`),
		"duplicate builtin note key":               dup(`"note": "`+sentinelNote+`",`, `"note": "`+sentinelNote+`", "note": "other",`),
		"duplicate extra field key":                gbReplaceOnce(t, string(gbPrinted(gbNoteDoc(map[string]any{"fields": []any{map[string]any{"name": "x", "type": "text", "value": "v"}}}))), `"name": "x",`, `"name": "x", "name": "y",`),
		"NaN in an unselected path":                dup(`"identity": null`, `"identity": NaN`),
		"Infinity in an unselected path":           dup(`"identity": null`, `"identity": Infinity`),
		"-Infinity in an unselected path":          dup(`"identity": null`, `"identity": -Infinity`),
		"float in an unselected path":              dup(`"revision": 1,`, `"revision": 12.5,`),
		"integral float":                           dup(`"revision": 1,`, `"revision": 12.0,`),
		"float overflowing to infinity":            dup(`"revision": 1,`, `"revision": 1e999,`),
		"huge integer":                             dup(`"revision": 1,`, `"revision": 1`+strings.Repeat("0", 5000)+","),
		"deep array in an unselected path":         dup(`"passkeys": null`, `"passkeys": `+strings.Repeat("[", 60000)+strings.Repeat("]", 60000)),
		"deep object in an unselected path":        dup(`"identity": null`, `"identity": `+strings.Repeat(`{"a":`, 60000)+"1"+strings.Repeat("}", 60000)),
		"deep top level":                           append(append(gbBytesOf('[', 200000), gbBytesOf(']', 200000)...), '\n'),
		"unterminated string":                      append(append([]byte{}, data[:len(data)-3]...), '"', '\n'),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			r := gbNoteRig(t)
			receipt := gbServed(t, r, core.SchemaMismatch, raw)
			gbNotIn(t, "the receipt", gbJSON(receipt), sentinelNote)
		})
	}
}

func gbBytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// Escapes of a lone or reversed surrogate: Go's decoder, like Python's, must not deliver a note it cannot represent.
func TestN5LoneSurrogateEscapesInTheNoteAreSchemaFailures(t *testing.T) {
	good := string(gbNoteGet(nil))
	for name, escaped := range map[string]string{"lone high surrogate escape": `a\ud800b`, "lone low surrogate escape": `a\udc00b`,
		"reversed surrogate pair escape": `\ude00\ud83d`, "high surrogate then a letter": `\ud83dx`} {
		t.Run(name, func(t *testing.T) {
			r := gbNoteRig(t)
			receipt := gbServed(t, r, core.SchemaMismatch, gbReplaceOnce(t, good, `"note": "`+sentinelNote+`"`, `"note": "`+escaped+`"`))
			gbNotIn(t, "the receipt", gbJSON(receipt), sentinelNote)
		})
	}
}

func TestN5MissingExtraAndMistypedSchemaPathsAreSchemaFailures(t *testing.T) {
	cases := map[string]map[string]any{}
	for _, key := range []string{"share_id", "item_id", "revision", "state", "type"} {
		cases["missing "+key] = map[string]any{key: nil}
	}
	for name, over := range map[string]map[string]any{
		"unknown top key": {"extra": 1}, "id int": {"item_id": 2}, "id empty": {"item_id": ""}, "id oversize": {"item_id": strings.Repeat("x", 513)},
		"share_id empty": {"share_id": ""}, "share_id int": {"share_id": 1}, "share_id null": {"share_id": "\x00null"},
		"state string": {"state": "Active"}, "type int": {"type": 5}, "type null": {"type": "\x00null"},
		"revision float": {"revision": 3.5}, "note int": {"note": 5}, "password not text": {"password": 5}, "urls not a list": {"urls": "x"},
		"fields dict": {"fields": map[string]any{}}, "passkeys dict": {"passkeys": map[string]any{}}, "attachments string": {"attachments": "x"},
		"identity string": {"identity": "x"}, "alias_mailboxes string": {"alias_mailboxes": "x"}, "skipped string": {"skipped": "1"},
		"skipped float": {"skipped": 0.5},
	} {
		cases[name] = over
	}
	for name, over := range cases {
		t.Run(name, func(t *testing.T) {
			r := gbNoteRig(t)
			doc := gbNoteDoc(nil)
			for k, v := range over {
				switch v {
				case nil:
					delete(doc, k)
				case "\x00null":
					doc[k] = nil
				default:
					doc[k] = v
				}
			}
			receipt := gbServed(t, r, core.SchemaMismatch, gbPrinted(doc))
			gbNotIn(t, "the receipt", gbJSON(receipt), sentinelNote)
		})
	}
}

func TestN5ValidVariationsAreAccepted(t *testing.T) {
	for name, over := range map[string]map[string]any{
		"optional keys": {"folder_id": "F-1", "alias": "alias@example.invalid", "alias_status": "enabled"},
		"every extra field kind": {"fields": []any{map[string]any{"name": "a", "value": "", "type": "text"},
			map[string]any{"name": "b", "value": "otpauth://x", "type": "totp"}, map[string]any{"name": "c", "value": "h", "type": "hidden"},
			map[string]any{"name": "d", "value": "-5", "type": "timestamp"}}},
		"richer unselected parts": {"passkeys": []any{map[string]any{"anything": []any{"goes", map[string]any{"here": 1}}}}, "skipped": 0,
			"identity": map[string]any{"full_name": "x"}, "attachments": []any{map[string]any{"anything": 1}}},
		"no attachments": {"attachments": []any{}},
	} {
		t.Run(name, func(t *testing.T) {
			r := gbNoteRig(t)
			r.cli.Faults["get"] = gbRaw(gbNoteGet(over))
			receipt := gbReadNoteKeep(r, nil)
			wantTriple(t, receipt, core.OK)
			if receipt["value"] != sentinelNote {
				t.Fatalf("%v", receipt)
			}
		})
	}
}

func TestN5KeyOrderAndWhitespaceDoNotMatter(t *testing.T) {
	doc := gbNoteDoc(nil)
	keys := make([]string, 0, len(doc))
	for k := range doc {
		keys = append(keys, k)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(keys)))
	var reordered strings.Builder
	reordered.WriteString("{\n")
	for i, k := range keys {
		v, _ := json.Marshal(doc[k])
		fmt.Fprintf(&reordered, "  %q: %s", k, v)
		if i < len(keys)-1 {
			reordered.WriteString(",")
		}
		reordered.WriteString("\n")
	}
	reordered.WriteString("}\n")
	compact, _ := json.Marshal(doc)
	for name, raw := range map[string][]byte{"reversed key order": []byte(reordered.String()), "compact": append(compact, '\n')} {
		t.Run(name, func(t *testing.T) {
			r := gbNoteRig(t)
			r.cli.Faults["get"] = gbRaw(raw)
			if got := gbReadNoteKeep(r, nil)["value"]; got != sentinelNote {
				t.Fatalf("value %v", got)
			}
		})
	}
}

func TestN5ASurrogatePairEscapeIsOneCharacterAndEscapesAreDecoded(t *testing.T) {
	good := string(gbNoteGet(nil))
	for _, c := range [][2]string{{`\ud83d\ude00`, "\U0001f600"}, {`\u00e9\n\t\"\\\/`, "\u00e9\n\t\"\\/"}, {`\u0000`, "\x00"}} {
		t.Run(c[0], func(t *testing.T) {
			r := gbNoteRig(t)
			r.cli.Faults["get"] = gbRaw(gbReplaceOnce(t, good, `"note": "`+sentinelNote+`"`, `"note": "`+c[0]+`"`))
			if got := gbReadNoteKeep(r, nil)["value"]; got != c[1] {
				t.Fatalf("value %q, want %q", got, c[1])
			}
		})
	}
}

// ---- N6: budgets ------------------------------------------------------------------------------------------------

const (
	gbItemBudget = 1024 * 1024
	gbValueCap   = 64 * 1024
)

// gbPadTo makes the printed item JSON exactly total bytes (ASCII padding in an unselected custom field).
func gbPadTo(t *testing.T, r *rig, total int) {
	t.Helper()
	doc := gbItem(r, "S-1", "I-2")
	set := func(n int) int {
		doc["fields"] = []any{map[string]any{"name": "pad", "value": strings.Repeat("p", n), "type": "text"}}
		return len(gbPrinted(doc))
	}
	base := set(0)
	if total < base {
		t.Fatalf("cannot pad to %d: base %d", total, base)
	}
	if got := set(total - base); got != total {
		t.Fatalf("padded to %d, want %d", got, total)
	}
}

func TestN6ItemJSONLargerThanTheNoteLimitButWithinItsOwnBudgetIsDelivered(t *testing.T) {
	r := gbNoteRig(t)
	gbPadTo(t, r, 200*1024)
	receipt := gbReadNoteKeep(r, nil)
	wantTriple(t, receipt, core.OK)
	if receipt["value"] != sentinelNote {
		t.Fatalf("%v", receipt)
	}
}

func TestN6ItemJSONExactlyAtTheBudgetIsDeliveredOneByteMoreIsNot(t *testing.T) {
	r := gbNoteRig(t)
	gbPadTo(t, r, gbItemBudget)
	if got := gbReadNoteKeep(r, nil)["value"]; got != sentinelNote {
		t.Fatalf("value %v", got)
	}
	gbPadTo(t, r, gbItemBudget+1)
	gbDenied(t, gbReadNote(r, nil), core.ResourceUnavailable)
}

func TestN6NoteExactlyAtTheValueLimitIsDeliveredOneByteMoreIsNot(t *testing.T) {
	type c struct {
		value string
		ok    bool
	}
	for i, tc := range []c{{strings.Repeat("n", gbValueCap), true}, {strings.Repeat("n", gbValueCap+1), false},
		{strings.Repeat("é", gbValueCap/2), true}, {strings.Repeat("é", gbValueCap/2) + "x", false},
		{strings.Repeat("\U0001f511", gbValueCap/4), true}, {strings.Repeat("\U0001f511", gbValueCap/4) + "x", false},
		{strings.Repeat("é", gbValueCap/2-1) + "xx", true}} {
		t.Run(fmt.Sprintf("%d_ok_%v", i, tc.ok), func(t *testing.T) {
			r := gbNoteRig(t)
			gbItem(r, "S-1", "I-2")["note"] = tc.value
			if tc.ok {
				if got := gbReadNoteKeep(r, nil)["value"]; got != tc.value {
					t.Fatalf("a note of %d bytes was not delivered", len(tc.value))
				}
			} else {
				gbDenied(t, gbReadNote(r, nil), core.ResourceUnavailable)
			}
		})
	}
}

func TestN6OversizeStdoutAndStderrDeliverNothing(t *testing.T) {
	good := gbNoteGet(nil)
	for name, fault := range map[string]contract.ProcessOutcome{
		"oversize stdout": gbRaw(gbBytesOf('x', gbItemBudget+1)), "oversize stderr": gbExit(0, string(good), strings.Repeat("e", 64*1024+1), true),
		"limit termination": gbEnded(contract.Limit, good, true), "timeout termination": gbEnded(contract.Timeout, good, true),
	} {
		t.Run(name, func(t *testing.T) {
			r := gbNoteRig(t)
			r.cli.Faults["get"] = fault
			gbDenied(t, gbReadNote(r, nil), core.ResourceUnavailable)
		})
	}
}

func TestN6StderrExactlyAtItsLimitIsWithinBudget(t *testing.T) {
	r := gbNoteRig(t)
	r.cli.Faults["get"] = gbExit(0, string(gbNoteGet(nil)), strings.Repeat("e", 64*1024), true)
	if got := gbReadNoteKeep(r, nil)["value"]; got != sentinelNote {
		t.Fatalf("value %v", got)
	}
}

func TestN6SmallerCoreLimitsApplyToBothBudgets(t *testing.T) {
	r := gbNoteRig(t)
	tap := &gbTap{inner: r.port}
	limits := contract.DefaultLimits()
	limits.ItemStdoutBytes, limits.ValueStdoutBytes = 4096, 64
	c := gbCore(r, func(o *core.Options) { o.Port, o.Limits = tap, limits })
	read := func() core.Receipt {
		return c.CallWith("read.note", map[string]any{"vault": "work", "item_id": "I-2"}, core.CallOptions{Untitled: true})
	}
	gbItem(r, "S-1", "I-2")["note"] = strings.Repeat("a", 64)
	if got := read()["value"]; got != strings.Repeat("a", 64) {
		t.Fatalf("value %v", got)
	}
	if reqs := tap.requests(); reqs[len(reqs)-1].StdoutBudget != 4096 {
		t.Fatalf("budget %d", reqs[len(reqs)-1].StdoutBudget)
	}
	gbItem(r, "S-1", "I-2")["note"] = strings.Repeat("a", 65)
	gbDenied(t, read(), core.ResourceUnavailable)
	gbItem(r, "S-1", "I-2")["note"] = "ok"
	gbPadTo(t, r, 4097)
	gbDenied(t, read(), core.ResourceUnavailable)
}

func TestN6TheCoreRechecksTheValueSizeAndAccountingAgainstItsOwnBudgets(t *testing.T) {
	r := gbNoteRig(t)
	cases := map[string]contract.PortResult{
		"value over the note limit with small consumption": gbNoteResult(strings.Repeat("n", gbValueCap+1), gbValueCap+1+100, nil),
		"multibyte value over the note limit":              gbNoteResult(strings.Repeat("é", gbValueCap/2+1), -1, nil),
		"stdout over the item budget":                      gbNoteResult("small", gbItemBudget+1, nil),
		"stderr over budget":                               gbNoteResult("small", -1, func(p *contract.PortResult) { p.ConsumedStderr = 64*1024 + 1 }),
	}
	for name, res := range cases {
		t.Run(name, func(t *testing.T) {
			c, _ := gbScripted(r, res)
			gbDenied(t, gbCall(r, c, "read.note", map[string]any{"vault": "work", "item_id": "I-2"}), core.ResourceUnavailable)
		})
	}
	exact := gbNoteResult(strings.Repeat("n", gbValueCap), gbItemBudget, func(p *contract.PortResult) { p.ConsumedStderr = 64 * 1024 })
	c, _ := gbScripted(r, exact)
	receipt := c.CallWith("read.note", map[string]any{"vault": "work", "item_id": "I-2"}, core.CallOptions{Untitled: true})
	if v, _ := receipt["value"].(string); len(v) != gbValueCap { // exactly at every budget is within them
		t.Fatalf("%v", receipt["outcome"])
	}
}

func TestN6ConsumptionCannotBeSmallerThanTheValueItClaimsToHaveRead(t *testing.T) {
	r := gbNoteRig(t)
	// a JSON document holding the value spells it as a string literal: at least its UTF-8 bytes plus two quotes
	for _, c := range []struct {
		name, value string
		consumed    int
	}{{"zero", "secret", 0}, {"one short", "secret", 5}, {"multibyte as chars", "ééé", 3}, {"equal to the value", "secret", 6},
		{"value plus one", "secret", 7}, {"empty value, no output", "", 0}, {"empty value, one byte", "", 1}} {
		t.Run(c.name, func(t *testing.T) {
			core1, _ := gbScripted(r, gbNoteResult(c.value, c.consumed, nil))
			gbDenied(t, gbCall(r, core1, "read.note", map[string]any{"vault": "work", "item_id": "I-2"}), core.SchemaMismatch)
			lost, _ := gbScripted(r, gbNoteResult(c.value, c.consumed, func(p *contract.PortResult) { p.Contained = false }))
			gbDenied(t, gbCall(r, lost, "read.note", map[string]any{"vault": "work", "item_id": "I-2"}), core.UpstreamUnavailable)
		})
	}
	for _, c := range []struct {
		value    string
		consumed int
	}{{"secret", 8}, {"", 2}, {"ééé", 8}} { // the smallest consumption that can hold the literal
		ok, _ := gbScripted(r, gbNoteResult(c.value, c.consumed, nil))
		receipt := ok.CallWith("read.note", map[string]any{"vault": "work", "item_id": "I-2"}, core.CallOptions{Untitled: true})
		if receipt["value"] != c.value {
			t.Fatalf("%q consumed %d: %v", c.value, c.consumed, receipt)
		}
	}
}

// Python: lone surrogates, which a Go string cannot hold; invalid UTF-8 is the same defect.
func TestN6UnrepresentableOrNonTextValuesAreSchemaFailures(t *testing.T) {
	r := gbNoteRig(t)
	for i, value := range []string{"\xed\xa0\x80", "ok\xed\xb0\x80", "x\xff\xfey"} {
		t.Run(fmt.Sprint("text", i), func(t *testing.T) {
			c, _ := gbScripted(r, gbNoteResult(value, 100, nil))
			gbDenied(t, gbCall(r, c, "read.note", map[string]any{"vault": "work", "item_id": "I-2"}), core.SchemaMismatch)
			lost, _ := gbScripted(r, gbNoteResult(value, 100, func(p *contract.PortResult) { p.Contained = false }))
			gbDenied(t, gbCall(r, lost, "read.note", map[string]any{"vault": "work", "item_id": "I-2"}), core.UpstreamUnavailable)
		})
	}
	for i, value := range []any{nil, 5, []byte("secret"), []string{"x"}} {
		t.Run(fmt.Sprint("type", i), func(t *testing.T) {
			c, _ := gbScripted(r, gbNoteResult(value, 100, nil))
			gbDenied(t, gbCall(r, c, "read.note", map[string]any{"vault": "work", "item_id": "I-2"}), core.SchemaMismatch)
		})
	}
}

func TestN6OtherCompletionsNeverExposeAValue(t *testing.T) {
	r := gbNoteRig(t)
	for _, c := range [][2]string{{"malformed", "exited"}, {"unclassified", "exited"}, {"unresolved", "exited"}, {"scope_mismatch", "exited"},
		{"qualified_success", "limit"}, {"qualified_success", "timeout"}, {"qualified_success", "spawn_failed"}, {"something-new", "exited"}} {
		t.Run(c[0]+"/"+c[1], func(t *testing.T) {
			res := contract.PortResult{Completion: c[0], Termination: c[1], Contained: true, ConsumedStdout: 150, Value: gbPass}
			core1, _ := gbScripted(r, res)
			receipt := gbCall(r, core1, "read.note", map[string]any{"vault": "work", "item_id": "I-2"})
			if _, has := receipt["value"]; has || receipt["outcome"] == "ok" {
				t.Fatalf("%v", receipt)
			}
			gbNotIn(t, "the receipt", gbJSON(receipt), gbPass)
		})
	}
}

// ---- N7: process failures ----------------------------------------------------------------------------------------

func TestN7SpawnFailureAndRunnerExceptionAreUpstreamWithoutText(t *testing.T) {
	r := gbNoteRig(t)
	r.cli.Faults["get"] = gbEnded(contract.SpawnFailed, nil, false)
	gbDenied(t, gbReadNote(r, nil), core.UpstreamUnavailable)
	r.cli.OnCall = func(verb string) {
		if verb == "get" {
			panic("EXC-SENTINEL " + sentinelNote)
		}
	}
	receipt := gbReadNote(r, nil)
	gbDenied(t, receipt, core.UpstreamUnavailable)
	gbNotIn(t, "the receipt", gbJSON(receipt), "EXC-SENTINEL", "panic")
}

// Python told session, permission and item-not-resolved failures apart by the reference adapter's stderr lines. The community
// contract has no error classes: every failed process is upstream_unavailable. What the core does with a class the port names
// is checked through a scripted port.
func TestN7UnclassifiedAndClassifiedErrors(t *testing.T) {
	good := string(gbNoteGet(nil))
	for name, fault := range map[string]contract.ProcessOutcome{
		"exit 7": gbExit(7, "", "???", true), "exit 1, a session line": gbExit(1, "", "FAKE_SESSION_LOCKED\n", true),
		"exit 1, a permission line": gbExit(1, "", "FAKE_PERMISSION_DENIED\n", true), "exit 1, an item line": gbExit(1, "", "FAKE_ITEM_NOT_IN_SHARE\n", true),
		"exit 1, another line": gbExit(1, "", "FAKE_OTHER_FAILURE\n", true), "exit 2 with a valid document": gbExit(2, good, "", true),
	} {
		t.Run(name, func(t *testing.T) {
			r := gbNoteRig(t)
			r.cli.Faults["get"] = fault
			receipt := gbReadNote(r, nil)
			gbDenied(t, receipt, core.UpstreamUnavailable)
			gbNotIn(t, "the receipt", gbJSON(receipt), sentinelNote)
		})
	}
	r := gbNoteRig(t)
	k := live.CommunityContract()
	k.ErrorClasses = []contract.ErrorClass{{ClassID: "session_locked", Category: "session", ExitCode: 1}, {ClassID: "permission_denied", Category: "permission", ExitCode: 1},
		{ClassID: "field_missing", Category: "item_not_resolved", ExitCode: 1}, {ClassID: "fake_other_failure", Category: "other", ExitCode: 1}}
	for class, want := range map[string]core.Triple{"session_locked": core.SessionUnavailable, "permission_denied": core.PermissionDenied,
		"field_missing": core.FieldMissing, "fake_other_failure": core.UpstreamUnavailable, "unknown_class": core.UpstreamUnavailable} {
		t.Run("class "+class, func(t *testing.T) {
			id := class
			port := newScripted(contract.PortResult{Completion: contract.QualifiedError, Termination: contract.Exited, Contained: true, ErrorClass: &id,
				Dispatch: contract.Started})
			c := gbCore(r, func(o *core.Options) { o.Port, o.Contracts = port, []*contract.Contract{k} })
			gbDenied(t, gbCall(r, c, "read.note", map[string]any{"vault": "work", "item_id": "I-2"}), want)
		})
	}
}

func TestN7ContainmentFollowsTheValidatedReadRule(t *testing.T) {
	r := gbNoteRig(t)
	lostOK := gbRaw(gbNoteGet(nil))
	lostOK.Contained = false
	r.cli.Faults["get"] = lostOK
	if got := gbReadNoteKeep(r, nil)["value"]; got != sentinelNote { // exited within limits and fully validated
		t.Fatalf("value %v", got)
	}
	for name, fault := range map[string]contract.ProcessOutcome{
		"garbage": gbRaw([]byte("garbage\n")), "timeout": gbEnded(contract.Timeout, nil, false), "limit": gbEnded(contract.Limit, []byte("{}\n"), false),
		"oversize": gbRaw(gbBytesOf('x', gbItemBudget+1)), "exit 1": gbExit(1, "", "FAKE_SESSION_LOCKED\n", false),
		"spawn failed": gbEnded(contract.SpawnFailed, nil, false),
	} {
		t.Run(name, func(t *testing.T) {
			fault.Contained = false
			r.cli.Faults["get"] = fault
			gbDenied(t, gbReadNote(r, nil), core.UpstreamUnavailable)
		})
	}
}

func TestN7ALostProcessNeverVouchesForAWrongItem(t *testing.T) {
	r := gbNoteRig(t)
	for name, over := range map[string]map[string]any{"foreign": {"item_id": "I-9"}, "wrong type": {"type": "login", "password": gbPass}} {
		t.Run(name, func(t *testing.T) {
			fault := gbRaw(gbNoteGet(over))
			fault.Contained = false
			r.cli.Faults["get"] = fault
			gbDenied(t, gbReadNote(r, nil), core.UpstreamUnavailable)
		})
	}
}

func TestN7NothingIsRetriedAndOnlyTheJSONViewFormEverRuns(t *testing.T) {
	r := gbNoteRig(t)
	for name, fault := range map[string]contract.ProcessOutcome{
		"timeout": gbEnded(contract.Timeout, nil, true), "garbage": gbRaw([]byte("garbage")), "spawn failed": gbEnded(contract.SpawnFailed, nil, true),
		"exit 1 field": gbExit(1, "", "FAKE_FIELD_MISSING\n", true), "exit 1 session": gbExit(1, "", "FAKE_SESSION_LOCKED\n", true),
	} {
		t.Run(name, func(t *testing.T) {
			r.cli.Calls = nil
			r.cli.Faults["get"] = fault
			gbReadNote(r, nil)
			gbVerbs(t, r.cli, "vaults", "get") // the one item read: no retry
		})
	}
	r.cli.Calls = nil
	r.cli.Faults["get"] = gbExit(1, "", "FAKE_SESSION_LOCKED\n", true)
	gbReadNote(r, nil)
	gbReadNote(r, nil)
	for _, c := range r.cli.Calls {
		if fakecli.Verb(c.Argv) == "get" {
			gbEqual(t, c.Argv, gbGetNote)
		}
		gbNotIn(t, "argv", strings.Join(c.Argv, " "), "--field")
	}
}

// ---- the call deadline binds after the port returns -------------------------------------------------------------

func gbDeadline(r *rig, result contract.PortResult, advance time.Duration) (core.Receipt, *scriptedPort) {
	c, port := gbScripted(r, result)
	port.OnCall = func(int, contract.PortRequest) { r.clock.Advance(advance) }
	return c.CallWith("read.note", map[string]any{"vault": "work", "item_id": "I-2"}, core.CallOptions{Untitled: true}), port
}

func TestN7ALateFullyQualifiedNoteDeliversNothing(t *testing.T) {
	r := gbNoteRig(t)
	receipt, port := gbDeadline(r, gbNoteResult(gbNote, -1, nil), 61*time.Second)
	gbDenied(t, receipt, core.ResourceUnavailable)
	gbEqual(t, len(port.Requests), 1)
}

func TestN7TheDeadlineIsExclusiveAtRemainingZero(t *testing.T) {
	r := gbNoteRig(t)
	receipt, port := gbDeadline(r, gbNoteResult(gbNote, -1, nil), 59*time.Second+999*time.Millisecond)
	if receipt["outcome"] != "ok" || receipt["value"] != gbNote || port.Requests[0].Role != "note" {
		t.Fatalf("%v", receipt)
	}
	late, _ := gbDeadline(r, gbNoteResult(gbNote, -1, nil), 60*time.Second)
	gbDenied(t, late, core.ResourceUnavailable)
}

func TestN7ALateNoteThatAlsoLostContainmentKeepsTheContainmentPrecedence(t *testing.T) {
	r := gbNoteRig(t)
	receipt, _ := gbDeadline(r, gbNoteResult(gbNote, -1, func(p *contract.PortResult) { p.Contained = false }), 61*time.Second)
	gbDenied(t, receipt, core.UpstreamUnavailable)
}

func TestN7ThePortRequestCarriesTheBoundIDsAndAPositiveAllowance(t *testing.T) {
	r := gbNoteRig(t)
	receipt, port := gbDeadline(r, gbNoteResult(gbNote, -1, nil), 0) // an on-time read legitimately delivers the note
	wantTriple(t, receipt, core.OK)
	if len(port.Requests) != 1 {
		t.Fatalf("%d requests", len(port.Requests))
	}
	q := port.Requests[0]
	if q.Role != "note" || q.ShareID != "S-1" || *q.VaultID != "V-1" || *q.ItemID != "I-2" || *q.SelectorID != "note.body" {
		t.Fatalf("%+v", q)
	}
	if q.StdoutBudget != 1024*1024 || q.StderrBudget != 64*1024 || q.Remaining <= 0 || q.Remaining > 60*time.Second {
		t.Fatalf("%+v", q)
	}
}

// ---- N9: eligibility ---------------------------------------------------------------------------------------------

func TestN9NoContractListingReadNoteNoHostNoPortOrTwoContractsIsCapabilityDisabled(t *testing.T) {
	r := gbNoteRig(t)
	two := live.CommunityContract()
	two.ID = "other-v0"
	mismatch := live.CommunityContract()
	mismatch.PlatformPin = [2]string{"other-os", "other-cpu"}
	pat := live.CommunityContract()
	pat.SessionTypes = map[string]bool{"pat": true}
	for name, mutate := range map[string]func(*core.Options){
		"no host identity": func(o *core.Options) { o.Host = nil }, "no port": func(o *core.Options) { o.Port = nil },
		"no contract":                func(o *core.Options) { o.Contracts = nil },
		"contract without read.note": func(o *core.Options) { o.Contracts = []*contract.Contract{gbContract("read.note")} },
		"two eligible contracts":     func(o *core.Options) { o.Contracts = []*contract.Contract{live.CommunityContract(), two} },
		"platform mismatch":          func(o *core.Options) { o.Contracts = []*contract.Contract{mismatch} },
		"session type not covered":   func(o *core.Options) { o.Contracts = []*contract.Contract{pat} },
	} {
		t.Run(name, func(t *testing.T) {
			receipt := gbCall(r, gbCore(r, mutate), "read.note", map[string]any{"vault": "work", "item_id": "I-2"})
			gbDenied(t, receipt, core.Disabled)
			gbKeys(t, receipt, gbBareKeys...)
		})
	}
	gbNoCalls(t, r.cli)
}

func TestN9ANoteReadNeedsNoSelectorTokenAndALoginSelectorMapDoesNotEnableIt(t *testing.T) {
	r := gbNoteRig(t)
	k := live.CommunityContract()
	k.SelectorMap = map[string]string{}
	c := gbCore(r, func(o *core.Options) { o.Contracts = []*contract.Contract{k} })
	args := map[string]any{"vault": "work", "item_id": "I-2"}
	wantTriple(t, gbCall(r, c, "read.note", args), core.OK) // the JSON path has no field token
	gbDenied(t, gbCall(r, c, "read.login", map[string]any{"vault": "work", "item_id": "I-1", "field": "login.password"}), core.Disabled)
	noNote := gbCore(r, func(o *core.Options) { o.Contracts = []*contract.Contract{gbContract("read.note")} })
	gbDenied(t, gbCall(r, noNote, "read.note", args), core.Disabled)
}

func TestN9StatusEnabledFollowsTheContractOperations(t *testing.T) {
	r := gbNoteRig(t)
	scope := r.core.Call("status", map[string]any{})["scope"].(map[string]any)["work"].(map[string]any)
	ops := scope["operations"].(map[string]any)
	gbEqual(t, ops["read.note"].(map[string]any)["enabled"], true)
	gbEqual(t, scope["read"].(map[string]any)["note.body"], map[string]any{"enabled": true})
	noNote := gbCore(r, func(o *core.Options) { o.Contracts = []*contract.Contract{gbContract("read.note")} })
	scope = noNote.Call("status", map[string]any{})["scope"].(map[string]any)["work"].(map[string]any)
	ops = scope["operations"].(map[string]any)
	gbEqual(t, ops["read.note"].(map[string]any)["enabled"], false)
	gbEqual(t, scope["read"].(map[string]any)["note.body"], map[string]any{"enabled": false})
	gbEqual(t, ops["read.login"].(map[string]any)["enabled"], true) // login enablement is independent
	gbEqual(t, scope["read"].(map[string]any)["login.password"], map[string]any{"enabled": true})
	onlyNote := gbCore(r, func(o *core.Options) { o.Contracts = []*contract.Contract{gbContractOnly("read.note")} })
	scope = onlyNote.Call("status", map[string]any{})["scope"].(map[string]any)["work"].(map[string]any)
	got := map[string]any{}
	for k, v := range scope["operations"].(map[string]any) {
		got[k] = v.(map[string]any)["enabled"]
	}
	gbEqual(t, got, map[string]any{"discover": false, "read.login": false, "read.note": true})
}

func TestN9StatusForANoteOnlyVaultListsNoLoginOperation(t *testing.T) {
	r := gbNoteRig(t)
	g := gbDefault()
	g.workRead, g.homeRead = []string{"note.body"}, []string{}
	r.gbUseConfig(g)
	scope := r.core.Call("status", map[string]any{})["scope"].(map[string]any)
	gbEqual(t, gbOpNames(t, scope, "work"), []string{"discover", "read.note"})
	gbEqual(t, gbOpNames(t, scope, "home"), []string{"alias.contact_list", "alias.list", "alias.mailboxes", "discover"})
}

// ---- N9: journeys -----------------------------------------------------------------------------------------------

// Python ran the registered tool handler and a synthetic HTTP consumer with a mock transport; the tool table and the consumer
// belong to the MCP stage. The core's part is checked here: a correct read delivers the note, every refusal delivers nothing
// and only item reads ran.
func TestN9ACorrectNoteGets200AWrongOne401AndARefusedReadNeverReachesTheTransport(t *testing.T) {
	r := gbNoteRig(t)
	gbItem(r, "S-1", "I-2")["note"] = "NOTE-API-TOKEN-1\nsecond line"
	receipt := gbReadNoteKeep(r, nil)
	wantTriple(t, receipt, core.OK)
	if receipt["value"] != "NOTE-API-TOKEN-1\nsecond line" {
		t.Fatalf("%v", receipt)
	}
	gbNotIn(t, "the receipt", gbJSON(gbWithout(receipt, "value")), "NOTE-API-TOKEN")
	for _, c := range [][2]string{{"ghost", "I-2"}, {"work", "I-1"}, {"work", "nope"}, {"home", "I-5"}} {
		t.Run(c[0]+"/"+c[1], func(t *testing.T) {
			refused := gbReadNote(r, map[string]any{"vault": c[0], "item_id": c[1]})
			if refused["outcome"] == "ok" {
				t.Fatalf("%v", refused)
			}
		})
	}
	for _, v := range r.cli.Verbs() { // the only things that ran are the vault check and the item reads
		if v != "vaults" && v != "get" {
			t.Fatalf("verb %q ran", v)
		}
	}
}

func TestN9LoginAndDiscoveryJourneysAreUnchangedBesideTheNoteTool(t *testing.T) {
	r := gbNoteRig(t)
	read := r.core.CallWith("read.login", map[string]any{"vault": "work", "item_id": "I-1", "field": "login.password"}, core.CallOptions{Untitled: true})
	wantTriple(t, read, core.OK)
	if read["value"] != sentinelPassword {
		t.Fatalf("%v", read)
	}
	found := r.call("discover", map[string]any{"mode": "enumerate", "vaults": []any{"work"}, "projection": "id_type", "limit": 10})
	wantTriple(t, found, core.Found)
	var ids []string
	for _, m := range found["matches"].([]map[string]any) {
		ids = append(ids, m["id"].(string))
	}
	sort.Strings(ids)
	gbEqual(t, ids, []string{"I-1", "I-2"})
	gbVerbs(t, r.cli, "vaults", "get", "vaults", "list")
	gbEqual(t, r.cli.Calls[1].Argv, []string{exe, "pass", "items", "get", "--output=json", "--", "S-1/I-1"}) // the login read is the selected item's JSON
}

// ---- N9: concurrency (fake concurrency only) -----------------------------------------------------------------------

func gbRawNote(r *rig) core.Receipt { return gbReadNoteKeep(r, nil) }

// gbGated is a rig whose port holds the first request.
func gbGated(t *testing.T) (*rig, *gbGate) {
	t.Helper()
	r := gbNoteRig(t)
	g := newGbGate(r.port, 0)
	r.port = g
	r.rebuild()
	return r, g
}

func gbSetDir(r *rig, dir string, g gbCfg) {
	g.directory = dir
	r.gbUseConfig(g)
}

func TestN9ConfigChangesWhileWaitingForTheSlotAreRefusedBeforeThePortCall(t *testing.T) {
	remap := func(key, value string) func(*rig) {
		return func(r *rig) {
			doc := gbDefault().doc()
			doc["vaults"].(map[string]any)["work"].(map[string]any)[key] = value
			r.writeConfig(doc)
		}
	}
	cases := []struct {
		name   string
		change func(*rig)
		want   core.Triple
	}{
		{"share remapped", remap("share_id", "S-9"), core.ScopeDenied},
		{"vault id remapped", remap("vault_id", "V-9"), core.ScopeDenied},
		{"note permission removed", func(r *rig) { g := gbDefault(); g.workRead = []string{"login.password"}; r.gbUseConfig(g) }, core.ScopeDenied},
		{"vault removed", func(r *rig) {
			doc := gbDefault().doc()
			delete(doc["vaults"].(map[string]any), "work")
			r.writeConfig(doc)
		}, core.ScopeDenied},
		{"session directory changed", func(r *rig) { gbSetDir(r, "/syn/d9", gbDefault()) }, core.Disabled},
		{"session type changed", func(r *rig) { g := gbDefault(); g.sessionType = "pat"; r.gbUseConfig(g) }, core.Disabled},
		{"file invalid", func(r *rig) { writeConfigRaw(r.t, r.cfgPath, []byte("{")) }, core.Disabled},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, gate := gbGated(t)
			a := gbGo(func() core.Receipt { return gbRawNote(r) })
			gate.waitEntered(t)
			b := gbGo(func() core.Receipt { return gbRawNote(r) }) // waits for the /syn/d1 slot, bound to the old file
			time.Sleep(150 * time.Millisecond)
			c.change(r)
			close(gate.release)
			wantTriple(t, a.wait(t), core.OK)
			gbDenied(t, b.wait(t), c.want)
			if n := gate.count(); n != 1 {
				t.Fatalf("%d port requests: the waiting read must not reach the port", n)
			}
		})
	}
}

func TestN9ANoteReadOnANewDirectoryCompletesWhileTheOldDirectoryReadIsBlocked(t *testing.T) {
	r, gate := gbGated(t)
	a := gbGo(func() core.Receipt { return gbRawNote(r) })
	gate.waitEntered(t)
	gbSetDir(r, "/syn/d2", gbDefault())
	wantTriple(t, gbReadNote(r, nil), core.OK)
	if gate.directory(1) != "/syn/d2" {
		t.Fatalf("directory %q", gate.directory(1))
	}
	if !a.alive() {
		t.Fatal("the blocked read ended")
	}
	gbSetDir(r, "/syn/d1", gbDefault())
	c := gbGo(func() core.Receipt { return gbRawNote(r) })
	time.Sleep(300 * time.Millisecond)
	if n := gate.count(); n != 2 {
		t.Fatalf("%d port requests: C waits behind A on the same declared directory", n)
	}
	close(gate.release)
	wantTriple(t, a.wait(t), core.OK)
	wantTriple(t, c.wait(t), core.OK)
}

func TestN9FifthConcurrentCallIsRefusedAndSlotsAreReleasedAfterwards(t *testing.T) {
	r, gate := gbGated(t)
	calls := []*gbBg{gbGo(func() core.Receipt { return gbRawNote(r) })}
	gate.waitEntered(t)
	for i := 0; i < 3; i++ {
		calls = append(calls, gbGo(func() core.Receipt { return gbRawNote(r) }))
	}
	time.Sleep(300 * time.Millisecond)
	gbDenied(t, gbReadNote(r, nil), core.ResourceUnavailable)
	if n := gate.count(); n != 1 {
		t.Fatalf("%d port requests", n)
	}
	close(gate.release)
	for _, c := range calls {
		wantTriple(t, c.wait(t), core.OK)
	}
	wantTriple(t, gbReadNote(r, nil), core.OK)
}

func TestN9SlotWaitExpiryForANoteRead(t *testing.T) {
	r, gate := gbGated(t)
	limits := contract.DefaultLimits()
	limits.WallClock = 400 * time.Millisecond
	c := gbCore(r, func(o *core.Options) { o.Port, o.Limits = gate, limits })
	args := map[string]any{"vault": "work", "item_id": "I-2"}
	a := gbGo(func() core.Receipt { return c.CallWith("read.note", args, core.CallOptions{Untitled: true}) })
	gate.waitEntered(t)
	started := time.Now()
	gbDenied(t, gbCall(r, c, "read.note", args), core.ResourceUnavailable)
	if time.Since(started) < 300*time.Millisecond {
		t.Fatalf("refused after %v", time.Since(started))
	}
	if n := gate.count(); n != 1 {
		t.Fatalf("%d port requests", n)
	}
	close(gate.release)
	a.wait(t)
}

func TestN9LoginDiscoveryAndNoteReadsShareTheSameDirectorySlotAndCap(t *testing.T) {
	r, gate := gbGated(t)
	a := gbGo(func() core.Receipt {
		return r.core.Call("discover", map[string]any{"mode": "enumerate", "vaults": []any{"work"}, "projection": "id_type", "limit": 50})
	})
	gate.waitEntered(t)
	b := gbGo(func() core.Receipt { return gbRawNote(r) })
	time.Sleep(300 * time.Millisecond)
	if n := gate.count(); n != 1 {
		t.Fatalf("%d port requests: the note read waits behind the discovery on /syn/d1", n)
	}
	close(gate.release)
	wantTriple(t, a.wait(t), core.Found)
	wantTriple(t, b.wait(t), core.OK)
}

// ---- N8: leak sweep ----------------------------------------------------------------------------------------------

// gbLeakDrive makes one call per kind of outcome with every unselected sentinel present in the fake's data.
func gbLeakDrive(t *testing.T, r *rig) []core.Receipt {
	doc := gbItem(r, "S-1", "I-2")
	doc["name"] = gbTitle
	doc["fields"] = []any{map[string]any{"name": "note", "value": gbCustom, "type": "text"}, map[string]any{"name": "otp", "value": gbTotp, "type": "totp"}}
	doc["attachments"] = []any{map[string]any{"id": "ATT-1", "name": gbAttach}}
	r.cli.AddItem(fakecli.SeedLogin("S-1", "L-1", map[string]any{"name": gbTitle, "username": gbUser, "email": gbEmail, "password": gbPass, "totp": gbTotp}))
	var out []core.Receipt
	out = append(out, gbReadNoteKeep(r, nil))
	doc["note"] = ""
	out = append(out, gbReadNoteKeep(r, nil)) // empty builtin, custom `note` field present
	doc["note"] = sentinelNote
	out = append(out, gbReadNoteKeep(r, map[string]any{"item_id": "L-1"})) // wrong type, carries login secrets
	good := string(gbNoteGet(nil))
	foreign := gbNoteDoc(map[string]any{"share_id": "S-9"})
	for _, fault := range []contract.ProcessOutcome{
		gbRaw(gbPrinted(foreign)),
		gbRaw([]byte(strings.Replace(good, `"urls": null`, `"urls": null, "urls": null`, 1))),
		gbRaw([]byte(good + "trailing " + gbPass)),
		gbExit(1, good, "FAKE_OTHER_FAILURE "+gbStderr+"\n", true),
		gbRaw(gbBytesOf('x', gbItemBudget+1)),
		gbEnded(contract.Timeout, []byte(good), true),
		gbEnded(contract.Exited, []byte("{"+gbTitle), false),
	} {
		r.cli.Faults["get"] = fault
		out = append(out, gbReadNoteKeep(r, nil))
	}
	r.cli.OnCall = func(verb string) {
		if verb == "get" {
			r.cli.OnCall = nil
			panic(good)
		}
	}
	out = append(out, gbReadNoteKeep(r, nil))
	out = append(out, gbReadNoteKeep(r, map[string]any{"reason": "REASON-SENTINEL " + gbTotp}))
	return out
}

func TestN8UnselectedSentinelsAreAbsentFromReceiptsLogsArgvAndReprs(t *testing.T) {
	r := gbNoteRig(t)
	receipts := gbLeakDrive(t, r)
	var values []any
	var bare []core.Receipt
	for _, rc := range receipts {
		if rc["outcome"] == "ok" {
			values = append(values, rc["value"])
		}
		bare = append(bare, gbWithout(rc, "value"))
		if rc["outcome"] == "ok" {
			gbKeys(t, rc, gbReadKeys...)
		} else {
			gbKeys(t, rc, gbBareKeys...)
		}
	}
	gbEqual(t, values, []any{sentinelNote, "", sentinelNote})
	text := map[string]string{"receipts": gbJSON(bare), "argv": gbArgvText(r.cli), "value fields": gbJSON(values[1:2])}
	for where, shown := range text {
		gbNotIn(t, where, shown, append(append([]string{}, gbUnselected...), "REASON-SENTINEL")...)
	}
	gbNotIn(t, "receipts and argv", text["receipts"]+text["argv"], sentinelNote)
}

func gbNoteRequest(over func(*contract.PortRequest)) contract.PortRequest {
	item, selector, vault := "I-2", "note.body", "V-1"
	q := contract.PortRequest{Contract: live.CommunityContract(), Role: "note", Executable: exe, SessionDirectory: "/syn/d1", ShareID: "S-1",
		ItemID: &item, SelectorID: &selector, StdoutBudget: 1 << 20, StderrBudget: 1 << 16, Remaining: 5 * time.Second, VaultID: &vault}
	if over != nil {
		over(&q)
	}
	return q
}

func TestN8AdapterResultsAndProcessOutcomesCarryAndShowOnlyTheNote(t *testing.T) {
	r := gbNoteRig(t)
	doc := gbItem(r, "S-1", "I-2")
	doc["name"], doc["fields"] = gbTitle, []any{map[string]any{"name": "note", "value": gbCustom, "type": "text"}, map[string]any{"name": "otp", "value": gbTotp, "type": "totp"}}
	doc["attachments"] = []any{map[string]any{"id": "ATT-1", "name": gbAttach}}
	res := r.port.Execute(gbNoteRequest(nil))
	if res.Completion != contract.QualifiedSuccess || res.Value != sentinelNote || res.Records != nil || res.ErrorClass != nil {
		t.Fatalf("%+v", res)
	}
	// Python's dataclass reprs hide the value and the stdout; a Go struct prints its fields, so the unselected sentinels are what is checked
	gbNotIn(t, "the result", fmt.Sprintf("%+v", res), gbUnselected...)
	gbNotIn(t, "the request", fmt.Sprintf("%+v", gbNoteRequest(nil)), gbUnselected...)
}

// Python compared the attribute names of the core and the port before and after a call; Go has no such registry, so what a
// call leaves in the printed state of the core and the adapter is checked for a sentinel.
func TestN8NoComponentRetainsTheDocumentOrTheNoteAfterACall(t *testing.T) {
	r := gbNoteRig(t)
	doc := gbItem(r, "S-1", "I-2")
	doc["name"], doc["fields"] = gbTitle, []any{map[string]any{"name": "note", "value": gbCustom, "type": "text"}}
	wantTriple(t, gbReadNoteKeep(r, nil), core.OK)
	gbReadNote(r, map[string]any{"item_id": "I-1"}) // a wrong-type item as well
	retained := fmt.Sprintf("%+v %+v", r.core, r.port)
	gbNotIn(t, "the retained state", retained, append(append([]string{}, gbUnselected...), sentinelNote)...)
}

func TestN8EveryFailedResultCarriesNoValueAndNoText(t *testing.T) {
	good := string(gbNoteGet(nil))
	wrong := gbNoteGet(map[string]any{"type": "login", "password": gbPass})
	for name, fault := range map[string]contract.ProcessOutcome{
		"garbage": gbRaw([]byte("garbage\n")), "exit 1": gbExit(1, "", "X "+gbStderr+"\n", true), "timeout": gbEnded(contract.Timeout, nil, true),
		"oversize": gbRaw(gbBytesOf('x', gbItemBudget+1)), "wrong type": gbRaw(wrong), "exit with a document": gbExit(1, good, gbStderr, true),
	} {
		t.Run(name, func(t *testing.T) {
			r := gbNoteRig(t)
			r.cli.Faults["get"] = fault
			res := r.port.Execute(gbNoteRequest(nil))
			if res.Value != nil {
				t.Fatalf("a value in a failed result: %+v", res)
			}
			gbNotIn(t, "the result", fmt.Sprintf("%+v", res), append(append([]string{}, gbUnselected...), sentinelNote)...)
		})
	}
	r := gbNoteRig(t)
	r.cli.OnCall = func(verb string) {
		if verb == "get" {
			panic(sentinelNote)
		}
	}
	res := r.port.Execute(gbNoteRequest(nil))
	gbNotIn(t, "the result", fmt.Sprintf("%+v", res), sentinelNote)
}

// ---- the adapter boundary ----------------------------------------------------------------------------------------

func TestN3TheAdapterRefusesARequestItsContractOrSelectorDoesNotAllowWithoutRunningAnything(t *testing.T) {
	r := gbNoteRig(t)
	none := func(q *contract.PortRequest) { q.ItemID = nil }
	empty := func(q *contract.PortRequest) { e := ""; q.ItemID = &e }
	for name, over := range map[string]func(*contract.PortRequest){
		"contract without read.note":   func(q *contract.PortRequest) { q.Contract = gbContract("read.note") },
		"selector is a login selector": func(q *contract.PortRequest) { s := "login.password"; q.SelectorID = &s },
		"selector missing":             func(q *contract.PortRequest) { q.SelectorID = nil },
		"item id missing":              none, "item id empty": empty,
		"share id empty":   func(q *contract.PortRequest) { q.ShareID = "" },
		"executable empty": func(q *contract.PortRequest) { q.Executable = "" },
	} {
		t.Run(name, func(t *testing.T) {
			res := r.port.Execute(gbNoteRequest(over))
			if res.Completion != contract.Unclassified || res.Termination != contract.SpawnFailed || res.Value != nil {
				t.Fatalf("%+v", res)
			}
		})
	}
	gbNoCalls(t, r.cli) // nothing may be run for a request the adapter refuses
}

// Python: scope_mismatch for all three. The community adapter refuses a request with no vault id before it runs anything
// (unclassified, spawn_failed); a vault id that is not the share's is checked against `vaults list` (scope_mismatch).
func TestN3WithoutABoundVaultIDTheReturnedItemCannotBeBoundAndIsNotDelivered(t *testing.T) {
	r := gbNoteRig(t)
	for name, c := range map[string]struct {
		vault      *string
		completion string
	}{"none": {nil, contract.Unclassified}, "empty": {gbStrp(""), contract.Unclassified}, "the other vault": {gbStrp("V-2"), contract.ScopeMismatch}} {
		t.Run(name, func(t *testing.T) {
			res := r.port.Execute(gbNoteRequest(func(q *contract.PortRequest) { q.VaultID = c.vault }))
			if res.Completion != c.completion || res.Value != nil {
				t.Fatalf("%+v", res)
			}
		})
	}
}

func gbStrp(s string) *string { return &s }

func TestN3TheReturnedItemIsBoundToTheRequestsIDsNotToTheConfiguration(t *testing.T) {
	r := gbNoteRig(t)
	for name, over := range map[string]func(*contract.PortRequest){
		"another item": func(q *contract.PortRequest) { q.ItemID = gbStrp("I-1") }, "another share": func(q *contract.PortRequest) { q.ShareID = "S-2" },
		"a padded id": func(q *contract.PortRequest) { q.ItemID = gbStrp("I-2 ") },
	} {
		t.Run(name, func(t *testing.T) {
			res := r.port.Execute(gbNoteRequest(over))
			if res.Value != nil || res.Completion == contract.QualifiedSuccess {
				t.Fatalf("%+v", res)
			}
		})
	}
}
