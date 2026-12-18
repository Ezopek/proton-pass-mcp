//go:build linux || darwin

package mcp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
)

// Translation of tests/test_server_management.py: the management tools through the real server, the real core and the real
// adapter over the fake community CLI.

type args = map[string]any

func mustArgv(t *testing.T, argv []string, err error) []string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return argv
}

func sortedKeys(m msg) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---- Listing ----

func TestEachToolHasTheSchemaOfItsCoreParser(t *testing.T) {
	r := newMgmtRig(t)
	_, tools := r.toolList()
	expected := []struct {
		name       string
		properties []string
		required   []string
	}{
		{"create_login", []string{"fields", "reason", "title", "vault"}, []string{"vault", "title", "fields"}},
		{"create_note", []string{"fields", "reason", "title", "vault"}, []string{"vault", "title", "fields"}},
		{"update_login", []string{"fields", "item_id", "reason", "vault"}, []string{"vault", "item_id", "fields"}},
		{"update_note", []string{"fields", "item_id", "reason", "vault"}, []string{"vault", "item_id", "fields"}},
		{"trash_item", []string{"item_id", "reason", "vault"}, []string{"vault", "item_id"}},
		{"trash_restore", []string{"item_id", "reason", "vault"}, []string{"vault", "item_id"}},
		{"trash_list", []string{"reason", "vault"}, []string{"vault"}},
	}
	for _, e := range expected {
		schema := tools[e.name]["inputSchema"].(msg)
		wantEq(t, sortedKeys(schema["properties"].(msg)), e.properties, e.name+" properties")
		wantEq(t, schema["required"], e.required, e.name+" required")
		wantEq(t, schema["additionalProperties"], false, e.name+" additionalProperties")
		if hint, _ := tools[e.name]["annotations"].(msg)["readOnlyHint"].(bool); hint && e.name != "trash_list" {
			t.Errorf("%s is read-only", e.name)
		}
	}
	fieldsOf := func(n string) msg { return tools[n]["inputSchema"].(msg)["properties"].(msg)["fields"].(msg) }
	login := []string{"login.email", "login.password", "login.username"}
	wantEq(t, sortedKeys(fieldsOf("create_login")["properties"].(msg)), login, "create_login fields")
	wantEq(t, sortedKeys(fieldsOf("update_login")["properties"].(msg)), login, "update_login fields")
	wantEq(t, sortedKeys(fieldsOf("create_note")["properties"].(msg)), []string{"note.body"}, "create_note fields")
	wantEq(t, fieldsOf("update_login")["minProperties"], 1, "update_login minProperties")
	wantEq(t, fieldsOf("update_note")["minProperties"], 1, "update_note minProperties")
	wantEq(t, fieldsOf("create_login")["minProperties"], 0, "create_login minProperties")
}

func TestTheDescriptionsSayWhatTheToolDoesWhatTheTitleIsAndThatTheTrashIsRecoverable(t *testing.T) {
	r := newMgmtRig(t)
	_, tools := r.toolList()
	desc := func(n string) string { return tools[n]["description"].(string) }
	has := func(name, s string) {
		t.Helper()
		if !strings.Contains(desc(name), s) {
			t.Errorf("%s: %q missing", name, s)
		}
	}
	for _, n := range []string{"create_login", "create_note"} {
		has(n, "not a secret")
		has(n, "command-line argument")
		has(n, "never repeated in the result")
	}
	for _, n := range []string{"update_login", "update_note"} {
		has(n, "never repeated in the result")
		if n == "update_login" {
			has(n, "must not be empty")
		} else {
			has(n, "replaces the old one")
		}
	}
	for _, n := range []string{"trash_item", "trash_list", "trash_restore"} {
		has(n, "trash")
	}
	has("trash_item", "recoverable")
	has("trash_item", "trash_restore")
	has("trash_item", "exactly the one item")
}

func TestTheTrashListingIsReadOnlyAndNothingElseHereIs(t *testing.T) {
	r := newMgmtRig(t)
	_, tools := r.toolList()
	hint := func(n string) any { return tools[n]["annotations"].(msg)["readOnlyHint"] }
	wantEq(t, hint("trash_list"), true, "trash_list readOnlyHint")
	for _, n := range []string{"create_login", "create_note", "update_login", "update_note", "trash_item", "trash_restore"} {
		wantEq(t, hint(n), false, n+" readOnlyHint")
	}
}

// ---- Create ----

func TestALoginCreateIsAReceiptWithTheNewIdAndTheValuesOnlyOnStdin(t *testing.T) {
	r := newMgmtRig(t)
	rc, isErr := r.tool("create_login", args{"vault": "work", "title": newTitle, "reason": "the user asked",
		"fields": args{"login.password": newPassword, "login.username": newUser}})
	wantEq(t, []any{rc["outcome"], rc["code"], rc["change"], rc["item_id"], isErr}, []any{"ok", "none", "made", "C-1", false}, "receipt")
	if _, has := rc["value"]; has {
		t.Error("a value in the receipt")
	}
	call := r.callOf("create")
	if !hasArg(call.Argv, "--secret-file=password=-") {
		t.Error("no --secret-file=password=-")
	}
	if !hasArg(call.Argv, "--name="+newTitle) { // the title is the entry's name: with this backend it is an argument
		t.Error("no --name")
	}
	wantEq(t, valueOf(t, call), map[string]string{"password": newPassword}, "the create carries the first value only")
	wantEq(t, valueOf(t, r.callOf("update")), map[string]string{"username": newUser}, "the update carries the second")
	wantEq(t, r.cli.Items[fakecli.Ref{"S-1", "C-1"}]["password"], newPassword, "stored password")
	wantEq(t, r.cli.Items[fakecli.Ref{"S-1", "C-1"}]["username"], newUser, "stored username")
	wantEq(t, r.verbsCalled(), []string{"create", "update"}, "verbs")
}

func hasArg(a []string, v string) bool {
	for _, x := range a {
		if x == v {
			return true
		}
	}
	return false
}

func TestANoteCreateSendsTheBodyAsOneValue(t *testing.T) {
	r := newMgmtRig(t)
	rc, isErr := r.tool("create_note", args{"vault": "work", "title": newTitle, "fields": args{"note.body": newNote}})
	wantEq(t, []any{rc["outcome"], rc["change"], rc["item_id"], isErr}, []any{"ok", "made", "C-1", false}, "receipt")
	call := r.callOf("create")
	wantEq(t, valueOf(t, call), map[string]string{"note": newNote}, "value")
	wantEq(t, call.Argv[4], "--type=note", "argv[4]")
}

func TestATitleAloneIsACreate(t *testing.T) {
	r := newMgmtRig(t)
	rc, isErr := r.tool("create_note", args{"vault": "work", "title": newTitle, "fields": args{}})
	wantEq(t, []any{rc["outcome"], rc["change"], isErr}, []any{"ok", "made", false}, "receipt")
}

func TestTheAuditLineNamesTheNewIdAndNeitherATitleNorAValue(t *testing.T) {
	r := newMgmtRig(t)
	r.tool("create_login", args{"vault": "work", "title": newTitle, "fields": args{"login.password": newPassword}})
	lines := r.auditLines()
	if len(lines) != 1 {
		t.Fatalf("%d audit lines", len(lines))
	}
	line := lines[0]
	wantEq(t, []any{line["tool"], line["vault"], line["item_id"], line["outcome"], line["code"]},
		[]any{"create_login", "work", "C-1", "ok", "none"}, "audit line")
	wantEq(t, sortedKeys(line), []string{"code", "item_id", "outcome", "time", "tool", "vault"}, "audit keys")
}

func TestACreateTheBackendRefusedCarriesNoValueAndNoItemId(t *testing.T) {
	r := newMgmtRig(t)
	r.cli.Faults["create"] = cliFail(1, "refused: "+newPassword)
	rc, isErr := r.tool("create_login", args{"vault": "work", "title": newTitle, "fields": args{"login.password": newPassword}})
	if !isErr {
		t.Error("not an error")
	}
	if _, has := rc["item_id"]; has {
		t.Error("an item_id in the receipt")
	}
	line := r.auditLines()[0]
	if v, has := line["item_id"]; !has || v != nil {
		t.Errorf("audit item_id: %v", line)
	}
}

func TestTheWrongFieldsAndTheWrongShapeAreRefusedBeforeTheBackend(t *testing.T) {
	r := newMgmtRig(t)
	cases := []struct {
		name string
		a    args
	}{
		{"create_login", args{"vault": "work", "title": newTitle, "fields": args{"note.body": newNote}}},
		{"create_note", args{"vault": "work", "title": newTitle, "fields": args{"login.password": newPassword}}},
		{"create_login", args{"vault": "work", "fields": args{}}},
		{"create_login", args{"vault": "work", "title": "", "fields": args{}}},
		{"create_login", args{"vault": "work", "title": newTitle}},
		{"create_login", args{"vault": "work", "title": newTitle, "fields": args{"login.password": 5}}},
		{"create_login", args{"vault": "work", "title": newTitle, "fields": args{}, "item_id": "L-1"}},
		{"create_note", args{"vault": "work", "title": newTitle, "fields": args{"note.body": newNote}, "extra": 1}},
	}
	for i, c := range cases {
		r.sub(fmt.Sprintf("%d_%s", i, c.name), func() {
			wantEq(r.t, r.codeErr(c.name, c.a), []any{"invalid_request", true}, "code, isError")
		})
	}
	r.wantCalls(0, "refused before the backend")
}

// ---- AuditFailure ----

func (r *toolsRig) breakTheAuditLog() {
	blocker := filepath.Join(r.cfgDir, "blocker")
	writeRawConfig(r.t, blocker, nil)
	r.auditPath = filepath.Join(blocker, "audit.jsonl")
}

func TestAWriteWhoseAuditLineCannotBeWrittenStillSaysThatItHappened(t *testing.T) {
	r := newMgmtRig(t)
	r.breakTheAuditLog()
	rc, isErr := r.tool("create_login", args{"vault": "work", "title": newTitle, "fields": args{"login.password": newPassword}})
	wantEq(t, []any{rc["code"], rc["change"], rc["item_id"], rc["vault"], isErr}, []any{"audit_unavailable", "made", "C-1", "work", true}, "create")
	rc, _ = r.tool("update_login", args{"vault": "work", "item_id": "L-1", "fields": args{"login.password": newPassword}})
	wantEq(t, []any{rc["code"], rc["change"]}, []any{"audit_unavailable", "made"}, "update")
	rc, _ = r.tool("trash_item", args{"vault": "work", "item_id": "L-1"})
	wantEq(t, []any{rc["code"], rc["change"]}, []any{"audit_unavailable", "made"}, "trash")
	wantEq(t, r.cli.Items[fakecli.Ref{"S-1", "L-1"}]["state"], 2, "it did happen")
}

func TestAListingOrARefusalWithNoAuditLineCarriesNothing(t *testing.T) {
	r := newMgmtRig(t)
	r.breakTheAuditLog()
	rc, _ := r.tool("trash_list", args{"vault": "work"})
	if _, has := rc["items"]; has {
		t.Error("items in a listing with no audit line")
	}
	rc, _ = r.tool("trash_item", args{"vault": "home", "item_id": "X-1"})
	change := rc["change"]
	if change == nil {
		change = "none"
	}
	wantEq(t, []any{rc["code"], change}, []any{"audit_unavailable", "none"}, "a refusal says nothing changed")
}

// ---- Update ----

func TestAnEmptyValueCannotBeWrittenAndChangesNothing(t *testing.T) {
	r := newMgmtRig(t)
	before := r.cli.Items[fakecli.Ref{"S-1", "L-1"}]["password"]
	rc, isErr := r.tool("update_login", args{"vault": "work", "item_id": "L-1", "fields": args{"login.password": ""}})
	if !isErr {
		t.Error("not an error")
	}
	if rc["change"] == "made" {
		t.Error("change made")
	}
	wantEq(t, r.cli.Items[fakecli.Ref{"S-1", "L-1"}]["password"], before, "password")
}

func TestOnlyTheNamedFieldIsSentAndEveryOtherFieldKeepsItsValue(t *testing.T) {
	r := newMgmtRig(t)
	var before map[string]any
	raw, _ := json.Marshal(r.cli.Items[fakecli.Ref{"S-1", "L-1"}])
	_ = json.Unmarshal(raw, &before)
	rc, isErr := r.tool("update_login", args{"vault": "work", "item_id": "L-1", "fields": args{"login.password": newPassword}})
	wantEq(t, []any{rc["outcome"], rc["code"], rc["change"], isErr}, []any{"ok", "none", "made", false}, "receipt")
	call := r.callOf("update")
	wantEq(t, valueOf(t, call), map[string]string{"password": newPassword}, "value") // no value for the username, the email or the note
	want, err := community.BuildUpdateArgv(toolExe, "S-1", "L-1", "password")
	wantEq(t, call.Argv, mustArgv(t, want, err), "argv") // and no option either
	after := r.cli.Items[fakecli.Ref{"S-1", "L-1"}]
	for k, v := range before {
		if k != "password" && k != "revision" {
			wantEq(t, after[k], v, k)
		}
	}
	wantEq(t, after["password"], newPassword, "password")
}

func TestTwoNamedFieldsAreTwoCallsInTheFixedOrderAndNothingMore(t *testing.T) {
	r := newMgmtRig(t)
	r.tool("update_login", args{"vault": "work", "item_id": "L-1", "fields": args{"login.email": newUser, "login.password": newPassword}})
	calls := r.callsOf("update")
	wantEq(t, len(calls), 2, "update calls")
	wantEq(t, valueOf(t, calls[0]), map[string]string{"password": newPassword}, "first call")
	wantEq(t, valueOf(t, calls[1]), map[string]string{"email": newUser}, "second call")
}

func TestANoteUpdateNamesOnlyTheBody(t *testing.T) {
	r := newMgmtRig(t)
	rc, _ := r.tool("update_note", args{"vault": "work", "item_id": "N-1", "fields": args{"note.body": newNote}})
	wantEq(t, []any{rc["outcome"], rc["change"]}, []any{"ok", "made"}, "receipt")
	call := r.callOf("update")
	want, err := community.BuildUpdateArgv(toolExe, "S-1", "N-1", "note")
	wantEq(t, valueOf(t, call), map[string]string{"note": newNote}, "value")
	wantEq(t, call.Argv, mustArgv(t, want, err), "argv")
}

func TestAnUpdateAuditLineNamesTheItemAndNoValue(t *testing.T) {
	r := newMgmtRig(t)
	r.tool("update_note", args{"vault": "work", "item_id": "N-1", "fields": args{"note.body": newNote}})
	lines := r.auditLines()
	if len(lines) != 1 {
		t.Fatalf("%d audit lines", len(lines))
	}
	l := lines[0]
	wantEq(t, []any{l["tool"], l["vault"], l["item_id"], l["outcome"], l["code"]}, []any{"update_note", "work", "N-1", "ok", "none"}, "audit line")
}

func TestNoFieldsAndTheWrongFieldsAreRefusedBeforeTheBackend(t *testing.T) {
	r := newMgmtRig(t)
	cases := []struct {
		name string
		a    args
	}{
		{"update_login", args{"vault": "work", "item_id": "L-1", "fields": args{}}},
		{"update_note", args{"vault": "work", "item_id": "N-1", "fields": args{}}},
		{"update_login", args{"vault": "work", "item_id": "L-1", "fields": args{"note.body": newNote}}},
		{"update_note", args{"vault": "work", "item_id": "N-1", "fields": args{"login.password": newPassword}}},
		{"update_login", args{"vault": "work", "item_id": "L-1", "fields": args{"login.totp": "x"}}},
		{"update_login", args{"vault": "work", "item_id": "L-1"}},
		{"update_login", args{"vault": "work", "fields": args{"login.password": newPassword}}},
		{"update_login", args{"vault": "work", "item_id": "L-1", "title": "x", "fields": args{"login.password": newPassword}}},
	}
	for i, c := range cases {
		r.sub(fmt.Sprintf("%d_%s", i, c.name), func() {
			wantEq(r.t, r.codeErr(c.name, c.a), []any{"invalid_request", true}, "code, isError")
		})
	}
	r.wantCalls(0, "refused before the backend")
}

func TestAFailedUpdateDoesNotEchoTheValueTheBackendPrinted(t *testing.T) {
	r := newMgmtRig(t)
	r.cli.Faults["update"] = cliFail(1, "cannot set "+newPassword)
	rc, isErr := r.tool("update_login", args{"vault": "work", "item_id": "L-1", "fields": args{"login.password": newPassword}})
	wantEq(t, []any{rc["outcome"], rc["change"], isErr}, []any{"uncertain_write", "unknown", true}, "receipt")
}

// ---- Trash ----

func TestTrashAndRestoreActOnOneShareItemReferenceAndNothingElse(t *testing.T) {
	r := newMgmtRig(t)
	rc, isErr := r.tool("trash_item", args{"vault": "work", "item_id": "L-1"})
	wantEq(t, []any{rc["outcome"], rc["change"], isErr}, []any{"ok", "made", false}, "trash")
	wantEq(t, r.cli.Items[fakecli.Ref{"S-1", "L-1"}]["state"], 2, "trashed state")
	wantEq(t, r.cli.Items[fakecli.Ref{"S-1", "N-1"}]["state"], 1, "the vault's other items stay where they are")
	rc, isErr = r.tool("trash_restore", args{"vault": "work", "item_id": "L-1"})
	wantEq(t, []any{rc["outcome"], rc["change"], isErr}, []any{"ok", "made", false}, "restore")
	wantEq(t, r.cli.Items[fakecli.Ref{"S-1", "L-1"}]["state"], 1, "restored state")
	trash, restore := r.callOf("trash"), r.callOf("trash-restore")
	wantTrash, err1 := community.BuildTrashArgv(toolExe, "S-1", "L-1")
	wantRestore, err2 := community.BuildRestoreArgv(toolExe, "S-1", "L-1")
	wantEq(t, trash.Argv, mustArgv(t, wantTrash, err1), "trash argv")
	wantEq(t, restore.Argv, mustArgv(t, wantRestore, err2), "restore argv")
	wantEq(t, []int{len(trash.Stdin), len(restore.Stdin)}, []int{0, 0}, "stdin")
	wantEq(t, len(r.cli.PermanentDeletes), 0, "permanent deletes")
}

func TestEveryTrashArgvHasExactlyOneReferenceAndNeverAFilterOrABulkOption(t *testing.T) {
	r := newMgmtRig(t)
	awkward := []string{"L-1", "N-1", "--all", "-", "S-2/X-1", "L-1/../N-1", "L-1 N-1", "L-1\n", "*", "S1", "", "--vault=S1", "L-1,N-1"}
	for _, tool := range []string{"trash_item", "trash_restore"} {
		for _, id := range awkward {
			r.sub(fmt.Sprintf("%s/%q", tool, id), func() { r.tool(tool, args{"vault": "work", "item_id": id}) })
		}
	}
	idRe := regexp.MustCompile(`^[A-Za-z0-9_=-]{1,128}$`)
	n := 0
	for _, c := range r.cli.Calls {
		verb := fakecli.Verb(c.Argv)
		if verb != "trash" && verb != "trash-restore" {
			continue
		}
		n++
		argv := c.Argv
		if len(argv) != 7 {
			t.Errorf("argv of %d elements: %q", len(argv), argv)
			continue
		}
		if argv[2] == "items" {
			wantEq(t, argv[1:4], []string{"pass", "items", "trash"}, "trash shape")
		} else {
			wantEq(t, argv[1:4], []string{"pass", "trash", "restore"}, "restore shape")
		}
		wantEq(t, argv[4:6], []string{"--output=json", "--"}, "options")
		share, rest, slash := strings.Cut(argv[6], "/")
		if share != "S-1" || !slash || !idRe.MatchString(rest) {
			t.Errorf("reference %q", argv[6])
		}
		for _, a := range argv {
			for _, p := range []string{"--vault", "--all", "--limit", "--yes"} {
				if strings.HasPrefix(a, p) {
					t.Errorf("option %q in %q", a, argv)
				}
			}
			if a == "delete" || a == "empty" {
				t.Errorf("%q in %q", a, argv)
			}
		}
	}
	if n == 0 {
		t.Error("no trash call reached the backend")
	}
	wantEq(t, len(r.cli.PermanentDeletes), 0, "permanent deletes")
	other := []any{}
	keys := []fakecli.Ref{}
	for k := range r.cli.Items {
		if k[0] == "S-2" {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i][1] < keys[j][1] })
	for _, k := range keys {
		other = append(other, r.cli.Items[k]["state"])
	}
	wantEq(t, other, []any{1}, "the other vault is untouched")
}

func TestTheTrashListingReturnsIdTypeAndTitleOnly(t *testing.T) {
	r := newMgmtRig(t)
	r.tool("trash_item", args{"vault": "work", "item_id": "N-1"})
	r.cli.Calls = nil
	rc, isErr := r.tool("trash_list", args{"vault": "work"})
	wantEq(t, []any{rc["outcome"], rc["code"], isErr, rc["complete"]}, []any{"ok", "none", false, true}, "receipt")
	wantEq(t, rc["items"], []any{msg{"id": "N-1", "type": "note", "title": r.cli.Items[fakecli.Ref{"S-1", "N-1"}]["name"]}}, "items")
	if _, has := rc["change"]; has {
		t.Error("a change in a listing")
	}
	wantEq(t, r.cli.Verbs(), []string{"vaults", "trash-list"}, "verbs")
	call := r.callOf("trash-list")
	want, err := community.BuildTrashListArgv(toolExe, "S-1")
	wantEq(t, call.Argv, mustArgv(t, want, err), "argv")
	wantEq(t, len(call.Stdin), 0, "stdin")
}

func TestTheAuditLineOfATrashCallNamesTheItemAndNoTitle(t *testing.T) {
	r := newMgmtRig(t)
	r.tool("trash_item", args{"vault": "work", "item_id": "N-1"})
	r.tool("trash_list", args{"vault": "work"})
	r.tool("trash_restore", args{"vault": "work", "item_id": "N-1"})
	got := []any{}
	for _, l := range r.auditLines() {
		got = append(got, []any{l["tool"], l["vault"], l["item_id"], l["outcome"], l["code"]})
	}
	wantEq(t, got, []any{
		[]any{"trash_item", "work", "N-1", "ok", "none"}, []any{"trash_list", "work", nil, "ok", "none"},
		[]any{"trash_restore", "work", "N-1", "ok", "none"}}, "audit lines")
	rawAudit, _ := os.ReadFile(r.auditPath)
	data := string(rawAudit)
	if strings.Contains(data, r.cli.Items[fakecli.Ref{"S-1", "N-1"}]["name"].(string)) {
		t.Error("a title in the audit log")
	}
}

func TestThereIsNoToolToDeleteForGoodOrToEmptyTheTrash(t *testing.T) {
	r := newMgmtRig(t)
	names, _ := r.toolList()
	for _, n := range names {
		if strings.Contains(n, "delete") || strings.Contains(n, "empty") || strings.Contains(n, "purge") {
			t.Errorf("tool %s", n)
		}
	}
	reply := r.exchange(rpc(1, "tools/call", msg{"name": "trash_empty", "arguments": msg{"vault": "work"}}))[0]
	wantEq(t, reply["error"].(msg)["message"], "unknown tool", "error message")
}

func TestTrashBadArgumentsAreRefusedBeforeTheBackend(t *testing.T) {
	r := newMgmtRig(t)
	cases := []struct {
		name string
		a    args
	}{
		{"trash_item", args{"vault": "work"}}, {"trash_item", args{"item_id": "L-1"}},
		{"trash_item", args{"vault": "work", "item_id": "L-1", "all": true}},
		{"trash_item", args{"vault": "work", "item_id": []any{"L-1"}}},
		{"trash_restore", args{"vault": "work", "item_id": "L-1", "fields": args{}}},
		{"trash_list", args{}}, {"trash_list", args{"vault": "work", "item_id": "L-1"}},
		{"trash_list", args{"vault": "work", "limit": 5}},
	}
	for i, c := range cases {
		r.sub(fmt.Sprintf("%d_%s", i, c.name), func() {
			wantEq(r.t, r.codeErr(c.name, c.a), []any{"invalid_request", true}, "code, isError")
		})
	}
	r.wantCalls(0, "refused before the backend")
}

// ---- Permissions ----

type namedCall struct {
	name string
	a    args
}

func permissionCalls() []namedCall {
	return []namedCall{
		{"create_login", args{"vault": "home", "title": newTitle, "fields": args{"login.password": newPassword}}},
		{"create_note", args{"vault": "home", "title": newTitle, "fields": args{"note.body": newNote}}},
		{"update_login", args{"vault": "home", "item_id": "X-1", "fields": args{"login.password": newPassword}}},
		{"update_note", args{"vault": "home", "item_id": "N-1", "fields": args{"note.body": newNote}}},
		{"trash_item", args{"vault": "home", "item_id": "X-1"}}, {"trash_list", args{"vault": "home"}},
		{"trash_restore", args{"vault": "home", "item_id": "X-1"}},
	}
}

func TestAVaultWithoutThePermissionIsRefusedBeforeTheBackendIsStarted(t *testing.T) {
	r := newMgmtRig(t)
	calls := permissionCalls()
	for _, c := range calls { // `home` has titles but none of create, update and trash
		r.sub(c.name, func() {
			rc, isErr := r.tool(c.name, c.a)
			wantEq(r.t, []any{rc["outcome"], rc["code"], isErr}, []any{"denied", "scope_denied", true}, "receipt")
		})
	}
	r.wantCalls(0, "denied before the backend")
	got, want := []any{}, []any{}
	for _, l := range r.auditLines() {
		got = append(got, []any{l["outcome"], l["code"]})
	}
	for range calls {
		want = append(want, []any{"denied", "scope_denied"})
	}
	wantEq(t, got, want, "audit lines")
}

func TestTheDefaultIsOffForEveryFlagAndAnUnknownVaultIsRefusedToo(t *testing.T) {
	r := newMgmtRig(t)
	r.configure(map[string]any{"read": []any{"login.password"}, "titles": true}, nil) // no flag named at all
	for _, c := range permissionCalls() {
		r.sub(c.name, func() {
			rc, _ := r.tool(c.name, with(c.a, args{"vault": "work"}))
			wantEq(r.t, rc["code"], "scope_denied", "work")
			rc, _ = r.tool(c.name, with(c.a, args{"vault": "nowhere"}))
			wantEq(r.t, rc["code"], "scope_denied", "nowhere")
		})
	}
	r.wantCalls(0, "default off")
}

func TestEachFlagEnablesItsOwnToolsAndNothingElse(t *testing.T) {
	r := newMgmtRig(t)
	cases := []struct {
		flag    string
		enabled []string
	}{
		{"create", []string{"create_login", "create_note"}},
		{"update", []string{"update_login", "update_note"}},
		{"trash", []string{"trash_item", "trash_restore", "trash_list"}},
	}
	for _, cs := range cases {
		r.configure(map[string]any{"read": []any{}, "titles": true, cs.flag: true}, nil)
		for _, c := range permissionCalls() {
			r.sub(cs.flag+"/"+c.name, func() {
				r.cli.Calls = nil
				a := with(c.a, args{"vault": "work"})
				if _, has := c.a["item_id"]; has {
					a["item_id"] = "L-1"
				}
				rc, _ := r.tool(c.name, a)
				if hasArg(cs.enabled, c.name) {
					if rc["code"] == "scope_denied" {
						r.t.Errorf("%s is denied with %s", c.name, cs.flag)
					}
				} else {
					wantEq(r.t, rc["code"], "scope_denied", "code")
					r.wantCalls(0, "not enabled")
				}
			})
		}
	}
}

func TestTheTrashListingNeedsTheTitlesPermissionAsWell(t *testing.T) {
	r := newMgmtRig(t)
	r.configure(map[string]any{"read": []any{}, "trash": true, "titles": false}, nil)
	rc, isErr := r.tool("trash_list", args{"vault": "work"})
	wantEq(t, []any{rc["code"], isErr, len(r.cli.Calls)}, []any{"scope_denied", true, 0}, "receipt")
	if _, has := rc["items"]; has {
		t.Error("items")
	}
	rc, _ = r.tool("trash_item", args{"vault": "work", "item_id": "L-1"})
	wantEq(t, rc["outcome"], "ok", "the trash flag alone trashes")
}

func TestManagementPermissionsAreReadFromTheFileOnEveryCall(t *testing.T) {
	r := newMgmtRig(t)
	a := args{"vault": "work", "item_id": "L-1", "fields": args{"login.password": newPassword}}
	rc, _ := r.tool("update_login", a)
	wantEq(t, rc["outcome"], "ok", "first")
	r.configure(map[string]any{"read": []any{}, "update": false}, nil)
	rc, _ = r.tool("update_login", a)
	wantEq(t, rc["code"], "scope_denied", "after the change")
	r.configure(mgmtFlags(nil), nil)
	rc, _ = r.tool("update_login", a)
	wantEq(t, rc["outcome"], "ok", "after the change back")
}

func TestTheOtherToolsBehaveAsBefore(t *testing.T) {
	r := newMgmtRig(t)
	rc, isErr := r.tool("status", args{})
	wantEq(t, []any{rc["outcome"], isErr}, []any{"ok", false}, "status")
	shown := string(mustJSON(rc["scope"].(msg)["work"].(msg)["operations"]))
	for _, n := range []string{"create.login", "create.note", "update.login", "update.note", "trash.item", "trash.restore", "trash.list"} {
		if !strings.Contains(shown, `"`+n+`"`) {
			t.Errorf("%s is not in the operations %s", n, shown)
		}
	}
	rc, _ = r.search(nil)
	wantEq(t, rc["outcome"], "found", "search")
}
