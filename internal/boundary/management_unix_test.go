//go:build linux || darwin

package boundary

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
)

// Translation of process_tests/test_server_management.py: the management tools through the real server, core and adapter and the
// real process runner, over the synthetic stand-in child. The values reach the child only as stdin frames.

const (
	mgmtPassword = "  new\x00pass\tword\n-SYNTHETIC-c41d"
	mgmtUsername = "SYNTHETIC-user-3a9e"
	mgmtBody     = "\n  body of a note\r\nżółć \U0001F510\n-SYNTHETIC-77b0"
	mgmtTitle    = "Synthetic title 12ab"
)

var mgmtValues = []string{mgmtPassword, mgmtUsername, mgmtBody}

func newValueRig(t *testing.T) *mgmtRig {
	r := newMgmtRig(t)
	t.Cleanup(func() { r.noValue(mgmtValues, mgmtTitle) })
	return r
}

func TestTheValuesOfALoginCreateReachTheChildOnlyOneAtATimeOnStdin(t *testing.T) {
	r := newValueRig(t)
	r.state(map[string]any{"vaults": scripted(vaultsDoc, 0),
		"create": scripted(done("created", map[string]any{"type": "login", "name": mgmtTitle}, "S-1/N-9"), 0),
		"update": scripted(done("updated", map[string]any{"name": ""}, "S-1/N-9"), 0)})
	rc, isErr := r.tool("create_login", map[string]any{"vault": "work", "title": mgmtTitle,
		"fields": map[string]any{"login.password": mgmtPassword, "login.username": mgmtUsername}})
	if rc["outcome"] != "ok" || rc["change"] != "made" || rc["item_id"] != "N-9" || isErr {
		t.Fatalf("%v %v", rc, isErr)
	}
	records := r.records()
	create, second := records[len(records)-2], records[len(records)-1]
	eq(t, create.Verb, "create")
	eq(t, second.Verb, "update")
	if string(r.stdin(create)) != mgmtPassword+"\n" || string(r.stdin(second)) != mgmtUsername+"\n" {
		t.Fatalf("stdin %q, %q", r.stdin(create), r.stdin(second))
	}
	eqList(t, second.Argv, []string{"pass", "items", "update", "--secret-file=username=-", "--output=json", "--", "S-1/N-9"})
	has := func(s string) bool {
		for _, a := range create.Argv {
			if a == s {
				return true
			}
		}
		return false
	}
	if !has("--secret-file=password=-") || !has("--name="+mgmtTitle) { // the title is the entry's name and, with this backend, an argument
		t.Errorf("argv %q", create.Argv)
	}
	for _, a := range create.Argv {
		for _, p := range []string{"--username", "--email", "--password", "--note"} {
			if strings.HasPrefix(a, p) {
				t.Errorf("option %q", a)
			}
		}
	}
	var lines []map[string]any
	for _, text := range strings.Split(strings.TrimSpace(r.audit()), "\n") {
		var l map[string]any
		if err := json.Unmarshal([]byte(text), &l); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, l)
	}
	if len(lines) != 1 || lines[0]["tool"] != "create_login" || lines[0]["vault"] != "work" || lines[0]["item_id"] != "N-9" || lines[0]["outcome"] != "ok" {
		t.Errorf("audit %v", lines)
	}
}

func TestTheBodyOfANoteCreateAndOfANoteUpdateReachTheChildOnlyAsTheValueOnStdin(t *testing.T) {
	r := newValueRig(t)
	r.state(map[string]any{"vaults": scripted(vaultsDoc, 0),
		"create": scripted(done("created", map[string]any{"type": "note", "name": mgmtTitle}, "S-1/N-9"), 0),
		"get":    scripted(itemDoc("note", "N-9", map[string]any{"note": "old"}), 0),
		"update": scripted(done("updated", map[string]any{"name": ""}, "S-1/N-9"), 0)})
	rc, _ := r.tool("create_note", map[string]any{"vault": "work", "title": mgmtTitle, "fields": map[string]any{"note.body": mgmtBody}})
	eq(t, rc["change"], any("made"))
	rc, _ = r.tool("update_note", map[string]any{"vault": "work", "item_id": "N-9", "fields": map[string]any{"note.body": mgmtBody}})
	eq(t, rc["change"], any("made"))
	var writes []record
	for _, rec := range r.records() {
		if rec.Verb == "create" || rec.Verb == "update" {
			writes = append(writes, rec)
		}
	}
	if len(writes) != 2 || writes[0].Verb != "create" || writes[1].Verb != "update" {
		t.Fatalf("writes %+v", writes)
	}
	want := community.SecretStdin(mgmtBody)
	for _, w := range writes {
		if string(r.stdin(w)) != string(want) {
			t.Errorf("%s stdin %q", w.Verb, r.stdin(w))
		}
	}
	eqList(t, writes[1].Argv[len(writes[1].Argv)-3:], []string{"--output=json", "--", "S-1/N-9"})
}

func TestAnUpdateAsksTheChildForTheNamedFieldAndNoOther(t *testing.T) {
	r := newValueRig(t)
	r.state(map[string]any{"vaults": scripted(vaultsDoc, 0),
		"get":    scripted(itemDoc("login", "L-1", map[string]any{"password": "old", "username": "keep-me"}), 0),
		"update": scripted(done("updated", map[string]any{"name": ""}, "S-1/L-1"), 0)})
	rc, _ := r.tool("update_login", map[string]any{"vault": "work", "item_id": "L-1", "fields": map[string]any{"login.password": mgmtPassword}})
	if rc["outcome"] != "ok" || rc["change"] != "made" {
		t.Fatalf("%v", rc)
	}
	var update record
	for _, rec := range r.records() {
		if rec.Verb == "update" {
			update = rec
			break
		}
	}
	want := community.SecretStdin(mgmtPassword)
	if string(r.stdin(update)) != string(want) {
		t.Errorf("stdin %q", r.stdin(update))
	}
	eqList(t, update.Argv, []string{"pass", "items", "update", "--secret-file=password=-", "--output=json", "--", "S-1/L-1"})
}

func TestAChildThatFailsAndPrintsTheValueDoesNotPutItInTheResult(t *testing.T) {
	r := newValueRig(t)
	r.state(map[string]any{"vaults": scripted(vaultsDoc, 0), "get": scripted(itemDoc("login", "L-1", map[string]any{"password": "old"}), 0),
		"update": scripted(nil, 1)})
	rc, isErr := r.tool("update_login", map[string]any{"vault": "work", "item_id": "L-1", "fields": map[string]any{"login.password": mgmtPassword}})
	if rc["outcome"] != "uncertain_write" || !isErr {
		t.Fatalf("%v %v", rc, isErr)
	}
}

func TestTrashListingAndRestoreStartTheChildWithExactlyOneReferenceAndNoStdin(t *testing.T) {
	r := newValueRig(t)
	trashed := []any{map[string]any{"id": "S-1/T-1", "share_id": "S-1", "item_id": "T-1", "revision": 2, "state": 2, "type": "login", "name": "Gone"}}
	r.state(map[string]any{"vaults": scripted(vaultsDoc, 0), "get": scripted(itemDoc("login", "T-1", nil), 0),
		"trash": scripted(done("trashed", nil, "S-1/T-1"), 0)})
	rc, _ := r.tool("trash_item", map[string]any{"vault": "work", "item_id": "T-1"})
	eq(t, rc["change"], any("made"))
	r.state(map[string]any{"vaults": scripted(vaultsDoc, 0), "get": scripted(itemDoc("login", "T-1", map[string]any{"state": 2}), 0), // now it is in the trash
		"trash-list":    scripted(map[string]any{"items": trashed, "count": 1, "total": 1}, 0),
		"trash-restore": scripted(done("restored", nil, "S-1/T-1"), 0)})
	listing, _ := r.tool("trash_list", map[string]any{"vault": "work"})
	wantItems, _ := json.Marshal([]any{map[string]any{"id": "T-1", "type": "login", "title": "Gone"}})
	gotItems, _ := json.Marshal(listing["items"])
	eq(t, string(gotItems), string(wantItems))
	rc, _ = r.tool("trash_restore", map[string]any{"vault": "work", "item_id": "T-1"})
	eq(t, rc["change"], any("made"))
	records := map[string]record{}
	for _, rec := range r.records() {
		if rec.Verb != "vaults" && rec.Verb != "get" {
			records[rec.Verb] = rec
		}
	}
	eqList(t, records["trash"].Argv, []string{"pass", "items", "trash", "--output=json", "--", "S-1/T-1"})
	eqList(t, records["trash-restore"].Argv, []string{"pass", "trash", "restore", "--output=json", "--", "S-1/T-1"})
	eqList(t, records["trash-list"].Argv, []string{"pass", "trash", "list", "--vault=S-1", "--output=json"})
	eq(t, len(records), 3)
	for _, rec := range records {
		eq(t, rec.StdinHex, "")
		for _, a := range rec.Argv {
			if a == "delete" || a == "empty" || a == "--all" || a == "--yes" || strings.HasPrefix(a, "--limit") {
				t.Errorf("%q in %q", a, rec.Argv)
			}
		}
	}
}

func TestAVaultWithoutThePermissionNeverStartsTheChild(t *testing.T) {
	r := newValueRig(t)
	r.writeConfig(map[string]any{"create": false, "update": false, "trash": false})
	calls := []struct {
		name string
		a    map[string]any
	}{
		{"create_note", map[string]any{"vault": "work", "title": mgmtTitle, "fields": map[string]any{"note.body": mgmtBody}}},
		{"update_login", map[string]any{"vault": "work", "item_id": "L-1", "fields": map[string]any{"login.password": mgmtPassword}}},
		{"trash_item", map[string]any{"vault": "work", "item_id": "L-1"}}, {"trash_list", map[string]any{"vault": "work"}},
		{"trash_restore", map[string]any{"vault": "work", "item_id": "L-1"}},
	}
	for _, c := range calls {
		t.Run(c.name, func(t *testing.T) {
			rc, isErr := r.tool(c.name, c.a)
			if rc["code"] != "scope_denied" || !isErr {
				t.Errorf("%v %v", rc, isErr)
			}
		})
	}
	eq(t, len(r.records()), 0)
	if _, err := os.Stat(r.auditPath); err != nil {
		t.Error(err)
	}
}
