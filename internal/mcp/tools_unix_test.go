//go:build linux || darwin

package mcp

import (
	"os"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Translation of tests/test_server_tools.py: the tools search, read_login and read_note over the real core and the real
// community adapter over the fake CLI.

func readArgs(over map[string]any) map[string]any {
	a := map[string]any{"vault": "work", "item_id": "L-1", "item_title": loginTitle, "field": "login.password"}
	for k, v := range over {
		if v == nil {
			delete(a, k)
		} else {
			a[k] = v
		}
	}
	return a
}

// ---- Listing ----

func TestTheToolsAreListedWithTheirSchemas(t *testing.T) {
	r := newToolsRig(t)
	names, tools := r.toolList()
	wantEq(t, names, allToolNames, "tool names")
	schema := func(n string) msg { return tools[n]["inputSchema"].(msg) }
	props := []string{}
	for k := range schema("search")["properties"].(msg) {
		props = append(props, k)
	}
	sort.Strings(props)
	wantEq(t, props, []string{"limit", "mode", "projection", "query", "states", "type_filter", "vaults"}, "search properties")
	wantEq(t, schema("search")["required"], []string{"vaults", "projection", "limit"}, "search required")
	wantEq(t, schema("read_login")["properties"].(msg)["field"].(msg)["enum"], []string{"login.email", "login.password", "login.totp", "login.username"}, "field enum")
	wantEq(t, schema("read_login")["required"], []string{"vault", "item_id", "item_title", "field"}, "read_login required")
	wantEq(t, schema("read_note")["required"], []string{"vault", "item_id", "item_title"}, "read_note required")
	for _, n := range []string{"search", "read_login", "read_note"} {
		if schema(n)["additionalProperties"] != false {
			t.Errorf("%s: additionalProperties", n)
		}
	}
}

func TestTheReadToolsNameItemTitleAsARequiredPropertyCopiedFromSearch(t *testing.T) {
	_, tools := newToolsRig(t).toolList()
	for _, n := range []string{"read_login", "read_note"} {
		p := tools[n]["inputSchema"].(msg)["properties"].(msg)["item_title"].(msg)
		if p["type"] != "string" || !strings.Contains(p["description"].(string), "copied exactly from a search result") {
			t.Errorf("%s: %v", n, p)
		}
	}
	if _, has := tools["run_with_secret"]["inputSchema"].(msg)["properties"].(msg)["item_title"]; has {
		t.Error("run_with_secret takes an item_title")
	}
}

func TestTheReadToolsSayTheyReturnTheValueAndNameRunWithSecret(t *testing.T) {
	_, tools := newToolsRig(t).toolList()
	for _, n := range []string{"read_login", "read_note"} {
		d := tools[n]["description"].(string)
		for _, s := range []string{"returns the secret value to you", "only when the value itself is needed", "run_with_secret", "item_title",
			"exact title", "title_mismatch", "copied from a search result"} {
			if !strings.Contains(d, s) {
				t.Errorf("%s: %q missing", n, s)
			}
		}
	}
	d := tools["search"]["description"].(string)
	if strings.Contains(d, "secret value to you") || !strings.Contains(d, "coverage.complete") {
		t.Errorf("search: %s", d)
	}
}

func TestStatusAndLoginAreTheOnesOfBefore(t *testing.T) {
	r := newToolsRig(t)
	names, _ := r.toolList()
	wantEq(t, names[:2], []string{"status", "login"}, "first two")
	rc, isErr := r.tool("status", map[string]any{})
	if rc["outcome"] != "ok" || isErr {
		t.Errorf("%v %v", rc, isErr)
	}
}

// ---- Search ----

func TestASearchReturnsIdsAndTypesAndNeverAValueOrATitleWithoutThePermission(t *testing.T) {
	r := newToolsRig(t)
	rc, isErr := r.search(nil)
	if rc["outcome"] != "found" || rc["code"] != "none" || isErr {
		t.Fatalf("%v %v", rc, isErr)
	}
	wantEq(t, rc["matches"], []msg{{"vault": "work", "id": "L-1", "type": "login"}, {"vault": "work", "id": "N-1", "type": "note"}}, "matches")
	if rc["coverage"].(msg)["complete"] != true {
		t.Error("not complete")
	}
	if _, has := rc["value"]; has || strings.Contains(string(mustJSON(rc)), "password") {
		t.Error("a value")
	}
}

func mustJSON(v any) []byte { return []byte(pythonText(v)) }

func pythonText(v any) string { s, _ := pythonDumps(v); return s }

func TestTitlesComeOnlyFromAVaultWithTheTitlesPermission(t *testing.T) {
	r := newToolsRig(t)
	rc, _ := r.search(map[string]any{"vaults": []any{"home"}, "projection": "id_type_title"})
	wantEq(t, rc["matches"], []msg{{"vault": "home", "id": "X-1", "type": "login", "title": "Synthetic login"}}, "matches")
	for _, over := range []map[string]any{{"projection": "id_type_title"}, {"query": "login"}, {"mode": "title_exact", "query": "Synthetic login"}} {
		r.cli.Calls = nil
		rc, isErr := r.search(over) // work has no titles: neither shown nor matched on
		if rc["outcome"] != "denied" || rc["code"] != "scope_denied" || !isErr {
			t.Errorf("%v: %v", over, rc)
		}
		if _, has := rc["matches"]; has {
			t.Errorf("%v: matches", over)
		}
		if len(r.cli.Calls) != 0 {
			t.Errorf("%v: the backend was asked", over)
		}
	}
}

func TestWithoutTheSearchPermissionNothingIsListed(t *testing.T) {
	r := newToolsRig(t)
	r.configure(map[string]any{"search": false, "read": []any{"login.password"}}, nil)
	rc, isErr := r.search(nil)
	if rc["code"] != "scope_denied" || !isErr || len(r.cli.Calls) != 0 {
		t.Errorf("%v %v %d", rc, isErr, len(r.cli.Calls))
	}
}

func TestAQueryWithoutAModeMatchesWordsInTheTitleAndTheModeCanBeNamed(t *testing.T) {
	r := newToolsRig(t)
	rc, _ := r.search(map[string]any{"vaults": []any{"home"}, "projection": "id_type_title", "query": "synthetic LOGIN"})
	wantEq(t, idsOf(rc), []string{"X-1"}, "title words")
	rc, _ = r.search(map[string]any{"vaults": []any{"home"}, "projection": "id_type", "mode": "item_id_exact", "query": "X-1"})
	wantEq(t, rc["outcome"], "found", "exact id outcome")
	wantEq(t, idsOf(rc), []string{"X-1"}, "exact id")
	rc, isErr := r.search(map[string]any{"vaults": []any{"home"}, "projection": "id_type_title", "query": "nothing like it"})
	if rc["outcome"] != "not_found" || len(rc["matches"].([]any)) != 0 || rc["coverage"].(msg)["complete"] != true || isErr {
		t.Errorf("%v %v", rc, isErr)
	}
}

func TestAnIncompleteListingIsReportedAsIncompleteNeverAsNoMatch(t *testing.T) {
	r := newToolsRig(t)
	for k := range r.cli.Items {
		delete(r.cli.Items, k)
	}
	r.cli.ListExtra = map[string]any{"has_more": true}
	rc, isErr := r.search(nil)
	if rc["outcome"] != "incomplete" || rc["code"] != "coverage_unknown" || len(rc["matches"].([]any)) != 0 || !isErr {
		t.Fatalf("%v %v", rc, isErr)
	}
	if rc["coverage"].(msg)["complete"] != false {
		t.Error("complete")
	}
}

func TestMoreMatchesThanTheLimitIsIncompleteToo(t *testing.T) {
	r := newToolsRig(t)
	rc, isErr := r.search(map[string]any{"limit": 1})
	if rc["outcome"] != "incomplete" || len(rc["matches"].([]any)) != 1 || !isErr {
		t.Fatalf("%v %v", rc, isErr)
	}
	cov := rc["coverage"].(msg)
	if cov["complete"] != false || cov["limit_reached"] != true {
		t.Errorf("%v", cov)
	}
}

func TestBadArgumentsAreRefusedBeforeTheBackend(t *testing.T) {
	r := newToolsRig(t)
	for _, over := range []map[string]any{{"vaults": "work"}, {"projection": "everything"}, {"limit": 0}, {"limit": 1000000}, {"query": 5},
		{"mode": "regex", "query": "x"}, {"states": []any{"deleted"}}, {"type_filter": "secret"}, {"extra": 1}} {
		rc, isErr := r.search(over)
		if rc["outcome"] != "denied" || rc["code"] != "invalid_request" || !isErr {
			t.Errorf("%v: %v", over, rc)
		}
	}
	if len(r.cli.Calls) != 0 {
		t.Error("the backend was asked")
	}
	if rc, _ := r.tool("search", map[string]any{}); rc["code"] != "invalid_request" {
		t.Errorf("%v", rc)
	}
}

func TestAnUnknownVaultIsAScopeRefusal(t *testing.T) {
	r := newToolsRig(t)
	rc, isErr := r.search(map[string]any{"vaults": []any{"nowhere"}})
	if rc["code"] != "scope_denied" || !isErr || len(r.cli.Calls) != 0 {
		t.Errorf("%v", rc)
	}
}

func TestThePermissionsAreReadFromTheFileOnEveryCall(t *testing.T) {
	r := newToolsRig(t)
	if rc, _ := r.search(nil); rc["outcome"] != "found" {
		t.Fatalf("%v", rc)
	}
	r.configure(map[string]any{"search": false}, nil)
	if rc, _ := r.search(nil); rc["code"] != "scope_denied" {
		t.Fatalf("%v", rc)
	}
	r.configure(map[string]any{"search": true}, nil)
	if rc, _ := r.search(nil); rc["outcome"] != "found" {
		t.Fatalf("%v", rc)
	}
}

// ---- OutOfTime: the wall clock runs out between taking the session and the re-read of the configuration ----

// runOutOfTime reads 0 twice (the call's start and the slot), then far past the deadline.
func (r *toolsRig) runOutOfTime(name string, args map[string]any) (msg, bool) {
	n := 0
	r.clock.set(func() time.Duration {
		n++
		if n <= 2 {
			return 0
		}
		return 1_000_000_000 * time.Second
	})
	defer r.clock.set(nil)
	return r.tool(name, args)
}

func TestAReadThatIsOutOfTimeIsAResourceLimitAndStartsNothing(t *testing.T) {
	r := newToolsRig(t)
	r.configure(titledReads, nil)
	rc, isErr := r.runOutOfTime("read_login", readArgs(nil))
	if rc["outcome"] != "unavailable" || rc["code"] != "resource_limit" || rc["next_action"] != "narrow_scope" || !isErr {
		t.Fatalf("%v %v", rc, isErr)
	}
	if _, has := rc["value"]; has || len(r.cli.Calls) != 0 {
		t.Error("a value or a backend call")
	}
}

func TestASearchThatIsOutOfTimeSaysWhichLimitAndIsNeverAnEmptyAnswer(t *testing.T) {
	r := newToolsRig(t)
	r.configure(titledReads, nil)
	rc, isErr := r.runOutOfTime("search", map[string]any{"vaults": []any{"work"}, "projection": "id_type", "limit": 10})
	if rc["outcome"] != "unavailable" || rc["code"] != "resource_limit" || len(rc["matches"].([]any)) != 0 || !isErr {
		t.Fatalf("%v %v", rc, isErr)
	}
	cov := rc["coverage"].(msg)
	if cov["complete"] != false || cov["limit_reached"] != true || cov["limit_reason"] != "timeout" || len(r.cli.Calls) != 0 {
		t.Errorf("%v", cov)
	}
}

// ---- Reads ----

func TestALoginFieldAndANoteBodyAreReturnedAsTheValue(t *testing.T) {
	r := newToolsRig(t)
	r.configure(titledReads, nil)
	rc, isErr := r.tool("read_login", readArgs(nil))
	if rc["outcome"] != "ok" || rc["value"] != toolPW || isErr {
		t.Errorf("%v", rc)
	}
	rc, isErr = r.tool("read_note", map[string]any{"vault": "work", "item_id": "N-1", "item_title": noteTitle})
	if rc["outcome"] != "ok" || rc["value"] != toolNote || isErr {
		t.Errorf("%v", rc)
	}
}

func TestAMissingReadSelectorRefusesBeforeTheBackendIsAskedForAnything(t *testing.T) {
	r := newToolsRig(t)
	r.configure(titledReads, nil)
	type call struct {
		name string
		args map[string]any
	}
	for _, c := range []call{
		{"read_login", readArgs(map[string]any{"field": "login.username"})},         // password only
		{"read_login", readArgs(map[string]any{"vault": "home", "item_id": "X-1"})}, // reads nothing
		{"read_note", map[string]any{"vault": "home", "item_id": "N-1", "item_title": noteTitle}},
	} {
		rc, isErr := r.tool(c.name, c.args)
		if rc["outcome"] != "denied" || rc["code"] != "scope_denied" || !isErr {
			t.Errorf("%s %v: %v", c.name, c.args, rc)
		}
		if _, has := rc["value"]; has {
			t.Error("a value")
		}
		if len(r.cli.Calls) != 0 {
			t.Errorf("the backend was started for a refused read: %v", r.cli.Verbs())
		}
	}
	r.configure(map[string]any{"read": []any{"login.password"}, "titles": true}, nil)
	rc, _ := r.tool("read_note", map[string]any{"vault": "work", "item_id": "N-1", "item_title": noteTitle}) // the note body is its own selector
	if rc["code"] != "scope_denied" || len(r.cli.Calls) != 0 {
		t.Errorf("%v", rc)
	}
}

func TestTheSelectorsAreReadFromTheFileOnEveryCall(t *testing.T) {
	r := newToolsRig(t)
	r.configure(titledReads, nil)
	args := readArgs(nil)
	if rc, _ := r.tool("read_login", args); rc["outcome"] != "ok" {
		t.Fatalf("%v", rc)
	}
	r.configure(map[string]any{"read": []any{}, "titles": true}, nil)
	if rc, _ := r.tool("read_login", args); rc["code"] != "scope_denied" {
		t.Fatalf("%v", rc)
	}
	r.configure(map[string]any{"read": []any{"login.password"}, "titles": true}, nil)
	if rc, _ := r.tool("read_login", args); rc["outcome"] != "ok" {
		t.Fatalf("%v", rc)
	}
	r.configure(map[string]any{"read": []any{"login.password"}}, nil) // the titles permission is switched off: the same call is now refused
	if rc, _ := r.tool("read_login", args); rc["code"] != "permission_denied" {
		t.Fatalf("%v", rc)
	}
}

func TestBadArgumentsAndWrongItemsAreRefusedWithTheCoreCodes(t *testing.T) {
	r := newToolsRig(t)
	r.configure(titledReads, nil)
	type call struct {
		name string
		args map[string]any
	}
	for _, c := range []call{
		{"read_login", readArgs(map[string]any{"field": nil})},
		{"read_login", readArgs(map[string]any{"field": "note.body"})},
		{"read_login", readArgs(map[string]any{"item_id": 1})},
		{"read_login", readArgs(map[string]any{"item_title": nil})},      // no title
		{"read_note", map[string]any{"vault": "work", "item_id": "N-1"}}, // no title
		{"read_note", map[string]any{"vault": "work", "item_title": noteTitle}},
		{"read_note", map[string]any{"vault": "work", "item_id": "N-1", "item_title": noteTitle, "field": "x"}},
	} {
		rc, isErr := r.tool(c.name, c.args)
		if rc["code"] != "invalid_request" || !isErr {
			t.Errorf("%s %v: %v", c.name, c.args, rc)
		}
	}
	if len(r.cli.Calls) != 0 {
		t.Error("the backend was asked")
	}
	rc, isErr := r.tool("read_login", readArgs(map[string]any{"item_id": "NO-SUCH"}))
	if _, has := rc["value"]; !isErr || has {
		t.Errorf("%v", rc)
	}
	rc, isErr = r.tool("read_login", readArgs(map[string]any{"item_id": "N-1", "item_title": noteTitle})) // a note is no login
	if _, has := rc["value"]; !isErr || has {
		t.Errorf("%v", rc)
	}
}

// ---- ConfigAndAudit ----

// calls is the seven calls of the Python ConfigAndAudit.calls().
func (r *toolsRig) calls() {
	r.search(nil)
	r.search(map[string]any{"vaults": []any{"home"}, "projection": "id_type_title"})
	r.search(map[string]any{"projection": "id_type_title"})
	r.tool("read_login", readArgs(nil))
	r.tool("read_login", readArgs(map[string]any{"vault": "home", "item_id": "X-1"}))
	r.tool("read_note", map[string]any{"vault": "work", "item_id": "N-1", "item_title": noteTitle})
	r.tool("read_note", map[string]any{"vault": "work"})
}

func dirListing(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func TestTheServerNeverWritesItsConfigurationFile(t *testing.T) {
	r := newToolsRig(t)
	r.configure(titledReads, nil)
	if err := os.Chmod(r.cfgPath, 0o400); err != nil {
		t.Fatal(err)
	}
	snap := func() ([]byte, os.FileInfo, []string) {
		data, err := os.ReadFile(r.cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(r.cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		return data, info, dirListing(t, r.cfgDir)
	}
	b0, i0, l0 := snap()
	r.calls()
	b1, i1, l1 := snap()
	if string(b0) != string(b1) || !i0.ModTime().Equal(i1.ModTime()) || i0.Mode() != i1.Mode() || i0.Size() != i1.Size() ||
		i0.Sys().(*syscall.Stat_t).Ino != i1.Sys().(*syscall.Stat_t).Ino {
		t.Error("the configuration file changed")
	}
	wantEq(t, append(l0, "state"), l1, "directory listing") // only the audit directory appeared
}

func TestOneAuditLinePerCallWithTheToolTheVaultTheItemAndTheOutcomeAndNoValue(t *testing.T) {
	r := newToolsRig(t)
	r.configure(titledReads, nil)
	r.calls()
	lines := r.auditLines()
	type row struct {
		tool, vault string
		item        any
		outcome     string
		code        string
	}
	want := []row{
		{"search", "work", nil, "found", "none"}, {"search", "home", nil, "found", "none"}, {"search", "work", nil, "found", "none"},
		{"read_login", "work", "L-1", "ok", "none"}, {"read_login", "home", "X-1", "denied", "scope_denied"},
		{"read_note", "work", "N-1", "ok", "none"}, {"read_note", "work", nil, "denied", "invalid_request"}}
	if len(lines) != len(want) {
		t.Fatalf("%d lines: %v", len(lines), lines)
	}
	for i, l := range lines {
		got := row{l["tool"].(string), l["vault"].(string), l["item_id"], l["outcome"].(string), l["code"].(string)}
		if got != want[i] {
			t.Errorf("line %d: %v", i, l)
		}
		keys := 6
		if l["tool"] == "read_login" {
			keys = 7
			if _, has := l["field"]; !has {
				t.Errorf("line %d: no field", i)
			}
		}
		if len(l) != keys {
			t.Errorf("line %d: keys %v", i, l)
		}
	}
}

func TestASearchOverSeveralVaultsNamesThemAll(t *testing.T) {
	r := newToolsRig(t)
	r.configure(titledReads, nil)
	r.search(map[string]any{"vaults": []any{"work", "home"}})
	if got := r.auditLines()[0]["vault"]; got != "work,home" {
		t.Errorf("%v", got)
	}
}

func TestOnlyTextShapedLikeAKeyOrAnIdReachesTheLog(t *testing.T) {
	r := newToolsRig(t)
	r.configure(titledReads, nil)
	sentinel := "pass word with spaces\n and a line"
	r.tool("read_login", map[string]any{"vault": sentinel, "item_id": sentinel, "item_title": sentinel, "field": "login.password"})
	r.tool("read_note", map[string]any{"vault": 5, "item_id": []any{"N-1"}, "item_title": noteTitle})
	r.tool("read_note", map[string]any{"vault": strings.Repeat("X", 100), "item_id": strings.Repeat("a", 600), "item_title": noteTitle})
	r.search(map[string]any{"vaults": []any{sentinel, 3}})
	lines := r.auditLines()
	if len(lines) != 4 {
		t.Fatalf("%d lines", len(lines))
	}
	for _, l := range lines {
		if l["vault"] != nil || l["item_id"] != nil {
			t.Errorf("%v", l)
		}
	}
	if data, _ := os.ReadFile(r.auditPath); strings.Contains(string(data), "spaces") {
		t.Error("client text in the log")
	}
}

func TestACallWhoseAuditLineCannotBeWrittenReturnsNoValue(t *testing.T) {
	r := newToolsRig(t)
	r.configure(titledReads, nil)
	blocker := r.cfgDir + "/blocker"
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r.auditPath = blocker + "/audit.jsonl"
	rc, isErr := r.tool("read_login", readArgs(nil))
	if _, has := rc["value"]; rc["code"] != "audit_unavailable" || !isErr || has {
		t.Errorf("%v", rc)
	}
}
