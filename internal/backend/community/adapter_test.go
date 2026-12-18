package community_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

func itemVerbs(g *rig) []string {
	var out []string
	for _, c := range g.cli.Calls {
		if c.Argv[2] == "items" {
			out = append(out, c.Argv[3])
		}
	}
	return out
}

// -- reads -----------------------------------------------------------------------------------------------

func TestTheLoginPasswordIsReturnedExactlyAndACollidingCustomFieldIsNeverUsed(t *testing.T) {
	g := newRig(t)
	g.cli.Items[fakecli.Ref{"S-1", "L-1"}]["password"] = trickyPassword
	res := g.read("L-1", "login.password")
	if !isOK(res) || res.Value != trickyPassword {
		t.Fatalf("%+v", res)
	}
	eqStrings(t, itemVerbs(g), []string{"get"})
	g.checkNoSecretInArgv(trickyPassword)
}

func TestAnEmptyPasswordIsAnEmptyValueNotAFallbackToACustomField(t *testing.T) {
	g := newRig(t)
	g.cli.Items[fakecli.Ref{"S-1", "L-1"}]["password"] = ""
	if res := g.read("L-1", "login.password"); !isOK(res) || res.Value != "" {
		t.Fatalf("%+v", res)
	}
}

func TestTheLoginUsernameAndEmailAreEachReturnedAloneThroughTheSameReadPath(t *testing.T) {
	g := newRig(t)
	doc := g.cli.Items[fakecli.Ref{"S-1", "L-1"}]
	doc["username"], doc["email"] = " user name\n", "mail@example.invalid"
	doc["fields"] = append(doc["fields"].([]any), map[string]any{"name": "username", "value": "custom-colliding-username", "type": "text"})
	for sel, want := range map[string]string{"login.username": " user name\n", "login.email": "mail@example.invalid"} {
		g.cli.Calls = nil
		res := g.read("L-1", sel)
		if !isOK(res) || res.Value != want {
			t.Fatalf("%s: %+v", sel, res)
		}
		eqStrings(t, itemVerbs(g), []string{"get"})
		noLeak(t, res, "old-password")
	}
}

func TestAnAbsentOrEmptyUsernameOrEmailIsAnEmptyValueNeverAnotherFields(t *testing.T) {
	g := newRig(t)
	doc := g.cli.Items[fakecli.Ref{"S-1", "L-1"}]
	delete(doc, "username") // the CLI omits an empty string
	doc["email"] = ""
	for _, sel := range []string{"login.username", "login.email"} {
		if res := g.read("L-1", sel); !isOK(res) || res.Value != "" {
			t.Fatalf("%s: %+v", sel, res)
		}
	}
}

func TestAUsernameOrEmailThatIsNotTextIsMalformedAndReleasesNothing(t *testing.T) {
	for sel, key := range map[string]string{"login.username": "username", "login.email": "email"} {
		g := newRig(t)
		g.cli.Items[fakecli.Ref{"S-1", "L-1"}][key] = []any{"not", "text"}
		res := g.read("L-1", sel)
		if res.Completion != contract.Malformed || res.Value != nil {
			t.Fatalf("%s: %+v", sel, res)
		}
	}
}

func TestTheTotpSeedAndForeignSelectorsAreNotAReadValue(t *testing.T) {
	g := newRig(t)
	for _, sel := range []string{"login.totp", "note.body", "login.nope", ""} {
		res := g.read("L-1", sel)
		if !isNotStarted(res) && res.Termination != contract.SpawnFailed {
			t.Fatalf("%q: %+v", sel, res)
		}
	}
	if len(g.cli.Calls) != 0 {
		t.Fatal("a refused selector started a process")
	}
}

func TestTheNoteBodyIsReturnedExactlyUntrimmed(t *testing.T) {
	g := newRig(t)
	g.cli.Items[fakecli.Ref{"S-1", "N-1"}]["note"] = trickyNote
	if res := g.note("N-1"); !isOK(res) || res.Value != trickyNote {
		t.Fatalf("%+v", res)
	}
}

func TestAWrongTypeIsUnresolvedAndReleasesNothing(t *testing.T) {
	g := newRig(t)
	for _, res := range []contract.PortResult{g.read("N-1", "login.password"), g.note("L-1")} {
		if res.Completion != contract.Unresolved || res.Value != nil {
			t.Fatalf("%+v", res)
		}
	}
}

func TestAnItemOfAnotherShareIsRefusedBeforeAnyValueLeaves(t *testing.T) {
	g := newRig(t)
	g.cli.Items[fakecli.Ref{"S-1", "L-1"}]["share_id"] = "S-2"
	res := g.read("L-1", "login.password")
	if res.Completion != contract.ScopeMismatch || res.Value != nil {
		t.Fatalf("%+v", res)
	}
}

func TestAVaultWhoseIdIsNotTheConfiguredShareIsRefusedBeforeTheItemIsEvenRequested(t *testing.T) {
	g := newRig(t)
	g.cli.Vaults[0]["vault_id"] = "V-OTHER"
	res := g.read("L-1", "login.password")
	if res.Completion != contract.ScopeMismatch || res.Value != nil {
		t.Fatalf("%+v", res)
	}
	eqStrings(t, g.verbs(), []string{"vaults"})
}

func TestAMalformedItemIsMalformedAndAFailingCliIsAnUnclassifiedExit(t *testing.T) {
	g := newRig(t)
	doc := g.cli.Items[fakecli.Ref{"S-1", "L-1"}]
	doc["surprise"] = "x" // a key the closed schema does not know
	if res := g.read("L-1", "login.password"); res.Completion != contract.Malformed {
		t.Fatalf("%+v", res)
	}
	delete(doc, "surprise")
	g.cli.Faults["get"] = exit(1, "", "boom "+pw, false)
	res := g.read("L-1", "login.password")
	if res.Completion != contract.Unclassified || res.Termination != contract.Exited || res.Value != nil {
		t.Fatalf("%+v", res)
	}
	noLeak(t, res, pw)
}

func TestTheProducersSkippedCountDoesNotStopAReadButAnUnknownKeyStill(t *testing.T) {
	g := newRig(t)
	doc := g.cli.Items[fakecli.Ref{"S-1", "L-1"}]
	doc["skipped"] = 2
	if res := g.read("L-1", "login.password"); !isOK(res) || res.Value != "old-password" {
		t.Fatalf("%+v", res)
	}
	doc["skipped"] = "2"
	if res := g.read("L-1", "login.password"); res.Completion != contract.Malformed {
		t.Fatalf("%+v", res)
	}
}

func TestAReadItemWithADuplicateKeyANonFiniteConstantOrAFloatIsMalformed(t *testing.T) {
	base := `{"share_id":"S-1","item_id":"L-1","revision":1,"state":1,"type":"login","password":"x"%s}` + "\n"
	for name, tail := range map[string]string{"duplicate key": `,"password":"y"`, "NaN": `,"fields":[NaN]`, "Infinity": `,"fields":[Infinity]`,
		"float": `,"fields":[1.5]`, "exponent": `,"fields":[1e3]`, "trailing data": `}{}`} {
		t.Run(name, func(t *testing.T) {
			g := newRig(t)
			doc := fmt.Sprintf(base, tail)
			if name == "trailing data" {
				doc = fmt.Sprintf(base, "")
				doc = doc[:len(doc)-2] + "}{}\n"
			}
			g.cli.Faults["get"] = exit(0, doc, "", true)
			if res := g.read("L-1", "login.password"); res.Completion != contract.Malformed || res.Value != nil {
				t.Fatalf("%+v", res)
			}
		})
	}
	for name, out := range map[string]string{"no trailing newline": `{"share_id":"S-1","item_id":"L-1","revision":1,"state":1,"type":"login"}`,
		"two newlines":  `{"share_id":"S-1","item_id":"L-1","revision":1,"state":1,"type":"login"}` + "\n\n",
		"leading space": ` {"share_id":"S-1","item_id":"L-1","revision":1,"state":1,"type":"login"}` + "\n", "an array": "[]\n"} {
		t.Run(name, func(t *testing.T) {
			g := newRig(t)
			g.cli.Faults["get"] = exit(0, out, "", true)
			if res := g.read("L-1", "login.password"); res.Completion != contract.Malformed {
				t.Fatalf("%+v", res)
			}
		})
	}
}

// -- discovery ----------------------------------------------------------------------------------------------

func TestEnumerationOfANonEmptyListingIsCompleteForActiveItemsAndListsTheVaultIdsTheCoreExpects(t *testing.T) {
	g := newRig(t)
	res := g.do("discovery")
	if !isOK(res) || !res.ListingComplete || len(res.Records) != 2 {
		t.Fatalf("%+v", res)
	}
	got := map[string]string{}
	for _, r := range res.Records {
		got[r.ID] = r.ItemType
		if r.VaultID != "V-1" || r.ShareID != "S-1" || r.State != "active" {
			t.Fatalf("%+v", r)
		}
	}
	if got["L-1"] != "login" || got["N-1"] != "note" {
		t.Fatalf("%v", got)
	}
	eqStrings(t, g.verbs(), []string{"vaults", "list"})
}

func TestAnEmptyItemListingIsCompleteOnlyWithoutPartialMarksAndAMalformedOneIsRefused(t *testing.T) {
	g := newRig(t)
	delete(g.cli.Items, fakecli.Ref{"S-1", "L-1"})
	delete(g.cli.Items, fakecli.Ref{"S-1", "N-1"})
	for name, extra := range map[string]map[string]any{"none": nil, "zero marks": {"has_more": false, "limited": false, "skipped": 0, "total": 0}} {
		g.cli.ListExtra = extra
		if res := g.do("discovery"); !isOK(res) || len(res.Records) != 0 || !res.ListingComplete {
			t.Fatalf("%s: %+v", name, res)
		}
	}
	for name, extra := range map[string]map[string]any{"skipped": {"skipped": 1}, "has_more": {"has_more": true}, "limited": {"limited": true}, "total": {"total": 4}} {
		g.cli.ListExtra = extra
		if res := g.do("discovery"); !isOK(res) || len(res.Records) != 0 || res.ListingComplete {
			t.Fatalf("%s: %+v", name, res)
		}
	}
	g.cli.ListExtra = nil
	for name, doc := range map[string]string{"count mismatch": `{"items":[],"count":1}`, "unknown key": `{"items":[],"count":0,"extra":1}`,
		"skipped not an int": `{"items":[],"count":0,"skipped":"1"}`, "no items key": `{"count":0}`} {
		g.cli.Faults["list"] = exit(0, doc+"\n", "", true)
		if res := g.do("discovery"); res.Completion != contract.Malformed || res.ListingComplete {
			t.Fatalf("%s: %+v", name, res)
		}
	}
}

func TestTheListingCarriesTitlesAndAliasFactsAndTheFillListingTheSnapshot(t *testing.T) {
	g := newRig(t)
	g.cli.AddItem(fakecli.SeedAlias("S-1", "A-1", "x.word123@alias.example.invalid", "enabled", []string{"me@example.invalid"}, nil))
	res := g.do("discovery")
	byID := map[string]contract.SummaryRecord{}
	for _, r := range res.Records {
		byID[r.ID] = r
	}
	if byID["N-1"].Title != "Synthetic note" || byID["A-1"].Alias == nil || *byID["A-1"].Alias != "x.word123@alias.example.invalid" ||
		byID["A-1"].AliasStatus == nil || *byID["A-1"].AliasStatus != "enabled" || byID["L-1"].Revision != nil {
		t.Fatalf("%+v", byID)
	}
	rich := g.do("fill_list", selector("fill"))
	for _, r := range rich.Records {
		if r.ID == "L-1" && (r.Revision == nil || *r.Revision != 3 || len(r.URLs) != 2) {
			t.Fatalf("%+v", r)
		}
	}
}

func TestAVaultMappingMismatchStopsDiscoveryBeforeAnyListing(t *testing.T) {
	g := newRig(t)
	g.cli.Vaults[0]["id"] = "S-9"
	res := g.do("discovery")
	if res.Completion != contract.ScopeMismatch || len(res.Records) != 0 {
		t.Fatalf("%+v", res)
	}
	eqStrings(t, g.verbs(), []string{"vaults"})
}

func TestARowOfAnotherShareIsReportedAsItIsAndTrashedItemsAreNotInvented(t *testing.T) {
	g := newRig(t)
	g.cli.Items[fakecli.Ref{"S-1", "L-1"}]["state"] = 2
	res := g.do("discovery")
	if len(res.Records) != 1 || res.Records[0].ID != "N-1" {
		t.Fatalf("%+v", res)
	}
	g.cli.Items[fakecli.Ref{"S-1", "N-1"}]["share_id"] = "S-2"
	res = g.do("discovery")
	if !isOK(res) || len(res.Records) != 1 || res.Records[0].ShareID != "S-2" { // the Core reports a row of another share as a scope failure
		t.Fatalf("%+v", res)
	}
}

// -- creates --------------------------------------------------------------------------------------------------

// valuesOf is the one value a write call carries, by field name (none for a call without a `--secret-file`); the call must carry at
// most one value, always on stdin.
func valuesOf(t *testing.T, c fakecli.Call) map[string]string {
	t.Helper()
	files := fakecli.SecretFiles(c.Argv)
	out := map[string]string{}
	if len(files) == 0 {
		if len(c.Stdin) != 0 {
			t.Fatalf("stdin without a value flag: %q", c.Argv)
		}
		return out
	}
	name, ok := strings.CutSuffix(files[0], "=-")
	v, read := fakecli.ReadSecret(c.Stdin)
	if len(files) != 1 || !ok || !read || string(c.Stdin) != v+"\n" {
		t.Fatalf("not one value and exactly its line feed on stdin: %q", c.Argv)
	}
	out[name] = v
	return out
}

func writeOnce(t *testing.T, g *rig) (fakecli.Call, map[string]string) {
	t.Helper()
	w := g.cli.Writes()
	if len(w) != 1 {
		t.Fatalf("%d writes", len(w))
	}
	return w[0], valuesOf(t, w[0])
}

// writeVerbs are the verbs of the write calls, in order.
func writeVerbs(g *rig) []string {
	var out []string
	for _, w := range g.cli.Writes() {
		out = append(out, fakecli.Verb(w.Argv))
	}
	return out
}

func TestALoginCreateWithTwoValuesIsACreateWithThePasswordThenAnUpdateWithTheUsernameAndReturnsTheId(t *testing.T) {
	g := newRig(t)
	res := g.create("login", "New login", map[string]string{"login.username": "u@example.invalid", "login.password": trickyPassword})
	if !isOK(res) || res.ItemID == nil || *res.ItemID != "C-1" || res.Dispatch != contract.Started || res.FieldStates != nil {
		t.Fatalf("%+v", res)
	}
	w := g.cli.Writes()
	if len(w) != 2 {
		t.Fatalf("%d writes", len(w))
	}
	eqStrings(t, writeVerbs(g), []string{"create", "update"})
	eqStrings(t, w[0].Argv, []string{exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=New login", "--secret-file=password=-", "--output=json"})
	eqStrings(t, w[1].Argv, []string{exe, "pass", "items", "update", "--secret-file=username=-", "--output=json", "--", "S-1/C-1"})
	if v := valuesOf(t, w[0]); len(v) != 1 || v["password"] != trickyPassword {
		t.Fatalf("%q", v)
	}
	if v := valuesOf(t, w[1]); len(v) != 1 || v["username"] != "u@example.invalid" {
		t.Fatalf("%q", v)
	}
	stored := g.cli.Items[fakecli.Ref{"S-1", "C-1"}]
	if stored["password"] != trickyPassword || stored["username"] != "u@example.invalid" || stored["name"] != "New login" || stored["type"] != "login" {
		t.Fatalf("%v", stored)
	}
	g.checkNoSecretInArgv(trickyPassword)
}

func TestANoteCreateSendsTheBodyExactlyAndItReadsBackExactly(t *testing.T) {
	g := newRig(t)
	res := g.create("note", "New note", map[string]string{"note.body": trickyNote})
	if !isOK(res) || res.ItemID == nil {
		t.Fatalf("%+v", res)
	}
	_, frames := writeOnce(t, g)
	if len(frames) != 1 || frames["note"] != trickyNote {
		t.Fatalf("%q", frames)
	}
	if back := g.note(*res.ItemID); back.Value != trickyNote {
		t.Fatalf("%+v", back)
	}
}

func TestACreateWithoutSecretValuesSendsNoStdinAtAll(t *testing.T) {
	g := newRig(t)
	if res := g.create("login", "Only a title", map[string]string{}); !isOK(res) {
		t.Fatalf("%+v", res)
	}
	w, _ := writeOnce(t, g)
	if len(w.Stdin) != 0 || len(fakecli.SecretFiles(w.Argv)) != 0 {
		t.Fatalf("%q %q", w.Argv, w.Stdin)
	}
}

func contains(a []string, v string) bool {
	for _, x := range a {
		if x == v {
			return true
		}
	}
	return false
}

func TestTheVaultMappingIsVerifiedBeforeACreateAndAMismatchWritesNothing(t *testing.T) {
	g := newRig(t)
	g.cli.Vaults[0]["vault_id"] = "V-OTHER"
	res := g.create("login", "T", map[string]string{"login.password": pw})
	if !isNotStarted(res) || len(g.cli.Writes()) != 0 {
		t.Fatalf("%+v", res)
	}
	eqStrings(t, g.verbs(), []string{"vaults"})
}

func TestAnUnprovedCreateIsUncertainAndIsNeverRetried(t *testing.T) {
	zero := 0
	short := contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &zero, Stdout: []byte(`{"action":"created"}` + "\n"), StdinWritten: false}
	for name, out := range map[string]contract.ProcessOutcome{"exit 1": exit(1, "", "nope "+pw, false), "timeout": timeoutOutcome(), "short stdin": short} {
		t.Run(name, func(t *testing.T) {
			g := newRig(t)
			g.cli.Faults["create"] = out
			res := g.create("login", "T", map[string]string{"login.password": pw})
			if !isUncertain(res) || res.ItemID != nil {
				t.Fatalf("%+v", res)
			}
			eqStrings(t, g.verbs(), []string{"vaults", "create"})
			noLeak(t, res, pw)
		})
	}
}

func TestAnExitZeroWhoseOutputNamesAnotherShareIsUncertainAndClaimsNoId(t *testing.T) {
	g := newRig(t)
	g.cli.Faults["create"] = result(map[string]any{"ids": []any{"S-2/ZZ"}, "type": nil, "name": nil})
	res := g.create("note", "T", map[string]string{"note.body": noteTx})
	if !isUncertain(res) || res.ItemID != nil {
		t.Fatalf("%+v", res)
	}
}

func TestExitZeroProvesACreateOnlyTogetherWithTheProducersOwnResultObject(t *testing.T) {
	g := newRig(t)
	g.cli.Faults["create"] = result(nil)
	res := g.create("note", "T", map[string]string{"note.body": noteTx})
	if !isOK(res) || res.ItemID == nil || *res.ItemID != "ZZ-9" { // positive control
		t.Fatalf("%+v", res)
	}
	bad := map[string]contract.ProcessOutcome{
		"not json": exit(0, "created\n", "", true), "empty output": exit(0, "", "", true), "empty object": exit(0, "{}\n", "", true),
		"no dry_run key": result(map[string]any{"dry_run": nil}), "dry run": result(map[string]any{"dry_run": true}),
		"another action": result(map[string]any{"action": "updated"}), "count 2": result(map[string]any{"count": 2}),
		"two ids": result(map[string]any{"ids": []any{"S-1/A", "S-1/B"}}), "no ids": result(map[string]any{"ids": []any{}}),
		"another share": result(map[string]any{"ids": []any{"S-2/ZZ"}}), "no item": result(map[string]any{"ids": []any{"S-1/"}}),
		"unknown key": result(map[string]any{"surprise": 1}), "text format": exit(0, "S-1/ZZ-9\n", "", true),
		"count as float": exit(0, `{"action":"created","count":1.0,"dry_run":false,"ids":["S-1/ZZ-9"]}`+"\n", "", true),
		"duplicate key":  exit(0, `{"action":"created","action":"created","count":1,"dry_run":false,"ids":["S-1/ZZ-9"]}`+"\n", "", true),
	}
	for name, out := range bad {
		t.Run(name, func(t *testing.T) {
			g := newRig(t)
			g.cli.Faults["create"] = out
			res := g.create("note", "T", map[string]string{"note.body": noteTx})
			if !isUncertain(res) || res.ItemID != nil {
				t.Fatalf("%+v", res)
			}
			eqStrings(t, g.verbs(), []string{"vaults", "create"}) // one attempt, never retried
		})
	}
}

func TestAnExplicitlyEmptyCreateValueIsTheSameItemAsAnAbsentOneAndNothingIsDropped(t *testing.T) {
	g := newRig(t)
	for _, f := range []map[string]string{{"login.password": ""}, {}} {
		g.cli.Calls = nil
		res := g.create("login", "T", f)
		if !isOK(res) {
			t.Fatalf("%+v", res)
		}
		stored := g.cli.Items[fakecli.Ref{"S-1", *res.ItemID}]
		if stored["password"] != "" || stored["note"] != "" {
			t.Fatalf("%v", stored)
		}
		w, _ := writeOnce(t, g)
		if len(w.Stdin) != 0 || len(fakecli.SecretFiles(w.Argv)) != 0 {
			t.Fatalf("%q", w.Argv)
		}
	}
	res := g.create("note", "T", map[string]string{"note.body": ""})
	if !isOK(res) || g.cli.Items[fakecli.Ref{"S-1", *res.ItemID}]["note"] != "" {
		t.Fatalf("%+v", res)
	}
}

func TestAWhitespaceOnlyValueOrOneEndingInALoneCarriageReturnIsRefusedBeforeAnyProcess(t *testing.T) {
	for name, v := range map[string]string{"spaces": "   ", "line feed": "\n", "tab": " \n\t", "lone CR": "secret\r", "NBSP": "\u00a0"} {
		for _, kind := range []string{"login", "note"} {
			g := newRig(t)
			sel := "login.password"
			if kind == "note" {
				sel = "note.body"
			}
			res := g.create(kind, "T", map[string]string{sel: v})
			if !isNotStarted(res) || len(g.cli.Calls) != 0 {
				t.Fatalf("%s %s: %+v", name, kind, res)
			}
			noLeak(t, res, v)
		}
	}
}

// -- updates --------------------------------------------------------------------------------------------------

func snapshot(doc fakecli.Doc) map[string]any {
	b, _ := json.Marshal(doc)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func TestAPasswordUpdateChangesOnlyThePasswordAndKeepsEveryOtherVisibleField(t *testing.T) {
	g := newRig(t)
	login := g.cli.Items[fakecli.Ref{"S-1", "L-1"}]
	before := snapshot(login)
	res := g.update("login", "L-1", map[string]string{"login.password": trickyPassword})
	if !isOK(res) {
		t.Fatalf("%+v", res)
	}
	eqStrings(t, g.verbs(), []string{"vaults", "get", "update"}) // the target is verified before the write
	_, frames := writeOnce(t, g)
	if len(frames) != 1 || frames["password"] != trickyPassword {
		t.Fatalf("%q", frames)
	}
	after := snapshot(login)
	if after["password"] != trickyPassword || after["revision"].(float64) != before["revision"].(float64)+1 {
		t.Fatalf("%v", after)
	}
	delete(after, "password")
	delete(before, "password")
	delete(after, "revision")
	delete(before, "revision")
	if fmt.Sprint(after) != fmt.Sprint(before) {
		t.Fatal("another field changed")
	}
}

func TestANoteUpdateChangesOnlyTheNoteAndDoesNotTrimIt(t *testing.T) {
	g := newRig(t)
	note := g.cli.Items[fakecli.Ref{"S-1", "N-1"}]
	before := snapshot(note)
	if res := g.update("note", "N-1", map[string]string{"note.body": trickyNote}); !isOK(res) {
		t.Fatalf("%+v", res)
	}
	_, frames := writeOnce(t, g)
	if len(frames) != 1 || frames["note"] != trickyNote {
		t.Fatalf("%q", frames)
	}
	after := snapshot(note)
	if after["note"] != trickyNote || after["revision"].(float64) != before["revision"].(float64)+1 {
		t.Fatalf("%v", after)
	}
}

func TestTheWrongTypeIsRefusedBeforeAnyWriteForBothOperations(t *testing.T) {
	g := newRig(t)
	for _, c := range []struct{ kind, id, field string }{{"login", "N-1", "login.password"}, {"note", "L-1", "note.body"}} {
		g.cli.Calls = nil
		res := g.update(c.kind, c.id, map[string]string{c.field: pw})
		if !isNotStarted(res) || len(g.cli.Writes()) != 0 {
			t.Fatalf("%+v", res)
		}
	}
	if g.cli.Items[fakecli.Ref{"S-1", "N-1"}]["note"] != " note body\n" || g.cli.Items[fakecli.Ref{"S-1", "L-1"}]["password"] != "old-password" {
		t.Fatal("an item changed")
	}
}

func TestAForeignOrMissingTargetIsRefusedBeforeAnyWrite(t *testing.T) {
	g := newRig(t)
	g.cli.Items[fakecli.Ref{"S-1", "L-1"}]["share_id"] = "S-2"
	if res := g.update("login", "L-1", map[string]string{"login.password": pw}); !isNotStarted(res) {
		t.Fatalf("%+v", res)
	}
	if res := g.update("login", "NOPE", map[string]string{"login.password": pw}); !isNotStarted(res) {
		t.Fatalf("%+v", res)
	}
	if len(g.cli.Writes()) != 0 {
		t.Fatal("a write started")
	}
}

func TestAVaultMappingMismatchStopsAnUpdateAfterOneCall(t *testing.T) {
	g := newRig(t)
	g.cli.Vaults[0]["vault_id"] = "V-OTHER"
	if res := g.update("login", "L-1", map[string]string{"login.password": pw}); !isNotStarted(res) {
		t.Fatalf("%+v", res)
	}
	eqStrings(t, g.verbs(), []string{"vaults"})
}

func TestWhatTheBackendDoesNotEditIsRefusedBeforeAnyProcessStarts(t *testing.T) {
	g := newRig(t)
	for name, c := range map[string]struct {
		kind, id string
		fields   map[string]string
	}{
		"empty password": {"login", "L-1", map[string]string{"login.password": ""}}, "blank password": {"login", "L-1", map[string]string{"login.password": " \t"}},
		"lone CR note": {"note", "N-1", map[string]string{"note.body": "x\r"}}, "empty note": {"note", "N-1", map[string]string{"note.body": ""}},
		"totp":                  {"login", "L-1", map[string]string{"login.password": pw, "login.totp": "x"}},
		"invalid utf-8":         {"login", "L-1", map[string]string{"login.password": pw + "\xed\xa0\x80"}},
		"login field on a note": {"note", "N-1", map[string]string{"login.username": "u"}},
		"empty":                 {"login", "L-1", map[string]string{}}, "note field on a login": {"login", "L-1", map[string]string{"note.body": "x"}},
		"empty username": {"login", "L-1", map[string]string{"login.username": ""}}, "empty email": {"login", "L-1", map[string]string{"login.email": ""}},
	} {
		if res := g.update(c.kind, c.id, c.fields); !isNotStarted(res) {
			t.Fatalf("%s: %+v", name, res)
		}
	}
	if len(g.cli.Calls) != 0 {
		t.Fatal("a process started")
	}
}

func TestAnUnprovedUpdateIsUncertainAfterExactlyOneAttempt(t *testing.T) {
	zero := 0
	short := contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &zero, Stdout: []byte("{}\n"), StdinWritten: false}
	for name, out := range map[string]contract.ProcessOutcome{"exit 1": exit(1, "", "nope "+pw, false), "timeout": timeoutOutcome(), "short stdin": short} {
		t.Run(name, func(t *testing.T) {
			g := newRig(t)
			g.cli.Faults["update"] = out
			res := g.update("login", "L-1", map[string]string{"login.password": pw})
			if !isUncertain(res) {
				t.Fatalf("%+v", res)
			}
			eqStrings(t, g.verbs(), []string{"vaults", "get", "update"})
			noLeak(t, res, pw)
		})
	}
}

func TestExitZeroProvesAnUpdateOnlyTogetherWithTheProducersOwnResultObject(t *testing.T) {
	upd := func(over map[string]any) contract.ProcessOutcome {
		base := map[string]any{"action": "updated", "ids": []any{"S-1/L-1"}, "type": nil, "name": nil}
		for k, v := range over {
			base[k] = v
		}
		return result(base)
	}
	g := newRig(t)
	g.cli.Faults["update"] = upd(nil)
	if res := g.update("login", "L-1", map[string]string{"login.password": pw}); !isOK(res) {
		t.Fatalf("%+v", res)
	}
	bad := map[string]contract.ProcessOutcome{
		"not json": exit(0, "updated\n", "", true), "empty output": exit(0, "", "", true), "empty object": exit(0, "{}\n", "", true),
		"no dry_run key": upd(map[string]any{"dry_run": nil}), "dry run": upd(map[string]any{"dry_run": true}),
		"another action": upd(map[string]any{"action": "created"}), "count 0": upd(map[string]any{"count": 0}),
		"another item": upd(map[string]any{"ids": []any{"S-1/L-2"}}), "another share": upd(map[string]any{"ids": []any{"S-2/L-1"}}),
		"no ids": upd(map[string]any{"ids": []any{}}),
	}
	for name, out := range bad {
		t.Run(name, func(t *testing.T) {
			g := newRig(t)
			g.cli.Faults["update"] = out
			res := g.update("login", "L-1", map[string]string{"login.password": pw})
			if !isUncertain(res) {
				t.Fatalf("%+v", res)
			}
			eqStrings(t, g.verbs(), []string{"vaults", "get", "update"})
		})
	}
}

// -- the adapter itself ------------------------------------------------------------------------------------------

type runnerFunc func(contract.ProcessSpec) contract.ProcessOutcome

func (f runnerFunc) Run(s contract.ProcessSpec) contract.ProcessOutcome { return f(s) }

func TestARunnerThatPanicsOrReturnsGarbageIsANotStartedWriteAndLeaksNothing(t *testing.T) {
	runners := map[string]runnerFunc{
		"panicking": func(contract.ProcessSpec) contract.ProcessOutcome { panic("EXC-SENTINEL " + pw) },
		"garbage":   func(contract.ProcessSpec) contract.ProcessOutcome { return contract.ProcessOutcome{Termination: pw} },
	}
	for rname, run := range runners {
		g := newRig(t)
		g.ad = community.New(run)
		for _, c := range []struct {
			role string
			opts []opt
		}{
			{"create", []opt{selector("create.login"), title("T"), fields(map[string]string{"login.password": pw})}},
			{"update", []opt{selector("update.login"), item("L-1"), fields(map[string]string{"login.password": pw})}},
			{"read", []opt{selector("login.password"), item("L-1")}}, {"discovery", nil},
		} {
			t.Run(rname+"/"+c.role, func(t *testing.T) {
				res := g.do(c.role, c.opts...)
				if res.Termination != contract.SpawnFailed {
					t.Fatalf("%+v", res)
				}
				if strings.Contains(fmt.Sprintf("%+v", res), "SENTINEL") {
					t.Fatal("the result leaks")
				}
				if (c.role == "create" || c.role == "update") && res.Dispatch != contract.NotStarted {
					t.Fatalf("%+v", res)
				}
			})
		}
	}
}

func TestARequestWithoutAVaultIdCannotBeVerifiedAndStartsNothing(t *testing.T) {
	g := newRig(t)
	r := contract.PortRequest{Contract: g.c, Role: "read", Executable: exe, SessionDirectory: "/syn/d1", ShareID: "S-1", ItemID: ptr("L-1"),
		SelectorID: ptr("login.password"), StdoutBudget: 1 << 20, StderrBudget: 1 << 16, Remaining: 10 * time.Second}
	res := g.ad.Execute(r)
	if res.Termination != contract.SpawnFailed || len(g.cli.Calls) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestARequestWithNoTimeLeftStartsNothing(t *testing.T) {
	g := newRig(t)
	r := contract.PortRequest{Contract: g.c, Role: "discovery", Executable: exe, SessionDirectory: "/syn/d1", ShareID: "S-1", VaultID: ptr("V-1"),
		StdoutBudget: 1 << 20, StderrBudget: 1 << 16}
	if res := g.ad.Execute(r); res.Termination != contract.SpawnFailed || len(g.cli.Calls) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestTheBudgetIsOneDeadlineAcrossTheCallsOfOneOperation(t *testing.T) {
	cli := fakecli.New(exe)
	cli.AddVault("S-1", "V-1")
	var timeouts []time.Duration
	ad := community.New(runnerFunc(func(s contract.ProcessSpec) contract.ProcessOutcome {
		timeouts = append(timeouts, s.Timeout)
		time.Sleep(2 * time.Millisecond)
		return cli.Run(s)
	}))
	g := &rig{t: t, cli: cli, ad: ad, c: testContract()}
	g.do("read", item("L-1"), selector("login.password"), func(r *contract.PortRequest) { r.Remaining = 5 * time.Second })
	if len(timeouts) != 2 { // the vault check, then the read of an item the fake does not have
		t.Fatalf("%v", timeouts)
	}
	if !(0 < timeouts[1] && timeouts[1] < timeouts[0] && timeouts[0] <= 5*time.Second) {
		t.Fatalf("%v", timeouts)
	}
}

func TestTheContainedFlagOfTheOutcomeIsReportedAsItIs(t *testing.T) {
	g := newRig(t)
	g.ad = community.New(runnerFunc(func(s contract.ProcessSpec) contract.ProcessOutcome {
		out := g.cli.Run(s)
		out.Contained = false // the real runner reports false for every call; the core tolerates that for a validated success only
		return out
	}))
	if res := g.read("L-1", "login.password"); !isOK(res) || res.Contained || res.Value != "old-password" {
		t.Fatalf("%+v", res)
	}
	if res := g.create("note", "T", map[string]string{"note.body": noteTx}); !isOK(res) || res.Contained {
		t.Fatalf("%+v", res)
	}
	if res := g.read("N-1", "login.password"); res.Completion != contract.Unresolved || res.Contained {
		t.Fatalf("%+v", res)
	}
}

func TestTheLimitsAndTheTerminationOfTheProcessAreReported(t *testing.T) {
	g := newRig(t)
	g.cli.Faults["get"] = timeoutOutcome()
	if res := g.read("L-1", "login.password"); res.Termination != contract.Timeout || res.Completion != contract.Unclassified {
		t.Fatalf("%+v", res)
	}
	g = newRig(t)
	g.do("read", item("L-1"), selector("login.password"), func(r *contract.PortRequest) { r.StdoutBudget = 300 }) // the get answer is larger
	res := g.do("read", item("L-1"), selector("login.password"), func(r *contract.PortRequest) { r.StdoutBudget = 300 })
	if res.Termination != contract.Limit || res.ConsumedStdout <= 300 || res.Value != nil {
		t.Fatalf("%+v", res)
	}
}

func TestTheNoSessionAnswerIsAQualifiedSessionErrorOnEveryStep(t *testing.T) {
	g := newRig(t)
	g.c.ErrorClasses = []contract.ErrorClass{{ClassID: "not_signed_in", Category: "session", ExitCode: 2, ProvesNoChange: true,
		StderrExact: []byte("Error: You are not signed in.\nTry:   proton account login\n")}}
	for _, verb := range []string{"vaults", "list", "get", "create"} {
		g.cli.Faults[verb] = fakecli.NotSignedIn()
		var res contract.PortResult
		switch verb {
		case "list":
			res = g.do("discovery")
		case "create":
			res = g.create("note", "T", map[string]string{"note.body": "x"})
		default:
			res = g.read("L-1", "login.password")
		}
		if res.Completion != contract.QualifiedError || res.ErrorClass == nil || *res.ErrorClass != "not_signed_in" || res.Value != nil || res.Dispatch != contract.Started {
			t.Errorf("%s: %+v", verb, res)
		}
		delete(g.cli.Faults, verb)
	}
	g.cli.Calls = nil
	g.cli.SignedOut = true
	if res := g.create("note", "T", map[string]string{"note.body": "x"}); res.ErrorClass == nil || len(g.cli.Writes()) != 0 {
		t.Errorf("%+v", res)
	}
	g.cli.SignedOut = false
	g.cli.Faults["vaults"] = exit(2, "", "Error: You are not signed in.\nTry:   proton account login\nx", true) // not the answer: unclassified
	if res := g.read("L-1", "login.password"); res.Completion != contract.Unclassified || res.ErrorClass != nil {
		t.Errorf("%+v", res)
	}
}
