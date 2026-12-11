//go:build linux || darwin

// Translation of tests/test_search_trash.py: the user-visible title search (`discover` mode `title_contains`) and the reversible
// item removal (`trash.item`) over the community backend. The real core, the real community adapter and the real contract
// constants run over the fake community CLI. The Python suite drove them through the tool handlers; the handlers are the MCP
// layer (group D), so each call here goes to the core directly. Nothing here shows what a built CLI prints or does.

package core_test

import (
	"encoding/json"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
)

const (
	dscPW   = sentinelPassword
	dscNote = sentinelNote
	dscMail = "private-address@example.invalid"
)

// dscSentinels are the secret-looking values no receipt, argv or stdin may carry.
var dscSentinels = []string{dscPW, dscNote, dscMail, "old-password", "custom-colliding-password", "https://one.example.invalid"}

// dscBanks are ten titles that contain "bank" in some case.
var dscBanks = []string{"Bank of Synthetic", "MY BANK", "bAnK card", "Savings bank", "Online-Banking", "Bank", "Offshore BANK account",
	"bank-2", "Joint Bank", "Mybank"}

// dscCase is the Python suite's Case: the work vault shows titles and reads passwords and notes, the home vault shows no titles.
type dscCase struct {
	*rig
	seen []core.Receipt
}

func dscNewCase(t *testing.T, workMore map[string]any) *dscCase {
	t.Helper()
	r := newRig(t)
	r.dscClear()
	r.writeConfig(twoVaults(true, false, []string{"login.password", "note.body"}, nil, workMore))
	c := &dscCase{rig: r}
	t.Cleanup(func() {
		blob := dscJSON(c.seen) + " " + r.dscArgvText()
		for _, secret := range dscSentinels {
			if strings.Contains(blob, secret) {
				t.Errorf("a secret-looking value is in a receipt, an argv or a stdin: %q", secret)
			}
		}
		if len(r.cli.PermanentDeletes) != 0 {
			t.Error("a permanent deletion reached the CLI")
		}
	})
	return c
}

// tool is one call as a host would make it: a read is the untitled read run_with_secret makes.
func (c *dscCase) tool(operation string, args map[string]any) core.Receipt {
	c.t.Helper()
	opts := core.CallOptions{Untitled: strings.HasPrefix(operation, "read.")}
	receipt := c.core.CallWith(operation, args, opts)
	c.seen = append(c.seen, receipt)
	return receipt
}

func (c *dscCase) popSeen() { c.seen = c.seen[:len(c.seen)-1] }

// search is a discovery with the Python suite's defaults; extra replaces keys.
func (c *dscCase) search(mode, query string, extra map[string]any) core.Receipt {
	c.t.Helper()
	args := map[string]any{"mode": mode, "vaults": listOf("work"), "projection": "id_type_title", "limit": 100}
	if query != "" {
		args["query"] = query
	}
	for k, v := range extra {
		args[k] = v
	}
	return c.tool("discover", args)
}

// fill is `total` synthetic logins in the vault: the given titles last in id order, the rest are fillers that sort first.
func (c *dscCase) fill(total int, titles []string, share ...string) {
	s := "S-1"
	if len(share) > 0 {
		s = share[0]
	}
	for i := 0; i < total-len(titles); i++ {
		c.cli.AddItem(fakecli.SeedLogin(s, "F-"+dscPad(i), map[string]any{"name": "Filler entry " + dscPad(i), "password": dscPW, "email": dscMail}))
	}
	for i, title := range titles {
		c.cli.AddItem(fakecli.SeedLogin(s, "M-"+dscPad(i), map[string]any{"name": title, "password": dscPW, "email": dscMail}))
	}
}

func dscPad(i int) string { return strings.Repeat("0", 4-len(strconv.Itoa(i))) + strconv.Itoa(i) }

func (c *dscCase) login(share, id string, over map[string]any) fakecli.Doc {
	return c.cli.AddItem(fakecli.SeedLogin(share, id, over))
}

func dscTitlesOf(t *testing.T, r core.Receipt) []string {
	t.Helper()
	out := []string{}
	for _, m := range dscMatchList(t, r) {
		out = append(out, m["title"].(string))
	}
	return out
}

func dscTypeSet(t *testing.T, r core.Receipt, key string) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, m := range dscMatchList(t, r) {
		seen[m[key].(string)] = true
	}
	out := []string{}
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---- Contract --------------------------------------------------------------------------------------------------------

func TestTheCommunityListingIsDeclaredCompleteForActiveItemsAndForNothingElse(t *testing.T) {
	k := live.CommunityContract()
	dscSame(t, "covered states", k.CoveredStates, map[string]bool{"active": true}) // the listing drops every trashed item before it prints
	if !k.RestrictionsProved || !strings.HasSuffix(k.ID, "-v3") || !k.Operations["trash.item"] || k.Operations["delete.item"] {
		t.Fatalf("%+v", k)
	}
}

// not translated: the official reference contract (live.CONTRACT) is not ported.
// (test_the_official_contract_is_not_changed_by_the_community_analysis)

// ---- Search --------------------------------------------------------------------------------------------------------------

func TestSearch200EntriesWith10BankTitlesReturnExactlyThoseTenWithNoCoverageWarning(t *testing.T) {
	c := dscNewCase(t, nil)
	c.fill(200, dscBanks)
	receipt := c.search("title_contains", "bank", nil)
	wantTriple(t, receipt, core.Found)
	got, want := dscTitlesOf(t, receipt), append([]string{}, dscBanks...)
	sort.Strings(got)
	sort.Strings(want)
	dscSame(t, "titles", got, want)
	dscSame(t, "types", dscTypeSet(t, receipt, "type"), []string{"login"})
	dscSame(t, "vaults", dscTypeSet(t, receipt, "vault"), []string{"work"})
	coverage := dscCoverage(t, receipt)
	dscSame(t, "states", coverage["states"], []string{"active"})
	dscWantCoverage(t, receipt, true, false)
	dscSame(t, "verbs", c.verbs(), []string{"vaults", "list"}) // one listing; no per-item reads
}

func TestTheResultDoesNotDependOnHowLargeTheVaultIs(t *testing.T) {
	c := dscNewCase(t, nil)
	for _, total := range []int{10, 11, 200, 2500} {
		c.dscClear()
		c.cli.Calls = nil
		c.fill(total, dscBanks)
		receipt := c.search("title_contains", "BANK", nil)
		wantTriple(t, receipt, core.Found)
		if len(dscMatchList(t, receipt)) != 10 {
			t.Fatalf("total %d: %d matches", total, len(dscMatchList(t, receipt)))
		}
		dscWantComplete(t, receipt, true)
	}
}

func TestOnlyTitlesAreSearchedNeverEmailsUrlsNotesOrPasswords(t *testing.T) {
	c := dscNewCase(t, nil)
	c.fill(30, dscBanks)
	c.login("S-1", "A-1", map[string]any{"name": "Unrelated", "email": "bank@example.invalid", "username": "bank-user", "note": "bank note"})
	receipt := c.search("title_contains", "bank", nil)
	for _, id := range dscIDs(t, receipt) {
		if id == "A-1" {
			t.Fatalf("%v", receipt)
		}
	}
	if len(dscMatchList(t, receipt)) != 10 {
		t.Fatalf("%v", receipt)
	}
	none := c.search("title_contains", "example.invalid", map[string]any{"projection": "id_type"})
	wantTriple(t, none, core.NotFound)
	dscWantNoMatches(t, none)
}

func TestCaseAccentsWidthAndCompatibilityFormsDoNotMatter(t *testing.T) {
	for _, pair := range [][2]string{{"3D Portal", "3d"}, {"3D Portal", "PORTAL"}, {"Caf\u00e9 Dupont", "cafe"}, {"Cafe Dupont", "CAF\u00c9"},
		{"Stra\u00dfe Bank", "STRASSE"}, {"\uff22\uff21\uff2e\uff2b Fullwidth", "bank"}, {"Bank Fullwidth", "\uff22\uff21\uff2e\uff2b"},
		{"\u00c5ngstr\u00f6m", "angstrom"}, {"\ufb01nance", "FINANCE"}, {"\u0130stanbul", "istanbul"}} {
		t.Run(pair[0]+"/"+pair[1], func(t *testing.T) {
			c := dscNewCase(t, nil)
			c.login("S-1", "U-1", map[string]any{"name": pair[0]})
			c.login("S-1", "U-2", map[string]any{"name": "Nothing alike"})
			receipt := c.search("title_contains", pair[1], map[string]any{"limit": 10})
			wantTriple(t, receipt, core.Found)
			dscSame(t, "ids", dscIDs(t, receipt), []string{"U-1"})
		})
	}
}

func TestEveryWordOfTheQueryMustOccurInAnyOrderAndExtraWhitespaceIsIgnored(t *testing.T) {
	c := dscNewCase(t, nil)
	for i, title := range []string{"3D Portal", "3D Printer", "Portal of Light", "Photo  portal   3d archive"} {
		c.login("S-1", "P-"+strconv.Itoa(i), map[string]any{"name": title})
	}
	discover := func(q string) []string { return dscIDs(t, c.search("title_contains", q, map[string]any{"limit": 10})) }
	dscSame(t, "3d", discover("3d"), []string{"P-0", "P-1", "P-3"})
	dscSame(t, "portal", discover("portal"), []string{"P-0", "P-2", "P-3"})
	dscSame(t, "3d portal", discover("3d portal"), []string{"P-0", "P-3"})
	dscSame(t, "spaced", discover("  PORTAL   3D "), []string{"P-0", "P-3"})
	dscSame(t, "all words, not any", discover("portal 3d printer"), []string{})
	dscSame(t, "a fragment inside a word", discover("ort"), []string{"P-0", "P-2", "P-3"})
}

func TestTheUserJourneyFindATitleFragmentDisambiguateThenReadTheSelectedField(t *testing.T) {
	c := dscNewCase(t, nil)
	c.login("S-1", "J-1", map[string]any{"name": "3D Portal", "password": dscPW})
	c.login("S-1", "J-2", map[string]any{"name": "3D Printer cloud", "password": "other-password-sentinel-xyz"})
	c.cli.AddItem(fakecli.SeedNote("S-1", "J-3", map[string]any{"name": "Wifi notes"}))
	found := c.search("title_contains", "3d", map[string]any{"limit": 20})
	wantTriple(t, found, core.Found)
	dscWantComplete(t, found, true)
	dscWantMatches(t, found, dscTitled("work", "J-1", "login", "3D Portal"), dscTitled("work", "J-2", "login", "3D Printer cloud"))
	narrowed := c.search("title_contains", "portal", map[string]any{"limit": 20})
	dscSame(t, "ids", dscIDs(t, narrowed), []string{"J-1"})
	read := c.tool("read.login", map[string]any{"vault": "work", "item_id": "J-1", "field": "login.password"})
	wantTriple(t, read, core.OK)
	if read["value"] != dscPW {
		t.Fatalf("%v", read)
	}
	c.popSeen() // the one authorized disclosure of this test
	if strings.Contains(dscJSON(found)+dscJSON(narrowed), "other-password-sentinel-xyz") {
		t.Fatal("another login's password in a search receipt")
	}
}

func TestNoMatchInANonEmptyVaultIsNotFoundAndComplete(t *testing.T) {
	c := dscNewCase(t, nil)
	c.fill(40, dscBanks)
	receipt := c.search("title_contains", "zzz", map[string]any{"limit": 10})
	wantTriple(t, receipt, core.NotFound)
	dscWantNoMatches(t, receipt)
	dscWantComplete(t, receipt, true)
}

func TestTheHundredResultLimitAppliesToMatchesNotToAnEarlyUnfilteredHundred(t *testing.T) {
	c := dscNewCase(t, nil)
	c.fill(260, []string{"Needle 000", "Needle 001", "Needle 002"}) // 257 fillers sort before the three matches
	receipt := c.search("title_contains", "needle", nil)
	wantTriple(t, receipt, core.Found)
	if len(dscMatchList(t, receipt)) != 3 {
		t.Fatalf("%v", receipt)
	}
}

func TestZeroExactlyOneHundredAndOneHundredAndOneMatches(t *testing.T) {
	c := dscNewCase(t, nil)
	run := func(matching, total int) core.Receipt {
		c.dscClear()
		titles := []string{}
		for i := 0; i < matching; i++ {
			titles = append(titles, "Match "+strings.Repeat("0", 3-len(strconv.Itoa(i)))+strconv.Itoa(i))
		}
		c.fill(total, titles)
		return c.search("title_contains", "match", nil)
	}
	zero := run(0, 150)
	wantTriple(t, zero, core.NotFound)
	dscWantNoMatches(t, zero)
	dscWantComplete(t, zero, true)
	exact := run(100, 300)
	wantTriple(t, exact, core.Found)
	if len(dscMatchList(t, exact)) != 100 {
		t.Fatalf("%d matches", len(dscMatchList(t, exact)))
	}
	dscWantCoverage(t, exact, true, false)
	over := run(101, 300)
	wantTriple(t, over, core.ResourceIncomplete) // a true truncation is reported as one
	if len(dscMatchList(t, over)) != 100 {
		t.Fatalf("%d matches", len(dscMatchList(t, over)))
	}
	dscWantCoverage(t, over, false, true)
	want := []string{}
	for i := 0; i < 100; i++ {
		want = append(want, "M-"+dscPad(i))
	}
	dscSame(t, "the first hundred by id, deterministic", dscIDs(t, over), want)
}

func TestASmallerRequestedLimitTruncatesHonestly(t *testing.T) {
	c := dscNewCase(t, nil)
	c.fill(50, dscBanks)
	ten := c.search("title_contains", "bank", map[string]any{"limit": 10})
	wantTriple(t, ten, core.Found)
	if len(dscMatchList(t, ten)) != 10 {
		t.Fatalf("%v", ten)
	}
	nine := c.search("title_contains", "bank", map[string]any{"limit": 9})
	wantTriple(t, nine, core.ResourceIncomplete)
	if len(dscMatchList(t, nine)) != 9 || dscCoverage(t, nine)["limit_reached"] != true {
		t.Fatalf("%v", nine)
	}
}

func TestTypeFilterNarrowsAContainsSearch(t *testing.T) {
	c := dscNewCase(t, nil)
	c.login("S-1", "T-1", map[string]any{"name": "Portal login"})
	c.cli.AddItem(fakecli.SeedNote("S-1", "T-2", map[string]any{"name": "Portal notes"}))
	receipt := c.search("title_contains", "portal", map[string]any{"type_filter": "note", "limit": 10})
	wantTriple(t, receipt, core.Found)
	dscSame(t, "ids", dscIDs(t, receipt), []string{"T-2"})
	if dscMatchList(t, receipt)[0]["type"] != "note" {
		t.Fatalf("%v", receipt)
	}
}

func TestTheTitlePermissionDecidesBeforeAnythingIsListed(t *testing.T) {
	c := dscNewCase(t, nil)
	c.login("S-2", "H-1", map[string]any{"name": "Home bank"})
	for _, projection := range []string{"id_type", "id_type_title"} { // matching reveals titles even when the projection omits them
		denied := c.search("title_contains", "bank", map[string]any{"vaults": listOf("home"), "projection": projection, "limit": 10})
		wantTriple(t, denied, core.ScopeDenied)
		mixed := c.search("title_contains", "bank", map[string]any{"vaults": listOf("work", "home"), "projection": projection, "limit": 10})
		wantTriple(t, mixed, core.ScopeDenied)
		if _, has := mixed["matches"]; has { // a refused scope returns no result at all, not even an empty one
			t.Fatalf("%v", mixed)
		}
	}
	if c.dscCalled() != 0 { // no process for a denied scope
		t.Fatalf("processes: %v", c.verbs())
	}
	c.writeConfig(twoVaults(true, false, []string{"login.password"}, nil, map[string]any{"search": false}))
	off := c.search("title_contains", "bank", map[string]any{"limit": 10})
	wantTriple(t, off, core.ScopeDenied)
	if c.dscCalled() != 0 {
		t.Fatalf("processes: %v", c.verbs())
	}
}

func TestSeveralVaultsAreSearchedAndLabelledByTheirOwnKeys(t *testing.T) {
	c := dscNewCase(t, nil)
	c.writeConfig(twoVaults(true, true, []string{"login.password"}, nil))
	c.login("S-1", "W-1", map[string]any{"name": "Work bank"})
	c.login("S-2", "H-1", map[string]any{"name": "Home bank"})
	receipt := c.search("title_contains", "bank", map[string]any{"vaults": listOf("work", "home"), "limit": 10})
	wantTriple(t, receipt, core.Found)
	dscSame(t, "pairs", dscPairs(t, receipt), [][2]string{{"work", "W-1"}, {"home", "H-1"}})
}

func TestUnsuitableQueriesAreRefusedBeforeAnyProcess(t *testing.T) {
	c := dscNewCase(t, nil)
	tooMany := strings.Join([]string{"w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7", "w8"}, " ")
	for _, query := range []any{"", "   ", "\t\n", strings.Repeat("a", 257), tooMany, "bank\x00", "ban\u202ek", 5, nil, []any{"bank"}} {
		args := map[string]any{"mode": "title_contains", "vaults": listOf("work"), "projection": "id_type_title", "limit": 10, "query": query}
		wantTriple(t, c.tool("discover", args), core.InvalidRequest)
	}
	absent := c.tool("discover", map[string]any{"mode": "title_contains", "vaults": listOf("work"), "projection": "id_type_title", "limit": 10})
	wantTriple(t, absent, core.InvalidRequest)
	if c.dscCalled() != 0 {
		t.Fatalf("processes: %v", c.verbs())
	}
}

func TestTheExistingExactModesStayExactAndAreDistinctFromContains(t *testing.T) {
	c := dscNewCase(t, nil)
	c.login("S-1", "E-1", map[string]any{"name": "3D Portal"})
	c.login("S-1", "E-2", map[string]any{"name": "3D Portal"})
	c.login("S-1", "E-3", map[string]any{"name": "3D portal archive"})
	exact := c.search("title_exact", "3D Portal", map[string]any{"limit": 10})
	wantTriple(t, exact, core.Ambiguous) // complete coverage: two identities are ambiguity
	dscSame(t, "ids", dscIDs(t, exact), []string{"E-1", "E-2"})
	lower := c.search("title_exact", "3d portal", map[string]any{"limit": 10})
	wantTriple(t, lower, core.NotFound) // exact means exact
	dscWantNoMatches(t, lower)
	byID := c.search("item_id_exact", "E-3", map[string]any{"projection": "id_type", "limit": 2})
	wantTriple(t, byID, core.Found)
	dscSame(t, "ids", dscIDs(t, byID), []string{"E-3"})
	missing := c.search("item_id_exact", "E-9", map[string]any{"projection": "id_type", "limit": 2})
	wantTriple(t, missing, core.NotFound)
	dscWantComplete(t, missing, true)
	enumerated := c.search("enumerate", "", map[string]any{"projection": "id_type", "limit": 10})
	wantTriple(t, enumerated, core.Found)
	if len(dscMatchList(t, enumerated)) != 3 {
		t.Fatalf("%v", enumerated)
	}
	dscWantComplete(t, enumerated, true)
}

// ---- what is not known is said, not hidden ---------------------------------------------------------------------------

func TestAListingTheProducerMarksPartialKeepsItsMatchesAndSaysCoverageIsUnknown(t *testing.T) {
	for _, extra := range []map[string]any{{"skipped": 2}, {"has_more": true}, {"limited": true}, {"total": 999}} {
		c := dscNewCase(t, nil)
		c.fill(30, dscBanks)
		c.cli.ListExtra = extra
		receipt := c.search("title_contains", "bank", nil)
		wantTriple(t, receipt, core.CoverageUnknown)
		if len(dscMatchList(t, receipt)) != 10 {
			t.Fatalf("%v: %v", extra, receipt)
		}
		dscWantComplete(t, receipt, false)
	}
}

func TestAValidEmptyListingWithoutPartialMarksIsCompleteAndSoASearchMayNotFound(t *testing.T) {
	c := dscNewCase(t, nil)
	receipt := c.search("title_contains", "bank", map[string]any{"limit": 10})
	wantTriple(t, receipt, core.NotFound)
	dscWantNoMatches(t, receipt)
	dscWantComplete(t, receipt, true)
	c.fill(5, []string{"Only bank"})
	wantTriple(t, c.search("title_contains", "bank", map[string]any{"limit": 10}), core.Found)
}

// A vault that holds items but cannot be read: no rows, exit 0, and `skipped` counts the vault. A non-zero skipped count is a
// partial answer, so no mode may call it complete, and none may say not_found.
func TestAVaultTheProducerCountsAsSkippedIsNeverReportedAbsentOrCompleteInAnyMode(t *testing.T) {
	c := dscNewCase(t, nil)
	c.fill(30, dscBanks)
	c.cli.UnreadableShares = map[string]bool{"S-1": true}
	cases := []struct{ mode, query string }{{"title_contains", "bank"}, {"title_exact", "Bank"}, {"item_id_exact", "M-0000"}, {"enumerate", ""}}
	for _, tc := range cases {
		receipt := c.search(tc.mode, tc.query, map[string]any{"limit": 10})
		wantTriple(t, receipt, core.CoverageUnknown)
		dscWantNoMatches(t, receipt)
		dscWantComplete(t, receipt, false)
	}
	c.cli.UnreadableShares = map[string]bool{} // the same vault, readable again on a LATER call: nothing was retried inside the failed one
	listings := 0
	for _, v := range c.verbs() {
		if v == "list" {
			listings++
		}
	}
	if listings != len(cases) {
		t.Fatalf("listings: %d", listings)
	}
	wantTriple(t, c.search("title_contains", "bank", nil), core.Found)
}

func TestOneSkippedVaultMakesTheWholeMultiVaultAnswerIncompleteButKeepsWhatWasSeen(t *testing.T) {
	c := dscNewCase(t, nil)
	c.writeConfig(twoVaults(true, true, []string{"login.password"}, nil))
	c.login("S-1", "W-1", map[string]any{"name": "Work bank"})
	c.login("S-2", "H-1", map[string]any{"name": "Home bank"})
	c.cli.UnreadableShares = map[string]bool{"S-2": true}
	receipt := c.search("title_contains", "bank", map[string]any{"vaults": listOf("work", "home"), "limit": 10})
	wantTriple(t, receipt, core.CoverageUnknown)
	dscSame(t, "pairs", dscPairs(t, receipt), [][2]string{{"work", "W-1"}})
	dscWantComplete(t, receipt, false)
}

// The producer prints `name` with omitempty and leaves it empty when the metadata is missing, so a row with no name is an item
// whose title is NOT known: a title search must not call such a listing complete or not_found.
func TestARowWithoutANameCannotMakeATitleSearchCompleteOrReportAbsence(t *testing.T) {
	c := dscNewCase(t, nil)
	c.fill(30, dscBanks)
	c.cli.AddItem(dscUntitled(fakecli.SeedLogin("S-1", "Z-1", map[string]any{"name": "x"})))
	for _, tc := range []struct {
		mode, query string
		hit         bool
	}{{"title_contains", "zzz", false}, {"title_exact", "No such title", false}, {"title_contains", "bank", true}, {"title_exact", "Bank", true}} {
		t.Run(tc.mode+"/"+tc.query, func(t *testing.T) {
			receipt := c.search(tc.mode, tc.query, nil)
			if receipt["code"] != "coverage_unknown" {
				t.Fatalf("%v", receipt)
			}
			if o := receipt["outcome"]; o == "not_found" || o == "found" || o == "ambiguous" {
				t.Fatalf("%v", receipt)
			}
			dscWantComplete(t, receipt, false)
			if (len(dscMatchList(t, receipt)) > 0) != tc.hit { // what was seen is still returned
				t.Fatalf("%v", receipt)
			}
		})
	}
	// the modes that do not judge by title are unaffected by an untitled row
	byID := c.search("item_id_exact", "M-0000", map[string]any{"projection": "id_type", "limit": 2})
	wantTriple(t, byID, core.Found)
	dscWantComplete(t, byID, true)
	missing := c.search("item_id_exact", "E-9", map[string]any{"projection": "id_type", "limit": 2})
	wantTriple(t, missing, core.NotFound)
	dscWantComplete(t, missing, true)
	listing := c.search("enumerate", "", map[string]any{"projection": "id_type"})
	wantTriple(t, listing, core.Found)
	dscWantComplete(t, listing, true)
}

func TestAVaultWithoutUntitledRowsIsUnaffected(t *testing.T) {
	c := dscNewCase(t, nil)
	c.fill(30, dscBanks)
	receipt := c.search("title_contains", "zzz", nil)
	wantTriple(t, receipt, core.NotFound)
	dscWantComplete(t, receipt, true)
}

func TestTrashedItemsAreNotListedSoAskingForThemIsUnknownNotEmpty(t *testing.T) {
	c := dscNewCase(t, nil)
	c.fill(30, dscBanks)
	trashed := c.search("title_contains", "bank", map[string]any{"states": listOf("trashed"), "limit": 10})
	wantTriple(t, trashed, core.CoverageUnknown)
	dscWantNoMatches(t, trashed)
	dscWantComplete(t, trashed, false)
	both := c.search("title_contains", "bank", map[string]any{"states": listOf("active", "trashed")})
	wantTriple(t, both, core.CoverageUnknown)
	if len(dscMatchList(t, both)) != 10 {
		t.Fatalf("%v", both)
	}
	dscWantComplete(t, both, false)
}

func TestATrashedItemIsAbsentFromAnActiveSearch(t *testing.T) {
	c := dscNewCase(t, nil)
	c.fill(30, dscBanks)
	c.cli.Items[fakecli.Ref{"S-1", "M-0000"}]["state"] = 2
	receipt := c.search("title_contains", "bank", nil)
	wantTriple(t, receipt, core.Found)
	if len(dscMatchList(t, receipt)) != 9 {
		t.Fatalf("%v", receipt)
	}
	for _, id := range dscIDs(t, receipt) {
		if id == "M-0000" {
			t.Fatalf("%v", receipt)
		}
	}
}

func TestBackendFailuresAreFailuresNeverEmptyResults(t *testing.T) {
	c := dscNewCase(t, nil)
	c.fill(30, dscBanks)
	c.cli.Faults["list"] = dscExit(1, "boom")
	failed := c.search("title_contains", "bank", nil)
	wantTriple(t, failed, core.UpstreamUnavailable)
	dscWantNoMatches(t, failed)
	c.cli.Faults["list"] = dscOK([]byte("not json"))
	garbled := c.search("title_contains", "bank", nil)
	wantTriple(t, garbled, core.SchemaMismatch)
	dscWantNoMatches(t, garbled)
	c.cli.Faults["list"] = dscEnded(contract.Timeout, "")
	slow := c.search("title_contains", "bank", nil)
	dscWantNoMatches(t, slow)
	if o := slow["outcome"]; o == "found" || o == "not_found" || o == "ok" {
		t.Fatalf("%v", slow)
	}
	c.cli.Faults["vaults"] = dscExit(1, "")
	unbound := c.search("title_contains", "bank", nil)
	wantTriple(t, unbound, core.UpstreamUnavailable)
	dscWantNoMatches(t, unbound)
}

func TestARowWithAnUnknownShapeFailsTheWholeListingClosed(t *testing.T) {
	c := dscNewCase(t, nil)
	c.fill(10, dscBanks[:3])
	c.cli.Items[fakecli.Ref{"S-1", "M-0000"}]["type"] = "future-kind"
	receipt := c.search("title_contains", "bank", map[string]any{"limit": 10})
	wantTriple(t, receipt, core.SchemaMismatch)
	dscWantNoMatches(t, receipt)
}

// ---- Trash -----------------------------------------------------------------------------------------------------------

type dscTrashCase struct{ *dscCase }

func dscNewTrash(t *testing.T) *dscTrashCase {
	t.Helper()
	c := dscNewCase(t, map[string]any{"trash": true})
	c.login("S-1", "L-1", map[string]any{"name": "Old portal", "password": dscPW, "email": dscMail})
	c.login("S-1", "L-2", map[string]any{"name": "Keep me", "password": dscPW})
	c.cli.AddItem(fakecli.SeedNote("S-1", "N-1", map[string]any{"name": "Keep note", "note": dscNote}))
	c.login("S-2", "L-1", map[string]any{"name": "Other vault same id", "password": dscPW})
	return &dscTrashCase{c}
}

func (c *dscTrashCase) trash(itemID string, extra map[string]any) core.Receipt {
	c.t.Helper()
	args := map[string]any{"vault": "work", "item_id": itemID}
	for k, v := range extra {
		args[k] = v
	}
	return c.tool("trash.item", args)
}

func (c *dscTrashCase) trashCalls() []fakecli.Call {
	var out []fakecli.Call
	for _, call := range c.cli.Calls {
		if fakecli.Verb(call.Argv) == "trash" {
			out = append(out, call)
		}
	}
	return out
}

func dscChange(t *testing.T, r core.Receipt, want string) {
	t.Helper()
	if r["change"] != want {
		t.Fatalf("change %v, want %q: %v", r["change"], want, r)
	}
}

// dscSnapshot is a deep copy of the fake CLI's items (as JSON, which keeps every value and key).
func dscSnapshot(t *testing.T, items map[fakecli.Ref]fakecli.Doc) map[fakecli.Ref]string {
	t.Helper()
	out := map[fakecli.Ref]string{}
	for ref, doc := range items {
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		out[ref] = string(data)
	}
	return out
}

func TestOneItemGoesToTheTrashAndEveryOtherItemIsUntouched(t *testing.T) {
	c := dscNewTrash(t)
	before := dscSnapshot(t, c.cli.Items)
	revision := c.cli.Items[fakecli.Ref{"S-1", "L-1"}]["revision"].(int)
	receipt := c.trash("L-1", nil)
	wantTriple(t, receipt, core.OK)
	if receipt["operation"] != "trash.item" {
		t.Fatalf("%v", receipt)
	}
	dscChange(t, receipt, "made")
	if _, has := receipt["value"]; has {
		t.Fatalf("%v", receipt)
	}
	target := c.cli.Items[fakecli.Ref{"S-1", "L-1"}]
	if target["state"] != 2 || target["revision"] != revision+1 {
		t.Fatalf("target %v", target)
	}
	after := dscSnapshot(t, c.cli.Items)
	for ref, was := range before {
		if ref != (fakecli.Ref{"S-1", "L-1"}) && after[ref] != was { // the same id in the other vault included
			t.Fatalf("%v changed", ref)
		}
	}
	dscSame(t, "verbs", c.verbs(), []string{"vaults", "get", "trash"})
	calls := c.trashCalls()
	if len(calls) != 1 || len(calls[0].Stdin) != 0 {
		t.Fatalf("%v", calls)
	}
	dscSame(t, "argv", calls[0].Argv, []string{exe, "pass", "items", "trash", "--output=json", "--", "S-1/L-1"})
}

func TestTheItemThenDisappearsFromSearchAndTheRecoveryPathIsTheProducersOwn(t *testing.T) {
	c := dscNewTrash(t)
	before := c.search("title_contains", "portal", map[string]any{"limit": 5})
	dscSame(t, "ids", dscIDs(t, before), []string{"L-1"})
	c.trash("L-1", nil)
	gone := c.search("title_contains", "portal", map[string]any{"limit": 5})
	wantTriple(t, gone, core.NotFound)
	dscWantNoMatches(t, gone)
}

func TestPermanentDeletionAndBulkSelectionCannotBeExpressed(t *testing.T) {
	c := dscNewTrash(t)
	_ = c
	good := []string{exe, "pass", "items", "trash", "--output=json", "--", "S-1/L-1"}
	if !community.ArgvAllowed(good, exe) {
		t.Fatal("the one trash shape is refused")
	}
	built, err := community.BuildTrashArgv(exe, "S-1", "L-1")
	if err != nil {
		t.Fatal(err)
	}
	dscSame(t, "built", built, good)
	t0 := func(rest ...string) []string { return append([]string{exe, "pass"}, rest...) }
	for _, argv := range [][]string{
		t0("items", "delete", "--output=json", "--", "S-1/L-1"),
		t0("items", "delete", "--yes", "--output=json", "--", "S-1/L-1"),
		t0("items", "trash", "--yes", "--output=json", "--", "S-1/L-1"),
		t0("items", "trash", "--all", "--output=json"),
		t0("items", "trash", "--vault=S-1", "--output=json"),
		t0("items", "trash", "--type=login", "--output=json"),
		t0("items", "trash", "--older-than=1d", "--output=json"),
		t0("items", "trash", "--limit=0", "--output=json", "--", "S-1/L-1"),
		t0("items", "trash", "--dry-run", "--output=json", "--", "S-1/L-1"),
		t0("items", "trash", "--output=json", "--", "S-1/L-1", "S-1/L-2"),
		t0("items", "trash", "--output=json", "--"),
		t0("items", "trash", "--output=json", "S-1/L-1"),
		t0("items", "trash", "--output=json", "--", "L-1"),
		t0("items", "trash", "--output=json", "--", "S-1/L-1/x"),
		t0("items", "trash", "--output=json", "--", "S 1/L-1"),
		t0("items", "trash", "--output=json", "--", "--all"),
		t0("trash", "empty", "--output=json"),
		t0("trash", "restore", "--output=json", "--all"),
		t0("trash", "list", "--output=json"),
		t0("items", "restore", "--output=json", "--", "S-1/L-1"),
	} {
		if community.ArgvAllowed(argv, exe) {
			t.Errorf("allowed: %v", argv)
		}
	}
	for _, p := range [][2]string{{"S-1", ""}, {"", "L-1"}, {"S 1", "L-1"}, {"S-1", "L/1"}, {"S-1", "L 1"}, {"S-1", "L\n1"}} {
		if _, err := community.BuildTrashArgv(exe, p[0], p[1]); err == nil {
			t.Errorf("built an argv for %q", p)
		}
	}
}

// The Go core has no exported list of its operations (Python asserts none of OPERATIONS has "delete" in its name); what is
// checked here is that no delete-like name is served: each is an unknown operation and no process runs.
func TestNothingNamedDeleteExistsAmongTheOperations(t *testing.T) {
	c := dscNewTrash(t)
	for _, name := range []string{"delete.item", "delete", "item.delete", "trash.delete", "trash.empty", "delete.login", "delete.note"} {
		receipt := c.core.Call(name, map[string]any{"vault": "work", "item_id": "L-1"})
		if receipt["code"] != "unknown_operation" {
			t.Fatalf("%s: %v", name, receipt)
		}
	}
	if c.dscCalled() != 0 {
		t.Fatalf("processes: %v", c.verbs())
	}
}

func dscTrashConfig(c *dscTrashCase, flags map[string]any) {
	work := map[string]any{"vault_id": "V-1", "share_id": "S-1", "search": false, "titles": false, "read": []string{}}
	for k, v := range flags {
		work[k] = v
	}
	c.writeConfig(configDoc(map[string]any{"work": work,
		"home": map[string]any{"vault_id": "V-2", "share_id": "S-2", "search": true, "titles": true, "read": []string{"login.password"}}}, "/syn/d1", "user"))
}

func TestTheTrashSettingIsItsOwnStandingPermission(t *testing.T) {
	c := dscNewTrash(t)
	dscTrashConfig(c, map[string]any{"search": true, "titles": true, "read": []string{"login.password"}, "create": true, "update": true}) // everything but trash
	denied := c.trash("L-1", nil)
	wantTriple(t, denied, core.ScopeDenied)
	dscChange(t, denied, "none")
	if c.dscCalled() != 0 {
		t.Fatalf("processes: %v", c.verbs())
	}
	dscTrashConfig(c, map[string]any{"trash": true}) // trash alone: no search, titles, read, create or update is needed or implied
	wantTriple(t, c.trash("L-1", nil), core.OK)
	other := c.tool("trash.item", map[string]any{"vault": "home", "item_id": "L-1"}) // the other vault never had the setting
	wantTriple(t, other, core.ScopeDenied)
	dscChange(t, other, "none")
	if c.cli.Items[fakecli.Ref{"S-2", "L-1"}]["state"] != 1 {
		t.Fatal("the other vault's item changed")
	}
	wantTriple(t, c.tool("trash.item", map[string]any{"vault": "nowhere", "item_id": "L-1"}), core.ScopeDenied)
	dscTrashConfig(c, map[string]any{"trash": "yes"}) // not a boolean: the file is unusable and everything fails closed
	wantTriple(t, c.trash("L-2", nil), core.Disabled)
	if c.cli.Items[fakecli.Ref{"S-1", "L-2"}]["state"] != 1 {
		t.Fatal("an item changed under an unusable configuration")
	}
}

func TestTheOtherWriteSettingsNeverAuthorizeATrash(t *testing.T) {
	c := dscNewTrash(t)
	for _, flags := range []map[string]any{{"create": true}, {"update": true}, {"create": true, "update": true, "search": true, "titles": true}} {
		work := map[string]any{"vault_id": "V-1", "share_id": "S-1", "search": false, "titles": false, "read": []string{}}
		for k, v := range flags {
			work[k] = v
		}
		c.writeConfig(configDoc(map[string]any{"work": work}, "/syn/d1", "user"))
		wantTriple(t, c.trash("L-1", nil), core.ScopeDenied)
	}
	if c.dscCalled() != 0 {
		t.Fatalf("processes: %v", c.verbs())
	}
}

func TestStatusListsTheOperationOnlyWhereTheSettingIsOn(t *testing.T) {
	c := dscNewTrash(t)
	status := c.tool("status", map[string]any{})
	scope := status["scope"].(map[string]any)
	ops := scope["work"].(map[string]any)["operations"].(map[string]any)
	dscSame(t, "trash.item", ops["trash.item"], map[string]any{"enabled": true, "reason_required": false})
	if _, has := scope["home"].(map[string]any)["operations"].(map[string]any)["trash.item"]; has {
		t.Fatalf("%v", scope["home"])
	}
}

func TestTheTargetMustBeTheActiveItemAskedForBeforeAnythingIsTrashed(t *testing.T) {
	c := dscNewTrash(t)
	c.cli.Items[fakecli.Ref{"S-1", "L-2"}]["state"] = 2 // already in the trash
	for label, item := range map[string]string{"missing": "L-404", "already_trashed": "L-2"} {
		t.Run(label, func(t *testing.T) {
			c.cli.Calls = nil
			receipt := c.trash(item, nil)
			wantTriple(t, receipt, core.UpstreamUnavailable)
			dscChange(t, receipt, "none")
			dscSame(t, "verbs", c.verbs(), []string{"vaults", "get"}) // no trash was ever sent
		})
	}
	c.cli.Calls = nil
	other := fakecli.SeedLogin("S-1", "L-3", nil)
	other["share_id"] = "S-9" // the CLI answers with another share's item
	c.cli.Items[fakecli.Ref{"S-1", "L-3"}] = other
	wantTriple(t, c.trash("L-3", nil), core.UpstreamUnavailable)
	dscSame(t, "verbs", c.verbs(), []string{"vaults", "get"})
	c.cli.Calls = nil
	c.cli.Vaults[0]["share_id"] = "S-9" // the configured pair does not exist
	receipt := c.trash("L-1", nil)
	wantTriple(t, receipt, core.UpstreamUnavailable)
	dscChange(t, receipt, "none")
	dscSame(t, "verbs", c.verbs(), []string{"vaults"}) // as for a create or an update
	if c.cli.Items[fakecli.Ref{"S-1", "L-1"}]["state"] != 1 {
		t.Fatal("the item changed")
	}
}

func TestAnUnprovedTrashIsUncertainAfterExactlyOneAttempt(t *testing.T) {
	c := dscNewTrash(t)
	for name, fault := range map[string]contract.ProcessOutcome{
		"exit 1": dscExit(1, "error"), "timeout": dscEnded(contract.Timeout, ""), "limit": dscEnded(contract.Limit, ""),
		"exit 0 empty": dscOK(nil), "exit 0 not json": dscOK([]byte("not json")),
	} {
		t.Run(name, func(t *testing.T) {
			c.cli.Calls = nil
			c.cli.Faults["trash"] = fault
			receipt := c.trash("L-1", nil)
			wantTriple(t, receipt, core.UncertainWrite)
			dscChange(t, receipt, "unknown")
			if n := len(c.trashCalls()); n != 1 { // never retried
				t.Fatalf("trash calls: %d", n)
			}
		})
	}
}

func TestExitZeroProvesATrashOnlyTogetherWithTheProducersOwnMatchingResultObject(t *testing.T) {
	c := dscNewTrash(t)
	good := func(over map[string]any) map[string]any {
		doc := map[string]any{"action": "trashed", "count": 1, "dry_run": false, "ids": []any{"S-1/L-1"}, "kind": "item"}
		for k, v := range over {
			if v == nil {
				delete(doc, k)
			} else {
				doc[k] = v
			}
		}
		return doc
	}
	wrong := []map[string]any{good(map[string]any{"action": "deleted"}), good(map[string]any{"action": "moved"}), good(map[string]any{"count": 2}),
		good(map[string]any{"dry_run": true}), good(map[string]any{"ids": []any{"S-1/L-2"}}), good(map[string]any{"ids": []any{"S-2/L-1"}}),
		good(map[string]any{"ids": []any{"S-1/L-1", "S-1/L-2"}}), good(map[string]any{"ids": []any{}}), good(map[string]any{"action": nil}),
		good(map[string]any{"surprise": 1})}
	for _, doc := range wrong {
		c.cli.Calls = nil
		c.cli.Faults["trash"] = dscJSONOut(doc) // the producer prints one document and one LF
		receipt := c.trash("L-1", nil)
		wantTriple(t, receipt, core.UncertainWrite)
		dscChange(t, receipt, "unknown")
	}
	data, _ := json.Marshal(good(nil)) // no final line feed
	c.cli.Faults["trash"] = dscOK(data)
	wantTriple(t, c.trash("L-1", nil), core.UncertainWrite)
	c.cli.Faults["trash"] = dscJSONOut(good(nil))
	wantTriple(t, c.trash("L-1", nil), core.OK) // the matching object proves it
	c.cli.Faults["trash"] = dscJSONOut(good(map[string]any{"skipped": 1}))
	wantTriple(t, c.trash("L-1", nil), core.OK) // the producer's own skipped count is an allowed key
}

func TestARequestMayNameAVaultAndAnItemAndNothingElse(t *testing.T) {
	c := dscNewTrash(t)
	for _, extra := range []map[string]any{{"fields": map[string]any{"login.password": "x"}}, {"title": "x"}, {"all": true}, {"state": "trashed"}, {"permanent": true}} {
		receipt := c.trash("L-1", extra)
		wantTriple(t, receipt, core.InvalidRequest)
		dscChange(t, receipt, "none")
	}
	for _, item := range []any{"", "bad\nid", strings.Repeat("x", 513), 5, nil} {
		receipt := c.tool("trash.item", map[string]any{"vault": "work", "item_id": item})
		wantTriple(t, receipt, core.InvalidRequest)
		dscChange(t, receipt, "none")
	}
	wantTriple(t, c.trash("L-1", map[string]any{"reason": "tidy up"}), core.OK) // a reason is validated and discarded, as everywhere
	if n := len(c.trashCalls()); n != 1 {
		t.Fatalf("trash calls: %d", n)
	}
}

// The Python test reads the log record; the Go core has no logger, so what is checked is the receipt: it names no item id,
// title or value.
func TestTheLogRecordNamesNoItemTitleOrValue(t *testing.T) {
	c := dscNewTrash(t)
	receipt := c.trash("L-1", nil)
	text := dscJSON(receipt)
	for _, needle := range []string{"L-1", "Old portal", dscPW, dscMail} {
		if strings.Contains(text, needle) {
			t.Fatalf("%q in %s", needle, text)
		}
	}
}

// The official backend and its contract are not ported; what carries over is a backend whose contract has no trash.item: the
// request is refused as a disabled capability before any process.
func TestTheOfficialBackendDoesNotOfferTrash(t *testing.T) {
	c := dscNewTrash(t)
	port := &forbiddenPort{t: t}
	k := live.CommunityContract()
	delete(k.Operations, "trash.item")
	other := c.dscNewCore(func(o *core.Options) { o.Port, o.Contracts = port, []*contract.Contract{k} })
	receipt := other.Call("trash.item", map[string]any{"vault": "work", "item_id": "L-1"})
	wantTriple(t, receipt, core.Disabled)
	dscChange(t, receipt, "none")
	if port.calls != 0 || !reflect.DeepEqual(c.verbs(), []string{}) {
		t.Fatalf("processes: %v", c.verbs())
	}
}
