//go:build linux || darwin

// Translation of tests/test_review_followup.py: an untitled record only makes a title answer unknown when it COULD be the answer,
// and the 200-entries / limit-10 result shape. The real core and the community adapter over the fake community CLI; the Python
// suite's tool handlers (the MCP layer, group D) are the core's own Call here.

package core_test

import (
	"sort"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
)

type dscUntitledCase struct{ *dscCase }

// dscNewUntitled is the Python suite's UntitledRecords setUp: three entries of the work vault.
func dscNewUntitled(t *testing.T) *dscUntitledCase {
	t.Helper()
	c := dscNewCase(t, nil)
	c.login("S-1", "A-1", map[string]any{"name": "Bank login"})
	c.login("S-1", "A-2", map[string]any{"name": "Other login"})
	c.cli.AddItem(fakecli.SeedNote("S-1", "A-3", map[string]any{"name": "Bank note"}))
	return &dscUntitledCase{c}
}

func (c *dscUntitledCase) find(mode, query string, extra map[string]any) core.Receipt {
	c.t.Helper()
	return c.search(mode, query, extra)
}

func dscWantAnswer(t *testing.T, r core.Receipt, want core.Triple, complete bool) {
	t.Helper()
	wantTriple(t, r, want)
	dscWantComplete(t, r, complete)
}

// ---- a record that the type filter excludes cannot be the answer ------------------------------------------------------------

func TestAnUntitledNoteDoesNotMakeALoginOnlySearchUnknown(t *testing.T) {
	c := dscNewUntitled(t)
	c.cli.AddItem(dscUntitled(fakecli.SeedNote("S-1", "U-1", map[string]any{"name": "x"})))
	for _, q := range [][2]string{{"title_contains", "bank"}, {"title_exact", "Bank login"}} {
		receipt := c.find(q[0], q[1], map[string]any{"type_filter": "login"})
		dscWantAnswer(t, receipt, core.Found, true)
		dscSame(t, "ids", dscIDs(t, receipt), []string{"A-1"})
	}
	for _, q := range [][2]string{{"title_contains", "zzz"}, {"title_exact", "No such title"}} {
		receipt := c.find(q[0], q[1], map[string]any{"type_filter": "login"})
		dscWantAnswer(t, receipt, core.NotFound, true)
		dscWantNoMatches(t, receipt)
	}
}

func TestAnUntitledLoginDoesNotMakeANoteOnlySearchUnknown(t *testing.T) {
	c := dscNewUntitled(t)
	c.cli.AddItem(dscUntitled(fakecli.SeedLogin("S-1", "U-1", map[string]any{"name": "x"})))
	dscWantAnswer(t, c.find("title_contains", "zzz", map[string]any{"type_filter": "note"}), core.NotFound, true)
}

// ---- a record that COULD be the answer keeps the answer unknown -------------------------------------------------------------

func TestAnUntitledRecordOfTheRequestedTypeKeepsTheAnswerUnknown(t *testing.T) {
	c := dscNewUntitled(t)
	c.cli.AddItem(dscUntitled(fakecli.SeedLogin("S-1", "U-1", map[string]any{"name": "x"})))
	for _, q := range [][2]string{{"title_contains", "zzz"}, {"title_exact", "No such title"}} {
		dscWantAnswer(t, c.find(q[0], q[1], map[string]any{"type_filter": "login"}), core.CoverageUnknown, false)
	}
	seen := c.find("title_contains", "bank", map[string]any{"type_filter": "login"})
	dscWantAnswer(t, seen, core.CoverageUnknown, false)
	dscSame(t, "ids", dscIDs(t, seen), []string{"A-1"})
}

func TestWithoutATypeFilterAnyUntitledRecordKeepsTheAnswerUnknown(t *testing.T) {
	c := dscNewUntitled(t)
	c.cli.AddItem(dscUntitled(fakecli.SeedNote("S-1", "U-1", map[string]any{"name": "x"})))
	for _, q := range [][2]string{{"title_contains", "zzz"}, {"title_exact", "No such title"}} {
		dscWantAnswer(t, c.find(q[0], q[1], nil), core.CoverageUnknown, false)
	}
}

func TestTheOtherModesIgnoreUntitledRecordsAsBefore(t *testing.T) {
	c := dscNewUntitled(t)
	c.cli.AddItem(dscUntitled(fakecli.SeedNote("S-1", "U-1", map[string]any{"name": "x"})))
	byID := c.find("item_id_exact", "A-1", map[string]any{"type_filter": "login", "projection": "id_type"})
	dscWantAnswer(t, byID, core.Found, true)
	listing := c.tool("discover", map[string]any{"mode": "enumerate", "vaults": listOf("work"), "projection": "id_type", "limit": 100})
	dscWantAnswer(t, listing, core.Found, true)
}

func TestAnUntitledRecordIsJudgedTheSameForTwoVaultsByItsOwnType(t *testing.T) {
	// one vault with an untitled note (excluded by the filter), the other with an untitled login (relevant)
	c := dscNewUntitled(t)
	c.writeConfig(twoVaults(true, true, []string{"login.password"}, nil))
	c.cli.AddItem(dscUntitled(fakecli.SeedNote("S-1", "U-1", map[string]any{"name": "x"})))
	c.login("S-2", "H-1", map[string]any{"name": "Home bank"})
	args := map[string]any{"type_filter": "login", "vaults": listOf("work", "home")}
	dscWantAnswer(t, c.find("title_contains", "bank", args), core.Found, true)
	c.cli.AddItem(dscUntitled(fakecli.SeedLogin("S-2", "U-2", map[string]any{"name": "x"})))
	dscWantAnswer(t, c.find("title_contains", "bank", args), core.CoverageUnknown, false)
}

// ---- 200 synthetic entries, 10 with "bank" in some case --------------------------------------------------------------------

func dscBankSearch(c *dscCase, limit int) core.Receipt {
	return c.search("title_contains", "bank", map[string]any{"limit": limit})
}

func TestLimitTenReturnsExactlyTheTenWithNoTruncationAndNoReason(t *testing.T) {
	c := dscNewCase(t, nil)
	c.fill(200, dscBanks)
	if len(c.cli.Items) != 200 {
		t.Fatalf("items: %d", len(c.cli.Items))
	}
	receipt := dscBankSearch(c, 10)
	wantTriple(t, receipt, core.Found)
	if len(dscMatchList(t, receipt)) != 10 {
		t.Fatalf("%v", receipt)
	}
	got, want := dscTitlesOf(t, receipt), append([]string{}, dscBanks...)
	sort.Strings(got)
	sort.Strings(want)
	dscSame(t, "titles", got, want)
	dscWantCoverage(t, receipt, true, false)
	if _, has := dscCoverage(t, receipt)["limit_reason"]; has {
		t.Fatalf("%v", receipt)
	}
}

func TestOneBelowTheMatchesIsARealTruncationWithItsReason(t *testing.T) {
	c := dscNewCase(t, nil)
	c.fill(200, dscBanks)
	receipt := dscBankSearch(c, 9)
	wantTriple(t, receipt, core.ResourceIncomplete)
	if len(dscMatchList(t, receipt)) != 9 {
		t.Fatalf("%v", receipt)
	}
	dscWantCoverage(t, receipt, false, true)
	dscSame(t, "reason", dscCoverage(t, receipt)["limit_reason"], "matches_over_limit")
	want := []string{}
	for i := 0; i < 9; i++ {
		want = append(want, "M-"+dscPad(i))
	}
	dscSame(t, "the first nine by id", dscIDs(t, receipt), want)
}

func TestMoreThanTenMatchesWithLimitTenTruncatesToTen(t *testing.T) {
	c := dscNewCase(t, nil)
	c.fill(200, append(append([]string{}, dscBanks...), "Another BANK entry", "Bank number twelve")) // twelve matches
	receipt := dscBankSearch(c, 10)
	wantTriple(t, receipt, core.ResourceIncomplete)
	if len(dscMatchList(t, receipt)) != 10 {
		t.Fatalf("%v", receipt)
	}
	dscSame(t, "reason", dscCoverage(t, receipt)["limit_reason"], "matches_over_limit")
	if dscJSON(receipt) == "" { // (a plain, serializable receipt)
		t.Fatal("empty")
	}
}

func TestTheExistingProofWithLimitOneHundredIsStillTheSameShape(t *testing.T) {
	c := dscNewCase(t, nil)
	c.fill(200, dscBanks)
	receipt := dscBankSearch(c, 100)
	wantTriple(t, receipt, core.Found)
	if len(dscMatchList(t, receipt)) != 10 {
		t.Fatalf("%v", receipt)
	}
	dscWantComplete(t, receipt, true)
}
