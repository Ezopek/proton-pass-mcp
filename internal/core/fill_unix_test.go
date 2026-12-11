//go:build linux || darwin

// Translation of tests/test_fill.py (the classes after UrlOrigin, which origin_test.go has): the `fill` operation through the
// real core and the real community adapter over the fake CLI. The page and the browser are not involved. The Python tests that
// read the core's log records (tests of the audit line) have no counterpart here: the Go core logs nothing, and the audit line
// is covered in internal/mcp.

package core_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/config"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
)

type flm = map[string]any

// ---- Selection --------------------------------------------------------------------------------------------------------

func TestTheLoginForTheExactOriginIsFilledFromOneGetAndTheReceiptHoldsOnlyFixedWordsBesidesTheSecrets(t *testing.T) {
	c := newFlCase(t, nil, nil)
	r := c.fill(nil)
	c.wantTriple(r, core.OK)
	c.wantCredentials(r, flm{"username": flUser, "password": flPW})
	keys := map[string]bool{}
	for k := range r {
		keys[k] = true
	}
	want := map[string]bool{"schema": true, "operation": true, "outcome": true, "code": true, "next_action": true, "observed_at": true,
		"credentials": true, "vault": true, "item_id": true}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("keys %v", keys)
	}
	if r["vault"] != "work" || r["item_id"] != "L-1" || r["operation"] != "fill" {
		t.Fatalf("receipt %v", r)
	}
	if !flDate.MatchString(r["observed_at"].(string)) {
		t.Fatalf("observed_at %v", r["observed_at"])
	}
	c.wantVerbs("vaults", "list", "vaults", "get")
	if len(c.cli.Writes()) != 0 {
		t.Fatal("a write")
	}
}

func TestFillNeedsNeitherSearchNorTitlesNorAReadSelector(t *testing.T) {
	c := newFlCase(t, nil, nil)
	if !reflect.DeepEqual(c.work, flm{"fill": true, "fill_otp": true}) {
		t.Fatalf("fixture %v", c.work)
	}
	if c.fill(nil)["outcome"] != "ok" { // the vault entry has search false, titles false and no read selector
		t.Fatal("not ok")
	}
}

func TestTheEmailStandsInWhenTheUsernameIsEmpty(t *testing.T) {
	c := newFlCase(t, nil, nil)
	flUpdate(c.item("S-1", "L-1"), flm{"username": "", "email": "mail@example.invalid"})
	c.wantCredentials(c.fill(nil), flm{"username": "mail@example.invalid", "password": flPW})
}

func TestOnlyTheFieldsThePageHasAreReturned(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.wantCredentials(c.fill(flm{"username": false}), flm{"password": flPW})
	c.wantCredentials(c.fill(flm{"password": false}), flm{"username": flUser})
}

func TestAForeignOriginAndAForeignPortFindNothingAndNeverReachItemsGet(t *testing.T) {
	c := newFlCase(t, nil, nil)
	for _, origin := range []string{"https://evil.example.invalid", "https://one.example.invalid:8443", "http://one.example.invalid",
		"https://www.one.example.invalid", "https://sub.one.example.invalid"} {
		t.Run(origin, func(t *testing.T) {
			c.t = t
			c.clear()
			c.wantTriple(c.fill(flm{"origin": origin}), flNoMatch)
			c.wantNoVerb("get")
		})
	}
}

func TestTheUrlOfARuleOrWithoutASchemeIsNoCandidate(t *testing.T) {
	c := newFlCase(t, nil, nil)
	for i, urls := range []any{flURLs("never:" + flOrigin), flURLs("regex:" + flOrigin), flURLs("starts-with:" + flOrigin),
		flURLs("exact-host:" + flOrigin), flURLs("exact-url:" + flOrigin + "/"), flURLs("one.example.invalid"),
		flURLs("pattern:*.example.invalid"), []any{}, nil} {
		c.item("S-1", "L-1")["urls"] = urls
		c.wantCode(c.fill(nil), "no_matching_login")
		_ = i
	}
}

func TestAPartialListingIsNoBasisForASelectionOrForAbsence(t *testing.T) {
	c := newFlCase(t, nil, nil)
	for _, extra := range []map[string]any{{"has_more": true}, {"limited": true}, {"skipped": 1}} {
		c.cli.ListExtra = extra
		r := c.fill(nil)
		c.wantTriple(r, core.CoverageUnknown)
		c.wantNoCredentials(r)
		c.wantNoVerb("get")
		c.wantCode(c.fill(flm{"origin": "https://evil.example.invalid"}), "coverage_unknown") // never no_matching_login from a partial listing
	}
	c.cli.ListExtra = nil
	if c.fill(nil)["outcome"] != "ok" {
		t.Fatal("not ok")
	}
}

func TestANamedItemMustBeAmongTheCandidates(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.configure(flm{"fill": true, "titles": true}, nil)
	c.wantCode(c.fill(flm{"item_id": "L-2", "item_title": "Other"}), "no_matching_login")           // a login of another origin
	c.wantCode(c.fill(flm{"item_id": "N-1", "item_title": "Synthetic login"}), "no_matching_login") // not a login
	c.wantCode(c.fill(flm{"item_id": "nope", "item_title": "Synthetic login"}), "no_matching_login")
	if got := c.fill(flm{"item_id": "L-1", "item_title": "Synthetic login"})["credentials"].(map[string]any)["password"]; got != flPW {
		t.Fatalf("password %v", got)
	}
}

func TestATrashedLoginIsNotListedAndSoNoCandidate(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.item("S-1", "L-1")["state"] = 2
	c.wantCode(c.fill(nil), "no_matching_login")
}

func TestAmbiguityListsTheCandidatesWithoutASecretAndATitleOnlyWhereTheVaultHasTitles(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.cli.AddItem(flLogin("S-1", "L-3", flm{"name": "Second work login", "urls": flURLs(flOrigin)}))
	r := c.fill(nil)
	c.wantTriple(r, flAmbiguous)
	if !reflect.DeepEqual(r["candidates"], []map[string]any{{"vault": "work", "item_id": "L-1"}, {"vault": "work", "item_id": "L-3"}}) {
		t.Fatalf("candidates %v", r["candidates"])
	}
	if r["operation"] != "fill" || !flDate.MatchString(r["observed_at"].(string)) {
		t.Fatalf("receipt %v", r)
	}
	c.wantNoCredentials(r)
	c.configure(flm{"fill": true, "titles": true}, nil)
	r = c.fill(nil)
	var titles []any
	for _, cand := range r["candidates"].([]map[string]any) {
		titles = append(titles, cand["title"])
	}
	if !reflect.DeepEqual(titles, []any{"Synthetic login", "Second work login"}) {
		t.Fatalf("titles %v", titles)
	}
	if c.fill(flm{"item_id": "L-3", "item_title": "Second work login"})["outcome"] != "ok" {
		t.Fatal("not ok")
	}
}

func TestWithoutAVaultEveryFillVaultIsASourceAndAVaultWithoutFillIsNone(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.configure(nil, flm{"fill": true, "titles": true})
	r := c.fill(flm{"vault": rdDel})
	want := []map[string]any{{"vault": "home", "item_id": "X-1", "title": "Home one"}, {"vault": "work", "item_id": "L-1"}}
	if !reflect.DeepEqual(r["candidates"], want) {
		t.Fatalf("candidates %v", r["candidates"])
	}
	c.configure(nil, flNone) // home has no fill: only work's login is a candidate
	c.clear()
	if c.fill(flm{"vault": rdDel})["outcome"] != "ok" {
		t.Fatal("not ok")
	}
	for _, call := range c.cli.Calls {
		for _, a := range call.Argv {
			if a == "--vault=S-2" {
				t.Fatalf("home was listed: %v", call.Argv)
			}
		}
	}
}

func TestAnItemIdWithoutAVaultNamesOneLoginAmongAllFillVaults(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.configure(nil, flm{"fill": true, "titles": true}) // work's L-1 and home's X-1 both have the origin
	if c.fill(flm{"vault": rdDel})["outcome"] != "ambiguous" {
		t.Fatal("not ambiguous")
	}
	r := c.fill(flm{"vault": rdDel, "item_id": "X-1", "item_title": "Home one"})
	if r["outcome"] != "ok" || r["vault"] != "home" || r["item_id"] != "X-1" {
		t.Fatalf("receipt %v", r)
	}
	c.wantCode(c.fill(flm{"vault": rdDel, "item_id": "L-2", "item_title": "Other"}), "no_matching_login") // another origin's item
}

func TestAVaultWithListingAndReadingEnabledButWithoutFillIsRefusedBeforeAnyProcess(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.configure(flm{"search": true, "titles": true, "read": []string{"login.password"}}, nil)
	c.wantOutcomeCode(c.fill(nil), "denied", "scope_denied")
	c.wantCode(c.fill(nil), "scope_denied")
	c.wantCode(c.fill(flm{"vault": rdDel}), "scope_denied")
	c.wantNoCalls()
}

func TestTheDefaultConfigurationHasNoFill(t *testing.T) {
	c := newFlCase(t, nil, nil)
	writeConfigFile(t, c.cfgPath, configDoc(map[string]any{"work": vaultEntry("V-1", "S-1", true, false, nil, nil)}, "/syn/d1", "user"))
	snap, err := config.Load(c.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := snap.Vault("work"); v.Fill || v.FillOTP {
		t.Fatalf("fill is on by default: %+v", v)
	}
	c.wantCode(c.fill(nil), "scope_denied")
	c.wantNoCalls()
}

func TestTheShapeOfTheRequestIsClosed(t *testing.T) {
	c := newFlCase(t, nil, nil)
	ok := func(extra flm) flm {
		return rdArgs(flm{"origin": flOrigin, "username": true, "password": true, "otp": false}, extra)
	}
	bad := []flm{{}, {"origin": flOrigin}, ok(flm{"username": false, "password": false}), ok(flm{"username": 1}),
		ok(flm{"origin": "https://One.example.invalid"}), ok(flm{"origin": "null"}), ok(flm{"item_id": "L\u0000-1"}),
		ok(flm{"vault": "work", "item_id": ""}), ok(flm{"url": flOrigin}), ok(flm{"selector": "#x"})}
	for i, args := range bad {
		r := c.core.Call("fill", args)
		if r["outcome"] != "denied" || r["code"] != "invalid_request" {
			t.Fatalf("args %d %v: %v", i, args, r)
		}
	}
	c.wantNoCalls()
}

// The Python test also asserted that the official backend's contract has no fill; the Go port has no official backend, so
// only the community half remains.
func TestTheOfficialBackendHasNoFill(t *testing.T) {
	if !live.CommunityContract().Operations["fill"] {
		t.Fatal("the community contract has no fill")
	}
}

// ---- ItemTitle ----------------------------------------------------------------------------------------------------------

const flTitle = "Synthetic login"

var (
	flMismatch  = core.TitleMismatch
	flNotUnique = core.TitleNotUnique
)

var flTitleWork = flm{"fill": true, "fill_otp": true, "titles": true}

func newFlTitled(t *testing.T) *flCase {
	t.Helper()
	c := newFlCase(t, flTitleWork, nil)
	c.cli.AddItem(flLogin("S-1", "L-3", flm{"name": "Second work login", "urls": flURLs(flOrigin)}))
	return c
}

// refusedUnread: the refusal came before any secret was read.
func (c *flCase) refusedUnread(r core.Receipt, want core.Triple) {
	c.t.Helper()
	c.wantTriple(r, want)
	c.wantNoCredentials(r)
	c.wantNoVerb("get")
	c.wantNoVerb("totp")
}

func TestTheMatchingTitleFillsAndIsNotReturned(t *testing.T) {
	c := newFlTitled(t)
	r := c.fill(flm{"item_id": "L-1", "item_title": flTitle})
	if r["outcome"] != "ok" || r["vault"] != "work" || r["item_id"] != "L-1" {
		t.Fatalf("receipt %v", r)
	}
	c.wantCredentials(r, flm{"username": flUser, "password": flPW})
	rest := flm{}
	for k, v := range r {
		if k != "credentials" {
			rest[k] = v
		}
	}
	if text, _ := json.Marshal(rest); strings.Contains(string(text), flTitle) {
		t.Fatalf("the title in %s", text)
	}
	c.wantVerbs("vaults", "list", "vaults", "get")
	if c.fill(flm{"item_id": "L-3", "item_title": "Second work login"})["item_id"] != "L-3" {
		t.Fatal("L-3 not chosen")
	}
}

func TestATitleThatIsNotTheItemsExactTitleIsRefusedBeforeAnySecretIsRead(t *testing.T) {
	c := newFlTitled(t)
	for _, title := range []string{"Nope", "Second work login", "synthetic login", "SYNTHETIC LOGIN", "Synthetic login ", " Synthetic login",
		"Synthetic  login"} {
		t.Run(title, func(t *testing.T) {
			c.t = t
			c.clear()
			c.refusedUnread(c.fill(flm{"item_id": "L-1", "item_title": title}), flMismatch)
		})
	}
}

func TestAMalformedTitleIsAnInvalidRequestBeforeAnyListing(t *testing.T) {
	c := newFlTitled(t)
	for i, title := range []any{"", "Synthetic\u0000login", "Synthetic\nlogin", "Synthetic‮login", "Synthetic login​",
		strings.Repeat("x", 257), strings.Repeat("é", 129), "\xed\xa0\x80", 5, nil, []any{"Synthetic login"}} {
		r := c.fill(flm{"item_id": "L-1", "item_title": title})
		if r["outcome"] != "denied" || r["code"] != "invalid_request" {
			t.Fatalf("title %d %v: %v", i, title, r)
		}
	}
	c.wantNoCalls()
	c.wantCode(c.fill(flm{"item_id": "L-1", "item_title": strings.Repeat("x", 256)}), "title_mismatch") // the limit is inclusive
}

func TestTheTitleAndTheItemIdComeTogetherOrNotAtAll(t *testing.T) {
	c := newFlTitled(t)
	for _, extra := range []flm{{"item_title": flTitle}, {"item_id": "L-1"}} {
		c.wantCode(c.fill(extra), "invalid_request")
	}
	c.wantNoCalls()
	if c.fill(flm{"item_id": "L-1", "item_title": flTitle})["outcome"] != "ok" {
		t.Fatal("not ok")
	}
}

func TestTheTitleIsCheckedBeforeTheCodeFieldPermissionAndBeforeItemsGet(t *testing.T) {
	c := newFlTitled(t)
	c.configure(flm{"fill": true, "titles": true}, nil) // no fill_otp
	c.refusedUnread(c.fill(flm{"otp": true, "item_id": "L-1", "item_title": "Nope"}), flMismatch)
	c.refusedUnread(c.fill(flm{"otp": true, "item_id": "L-1", "item_title": flTitle}), flPermissionDenied)
}

func TestAnItemInAVaultWithoutTitlesCannotBeChosenByIdWhateverTheTitle(t *testing.T) {
	c := newFlTitled(t)
	c.configure(flm{"fill": true, "fill_otp": true}, nil)
	for _, title := range []string{flTitle, "Second work login", "Nope", "x"} {
		t.Run(title, func(t *testing.T) {
			c.t = t
			c.clear()
			c.refusedUnread(c.fill(flm{"item_id": "L-1", "item_title": title}), flPermissionDenied)
		})
	}
}

func TestADuplicateTitleAmongCandidatesOfVaultsWithTitlesIsRefused(t *testing.T) {
	c := newFlTitled(t)
	c.cli.AddItem(flLogin("S-1", "L-4", flm{"name": flTitle, "urls": flURLs(flOrigin)}))
	c.refusedUnread(c.fill(flm{"item_id": "L-1", "item_title": flTitle}), flNotUnique)
	c.refusedUnread(c.fill(flm{"item_id": "L-4", "item_title": flTitle}), flNotUnique)
	if c.fill(flm{"item_id": "L-3", "item_title": "Second work login"})["outcome"] != "ok" { // a unique title still works
		t.Fatal("not ok")
	}
}

func TestADuplicateTitleInAnotherVaultWithTitlesIsRefusedWithoutNamingAVault(t *testing.T) {
	c := newFlTitled(t)
	c.configure(nil, flm{"fill": true, "titles": true})
	c.item("S-2", "X-1")["name"] = flTitle
	c.refusedUnread(c.fill(flm{"vault": rdDel, "item_id": "L-1", "item_title": flTitle}), flNotUnique)
}

func TestADuplicateTitleInAVaultWithoutTitlesChangesNothing(t *testing.T) {
	c := newFlTitled(t)
	c.configure(nil, flm{"fill": true}) // titles off: its candidates are not counted
	c.item("S-2", "X-1")["name"] = flTitle
	r := c.fill(flm{"vault": rdDel, "item_id": "L-1", "item_title": flTitle})
	if r["outcome"] != "ok" || r["vault"] != "work" || r["item_id"] != "L-1" {
		t.Fatalf("receipt %v", r)
	}
	c.item("S-2", "X-1")["name"] = "Another"
	if c.fill(flm{"vault": rdDel, "item_id": "L-1", "item_title": flTitle})["outcome"] != "ok" {
		t.Fatal("not ok")
	}
}

func TestTheSameItemIdInSeveralVaultsIsStillAmbiguous(t *testing.T) {
	c := newFlTitled(t)
	c.configure(nil, flm{"fill": true, "titles": true})
	c.cli.AddItem(flLogin("S-2", "L-1", flm{"name": flTitle, "urls": flURLs(flOrigin)}))
	c.wantTriple(c.fill(flm{"vault": rdDel, "item_id": "L-1", "item_title": flTitle}), flAmbiguous)
	c.wantNoVerb("get")
}

func TestATitleBeyondTheResultLimitStillCountsAsADuplicate(t *testing.T) {
	c := newFlTitled(t)
	c.withLimits(func(l *contract.Limits) { l.ResultLimit = 2 })
	c.cli.AddItem(flLogin("S-1", "L-9", flm{"name": flTitle, "urls": flURLs(flOrigin)})) // the third candidate, past the cut of an ambiguity
	c.refusedUnread(c.fill(flm{"item_id": "L-1", "item_title": flTitle}), flNotUnique)
}

func TestARenameThatKeepsTheRevisionBetweenTheListingAndItemsGetIsASnapshotChange(t *testing.T) {
	c := newFlTitled(t)
	c.onVerb("get", 1, func() { c.login["name"] = "Renamed" })
	r := c.fill(flm{"item_id": "L-1", "item_title": flTitle})
	c.wantTriple(r, flChanged)
	c.wantNoCredentials(r)
	if c.count("get") != 1 {
		t.Fatalf("verbs %v", c.verbs())
	}
	c.wantNoVerb("totp")
}

func TestWithoutAnItemIdARenameIsNotChecked(t *testing.T) {
	c := newFlTitled(t)
	c.item("S-1", "L-3")["urls"] = []any{}
	c.cli.OnCall = func(verb string) {
		if verb == "get" {
			c.login["name"] = "Renamed"
		}
	}
	if c.fill(nil)["outcome"] != "ok" {
		t.Fatal("not ok")
	}
}

// ---- Limited ------------------------------------------------------------------------------------------------------------

func TestAListingAtTheRecordLimitIsUsedAndOneOverItIsIncomplete(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.withLimits(func(l *contract.Limits) { l.ScannedRecords = 3 }) // the vault lists three items
	if c.fill(nil)["outcome"] != "ok" {
		t.Fatal("not ok")
	}
	c.withLimits(func(l *contract.Limits) { l.ScannedRecords = 2 })
	r := c.fill(nil)
	if r["outcome"] != "incomplete" {
		t.Fatalf("receipt %v", r)
	}
	c.wantNoCredentials(r)
}

func TestAPayloadThatArrivesAfterTheDeadlineIsNeverUsed(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.withLimits(func(l *contract.Limits) { l.WallClock = 500 * time.Millisecond })
	late := []struct {
		verb    string
		item    flm
		extra   flm
		outcome string
		code    string
	}{ // the verb that answers late, the item the call would act on if it believed the answer, the request, the refusal
		{"list", flm{}, flm{"origin": "https://evil.example.invalid"}, "incomplete", "resource_limit"}, // a late listing proves no absence
		{"get", flm{"password": ""}, flm{}, "unavailable", "resource_limit"},                           // a late item is not read for its fields
		{"totp", flm{}, flm{"otp": true}, "unavailable", "resource_limit"},                             // nor a late code for its shape
	}
	for _, tc := range late {
		t.Run(tc.verb, func(t *testing.T) {
			c.t = t
			flUpdate(c.login, flm{"password": flPW})
			flUpdate(c.login, tc.item)
			c.cli.TOTPAnswer = flm{"code": "246810", "expires_in_seconds": 20}
			if tc.verb == "totp" {
				c.cli.TOTPAnswer = flm{"code": "abc", "expires_in_seconds": 20}
			}
			c.cli.OnCall = func(called string) {
				if called == tc.verb {
					c.clock.Advance(700 * time.Millisecond)
				}
			}
			r := c.fill(tc.extra)
			c.wantOutcomeCode(r, tc.outcome, tc.code)
			c.wantNoCredentials(r)
		})
	}
}

// ---- SnapshotInvariant ----------------------------------------------------------------------------------------------------

// refused: whatever changed ends the call with a refusal and no value, and with at most one get (no retry).
func (c *flCase) refused(r core.Receipt, want *core.Triple) {
	c.t.Helper()
	if r["outcome"] == "ok" {
		c.t.Fatalf("filled: %v", r)
	}
	c.wantNoCredentials(r)
	if want != nil {
		c.wantTriple(r, *want)
	}
	if c.count("get") > 1 {
		c.t.Fatalf("a retry: %v", c.verbs())
	}
}

func flPtr(t core.Triple) *core.Triple { return &t }

func TestTheUrlsLoseThePageOrigin(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.onVerb("get", 1, func() { flUpdate(c.login, flm{"urls": flURLs("https://elsewhere.example.invalid")}) })
	c.refused(c.fill(nil), flPtr(flChanged))
}

func TestAnotherOriginIsAddedButThePageOriginStaysItIsStillTheSameSnapshotOnlyIfTheRevisionIs(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.onVerb("get", 1, func() { flUpdate(c.login, flm{"urls": flURLs(flOrigin, "https://added.example.invalid")}) })
	if c.fill(nil)["outcome"] != "ok" { // the page origin is still among the URLs and the revision is unchanged
		t.Fatal("not ok")
	}
}

func TestThePasswordChanges(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.onVerb("get", 1, func() { flUpdate(c.login, flm{"password": "a-new-password", "revision": 4}) })
	c.refused(c.fill(nil), flPtr(flChanged))
}

func TestTheItemIsTrashed(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.onVerb("get", 1, func() { c.login["state"] = 2 })
	c.refused(c.fill(nil), flPtr(flChanged))
}

func TestAForeignItemOrShareComesBack(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.onVerb("get", 1, func() { c.cli.Items[fakecli.Ref{"S-1", "L-1"}] = flLogin("S-9", "L-9", nil) })
	c.refused(c.fill(nil), flPtr(flScopeFail))
	c.onVerb("get", 1, func() { c.cli.Items[fakecli.Ref{"S-1", "L-1"}] = flLogin("S-1", "L-9", nil) })
	c.refused(c.fill(nil), flPtr(flScopeFail))
}

func TestTheItemBecomesANote(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.onVerb("get", 1, func() {
		c.cli.Items[fakecli.Ref{"S-1", "L-1"}] = fakecli.SeedLogin("S-1", "L-1", flm{"type": "note"})
	})
	c.refused(c.fill(nil), flPtr(flFieldMissing))
}

func TestTheVaultKeyIsRepointedToAnotherShareAfterTheListing(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.onVerb("list", 1, func() {
		writeConfigFile(t, c.cfgPath, configDoc(flm{"work": flVault("V-2", "S-2", flm{"fill": true}), "home": flVault("V-1", "S-1", nil)}, "/syn/d1", "user"))
	})
	c.refused(c.fill(nil), flPtr(flScopeDenied))
}

func TestFillIsSwitchedOffAfterTheListing(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.onVerb("list", 1, func() { c.configure(flm{"fill": false}, nil) })
	c.refused(c.fill(nil), flPtr(flScopeDenied))
	c.wantNoVerb("get")
}

func TestTheSessionChangesAfterTheListing(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.onVerb("list", 1, func() {
		writeConfigFile(t, c.cfgPath, configDoc(flm{"work": flVault("V-1", "S-1", flm{"fill": true})}, "/syn/d2", "user"))
	})
	c.refused(c.fill(nil), flPtr(core.Disabled))
	c.wantNoVerb("get")
}

func TestTheConfigurationChangesWhileTheItemIsReadSoTheSecretIsNotReleased(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.onVerb("get", 1, func() { c.configure(flm{"fill": false}, nil) })
	c.refused(c.fill(nil), flPtr(flScopeDenied))
}

func TestTheConfigurationBecomesUnreadable(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.onVerb("list", 1, func() { writeConfigRaw(t, c.cfgPath, []byte("{")) })
	c.refused(c.fill(nil), flPtr(core.Disabled))
}

// ---- Totp ---------------------------------------------------------------------------------------------------------------

func TestTheCodeComesFromItemsTotpBetweenTwoGetsAndTheSeedIsNeverReturned(t *testing.T) {
	c := newFlCase(t, nil, nil)
	r := c.fill(flm{"otp": true})
	c.wantCredentials(r, flm{"username": flUser, "password": flPW, "otp": "246810"})
	c.wantVerbs("vaults", "list", "vaults", "get", "vaults", "totp", "vaults", "get")
	var argv []string
	for _, call := range c.cli.Calls {
		if fakecli.Verb(call.Argv) == "totp" {
			argv = call.Argv
			break
		}
	}
	if !reflect.DeepEqual(argv[1:], []string{"pass", "items", "totp", "--output=json", "--", "S-1/L-1"}) {
		t.Fatalf("argv %v", argv)
	}
	if text, _ := json.Marshal(r); strings.Contains(string(text), flSeed) {
		t.Fatal("the seed in the receipt")
	}
}

func TestALaterCodeStepIsTheFullCheckAgainAndReturnsOnlyTheCode(t *testing.T) {
	c := newFlCase(t, nil, nil)
	r := c.fill(flm{"username": false, "password": false, "otp": true})
	c.wantCredentials(r, flm{"otp": "246810"})
	if !reflect.DeepEqual(c.verbs()[:4], []string{"vaults", "list", "vaults", "get"}) {
		t.Fatalf("verbs %v", c.verbs())
	}
	c.wantCode(c.fill(flm{"origin": flOrigin + ":8443", "username": false, "password": false, "otp": true}), "no_matching_login")
}

func TestACodeFieldWithoutFillOtpIsRefusedBeforeTheItemIsReadAndNothingIsReturned(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.configure(flm{"fill": true}, nil)
	r := c.fill(flm{"otp": true})
	c.wantTriple(r, flPermissionDenied)
	c.wantVerbs("vaults", "list") // the listing chose the vault; no `items get`, no `items totp`
	c.wantNoCredentials(r)
}

func TestFillOtpWithoutFillDoesNothing(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.configure(flm{"fill_otp": true}, nil)
	c.wantCode(c.fill(flm{"otp": true}), "scope_denied")
	c.wantNoCalls()
}

func TestACodeStepInAVaultWithoutFillOtpIsRefusedWithoutReadingTheItem(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.configure(flm{"fill": true}, nil)
	c.wantCode(c.fill(flm{"username": false, "password": false, "otp": true}), "permission_denied")
	c.wantNoVerb("get")
}

func TestFillOtpSwitchedOffAfterTheSelectionStopsTheCodeAndReturnsNothing(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.onVerb("get", 1, func() { c.configure(flm{"fill": true, "fill_otp": false}, nil) })
	r := c.fill(flm{"otp": true})
	c.wantOutcomeCode(r, "denied", "scope_denied")
	c.wantNoCredentials(r)
	c.wantNoVerb("totp")
}

func TestAContractWithoutTheFillOtpOperationNeverFetchesACode(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.newCore(func(o *core.Options) {
		k := live.CommunityContract()
		delete(k.Operations, "fill.otp")
		o.Contracts = []*contract.Contract{k}
	})
	r := c.fill(flm{"otp": true})
	c.wantOutcomeCode(r, "denied", "permission_denied")
	c.wantNoVerb("get")
}

func TestAnItemWithoutASeedForAPageWithACodeFieldIsFieldMissingAndNoCodeIsAskedFor(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.login["totp"] = ""
	r := c.fill(flm{"otp": true})
	c.wantTriple(r, flFieldMissing)
	c.wantNoCredentials(r)
	c.wantNoVerb("totp")
}

func TestAnItemWithoutAValueForAFieldThePageHasReturnsNothing(t *testing.T) {
	c := newFlCase(t, nil, nil)
	for _, tc := range []struct{ empty, page flm }{{flm{"password": ""}, flm{}}, {flm{"username": "", "email": ""}, flm{}},
		{flm{"password": ""}, flm{"username": false}}} {
		flUpdate(c.login, tc.empty)
		r := c.fill(tc.page)
		c.wantOutcomeCode(r, "unavailable", "field_missing")
		c.wantNoCredentials(r)
	}
	flUpdate(c.login, flm{"username": flUser, "password": ""}) // a field the page does not have is no loss: the username alone is a complete step
	c.wantCredentials(c.fill(flm{"password": false}), flm{"username": flUser})
}

func TestASeedInATotpCustomFieldCountsLikeTheCliReadsIt(t *testing.T) {
	c := newFlCase(t, nil, nil)
	flUpdate(c.login, flm{"totp": "", "fields": []any{flm{"name": "2fa", "value": "otpauth://totp/X?secret=" + flSeed, "type": "totp"}}})
	if got := c.fill(flm{"otp": true})["credentials"].(map[string]any)["otp"]; got != "246810" {
		t.Fatalf("otp %v", got)
	}
}

func TestACodeWithTooLittleValidityIsRefusedAndNothingIsReturned(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.cli.TOTPAnswer = flm{"code": "246810", "expires_in_seconds": 3}
	r := c.fill(flm{"otp": true})
	c.wantTriple(r, flExpiring)
	c.wantNoCredentials(r)
	c.cli.TOTPAnswer = flm{"code": "246810", "expires_in_seconds": 6}
	if c.fill(flm{"otp": true})["outcome"] != "ok" {
		t.Fatal("not ok")
	}
}

func TestTheItemChangingBetweenTheGetAndTheCodeIsAChangedSnapshot(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.cli.OnCall = func(verb string) {
		if verb == "totp" {
			c.login["revision"] = 9
		}
	}
	r := c.fill(flm{"otp": true})
	c.wantOutcomeCode(r, "denied", "snapshot_changed")
	c.wantNoCredentials(r)
}

func TestAMalformedOrFailingTotpAnswerIsAFixedRefusal(t *testing.T) {
	c := newFlCase(t, nil, nil)
	for i, answer := range []flm{{"code": "abc", "expires_in_seconds": 20}, {"code": "246810"}, {"code": "246810", "expires_in_seconds": "20"},
		{"code": "246810", "expires_in_seconds": 20, "seed": flSeed}, {"code": 246810, "expires_in_seconds": 20}} {
		c.cli.TOTPAnswer = answer
		r := c.fill(flm{"otp": true})
		if r["outcome"] != "unavailable" || r["code"] != "schema_mismatch" {
			t.Fatalf("answer %d %v: %v", i, answer, r)
		}
		c.wantNoCredentials(r)
	}
	c.cli.TOTPAnswer = flm{"code": "246810", "expires_in_seconds": 20}
	c.cli.Faults["totp"] = flFailed()
	c.wantCode(c.fill(flm{"otp": true}), "upstream_unavailable")
}

// ---- TotpWait -----------------------------------------------------------------------------------------------------------

// flWait is TotpWait: the clock is the case's (it moves only when a test says so or the core sleeps), `answers` are the
// (code, expires) of the `items totp` calls (the last one repeats) and getCost is what each `items get` takes.
type flWait struct {
	*flCase
	answers []flAnswer
	codes   int
	gets    int
	getCost time.Duration
	onGet   func(n int)
}

type flAnswer struct {
	code    string
	expires int
}

func newFlWait(t *testing.T) *flWait {
	t.Helper()
	w := &flWait{flCase: newFlCase(t, nil, nil), answers: []flAnswer{{"111111", 2}, {"222222", 25}}}
	w.clock.now = 1000 * time.Second
	w.cli.OnCall = func(verb string) {
		if verb == "totp" {
			w.codes++
			a := w.answers[min(w.codes, len(w.answers))-1]
			w.cli.TOTPAnswer = flm{"code": a.code, "expires_in_seconds": a.expires}
		}
		if verb == "get" {
			w.gets++
			w.clock.Advance(w.getCost)
			if w.onGet != nil {
				w.onGet(w.gets)
			}
		}
	}
	return w
}

func (w *flWait) wantOTP(r core.Receipt, code string) {
	w.t.Helper()
	got, _ := r["credentials"].(map[string]any)["otp"].(string)
	if got != code {
		w.t.Fatalf("otp %q, want %q: %v", got, code, r)
	}
}

func TestAShortFirstCodeIsDroppedAndOnlyTheSecondOneIsReturned(t *testing.T) {
	w := newFlWait(t)
	r := w.fill(flm{"otp": true})
	w.wantCredentials(r, flm{"username": flUser, "password": flPW, "otp": "222222"})
	w.wantVerbs("vaults", "list", "vaults", "get", "vaults", "totp", "vaults", "get", "vaults", "totp", "vaults", "get")
	w.wantSleeps(flSecs(2.5)) // the backend's `expires` (2 s) plus the half second, not a fixed period
	if text, _ := json.Marshal(r); strings.Contains(string(text), "111111") {
		t.Fatal("the dropped code in the receipt")
	}
}

func TestTheSleepFollowsTheExpiresTheBackendGaveAndCountsTheTimeAlreadySpent(t *testing.T) {
	w := newFlWait(t)
	w.answers = []flAnswer{{"111111", 3}, {"222222", 25}}
	w.getCost = 500 * time.Millisecond // the second `items get` takes 0.5 s: the sleep is shorter by that, the wait still ends 0.5 s after the period
	w.wantOTP(w.fill(flm{"otp": true}), "222222")
	w.wantSleeps(flSecs(3.0))
}

func TestAFirstCodeWithEnoughLeftIsTypedWithoutAWait(t *testing.T) {
	w := newFlWait(t)
	w.answers = []flAnswer{{"111111", 4}}
	w.wantOTP(w.fill(flm{"otp": true}), "111111")
	w.wantSleeps()
	if w.count("totp") != 1 {
		t.Fatalf("verbs %v", w.verbs())
	}
}

func TestASecondCodeThatIsAlsoTooShortIsRefusedWithOneWaitAndNothingReturned(t *testing.T) {
	w := newFlWait(t)
	w.answers = []flAnswer{{"111111", 2}, {"222222", 3}}
	r := w.fill(flm{"otp": true})
	w.wantTriple(r, flExpiring)
	w.wantNoCredentials(r)
	if len(w.clock.sleeps) != 1 || w.count("totp") != 2 { // never a third read
		t.Fatalf("sleeps %v verbs %v", w.clock.sleeps, w.verbs())
	}
}

func TestTheTimeTheSecondGetTakesCountsAgainstTheCodeOfTheSecondRoundToo(t *testing.T) {
	w := newFlWait(t)
	w.answers = []flAnswer{{"111111", 2}, {"222222", 5}}
	w.onGet = func(n int) { // the second round's `items get`
		if n == 3 {
			w.clock.Advance(flSecs(1.2))
		}
	}
	r := w.fill(flm{"otp": true})
	w.wantOutcomeCode(r, "unavailable", "otp_expiring")
	w.wantNoCredentials(r)
}

func TestARevisionChangeBetweenTheTwoReadsIsASnapshotChangeAndNothingIsReturned(t *testing.T) {
	w := newFlWait(t)
	w.onGet = func(n int) {
		if n == 3 { // the `items get` after the second code
			w.login["revision"] = 9
		}
	}
	r := w.fill(flm{"otp": true})
	w.wantOutcomeCode(r, "denied", "snapshot_changed")
	w.wantNoCredentials(r)
	if len(w.clock.sleeps) != 1 {
		t.Fatalf("sleeps %v", w.clock.sleeps)
	}
}

func TestNoTimeLeftBeforeTheDeadlineMeansNoSleepAndTheRefusal(t *testing.T) {
	w := newFlWait(t)
	w.answers = []flAnswer{{"111111", 2}}
	w.withLimits(func(l *contract.Limits) { l.WallClock = 12 * time.Second }) // after the first round less than the 2.5 s sleep plus the 10 s margin remains
	r := w.fill(flm{"otp": true})
	w.wantOutcomeCode(r, "unavailable", "otp_expiring")
	w.wantNoCredentials(r)
	w.wantSleeps()
	if w.count("totp") != 1 {
		t.Fatalf("verbs %v", w.verbs())
	}
}

func TestTheWaitNeedsTheMarginBeyondTheSleepExactly(t *testing.T) {
	w := newFlWait(t)
	w.answers = []flAnswer{{"111111", 2}, {"222222", 25}}
	w.withLimits(func(l *contract.Limits) { l.WallClock = flSecs(12.5) }) // 12.5 - 2.5 is not more than 10
	w.wantCode(w.fill(flm{"otp": true}), "otp_expiring")
	w.withLimits(func(l *contract.Limits) { l.WallClock = flSecs(12.6) })
	if w.fill(flm{"otp": true})["outcome"] != "ok" {
		t.Fatal("not ok")
	}
}

func TestNeitherCodeAppearsInTheAuditLogOrTheArguments(t *testing.T) {
	w := newFlWait(t)
	w.fill(flm{"otp": true}) // the clean-up of the case checks argv and the receipt for the synthetic secrets
	for _, call := range w.cli.Calls {
		text := strings.Join(call.Argv, " ") + string(call.Stdin)
		for _, value := range []string{"111111", "222222"} {
			if strings.Contains(text, value) {
				t.Fatalf("%s in %v", value, call.Argv)
			}
		}
	}
}

// the minimum validity is a setting of the Core: 4 s when unset, and a configured value moves the point where the core waits

func TestUnsetItIsFourSeconds(t *testing.T) {
	w := newFlWait(t)
	w.answers = []flAnswer{{"111111", 3}, {"222222", 25}}
	w.fill(flm{"otp": true})
	if len(w.clock.sleeps) != 1 { // 3 s left is below the default 4 s
		t.Fatalf("sleeps %v", w.clock.sleeps)
	}
}

func TestALargerValueMakesACodeWithFiveSecondsLeftWait(t *testing.T) {
	w := newFlWait(t)
	w.answers = []flAnswer{{"111111", 5}, {"222222", 25}}
	w.newCore(func(o *core.Options) { o.MinOTPValiditySeconds = 8 })
	w.wantOTP(w.fill(flm{"otp": true}), "222222")
	w.wantSleeps(flSecs(5.5))
}

func TestTheSameCodeIsTypedAtOnceWithTheDefault(t *testing.T) {
	w := newFlWait(t)
	w.answers = []flAnswer{{"111111", 5}}
	w.wantOTP(w.fill(flm{"otp": true}), "111111")
	w.wantSleeps()
}

func TestAValueEqualToTheTimeLeftIsEnough(t *testing.T) {
	w := newFlWait(t)
	w.answers = []flAnswer{{"111111", 9}}
	w.newCore(func(o *core.Options) { o.MinOTPValiditySeconds = 9 })
	w.wantOTP(w.fill(flm{"otp": true}), "111111")
}

func TestASecondCodeBelowTheConfiguredValueIsRefused(t *testing.T) {
	w := newFlWait(t)
	w.answers = []flAnswer{{"111111", 5}, {"222222", 7}}
	w.newCore(func(o *core.Options) { o.MinOTPValiditySeconds = 8 })
	w.wantCode(w.fill(flm{"otp": true}), "otp_expiring")
}

// ---- TotpGuards ---------------------------------------------------------------------------------------------------------

func TestACodeAnswerThatIsNotATextAndANumberOfSecondsIsASchemaMismatch(t *testing.T) {
	c := newFlCase(t, nil, nil)
	// the adapter's own values are typed, so these are the shapes a misbehaving port could hand over instead of a code
	for i, value := range []any{nil, "ab", []any{"246810"}, []any{"246810", 20, 1}, []any{246810, 20}, []any{"246810", "20"}, []any{"246810", 20.0}} {
		c.newCore(func(o *core.Options) { o.Port = flTampered{community.New(c.cli), "fill_totp", value} })
		r := c.fill(flm{"otp": true})
		if r["outcome"] != "unavailable" || r["code"] != "schema_mismatch" {
			t.Fatalf("value %d %v: %v", i, value, r)
		}
		c.wantNoCredentials(r)
	}
}

func TestFillOtpSwitchedOffAfterTheCodeWasReadStopsBeforeTheSecondRead(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.cli.OnCall = func(verb string) {
		if verb == "totp" {
			c.configure(flm{"fill": true, "fill_otp": false}, nil)
		}
	}
	r := c.fill(flm{"otp": true})
	c.wantOutcomeCode(r, "denied", "scope_denied")
	c.wantNoCredentials(r)
	if c.count("get") != 1 { // the item is not read again for a code that may no longer be typed
		t.Fatalf("verbs %v", c.verbs())
	}
}

func TestFillOtpSwitchedOffWhileTheItemIsReadTheSecondTimeReturnsNothing(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.onVerb("get", 2, func() { c.configure(flm{"fill": true, "fill_otp": false}, nil) })
	r := c.fill(flm{"otp": true})
	c.wantOutcomeCode(r, "denied", "scope_denied")
	c.wantNoCredentials(r)
}

// ---- Backend ------------------------------------------------------------------------------------------------------------

func TestAFailingOrMalformedGetIsAFixedRefusal(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.cli.Faults["get"] = flFailed()
	c.wantCode(c.fill(nil), "upstream_unavailable")
	c.cli.Faults["get"] = dscOK([]byte("not json"))
	c.wantOutcomeCode(c.fill(nil), "unavailable", "schema_mismatch")
}

func TestAListThatIsNotTheVaultAskedForFailsClosed(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.cli.Vaults[0]["vault_id"] = "V-OTHER"
	c.wantCode(c.fill(nil), "upstream_unavailable") // the same fixed answer discovery gives for a vault that does not bind
	c.wantNoVerb("get")
}

func TestARowWithUrlsThatAreNotTextMakesTheListingMalformed(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.login["urls"] = []any{5}
	c.wantOutcomeCode(c.fill(nil), "unavailable", "schema_mismatch")
}

func TestTheRealRunnerReportsNoContainmentAndTheValidatedStepsStillStand(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.newCore(func(o *core.Options) { o.Port = community.New(flUncontained{c.cli}) })
	if got := c.fill(flm{"otp": true})["credentials"].(map[string]any)["otp"]; got != "246810" {
		t.Fatalf("otp %v", got)
	}
	c.configure(nil, flm{"fill": true})
	c.item("S-2", "X-1")["urls"] = flURLs("https://x.example.invalid") // two fill vaults, one candidate
	if got := c.fill(flm{"vault": rdDel})["credentials"].(map[string]any)["password"]; got != flPW {
		t.Fatalf("password %v", got)
	}
	wrong := c.item("S-1", "L-1")
	c.cli.OnCall = func(verb string) {
		if verb == "get" {
			wrong["revision"] = 8
		}
	}
	c.wantCode(c.fill(nil), "snapshot_changed")
}

func TestStatusReportsFillAndFillOtpLikeTheOtherScopes(t *testing.T) {
	c := newFlCase(t, nil, nil)
	on := flm{"enabled": true, "reason_required": false}
	ops := c.statusOps("work")
	if !reflect.DeepEqual(ops["fill"], on) || !reflect.DeepEqual(ops["fill.otp"], on) {
		t.Fatalf("work operations %v", ops)
	}
	if len(c.statusOps("home")) != 0 {
		t.Fatalf("home operations %v", c.statusOps("home"))
	}
	c.configure(flm{"fill": true}, nil)
	if _, has := c.statusOps("work")["fill.otp"]; has {
		t.Fatal("fill.otp without fill_otp")
	}
	c.configure(flm{"fill_otp": true}, nil)
	if len(c.statusOps("work")) != 0 {
		t.Fatalf("operations %v", c.statusOps("work"))
	}
}

func TestAConfigurationWithANonBooleanFillFlagIsUnusable(t *testing.T) {
	c := newFlCase(t, nil, nil)
	writeConfigFile(t, c.cfgPath, flConfigDoc(flm{"fill": "yes"}, nil))
	c.wantCode(c.fill(nil), "capability_disabled")
}
