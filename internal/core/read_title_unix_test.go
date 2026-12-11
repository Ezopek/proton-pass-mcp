//go:build linux || darwin

// Translation of tests/test_read_title.py: the entry title of read.login and read.note, through the real core and the real
// community adapter over the fake CLI, and (TitleListing) through a scripted port. Every refusal must happen with no `items get`,
// the call that returns a value.

package core_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
)

var (
	rtCoverage  = core.CoverageUnknown
	rtMismatch  = core.TitleMismatch
	rtNotUnique = core.TitleNotUnique
)

const (
	rtLogin     = "Synthetic login"
	rtNoteTitle = "Synthetic note"
)

// rtRig is the rig with a login L-1 and a note N-1 in the work vault, whose titles are the Python suite's.
type rtRig struct{ *rig }

func newRtRig(t *testing.T) *rtRig {
	t.Helper()
	r := newRig(t)
	r.cli.AddItem(fakecli.SeedLogin("S-1", "L-1", map[string]any{"password": sentinelPassword}))
	r.cli.AddItem(fakecli.SeedNote("S-1", "N-1", map[string]any{"note": sentinelNote}))
	x := &rtRig{r}
	x.configure(true, rdStrings("login.password", "note.body"), true)
	x.reset()
	t.Cleanup(func() { rdSweepCalls(r) })
	return x
}

func (x *rtRig) configure(workTitles bool, workRead []string, workSearch bool) {
	x.writeConfig(configDoc(map[string]any{
		"work": vaultEntry("V-1", "S-1", workSearch, workTitles, workRead, map[string]any{"create": true, "update": true}),
		"home": vaultEntry("V-2", "S-2", true, true, rdStrings("login.password"), nil),
	}, "/syn/d1", "user"))
}

func (x *rtRig) reset() { x.cli.Calls, x.cli.SessionDirs = nil, nil }

// titled is a titled read; a nil value in over (or a nil title) leaves the key out, as the Python helper does.
func (x *rtRig) titled(operation string, args map[string]any, over map[string]any) core.Receipt {
	x.t.Helper()
	for k, v := range over {
		args[k] = v
	}
	for k, v := range args {
		if v == nil {
			delete(args, k)
		}
	}
	return rdFinish(x.rig, operation, args, x.core.Call(operation, args))
}

func (x *rtRig) readLogin(title any, over map[string]any) core.Receipt {
	x.t.Helper()
	return x.titled("read.login", map[string]any{"vault": "work", "item_id": "L-1", "item_title": title, "field": "login.password"}, over)
}

func (x *rtRig) readNote(title any, over map[string]any) core.Receipt {
	x.t.Helper()
	return x.titled("read.note", map[string]any{"vault": "work", "item_id": "N-1", "item_title": title}, over)
}

// untitled is the call run_with_secret makes.
func (x *rtRig) untitled(operation string, args map[string]any) core.Receipt {
	x.t.Helper()
	return rdFinish(x.rig, operation, args, x.core.CallWith(operation, args, core.CallOptions{Untitled: true}))
}

func (x *rtRig) assertRefused(t *testing.T, receipt core.Receipt, want core.Triple) {
	t.Helper()
	wantTriple(t, receipt, want)
	if _, has := receipt["value"]; has {
		t.Fatalf("a value in a refusal: %v", receipt)
	}
	for _, v := range x.cli.Verbs() {
		if v == "get" {
			t.Fatalf("the item's value was asked for before the refusal: %v", x.cli.Verbs())
		}
	}
}

// steps are the verbs without the adapter's own check of the vault, which is no step of the title rule.
func (x *rtRig) steps() []string {
	out := []string{}
	for _, v := range x.cli.Verbs() {
		if v != "vaults" {
			out = append(out, v)
		}
	}
	return out
}

func (x *rtRig) wantSteps(t *testing.T, want ...string) {
	t.Helper()
	if got := x.steps(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("steps %v, want %v", got, want)
	}
}

func (x *rtRig) assertNothingStarted(t *testing.T) {
	t.Helper()
	if len(x.cli.Calls) != 0 {
		t.Fatalf("a process started: %v", x.cli.Verbs())
	}
}

func rtValue(t *testing.T, receipt core.Receipt, want string) {
	t.Helper()
	if receipt["outcome"] != "ok" || receipt["code"] != "none" || receipt["value"] != want {
		t.Fatalf("receipt %v", receipt)
	}
}

// ---- Accepted -----------------------------------------------------------------------------------------------------------

func TestACorrectUniqueTitleReturnsTheValueAfterOneListingAndOneGet(t *testing.T) {
	x := newRtRig(t)
	rtValue(t, x.readLogin(rtLogin, nil), sentinelPassword)
	x.wantSteps(t, "list", "get")
	x.reset()
	rtValue(t, x.readNote(rtNoteTitle, nil), sentinelNote)
	x.wantSteps(t, "list", "get")
}

func TestTheValueIsTheOneTheCallWithoutATitleReturns(t *testing.T) {
	x := newRtRig(t)
	titled := x.readLogin(rtLogin, nil)["value"]
	plain := x.untitled("read.login", map[string]any{"vault": "work", "item_id": "L-1", "field": "login.password"})["value"]
	if titled != plain || titled != sentinelPassword {
		t.Fatalf("%v and %v", titled, plain)
	}
}

func TestTheSearchPermissionIsNotNeededToReadTheTitleForTheCheck(t *testing.T) {
	x := newRtRig(t)
	x.configure(true, rdStrings("login.password", "note.body"), false)
	rtValue(t, x.readLogin(rtLogin, nil), sentinelPassword)
	receipt := x.rig.call("discover", map[string]any{"mode": "enumerate", "vaults": []any{"work"}, "projection": "id_type", "limit": 5})
	if receipt["code"] != "scope_denied" { // the vault still cannot be searched
		t.Fatalf("receipt %v", receipt)
	}
}

func TestATitleThatOnlyLooksLikeAnotherItemsIsNotADuplicate(t *testing.T) {
	x := newRtRig(t)
	for i, title := range []string{"synthetic login", "Synthetic login ", "Synthetic  login", "Synthetic login 2"} {
		x.cli.AddItem(fakecli.SeedLogin("S-1", fmt.Sprintf("L-%d", 10+i), map[string]any{"name": title}))
	}
	rtValue(t, x.readLogin(rtLogin, nil), sentinelPassword)
}

func TestASameTitleInAnotherVaultIsNotADuplicate(t *testing.T) {
	x := newRtRig(t)
	x.cli.AddItem(fakecli.SeedLogin("S-2", "X-9", map[string]any{"name": rtLogin}))
	rtValue(t, x.readLogin(rtLogin, nil), sentinelPassword)
}

// ---- Refused ------------------------------------------------------------------------------------------------------------

func TestAVaultWithoutTheTitlesPermissionRefusesEveryTitleTheSameAndAsksForNothing(t *testing.T) {
	x := newRtRig(t)
	x.configure(false, rdStrings("login.password", "note.body"), true)
	var receipts []core.Receipt
	for _, title := range []string{rtLogin, "Another title", "synthetic login", strings.Repeat("x", 256), "é"} {
		receipts = append(receipts, x.readLogin(title, nil))
	}
	for _, title := range []string{rtNoteTitle, "Another title"} {
		receipts = append(receipts, x.readNote(title, nil))
	}
	same := func(r core.Receipt) core.Receipt {
		out := core.Receipt{}
		for k, v := range r {
			if k != "observed_at" && k != "operation" {
				out[k] = v
			}
		}
		return out
	}
	for _, receipt := range receipts {
		wantTriple(t, receipt, core.PermissionDenied)
		if _, has := receipt["value"]; has {
			t.Fatalf("a value: %v", receipt)
		}
		if !reflect.DeepEqual(same(receipt), same(receipts[0])) {
			t.Fatalf("the receipts differ: %v and %v", receipt, receipts[0])
		}
	}
	x.assertNothingStarted(t)
}

func TestATitleThatDiffersInAnyWayIsAMismatchAndNothingIsRead(t *testing.T) {
	x := newRtRig(t)
	decomposed, composed := "Café", "Café"
	x.cli.Items[fakecli.Ref{"S-1", "L-1"}]["name"] = composed
	for _, title := range []string{"synthetic login", "SYNTHETIC LOGIN", "Synthetic login ", " Synthetic login", "Synthetic" + string(rune(0xa0)) + "login",
		"Synthetic  login", "Synthetic login.", "Other", decomposed, "Café "} {
		t.Logf("title %q", title)
		x.reset()
		x.assertRefused(t, x.readLogin(title, nil), rtMismatch)
	}
	x.reset()
	rtValue(t, x.readLogin(composed, nil), sentinelPassword) // the exact spelling is accepted
	x.reset()
	x.assertRefused(t, x.readNote(strings.ToUpper(rtNoteTitle), nil), rtMismatch)
	x.assertRefused(t, x.readNote(rtNoteTitle+" ", nil), rtMismatch)
}

func TestAnItemWhoseTitleAnotherActiveItemHasIsRefusedAsNotUniqueAndNothingIsRead(t *testing.T) {
	x := newRtRig(t)
	x.cli.AddItem(fakecli.SeedLogin("S-1", "L-2", map[string]any{"name": rtLogin}))
	x.assertRefused(t, x.readLogin(rtLogin, nil), rtNotUnique)
	x.reset()
	x.assertRefused(t, x.readLogin(rtLogin, map[string]any{"item_id": "L-2"}), rtNotUnique) // from either side
	x.reset()
	x.cli.AddItem(fakecli.SeedNote("S-1", "N-2", map[string]any{"name": rtNoteTitle}))
	x.assertRefused(t, x.readNote(rtNoteTitle, nil), rtNotUnique)
	x.reset()
	x.cli.AddItem(fakecli.SeedNote("S-1", "N-3", map[string]any{"name": rtLogin})) // a note with the login's title (the type does not matter)
	x.assertRefused(t, x.readLogin(rtLogin, map[string]any{"item_id": "L-1"}), rtNotUnique)
}

func TestTheMismatchIsCheckedBeforeTheDuplicateAndAMissingItemIsFieldMissing(t *testing.T) {
	x := newRtRig(t)
	x.cli.AddItem(fakecli.SeedLogin("S-1", "L-2", map[string]any{"name": rtLogin}))
	x.assertRefused(t, x.readLogin("Other", nil), rtMismatch)
	x.reset()
	x.assertRefused(t, x.readLogin(rtLogin, map[string]any{"item_id": "NO-SUCH"}), core.FieldMissing)
}

func TestAnItemThatIsNotActiveIsNotRead(t *testing.T) {
	x := newRtRig(t)
	x.cli.Items[fakecli.Ref{"S-1", "L-1"}]["state"] = 2
	x.assertRefused(t, x.readLogin(rtLogin, nil), core.FieldMissing)
}

func TestATitleCannotBeUsedOnTheReadPermissionAlone(t *testing.T) {
	x := newRtRig(t)
	x.configure(true, rdStrings("login.username"), true)
	if receipt := x.readLogin(rtLogin, nil); receipt["code"] != "scope_denied" || len(x.cli.Calls) != 0 {
		t.Fatalf("receipt %v, calls %v", receipt, x.cli.Verbs())
	}
	x.configure(true, rdStrings("login.password"), true)
	if receipt := x.readNote(rtNoteTitle, nil); receipt["code"] != "scope_denied" || len(x.cli.Calls) != 0 {
		t.Fatalf("receipt %v, calls %v", receipt, x.cli.Verbs())
	}
	if receipt := x.readLogin(rtLogin, map[string]any{"vault": "ghost"}); receipt["code"] != "scope_denied" {
		t.Fatalf("receipt %v", receipt)
	}
}

func TestAListingThatCannotProveItIsCompleteProvesNoUniqueness(t *testing.T) {
	x := newRtRig(t)
	unproved := live.CommunityContract()
	unproved.RestrictionsProved = false
	x.opts.Contracts = []*contract.Contract{unproved}
	x.rebuild()
	x.assertRefused(t, x.readLogin(rtLogin, nil), rtCoverage)
	x.reset()
	x.opts.Contracts = nil
	x.rebuild()
	x.cli.ListExtra = map[string]any{"has_more": true}
	x.assertRefused(t, x.readLogin(rtLogin, nil), rtCoverage)
}

func TestAListingThatFailsOrIsMalformedEndsTheCallBeforeAnyValueIsRead(t *testing.T) {
	x := newRtRig(t)
	x.cli.Faults["list"] = rdExit(1, "", "nope", true)
	receipt := x.readLogin(rtLogin, nil)
	if receipt["code"] != "upstream_unavailable" {
		t.Fatalf("receipt %v", receipt)
	}
	if _, has := receipt["value"]; has {
		t.Fatalf("a value: %v", receipt)
	}
	x.wantSteps(t, "list")
	x.reset()
	x.cli.Faults["list"] = rdExit(0, "not json", "", true)
	receipt = x.readLogin(rtLogin, nil)
	if receipt["code"] != "schema_mismatch" {
		t.Fatalf("receipt %v", receipt)
	}
	x.wantSteps(t, "list")
}

// ---- Shape --------------------------------------------------------------------------------------------------------------

func TestACallWithoutATitleOrWithABadOneIsInvalidAndStartsNothing(t *testing.T) {
	x := newRtRig(t)
	bad := []any{nil, "", 5, []any{rtLogin}, "line\nbreak", "tab\there", "nul\x00", "bidi" + string(rune(0x202e)),
		"zero" + string(rune(0x200b)) + "width", strings.Repeat("x", 100000), "\xed\xa0\x80"} // the last: a lone surrogate as UTF-8 bytes
	for _, title := range bad {
		t.Logf("title %.30q", fmt.Sprint(title))
		receipt := x.readLogin(title, nil)
		wantTriple(t, receipt, core.InvalidRequest)
		if _, has := receipt["value"]; has {
			t.Fatalf("a value: %v", receipt)
		}
		wantTriple(t, x.readNote(title, nil), core.InvalidRequest)
	}
	x.assertNothingStarted(t)
}

func TestATitleAsLongAsASearchQueryMayBeIsAMismatchNotAShapeError(t *testing.T) {
	x := newRtRig(t)
	limit := contract.DefaultLimits().TitleQueryBytes
	if got := x.readLogin(strings.Repeat("é", limit/2), nil)["code"]; got != "title_mismatch" {
		t.Fatalf("code %v", got)
	}
	if got := x.readLogin(strings.Repeat("é", limit/2+1), nil)["code"]; got != "invalid_request" {
		t.Fatalf("code %v", got)
	}
}

func TestTheTitleCheckIsNoArgumentOfTheCall(t *testing.T) {
	x := newRtRig(t)
	for _, extra := range []map[string]any{{"title_check": false}, {"title_check": true}} {
		if got := x.readLogin(rtLogin, extra)["code"]; got != "invalid_request" {
			t.Fatalf("code %v", got)
		}
	}
	x.assertNothingStarted(t)
}

// ---- Bounds -------------------------------------------------------------------------------------------------------------

func TestARequestOverTheSizeLimitIsInvalidBeforeTheVaultIsLookedUp(t *testing.T) {
	x := newRtRig(t)
	vault := map[string]any{"vault": strings.Repeat("v", 16*1024)} // each field is within its own bound; only the whole request is too big
	wantTriple(t, x.readLogin(rtLogin, vault), core.InvalidRequest)
	wantTriple(t, x.readNote(rtNoteTitle, vault), core.InvalidRequest)
	x.assertNothingStarted(t)
}

func TestAVaultNameOrReasonOverOneMebibyteIsInvalidWhateverTheRequestLimitIs(t *testing.T) {
	x := newRtRig(t)
	limits := contract.DefaultLimits()
	limits.RequestBytes = 4 << 20
	x.opts.Limits = limits
	x.rebuild()
	edge := 1 << 20
	for name, read := range map[string]func(map[string]any) core.Receipt{
		"read.login": func(o map[string]any) core.Receipt { return x.readLogin(rtLogin, o) },
		"read.note":  func(o map[string]any) core.Receipt { return x.readNote(rtNoteTitle, o) },
	} {
		t.Logf("call %s", name)
		if got := read(map[string]any{"vault": strings.Repeat("v", edge+1)})["code"]; got != "invalid_request" {
			t.Fatalf("code %v", got)
		}
		if got := read(map[string]any{"reason": strings.Repeat("r", edge+1)})["code"]; got != "invalid_request" {
			t.Fatalf("code %v", got)
		}
		if got := read(map[string]any{"vault": strings.Repeat("v", edge)})["code"]; got != "scope_denied" { // at the bound the name is only an unknown vault
			t.Fatalf("code %v", got)
		}
	}
	x.assertNothingStarted(t)
}

func TestAnItemIDOfOneByteIsAValidID(t *testing.T) {
	x := newRtRig(t)
	x.cli.AddItem(fakecli.SeedNote("S-1", "N", map[string]any{"name": "One byte", "note": sentinelNote}))
	rtValue(t, x.readNote("One byte", map[string]any{"item_id": "N"}), sentinelNote)
	if got := x.readNote("One byte", map[string]any{"item_id": ""})["code"]; got != "invalid_request" {
		t.Fatalf("code %v", got)
	}
}

// ---- TitleListing -------------------------------------------------------------------------------------------------------

const rtValueText = "synthetic-read-value"

// rtTitleListing is the scripted port of the TitleListing tests: the work vault has titles and the password read; the record of
// the good listing is I-1 named "t".
type rtTitleListing struct {
	*rtRig
}

func newRtTitleListing(t *testing.T) *rtTitleListing {
	x := newRtRig(t)
	x.writeConfig(configDoc(map[string]any{
		"work": vaultEntry("V-1", "S-1", true, true, rdStrings("login.password"), nil),
		"home": vaultEntry("V-2", "S-2", true, true, nil, nil),
	}, "/syn/d1", "user"))
	return &rtTitleListing{x}
}

func rtGoodListing(mutate ...func(*contract.PortResult)) contract.PortResult {
	res := okListing(10, record("I-1", 1, "active", "login", "t"))
	for _, m := range mutate {
		m(&res)
	}
	return res
}

// run is a titled read of I-1 through a scripted port, a fake clock and the limits the test changes.
func (x *rtTitleListing) run(results []contract.PortResult, advances []float64, limits func(*contract.Limits)) (core.Receipt, *scriptedPort) {
	x.t.Helper()
	clock := newRdClock(0)
	p := newScripted(results...)
	p.OnCall = func(index int, _ contract.PortRequest) {
		if index < len(advances) {
			clock.Advance(seconds(advances[index]))
		}
	}
	x.opts.Port, x.opts.Mono, x.opts.Sleep = p, clock.Mono, clock.Sleep
	x.opts.Limits = contract.DefaultLimits()
	if limits != nil {
		limits(&x.opts.Limits)
	}
	c := x.rebuild()
	args := map[string]any{"vault": "work", "item_id": "I-1", "item_title": "t", "field": "login.password"}
	return rdFinish(x.rig, "read.login", args, c.Call("read.login", args)), p
}

func (x *rtTitleListing) assertNoValue(t *testing.T, receipt core.Receipt, p *scriptedPort, want core.Triple) {
	t.Helper()
	rdDenied(t, receipt, want)
	var roles []string
	for _, r := range p.Requests {
		roles = append(roles, r.Role)
	}
	if fmt.Sprint(roles) != "[discovery]" {
		t.Fatalf("roles %v", roles)
	}
}

func TestTheListingIsMadeInTheBoundSessionForTheBoundVault(t *testing.T) {
	x := newRtTitleListing(t)
	receipt, p := x.run([]contract.PortResult{rtGoodListing(), rdReadResult(rtValueText)}, nil, nil)
	if receipt["value"] != rtValueText {
		t.Fatalf("receipt %v", receipt)
	}
	l := p.Requests[0]
	if l.Role != "discovery" || l.Executable != exe || l.SessionDirectory != "/syn/d1" || l.ShareID != "S-1" || *l.VaultID != "V-1" || l.Remaining <= 0 {
		t.Fatalf("listing request %+v", l)
	}
}

func TestAListingThatReturnsAfterTheDeadlineIsNeverAcceptedAndTheDeadlineItselfIsLate(t *testing.T) {
	x := newRtTitleListing(t)
	for _, advance := range []float64{61.0, 60.0} {
		t.Logf("advance %v", advance)
		receipt, p := x.run([]contract.PortResult{rtGoodListing(), rdReadResult(rtValueText)}, []float64{advance}, nil)
		x.assertNoValue(t, receipt, p, core.ResourceIncomplete)
	}
	receipt, p := x.run([]contract.PortResult{rtGoodListing(), rdReadResult(rtValueText)}, []float64{59.5}, nil) // half a second left is not late
	if receipt["code"] != "none" || receipt["value"] != rtValueText || len(p.Requests) != 2 {
		t.Fatalf("receipt %v, %d requests", receipt, len(p.Requests))
	}
}

// A Go port returns a PortResult, never None, a string or an object: the stand-ins are the results whose counts the core
// refuses as no port result (the raising port is the other half of the Python test).
func TestAResultThatIsNoPortResultEndsTheCallAsUpstreamUnavailable(t *testing.T) {
	x := newRtTitleListing(t)
	for name, result := range map[string]contract.PortResult{
		"negative stdout": rtGoodListing(func(r *contract.PortResult) { r.ConsumedStdout = -1 }),
		"negative stderr": rtGoodListing(func(r *contract.PortResult) { r.ConsumedStderr = -1 }),
	} {
		t.Logf("case %s", name)
		receipt, p := x.run([]contract.PortResult{result}, nil, nil)
		x.assertNoValue(t, receipt, p, core.UpstreamUnavailable)
	}
	p := &rdRaising{}
	x.opts.Port = p
	x.opts.Limits = contract.DefaultLimits()
	c := x.rebuild()
	args := map[string]any{"vault": "work", "item_id": "I-1", "item_title": "t", "field": "login.password"}
	receipt := rdFinish(x.rig, "read.login", args, c.Call("read.login", args))
	wantTriple(t, receipt, core.UpstreamUnavailable)
	rdNotContains(t, rdShown(receipt), "EXC-SENTINEL")
	if p.requests != 1 {
		t.Fatalf("requests %d", p.requests)
	}
}

func TestAListingThatLostItsProcessButIsCompleteAndValidStands(t *testing.T) {
	x := newRtTitleListing(t)
	receipt, p := x.run([]contract.PortResult{rtGoodListing(rdLost), rdReadResult(rtValueText)}, nil, nil)
	if receipt["code"] != "none" || receipt["value"] != rtValueText || len(p.Requests) != 2 {
		t.Fatalf("receipt %v, %d requests", receipt, len(p.Requests))
	}
	lostAndMalformed := rtGoodListing(rdLost, func(r *contract.PortResult) { r.Completion = contract.Malformed })
	receipt, p = x.run([]contract.PortResult{lostAndMalformed}, nil, nil) // a lost, invalid one does not
	x.assertNoValue(t, receipt, p, core.UpstreamUnavailable)
}

func TestTheRecordCeilingCountsTheListingFromZero(t *testing.T) {
	x := newRtTitleListing(t)
	receipt, p := x.run([]contract.PortResult{rtGoodListing(), rdReadResult(rtValueText)}, nil,
		func(l *contract.Limits) { l.ScannedRecords = 1 }) // one record, a ceiling of one
	if receipt["code"] != "none" || len(p.Requests) != 2 {
		t.Fatalf("receipt %v, %d requests", receipt, len(p.Requests))
	}
	receipt, p = x.run([]contract.PortResult{rtGoodListing()}, nil, func(l *contract.Limits) { l.ScannedRecords = 0 })
	x.assertNoValue(t, receipt, p, core.ResourceIncomplete)
}

// ---- WithoutATitle ------------------------------------------------------------------------------------------------------

func TestTheUntitledReadAsksForTheItemOnlyAndTakesNoTitle(t *testing.T) {
	x := newRtRig(t)
	args := map[string]any{"vault": "work", "item_id": "L-1", "field": "login.password"}
	rtValue(t, x.untitled("read.login", args), sentinelPassword)
	x.wantSteps(t, "get")
	x.reset()
	rtValue(t, x.untitled("read.note", map[string]any{"vault": "work", "item_id": "N-1"}), sentinelNote)
	x.wantSteps(t, "get")
	x.reset()
	for operation, extra := range map[string]map[string]any{"read.login": {"field": "login.password"}, "read.note": {}} {
		a := map[string]any{"vault": "work", "item_id": "L-1", "item_title": rtLogin}
		for k, v := range extra {
			a[k] = v
		}
		if got := x.untitled(operation, a)["code"]; got != "invalid_request" {
			t.Fatalf("%s: code %v", operation, got)
		}
	}
	x.assertNothingStarted(t)
}

func TestTheUntitledReadWorksInAVaultWithoutTitles(t *testing.T) {
	x := newRtRig(t)
	x.configure(false, rdStrings("login.password", "note.body"), true)
	rtValue(t, x.untitled("read.login", map[string]any{"vault": "work", "item_id": "L-1", "field": "login.password"}), sentinelPassword)
}

func TestTheTitledCallIsTheDefault(t *testing.T) {
	x := newRtRig(t)
	receipt := rdFinish(x.rig, "read.login", nil, x.core.Call("read.login", map[string]any{"vault": "work", "item_id": "L-1", "field": "login.password"}))
	if receipt["code"] != "invalid_request" {
		t.Fatalf("receipt %v", receipt)
	}
	x.assertNothingStarted(t)
}

func TestTheFlagChangesNothingForTheOtherOperations(t *testing.T) {
	x := newRtRig(t)
	if x.untitled("status", map[string]any{})["outcome"] != "ok" {
		t.Fatal("status")
	}
	args := map[string]any{"mode": "enumerate", "vaults": []any{"work"}, "projection": "id_type", "limit": 5}
	if got := x.untitled("discover", args)["outcome"]; got != "found" {
		t.Fatalf("discover: %v", got)
	}
}
