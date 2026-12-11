//go:build linux || darwin

// Translation of tests/test_limit_reason.py: why is a discovery answer `resource_limit`? The real core and the real community
// adapter over the fake community CLI. The characterization tests show that four different causes give the same receipt triple;
// the reason tests show the one bounded fixed word, coverage.limit_reason, present only when a limit was reached.

package core_test

import (
	"regexp"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
)

func dscEnumerate(over map[string]any) map[string]any {
	args := map[string]any{"mode": "enumerate", "vaults": listOf("work"), "projection": "id_type", "limit": 100}
	for k, v := range over {
		args[k] = v
	}
	return args
}

func dscNeedleSearch(over map[string]any) map[string]any {
	args := map[string]any{"mode": "title_contains", "vaults": listOf("work"), "projection": "id_type_title", "query": "needle", "limit": 100}
	for k, v := range over {
		args[k] = v
	}
	return args
}

// dscLimitRig is the Python suite's Base: an empty CLI with two vaults, the work vault showing titles and reading passwords.
type dscLimitRig struct {
	*rig
	probe *dscProbe
}

func dscNewLimitRig(t *testing.T) *dscLimitRig {
	t.Helper()
	r := newRig(t)
	r.dscClear()
	r.writeConfig(twoVaults(true, false, []string{"login.password"}, nil))
	return &dscLimitRig{rig: r, probe: r.dscInstall()}
}

// fill makes `total` logins: the fillers, then `needles` named "Special Needle n".
func (r *dscLimitRig) fill(total, needles int) {
	for i := 0; i < total-needles; i++ {
		r.cli.AddItem(fakecli.SeedLogin("S-1", "F-"+dscPad(i), map[string]any{"name": "Filler entry " + dscPad(i)}))
	}
	for i := 0; i < needles; i++ {
		r.cli.AddItem(fakecli.SeedLogin("S-1", "N-"+dscPad(i), map[string]any{"name": "Special Needle " + strconv.Itoa(i)}))
	}
}

// with is a core over the rig's port with these limits.
func (r *dscLimitRig) with(mut ...func(*contract.Limits)) *core.Core {
	return r.dscNewCore(func(o *core.Options) {
		o.Contracts = []*contract.Contract{dscCommunityContract()} // the contract as shipped
		if len(mut) > 0 {
			dscLimits(mut[0])(o)
		}
	})
}

func (r *dscLimitRig) discover(c *core.Core, args map[string]any) core.Receipt {
	r.t.Helper()
	return r.sweep("discover", args, c.Call("discover", args))
}

func dscReason(r core.Receipt) any { return r["coverage"].(map[string]any)["limit_reason"] }

func dscSmallOutput(l *contract.Limits)   { l.MetadataStdoutBytes = 1500 }
func dscSmallRecords(l *contract.Limits)  { l.ScannedRecords = 50 }
func dscShortDeadline(l *contract.Limits) { l.WallClock = 50 * time.Millisecond }

// slow makes the item listing take 200 ms of the call's clock (the other processes are immediate): a cold, slow first listing.
func (r *dscLimitRig) slow() {
	r.probe.dscOnList(func(int) { r.clock.Advance(200 * time.Millisecond) })
}

// ---- Causes: what the code did before the reason field -------------------------------------------------------------------

func TestFourDifferentCausesGiveTheSameEnumerateReceiptTriple(t *testing.T) {
	r := dscNewLimitRig(t)
	r.fill(150, 5)
	receipts := map[string]core.Receipt{}
	receipts["more_than_limit_active_entries"] = r.discover(r.with(), dscEnumerate(nil))
	receipts["output_budget"] = r.discover(r.with(dscSmallOutput), dscEnumerate(nil))
	r.cli.Faults["list"] = dscEnded(contract.Timeout, "")
	receipts["timeout_outcome"] = r.discover(r.with(), dscEnumerate(nil))
	receipts["record_ceiling"] = r.discover(r.with(dscSmallRecords), dscEnumerate(nil))
	for name, receipt := range receipts {
		t.Run(name, func(t *testing.T) {
			wantTriple(t, receipt, core.ResourceIncomplete)
			dscWantCoverage(t, receipt, false, true)
		})
	}
	if n := len(dscMatchList(t, receipts["more_than_limit_active_entries"])); n != 100 { // only this one still returned the first 100
		t.Fatalf("matches: %d", n)
	}
}

// A title search completed over the same listing in the live receipt, so a listing limit (output budget, record ceiling,
// timeout) did not hit that call; "more than 100 active entries" is the cause that leaves it untouched.
func TestATitleSearchIsNotHurtByTheVaultHavingMoreThanLimitEntriesButIsByEveryListingLimit(t *testing.T) {
	r := dscNewLimitRig(t)
	r.fill(150, 5)
	ok := r.discover(r.with(), dscNeedleSearch(nil))
	wantTriple(t, ok, core.Found)
	if len(dscMatchList(t, ok)) != 5 {
		t.Fatalf("%v", ok)
	}
	dscWantComplete(t, ok, true)
	wantTriple(t, r.discover(r.with(), dscNeedleSearch(map[string]any{"query": "zzz"})), core.NotFound)
	for name, limits := range map[string]func(*contract.Limits){"output": dscSmallOutput, "records": dscSmallRecords} {
		t.Run(name, func(t *testing.T) {
			hit := r.discover(r.with(limits), dscNeedleSearch(nil))
			wantTriple(t, hit, core.ResourceIncomplete)
			if dscCoverage(t, hit)["limit_reached"] != true {
				t.Fatalf("%v", hit)
			}
		})
	}
	r.slow()
	wantTriple(t, r.discover(r.with(dscShortDeadline), dscNeedleSearch(nil)), core.ResourceIncomplete)
}

func TestExactlyTheLimitIsNotALimit(t *testing.T) {
	r := dscNewLimitRig(t)
	r.fill(100, 5)
	receipt := r.discover(r.with(), dscEnumerate(nil))
	wantTriple(t, receipt, core.Found)
	if len(dscMatchList(t, receipt)) != 100 {
		t.Fatalf("%d matches", len(dscMatchList(t, receipt)))
	}
	if dscCoverage(t, receipt)["limit_reached"] != false {
		t.Fatalf("%v", receipt)
	}
}

// ---- Reasons -----------------------------------------------------------------------------------------------------------------

func TestMoreThanLimitMatches(t *testing.T) {
	r := dscNewLimitRig(t)
	r.fill(150, 5)
	dscSame(t, "reason", dscReason(r.discover(r.with(), dscEnumerate(nil))), "matches_over_limit")
	dscSame(t, "reason", dscReason(r.discover(r.with(), dscEnumerate(map[string]any{"limit": 10}))), "matches_over_limit")
}

func TestTheListingOutputBudget(t *testing.T) {
	r := dscNewLimitRig(t)
	r.fill(150, 5)
	for _, request := range []map[string]any{dscEnumerate(nil), dscNeedleSearch(nil)} {
		dscSame(t, "reason", dscReason(r.discover(r.with(dscSmallOutput), request)), "output_limit")
	}
}

func TestTheScannedRecordCeiling(t *testing.T) {
	r := dscNewLimitRig(t)
	r.fill(150, 5)
	for _, request := range []map[string]any{dscEnumerate(nil), dscNeedleSearch(nil)} {
		dscSame(t, "reason", dscReason(r.discover(r.with(dscSmallRecords), request)), "records_limit")
	}
}

func TestATimeoutReportedByTheProcessAndAListingThatReturnsAfterTheDeadline(t *testing.T) {
	r := dscNewLimitRig(t)
	r.fill(20, 5)
	r.cli.Faults["list"] = dscEnded(contract.Timeout, "")
	dscSame(t, "reason", dscReason(r.discover(r.with(), dscEnumerate(nil))), "timeout")
	r.slow()
	late := r.discover(r.with(dscShortDeadline), dscEnumerate(nil))
	wantTriple(t, late, core.ResourceIncomplete)
	dscSame(t, "reason", dscReason(late), "timeout")
}

// Python holds the only permit of the instance with `core._permits.acquire()`; the permit is private to the core, so another call
// holds it here: a call stopped inside its process. The busy call dispatches nothing of its own.
func TestABusyInstanceIsNamedAsSuch(t *testing.T) {
	r := dscNewLimitRig(t)
	r.fill(20, 5)
	c := r.with(func(l *contract.Limits) { l.ConcurrentCalls = 1 })
	gate := r.probe.dscGateList(0)
	t.Cleanup(gate.open)
	holder := r.dscBG(func() core.Receipt { return c.Call("discover", dscEnumerate(nil)) })
	dscWait(t, gate.entered)
	receipt := r.discover(c, dscEnumerate(nil))
	wantTriple(t, receipt, core.ResourceUnavailable)
	dscSame(t, "reason", dscReason(receipt), "busy")
	if r.probe.dscListCount() != 1 {
		t.Fatalf("the busy call ran a process: %d listings", r.probe.dscListCount())
	}
	gate.open()
	<-holder.done
}

func TestNoReasonIsGivenWhenNoLimitWasReachedOrTheAnswerFailedForAnotherReason(t *testing.T) {
	r := dscNewLimitRig(t)
	r.fill(20, 5)
	full := r.discover(r.with(), dscEnumerate(nil))
	if _, has := dscCoverage(t, full)["limit_reason"]; has {
		t.Fatalf("%v", full)
	}
	if _, has := dscCoverage(t, r.discover(r.with(), dscNeedleSearch(nil)))["limit_reason"]; has {
		t.Fatal("a reason without a limit")
	}
	r.cli.Faults["list"] = dscExit(1, "x")
	failed := r.discover(r.with(), dscEnumerate(nil))
	if failed["code"] != "upstream_unavailable" {
		t.Fatalf("%v", failed)
	}
	if _, has := dscCoverage(t, failed)["limit_reason"]; has {
		t.Fatalf("%v", failed)
	}
	denied := r.discover(r.with(), dscEnumerate(map[string]any{"vaults": listOf("home"), "projection": "id_type_title"}))
	if _, has := denied["coverage"]; has { // a refused scope has no coverage object at all
		t.Fatalf("%v", denied)
	}
}

func TestTheReasonIsOneOfFiveFixedWordsAndNeverCarriesData(t *testing.T) {
	r := dscNewLimitRig(t)
	r.fill(150, 5)
	words := map[string]bool{}
	for _, c := range []*core.Core{r.with(), r.with(dscSmallOutput), r.with(dscSmallRecords)} {
		words[dscReason(r.discover(c, dscEnumerate(nil))).(string)] = true
	}
	got := []string{}
	for w := range words {
		got = append(got, w)
	}
	sort.Strings(got)
	dscSame(t, "words", got, []string{"matches_over_limit", "output_limit", "records_limit"})
	shape := regexp.MustCompile(`^[a-z_]{4,24}$`)
	for _, w := range got {
		if !shape.MatchString(w) {
			t.Fatalf("%q", w)
		}
	}
}
