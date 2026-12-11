//go:build linux || darwin

// Translation of tests/test_discovery_faults.py: discovery failures, mid-call configuration changes, sessions and concurrency
// (design 5 and 7). The Python suite's fake official CLI faults are the community CLI's process outcomes (dscProbe); a fault that
// is only a port result (a session error class, a late payload, a bad byte count) goes through a scripted port.

package core_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
)

func dscRec(id string, over map[string]any) map[string]any { return dscRow(id, "S-1", over) }

func dscNamed(name string) map[string]any { return map[string]any{"name": name} }

// ---- SchemaFailures (C4, D1) ---------------------------------------------------------------------------------------

func TestC4MalformedListingVariantsAreSchemaMismatchAndDiscardEverything(t *testing.T) {
	r, p := dscWorld(t)
	good := dscRec("I-1", nil)
	cases := []struct {
		name string
		out  contract.ProcessOutcome
	}{
		{"garbage", dscOK([]byte("not json"))},
		{"empty", dscOK(nil)},
		{"folders key nonempty", dscJSONOut(map[string]any{"items": []any{good}, "count": 1, "total": 1, "folders": []any{map[string]any{"id": "F-1"}}})},
		{"extra top key", dscJSONOut(map[string]any{"items": []any{good}, "count": 1, "total": 1, "extra": 1})},
		{"extra record key", dscItemsOut(dscRec("I-1", map[string]any{"unexpected_key": "x"}))},
		{"unknown type", dscItemsOut(dscRec("I-1", map[string]any{"type": "passkey"}))},
		{"unknown state", dscItemsOut(dscRec("I-1", map[string]any{"state": 3}))},
		{"conflicting duplicate title", dscItemsOut(dscRec("I-1", dscNamed("a")), dscRec("I-1", dscNamed("b")))},
		{"conflicting duplicate state", dscItemsOut(dscRec("I-1", nil), dscRec("I-1", map[string]any{"state": 2}))},
		{"conflicting duplicate type", dscItemsOut(dscRec("I-1", nil), dscRec("I-1", map[string]any{"type": "note"}))},
		{"not a document", dscOK([]byte("[]"))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p.dscQueue(dscFault(c.out))
			dscDiscarded(t, r.dscDiscover(nil), core.SchemaMismatch)
		})
	}
}

func TestC4MalformedSecondVaultDiscardsTheValidFirst(t *testing.T) {
	r, p := dscWorld(t)
	p.dscQueue(nil, dscFault(dscOK([]byte("not json"))))
	dscDiscarded(t, r.dscDiscover(map[string]any{"vaults": listOf("work", "home")}), core.SchemaMismatch)
	if p.dscListCount() != 2 {
		t.Fatalf("listings: %d", p.dscListCount())
	}
}

func TestC4IdenticalDuplicateIsDeduplicated(t *testing.T) {
	r, p := dscWorld(t)
	p.dscQueue(dscFault(dscItemsOut(dscRec("I-1", dscNamed("same")), dscRec("I-1", dscNamed("same")), dscRec("I-2", nil))))
	receipt := r.dscDiscover(nil)
	wantTriple(t, receipt, core.Found)
	dscSame(t, "ids", dscIDs(t, receipt), []string{"I-1", "I-2"})
}

func TestC4IdenticalDuplicateDoesNotCreateAmbiguity(t *testing.T) {
	r, p := dscWorld(t)
	r.writeConfig(twoVaults(true, true, []string{"login.password"}, nil))
	p.dscQueue(dscFault(dscItemsOut(dscRec("I-1", dscNamed("T")), dscRec("I-1", dscNamed("T")))))
	receipt := r.dscDiscover(map[string]any{"mode": "title_exact", "query": "T"})
	wantTriple(t, receipt, core.Found)
	if len(dscMatchList(t, receipt)) != 1 {
		t.Fatalf("%v", receipt)
	}
}

func TestC4ConflictingDuplicatesMatterEvenIfFilteredOut(t *testing.T) {
	r, p := dscWorld(t)
	p.dscQueue(dscFault(dscItemsOut(dscRec("I-1", nil), dscRec("I-1", map[string]any{"state": 2}))))
	dscDiscarded(t, r.dscDiscover(map[string]any{"states": listOf("trashed"), "type_filter": "note"}), core.SchemaMismatch)
}

func TestD1ForeignShareOrVaultIsScopeFailureAndDiscards(t *testing.T) {
	// "foreign vault" has no CLI form: a listing row carries no vault id, the adapter takes the vault from the request
	r, p := dscWorld(t)
	for name, out := range map[string]contract.ProcessOutcome{
		"foreign share":                   dscItemsOut(dscRec("I-1", nil), dscRow("I-9", "S-OTHER", nil)),
		"both foreign":                    dscItemsOut(dscRow("I-9", "S-2", nil)),
		"share of other configured vault": dscItemsOut(dscRow("I-9", "S-2", nil)),
	} {
		t.Run(name, func(t *testing.T) {
			p.dscQueue(dscFault(out))
			dscDiscarded(t, r.dscDiscover(nil), core.ScopeFailure)
		})
	}
}

func TestD1ForeignRecordInSecondVaultDiscardsTheFirst(t *testing.T) {
	r, p := dscWorld(t)
	p.dscQueue(nil, dscFault(dscItemsOut(dscRow("I-4", "S-2", nil), dscRow("I-9", "S-1", nil))))
	dscDiscarded(t, r.dscDiscover(map[string]any{"vaults": listOf("work", "home")}), core.ScopeFailure)
}

func TestD1ForeignRecordsAreScopeFailureEvenIfFilteredOutByTypeOrState(t *testing.T) {
	r, p := dscWorld(t)
	p.dscQueue(dscFault(dscItemsOut(dscRec("I-1", nil), dscRow("I-9", "S-OTHER", map[string]any{"state": 2, "type": "wifi"}))))
	dscDiscarded(t, r.dscDiscover(map[string]any{"type_filter": "login"}), core.ScopeFailure)
}

// ---- ResourceFailures (C5) -----------------------------------------------------------------------------------------

func TestC5OversizeTruncatedAndTimeoutAreResourceIncomplete(t *testing.T) {
	r, p := dscWorld(t)
	for _, c := range []struct {
		name string
		out  contract.ProcessOutcome
	}{
		{"oversize stdout", dscOK(make([]byte, 8*1024*1024+1))},
		{"limit termination", dscEnded(contract.Limit, `{"items": [`)},
		{"timeout", dscEnded(contract.Timeout, "")},
		{"oversize stderr", dscExit(0, strings.Repeat("e", 64*1024+1))},
	} {
		t.Run(c.name, func(t *testing.T) {
			p.dscQueue(dscFault(c.out))
			receipt := r.dscDiscover(nil)
			wantTriple(t, receipt, core.ResourceIncomplete)
			dscWantNoMatches(t, receipt)
			dscWantCoverage(t, receipt, false, true)
		})
	}
}

func TestC5SecondVaultTimeoutRetainsTheFirstVault(t *testing.T) {
	r, p := dscWorld(t)
	for name, out := range map[string]contract.ProcessOutcome{"timeout": dscEnded(contract.Timeout, ""),
		"oversize": dscOK(make([]byte, 8*1024*1024+1)), "limit": dscEnded(contract.Limit, "")} {
		t.Run(name, func(t *testing.T) {
			p.dscQueue(nil, dscFault(out))
			receipt := r.dscDiscover(map[string]any{"vaults": listOf("work", "home")})
			wantTriple(t, receipt, core.ResourceIncomplete)
			dscSame(t, "pairs", dscPairs(t, receipt), [][2]string{{"work", "I-1"}, {"work", "I-2"}})
			if dscCoverage(t, receipt)["limit_reached"] != true {
				t.Fatalf("%v", receipt)
			}
		})
	}
}

func TestC5FailedVaultContributesNothingEvenIfItsOutputLookedValid(t *testing.T) {
	r, p := dscWorld(t)
	out := dscEnded(contract.Timeout, string(dscItemsOut(dscRow("I-4", "S-2", nil)).Stdout))
	p.dscQueue(nil, dscFault(out))
	receipt := r.dscDiscover(map[string]any{"vaults": listOf("work", "home")})
	wantTriple(t, receipt, core.ResourceIncomplete)
	for _, id := range dscIDs(t, receipt) {
		if id == "I-4" {
			t.Fatalf("%v", receipt)
		}
	}
}

func TestC5ProcessSchemaOrScopeFailureInSecondVaultDiscardsBoth(t *testing.T) {
	r, p := dscWorld(t)
	for _, c := range []struct {
		name  string
		out   contract.ProcessOutcome
		panic bool
		want  core.Triple
	}{
		{"spawn_failed", dscEnded(contract.SpawnFailed, ""), false, core.UpstreamUnavailable},
		{"unclassified exit", dscExit(7, "???"), false, core.UpstreamUnavailable},
		{"schema", dscOK([]byte("nope")), false, core.SchemaMismatch},
		{"scope", dscItemsOut(dscRow("I-4", "S-X", nil)), false, core.ScopeFailure},
		{"runner exception", contract.ProcessOutcome{}, true, core.UpstreamUnavailable},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.panic {
				second := p.dscListCount() + 1 // the earlier cases of this test used the same CLI
				p.dscOnList(func(index int) {
					if index == second {
						panic("EXC-SENTINEL")
					}
				})
			} else {
				p.dscQueue(nil, dscFault(c.out))
			}
			receipt := r.dscDiscover(map[string]any{"vaults": listOf("work", "home")})
			wantTriple(t, receipt, c.want)
			dscWantNoMatches(t, receipt)
			if strings.Contains(dscJSON(receipt), "EXC-SENTINEL") {
				t.Fatalf("%v", receipt)
			}
		})
	}
}

func TestC5ScannedRecordCeilingIsCoreOwnedAcrossVaults(t *testing.T) {
	r, _ := dscWorld(t)
	ceiling := func(n int) *core.Core {
		return r.dscNewCore(dscLimits(func(l *contract.Limits) { l.ScannedRecords = n }))
	}
	// work has 3 records, home 2: the second batch exceeds the remaining ceiling of 1
	receipt := r.dscOn(ceiling(4), map[string]any{"vaults": listOf("work", "home")})
	wantTriple(t, receipt, core.ResourceIncomplete)
	dscSame(t, "ids", dscIDs(t, receipt), []string{"I-1", "I-2"})
	// a single vault with more records than the ceiling retains nothing
	receipt = r.dscOn(ceiling(2), nil)
	wantTriple(t, receipt, core.ResourceIncomplete)
	dscWantNoMatches(t, receipt)
	wantTriple(t, r.dscOn(ceiling(3), nil), core.Found) // exactly at the ceiling is fine
}

func TestC5OutputAndStderrBudgetsAreSharedNotResetPerVault(t *testing.T) {
	r, _ := dscWorld(t)
	const first = 700
	port := newScripted(dscWithStderr(okListing(first, record("I-1", 1, "active", "login", "t")), 10), dscGoodHome())
	c := r.dscOnPort(port, dscLimits(func(l *contract.Limits) { l.MetadataStdoutBytes = first + 5000; l.StderrBytes = 100 }))
	r.dscOn(c, map[string]any{"vaults": listOf("work", "home")})
	if len(port.Requests) != 2 {
		t.Fatalf("requests: %d", len(port.Requests))
	}
	one, two := port.Requests[0], port.Requests[1]
	if one.StdoutBudget != first+5000 || one.StderrBudget != 100 || two.StdoutBudget != 5000 || two.StderrBudget != 90 {
		t.Fatalf("budgets %d/%d then %d/%d", one.StdoutBudget, one.StderrBudget, two.StdoutBudget, two.StderrBudget)
	}
}

func TestC5ExhaustedBudgetBeforeNextVaultIsResourceWithFirstRetained(t *testing.T) {
	r, _ := dscWorld(t)
	const first = 700
	port := newScripted(okListing(first, record("I-1", 1, "active", "login", "t")))
	c := r.dscOnPort(port, dscLimits(func(l *contract.Limits) { l.MetadataStdoutBytes = first }))
	receipt := r.dscOn(c, map[string]any{"vaults": listOf("work", "home")})
	wantTriple(t, receipt, core.ResourceIncomplete)
	dscSame(t, "ids", dscIDs(t, receipt), []string{"I-1"})
	if len(port.Requests) != 1 { // the second vault was never dispatched with a fresh allowance
		t.Fatalf("requests: %d", len(port.Requests))
	}
}

func TestC5WallClockIsSharedAcrossVaults(t *testing.T) {
	r, _ := dscWorld(t)
	port := newScripted(dscGood(), dscGoodHome())
	port.OnCall = func(int, contract.PortRequest) { r.clock.Advance(50 * time.Millisecond) }
	c := r.dscOnPort(port, dscLimits(func(l *contract.Limits) { l.WallClock = 30 * time.Second }))
	r.dscOn(c, map[string]any{"vaults": listOf("work", "home")})
	if len(port.Requests) != 2 {
		t.Fatalf("requests: %d", len(port.Requests))
	}
	one, two := port.Requests[0], port.Requests[1]
	if one.Remaining > 30*time.Second || two.Remaining >= one.Remaining-40*time.Millisecond {
		t.Fatalf("remaining %v then %v", one.Remaining, two.Remaining)
	}
}

func TestC5WallClockExhaustedDuringAVaultIsATimeoutAndTheNextIsNotDispatched(t *testing.T) {
	// the late vault's own payload is not accepted: a resource timeout, earlier validated vaults stay retained (none here) and the
	// next vault is never listed
	r, _ := dscWorld(t)
	port := newScripted(dscGood(), dscGoodHome())
	port.OnCall = func(int, contract.PortRequest) { r.clock.Advance(300 * time.Millisecond) }
	c := r.dscOnPort(port, dscLimits(func(l *contract.Limits) { l.WallClock = 200 * time.Millisecond }))
	receipt := r.dscOn(c, map[string]any{"vaults": listOf("work", "home")})
	wantTriple(t, receipt, core.ResourceIncomplete)
	dscWantNoMatches(t, receipt)
	if len(port.Requests) != 1 {
		t.Fatalf("requests: %d", len(port.Requests))
	}
}

// ---- Deadline: the call deadline binds after every port return ---------------------------------------------------------

func dscRunWith(r *rig, results []contract.PortResult, advances []time.Duration, vaults ...string) (core.Receipt, *scriptedPort) {
	port := newScripted(results...)
	port.OnCall = func(index int, _ contract.PortRequest) {
		if index < len(advances) {
			r.clock.Advance(advances[index])
		}
	}
	names := listOf(vaults...)
	return r.dscOn(r.dscOnPort(port), map[string]any{"vaults": names}), port
}

const dscSecond = time.Second

func TestC5LateResultOnTheOnlyVaultIsResourceIncompleteNotComplete(t *testing.T) {
	r, _ := dscWorld(t)
	receipt, port := dscRunWith(r, []contract.PortResult{dscGood()}, []time.Duration{61 * dscSecond}, "work")
	wantTriple(t, receipt, core.ResourceIncomplete)
	dscWantNoMatches(t, receipt)
	dscWantCoverage(t, receipt, false, true)
	if len(port.Requests) != 1 {
		t.Fatalf("requests: %d", len(port.Requests))
	}
}

func TestC5LateLastVaultKeepsOnlyTheEarlierValidatedVault(t *testing.T) {
	r, _ := dscWorld(t)
	receipt, _ := dscRunWith(r, []contract.PortResult{dscGood(), dscGoodHome()}, []time.Duration{0, 61 * dscSecond}, "work", "home")
	wantTriple(t, receipt, core.ResourceIncomplete)
	dscSame(t, "ids", dscIDs(t, receipt), []string{"I-1"}) // never the expired vault's I-4
}

func TestC5LateFirstVaultStopsTheCallAndRetainsNothing(t *testing.T) {
	r, _ := dscWorld(t)
	receipt, port := dscRunWith(r, []contract.PortResult{dscGood(), dscGoodHome()}, []time.Duration{61 * dscSecond}, "work", "home")
	wantTriple(t, receipt, core.ResourceIncomplete)
	dscWantNoMatches(t, receipt)
	if len(port.Requests) != 1 {
		t.Fatalf("the second vault must not be dispatched after expiry: %d", len(port.Requests))
	}
}

func TestC5TheDeadlineIsExclusiveAtRemainingZero(t *testing.T) {
	r, _ := dscWorld(t)
	receipt, _ := dscRunWith(r, []contract.PortResult{dscGood()}, []time.Duration{59*dscSecond + 999*time.Millisecond}, "work")
	wantTriple(t, receipt, core.Found)
	r2, _ := dscWorld(t)
	receipt, _ = dscRunWith(r2, []contract.PortResult{dscGood()}, []time.Duration{60 * dscSecond}, "work") // remaining exactly 0 is already expired
	wantTriple(t, receipt, core.ResourceIncomplete)
}

func TestC5LateResultThatAlsoLostContainmentKeepsTheContainmentPrecedence(t *testing.T) {
	r, _ := dscWorld(t)
	lost := dscGood()
	lost.Contained = false
	receipt, _ := dscRunWith(r, []contract.PortResult{lost}, []time.Duration{61 * dscSecond}, "work")
	wantTriple(t, receipt, core.UpstreamUnavailable)
	dscWantNoMatches(t, receipt)
}

func TestC5ANonPositiveRemainingTimeIsNeverDispatched(t *testing.T) {
	for _, step := range []time.Duration{15 * dscSecond, 20 * dscSecond, 25 * dscSecond, 30 * dscSecond} {
		t.Run(step.String(), func(t *testing.T) {
			r, _ := dscWorld(t)
			clk := &dscStepClock{step: step}
			port := newScripted(dscGood(), dscGoodHome())
			c := r.dscOnPort(port, func(o *core.Options) { o.Mono, o.Sleep = clk.Mono, clk.Sleep })
			r.dscOn(c, map[string]any{"vaults": listOf("work", "home")})
			if step < 30*dscSecond && len(port.Requests) == 0 {
				t.Fatal("the first vault is dispatched while time remains")
			}
			for _, q := range port.Requests { // at step 30 the allowance is already 0: nothing may be dispatched
				if q.Remaining <= 0 || q.Remaining > 60*dscSecond {
					t.Fatalf("remaining %v", q.Remaining)
				}
			}
		})
	}
}

func TestC5AnExhaustedAllowanceIsRefusedBeforeThePort(t *testing.T) {
	r, _ := dscWorld(t)
	port := newScripted(dscGood())
	c := r.dscOnPort(port, dscLimits(func(l *contract.Limits) { l.WallClock = 0 }))
	receipt := r.dscOn(c, nil)
	wantTriple(t, receipt, core.ResourceUnavailable)
	dscWantNoMatches(t, receipt)
	if len(port.Requests) != 0 {
		t.Fatalf("requests: %d", len(port.Requests))
	}
}

// ---- PortContract ----------------------------------------------------------------------------------------------------

func dscRunPort(r *rig, vaults []string, results ...contract.PortResult) (core.Receipt, *scriptedPort) {
	port := newScripted(results...)
	return r.dscOn(r.dscOnPort(port), map[string]any{"vaults": listOf(vaults...)}), port
}

func TestC5TheCoreRechecksTheStdoutAndStderrBudgetItself(t *testing.T) {
	r, _ := dscWorld(t)
	over := dscGood()
	over.ConsumedStdout = 8*1024*1024 + 1
	receipt, _ := dscRunPort(r, []string{"work"}, over)
	wantTriple(t, receipt, core.ResourceIncomplete)
	dscWantNoMatches(t, receipt)
	over = dscGood()
	over.ConsumedStderr = 64*1024 + 1
	receipt, _ = dscRunPort(r, []string{"work"}, over)
	wantTriple(t, receipt, core.ResourceIncomplete)
	dscWantNoMatches(t, receipt)
	exact := dscGood()
	exact.ConsumedStdout, exact.ConsumedStderr = 8*1024*1024, 64*1024
	receipt, _ = dscRunPort(r, []string{"work"}, exact)
	wantTriple(t, receipt, core.Found) // exactly at both budgets is within them
}

func TestC5OverBudgetInALaterVaultKeepsOnlyTheValidatedFirst(t *testing.T) {
	r, _ := dscWorld(t)
	second := dscGoodHome()
	second.ConsumedStdout = 8*1024*1024 + 1
	receipt, _ := dscRunPort(r, []string{"work", "home"}, dscGood(), second)
	wantTriple(t, receipt, core.ResourceIncomplete)
	dscSame(t, "ids", dscIDs(t, receipt), []string{"I-1"})
}

// Python hands the core nine kinds of garbage for a port result (None, a string, a tuple, an object, mistyped counts and flags).
// Go's Execute returns a PortResult value, so the mistyped ones cannot exist; what can is a negative count, a result of no kind
// at all (the zero value) and a port that panics.
func TestE2APortThatReturnsGarbageIsUpstreamUnavailableNeverASuccess(t *testing.T) {
	r, _ := dscWorld(t)
	negOut, negErr := dscGood(), dscGood()
	negOut.ConsumedStdout, negErr.ConsumedStderr = -1, -1
	for name, bad := range map[string]contract.PortResult{"negative stdout": negOut, "negative stderr": negErr, "zero value": {}} {
		t.Run(name, func(t *testing.T) {
			receipt, _ := dscRunPort(r, []string{"work"}, bad)
			wantTriple(t, receipt, core.UpstreamUnavailable)
			dscWantNoMatches(t, receipt)
		})
	}
	t.Run("panic", func(t *testing.T) {
		port := newScripted(dscGood())
		port.Panic = true
		receipt := r.dscOn(r.dscOnPort(port), nil)
		wantTriple(t, receipt, core.UpstreamUnavailable)
		dscWantNoMatches(t, receipt)
	})
}

func TestE2AGarbageResultInALaterVaultDiscardsTheEarlierOne(t *testing.T) {
	r, _ := dscWorld(t)
	receipt, _ := dscRunPort(r, []string{"work", "home"}, dscGood(), contract.PortResult{})
	wantTriple(t, receipt, core.UpstreamUnavailable)
	dscWantNoMatches(t, receipt)
}

func TestE2ANegativeConsumptionCannotGrowTheSharedBudget(t *testing.T) {
	r, _ := dscWorld(t)
	neg := dscGood()
	neg.ConsumedStdout = -5_000_000
	receipt, port := dscRunPort(r, []string{"work", "home"}, neg, dscGood())
	wantTriple(t, receipt, core.UpstreamUnavailable)
	if len(port.Requests) != 1 {
		t.Fatalf("requests: %d", len(port.Requests))
	}
}

// ---- Containment ---------------------------------------------------------------------------------------------------

func TestContainedFalseOnTheLastValidatedVaultStands(t *testing.T) {
	r, p := dscWorld(t)
	p.uncontained[0] = true
	wantTriple(t, r.dscDiscover(nil), core.Found)
	p.uncontained[2] = true // the second listing of the next call (the first call made one)
	wantTriple(t, r.dscDiscover(map[string]any{"vaults": listOf("work", "home")}), core.Found)
}

func TestContainedFalseBeforeRemainingVaultsStopsTheCallAndDiscards(t *testing.T) {
	r, p := dscWorld(t)
	p.uncontained[0] = true
	receipt := r.dscDiscover(map[string]any{"vaults": listOf("work", "home")})
	wantTriple(t, receipt, core.UpstreamUnavailable)
	dscWantNoMatches(t, receipt)
	if p.dscListCount() != 1 { // the second vault is not listed
		t.Fatalf("listings: %d", p.dscListCount())
	}
}

func TestContainedFalseWithoutValidatedOutputIsUpstreamAndDiscards(t *testing.T) {
	r, p := dscWorld(t)
	for name, out := range map[string]contract.ProcessOutcome{
		"timeout": dscUncontained(dscEnded(contract.Timeout, "")), "oversize": dscUncontained(dscOK(make([]byte, 8*1024*1024+1))),
		"garbage": dscUncontained(dscOK([]byte("garbage"))), "limit": dscUncontained(dscEnded(contract.Limit, "")),
		"exit 1": dscUncontained(dscExit(1, "FAKE_SESSION_LOCKED\n")),
	} {
		t.Run(name, func(t *testing.T) {
			p.dscQueue(nil, dscFault(out))
			receipt := r.dscDiscover(map[string]any{"vaults": listOf("work", "home")})
			wantTriple(t, receipt, core.UpstreamUnavailable)
			dscWantNoMatches(t, receipt)
		})
	}
}

// ---- Sessions ----------------------------------------------------------------------------------------------------------
//
// The community contract has no error classes, so a session or permission error is a port result carrying the class of the
// contract the core judges by.

func dscErrorCore(r *rig, results ...contract.PortResult) (*core.Core, *scriptedPort) {
	port := newScripted(results...)
	return r.dscNewCore(func(o *core.Options) {
		o.Port = port
		o.Contracts = []*contract.Contract{dscErrorContract()}
	}), port
}

func TestE1LockedAndExpiredSessions(t *testing.T) {
	r, _ := dscWorld(t)
	for _, class := range []string{"session_locked", "session_expired"} {
		c, _ := dscErrorCore(r, dscErrorResult(class))
		receipt := r.dscOn(c, nil)
		wantTriple(t, receipt, core.SessionUnavailable)
		dscWantNoMatches(t, receipt)
		dscWantComplete(t, receipt, false)
	}
}

func TestE1SessionFailureInSecondVaultDiscardsFirst(t *testing.T) {
	r, _ := dscWorld(t)
	c, _ := dscErrorCore(r, dscGood(), dscErrorResult("session_expired"))
	receipt := r.dscOn(c, map[string]any{"vaults": listOf("work", "home")})
	wantTriple(t, receipt, core.SessionUnavailable)
	dscWantNoMatches(t, receipt)
}

func TestE2UnknownSessionStateIsUpstreamUnavailable(t *testing.T) {
	r, _ := dscWorld(t)
	unclassified := contract.PortResult{Completion: contract.Unclassified, Termination: contract.Exited, Contained: true, ConsumedStderr: 20,
		Dispatch: contract.Started}
	c, _ := dscErrorCore(r, unclassified)
	receipt := r.dscOn(c, nil)
	wantTriple(t, receipt, core.UpstreamUnavailable)
	dscWantNoMatches(t, receipt)
	if strings.Contains(dscJSON(receipt), "STDERR") {
		t.Fatalf("%v", receipt)
	}
}

func TestPermissionAndOtherErrorClasses(t *testing.T) {
	r, _ := dscWorld(t)
	c, _ := dscErrorCore(r, dscErrorResult("permission_denied"))
	wantTriple(t, r.dscOn(c, nil), core.PermissionDenied)
	for _, class := range []string{"fake_other_failure", "item_not_in_share", "field_missing"} {
		c, _ := dscErrorCore(r, dscErrorResult(class))
		wantTriple(t, r.dscOn(c, nil), core.UpstreamUnavailable)
	}
}

func TestE1ReadySessionIsTheControl(t *testing.T) {
	r, _ := dscWorld(t)
	wantTriple(t, r.dscDiscover(nil), core.Found)
}

func TestE3EveryCallRunsOnlyItemList(t *testing.T) {
	r, p := dscWorld(t)
	r.dscDiscover(map[string]any{"vaults": listOf("work", "home")})
	p.dscQueue(dscFault(dscExit(1, "locked")))
	r.dscDiscover(nil)
	p.dscQueue(dscFault(dscEnded(contract.SpawnFailed, "")))
	r.dscDiscover(nil)
	if len(r.cli.Calls) == 0 {
		t.Fatal("no process ran")
	}
	for _, call := range r.cli.Calls {
		if !community.ArgvAllowed(call.Argv, exe) {
			t.Fatalf("an argv the profile refuses: %v", call.Argv)
		}
	}
	for _, verb := range r.verbs() {
		if verb != "vaults" && verb != "list" {
			t.Fatalf("verb %q", verb)
		}
	}
	if r.writes() != 0 {
		t.Fatal("a write")
	}
}

func TestE3ALockedSessionIsNeverUnlockedOrRetried(t *testing.T) {
	r, p := dscWorld(t)
	p.dscQueue(dscFault(dscExit(1, "FAKE_SESSION_LOCKED\n")))
	r.dscDiscover(nil)
	dscSame(t, "verbs", r.verbs(), []string{"vaults", "list"}) // no retry, no unlock attempt
}

// ---- ConfigChangesBetweenVaults (D3) ---------------------------------------------------------------------------------

// dscRunTwoVaults changes the configuration while the first vault is listed and discovers two vaults: the later one must not be
// listed and nothing is kept.
func dscRunTwoVaults(t *testing.T, r *rig, p *dscProbe, change func()) core.Receipt {
	t.Helper()
	p.dscOnList(func(index int) {
		if index == 0 {
			change()
		}
	})
	receipt := r.dscDiscover(map[string]any{"vaults": listOf("work", "home")})
	if p.dscListCount() != 1 {
		t.Fatalf("the later vault must not be listed: %d listings", p.dscListCount())
	}
	dscWantNoMatches(t, receipt)
	return receipt
}

func TestD3PairRemappedBetweenVaults(t *testing.T) {
	for name, ids := range map[string][2]string{"vault_id remapped": {"V-X", "S-2"}, "share_id remapped": {"V-2", "S-X"}} {
		t.Run(name, func(t *testing.T) {
			r, p := dscWorld(t)
			doc := twoVaults(false, true, []string{"login.password"}, nil)
			home := doc["vaults"].(map[string]any)["home"].(map[string]any)
			home["vault_id"], home["share_id"] = ids[0], ids[1]
			wantTriple(t, dscRunTwoVaults(t, r, p, func() { r.writeConfig(doc) }), core.ScopeDenied)
		})
	}
}

func TestD3PermissionRemovedBetweenVaults(t *testing.T) {
	r, p := dscWorld(t)
	receipt := dscRunTwoVaults(t, r, p, func() {
		r.writeConfig(twoVaults(false, true, []string{"login.password"}, nil, nil, map[string]any{"search": false}))
	})
	wantTriple(t, receipt, core.ScopeDenied)
}

func TestD3TitlesRemovedBetweenVaultsForATitleRequest(t *testing.T) {
	r, p := dscWorld(t)
	r.writeConfig(twoVaults(true, true, []string{"login.password"}, nil))
	p.dscOnList(func(index int) {
		if index == 0 {
			r.writeConfig(twoVaults(true, false, []string{"login.password"}, nil))
		}
	})
	receipt := r.dscDiscover(map[string]any{"vaults": listOf("work", "home"), "projection": "id_type_title"})
	wantTriple(t, receipt, core.ScopeDenied)
	dscWantNoMatches(t, receipt)
	if p.dscListCount() != 1 {
		t.Fatalf("listings: %d", p.dscListCount())
	}
}

func TestD3VaultRemovedBetweenVaults(t *testing.T) {
	r, p := dscWorld(t)
	doc := twoVaults(false, true, []string{"login.password"}, nil)
	delete(doc["vaults"].(map[string]any), "home")
	wantTriple(t, dscRunTwoVaults(t, r, p, func() { r.writeConfig(doc) }), core.ScopeDenied)
}

func TestD3SessionValueChangedBetweenVaults(t *testing.T) {
	for name, session := range map[string]map[string]any{
		"directory":  {"directory": "/syn/d2", "type": "user", "executable": exe},
		"executable": {"directory": "/syn/d1", "type": "user", "executable": "/syn/bin/other-cli"},
		"type":       {"directory": "/syn/d1", "type": "agent", "executable": exe},
	} {
		t.Run(name, func(t *testing.T) {
			r, p := dscWorld(t)
			doc := twoVaults(false, true, []string{"login.password"}, nil)
			doc["session"] = session
			wantTriple(t, dscRunTwoVaults(t, r, p, func() { r.writeConfig(doc) }), core.Disabled)
		})
	}
}

func TestD3ContractNoLongerEligibleAfterSessionTypeChange(t *testing.T) {
	r, p := dscWorld(t)
	c := r.dscNewCore(dscContracts(func(k *contract.Contract) { k.SessionTypes = map[string]bool{"user": true} }))
	p.dscOnList(func(index int) {
		if index == 0 {
			doc := twoVaults(false, true, []string{"login.password"}, nil)
			doc["session"].(map[string]any)["type"] = "pat"
			r.writeConfig(doc)
		}
	})
	wantTriple(t, r.dscOn(c, map[string]any{"vaults": listOf("work", "home")}), core.Disabled)
	if p.dscListCount() != 1 {
		t.Fatalf("listings: %d", p.dscListCount())
	}
}

func TestD3FileMadeInvalidBetweenVaults(t *testing.T) {
	for name, raw := range map[string]string{"open brace": "{", "empty": "", "schema only": `{"schema": "protonpass-tools.config/v1"}`} {
		t.Run(name, func(t *testing.T) {
			r, p := dscWorld(t)
			wantTriple(t, dscRunTwoVaults(t, r, p, func() { writeConfigRaw(t, r.cfgPath, []byte(raw)) }), core.Disabled)
		})
	}
}

func TestD3FileDeletedBetweenVaults(t *testing.T) {
	r, p := dscWorld(t)
	wantTriple(t, dscRunTwoVaults(t, r, p, func() {
		if err := os.Remove(r.cfgPath); err != nil {
			t.Error(err)
		}
	}), core.Disabled)
}

func TestD3UnrelatedConfigChangeIsNotARefusal(t *testing.T) {
	r, p := dscWorld(t)
	p.dscOnList(func(index int) {
		if index == 0 {
			r.writeConfig(twoVaults(false, true, []string{"login.email"}, nil)) // untouched permissions for discovery
		}
	})
	wantTriple(t, r.dscDiscover(map[string]any{"vaults": listOf("work", "home")}), core.Found)
	if p.dscListCount() != 2 {
		t.Fatalf("listings: %d", p.dscListCount())
	}
}

func TestD3AddedPermissionElsewhereDoesNotRetarget(t *testing.T) {
	r, p := dscWorld(t)
	p.dscOnList(func(index int) {
		if index == 0 {
			doc := twoVaults(false, true, []string{"login.password"}, nil)
			doc["vaults"].(map[string]any)["extra"] = map[string]any{"vault_id": "V-9", "share_id": "S-9", "search": true}
			r.writeConfig(doc)
		}
	})
	r.dscDiscover(map[string]any{"vaults": listOf("work", "home")})
	shares := []string{}
	for _, s := range p.dscListSpecs() {
		shares = append(shares, s.Argv[4])
	}
	dscSame(t, "shares", shares, []string{"--vault=S-1", "--vault=S-2"})
}

func TestD3FirstPortCallIsPrecheckedAfterSlotWait(t *testing.T) {
	r, p := dscWorld(t)
	gate := p.dscGateList(0)
	t.Cleanup(gate.open)
	a := r.dscBGDiscover(nil)
	dscWait(t, gate.entered)
	b := r.dscBGDiscover(nil) // waits for the /syn/d1 slot
	time.Sleep(200 * time.Millisecond)
	writeConfigRaw(t, r.cfgPath, []byte("{")) // made invalid while B waits
	gate.open()
	wantTriple(t, r.dscJoin(a, nil), core.Found)
	receipt := r.dscJoin(b, nil)
	wantTriple(t, receipt, core.Disabled)
	dscWantNoMatches(t, receipt)
	if p.dscListCount() != 1 {
		t.Fatalf("B must be refused before its own port call: %d listings", p.dscListCount())
	}
}

func TestD3BindingIsToTheSnapshotTakenAtCallStart(t *testing.T) {
	// a config rewritten before the call starts is simply the new truth; the call binds to it
	r, p := dscWorld(t)
	r.dscSetDir("/syn/d7")
	r.dscDiscover(nil)
	dscSame(t, "directories", p.dscDirectories(), []string{"/syn/d7"})
}

// ---- Concurrency (I2, I3) ------------------------------------------------------------------------------------------------
//
// Fake concurrency only: no alias, physical-directory or live-process claim.

func TestI3NewDirectoryProceedsWhileOldIsBlockedAndSameDirectoryWaits(t *testing.T) {
	r, p := dscWorld(t)
	gate := p.dscGateList(0)
	t.Cleanup(gate.open)
	r.dscSetDir("/syn/d1")
	a := r.dscBGDiscover(nil)
	dscWait(t, gate.entered)
	r.dscSetDir("/syn/d2")
	wantTriple(t, r.dscDiscover(nil), core.Found) // (a) completes while A is still blocked
	dscSame(t, "directories", p.dscDirectories(), []string{"/syn/d1", "/syn/d2"})
	if !a.alive() {
		t.Fatal("A finished while blocked")
	}
	r.dscSetDir("/syn/d1")
	c := r.dscBGDiscover(nil) // (b) waits behind A on the same declared directory
	time.Sleep(300 * time.Millisecond)
	if p.dscListCount() != 2 {
		t.Fatalf("C must not start its port call while A holds /syn/d1: %d listings", p.dscListCount())
	}
	if !c.alive() {
		t.Fatal("C did not wait")
	}
	gate.open() // (c)
	wantTriple(t, r.dscJoin(a, nil), core.Found)
	wantTriple(t, r.dscJoin(c, nil), core.Found)
	dscSame(t, "directories", p.dscDirectories(), []string{"/syn/d1", "/syn/d2", "/syn/d1"})
}

func TestI3TwoVaultDiscoveryWhoseDirectoryChangedIsRefusedPrePortForTheNextVault(t *testing.T) {
	r, p := dscWorld(t)
	gate := p.dscGateList(0)
	t.Cleanup(gate.open)
	r.dscSetDir("/syn/d1")
	a := r.dscBGDiscover(map[string]any{"vaults": listOf("work", "home")})
	dscWait(t, gate.entered)
	r.dscSetDir("/syn/d2") // (d)
	gate.open()
	receipt := r.dscJoin(a, map[string]any{"vaults": listOf("work", "home")})
	wantTriple(t, receipt, core.Disabled)
	dscWantNoMatches(t, receipt)
	if p.dscListCount() != 1 { // second vault never listed, never retargeted to /syn/d2
		t.Fatalf("listings: %d", p.dscListCount())
	}
}

func TestI3SlotsAreNeverRemovedSoAReturningDirectoryStillExcludes(t *testing.T) {
	r, p := dscWorld(t)
	gate := p.dscGateList(0)
	t.Cleanup(gate.open)
	r.dscSetDir("/syn/d1")
	a := r.dscBGDiscover(nil)
	dscWait(t, gate.entered)
	for _, directory := range []string{"/syn/d2", "/syn/d3", "/syn/d1"} {
		r.dscSetDir(directory)
		if directory != "/syn/d1" {
			wantTriple(t, r.dscDiscover(nil), core.Found)
		}
	}
	waiting := r.dscBGDiscover(nil)
	time.Sleep(200 * time.Millisecond)
	if p.dscListCount() != 3 {
		t.Fatalf("listings: %d", p.dscListCount())
	}
	gate.open()
	r.dscJoin(a, nil)
	wantTriple(t, r.dscJoin(waiting, nil), core.Found)
}

func TestI2FifthConcurrentCallIsRefusedWithoutDispatch(t *testing.T) {
	r, p := dscWorld(t)
	gate := p.dscGateList(0)
	t.Cleanup(gate.open)
	r.dscSetDir("/syn/d1")
	calls := []*dscBackground{r.dscBGDiscover(nil)}
	dscWait(t, gate.entered)
	for i := 0; i < 3; i++ { // three more wait on the same slot
		calls = append(calls, r.dscBGDiscover(nil))
	}
	time.Sleep(300 * time.Millisecond)
	receipt := r.dscDiscover(nil)
	wantTriple(t, receipt, core.ResourceUnavailable)
	dscWantNoMatches(t, receipt)
	dscWantCoverage(t, receipt, false, true)
	if dscCoverage(t, receipt)["visibility_contract"] != nil {
		t.Fatalf("%v", receipt)
	}
	if p.dscListCount() != 1 {
		t.Fatalf("listings: %d", p.dscListCount())
	}
	gate.open()
	for _, call := range calls {
		wantTriple(t, r.dscJoin(call, nil), core.Found)
	}
	if p.dscListCount() != 4 {
		t.Fatalf("listings: %d", p.dscListCount())
	}
	wantTriple(t, r.dscDiscover(nil), core.Found) // slots and permits were released
}

func TestI2TheCapCountsCallsOnEveryDirectory(t *testing.T) {
	r, p := dscWorld(t)
	g1, g2 := p.dscGateList(0), p.dscGateList(1)
	t.Cleanup(g1.open)
	t.Cleanup(g2.open)
	r.dscSetDir("/syn/d1")
	a := r.dscBGDiscover(nil)
	dscWait(t, g1.entered)
	r.dscSetDir("/syn/d2")
	x := r.dscBGDiscover(nil)
	dscWait(t, g2.entered)
	r.dscSetDir("/syn/d1")
	c := r.dscBGDiscover(nil)
	time.Sleep(200 * time.Millisecond) // let C take its snapshot (bound to /syn/d1) before the file changes again
	r.dscSetDir("/syn/d2")
	d := r.dscBGDiscover(nil)
	time.Sleep(300 * time.Millisecond)
	wantTriple(t, r.dscDiscover(nil), core.ResourceUnavailable)
	g1.open()
	g2.open()
	for _, call := range []*dscBackground{a, x, d} {
		wantTriple(t, r.dscJoin(call, nil), core.Found)
	}
	// C was bound to /syn/d1 but the file now says /syn/d2: refused after its slot wait, never retargeted
	refused := r.dscJoin(c, nil)
	wantTriple(t, refused, core.Disabled)
	dscWantNoMatches(t, refused)
	dirs := p.dscDirectories()
	if len(dirs) != 3 {
		t.Fatalf("directories: %v", dirs)
	}
	count := map[string]int{}
	for _, d := range dirs {
		count[d]++
	}
	dscSame(t, "directories", count, map[string]int{"/syn/d1": 1, "/syn/d2": 2})
}

func TestI2SlotWaitExpiryIsResourceLimitWithoutDispatch(t *testing.T) {
	r, p := dscWorld(t)
	r.core = r.dscNewCore(dscLimits(func(l *contract.Limits) { l.WallClock = 400 * time.Millisecond }))
	gate := p.dscGateList(0)
	t.Cleanup(gate.open)
	a := r.dscBGDiscover(nil)
	dscWait(t, gate.entered)
	started := time.Now()
	receipt := r.dscDiscover(nil)
	waited := time.Since(started)
	wantTriple(t, receipt, core.ResourceUnavailable)
	dscWantNoMatches(t, receipt)
	if dscCoverage(t, receipt)["limit_reached"] != true {
		t.Fatalf("%v", receipt)
	}
	if waited < 300*time.Millisecond || waited >= 3*time.Second {
		t.Fatalf("waited %v", waited)
	}
	if p.dscListCount() != 1 {
		t.Fatalf("listings: %d", p.dscListCount())
	}
	gate.open()
	r.dscJoin(a, nil)
	wantTriple(t, r.dscDiscover(nil), core.Found)
}

func TestI2CapAndSlotsArePerCoreInstance(t *testing.T) {
	r, p := dscWorld(t)
	other := r.dscNewCore(dscContracts())
	gate := p.dscGateList(0)
	t.Cleanup(gate.open)
	a := r.dscBGDiscover(nil)
	dscWait(t, gate.entered)
	wantTriple(t, r.dscOn(other, nil), core.Found) // a different instance does not wait on this one's slot
	gate.open()
	r.dscJoin(a, nil)
}
