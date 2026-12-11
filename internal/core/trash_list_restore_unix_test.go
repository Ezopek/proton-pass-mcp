//go:build linux || darwin

// Translation of tests/test_trash_list_restore.py: `trash.list` (one vault's trash, ids, titles and types only) and `trash.restore`
// over the community backend. The real core and the real community adapter run over the fake community CLI.

package core_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
)

// ---- Contract ---------------------------------------------------------------------------------------------------

func TestBothOperationsAreBoundByTheCommunityContractOnlyAndItsIdentityIsUnchanged(t *testing.T) {
	k := live.CommunityContract()
	r := gbTrashRig(t)
	for _, name := range []string{"trash.list", "trash.restore"} {
		if !k.Operations[name] {
			t.Fatalf("%s is not in the community contract", name)
		}
		args := map[string]any{"vault": "work"}
		if name == "trash.restore" {
			args["item_id"] = "T-1"
		}
		if got := r.core.Call(name, args)["code"]; got == "unknown_operation" {
			t.Fatalf("%s is not an operation of the core", name)
		}
	}
	gbEqual(t, k.ID, "community-proton-cli-v5.6.0-ezop.1-v3")
	gbEqual(t, k.CoveredStates, map[string]bool{"active": true})
	gbEqual(t, live.CommunityBackend, "community-proton-cli-v5.6.0-ezop.1")
}

func TestNoPermanentDeletionOperationExists(t *testing.T) {
	for name := range live.CommunityContract().Operations {
		if strings.Contains(name, "delete") || strings.Contains(name, "empty") {
			t.Fatalf("the contract lists %s", name)
		}
	}
	r := gbTrashRig(t)
	for _, name := range []string{"trash.empty", "trash.delete", "items.delete", "delete.item", "trash.purge"} {
		wantTriple(t, r.core.Call(name, map[string]any{"vault": "work"}), core.UnknownOperation)
	}
	gbNoCalls(t, r.cli)
}

// ---- ArgvShapes (the community adapter's own builders; the profile is what the runner asks) --------------------------

func TestTheTwoNewShapesAreExactAndTheBuildersMakeOnlyThem(t *testing.T) {
	list, err := community.BuildTrashListArgv(exe, "S-1")
	if err != nil {
		t.Fatal(err)
	}
	restore, err := community.BuildRestoreArgv(exe, "S-1", "L-1")
	if err != nil {
		t.Fatal(err)
	}
	gbEqual(t, list, gbTrashListArgv)
	gbEqual(t, restore, gbRestoreArgv)
	for _, argv := range [][]string{list, restore} {
		if !community.ArgvAllowed(argv, exe) || !community.PROFILE.ArgvAllowed(argv, exe) {
			t.Fatalf("%v is refused", argv)
		}
	}
}

func TestNoOtherTrashShapeCanBeExpressed(t *testing.T) {
	e := func(rest ...string) []string { return append([]string{exe, "pass"}, rest...) }
	bad := [][]string{
		e("trash", "list", "--output=json"), e("trash", "list", "--vault=S-1"), e("trash", "list", "--vault=S-1", "--limit=0", "--output=json"),
		e("trash", "list", "--vault=S-1", "--all", "--output=json"), e("trash", "list", "--output=json", "--vault=S-1"),
		e("trash", "list", "--vault=S 1", "--output=json"), e("trash", "list", "--vault=", "--output=json"), e("trash", "list", "--vault=S-1", "--output=yaml"),
		e("trash", "restore", "--output=json", "--all"), e("trash", "restore", "--all", "--output=json"),
		e("trash", "restore", "--yes", "--output=json", "--", "S-1/L-1"), e("trash", "restore", "--dry-run", "--output=json", "--", "S-1/L-1"),
		e("trash", "restore", "--vault=S-1", "--output=json", "--", "S-1/L-1"), e("trash", "restore", "--output=json", "--", "S-1/L-1", "S-1/L-2"),
		e("trash", "restore", "--output=json", "--"), e("trash", "restore", "--output=json", "S-1/L-1"), e("trash", "restore", "--output=json", "--", "L-1"),
		e("trash", "restore", "--output=json", "--", "S-1/L/1"), e("trash", "restore", "--output=json", "--", "--all"),
		e("trash", "restore", "--", "S-1/L-1"), e("trash", "empty", "--output=json"), e("trash", "empty", "--yes", "--output=json"),
		e("trash", "delete", "--output=json", "--", "S-1/L-1"), e("trash", "purge", "--output=json"),
		e("items", "delete", "--yes", "--output=json", "--", "S-1/L-1"), e("items", "restore", "--output=json", "--", "S-1/L-1"),
	}
	for _, argv := range bad {
		if community.ArgvAllowed(argv, exe) {
			t.Errorf("%v is allowed", argv)
		}
	}
	for _, c := range [][2]string{{"S-1", ""}, {"", "L-1"}, {"S 1", "L-1"}, {"S-1", "L/1"}, {"S-1", "L 1"}, {"S-1", "L\n1"}} {
		if _, err := community.BuildRestoreArgv(exe, c[0], c[1]); err == nil {
			t.Errorf("a restore of %q/%q was built", c[0], c[1])
		}
	}
	for _, share := range []string{"", "S 1", "S/1", "S\n1"} {
		if _, err := community.BuildTrashListArgv(exe, share); err == nil {
			t.Errorf("a trash list of %q was built", share)
		}
	}
}

func TestStdinIsNeverAllowedForEitherShape(t *testing.T) {
	for _, argv := range [][]string{gbTrashListArgv, gbRestoreArgv} {
		if !community.PROFILE.StdinFits(contract.ProcessSpec{Argv: argv, SessionDirectory: "/syn/d1", Stdin: []byte{}}, exe) {
			t.Errorf("an empty stdin does not fit %v", argv)
		}
		if community.PROFILE.StdinFits(contract.ProcessSpec{Argv: argv, SessionDirectory: "/syn/d1", Stdin: []byte("x")}, exe) {
			t.Errorf("a stdin fits %v", argv)
		}
	}
}

// ---- TrashList --------------------------------------------------------------------------------------------------

func gbNoItems(t *testing.T, receipt core.Receipt) {
	t.Helper()
	if _, has := receipt["items"]; has {
		t.Fatalf("rows in a refusal: %v", receipt)
	}
}

func gbItemIDs(receipt core.Receipt) []string {
	var ids []string
	for _, e := range receipt["items"].([]map[string]any) {
		ids = append(ids, e["id"].(string))
	}
	return ids
}

func TestTheAnswerHoldsExactlyTheVaultsTrashedIDsTitlesAndTypesAndNoSecretValue(t *testing.T) {
	r := gbTrashRig(t)
	receipt := gbTrashList(r, "work")
	wantTriple(t, receipt, core.OK)
	gbKeys(t, receipt, "schema", "operation", "outcome", "code", "next_action", "observed_at", "vault", "items", "complete")
	gbEqual(t, [3]any{receipt["operation"], receipt["vault"], receipt["complete"]}, [3]any{"trash.list", "work", true})
	gbEqual(t, receipt["items"], []map[string]any{{"id": "T-1", "type": "login", "title": "Old portal"}, {"id": "T-2", "type": "note", "title": "Old note"}})
	shown := gbJSON(receipt)
	gbNotIn(t, "the receipt", shown, sentinelPassword, sentinelNote, gbMail, "old-password", "https://one.example.invalid", "otpauth", "S-1", "V-1") // no secret, url, totp, username/email and no share or vault id
	gbNotIn(t, "the receipt", shown, "L-1", "T-9")                                                                                                   // the active item is not in the trash; nor is another vault's trash
	gbVerbs(t, r.cli, "vaults", "trash-list")
	calls := gbTrashCalls(r, "trash-list")
	gbEqual(t, calls[0].Argv, gbTrashListArgv)
	gbEqual(t, len(calls[0].Stdin), 0)
}

func TestEachRowIsJudgedAloneTheTitleOfAnUnnamedRowIsEmptyAndTheOrderIsByID(t *testing.T) {
	r := gbTrashRig(t)
	delete(gbItem(r, "S-1", "T-1"), "name")
	r.cli.AddItem(fakecli.SeedLogin("S-1", "A-0", map[string]any{"name": "First", "state": 2}))
	receipt := gbTrashList(r, "work")
	var got [][2]string
	for _, e := range receipt["items"].([]map[string]any) {
		got = append(got, [2]string{e["id"].(string), e["title"].(string)})
	}
	gbEqual(t, got, [][2]string{{"A-0", "First"}, {"T-1", ""}, {"T-2", "Old note"}})
}

func TestBothSettingsAreNeededAndNothingStartsWithoutThem(t *testing.T) {
	r := gbTrashRig(t)
	for i, flags := range []map[string]any{{"trash": true}, {"titles": true}, {"search": true, "titles": true, "read": []string{"login.password"}},
		{"create": true, "update": true, "search": true}, {}} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			r.writeConfig(gbTrashConfig(flags))
			receipt := gbTrashList(r, "work")
			wantTriple(t, receipt, core.ScopeDenied)
			gbNoItems(t, receipt)
			gbNoCalls(t, r.cli)
		})
	}
	r.writeConfig(gbTrashConfig(map[string]any{"trash": true, "titles": true})) // positive control: exactly these two, no search or read
	wantTriple(t, gbTrashList(r, "work"), core.OK)
	gbEqual(t, gbTrashList(r, "nowhere")["code"], "scope_denied")
}

func TestStatusListsTheOperationOnlyWhereBothSettingsAreOn(t *testing.T) {
	r := gbTrashRig(t)
	r.writeConfig(gbTrashConfig(map[string]any{"trash": true, "titles": true}))
	ops := r.call("status", map[string]any{})["scope"].(map[string]any)["work"].(map[string]any)["operations"].(map[string]any)
	gbEqual(t, ops["trash.list"], map[string]any{"enabled": true, "reason_required": false})
	r.writeConfig(gbTrashConfig(map[string]any{"trash": true}))
	ops = r.call("status", map[string]any{})["scope"].(map[string]any)["work"].(map[string]any)["operations"].(map[string]any)
	if _, has := ops["trash.list"]; has {
		t.Fatal("trash.list listed without titles")
	}
}

func TestARowOfAnotherShareIsAScopeFailureAsInTheItemListingAndNothingIsShown(t *testing.T) {
	r := gbTrashRig(t)
	r.cli.Faults["trash-list"] = gbRaw(gbListing([]any{gbRow("T-1", nil), gbRow("T-2", map[string]any{"share_id": "S-2"})}, nil))
	receipt := gbTrashList(r, "work")
	wantTriple(t, receipt, core.ScopeFailure) // the same receipt as a foreign row in `items list`
	gbNoItems(t, receipt)
	gbEqual(t, gbCount(r.cli, "trash-list"), 1)
}

func TestARowThatIsNotTrashedIsMalformed(t *testing.T) {
	r := gbTrashRig(t)
	r.cli.Faults["trash-list"] = gbRaw(gbListing([]any{gbRow("T-1", nil), gbRow("L-1", map[string]any{"state": 1})}, nil))
	wantTriple(t, gbTrashList(r, "work"), core.SchemaMismatch)
}

func TestTheStrictRowAndEnvelopeRulesOfTheItemListingApply(t *testing.T) {
	noState := gbRow("T-1", nil)
	delete(noState, "state")
	bad := map[string][]byte{
		"unknown row key": gbListing([]any{gbRow("T-1", map[string]any{"surprise": 1})}, nil), "unknown envelope key": gbListing([]any{gbRow("T-1", nil)}, map[string]any{"surprise": 1}),
		"no state": gbListing([]any{noState}, nil), "unknown state": gbListing([]any{gbRow("T-1", map[string]any{"state": 7})}, nil),
		"unknown type": gbListing([]any{gbRow("T-1", map[string]any{"type": "weird"})}, nil), "name not text": gbListing([]any{gbRow("T-1", map[string]any{"name": 5})}, nil),
		"count differs": gbLine(map[string]any{"items": []any{gbRow("T-1", nil)}, "count": 2, "total": 1}), "items not a list": gbLine(map[string]any{"items": map[string]any{}, "count": 0}),
		"not json": []byte("trash\n"), "not an object": []byte("[]\n"), "empty output": {},
	}
	for name, raw := range bad {
		t.Run(name, func(t *testing.T) {
			r := gbTrashRig(t)
			r.cli.Faults["trash-list"] = gbRaw(raw)
			receipt := gbTrashList(r, "work")
			wantTriple(t, receipt, core.SchemaMismatch)
			gbNoItems(t, receipt)
		})
	}
}

func TestTwoRowsWithOneIDAndDifferentContentAreRefused(t *testing.T) {
	r := gbTrashRig(t)
	r.cli.Faults["trash-list"] = gbRaw(gbListing([]any{gbRow("T-1", nil), gbRow("T-1", map[string]any{"name": "Other"})}, nil))
	wantTriple(t, gbTrashList(r, "work"), core.SchemaMismatch)
}

func TestAListingTheProducerMarksPartialIsIncompleteButStillShowsWhatItListed(t *testing.T) {
	r := gbTrashRig(t)
	for _, extra := range []map[string]any{{"has_more": true}, {"limited": true}, {"skipped": 2}, {"total": 99}} {
		t.Run(gbJSON(extra), func(t *testing.T) {
			r.cli.TrashListExtra = extra
			receipt := gbTrashList(r, "work")
			wantTriple(t, receipt, core.CoverageUnknown)
			gbEqual(t, receipt["complete"], false)
			gbEqual(t, gbItemIDs(receipt), []string{"T-1", "T-2"})
		})
	}
	r.cli.TrashListExtra = map[string]any{"has_more": false, "limited": false, "skipped": 0} // explicit "nothing hidden" flags
	wantTriple(t, gbTrashList(r, "work"), core.OK)
}

func gbEmptyTheTrash(r *rig) {
	for _, doc := range r.cli.Items {
		if doc["state"] == 2 {
			doc["state"] = 1
		}
	}
}

func TestAValidEmptyTrashIsCompleteButAnUnreadableVaultIsNot(t *testing.T) {
	r := gbTrashRig(t)
	gbEmptyTheTrash(r)
	receipt := gbTrashList(r, "work")
	wantTriple(t, receipt, core.OK)
	gbEqual(t, [2]any{receipt["items"], receipt["complete"]}, [2]any{[]map[string]any{}, true})
	r.cli.UnreadableShares["S-1"] = true // the producer counts a vault it cannot read in `skipped`: an empty, partial answer
	receipt = gbTrashList(r, "work")
	wantTriple(t, receipt, core.CoverageUnknown)
	gbEqual(t, [2]any{receipt["items"], receipt["complete"]}, [2]any{[]map[string]any{}, false})
}

func TestAnEmptyTrashWithAPartialMarkOrAnInconsistentTotalIsNotComplete(t *testing.T) {
	r := gbTrashRig(t)
	gbEmptyTheTrash(r)
	for _, extra := range []map[string]any{{"has_more": true}, {"limited": true}, {"skipped": 1}, {"total": 3}} {
		t.Run(gbJSON(extra), func(t *testing.T) {
			r.cli.TrashListExtra = extra
			receipt := gbTrashList(r, "work")
			wantTriple(t, receipt, core.CoverageUnknown)
			gbEqual(t, [2]any{receipt["items"], receipt["complete"]}, [2]any{[]map[string]any{}, false})
		})
	}
	r.cli.TrashListExtra = map[string]any{"has_more": false, "limited": false, "skipped": 0, "total": 0}
	receipt := gbTrashList(r, "work")
	wantTriple(t, receipt, core.OK)
	gbEqual(t, receipt["complete"], true)
}

func TestMoreThanAHundredEntriesAreCutAndSaidToBeIncomplete(t *testing.T) {
	r := gbTrashRig(t)
	for i := 0; i < 101; i++ {
		r.cli.AddItem(fakecli.SeedLogin("S-1", fmt.Sprintf("Z-%03d", i), map[string]any{"name": fmt.Sprintf("Bulk %03d", i), "state": 2}))
	}
	receipt := gbTrashList(r, "work")
	wantTriple(t, receipt, core.ResourceIncomplete)
	gbEqual(t, [2]any{receipt["complete"], len(receipt["items"].([]map[string]any))}, [2]any{false, 100})
	gbEqual(t, gbItemIDs(receipt)[0], "T-1")
}

func TestAFailingCLIIsNeverAnAnswerAndIsAskedExactlyOnce(t *testing.T) {
	for name, c := range map[string]struct {
		fault contract.ProcessOutcome
		want  core.Triple
	}{
		"exit 1":  {gbExit(1, "", "error "+sentinelPassword, true), core.UpstreamUnavailable},
		"exit 2":  {gbExit(2, "usage", "", true), core.UpstreamUnavailable},
		"timeout": {gbEnded(contract.Timeout, nil, true), core.ResourceIncomplete}, // the discovery rule: a wall clock is a limit
		"limit":   {gbEnded(contract.Limit, nil, true), core.ResourceIncomplete},
	} {
		t.Run(name, func(t *testing.T) {
			r := gbTrashRig(t)
			r.cli.Faults["trash-list"] = c.fault
			receipt := gbTrashList(r, "work")
			wantTriple(t, receipt, c.want)
			gbNoItems(t, receipt)
			if _, has := receipt["change"]; has { // a read, not a write
				t.Fatalf("%v", receipt)
			}
			gbNotIn(t, "the receipt", gbJSON(receipt), sentinelPassword)
			gbVerbs(t, r.cli, "vaults", "trash-list")
		})
	}
}

func TestTheVaultPairIsVerifiedFirstAndAMismatchListsNothing(t *testing.T) {
	r := gbTrashRig(t)
	r.cli.Vaults[0]["vault_id"] = "V-OTHER"
	receipt := gbTrashList(r, "work")
	wantTriple(t, receipt, core.UpstreamUnavailable) // as for a discovery: a pair that does not exist is an upstream failure
	gbNoItems(t, receipt)
	gbVerbs(t, r.cli, "vaults")
}

func TestARequestNamesAVaultAndAReasonAndNothingElse(t *testing.T) {
	r := gbTrashRig(t)
	for _, extra := range []map[string]any{{"item_id": "T-1"}, {"limit": 5}, {"states": []any{"trashed"}}, {"all": true}, {"fields": map[string]any{}}} {
		wantTriple(t, r.call("trash.list", merged(map[string]any{"vault": "work"}, extra)), core.InvalidRequest)
	}
	for _, vault := range []any{5, nil, []any{"work"}} {
		wantTriple(t, r.core.Call("trash.list", map[string]any{"vault": vault}), core.InvalidRequest)
	}
	wantTriple(t, r.core.Call("trash.list", map[string]any{"vault": ""}), core.ScopeDenied) // (an empty key names no configured vault)
	wantTriple(t, r.core.Call("trash.list", map[string]any{}), core.InvalidRequest)
	wantTriple(t, r.call("trash.list", map[string]any{"vault": "work", "reason": "look"}), core.OK)
	gbEqual(t, gbCount(r.cli, "trash-list"), 1)
}

// Python ran the official contract, which lists no trash.list. Here a contract that lists none stands for it: the port is never called.
func TestTheOfficialBackendDoesNotOfferIt_TrashList(t *testing.T) {
	r := gbTrashRig(t)
	port := &gbRaiser{value: "unreached"}
	c := gbCore(r, func(o *core.Options) { o.Port, o.Contracts = port, []*contract.Contract{gbContract("trash.list")} })
	wantTriple(t, c.Call("trash.list", map[string]any{"vault": "work"}), core.Disabled)
	gbEqual(t, len(port.reqs), 0)
}

// Python asserted this of the log record; the Go core has no logger. The receipt of a listing legitimately shows titles, so the
// recorded argv and stdin are what is swept.
func TestTheLogRecordNamesNoItemTitleOrValue_TrashList(t *testing.T) {
	r := gbTrashRig(t)
	receipt := gbTrashList(r, "work")
	gbEqual(t, receipt["operation"], "trash.list")
	gbNotIn(t, "the recorded calls", gbArgvText(r.cli), "Old portal", "Old note", sentinelPassword, sentinelNote, gbMail)
}

// ---- Restore ----------------------------------------------------------------------------------------------------

func TestOneTrashedItemComesBackAndEveryOtherItemIsUntouched(t *testing.T) {
	r := gbTrashRig(t)
	before := gbSnapshot(r)
	revision := gbItem(r, "S-1", "T-1")["revision"].(int)
	receipt := gbRestore(r, "T-1", nil)
	wantTriple(t, receipt, core.OK)
	gbEqual(t, [2]any{receipt["operation"], receipt["change"]}, [2]any{"trash.restore", "made"})
	if _, has := receipt["value"]; has {
		t.Fatalf("%v", receipt)
	}
	doc := gbItem(r, "S-1", "T-1")
	gbEqual(t, [2]any{doc["state"], doc["revision"]}, [2]any{1, revision + 1})
	after := gbSnapshot(r)
	for key, was := range before {
		if key != (fakecli.Ref{"S-1", "T-1"}) && after[key] != was {
			t.Fatalf("%v changed: %s", key, after[key])
		}
	}
	gbVerbs(t, r.cli, "vaults", "get", "trash-restore")
	call := gbTrashCalls(r, "trash-restore")[0]
	gbEqual(t, call.Argv, []string{exe, "pass", "trash", "restore", "--output=json", "--", "S-1/T-1"})
	gbEqual(t, len(call.Stdin), 0)
	gbNotIn(t, "the receipt", gbJSON(receipt), sentinelPassword)
}

func TestARestoredItemIsActiveAgainAndATrashRestoreRoundTripChangesNothingElse(t *testing.T) {
	r := gbTrashRig(t)
	look := func() core.Receipt {
		return r.discover(map[string]any{"mode": "item_id_exact", "vaults": listOf("work"), "projection": "id_type", "query": "T-1", "limit": 2})
	}
	gbEqual(t, look()["matches"], []map[string]any{}) // in the trash: not in the active listing
	wantTriple(t, gbRestore(r, "T-1", nil), core.OK)
	found := look()
	wantTriple(t, found, core.Found)
	gbEqual(t, found["matches"].([]map[string]any)[0]["id"], "T-1")
	wantTriple(t, r.call("trash.item", map[string]any{"vault": "work", "item_id": "T-1"}), core.OK) // and it can be trashed again
	gbEqual(t, gbItem(r, "S-1", "T-1")["state"], 2)
}

func TestTheTrashSettingAloneAuthorizesItAndNothingElseDoes(t *testing.T) {
	r := gbTrashRig(t)
	for i, flags := range []map[string]any{{"create": true, "update": true, "search": true, "titles": true, "read": []string{"login.password"}}, {}, {"titles": true}} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			r.writeConfig(gbTrashConfig(flags))
			receipt := gbRestore(r, "T-1", nil)
			wantTriple(t, receipt, core.ScopeDenied)
			gbEqual(t, receipt["change"], "none")
			gbNoCalls(t, r.cli)
		})
	}
	r.writeConfig(gbTrashConfig(map[string]any{"trash": true})) // no titles, search, read, create or update is needed or implied
	wantTriple(t, gbRestore(r, "T-1", nil), core.OK)
	other := r.call("trash.restore", map[string]any{"vault": "home", "item_id": "T-9"}) // "home" has its own setting and its own trash
	wantTriple(t, other, core.OK)
	gbEqual(t, [2]any{other["change"], gbItem(r, "S-2", "T-9")["state"]}, [2]any{"made", 1})
	wantTriple(t, r.call("trash.restore", map[string]any{"vault": "nowhere", "item_id": "T-1"}), core.ScopeDenied)
}

func TestStatusListsTheOperationOnlyWhereTheSettingIsOn_Restore(t *testing.T) {
	r := gbTrashRig(t)
	ops := r.call("status", map[string]any{})["scope"].(map[string]any)["work"].(map[string]any)["operations"].(map[string]any)
	gbEqual(t, ops["trash.restore"], map[string]any{"enabled": true, "reason_required": false})
	r.writeConfig(gbTrashConfig(map[string]any{"titles": true}))
	ops = r.call("status", map[string]any{})["scope"].(map[string]any)["work"].(map[string]any)["operations"].(map[string]any)
	if _, has := ops["trash.restore"]; has {
		t.Fatal("trash.restore listed without the trash setting")
	}
}

func TestTheTargetMustBeTheTrashedItemAskedForBeforeAnythingIsRestored(t *testing.T) {
	r := gbTrashRig(t)
	for label, item := range map[string]string{"missing": "T-404", "still_active": "L-1"} {
		t.Run(label, func(t *testing.T) {
			r.cli.Calls = nil
			receipt := gbRestore(r, item, nil)
			wantTriple(t, receipt, core.UpstreamUnavailable)
			gbEqual(t, receipt["change"], "none")
			gbVerbs(t, r.cli, "vaults", "get") // no restore was ever sent
		})
	}
	r.cli.Calls = nil
	foreign := fakecli.SeedLogin("S-1", "T-3", map[string]any{"state": 2, "share_id": "S-9"}) // the CLI answers with another share's item
	r.cli.Items[fakecli.Ref{"S-1", "T-3"}] = foreign
	wantTriple(t, gbRestore(r, "T-3", nil), core.UpstreamUnavailable)
	gbVerbs(t, r.cli, "vaults", "get")
	r.cli.Calls = nil
	other := fakecli.SeedLogin("S-1", "T-4", map[string]any{"state": 2, "item_id": "T-5"}) // ... or another item of the right share
	r.cli.Items[fakecli.Ref{"S-1", "T-4"}] = other
	wantTriple(t, gbRestore(r, "T-4", nil), core.UpstreamUnavailable)
	gbVerbs(t, r.cli, "vaults", "get")
	r.cli.Calls = nil
	r.cli.Vaults[0]["share_id"] = "S-9" // the configured pair does not exist
	receipt := gbRestore(r, "T-1", nil)
	wantTriple(t, receipt, core.UpstreamUnavailable)
	gbEqual(t, receipt["change"], "none")
	gbVerbs(t, r.cli, "vaults")
	gbEqual(t, gbItem(r, "S-1", "T-1")["state"], 2)
	gbEqual(t, gbItem(r, "S-1", "L-1")["state"], 1)
}

func TestAnUnprovedRestoreIsUncertainAfterExactlyOneAttempt(t *testing.T) {
	faults := map[string]contract.ProcessOutcome{
		"exit 1": gbExit(1, "", "error", true), "timeout": gbEnded(contract.Timeout, nil, true), "limit": gbEnded(contract.Limit, nil, true),
		"exit 0, empty": gbExit(0, "", "", true), "exit 0, not json": gbExit(0, "not json", "", true), "exit 0, a word": gbExit(0, "restored\n", "", true),
	}
	for name, fault := range faults {
		t.Run(name, func(t *testing.T) {
			r := gbTrashRig(t)
			r.cli.Faults["trash-restore"] = fault
			receipt := gbRestore(r, "T-1", nil)
			wantTriple(t, receipt, core.UncertainWrite)
			gbEqual(t, receipt["change"], "unknown")
			gbEqual(t, gbCount(r.cli, "trash-restore"), 1) // never retried
		})
	}
}

func TestExitZeroProvesARestoreOnlyTogetherWithTheProducersOwnMatchingResultObject(t *testing.T) {
	good := map[string]any{"action": "restored", "count": 1, "dry_run": false, "ids": []any{"S-1/T-1"}, "kind": "item"}
	with := func(over map[string]any) map[string]any {
		doc := map[string]any{}
		for k, v := range good {
			doc[k] = v
		}
		for k, v := range over {
			if v == nil {
				delete(doc, k)
			} else {
				doc[k] = v
			}
		}
		return doc
	}
	wrong := map[string]map[string]any{
		"another action": with(map[string]any{"action": "trashed"}), "created": with(map[string]any{"action": "created"}), "count 2": with(map[string]any{"count": 2}),
		"count 0": with(map[string]any{"count": 0}), "dry run": with(map[string]any{"dry_run": true}), "another item": with(map[string]any{"ids": []any{"S-1/T-2"}}),
		"another share": with(map[string]any{"ids": []any{"S-2/T-1"}}), "two ids": with(map[string]any{"ids": []any{"S-1/T-1", "S-1/T-2"}}),
		"no ids": with(map[string]any{"ids": []any{}}), "no action": with(map[string]any{"action": nil}), "no dry_run": with(map[string]any{"dry_run": nil}),
		"unknown key": with(map[string]any{"surprise": 1}), "dry_run not bool": with(map[string]any{"dry_run": 0}),
	}
	for name, doc := range wrong {
		t.Run(name, func(t *testing.T) {
			r := gbTrashRig(t)
			r.cli.Faults["trash-restore"] = gbRaw(gbLine(doc))
			receipt := gbRestore(r, "T-1", nil)
			wantTriple(t, receipt, core.UncertainWrite)
			gbEqual(t, receipt["change"], "unknown")
			gbEqual(t, gbCount(r.cli, "trash-restore"), 1)
		})
	}
	r := gbTrashRig(t)
	t.Run("no final line feed", func(t *testing.T) {
		raw := gbLine(good)
		r.cli.Faults["trash-restore"] = gbRaw(raw[:len(raw)-1])
		wantTriple(t, gbRestore(r, "T-1", nil), core.UncertainWrite)
	})
	r.cli.Faults["trash-restore"] = gbRaw(gbLine(good))
	wantTriple(t, gbRestore(r, "T-1", nil), core.OK) // the matching object proves it
	r.cli.Faults["trash-restore"] = gbRaw(gbLine(with(map[string]any{"skipped": 1})))
	wantTriple(t, gbRestore(r, "T-1", nil), core.OK) // the producer's own skipped count is an allowed key
}

func TestARequestMayNameAVaultAndAnItemAndNothingElse_Restore(t *testing.T) {
	r := gbTrashRig(t)
	for _, extra := range []map[string]any{{"fields": map[string]any{"login.password": "x"}}, {"title": "x"}, {"all": true}, {"state": "trashed"}, {"permanent": true}} {
		t.Run(gbJSON(extra), func(t *testing.T) {
			receipt := gbRestore(r, "T-1", extra)
			wantTriple(t, receipt, core.InvalidRequest)
			gbEqual(t, receipt["change"], "none")
		})
	}
	for _, item := range []any{"", "bad\nid", strings.Repeat("x", 513), 5, nil} {
		receipt := r.core.Call("trash.restore", map[string]any{"vault": "work", "item_id": item})
		wantTriple(t, receipt, core.InvalidRequest)
		gbEqual(t, receipt["change"], "none")
	}
	gbNoCalls(t, r.cli)
	wantTriple(t, gbRestore(r, "T-1", map[string]any{"reason": "undo"}), core.OK)
}

func TestTheOfficialBackendDoesNotOfferIt_Restore(t *testing.T) {
	r := gbTrashRig(t)
	port := &gbRaiser{value: "unreached"}
	c := gbCore(r, func(o *core.Options) { o.Port, o.Contracts = port, []*contract.Contract{gbContract("trash.restore")} })
	receipt := c.Call("trash.restore", map[string]any{"vault": "work", "item_id": "T-1"})
	wantTriple(t, receipt, core.Disabled)
	gbEqual(t, receipt["change"], "none")
	gbEqual(t, len(port.reqs), 0)
}

func TestTheLogRecordNamesNoItemTitleOrValue_Restore(t *testing.T) {
	r := gbTrashRig(t)
	receipt := gbRestore(r, "T-1", nil)
	gbEqual(t, receipt["operation"], "trash.restore")
	gbNotIn(t, "the receipt", gbJSON(receipt), "T-1", "Old portal", sentinelPassword)
}
