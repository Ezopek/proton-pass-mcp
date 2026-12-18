//go:build linux || darwin

package mcp

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// Translation of tests/test_alias.py, the tool-level classes Listing, Toggle, Listings, Permissions, Everything and Boundaries:
// the real server, the real core and the real community adapter over the fake CLI.

func aliasToolsKeys(m msg) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func aliasToolsSorted(items ...string) []string { sort.Strings(items); return items }

func aliasToolsText(v any) string { b, _ := json.Marshal(v); return string(b) }

// aliasToolsReply is the Python reply(): a process that exited 0 with this object as its output.
func aliasToolsReply(obj any) contract.ProcessOutcome {
	data, _ := json.MarshalIndent(obj, "", "  ")
	zero := 0
	return contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &zero, Stdout: append(data, '\n'), Contained: true, StdinWritten: true}
}

func aliasToolsTimeout() contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: contract.Timeout, Contained: true, StdinWritten: true}
}

func aliasToolsAddress(prefix string) string { return prefix + fakecli.AliasSuffix }

func aliasToolsWant(t *testing.T, got, want any, what string) {
	t.Helper()
	wantEq(t, got, want, what)
}

// ---- Listing ----

func TestTheFiveToolsHaveTheArgumentsOfTheirCoreParsers(t *testing.T) {
	r := newAliasRig(t)
	_, tools := r.toolList()
	expected := []struct {
		name       string
		properties []string
		required   []string
	}{
		{"create_alias", []string{"mailbox", "prefix", "reason", "title", "vault"}, []string{"vault", "title"}},
		{"list_aliases", []string{"reason", "vault"}, []string{"vault"}},
		{"list_mailboxes", []string{"reason", "vault"}, []string{"vault"}},
		{"disable_alias", []string{"item_id", "reason", "vault"}, []string{"vault", "item_id"}},
		{"enable_alias", []string{"item_id", "reason", "vault"}, []string{"vault", "item_id"}},
	}
	for _, e := range expected {
		schema := tools[e.name]["inputSchema"].(msg)
		aliasToolsWant(t, aliasToolsKeys(schema["properties"].(msg)), e.properties, e.name+" properties")
		aliasToolsWant(t, schema["required"], e.required, e.name+" required")
		aliasToolsWant(t, schema["additionalProperties"], false, e.name+" additionalProperties")
	}
	aliasToolsWant(t, tools["create_alias"]["inputSchema"].(msg)["properties"].(msg)["prefix"].(msg)["pattern"], "^[a-z0-9._-]{1,40}$", "prefix pattern")
	hint := func(n string) any { return tools[n]["annotations"].(msg)["readOnlyHint"] }
	for _, n := range []string{"list_aliases", "list_mailboxes"} {
		aliasToolsWant(t, hint(n), true, n+" readOnlyHint")
	}
	for _, n := range []string{"create_alias", "disable_alias", "enable_alias"} {
		aliasToolsWant(t, hint(n), false, n+" readOnlyHint")
	}
}

func TestDisableAliasAndTrashItemSayThatTheTrashDoesNotStopTheMail(t *testing.T) {
	_, tools := newAliasRig(t).toolList()
	for _, n := range []string{"disable_alias", "trash_item"} {
		d := tools[n]["description"].(string)
		for _, s := range []string{"in the trash keeps forwarding mail", "Only disabling it stops the mail"} {
			if !strings.Contains(d, s) {
				t.Errorf("%s: %q missing", n, s)
			}
		}
	}
	d := tools["trash_item"]["description"].(string)
	for _, s := range []string{"disable_alias", "The trash is recoverable"} { // what trash_item does is as it was
		if !strings.Contains(d, s) {
			t.Errorf("trash_item: %q missing", s)
		}
	}
}

func TestTheCreateDescriptionSaysWhatAModelNeedsToKnow(t *testing.T) {
	_, tools := newAliasRig(t).toolList()
	d := tools["create_alias"]["description"].(string)
	for _, s := range []string{"random", "10 characters", "1 to 40", "mailbox_not_unique", "list_aliases before you try again", "create permission"} {
		if !strings.Contains(d, s) {
			t.Errorf("create_alias: %q missing", s)
		}
	}
}

func TestThereIsNoNewKeyInTheConfiguration(t *testing.T) {
	r := newAliasRig(t)
	// the keys of a vault entry are the ones of before (an `aliases` key is none of them): the whole file is refused
	flags := aliasFlags()
	flags["aliases"] = true
	r.configure(flags, nil)
	aliasToolsWant(t, r.codeErr("status", map[string]any{})[0], "capability_disabled", "status code")
}

// ---- Toggle ----

func newToggleRig(t *testing.T) *toolsRig {
	r := newAliasRig(t)
	r.seedAliases([3]string{"A-1", aliasToolsAddress("one"), "enabled"}, [3]string{"A-2", aliasToolsAddress("two"), "disabled"})
	return r
}

func (r *toolsRig) aliasToolsToggle(tool, item string, more map[string]any) (msg, bool) {
	r.t.Helper()
	return r.aliasTool(tool, with(map[string]any{"vault": "work", "item_id": item}, more))
}

func (r *toolsRig) aliasToolsStatus(item string) any {
	return r.cli.Items[fakecli.Ref{"S-1", item}]["alias_status"]
}

func TestADisableAndAnEnableChangeTheOneAliasAndSaySo(t *testing.T) {
	r := newToggleRig(t)
	rc, isErr := r.aliasToolsToggle("disable_alias", "A-1", nil)
	aliasToolsWant(t, []any{rc["outcome"], rc["code"], rc["change"], isErr}, []any{"ok", "none", "made", false}, "disable")
	aliasToolsWant(t, aliasToolsKeys(rc), aliasToolsSorted("schema", "operation", "outcome", "code", "next_action", "observed_at", "change", "item_id", "vault", "enabled"), "keys")
	aliasToolsWant(t, []any{rc["operation"], rc["item_id"], rc["vault"], rc["enabled"]}, []any{"alias.disable", "A-1", "work", false}, "receipt")
	aliasToolsWant(t, []any{r.aliasToolsStatus("A-1"), r.aliasToolsStatus("A-2")}, []any{"disabled", "disabled"}, "statuses")
	aliasToolsWant(t, r.aliasSteps(), []string{"get", "aliases-disable"}, "steps")
	aliasToolsWant(t, r.callOf("aliases-disable").Argv, []string{toolExe, "pass", "aliases", "disable", "--output=json", "--", aliasPair}, "disable argv")
	rc, _ = r.aliasToolsToggle("enable_alias", "A-2", nil)
	aliasToolsWant(t, []any{rc["outcome"], rc["change"], rc["enabled"], rc["operation"]}, []any{"ok", "made", true, "alias.enable"}, "enable")
	aliasToolsWant(t, []any{r.aliasToolsStatus("A-1"), r.aliasToolsStatus("A-2")}, []any{"disabled", "enabled"}, "statuses")
	aliasToolsWant(t, r.callOf("aliases-enable").Argv, []string{toolExe, "pass", "aliases", "enable", "--output=json", "--", "S-1/A-2"}, "enable argv")
}

func TestAnAliasThatIsAlreadySoIsLeftAloneAndTheCallIsOkWithNoChange(t *testing.T) {
	for _, c := range []struct {
		tool, item string
		enabled    bool
	}{{"disable_alias", "A-2", false}, {"enable_alias", "A-1", true}} {
		r := newToggleRig(t)
		r.cli.Calls = nil
		rc, isErr := r.aliasToolsToggle(c.tool, c.item, nil)
		aliasToolsWant(t, []any{rc["outcome"], rc["code"], rc["change"], rc["enabled"], rc["item_id"], isErr},
			[]any{"ok", "none", "none", c.enabled, c.item, false}, c.tool)
		aliasToolsWant(t, r.aliasSteps(), []string{"get"}, c.tool+" steps")
		aliasToolsWant(t, len(r.cli.Writes()), 0, c.tool+" writes")
	}
}

func TestSomethingThatIsNotAnAliasOrIsInTheTrashIsRefusedBeforeTheWrite(t *testing.T) {
	r := newToggleRig(t)
	r.cli.AddItem(fakecli.SeedAlias("S-1", "A-3", aliasToolsAddress("three"), "enabled", []string{aliasMailbox}, map[string]any{"state": 2}))
	for _, tool := range []string{"disable_alias", "enable_alias"} {
		for _, item := range []string{"L-1", "N-1", "A-3"} {
			r.cli.Calls = nil
			rc, isErr := r.aliasToolsToggle(tool, item, nil)
			aliasToolsWant(t, []any{rc["outcome"], rc["code"], rc["next_action"], rc["change"], isErr},
				[]any{"unavailable", "field_missing", "correct_request", "none", true}, tool+" "+item)
			if _, has := rc["enabled"]; has {
				t.Errorf("%s %s: enabled in %v", tool, item, rc)
			}
			aliasToolsWant(t, r.aliasSteps(), []string{"get"}, tool+" "+item+" steps")
			aliasToolsWant(t, len(r.cli.Writes()), 0, tool+" "+item+" writes")
		}
	}
	aliasToolsWant(t, r.cli.Items[fakecli.Ref{"S-1", "A-3"}]["alias_status"], "enabled", "the trashed alias")
}

func TestAStatusThatIsNeitherEnabledNorDisabledIsASchemaMismatch(t *testing.T) {
	r := newToggleRig(t)
	for _, status := range []any{"paused", "", nil} {
		r.cli.Items[fakecli.Ref{"S-1", "A-1"}]["alias_status"] = status
		rc, _ := r.aliasToolsToggle("disable_alias", "A-1", nil)
		aliasToolsWant(t, []any{rc["code"], rc["change"], len(r.cli.Writes())}, []any{"schema_mismatch", "none", 0}, fmt.Sprintf("status %v", status))
	}
	delete(r.cli.Items[fakecli.Ref{"S-1", "A-1"}], "alias_status")
	rc, _ := r.aliasToolsToggle("enable_alias", "A-1", nil)
	aliasToolsWant(t, rc["code"], "schema_mismatch", "a missing status")
}

func TestAnItemThatCannotBeReadIsRefusedBeforeTheWrite(t *testing.T) {
	r := newToggleRig(t)
	for _, item := range []string{"A-9", "bad id", "", "A/1"} {
		r.cli.Calls = nil
		rc, _ := r.aliasToolsToggle("disable_alias", item, nil)
		aliasToolsWant(t, rc["change"], "none", "change of "+item)
		aliasToolsWant(t, len(r.cli.Writes()), 0, "writes of "+item)
	}
	rc, _ := r.aliasToolsToggle("disable_alias", "A-9", nil)
	aliasToolsWant(t, rc["code"], "upstream_unavailable", "code")
}

func TestAWriteResultThatDoesNotFitIsAnUncertainWriteAndASecondCallIsSafe(t *testing.T) {
	r := newToggleRig(t)
	good := func(over map[string]any) map[string]any {
		return with(map[string]any{"action": "disabled", "count": 1, "dry_run": false, "ids": []any{aliasPair}, "kind": "alias", "name": "n"}, over)
	}
	docs := []map[string]any{good(map[string]any{"action": "enabled"}), good(map[string]any{"count": 0}), good(map[string]any{"dry_run": true}),
		good(map[string]any{"ids": []any{"S-1/A-2"}}), good(map[string]any{"ids": []any{aliasPair, "S-1/A-2"}}), good(map[string]any{"ids": []any{"S-2/A-1"}}),
		{"ok": true}, good(map[string]any{"extra": 1})}
	for i, doc := range docs {
		r.cli.Calls = nil
		r.cli.Faults["aliases-disable"] = aliasToolsReply(doc)
		rc, isErr := r.aliasToolsToggle("disable_alias", "A-1", nil)
		aliasToolsWant(t, []any{rc["outcome"], rc["code"], rc["change"], isErr}, []any{"uncertain_write", "commit_unknown", "unknown", true}, fmt.Sprintf("doc %d", i))
		if _, has := rc["enabled"]; has {
			t.Errorf("doc %d: enabled in %v", i, rc)
		}
		aliasToolsWant(t, r.aliasSteps(), []string{"get", "aliases-disable"}, fmt.Sprintf("doc %d steps", i))
	}
	for _, fault := range []contract.ProcessOutcome{cliFail(1, "error"), aliasToolsTimeout()} {
		r.cli.Faults["aliases-disable"] = fault
		rc, _ := r.aliasToolsToggle("disable_alias", "A-1", nil)
		aliasToolsWant(t, rc["outcome"], "uncertain_write", "a failed write")
	}
	r.cli.Items[fakecli.Ref{"S-1", "A-1"}]["alias_status"] = "disabled" // the write did go through after all
	rc, _ := r.aliasToolsToggle("disable_alias", "A-1", nil)
	aliasToolsWant(t, []any{rc["outcome"], rc["change"]}, []any{"ok", "none"}, "the second call")
}

func TestTheOtherArgumentsAreRefusedBeforeTheBackendIsAsked(t *testing.T) {
	r := newToggleRig(t)
	for _, more := range []map[string]any{{"fields": map[string]any{}}, {"title": "t"}, {"item_id": ""}, {"item_id": 5}, {"item_id": "a\nb"}} {
		rc, _ := r.tool("disable_alias", with(map[string]any{"vault": "work", "item_id": "A-1"}, more))
		aliasToolsWant(t, rc["code"], "invalid_request", aliasToolsText(more))
	}
	rc, _ := r.tool("disable_alias", map[string]any{"vault": "work", "item_id": "A-1", "reason": ""})
	aliasToolsWant(t, rc["code"], "invalid_reason", "an empty reason")
	rc, _ = r.tool("enable_alias", map[string]any{"vault": "work"})
	aliasToolsWant(t, rc["code"], "invalid_request", "no item_id")
	rc, _ = r.tool("enable_alias", map[string]any{"item_id": "A-1"})
	aliasToolsWant(t, rc["code"], "invalid_request", "no vault")
	aliasToolsWant(t, len(r.cli.Calls), 0, "backend calls")
}

func TestAConfigurationThatLosesTheFlagBetweenTheReadAndTheWriteStopsTheWrite(t *testing.T) {
	r := newToggleRig(t)
	r.cli.OnCall = func(verb string) {
		if verb == "get" {
			flags := aliasFlags()
			flags["update"] = false
			r.configure(flags, nil)
		}
	}
	rc, _ := r.aliasToolsToggle("disable_alias", "A-1", nil)
	aliasToolsWant(t, []any{rc["code"], rc["change"], len(r.cli.Writes())}, []any{"scope_denied", "none", 0}, "receipt")
}

func TestTheAuditLineNamesTheItemAndNothingOfTheAlias(t *testing.T) {
	r := newToggleRig(t)
	r.aliasToolsToggle("disable_alias", "A-1", nil)
	r.aliasToolsToggle("enable_alias", "L-1", nil)
	lines := r.auditLines()
	first, second := lines[0], lines[1]
	aliasToolsWant(t, []any{first["tool"], first["vault"], first["item_id"], first["outcome"], first["code"]},
		[]any{"disable_alias", "work", "A-1", "ok", "none"}, "first line")
	aliasToolsWant(t, aliasToolsKeys(first), aliasToolsSorted("tool", "vault", "item_id", "outcome", "code", "time"), "first line keys")
	aliasToolsWant(t, []any{second["tool"], second["item_id"], second["outcome"], second["code"]}, []any{"enable_alias", "L-1", "unavailable", "field_missing"}, "second line")
}

// ---- Listings ----

func newListingsRig(t *testing.T) *toolsRig {
	r := newAliasRig(t)
	r.seedAliases([3]string{"A-2", aliasToolsAddress("two"), "disabled"}, [3]string{"A-1", aliasToolsAddress("one"), "enabled"})
	r.cli.AddItem(fakecli.SeedAlias("S-1", "A-3", aliasToolsAddress("gone"), "enabled", []string{aliasMailbox}, map[string]any{"state": 2}))
	r.cli.AddItem(fakecli.SeedAlias("S-2", "A-4", aliasToolsAddress("home"), "enabled", []string{aliasMailbox}, nil))
	return r
}

func TestTheAliasListingHasIdTitleAddressEnabledAndStateForTheActiveAliasesOfTheVault(t *testing.T) {
	r := newListingsRig(t)
	rc, isErr := r.aliasTool("list_aliases", map[string]any{"vault": "work"})
	aliasToolsWant(t, []any{rc["outcome"], rc["code"], rc["complete"], isErr}, []any{"ok", "none", true, false}, "receipt")
	aliasToolsWant(t, aliasToolsKeys(rc), aliasToolsSorted("schema", "operation", "outcome", "code", "next_action", "observed_at", "vault", "items", "complete"), "keys")
	aliasToolsWant(t, rc["vault"], "work", "vault")
	aliasToolsWant(t, rc["items"], []msg{
		{"id": "A-1", "title": "A-1", "address": aliasToolsAddress("one"), "enabled": true, "state": "active"},
		{"id": "A-2", "title": "A-2", "address": aliasToolsAddress("two"), "enabled": false, "state": "active"}}, "items")
	aliasToolsWant(t, r.aliasSteps(), []string{"list"}, "steps")
	wantArgv, err := community.BuildListArgv(toolExe, "S-1")
	if err != nil {
		t.Fatal(err)
	}
	aliasToolsWant(t, r.callOf("list").Argv, wantArgv, "list argv")
	text := aliasToolsText(rc)
	for _, other := range []string{"L-1", "N-1", "A-3", "A-4", "gone", "home", "password", "S-1"} {
		if strings.Contains(text, other) {
			t.Errorf("%q is in %s", other, text)
		}
	}
}

func TestAPartialListingIsIncompleteNeverComplete(t *testing.T) {
	r := newListingsRig(t)
	for _, extra := range []map[string]any{{"has_more": true}, {"limited": true}, {"skipped": 1}, {"total": 99}} {
		r.cli.ListExtra = extra
		rc, isErr := r.aliasTool("list_aliases", map[string]any{"vault": "work"})
		aliasToolsWant(t, []any{rc["outcome"], rc["code"], rc["complete"], isErr}, []any{"incomplete", "coverage_unknown", false, true}, aliasToolsText(extra))
		aliasToolsWant(t, len(rc["items"].([]any)), 2, "items")
	}
}

func TestTheAnswerIsCutAtTheResultLimitAndSaysSo(t *testing.T) {
	r := newListingsRig(t)
	limit := contract.DefaultLimits().ResultLimit
	for n := 0; n < limit; n++ {
		r.cli.AddItem(fakecli.SeedAlias("S-1", fmt.Sprintf("B-%03d", n), aliasToolsAddress(fmt.Sprintf("b%d", n)), "enabled", []string{aliasMailbox}, nil))
	}
	rc, isErr := r.aliasTool("list_aliases", map[string]any{"vault": "work"})
	aliasToolsWant(t, []any{rc["outcome"], rc["code"], rc["next_action"], rc["complete"], isErr},
		[]any{"incomplete", "resource_limit", "narrow_scope", false, true}, "receipt")
	items := rc["items"].([]any)
	aliasToolsWant(t, len(items), limit, "items")
	aliasToolsWant(t, []any{items[0].(msg)["id"], items[1].(msg)["id"]}, []any{"A-1", "A-2"}, "first ids")
}

func TestARowWithoutAnAddressOrWithAStatusOfAnotherWordIsASchemaMismatch(t *testing.T) {
	r := newListingsRig(t)
	for _, change := range []map[string]any{{"alias": nil}, {"alias": ""}, {"alias": 5}, {"alias_status": "paused"}, {"alias_status": nil}, {"alias_status": 1}} {
		for k, v := range change {
			r.cli.Items[fakecli.Ref{"S-1", "A-1"}][k] = v
		}
		rc, _ := r.aliasTool("list_aliases", map[string]any{"vault": "work"})
		_, has := rc["items"]
		aliasToolsWant(t, []any{rc["outcome"], rc["code"], has}, []any{"unavailable", "schema_mismatch", false}, aliasToolsText(change))
	}
	delete(r.cli.Items[fakecli.Ref{"S-1", "A-1"}], "alias")
	rc, _ := r.aliasTool("list_aliases", map[string]any{"vault": "work"})
	aliasToolsWant(t, rc["code"], "schema_mismatch", "a missing address")
}

func TestARowOfTheTrashInTheAnswerIsNoAnswer(t *testing.T) {
	r := newListingsRig(t)
	row := map[string]any{"id": "S-1/A-8", "share_id": "S-1", "item_id": "A-8", "revision": 1, "state": 2, "type": "alias", "name": "n", "alias": "t" + fakecli.AliasSuffix,
		"alias_status": "enabled"}
	r.cli.Faults["list"] = aliasToolsReply(map[string]any{"items": []any{row}, "count": 1, "total": 1})
	rc, _ := r.aliasTool("list_aliases", map[string]any{"vault": "work"})
	_, has := rc["items"]
	aliasToolsWant(t, []any{rc["code"], has}, []any{"schema_mismatch", false}, "receipt")
}

func TestAFailingListingIsNotAnEmptyList(t *testing.T) {
	r := newListingsRig(t)
	for _, c := range []struct {
		fault   contract.ProcessOutcome
		outcome string
	}{{cliFail(1, "error"), "unavailable"}, {aliasToolsTimeout(), "incomplete"}} {
		r.cli.Faults["list"] = c.fault
		rc, isErr := r.aliasTool("list_aliases", map[string]any{"vault": "work"})
		_, items := rc["items"]
		_, complete := rc["complete"]
		aliasToolsWant(t, []any{rc["outcome"], isErr, items, complete}, []any{c.outcome, true, false, false}, c.outcome)
	}
}

func TestAVaultWithNoAliasHasACompleteEmptyList(t *testing.T) {
	r := newListingsRig(t)
	for key, doc := range r.cli.Items {
		if doc["type"] == "alias" {
			delete(r.cli.Items, key)
		}
	}
	rc, _ := r.aliasTool("list_aliases", map[string]any{"vault": "work"})
	aliasToolsWant(t, []any{rc["outcome"], rc["items"], rc["complete"]}, []any{"ok", []any{}, true}, "receipt")
}

func TestTheMailboxListingHasTheAddressTheDefaultAndTheVerifiedFlagOnly(t *testing.T) {
	r := newListingsRig(t)
	r.cli.AddMailbox(aliasOther, false, false)
	r.cli.Mailboxes[1]["pending"] = "new@example.invalid"
	rc, isErr := r.aliasTool("list_mailboxes", map[string]any{"vault": "work"})
	aliasToolsWant(t, []any{rc["outcome"], rc["code"], isErr}, []any{"ok", "none", false}, "receipt")
	aliasToolsWant(t, aliasToolsKeys(rc), aliasToolsSorted("schema", "operation", "outcome", "code", "next_action", "observed_at", "vault", "mailboxes"), "keys")
	aliasToolsWant(t, rc["mailboxes"], []msg{{"email": aliasMailbox, "default": true, "verified": true}, {"email": aliasOther, "default": false, "verified": false}}, "mailboxes")
	aliasToolsWant(t, []any{rc["operation"], rc["vault"], r.aliasSteps()}, []any{"alias.mailboxes", "work", []string{"mailboxes"}}, "operation")
	for _, gone := range []string{"new@example.invalid", `"id"`, "pending", "aliases"} {
		if strings.Contains(aliasToolsText(rc), gone) {
			t.Errorf("%q is in %v", gone, rc)
		}
	}
}

func TestAPartialMailboxListOrAFailingOneIsNoAnswer(t *testing.T) {
	r := newListingsRig(t)
	r.cli.MailboxExtra = map[string]any{"has_more": true}
	rc, isErr := r.aliasTool("list_mailboxes", map[string]any{"vault": "work"})
	_, has := rc["mailboxes"]
	aliasToolsWant(t, []any{rc["code"], isErr, has}, []any{"schema_mismatch", true, false}, "a partial list")
	r.cli.MailboxExtra = map[string]any{}
	r.cli.Faults["mailboxes"] = cliFail(1, "error")
	rc, _ = r.aliasTool("list_mailboxes", map[string]any{"vault": "work"})
	aliasToolsWant(t, rc["code"], "upstream_unavailable", "a failing list")
}

func TestSearchStillShowsAnAliasByIdTypeAndTitleWithoutItsAddress(t *testing.T) {
	r := newListingsRig(t)
	rc, _ := r.search(map[string]any{"vaults": []any{"home"}, "projection": "id_type_title", "type_filter": "alias"})
	aliasToolsWant(t, rc["matches"], []msg{{"vault": "home", "id": "A-4", "type": "alias", "title": "Synthetic alias"}}, "matches")
	if strings.Contains(aliasToolsText(rc), fakecli.AliasSuffix) {
		t.Errorf("an address in %v", rc)
	}
}

func TestTheListingsTakeAVaultAndAReasonOnly(t *testing.T) {
	r := newListingsRig(t)
	for _, tool := range []string{"list_aliases", "list_mailboxes"} {
		for _, args := range []map[string]any{{}, {"vault": 5}, {"vault": "work", "limit": 5}, {"vault": "work", "item_id": "A-1"}} {
			rc, _ := r.aliasTool(tool, args)
			aliasToolsWant(t, rc["code"], "invalid_request", tool+" "+aliasToolsText(args))
		}
		rc, _ := r.aliasTool(tool, map[string]any{"vault": "work", "reason": ""})
		aliasToolsWant(t, rc["code"], "invalid_reason", tool+" empty reason")
		rc, _ = r.aliasTool(tool, map[string]any{"vault": "work", "reason": "the user asked"})
		aliasToolsWant(t, rc["outcome"], "ok", tool+" with a reason")
	}
}

func TestTheAuditLinesOfTheListingsHaveNoItemAndNoAddress(t *testing.T) {
	r := newListingsRig(t)
	r.aliasTool("list_aliases", map[string]any{"vault": "work"})
	r.aliasTool("list_mailboxes", map[string]any{"vault": "work"})
	lines := r.auditLines()
	got := []any{}
	for _, l := range lines {
		got = append(got, []any{l["tool"], l["vault"], l["item_id"], l["outcome"], l["code"]})
	}
	aliasToolsWant(t, got, []any{[]any{"list_aliases", "work", nil, "ok", "none"}, []any{"list_mailboxes", "work", nil, "ok", "none"}}, "lines")
	for _, l := range lines {
		aliasToolsWant(t, aliasToolsKeys(l), aliasToolsSorted("tool", "vault", "item_id", "outcome", "code", "time"), "line keys")
	}
}

// ---- Permissions ----

var aliasToolsArguments = map[string]map[string]any{"create_alias": {"title": aliasTitle}, "list_aliases": {}, "list_mailboxes": {},
	"disable_alias": {"item_id": "A-1"}, "enable_alias": {"item_id": "A-1"}}

var aliasToolsNeeds = map[string][]string{"create": {"create_alias"}, "update": {"disable_alias", "enable_alias"}, "titles": {"list_aliases", "list_mailboxes"}}

func newPermissionsRig(t *testing.T) *toolsRig {
	r := newAliasRig(t)
	r.seedAliases([3]string{"A-1", aliasToolsAddress("one"), "enabled"})
	return r
}

func TestEachAliasFlagEnablesItsOwnToolsAndNothingElse(t *testing.T) {
	r := newPermissionsRig(t)
	for flag, enabled := range aliasToolsNeeds {
		r.configure(map[string]any{"read": []any{}, flag: true}, nil)
		for name, args := range aliasToolsArguments {
			r.cli.Calls = nil
			rc, _ := r.aliasTool(name, with(args, map[string]any{"vault": "work"}))
			isEnabled := false
			for _, e := range enabled {
				isEnabled = isEnabled || e == name
			}
			if isEnabled {
				if rc["code"] == "scope_denied" || rc["outcome"] != "ok" {
					t.Errorf("flag %s, tool %s: %v", flag, name, rc)
				}
			} else {
				aliasToolsWant(t, []any{rc["outcome"], rc["code"], len(r.cli.Calls)}, []any{"denied", "scope_denied", 0}, "flag "+flag+", tool "+name)
			}
		}
	}
}

func TestNoFlagMeansEveryToolIsRefusedBeforeTheBackendAndTheOtherFlagsDoNotHelp(t *testing.T) {
	r := newPermissionsRig(t)
	for _, flags := range []map[string]any{{}, {"trash": true, "search": true}, {"fill": true, "fill_otp": true}, {"read": []any{"login.password", "note.body"}}} {
		r.configure(with(map[string]any{"read": []any{}, "search": false}, flags), nil)
		for name, args := range aliasToolsArguments {
			rc, isErr := r.aliasTool(name, with(args, map[string]any{"vault": "work"}))
			aliasToolsWant(t, []any{rc["outcome"], rc["code"], rc["next_action"], isErr}, []any{"denied", "scope_denied", "contact_operator", true},
				aliasToolsText(flags)+" "+name)
			if change, has := rc["change"]; has {
				aliasToolsWant(t, change, "none", "change")
			}
		}
	}
	aliasToolsWant(t, len(r.cli.Calls), 0, "backend calls")
}

func TestAnUnknownVaultIsRefusedAndSoIsAVaultThatHasOnlyTheOtherFlags(t *testing.T) {
	r := newPermissionsRig(t)
	for name, args := range aliasToolsArguments {
		rc, _ := r.aliasTool(name, with(args, map[string]any{"vault": "nowhere"}))
		aliasToolsWant(t, rc["code"], "scope_denied", name)
	}
	for _, name := range []string{"create_alias", "disable_alias", "enable_alias"} { // `home` has the titles flag only
		rc, _ := r.aliasTool(name, with(aliasToolsArguments[name], map[string]any{"vault": "home"}))
		aliasToolsWant(t, rc["code"], "scope_denied", name+" in home")
	}
	aliasToolsWant(t, len(r.cli.Calls)+len(r.cli.Writes()), 0, "backend calls")
}

func TestTheAliasPermissionsAreReadFromTheFileOnEveryCall(t *testing.T) {
	r := newPermissionsRig(t)
	rc, _ := r.aliasTool("list_mailboxes", map[string]any{"vault": "work"})
	aliasToolsWant(t, rc["outcome"], "ok", "first call")
	r.configure(map[string]any{"read": []any{}, "titles": false}, nil)
	rc, _ = r.aliasTool("list_mailboxes", map[string]any{"vault": "work"})
	aliasToolsWant(t, rc["code"], "scope_denied", "without the flag")
	r.configure(aliasFlags(), nil)
	rc, _ = r.aliasTool("list_mailboxes", map[string]any{"vault": "work"})
	aliasToolsWant(t, rc["outcome"], "ok", "with the flag again")
}

func TestStatusShowsEachAliasOperationUnderItsOwnFlag(t *testing.T) {
	r := newPermissionsRig(t)
	aliasOps := func() (msg, []string) {
		rc, _ := r.tool("status", map[string]any{})
		ops := rc["scope"].(msg)["work"].(msg)["operations"].(msg)
		out := []string{}
		for op := range ops {
			if strings.HasPrefix(op, "alias") {
				out = append(out, op)
			}
		}
		sort.Strings(out)
		return ops, out
	}
	r.configure(map[string]any{"read": []any{}, "create": true}, nil)
	_, got := aliasOps()
	aliasToolsWant(t, got, []string{"alias.contact_create", "alias.create"}, "create flag")
	r.configure(map[string]any{"read": []any{}, "update": true}, nil)
	_, got = aliasOps()
	aliasToolsWant(t, got, []string{"alias.disable", "alias.enable", "alias.set_mailbox"}, "update flag")
	r.configure(map[string]any{"read": []any{}, "titles": true}, nil)
	ops, got := aliasOps()
	aliasToolsWant(t, got, []string{"alias.contact_list", "alias.list", "alias.mailboxes"}, "titles flag")
	for _, op := range got { // the community contract binds them
		aliasToolsWant(t, ops[op].(msg)["enabled"], true, op+" enabled")
	}
}

// ---- Everything ----

func TestTheWholePathAndItsAudit(t *testing.T) {
	r := newAliasRig(t)
	work := map[string]any{"vault": "work"}
	item := map[string]any{"vault": "work", "item_id": "A-1"}
	var steps []msg
	run := func(rc msg, _ bool) { steps = append(steps, rc) }
	run(r.aliasTool("list_mailboxes", work))
	run(r.createAlias(map[string]any{"prefix": aliasPrefix, "reason": "because"}))
	run(r.aliasTool("list_aliases", work))
	run(r.aliasTool("disable_alias", item))
	run(r.aliasTool("list_aliases", work))
	run(r.aliasTool("enable_alias", item))
	run(r.aliasTool("list_aliases", work))
	for i, rc := range steps {
		aliasToolsWant(t, rc["outcome"], "ok", fmt.Sprintf("step %d", i))
	}
	enabled := func(rc msg) any { return rc["items"].([]any)[0].(msg)["enabled"] }
	aliasToolsWant(t, []any{enabled(steps[2]), enabled(steps[4]), enabled(steps[6])}, []any{true, false, true}, "enabled")
	aliasToolsWant(t, steps[2]["items"].([]any)[0].(msg)["address"], steps[1]["address"], "the address")
	got := []any{}
	for _, l := range r.auditLines() {
		got = append(got, []any{l["tool"], l["item_id"]})
	}
	aliasToolsWant(t, got, []any{[]any{"list_mailboxes", nil}, []any{"create_alias", "A-1"}, []any{"list_aliases", nil}, []any{"disable_alias", "A-1"},
		[]any{"list_aliases", nil}, []any{"enable_alias", "A-1"}, []any{"list_aliases", nil}}, "audit")
	aliasToolsWant(t, len(r.cli.PermanentDeletes), 0, "permanent deletes")
}

// ---- Boundaries ----

func TestATitleIsCheckedAgainstTheSizeOfAWriteRequest(t *testing.T) {
	r := newAliasRig(t)
	rc, _ := r.createAlias(map[string]any{"title": "T"}) // one character is a title
	aliasToolsWant(t, rc["outcome"], "ok", "a one character title")
	r.cli.Calls = nil
	rc, _ = r.createAlias(map[string]any{"title": strings.Repeat("t", 20000)}) // more than a read request may be, less than a write request: the backend takes no such name
	aliasToolsWant(t, []any{rc["outcome"], rc["code"], rc["change"], r.aliasSteps()}, []any{"unavailable", "upstream_unavailable", "none", []string{"mailboxes"}}, "a long title")
	r.cli.Calls = nil
	rc, _ = r.createAlias(map[string]any{"title": strings.Repeat("t", 128*1024+1)})
	aliasToolsWant(t, []any{rc["code"], len(r.cli.Calls)}, []any{"invalid_request", 0}, "a title over the write limit")
	rc, _ = r.createAlias(map[string]any{"title": strings.Repeat("t", 100000), "vault": strings.Repeat("v", 100000)}) // each of them fits, together they are more than a write request may be
	aliasToolsWant(t, []any{rc["code"], len(r.cli.Calls)}, []any{"invalid_request", 0}, "a title and a vault")
}

func TestAMailboxOfOneCharacterIsLookedUpAndNotFound(t *testing.T) {
	r := newAliasRig(t)
	rc, _ := r.createAlias(map[string]any{"mailbox": "x"})
	aliasToolsWant(t, []any{rc["code"], rc["change"], r.aliasSteps()}, []any{"invalid_request", "none", []string{"mailboxes"}}, "receipt")
}

func TestExactlyTheResultLimitOfAliasesIsACompleteListing(t *testing.T) {
	r := newAliasRig(t)
	limit := contract.DefaultLimits().ResultLimit
	for n := 0; n < limit; n++ {
		r.cli.AddItem(fakecli.SeedAlias("S-1", fmt.Sprintf("B-%03d", n), aliasToolsAddress(fmt.Sprintf("b%d", n)), "enabled", []string{aliasMailbox}, nil))
	}
	rc, _ := r.aliasTool("list_aliases", map[string]any{"vault": "work"})
	aliasToolsWant(t, []any{rc["outcome"], rc["complete"], len(rc["items"].([]any))}, []any{"ok", true, limit}, "receipt")
}
