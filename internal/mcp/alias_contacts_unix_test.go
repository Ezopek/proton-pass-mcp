//go:build linux || darwin

package mcp

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// The tool-level tests of tests/test_alias_contacts.py: create_alias_contact, list_alias_contacts and set_alias_mailbox over the real
// server, core and community adapter, with the fake CLI. The argv shapes, the parsers and the adapter roles are tested in the
// community package.

const (
	contactsUnverified = "unverified@example.invalid"
	contactsReverse    = "rev1" + fakecli.ReverseSuffix
)

var (
	contactsWrite = map[string]any{"action": "created", "count": 1, "dry_run": false, "ids": []any{"1"}, "kind": "contact", "name": aliasContact}
	contactsRow   = map[string]any{"id": 1, "email": aliasContact, "reverse_alias": contactsReverse, "blocked": false, "forwarded": 0,
		"replied": 0, "blocked_in": 0, "created": 1}
	contactsUpdated = map[string]any{"action": "updated", "count": 1, "dry_run": false, "ids": []any{aliasPair}, "kind": "item"}
	contactsA1      = fakecli.Ref{"S-1", "A-1"}
)

// contactsReply is the Python reply(): a process that exited 0 with this JSON.
func contactsReply(obj any) contract.ProcessOutcome {
	data, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		panic(err)
	}
	code := 0
	return contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &code, Stdout: append(data, '\n'), Contained: true, StdinWritten: true}
}

func contactsFailed() contract.ProcessOutcome { return cliFail(1, "error") }

func contactsTimeout() contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: contract.Timeout, Contained: true, StdinWritten: true}
}

// newContactRig is the Python ContactCase: A-1 is an active alias forwarding to the one mailbox; A-3 is in the trash.
func newContactRig(t *testing.T) *toolsRig {
	t.Helper()
	r := newAliasRig(t)
	r.seedAliases([3]string{"A-1", "one" + fakecli.AliasSuffix, "enabled"})
	r.cli.AddItem(fakecli.SeedAlias("S-1", "A-3", "gone"+fakecli.AliasSuffix, "enabled", []string{aliasMailbox}, map[string]any{"state": 2}))
	return r
}

func (r *toolsRig) contact(item string, email any, more map[string]any) (msg, bool) {
	r.t.Helper()
	return r.aliasTool("create_alias_contact", with(map[string]any{"vault": "work", "item_id": item, "email": email}, more))
}

func (r *toolsRig) contactList(item string) (msg, bool) {
	r.t.Helper()
	return r.aliasTool("list_alias_contacts", map[string]any{"vault": "work", "item_id": item})
}

func (r *toolsRig) move(mailbox any, item string, more map[string]any) (msg, bool) {
	r.t.Helper()
	return r.aliasTool("set_alias_mailbox", with(map[string]any{"vault": "work", "item_id": item, "mailbox": mailbox}, more))
}

func (r *toolsRig) contactsSetMailboxes(boxes ...string) {
	list := []any{}
	for _, b := range boxes {
		list = append(list, b)
	}
	r.cli.Items[contactsA1]["alias_mailboxes"] = list
}

func (r *toolsRig) contactsMailboxes() any { return r.cli.Items[contactsA1]["alias_mailboxes"] }

func (r *toolsRig) wantSteps(want ...string) {
	r.t.Helper()
	wantEq(r.t, r.aliasSteps(), want, "steps")
}

func (r *toolsRig) wantWrites(n int) {
	r.t.Helper()
	if got := len(r.cli.Writes()); got != n {
		r.t.Errorf("%d writes, want %d", got, n)
	}
}

func contactsKeys(rc msg) []string {
	keys := []string{}
	for k := range rc {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func contactsSorted(words ...string) []string {
	sort.Strings(words)
	return words
}

func (r *toolsRig) wantTriple(rc msg, outcome, code string) {
	r.t.Helper()
	if rc["outcome"] != outcome || rc["code"] != code {
		r.t.Errorf("receipt %v, want %s/%s", rc, outcome, code)
	}
}

// ---- CreateContact ---------------------------------------------------------------------------------------------

func TestAContactIsMadeAndItsReverseAddressComesFromTheListingAfterTheWrite(t *testing.T) {
	r := newContactRig(t)
	rc, isErr := r.contact("A-1", aliasContact, nil)
	if rc["outcome"] != "ok" || rc["code"] != "none" || rc["change"] != "made" || isErr {
		t.Fatalf("%v %v", rc, isErr)
	}
	wantEq(t, contactsKeys(rc), contactsSorted("schema", "operation", "outcome", "code", "next_action", "observed_at", "change", "item_id", "vault",
		"email", "reverse_address"), "keys")
	wantEq(t, []any{rc["item_id"], rc["vault"], rc["email"], rc["reverse_address"]}, []any{"A-1", "work", aliasContact, contactsReverse}, "fields")
	r.wantSteps("get", "aliases-contacts-create", "aliases-contacts-list")
	want, _ := community.BuildContactCreateArgv(toolExe, "S-1", "A-1", aliasContact)
	wantEq(t, r.callOf("aliases-contacts-create").Argv, want, "create argv")
	want, _ = community.BuildContactsArgv(toolExe, "S-1", "A-1")
	wantEq(t, r.callOf("aliases-contacts-list").Argv, want, "list argv")
	r.wantWrites(1)
}

func TestTheReverseAddressIsTakenFromTheRowTheCreateNamedNotFromAnotherContactOfTheSameAlias(t *testing.T) {
	r := newContactRig(t)
	r.cli.Contacts[contactsA1] = []map[string]any{with(contactsRow, map[string]any{"id": 9, "email": "old@example.invalid",
		"reverse_alias": "old" + fakecli.ReverseSuffix})}
	rc, _ := r.contact("A-1", aliasContact, nil)
	wantEq(t, []any{rc["outcome"], rc["reverse_address"]}, []any{"ok", "rev2" + fakecli.ReverseSuffix}, "receipt")
}

func TestSomethingThatIsNotAnActiveAliasIsRefusedBeforeTheWrite(t *testing.T) {
	r := newContactRig(t)
	for _, item := range []string{"L-1", "N-1", "A-3"} {
		r.sub(item, func() {
			r.cli.Calls = nil
			rc, isErr := r.contact(item, aliasContact, nil)
			wantEq(t, []any{rc["outcome"], rc["code"], rc["next_action"], rc["change"], isErr},
				[]any{"unavailable", "field_missing", "correct_request", "none", true}, "receipt")
			if _, has := rc["reverse_address"]; has {
				t.Error("a reverse address")
			}
			r.wantSteps("get")
			r.wantWrites(0)
		})
	}
	rc, _ := r.contact("A-9", aliasContact, nil)
	wantEq(t, []any{rc["code"], rc["change"], len(r.cli.Writes())}, []any{"upstream_unavailable", "none", 0}, "A-9")
}

func TestAListingThatDoesNotShowTheContactLeavesTheWriteUnprovedAndNothingIsWrittenAgain(t *testing.T) {
	r := newContactRig(t)
	r.cli.ContactsHidden = true
	rc, isErr := r.contact("A-1", aliasContact, nil)
	wantEq(t, []any{rc["outcome"], rc["code"], rc["next_action"], rc["change"], isErr},
		[]any{"uncertain_write", "commit_unknown", "contact_operator", "unknown", true}, "receipt")
	wantEq(t, []any{rc["item_id"], rc["vault"]}, []any{"A-1", "work"}, "named")
	for _, k := range []string{"email", "reverse_address"} {
		if _, has := rc[k]; has {
			t.Errorf("%s in an uncertain receipt", k)
		}
	}
	r.wantSteps("get", "aliases-contacts-create", "aliases-contacts-list")
	r.wantWrites(1)
}

func TestAListingThatShowsTwoRowsForTheContactAnotherAddressOrNothingUsableIsNotAMatch(t *testing.T) {
	r := newContactRig(t)
	listings := []struct {
		name string
		doc  map[string]any
	}{
		{"two rows", map[string]any{"contacts": []any{contactsRow, contactsRow}, "count": 2}},
		{"another address", map[string]any{"contacts": []any{with(contactsRow, map[string]any{"email": aliasOther})}, "count": 1}},
		{"another id", map[string]any{"contacts": []any{with(contactsRow, map[string]any{"id": 2})}, "count": 1}},
		{"partial", map[string]any{"contacts": []any{contactsRow}, "count": 1, "has_more": true}},
		{"odd row", map[string]any{"contacts": []any{with(contactsRow, map[string]any{"blocked": "no"})}, "count": 1}},
		{"skipped", map[string]any{"contacts": []any{contactsRow}, "count": 1, "skipped": 1}},
	}
	for _, l := range listings {
		r.sub(l.name, func() {
			r.cli.Calls = nil
			r.cli.Faults["aliases-contacts-list"] = contactsReply(l.doc)
			rc, _ := r.contact("A-1", aliasContact, nil)
			wantEq(t, []any{rc["outcome"], rc["code"], rc["change"]}, []any{"uncertain_write", "commit_unknown", "unknown"}, "receipt")
			r.wantSteps("get", "aliases-contacts-create", "aliases-contacts-list")
			r.wantWrites(1)
		})
	}
	for _, fault := range []contract.ProcessOutcome{contactsFailed(), contactsTimeout()} {
		r.cli.Faults["aliases-contacts-list"] = fault
		if rc, _ := r.contact("A-1", aliasContact, nil); rc["outcome"] != "uncertain_write" {
			t.Errorf("%v", rc)
		}
	}
}

func TestTheCaseOfTheAddressDoesNotMatterToTheMatchAndTheReceiptHasTheBackendsSpelling(t *testing.T) {
	r := newContactRig(t)
	upper := strings.ToUpper(aliasContact)
	r.cli.Faults["aliases-contacts-list"] = contactsReply(map[string]any{"contacts": []any{with(contactsRow, map[string]any{"email": upper})}, "count": 1})
	rc, _ := r.contact("A-1", aliasContact, nil)
	wantEq(t, []any{rc["outcome"], rc["email"]}, []any{"ok", upper}, "receipt")
}

func TestACreateResultThatDoesNotFitIsAnUncertainWriteAndTheListingIsNotAsked(t *testing.T) {
	r := newContactRig(t)
	for i, change := range []map[string]any{{"action": "updated"}, {"count": 0}, {"dry_run": true}, {"kind": "alias"}, {"ids": []any{"1", "2"}},
		{"ids": []any{"S-1/1"}}, {"name": aliasOther}, {"extra": 1}} {
		r.sub(string(rune('a'+i)), func() {
			r.cli.Calls = nil
			r.cli.Faults["aliases-contacts-create"] = contactsReply(with(contactsWrite, change))
			rc, _ := r.contact("A-1", aliasContact, nil)
			wantEq(t, []any{rc["outcome"], rc["code"], rc["change"]}, []any{"uncertain_write", "commit_unknown", "unknown"}, "receipt")
			r.wantSteps("get", "aliases-contacts-create")
		})
	}
}

func TestAPlanWithoutContactsIsAnUncertainWriteLikeAnyFailedWrite(t *testing.T) {
	r := newContactRig(t)
	r.cli.ContactsPaid = false
	rc, isErr := r.contact("A-1", aliasContact, nil)
	wantEq(t, []any{rc["outcome"], rc["code"], rc["change"], isErr}, []any{"uncertain_write", "commit_unknown", "unknown", true}, "receipt")
	r.wantSteps("get", "aliases-contacts-create")
	if len(r.cli.Contacts) != 0 {
		t.Errorf("contacts %v", r.cli.Contacts)
	}
}

func TestTheAddressAndTheOtherArgumentsAreCheckedBeforeTheBackendIsAsked(t *testing.T) {
	r := newContactRig(t)
	for _, email := range []any{"", "-friend@example.invalid", "a friend@example.invalid", "friend@example.invalid\n", "friend", "@example.invalid",
		"friend@", 5, nil, strings.Repeat("a", 4097)} {
		if rc, _ := r.contact("A-1", email, nil); rc["code"] != "invalid_request" {
			t.Errorf("email %v: %v", email, rc)
		}
	}
	base := map[string]any{"vault": "work", "item_id": "A-1", "email": aliasContact}
	for _, more := range []map[string]any{{"title": "t"}, {"name": "x"}, {"fields": map[string]any{}}, {"item_id": ""}, {"item_id": "a\nb"}, {"item_id": 5}} {
		if rc, _ := r.aliasTool("create_alias_contact", with(base, more)); rc["code"] != "invalid_request" {
			t.Errorf("%v: %v", more, rc)
		}
	}
	if rc, _ := r.aliasTool("create_alias_contact", map[string]any{"vault": "work", "item_id": "A-1"}); rc["code"] != "invalid_request" {
		t.Errorf("no email: %v", rc)
	}
	if rc, _ := r.aliasTool("create_alias_contact", map[string]any{"vault": "work", "email": aliasContact}); rc["code"] != "invalid_request" {
		t.Errorf("no item: %v", rc)
	}
	if rc, _ := r.contact("A-1", aliasContact, map[string]any{"reason": ""}); rc["code"] != "invalid_reason" {
		t.Errorf("empty reason: %v", rc)
	}
	if rc, _ := r.contact("A-1", aliasContact, map[string]any{"reason": 5}); rc["code"] != "invalid_request" {
		t.Errorf("numeric reason: %v", rc)
	}
	if rc, _ := r.contact("A-1", aliasContact, map[string]any{"reason": strings.Repeat("r", 16*1024)}); rc["code"] != "invalid_request" {
		t.Errorf("a request over its size: %v", rc) // the request is over its size
	}
	r.wantCalls(0, "refused requests")
}

func TestTheShortestAddressWithAnAtInsideAndAOneCharacterItemIDAndAReasonAreFine(t *testing.T) {
	r := newContactRig(t)
	r.cli.AddItem(fakecli.SeedAlias("S-1", "Z", "z"+fakecli.AliasSuffix, "enabled", []string{aliasMailbox}, nil))
	for _, email := range []string{"a@b", "a@bc", "ab@c"} {
		r.sub(email, func() {
			rc, _ := r.contact("Z", email, map[string]any{"reason": "because"})
			wantEq(t, []any{rc["outcome"], rc["email"], rc["item_id"]}, []any{"ok", email, "Z"}, "receipt")
		})
	}
	if rc, _ := r.move(aliasMailbox, "Z", map[string]any{"reason": "because"}); rc["outcome"] != "ok" {
		t.Errorf("move: %v", rc)
	}
	if rc, _ := r.aliasTool("list_alias_contacts", map[string]any{"vault": "work", "item_id": "Z", "reason": "because"}); rc["outcome"] != "ok" {
		t.Errorf("list: %v", rc)
	}
}

func TestCreateContactAConfigurationThatLosesTheFlagBetweenTheReadAndTheWriteStopsTheWrite(t *testing.T) {
	r := newContactRig(t)
	r.cli.OnCall = func(verb string) {
		if verb == "get" {
			r.configure(with(aliasFlags(), map[string]any{"create": false}), nil)
		}
	}
	rc, _ := r.contact("A-1", aliasContact, nil)
	wantEq(t, []any{rc["code"], rc["change"], len(r.cli.Writes())}, []any{"scope_denied", "none", 0}, "receipt")
}

// ---- ListContacts ----------------------------------------------------------------------------------------------

func TestEachContactHasItsAddressItsReverseAddressAndTheBlockedStateAndNothingElse(t *testing.T) {
	r := newContactRig(t)
	r.cli.Contacts[contactsA1] = []map[string]any{with(contactsRow, map[string]any{"name": "A private name"}),
		with(contactsRow, map[string]any{"id": 2, "email": aliasOther, "reverse_alias": "rev2" + fakecli.ReverseSuffix, "blocked": true})}
	rc, isErr := r.contactList("A-1")
	wantEq(t, []any{rc["outcome"], rc["code"], isErr}, []any{"ok", "none", false}, "receipt")
	wantEq(t, contactsKeys(rc), contactsSorted("schema", "operation", "outcome", "code", "next_action", "observed_at", "vault", "item_id", "contacts"), "keys")
	wantEq(t, []any{rc["vault"], rc["item_id"]}, []any{"work", "A-1"}, "named")
	wantEq(t, rc["contacts"], []any{
		map[string]any{"email": aliasContact, "reverse_address": contactsReverse, "blocked": false},
		map[string]any{"email": aliasOther, "reverse_address": "rev2" + fakecli.ReverseSuffix, "blocked": true}}, "contacts")
	if shown, _ := json.Marshal(rc); strings.Contains(string(shown), "A private name") {
		t.Error("a private name")
	}
	r.wantSteps("get", "aliases-contacts-list")
	r.wantWrites(0)
}

func TestARowThatDoesNotSayBlockedHasNoBlockedKeyAndAnAliasWithoutContactsHasAnEmptyList(t *testing.T) {
	r := newContactRig(t)
	r.cli.Contacts[contactsA1] = []map[string]any{{"id": 1, "email": aliasContact, "reverse_alias": contactsReverse}}
	rc, _ := r.contactList("A-1")
	wantEq(t, rc["contacts"], []any{map[string]any{"email": aliasContact, "reverse_address": contactsReverse}}, "contacts")
	r.cli.Contacts = map[fakecli.Ref][]map[string]any{}
	rc, _ = r.contactList("A-1")
	wantEq(t, []any{rc["outcome"], rc["contacts"]}, []any{"ok", []any{}}, "empty")
}

func TestListContactsSomethingThatIsNotAnActiveAliasIsRefusedBeforeTheListing(t *testing.T) {
	r := newContactRig(t)
	for _, item := range []string{"L-1", "A-3", "A-9"} {
		r.sub(item, func() {
			r.cli.Calls = nil
			rc, _ := r.contactList(item)
			if rc["outcome"] == "ok" {
				t.Errorf("ok: %v", rc)
			}
			if _, has := rc["contacts"]; has {
				t.Error("contacts in a refusal")
			}
			r.wantSteps("get")
		})
	}
}

func TestAListingThatIsPartialOrOddIsASchemaMismatchAndGivesNoContact(t *testing.T) {
	r := newContactRig(t)
	for i, extra := range []map[string]any{{"has_more": true}, {"limited": true}, {"skipped": 2}, {"total": 7}, {"unknown": 1}} {
		r.sub(string(rune('a'+i)), func() {
			r.cli.Contacts[contactsA1] = []map[string]any{contactsRow}
			r.cli.ContactsExtra = extra
			rc, _ := r.contactList("A-1")
			r.wantTriple(rc, "unavailable", "schema_mismatch")
			if _, has := rc["contacts"]; has {
				t.Error("contacts in a refusal")
			}
		})
	}
	r.cli.ContactsExtra = nil
	r.cli.Faults["aliases-contacts-list"] = contactsFailed()
	if rc, _ := r.contactList("A-1"); rc["code"] != "upstream_unavailable" {
		t.Errorf("%v", rc)
	}
}

func TestListContactsTheOtherArgumentsAreRefused(t *testing.T) {
	r := newContactRig(t)
	for _, more := range []map[string]any{{"email": aliasContact}, {"item_id": ""}, {"limit": 1}} {
		if rc, _ := r.aliasTool("list_alias_contacts", with(map[string]any{"vault": "work", "item_id": "A-1"}, more)); rc["code"] != "invalid_request" {
			t.Errorf("%v: %v", more, rc)
		}
	}
	if rc, _ := r.aliasTool("list_alias_contacts", map[string]any{"vault": "work"}); rc["code"] != "invalid_request" {
		t.Errorf("no item: %v", rc)
	}
}

// ---- SetMailbox ------------------------------------------------------------------------------------------------

func newSetMailboxRig(t *testing.T) *toolsRig {
	t.Helper()
	r := newContactRig(t)
	r.cli.AddMailbox(aliasOther, false, true)
	r.cli.AddMailbox(contactsUnverified, false, false)
	return r
}

func TestTheAliasIsPointedAtTheOneMailboxAndTheResultIsReadBack(t *testing.T) {
	r := newSetMailboxRig(t)
	rc, isErr := r.move(aliasOther, "A-1", nil)
	wantEq(t, []any{rc["outcome"], rc["code"], rc["change"], isErr}, []any{"ok", "none", "made", false}, "receipt")
	wantEq(t, contactsKeys(rc), contactsSorted("schema", "operation", "outcome", "code", "next_action", "observed_at", "change", "item_id", "vault", "mailbox"), "keys")
	wantEq(t, []any{rc["item_id"], rc["vault"], rc["mailbox"]}, []any{"A-1", "work", aliasOther}, "named")
	wantEq(t, r.contactsMailboxes(), []any{aliasOther}, "mailboxes of the alias")
	r.wantSteps("get", "mailboxes", "update", "get")
	want, _ := community.BuildMailboxSetArgv(toolExe, "S-1", "A-1", aliasOther)
	wantEq(t, r.callOf("update").Argv, want, "update argv")
	r.wantWrites(1)
}

func TestAnAliasThatForwardsToTwoMailboxesEndsWithExactlyOne(t *testing.T) {
	r := newSetMailboxRig(t)
	r.contactsSetMailboxes(aliasMailbox, aliasOther)
	rc, _ := r.move(aliasMailbox, "A-1", nil)
	wantEq(t, []any{rc["outcome"], rc["change"], r.contactsMailboxes()}, []any{"ok", "made", []any{aliasMailbox}}, "receipt")
}

func TestAnAliasThatAlreadyForwardsToExactlyThatMailboxIsLeftAlone(t *testing.T) {
	r := newSetMailboxRig(t)
	rc, isErr := r.move(aliasMailbox, "A-1", nil)
	wantEq(t, []any{rc["outcome"], rc["code"], rc["change"], rc["mailbox"], isErr}, []any{"ok", "none", "none", aliasMailbox, false}, "receipt")
	wantEq(t, []any{rc["item_id"], rc["vault"]}, []any{"A-1", "work"}, "named")
	r.wantSteps("get", "mailboxes")
	r.wantWrites(0)
}

func TestAMailboxThatIsUnknownUnverifiedOrOnlyPartOfAnotherIsRefusedBeforeTheWrite(t *testing.T) {
	r := newSetMailboxRig(t)
	r.cli.AddMailbox("not-"+aliasMailbox, false, true)
	r.contactsSetMailboxes(aliasOther)
	for _, c := range [][2]string{{"nobody@example.invalid", "invalid_request"}, {contactsUnverified, "invalid_request"},
		{"example.invalid", "invalid_request"}, {strings.ToUpper(aliasMailbox), "invalid_request"}, {aliasMailbox, "mailbox_not_unique"}} {
		r.sub(c[0], func() {
			r.cli.Calls = nil
			rc, isErr := r.move(c[0], "A-1", nil)
			wantEq(t, []any{rc["outcome"], rc["code"], rc["change"], isErr}, []any{"denied", c[1], "none", true}, "receipt")
			if _, has := rc["mailbox"]; has {
				t.Error("a mailbox in a refusal")
			}
			r.wantSteps("get", "mailboxes")
			r.wantWrites(0)
		})
	}
	wantEq(t, r.contactsMailboxes(), []any{aliasOther}, "mailboxes of the alias")
}

func TestSetMailboxSomethingThatIsNotAnActiveAliasIsRefusedBeforeTheAccountIsAsked(t *testing.T) {
	r := newSetMailboxRig(t)
	for _, item := range []string{"L-1", "N-1", "A-3"} {
		r.sub(item, func() {
			r.cli.Calls = nil
			rc, _ := r.move(aliasOther, item, nil)
			wantEq(t, []any{rc["code"], rc["change"], r.aliasSteps(), len(r.cli.Writes())}, []any{"field_missing", "none", []string{"get"}, 0}, "receipt")
		})
	}
}

func TestAResultThatDoesNotShowTheMailboxIsAnUncertainWriteAndNothingIsWrittenAgain(t *testing.T) {
	r := newSetMailboxRig(t)
	r.cli.Faults["update"] = contactsReply(contactsUpdated) // an answer that fits, but the alias was not changed
	rc, isErr := r.move(aliasOther, "A-1", nil)
	wantEq(t, []any{rc["outcome"], rc["code"], rc["change"], isErr}, []any{"uncertain_write", "commit_unknown", "unknown", true}, "receipt")
	wantEq(t, []any{rc["item_id"], rc["vault"]}, []any{"A-1", "work"}, "named")
	if _, has := rc["mailbox"]; has {
		t.Error("a mailbox in an uncertain receipt")
	}
	r.wantSteps("get", "mailboxes", "update", "get")
	r.wantWrites(1)
}

func TestAResultThatShowsAnotherOrTwoMailboxesIsNotTheOneAskedFor(t *testing.T) {
	r := newSetMailboxRig(t)
	for i, shown := range [][]string{{aliasMailbox}, {aliasOther, aliasMailbox}, {}} {
		r.sub(string(rune('a'+i)), func() {
			r.contactsSetMailboxes(aliasMailbox)
			r.cli.OnCall = func(verb string) {
				if verb == "update" {
					r.contactsSetMailboxes(shown...)
				}
			}
			r.cli.Faults["update"] = contactsReply(contactsUpdated)
			if rc, _ := r.move(aliasOther, "A-1", nil); rc["outcome"] != "uncertain_write" {
				t.Errorf("%v", rc)
			}
		})
	}
}

func TestAWriteOrAReadBackThatFailsIsAnUncertainWrite(t *testing.T) {
	r := newSetMailboxRig(t)
	faults := []contract.ProcessOutcome{contactsFailed(), contactsTimeout(), contactsReply(map[string]any{"ok": true}),
		contactsReply(with(contactsUpdated, map[string]any{"count": 2})), contactsReply(with(contactsUpdated, map[string]any{"ids": []any{"S-1/A-2"}})),
		contactsReply(with(contactsUpdated, map[string]any{"action": "created"}))}
	for i, fault := range faults {
		r.sub(string(rune('a'+i)), func() {
			r.cli.Faults["update"] = fault
			rc, _ := r.move(aliasOther, "A-1", nil)
			wantEq(t, []any{rc["outcome"], rc["change"], r.contactsMailboxes()}, []any{"uncertain_write", "unknown", []any{aliasMailbox}}, "receipt")
		})
	}
	r.cli.Calls = nil
	r.cli.OnCall = func(verb string) { // the control read fails
		if verb == "update" {
			r.cli.Faults["get"] = contactsFailed()
		}
	}
	rc, _ := r.move(aliasOther, "A-1", nil)
	wantEq(t, []any{rc["outcome"], rc["change"], r.aliasSteps()}, []any{"uncertain_write", "unknown", []string{"get", "mailboxes", "update", "get"}}, "receipt")
}

func TestSetMailboxTheArgumentsAreCheckedBeforeTheBackendIsAsked(t *testing.T) {
	r := newSetMailboxRig(t)
	base := map[string]any{"vault": "work", "item_id": "A-1", "mailbox": aliasOther}
	for _, more := range []map[string]any{{"mailbox": ""}, {"mailbox": 5}, {"mailbox": "a\nb"}, {"title": "t"}, {"prefix": "p"}} {
		if rc, _ := r.aliasTool("set_alias_mailbox", with(base, more)); rc["code"] != "invalid_request" {
			t.Errorf("%v: %v", more, rc)
		}
	}
	if rc, _ := r.aliasTool("set_alias_mailbox", map[string]any{"vault": "work", "item_id": "A-1"}); rc["code"] != "invalid_request" {
		t.Errorf("no mailbox: %v", rc)
	}
	if rc, _ := r.move(aliasOther, "A-1", map[string]any{"reason": ""}); rc["code"] != "invalid_reason" {
		t.Errorf("empty reason: %v", rc)
	}
	r.wantCalls(0, "refused requests")
}

// ---- Permissions -----------------------------------------------------------------------------------------------

// create for a new contact, update for the change of the mailbox, titles for the listing: the vault's existing flags.
var contactsToolArguments = map[string]map[string]any{
	"create_alias_contact": {"item_id": "A-1", "email": aliasContact}, "list_alias_contacts": {"item_id": "A-1"},
	"set_alias_mailbox": {"item_id": "A-1", "mailbox": aliasOther}}

func TestContactsEachFlagEnablesItsOwnToolAndNothingElse(t *testing.T) {
	r := newContactRig(t)
	r.cli.AddMailbox(aliasOther, false, true)
	needs := map[string]string{"create": "create_alias_contact", "update": "set_alias_mailbox", "titles": "list_alias_contacts"}
	for flag, enabled := range needs {
		r.configure(map[string]any{"read": []any{}, flag: true}, nil)
		for name, arguments := range contactsToolArguments {
			r.sub(flag+"/"+name, func() {
				r.cli.Calls = nil
				r.contactsSetMailboxes(aliasMailbox)
				rc, _ := r.aliasTool(name, with(arguments, map[string]any{"vault": "work"}))
				if name == enabled {
					if rc["outcome"] != "ok" {
						t.Errorf("%v", rc)
					}
					return
				}
				change := "none"
				if c, has := rc["change"]; has {
					change = c.(string)
				}
				wantEq(t, []any{rc["outcome"], rc["code"], change, len(r.cli.Calls)}, []any{"denied", "scope_denied", "none", 0}, "receipt")
			})
		}
	}
}

func TestNoFlagOrAnotherVaultMeansEveryToolIsRefusedBeforeTheBackend(t *testing.T) {
	r := newContactRig(t)
	r.cli.AddMailbox(aliasOther, false, true)
	r.configure(map[string]any{"read": []any{}, "search": false}, nil)
	for name, arguments := range contactsToolArguments {
		for _, vault := range []string{"work", "home", "nowhere"} {
			if vault == "home" && name == "list_alias_contacts" {
				continue // `home` has the titles flag, which is what the listing needs
			}
			r.sub(name+"/"+vault, func() {
				rc, isErr := r.aliasTool(name, with(arguments, map[string]any{"vault": vault}))
				wantEq(t, []any{rc["outcome"], rc["code"], isErr}, []any{"denied", "scope_denied", true}, "receipt")
			})
		}
	}
	r.wantCalls(0, "refused requests")
}

func TestTheStatusShowsEachNewOperationUnderItsOwnFlag(t *testing.T) {
	r := newContactRig(t)
	for _, c := range []struct{ flag, name string }{{"create", "alias.contact_create"}, {"update", "alias.set_mailbox"}, {"titles", "alias.contact_list"}} {
		r.configure(map[string]any{"read": []any{}, c.flag: true}, nil)
		rc, _ := r.tool("status", map[string]any{})
		ops := rc["scope"].(msg)["work"].(msg)["operations"].(msg)
		got := []string{}
		for op, v := range ops {
			if op == "alias.contact_create" || op == "alias.contact_list" || op == "alias.set_mailbox" {
				got = append(got, op)
				if v.(msg)["enabled"] != true {
					t.Errorf("%s not enabled under %s", op, c.flag)
				}
			}
		}
		wantEq(t, got, []string{c.name}, "operations of "+c.flag)
	}
}

// ---- TheAuditLog -----------------------------------------------------------------------------------------------

func TestTheAuditLinesNameTheToolTheVaultAndTheItemAndNoAddressOrTitle(t *testing.T) {
	r := newContactRig(t)
	r.cli.AddMailbox(aliasOther, false, true)
	r.contact("A-1", aliasContact, nil)
	r.contactList("A-1")
	r.move(aliasOther, "A-1", nil)
	r.contact("L-1", aliasContact, nil)
	lines := r.auditLines()
	got := [][]any{}
	for _, l := range lines {
		got = append(got, []any{l["tool"], l["vault"], l["item_id"], l["outcome"], l["code"]})
		keys := []string{}
		for k := range l {
			keys = append(keys, k)
		}
		wantEq(t, contactsSorted(keys...), contactsSorted("tool", "vault", "item_id", "outcome", "code", "time"), "audit keys")
	}
	wantEq(t, got, [][]any{{"create_alias_contact", "work", "A-1", "ok", "none"}, {"list_alias_contacts", "work", "A-1", "ok", "none"},
		{"set_alias_mailbox", "work", "A-1", "ok", "none"}, {"create_alias_contact", "work", "L-1", "unavailable", "field_missing"}}, "audit lines")
	// the cleanup of newAliasRig also checks the whole file for the contact, the reverse address, the mailboxes, the alias address, the title and any "@"
}

// ---- Uncontained -----------------------------------------------------------------------------------------------

// contactsUncontained is a runner that never says a process was contained, as the real runner does.
type contactsUncontained struct{ inner contract.ProcessRunner }

func (u contactsUncontained) Run(spec contract.ProcessSpec) contract.ProcessOutcome {
	out := u.inner.Run(spec)
	out.Contained = false
	return out
}

// The real runner never says a process was contained: the new steps are fully validated, so they still count.
func TestAllThreeToolsWorkWithARunnerThatReportsNoContainment(t *testing.T) {
	r := newContactRig(t)
	r.cli.AddMailbox(aliasOther, false, true)
	r.serveWith(community.New(contactsUncontained{r.cli}))
	if rc, _ := r.contact("A-1", aliasContact, nil); rc["outcome"] != "ok" {
		t.Errorf("create: %v", rc)
	}
	if rc, _ := r.contactList("A-1"); rc["outcome"] != "ok" {
		t.Errorf("list: %v", rc)
	}
	if rc, _ := r.move(aliasOther, "A-1", nil); rc["outcome"] != "ok" {
		t.Errorf("move: %v", rc)
	}
}
