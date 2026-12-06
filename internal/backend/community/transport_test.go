package community_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

const (
	user        = "API-TOKEN-AS-USERNAME-SENTINEL-77aa"
	mail        = "api-key-as-email-sentinel-91cd@example.invalid"
	trickyUser  = "  lead\ttrail \n"
	trickyEmail = "é日@example.invalid \n"
)

func (g *rig) noValueInArgv() {
	g.t.Helper()
	g.checkNoSecretInArgv(user, mail, pw, trickyUser, trickyEmail)
}

func TestCreateSendsUsernameEmailAndPasswordOnlyAsFrames(t *testing.T) {
	g := newRig(t)
	res := g.create("login", "Synthetic title", map[string]string{"login.username": user, "login.email": mail, "login.password": pw})
	if !isOK(res) {
		t.Fatalf("%+v", res)
	}
	w, frames := writeOnce(t, g)
	if len(frames) != 3 || frames["username"] != user || frames["email"] != mail || frames["password"] != pw {
		t.Fatalf("%q", frames)
	}
	want := []string{exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=Synthetic title", "--secret-frames=-", "--output=json"}
	eqStrings(t, w.Argv, want)
	item := g.cli.Items[fakecli.Ref{"S-1", *res.ItemID}]
	if item["username"] != user || item["email"] != mail || item["password"] != pw {
		t.Fatalf("%v", item)
	}
	noLeak(t, res, user, mail)
	g.noValueInArgv()
}

func TestValuesAreStoredExactlyWithTheirWhitespaceAndUnicode(t *testing.T) {
	g := newRig(t)
	res := g.create("login", "Synthetic title", map[string]string{"login.username": trickyUser, "login.email": trickyEmail})
	if !isOK(res) {
		t.Fatalf("%+v", res)
	}
	_, frames := writeOnce(t, g)
	if len(frames) != 2 || frames["username"] != trickyUser || frames["email"] != trickyEmail {
		t.Fatalf("%q", frames)
	}
	item := g.cli.Items[fakecli.Ref{"S-1", *res.ItemID}]
	if item["username"] != trickyUser || item["email"] != trickyEmail {
		t.Fatalf("%v", item) // nothing trimmed, nothing re-encoded
	}
}

func TestOnlyAUsernameOrOnlyAnEmailIsAFramesCreateToo(t *testing.T) {
	for _, f := range []map[string]string{{"login.username": user}, {"login.email": mail}} {
		g := newRig(t)
		if res := g.create("login", "Synthetic title", f); !isOK(res) {
			t.Fatalf("%+v", res)
		}
		w, frames := writeOnce(t, g)
		if !contains(w.Argv, "--secret-frames=-") || len(frames) != 1 {
			t.Fatalf("%q %q", w.Argv, frames)
		}
	}
}

func TestACreateWithoutAnySecretValueStillSendsNoStdinAndNoFramesFlag(t *testing.T) {
	g := newRig(t)
	if res := g.create("login", "Synthetic title", map[string]string{}); !isOK(res) {
		t.Fatalf("%+v", res)
	}
	w, _ := writeOnce(t, g)
	if len(w.Stdin) != 0 || contains(w.Argv, "--secret-frames=-") {
		t.Fatalf("%q", w.Argv)
	}
}

func TestAnExplicitlyEmptyUsernameOrEmailIsTheSameAsAnAbsentOne(t *testing.T) {
	g := newRig(t)
	res := g.create("login", "Synthetic title", map[string]string{"login.username": "", "login.email": "", "login.password": pw})
	if !isOK(res) {
		t.Fatalf("%+v", res)
	}
	_, frames := writeOnce(t, g)
	if len(frames) != 1 || frames["password"] != pw {
		t.Fatalf("%q", frames)
	}
	item := g.cli.Items[fakecli.Ref{"S-1", *res.ItemID}]
	if _, ok := item["username"]; ok {
		t.Fatal("a username was stored")
	}
	if _, ok := item["email"]; ok {
		t.Fatal("an email was stored")
	}
}

func TestANoteCreateCannotCarryALoginIdentity(t *testing.T) {
	g := newRig(t)
	res := g.create("note", "n", map[string]string{"login.username": user})
	if !isNotStarted(res) || len(g.cli.Calls) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestUpdateChangesExactlyTheNamedLoginFieldsAndKeepsEveryOther(t *testing.T) {
	names := map[string]string{"login.username": "username", "login.email": "email", "login.password": "password"}
	for _, fields := range []map[string]string{{"login.username": user}, {"login.email": mail}, {"login.username": user, "login.email": mail},
		{"login.username": trickyUser, "login.email": trickyEmail, "login.password": pw}} {
		g := newRig(t)
		ref := fakecli.Ref{"S-1", "L-1"}
		before := snapshot(g.cli.Items[ref])
		res := g.update("login", "L-1", fields)
		if !isOK(res) {
			t.Fatalf("%v: %+v", fields, res)
		}
		eqStrings(t, g.verbs(), []string{"vaults", "get", "update"})
		w, frames := writeOnce(t, g)
		if len(frames) != len(fields) {
			t.Fatalf("%q", frames)
		}
		for sel, v := range fields {
			if frames[names[sel]] != v {
				t.Fatalf("%s differs", sel)
			}
		}
		eqStrings(t, w.Argv, []string{exe, "pass", "items", "update", "--secret-frames=-", "--output=json", "--", "S-1/L-1"})
		after := snapshot(g.cli.Items[ref])
		if after["revision"].(float64) != before["revision"].(float64)+1 {
			t.Fatal("the revision did not move by one")
		}
		delete(after, "revision")
		delete(before, "revision")
		for sel, v := range fields {
			if after[names[sel]] != v {
				t.Fatalf("%s not written", sel)
			}
			delete(after, names[sel])
			delete(before, names[sel])
		}
		if len(after) != len(before) {
			t.Fatal("another field changed")
		}
		for k := range before {
			if fmt.Sprint(after[k]) != fmt.Sprint(before[k]) {
				t.Fatalf("%s changed", k)
			}
		}
	}
}

func TestUpdateOfTheIdentityIsRefusedForANoteBeforeAnyWrite(t *testing.T) {
	g := newRig(t)
	res := g.update("login", "N-1", map[string]string{"login.username": user})
	if !isNotStarted(res) || len(g.cli.Writes()) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestAnUnprovedIdentityUpdateIsUncertainAfterOneAttemptAndLeaksNothing(t *testing.T) {
	g := newRig(t)
	g.cli.Faults["update"] = exit(1, "", "nope "+user, false)
	res := g.update("login", "L-1", map[string]string{"login.username": user})
	if !isUncertain(res) {
		t.Fatalf("%+v", res)
	}
	eqStrings(t, g.verbs(), []string{"vaults", "get", "update"})
	noLeak(t, res, user)
}

func TestAProducerThatDoesNotKnowTheNewFramesFailsClosedWithoutPuttingTheValueInArgv(t *testing.T) {
	g := newRig(t)
	g.cli.FramesCarryIdentity = false // a CLI before the extension
	res := g.create("login", "Synthetic title", map[string]string{"login.username": user})
	if !isUncertain(res) {
		t.Fatalf("%+v", res)
	}
	if len(g.cli.Writes()) != 1 { // one attempt, never retried and never re-sent another way
		t.Fatalf("%d writes", len(g.cli.Writes()))
	}
	if len(g.cli.Items) != 3 {
		t.Fatal("an item was created")
	}
	g.noValueInArgv()
}

func TestTheAdapterCanNoLongerExpressAUsernameOrEmailFlag(t *testing.T) {
	for _, argv := range [][]string{
		{exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--username=u", "--output=json"},
		{exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--email=e@example.invalid", "--output=json"},
		{exe, "pass", "items", "update", "--secret-frames=-", "--username=u", "--output=json", "--", "S-1/L-1"},
	} {
		if community.ArgvAllowed(argv, exe) {
			t.Fatalf("%q", argv)
		}
	}
	if argv, err := community.BuildCreateArgv(exe, "login", "S-1", "T", true); err != nil || !community.ArgvAllowed(argv, exe) {
		t.Fatal("the frames shape is refused")
	}
}

// -- the process-level scenarios of process_tests/test_community.py, through the fake -------------------------------

func TestOneTrashGoesThroughWithExactArgvAndNoStdin(t *testing.T) {
	g := newRig(t)
	res := g.do("trash", selector("trash.item"), item("L-1"))
	if !isOK(res) {
		t.Fatalf("%+v", res)
	}
	eqStrings(t, g.verbs(), []string{"vaults", "get", "trash"})
	w := g.cli.Writes()[0]
	eqStrings(t, w.Argv[len(w.Argv)-4:], []string{"trash", "--output=json", "--", "S-1/L-1"})
	if len(w.Stdin) != 0 || g.cli.Items[fakecli.Ref{"S-1", "L-1"}]["state"] != 2 || len(g.cli.PermanentDeletes) != 0 {
		t.Fatal("the trash is not one recoverable move")
	}
	for _, c := range g.cli.Calls {
		for _, a := range c.Argv {
			if a == "delete" || a == "--yes" || a == "--all" {
				t.Fatalf("%q", c.Argv)
			}
		}
	}
	if res := g.do("trash", selector("trash.item"), item("L-1")); !isNotStarted(res) { // an item in the trash is not trashed again
		t.Fatalf("%+v", res)
	}
}

func TestOneTrashListingAndOneRestoreGoThroughWithExactArgvAndNoStdin(t *testing.T) {
	g := newRig(t)
	for i := range 2 {
		doc := fakecli.SeedLogin("S-1", []string{"T-0", "T-1"}[i], map[string]any{"state": 2, "revision": 2, "name": "Gone"})
		g.cli.AddItem(doc)
	}
	listed := g.do("trash_list", selector("trash.list"))
	if !isOK(listed) || !listed.ListingComplete || len(listed.Records) != 2 || listed.Records[0].ID != "T-0" || listed.Records[0].State != "trashed" {
		t.Fatalf("%+v", listed)
	}
	restored := g.do("restore", selector("trash.restore"), item("T-0"))
	if !isOK(restored) {
		t.Fatalf("%+v", restored)
	}
	eqStrings(t, g.verbs(), []string{"vaults", "trash-list", "vaults", "get", "trash-restore"})
	list, restore := g.cli.Calls[1], g.cli.Calls[4]
	eqStrings(t, list.Argv[len(list.Argv)-5:], []string{"pass", "trash", "list", "--vault=S-1", "--output=json"})
	eqStrings(t, restore.Argv[len(restore.Argv)-6:], []string{"pass", "trash", "restore", "--output=json", "--", "S-1/T-0"})
	if len(list.Stdin)+len(restore.Stdin) != 0 || g.cli.Items[fakecli.Ref{"S-1", "T-0"}]["state"] != 1 {
		t.Fatal("stdin was sent or the item is not back")
	}
	if res := g.do("restore", selector("trash.restore"), item("L-1")); !isNotStarted(res) { // an active item is not restored
		t.Fatalf("%+v", res)
	}
}

func TestATrashListingWithAnActiveRowIsMalformed(t *testing.T) {
	g := newRig(t)
	g.cli.Faults["trash-list"] = exit(0, `{"items":[{"share_id":"S-1","item_id":"A","revision":1,"state":1,"type":"login"}],"count":1}`+"\n", "", true)
	if res := g.do("trash_list", selector("trash.list")); res.Completion != contract.Malformed {
		t.Fatalf("%+v", res)
	}
}

func TestARestoreWithoutTheProducersResultObjectIsUncertainAndNeverRetried(t *testing.T) {
	for name, out := range map[string]contract.ProcessOutcome{"exit 1": exit(1, "", "", false), "exit 0, no object": exit(0, "", "", false),
		"another action": result(map[string]any{"action": "trashed", "ids": []any{"S-1/T-0"}, "type": nil, "name": nil, "kind": nil})} {
		t.Run(name, func(t *testing.T) {
			g := newRig(t)
			g.cli.AddItem(fakecli.SeedLogin("S-1", "T-0", map[string]any{"state": 2}))
			g.cli.Faults["trash-restore"] = out
			res := g.do("restore", selector("trash.restore"), item("T-0"))
			if !isUncertain(res) {
				t.Fatalf("%+v", res)
			}
			eqStrings(t, g.verbs(), []string{"vaults", "get", "trash-restore"})
		})
	}
}

func TestAChildThatNeverReadsALargeStdinMakesAnExitZeroUpdateUncertain(t *testing.T) {
	g := newRig(t)
	zero := 0
	body := strings.Repeat("n", 65_536)
	g.cli.Faults["update"] = contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &zero,
		Stdout: []byte(`{"action":"updated","count":1,"dry_run":false,"ids":["S-1/N-1"]}` + "\n"), StdinWritten: false}
	res := g.update("note", "N-1", map[string]string{"note.body": body})
	if !isUncertain(res) {
		t.Fatalf("%+v", res)
	}
	eqStrings(t, g.verbs(), []string{"vaults", "get", "update"}) // attempted once, never retried
	if w := g.cli.Writes()[0]; len(w.Stdin) <= 65_536 {
		t.Fatal("the frames were not sent whole")
	}
}

func TestAFailingWriteIsUncertainAndRevealsNothing(t *testing.T) {
	g := newRig(t)
	g.cli.Faults["create"] = exit(1, "", "", false)
	res := g.create("login", "T", map[string]string{"login.password": pw})
	if !isUncertain(res) {
		t.Fatalf("%+v", res)
	}
	noLeak(t, res, pw)
	eqStrings(t, g.verbs(), []string{"vaults", "create"})
}

func TestAWrongTypeUpdateTargetIsRefusedBeforeTheWriteProcessIsStarted(t *testing.T) {
	g := newRig(t)
	res := g.update("login", "N-1", map[string]string{"login.password": pw})
	if !isNotStarted(res) {
		t.Fatalf("%+v", res)
	}
	eqStrings(t, g.verbs(), []string{"vaults", "get"})
}

// -- the roles the later stages use, so that the adapter is tested whole ----------------------------------------------

func TestTheTotpCodeAndTheFillRolesReadOnlyWhatTheyNeed(t *testing.T) {
	g := newRig(t)
	code := g.do("totp_code", selector("login.totp"), item("L-1"))
	if v, ok := code.Value.(community.TOTP); !isOK(code) || !ok || v.Code != "246810" || v.ExpiresIn != 20 {
		t.Fatalf("%+v", code)
	}
	got := g.do("fill_get", selector("fill"), item("L-1"))
	fi, ok := got.Value.(community.FillItem)
	if !isOK(got) || !ok || fi.Password != "old-password" || fi.Username != "user@example.invalid" || fi.Revision != 3 || !fi.HasTOTP ||
		len(fi.URLs) != 2 || fi.State != "active" {
		t.Fatalf("%+v", got)
	}
	if res := g.do("fill_get", selector("fill"), item("N-1")); res.Completion != contract.Unresolved {
		t.Fatalf("%+v", res)
	}
	if res := g.do("fill_totp", selector("login.password"), item("L-1")); res.Termination != contract.SpawnFailed {
		t.Fatalf("a fill step under another selector ran: %+v", res)
	}
	g.cli.Faults["totp"] = exit(0, `{"code":"12ab","expires_in_seconds":5}`+"\n", "", true)
	if res := g.do("totp_code", selector("login.totp"), item("L-1")); res.Completion != contract.Malformed {
		t.Fatalf("%+v", res)
	}
	g.cli.Faults["totp"] = exit(0, `{"code":"123456","expires_in_seconds":86401}`+"\n", "", true)
	if res := g.do("totp_code", selector("login.totp"), item("L-1")); res.Completion != contract.Malformed {
		t.Fatalf("%+v", res)
	}
}

func TestTheAliasStepsRunOnlyUnderTheirOwnOperation(t *testing.T) {
	g := newRig(t)
	g.cli.AddMailbox("me@example.invalid", true, true)
	boxes := g.do("mailboxes", selector("alias.create"))
	mb, ok := boxes.Value.([]community.Mailbox)
	if !isOK(boxes) || !ok || len(mb) != 1 || !mb[0].Default || mb[0].Email != "me@example.invalid" {
		t.Fatalf("%+v", boxes)
	}
	if res := g.do("mailboxes", selector("alias.disable")); res.Termination != contract.SpawnFailed {
		t.Fatalf("%+v", res)
	}
	created := g.do("alias_create", selector("alias.create"), title("An alias"), fields(map[string]string{"prefix": "abc", "mailbox": "me@example.invalid"}))
	ac, ok := created.Value.(community.AliasCreated)
	if !isOK(created) || !ok || created.ItemID == nil || ac.Address != "abc.word123@alias.example.invalid" {
		t.Fatalf("%+v", created)
	}
	id := *created.ItemID
	got := g.do("alias_get", selector("alias.disable"), item(id))
	ai, ok := got.Value.(community.AliasItem)
	if !isOK(got) || !ok || ai.Type != "alias" || ai.AliasStatus == nil || *ai.AliasStatus != "enabled" || !ai.HasMailboxes || len(ai.AliasMailboxes) != 1 {
		t.Fatalf("%+v", got)
	}
	if res := g.do("alias_disable", selector("alias.disable"), item(id)); !isOK(res) {
		t.Fatalf("%+v", res)
	}
	if g.cli.Items[fakecli.Ref{"S-1", id}]["alias_status"] != "disabled" {
		t.Fatal("not disabled")
	}
	if res := g.do("alias_enable", selector("alias.disable"), item(id)); res.Termination != contract.SpawnFailed {
		t.Fatalf("an enable ran under the disable operation: %+v", res)
	}
	made := g.do("contact_create", selector("alias.contact_create"), item(id), fields(map[string]string{"email": "who@example.invalid"}))
	if cc, ok := made.Value.(community.ContactCreated); !isOK(made) || !ok || cc.ContactID != "1" {
		t.Fatalf("%+v", made)
	}
	list := g.do("contacts", selector("alias.contact_list"), item(id))
	cs, ok := list.Value.([]community.Contact)
	if !isOK(list) || !ok || len(cs) != 1 || cs[0].Email != "who@example.invalid" || cs[0].Blocked == nil || *cs[0].Blocked {
		t.Fatalf("%+v", list)
	}
	set := g.do("mailbox_set", selector("alias.set_mailbox"), item(id), fields(map[string]string{"mailbox": "me@example.invalid"}))
	if !isOK(set) {
		t.Fatalf("%+v", set)
	}
	g.cli.ContactsPaid = false
	if res := g.do("contact_create", selector("alias.contact_create"), item(id), fields(map[string]string{"email": "two@example.invalid"})); !isUncertain(res) {
		t.Fatalf("%+v", res)
	}
	g.cli.Faults["aliases-create"] = result(map[string]any{"alias": "abc", "ids": []any{"S-1/Q-1"}, "kind": "alias"}) // an address that is only the prefix
	if res := g.do("alias_create", selector("alias.create"), title("T"), fields(map[string]string{"prefix": "abc", "mailbox": "me@example.invalid"})); !isUncertain(res) {
		t.Fatalf("%+v", res)
	}
}

func TestAPartialMailboxOrContactListIsMalformed(t *testing.T) {
	g := newRig(t)
	g.cli.AddMailbox("me@example.invalid", true, true)
	g.cli.MailboxExtra = map[string]any{"has_more": true}
	if res := g.do("mailboxes", selector("alias.mailboxes")); res.Completion != contract.Malformed {
		t.Fatalf("%+v", res)
	}
	g.cli.MailboxExtra = map[string]any{"total": 7}
	if res := g.do("mailboxes", selector("alias.mailboxes")); res.Completion != contract.Malformed {
		t.Fatalf("%+v", res)
	}
}
