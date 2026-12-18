package community_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// The alias tests of the adapter level (tests/test_alias.py and tests/test_alias_contacts.py: ArgvShapes, Parsers, AdapterRoles).

const (
	aliasMailbox  = "me@example.invalid"
	aliasOther    = "other@example.invalid"
	aliasContact  = "friend@example.invalid"
	aliasTitleTxt = "Synthetic shop 7c1d"
	aliasPrefix   = "shop.zxcv-9"
	aliasPair     = "S-1/A-1"
	aliasReverse  = "rev1" + fakecli.ReverseSuffix
)

// txt is a CLI answer as the producer prints it: indented JSON and one line feed.
func txt(obj any) []byte {
	b, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}

// with is the map m with the changes applied; a nil value removes the key.
func with(m map[string]any, changes ...map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	for _, c := range changes {
		for k, v := range c {
			if v == nil {
				delete(out, k)
			} else {
				out[k] = v
			}
		}
	}
	return out
}

func without(m map[string]any, key string) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		if k != key {
			out[k] = v
		}
	}
	return out
}

func allowed(argv []string) bool {
	return community.ArgvAllowed(argv, exe) && community.PROFILE.ArgvAllowed(argv, exe)
}

func built(t *testing.T) func([]string, error) []string {
	return func(argv []string, err error) []string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return argv
	}
}

// ---- ArgvShapes ----------------------------------------------------------------------------------------------------

func TestTheThreeNewShapesAreAcceptedByTheCheckTheBuildersAndTheProfile(t *testing.T) {
	mb := built(t)(community.BuildMailboxesArgv(exe))
	create := built(t)(community.BuildAliasCreateArgv(exe, "S-1", aliasPrefix, aliasMailbox, aliasTitleTxt))
	disable := built(t)(community.BuildAliasToggleArgv(exe, false, "S-1", "A-1"))
	enable := built(t)(community.BuildAliasToggleArgv(exe, true, "S-1", "A-1"))
	for _, argv := range [][]string{mb, built(t)(community.BuildAliasCreateArgv(exe, "S-1", "a", aliasMailbox, "T")), enable, disable} {
		if !allowed(argv) {
			t.Errorf("refused: %q", argv)
		}
	}
	eq := func(got, want []string) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	eq(mb, []string{exe, "pass", "settings", "mailboxes", "list", "--limit=0", "--output=json"})
	eq(create, []string{exe, "pass", "aliases", "create", "--vault=S-1", "--prefix=" + aliasPrefix, "--mailbox=" + aliasMailbox,
		"--name=" + aliasTitleTxt, "--output=json"})
	eq(disable, []string{exe, "pass", "aliases", "disable", "--output=json", "--", aliasPair})
	if enable[3] != "enable" {
		t.Errorf("%q", enable)
	}
}

func TestEveryOtherFormIsRefused(t *testing.T) {
	create := built(t)(community.BuildAliasCreateArgv(exe, "S-1", aliasPrefix, aliasMailbox, aliasTitleTxt))
	repl := func(i int, v string) []string { a := append([]string{}, create...); a[i] = v; return a }
	// split replaces the one option at i by two tokens
	split := func(i int, a, b string) []string {
		out := append([]string{}, create[:i]...)
		out = append(out, a, b)
		return append(out, create[i+1:]...)
	}
	swapped := append([]string{}, create...)
	swapped[4], swapped[5] = create[5], create[4]
	short := create[:len(create)-1]
	mailboxTwice := append(append([]string{}, create[:len(create)-1]...), "--mailbox="+aliasOther, "--output=json")
	bad := map[string][]string{
		"mailboxes no limit":       {exe, "pass", "settings", "mailboxes", "list", "--output=json"},
		"mailboxes limit 5":        {exe, "pass", "settings", "mailboxes", "list", "--limit=5", "--output=json"},
		"mailboxes split limit":    {exe, "pass", "settings", "mailboxes", "list", "--limit", "0", "--output=json"},
		"mailboxes no output":      {exe, "pass", "settings", "mailboxes", "list", "--limit=0"},
		"mailboxes --all":          {exe, "pass", "settings", "mailboxes", "list", "--limit=0", "--output=json", "--all"},
		"mailboxes delete":         {exe, "pass", "settings", "mailboxes", "delete", aliasMailbox},
		"mailboxes create":         {exe, "pass", "settings", "mailboxes", "create", aliasMailbox},
		"mailboxes verify":         {exe, "pass", "settings", "mailboxes", "verify", aliasMailbox},
		"mailboxes bare":           {exe, "pass", "settings", "mailboxes"},
		"domains list":             {exe, "pass", "settings", "domains", "list", "--output=json"},
		"mailboxes extra":          {exe, "pass", "settings", "mailboxes", "list", "--limit=0", "--output=json", "x"},
		"aliases list":             {exe, "pass", "aliases", "list", "--output=json"},
		"contacts list no limit":   {exe, "pass", "aliases", "contacts", "list", "--output=json", "--", aliasPair},
		"aliases delete":           {exe, "pass", "aliases", "delete", "--output=json", "--", aliasPair},
		"aliases bare":             {exe, "pass", "aliases"},
		"disable two refs":         {exe, "pass", "aliases", "disable", "--output=json", "--", aliasPair, "S-1/A-2"},
		"disable bare item":        {exe, "pass", "aliases", "disable", "--output=json", "--", "A-1"},
		"disable no dashes":        {exe, "pass", "aliases", "disable", "--output=json", aliasPair},
		"disable no output":        {exe, "pass", "aliases", "disable", "--", aliasPair},
		"disable --all":            {exe, "pass", "aliases", "disable", "--output=json", "--", "--all"},
		"disable --yes":            {exe, "pass", "aliases", "disable", "--yes", "--output=json", "--", aliasPair},
		"enable slash in item":     {exe, "pass", "aliases", "enable", "--output=json", "--", "S-1/A/1"},
		"enable space in share":    {exe, "pass", "aliases", "enable", "--output=json", "--", "S 1/A-1"},
		"toggle":                   {exe, "pass", "aliases", "toggle", "--output=json", "--", aliasPair},
		"other executable":         append([]string{"/other"}, create[1:]...),
		"suffix":                   append(append([]string{}, create...), "--suffix=.x@y"),
		"note":                     append(append([]string{}, create...), "--note=n"),
		"no output":                short,
		"mailbox twice":            mailboxTwice,
		"vault and prefix swapped": swapped,
		"split vault":              split(4, "--vault", "S-1"),
		"split prefix":             split(5, "--prefix", aliasPrefix),
		"split mailbox":            split(6, "--mailbox", aliasMailbox),
		"split name":               split(7, "--name", aliasTitleTxt),
		"split output":             append(append([]string{}, create[:len(create)-1]...), "--output", "json"),
		"vault with space":         repl(4, "--vault=S 1"),
		"vault empty":              repl(4, "--vault="),
		"vault with slash":         repl(4, "--vault=S-1/x"),
		"prefix empty":             repl(5, "--prefix="),
		"prefix 41":                repl(5, "--prefix="+strings.Repeat("a", 41)),
		"prefix upper":             repl(5, "--prefix=A"),
		"prefix space":             repl(5, "--prefix=a b"),
		"prefix at":                repl(5, "--prefix=a@b"),
		"prefix newline":           repl(5, "--prefix=a\n"),
		"mailbox empty":            repl(6, "--mailbox="),
		"mailbox dash":             repl(6, "--mailbox=-me@example.invalid"),
		"mailbox space":            repl(6, "--mailbox=me @example.invalid"),
		"mailbox newline":          repl(6, "--mailbox=me@example.invalid\n"),
		"mailbox tab":              repl(6, "--mailbox=me@example.invalid\t"),
		"mailbox 321":              repl(6, "--mailbox="+strings.Repeat("a", 321)),
		"name empty":               repl(7, "--name="),
		"name newline":             repl(7, "--name=line\nbreak"),
		"name 4097":                repl(7, "--name="+strings.Repeat("t", 4097)),
	}
	for name, argv := range bad {
		t.Run(name, func(t *testing.T) {
			if community.ArgvAllowed(argv, exe) || community.PROFILE.ArgvAllowed(argv, exe) {
				t.Fatalf("allowed: %q", argv)
			}
		})
	}
}

func TestThePrefixIsAcceptedAtItsBoundsAndTheTitleMayBeLongAndSpaced(t *testing.T) {
	for _, prefix := range []string{"a", "0", strings.Repeat("a", 40), "a.b_c-d", "-", ".", "_x"} {
		if !community.ArgvAllowed(built(t)(community.BuildAliasCreateArgv(exe, "S-1", prefix, aliasMailbox, "T")), exe) {
			t.Errorf("prefix %q refused", prefix)
		}
	}
	if !community.ArgvAllowed(built(t)(community.BuildAliasCreateArgv(exe, "S-1", "a", aliasMailbox, "A title  with spaces "+strings.Repeat("t", 4000))), exe) {
		t.Error("a long title refused")
	}
	if !community.ArgvAllowed(built(t)(community.BuildAliasCreateArgv(exe, "S-1", "a", strings.Repeat("a", 320), "T")), exe) {
		t.Error("a 320-byte mailbox refused")
	}
}

func TestABuilderRefusesWhatTheCheckRefuses(t *testing.T) {
	for _, a := range [][4]string{{"S 1", "a", aliasMailbox, "T"}, {"S-1", "A", aliasMailbox, "T"}, {"S-1", "", aliasMailbox, "T"},
		{"S-1", "a", "-x", "T"}, {"S-1", "a", "a b", "T"}, {"S-1", "a", aliasMailbox, ""}, {"S-1", "a", aliasMailbox, "x\ny"}} {
		if _, err := community.BuildAliasCreateArgv(exe, a[0], a[1], a[2], a[3]); err == nil {
			t.Errorf("built %q", a)
		}
	}
	for _, p := range [][2]string{{"S-1", ""}, {"", "A-1"}, {"S-1", "A/1"}, {"S-1", "A 1"}, {"S-1", "A\n1"}} {
		if _, err := community.BuildAliasToggleArgv(exe, true, p[0], p[1]); err == nil {
			t.Errorf("built a toggle of %q", p)
		}
	}
}

func TestNoStdinIsAllowedForAnyOfThem(t *testing.T) {
	for _, argv := range [][]string{built(t)(community.BuildMailboxesArgv(exe)),
		built(t)(community.BuildAliasCreateArgv(exe, "S-1", "a", aliasMailbox, "T")), built(t)(community.BuildAliasToggleArgv(exe, true, "S-1", "A-1"))} {
		if !community.PROFILE.StdinFits(spec(argv, nil), exe) || community.PROFILE.StdinFits(spec(argv, []byte("x")), exe) {
			t.Errorf("stdin of %q", argv)
		}
	}
}

// ---- the contacts' ArgvShapes ---------------------------------------------------------------------------------------

func TestTheThreeShapesAreAcceptedByTheCheckTheBuildersAndTheProfile(t *testing.T) {
	list := built(t)(community.BuildContactsArgv(exe, "S-1", "A-1"))
	create := built(t)(community.BuildContactCreateArgv(exe, "S-1", "A-1", aliasContact))
	update := built(t)(community.BuildMailboxSetArgv(exe, "S-1", "A-1", aliasMailbox))
	for _, argv := range [][]string{list, create, update} {
		if !allowed(argv) {
			t.Errorf("refused: %q", argv)
		}
		if !community.PROFILE.StdinFits(spec(argv, nil), exe) || community.PROFILE.StdinFits(spec(argv, []byte("x")), exe) {
			t.Errorf("stdin of %q", argv)
		}
	}
	for got, want := range map[string][]string{
		fmt.Sprint(list):   {exe, "pass", "aliases", "contacts", "list", "--limit=0", "--output=json", "--", aliasPair},
		fmt.Sprint(create): {exe, "pass", "aliases", "contacts", "create", "--output=json", "--", aliasPair, aliasContact},
		fmt.Sprint(update): {exe, "pass", "items", "update", "--mailbox=" + aliasMailbox, "--output=json", "--", aliasPair},
	} {
		if got != fmt.Sprint(want) {
			t.Errorf("got %s, want %q", got, want)
		}
	}
}

func TestEveryOtherFormOfTheContactsIsRefused(t *testing.T) {
	list := built(t)(community.BuildContactsArgv(exe, "S-1", "A-1"))
	create := built(t)(community.BuildContactCreateArgv(exe, "S-1", "A-1", aliasContact))
	update := built(t)(community.BuildMailboxSetArgv(exe, "S-1", "A-1", aliasMailbox))
	cp := func(a []string, edit func(*[]string)) []string { c := append([]string{}, a...); edit(&c); return c }
	pre := []string{exe, "pass", "aliases", "contacts"}
	cat := func(parts ...string) []string { return append(append([]string{}, pre...), parts...) }
	updateAt := func(i int, repl ...string) []string {
		return append(append(append([]string{}, update[:i]...), repl...), update[i+1:]...)
	}
	bad := map[string][]string{
		"bare": pre, "list only": cat("list"), "list no dashes": cat("list", "--limit=0", "--output=json"),
		"list no limit": cat("list", "--output=json", "--", aliasPair), "list split limit": cat("list", "--limit", "0", "--output=json", "--", aliasPair),
		"list limit 5": cat("list", "--limit=5", "--output=json", "--", aliasPair), "list no separator": cat("list", "--limit=0", "--output=json", aliasPair),
		"list bare item":  cat("list", "--limit=0", "--output=json", "--", "A-1"),
		"list two refs":   cat("list", "--limit=0", "--output=json", "--", aliasPair, "S-1/A-2"),
		"list --all":      cat("list", "--limit=0", "--output=json", "--all", "--", aliasPair),
		"create no email": cat("create", "--output=json", "--", aliasPair), "create no separator": cat("create", "--output=json", aliasPair, aliasContact),
		"create extra":             cat("create", "--output=json", "--", aliasPair, aliasContact, "extra"),
		"create name":              cat("create", "--name=x", "--output=json", "--", aliasPair, aliasContact),
		"create name after output": cat("create", "--output=json", "--name=x", "--", aliasPair, aliasContact),
		"create no output":         cat("create", "--", aliasPair, aliasContact),
		"create bare item":         cat("create", "--output=json", "--", "A-1", aliasContact),
		"create dash email":        cat("create", "--output=json", "--", aliasPair, "-"+aliasContact),
		"create space":             cat("create", "--output=json", "--", aliasPair, "a b@example.invalid"),
		"create newline":           cat("create", "--output=json", "--", aliasPair, "x\n@example.invalid"),
		"create no at":             cat("create", "--output=json", "--", aliasPair, "nobody"),
		"create at first":          cat("create", "--output=json", "--", aliasPair, "@example.invalid"),
		"create at last":           cat("create", "--output=json", "--", aliasPair, "friend@"),
		"create empty":             cat("create", "--output=json", "--", aliasPair, ""),
		"create 321":               cat("create", "--output=json", "--", aliasPair, strings.Repeat("a", 321)+"@x"),
		"block":                    cat("block", "--output=json", "--", aliasPair, aliasContact), "allow": cat("allow", "--output=json", "--", aliasPair, aliasContact),
		"delete": cat("delete", "--output=json", "--", aliasPair, aliasContact), "delete yes": cat("delete", "--yes", "--output=json", "--", aliasPair, "1"),
		"update no item":       {exe, "pass", "items", "update", "--mailbox=" + aliasMailbox, "--output=json", "--"},
		"update no mailbox":    {exe, "pass", "items", "update", "--output=json", "--", aliasPair},
		"update split mailbox": updateAt(4, "--mailbox", aliasMailbox), "update empty mailbox": updateAt(4, "--mailbox="),
		"update dash mailbox": updateAt(4, "--mailbox=-x@y"), "update space mailbox": updateAt(4, "--mailbox=a b@y"),
		"update 321 mailbox":   updateAt(4, "--mailbox="+strings.Repeat("a", 321)),
		"update two mailboxes": updateAt(4, "--mailbox="+aliasMailbox, "--mailbox="+aliasOther),
		"update frames before": cp(update, func(c *[]string) {
			*c = append(append(append([]string{}, (*c)[:5]...), "--secret-file=password=-"), (*c)[5:]...)
		}),
		"update frames and mailbox": updateAt(4, "--secret-file=password=-", "--mailbox="+aliasMailbox),
		"update mailbox and frames": updateAt(4, "--mailbox="+aliasMailbox, "--secret-file=password=-"),
		"update display name": cp(update, func(c *[]string) {
			*c = append(append(append([]string{}, (*c)[:5]...), "--display-name=x"), (*c)[5:]...)
		}),
		"update yes":           append(append([]string{}, update[:len(update)-1]...), "--yes", update[len(update)-1]),
		"update double dashes": append(append([]string{}, update[:len(update)-1]...), "--", "S-1/A-1"),
		"update slash item":    append(append([]string{}, update[:len(update)-1]...), "S/1/A-1"),
		"update bare item":     append(append([]string{}, update[:len(update)-1]...), "A-1"),
		"other exe list":       append([]string{"/other"}, list[1:]...), "other exe create": append([]string{"/other"}, create[1:]...),
		"other exe update": append([]string{"/other"}, update[1:]...),
	}
	for name, argv := range bad {
		t.Run(name, func(t *testing.T) {
			if community.ArgvAllowed(argv, exe) || community.PROFILE.ArgvAllowed(argv, exe) {
				t.Fatalf("allowed: %q", argv)
			}
		})
	}
}

func TestTheValueUpdateOfALoginIsStillTheOnlyOtherUpdate(t *testing.T) {
	if !community.ArgvAllowed(built(t)(community.BuildUpdateArgv(exe, "S-1", "L-1", "password")), exe) {
		t.Error("the value update is refused")
	}
	if community.ArgvAllowed([]string{exe, "pass", "items", "update", "--secret-file=password=-", "--output=json", "--", "S-1/L-1", "x"}, exe) {
		t.Error("a value update with a trailing argument is allowed")
	}
}

func TestABuilderRefusesWhatTheCheckRefusesForTheContacts(t *testing.T) {
	for _, email := range []string{"", "-a@b", "a b@c", "nobody", "a@", "@b", "x\ny@z"} {
		if _, err := community.BuildContactCreateArgv(exe, "S-1", "A-1", email); err == nil {
			t.Errorf("built a contact create for %q", email)
		}
	}
	for _, mailbox := range []string{"", "-x", "a b", "x\ny", strings.Repeat("a", 321)} {
		if _, err := community.BuildMailboxSetArgv(exe, "S-1", "A-1", mailbox); err == nil {
			t.Errorf("built a mailbox change for %q", mailbox)
		}
	}
	for _, p := range [][2]string{{"S-1", ""}, {"", "A-1"}, {"S-1", "A/1"}, {"S 1", "A-1"}} {
		if _, err := community.BuildContactsArgv(exe, p[0], p[1]); err == nil {
			t.Errorf("built a listing of %q", p)
		}
		if _, err := community.BuildContactCreateArgv(exe, p[0], p[1], aliasContact); err == nil {
			t.Errorf("built a contact create of %q", p)
		}
		if _, err := community.BuildMailboxSetArgv(exe, p[0], p[1], aliasMailbox); err == nil {
			t.Errorf("built a mailbox change of %q", p)
		}
	}
}

// ---- Parsers -------------------------------------------------------------------------------------------------------

var mailboxesDoc = map[string]any{"mailboxes": []any{
	map[string]any{"id": 1, "email": aliasMailbox, "default": true, "verified": true, "aliases": 3},
	map[string]any{"id": 2, "email": aliasOther, "pending": "new@example.invalid", "default": false, "verified": false, "aliases": 0}}, "count": 2}

func mailboxRow(changes ...map[string]any) map[string]any {
	return with(mailboxesDoc["mailboxes"].([]any)[0].(map[string]any), changes...)
}

func TestTheMailboxListKeepsTheAddressTheDefaultAndTheVerifiedFlagOnly(t *testing.T) {
	got, err := community.ParseMailboxes(txt(mailboxesDoc))
	want := []contract.Mailbox{{Email: aliasMailbox, Default: true, Verified: true}, {Email: aliasOther}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := community.ParseMailboxes(txt(map[string]any{"mailboxes": []any{}, "count": 0})); err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := community.ParseMailboxes(txt(with(mailboxesDoc, map[string]any{"total": 2}))); err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
}

func TestAMailboxRowNeedsOnlyItsFourFields(t *testing.T) {
	bare := map[string]any{"id": 1, "email": aliasMailbox, "default": false, "verified": true}
	got, err := community.ParseMailboxes(txt(map[string]any{"mailboxes": []any{bare}, "count": 1}))
	if err != nil || !reflect.DeepEqual(got, []contract.Mailbox{{Email: aliasMailbox, Verified: true}}) {
		t.Fatalf("%v %v", got, err)
	}
	for _, extra := range []map[string]any{{"pending": ""}, {"aliases": 0}, {"pending": "", "aliases": 0}} {
		got, err := community.ParseMailboxes(txt(map[string]any{"mailboxes": []any{with(bare, extra)}, "count": 1}))
		if err != nil || len(got) != 1 {
			t.Errorf("%v: %v %v", extra, got, err)
		}
	}
}

func TestAPartialOrOddMailboxListIsMalformed(t *testing.T) {
	one := func(row map[string]any) map[string]any { return map[string]any{"mailboxes": []any{row}, "count": 1} }
	bad := []map[string]any{with(mailboxesDoc, map[string]any{"has_more": true}), with(mailboxesDoc, map[string]any{"limited": true}),
		with(mailboxesDoc, map[string]any{"skipped": 1}), with(mailboxesDoc, map[string]any{"total": 3}), with(mailboxesDoc, map[string]any{"count": 1}),
		with(mailboxesDoc, map[string]any{"extra": 1}), {"count": 0}, {"mailboxes": map[string]any{}, "count": 0},
		one(mailboxRow(map[string]any{"id": "1"})), one(mailboxRow(map[string]any{"id": true})), one(mailboxRow(map[string]any{"email": ""})),
		one(mailboxRow(map[string]any{"email": 7})), one(mailboxRow(map[string]any{"default": "yes"})), one(mailboxRow(map[string]any{"verified": 1})),
		one(mailboxRow(map[string]any{"pending": 5})), one(mailboxRow(map[string]any{"aliases": "2"})), one(mailboxRow(map[string]any{"other": 1})),
		one(without(mailboxRow(), "verified")), one(without(mailboxRow(), "default")), one(without(mailboxRow(), "email")),
		{"mailboxes": []any{"x"}, "count": 1}}
	for i, doc := range bad {
		if _, err := community.ParseMailboxes(txt(doc)); !errors.Is(err, community.ErrMalformed) {
			t.Errorf("case %d (%v): %v", i, doc, err)
		}
	}
	for _, raw := range []string{"", "[]\n", "{}", `{"mailboxes": [], "count": 0}`} { // not one object ending in one line feed
		if _, err := community.ParseMailboxes([]byte(raw)); !errors.Is(err, community.ErrMalformed) {
			t.Errorf("%q: %v", raw, err)
		}
	}
}

var aliasCreatedDoc = map[string]any{"action": "created", "alias": "pre" + fakecli.AliasSuffix, "count": 1, "dry_run": false,
	"ids": []any{"S-1/A-9"}, "kind": "alias", "name": "n"}

func TestACreateResultGivesTheItemAndTheAddressOnlyWhenItFitsThePrefix(t *testing.T) {
	address := "pre" + fakecli.AliasSuffix
	state, id, got := community.ParseAliasCreated(txt(aliasCreatedDoc), "S-1", "pre")
	if state != community.MutationID || id != "A-9" || got != address {
		t.Fatalf("%s %s %s", state, id, got)
	}
	state, id, got = community.ParseAliasCreated(txt(aliasCreatedDoc), "S-1", "pre"+fakecli.AliasSuffix[:len(fakecli.AliasSuffix)-1])
	if state != community.MutationID || id != "A-9" || got != address {
		t.Fatalf("%s %s %s", state, id, got)
	}
	for i, doc := range []map[string]any{with(aliasCreatedDoc, map[string]any{"alias": "other" + fakecli.AliasSuffix}),
		with(aliasCreatedDoc, map[string]any{"alias": "pre"}), with(aliasCreatedDoc, map[string]any{"action": "updated"}),
		with(aliasCreatedDoc, map[string]any{"count": 2}), with(aliasCreatedDoc, map[string]any{"dry_run": true}),
		with(aliasCreatedDoc, map[string]any{"ids": []any{"S-1/A-9", "S-1/A-8"}}), with(aliasCreatedDoc, map[string]any{"ids": []any{"S-2/A-9"}}),
		with(aliasCreatedDoc, map[string]any{"ids": []any{"A-9"}}), with(aliasCreatedDoc, map[string]any{"ids": []any{"S-1/a b"}})} {
		if state, id, got := community.ParseAliasCreated(txt(doc), "S-1", "pre"); state != community.MutationContradiction || id != "" || got != "" {
			t.Errorf("contradiction %d: %s %s %s", i, state, id, got)
		}
	}
	for i, doc := range []map[string]any{without(aliasCreatedDoc, "alias"), with(aliasCreatedDoc, map[string]any{"alias": 5}),
		with(aliasCreatedDoc, map[string]any{"alias": json.RawMessage("null")}), with(aliasCreatedDoc, map[string]any{"alias": ""}),
		with(aliasCreatedDoc, map[string]any{"extra": 1}), {"ok": true}} {
		if state, id, got := community.ParseAliasCreated(txt(doc), "S-1", "pre"); state != community.MutationNone || id != "" || got != "" {
			t.Errorf("nothing %d: %s %s %s", i, state, id, got)
		}
	}
	if state, _, _ := community.ParseAliasCreated([]byte("not json"), "S-1", "pre"); state != community.MutationNone {
		t.Error(state)
	}
}

func TestAWriteResultMayBeTheBareObjectOrCarryEveryKeyItCan(t *testing.T) {
	bare := map[string]any{"action": "trashed", "count": 1, "dry_run": false, "ids": []any{"S-1/A-1"}}
	full := with(bare, map[string]any{"kind": "item", "name": "n", "type": "login", "skipped": 0})
	for _, doc := range []map[string]any{bare, full} {
		if state, id := community.ParseMutation(txt(doc), "trashed", "S-1", "A-1"); state != community.MutationID || id != "A-1" {
			t.Errorf("%v: %s %s", doc, state, id)
		}
	}
	if state, _ := community.ParseMutation(txt(with(full, map[string]any{"alias": "x"})), "trashed", "S-1", "A-1"); state != community.MutationNone {
		t.Error(state)
	}
}

func TestTheAliasKeyIsNoPartOfAnyOtherCreate(t *testing.T) {
	if state, _ := community.ParseMutation(txt(aliasCreatedDoc), "created", "S-1", ""); state != community.MutationNone {
		t.Error(state) // items create has no alias key
	}
}

func req(share, item, vault string) *contract.PortRequest {
	return &contract.PortRequest{ShareID: share, ItemID: &item, VaultID: &vault}
}

func TestAnItemIsReadForItsAliasFactsAndNothingElse(t *testing.T) {
	c := testContract()
	address := "x" + fakecli.AliasSuffix
	doc := fakecli.SeedAlias("S-1", "A-1", address, "disabled", []string{aliasMailbox}, map[string]any{"note": "SYNTHETIC-NOTE"})
	r := req("S-1", "A-1", "V-1")
	item, err := community.ParseAliasItem(txt(doc), r, c)
	want := contract.AliasItem{Type: "alias", State: "active", Alias: &address, AliasStatus: ptr("disabled"), AliasMailboxes: []string{aliasMailbox}, HasMailboxes: true}
	if err != nil || !reflect.DeepEqual(item, want) {
		t.Fatalf("%+v %v", item, err)
	}
	if strings.Contains(fmt.Sprintf("%+v", item), "SYNTHETIC-NOTE") {
		t.Error("the note is in the item")
	}
	if item, err := community.ParseAliasItem(txt(with(doc, map[string]any{"state": 2})), r, c); err != nil || item.State != "trashed" {
		t.Errorf("%+v %v", item, err)
	}
	login, err := community.ParseAliasItem(txt(fakecli.SeedLogin("S-1", "A-1", nil)), r, c)
	if err != nil || login.Type != "login" || login.Alias != nil || login.AliasStatus != nil || login.HasMailboxes {
		t.Errorf("%+v %v", login, err)
	}
	if _, err := community.ParseAliasItem(txt(with(doc, map[string]any{"id": "S-1/A-2", "item_id": "A-2"})), r, c); !errors.Is(err, community.ErrForeign) {
		t.Errorf("%v", err)
	}
	for i, bad := range []map[string]any{with(doc, map[string]any{"state": 3}), with(doc, map[string]any{"alias": 5}),
		with(doc, map[string]any{"alias_status": 1}), with(doc, map[string]any{"alias_mailboxes": []any{1}}),
		with(doc, map[string]any{"alias_mailboxes": "x"}), with(doc, map[string]any{"alias_mailboxes": []any{aliasMailbox, json.RawMessage("null")}})} {
		if _, err := community.ParseAliasItem(txt(bad), r, c); !errors.Is(err, community.ErrMalformed) {
			t.Errorf("case %d: %v", i, err)
		}
	}
}

func TestAListingRowIsReadStrictly(t *testing.T) {
	c := testContract()
	r := req("S-1", "", "V-1")
	row := map[string]any{"id": "S-1/L-1", "share_id": "S-1", "item_id": "L-1", "revision": 1, "state": 1, "type": "login"}
	every := with(row, map[string]any{"create_time": 1, "modify_time": 2, "last_use_time": 3, "name": "n", "username": "u", "email": "e", "urls": []any{},
		"folder_id": "f", "folder": "f", "shares": 1, "access": "a", "alias": "x", "alias_status": "enabled", "risk": "r", "reuse_group": "g", "excluded": false})
	records, _, err := community.ParseItemList(txt(map[string]any{"items": []any{every}, "count": 1}), r, c, false)
	if err != nil || len(records) != 1 {
		t.Fatalf("%v %v", records, err)
	}
	for i, bad := range []map[string]any{with(row, map[string]any{"share_id": ""}), with(row, map[string]any{"item_id": ""}),
		with(row, map[string]any{"revision": "1"}), with(row, map[string]any{"name": 5}), with(row, map[string]any{"name": "\xed\xa0\x80"}),
		with(row, map[string]any{"extra": 1}), with(row, map[string]any{"state": 3}), with(row, map[string]any{"type": "other"}),
		with(row, map[string]any{"id": "S-1/L-2"}), with(row, map[string]any{"id": nil}), with(row, map[string]any{"id": 1})} {
		raw := txt(map[string]any{"items": []any{bad}, "count": 1})
		if i == 4 { // an unpaired surrogate is not UTF-8: it can only arrive as an escape
			raw = []byte(`{"items": [{"id": "S-1/L-1", "share_id": "S-1", "item_id": "L-1", "revision": 1, "state": 1, "type": "login", "name": "\ud800"}], "count": 1}` + "\n")
		}
		if _, _, err := community.ParseItemList(raw, r, c, false); !errors.Is(err, community.ErrMalformed) {
			t.Errorf("case %d: %v", i, err)
		}
	}
}

func TestAListingRowKeepsTheAliasAndItsStatusForAnAliasOnlyAndNeverJudgesThem(t *testing.T) {
	c := testContract()
	address := "x" + fakecli.AliasSuffix
	rows := []any{
		map[string]any{"id": "S-1/A-1", "share_id": "S-1", "item_id": "A-1", "revision": 1, "state": 1, "type": "alias", "name": "n", "alias": address, "alias_status": "enabled"},
		map[string]any{"id": "S-1/A-2", "share_id": "S-1", "item_id": "A-2", "revision": 1, "state": 1, "type": "alias", "alias": 5, "alias_status": "paused"},
		map[string]any{"id": "S-1/A-3", "share_id": "S-1", "item_id": "A-3", "revision": 1, "state": 1, "type": "alias"},
		map[string]any{"id": "S-1/L-1", "share_id": "S-1", "item_id": "L-1", "revision": 1, "state": 1, "type": "login", "alias": "x", "alias_status": "enabled"}}
	records, complete, err := community.ParseItemList(txt(map[string]any{"items": rows, "count": 4}), req("S-1", "", "V-1"), c, false)
	if err != nil || !complete {
		t.Fatalf("%v %v", complete, err)
	}
	type view struct {
		id          string
		alias, stat *string
	}
	var got []view
	for _, r := range records {
		got = append(got, view{r.ID, r.Alias, r.AliasStatus})
	}
	want := []view{{"A-1", &address, ptr("enabled")}, {"A-2", nil, ptr("paused")}, {"A-3", nil, nil}, {"L-1", nil, nil}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// ---- the contacts' Parsers ---------------------------------------------------------------------------------------

var contactRow = map[string]any{"id": 1, "email": aliasContact, "reverse_alias": aliasReverse, "blocked": false, "forwarded": 0, "replied": 0,
	"blocked_in": 0, "created": 1}

var contactWrite = map[string]any{"action": "created", "count": 1, "dry_run": false, "ids": []any{"1"}, "kind": "contact", "name": aliasContact}

func TestAContactListingKeepsTheIdTheTwoAddressesAndTheBlockedFlagOnly(t *testing.T) {
	no := false
	got, err := community.ParseContacts(txt(map[string]any{"contacts": []any{contactRow}, "count": 1, "total": 1}))
	if err != nil || !reflect.DeepEqual(got, []contract.Contact{{ID: "1", Email: aliasContact, ReverseAlias: aliasReverse, Blocked: &no}}) {
		t.Fatalf("%+v %v", got, err)
	}
	named := with(contactRow, map[string]any{"id": 2, "name": "A name", "blocked": true})
	got, err = community.ParseContacts(txt(map[string]any{"contacts": []any{named}, "count": 1}))
	if err != nil || got[0].Blocked == nil || !*got[0].Blocked || strings.Contains(fmt.Sprintf("%+v", got), "A name") {
		t.Fatalf("%+v %v", got, err)
	}
	if got, err := community.ParseContacts(txt(map[string]any{"contacts": []any{}, "count": 0})); err != nil || len(got) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestARowNeedsOnlyItsThreeFieldsAndAMissingBlockedStateIsNone(t *testing.T) {
	bare := map[string]any{"id": 4, "email": aliasContact, "reverse_alias": aliasReverse}
	got, err := community.ParseContacts(txt(map[string]any{"contacts": []any{bare}, "count": 1}))
	if err != nil || got[0].Blocked != nil {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestAPartialOrOddListingIsMalformed(t *testing.T) {
	listing := map[string]any{"contacts": []any{contactRow}, "count": 1, "total": 1}
	bad := []map[string]any{with(listing, map[string]any{"has_more": true}), with(listing, map[string]any{"limited": true}),
		with(listing, map[string]any{"skipped": 1}), with(listing, map[string]any{"total": 2}), with(listing, map[string]any{"count": 2}),
		with(listing, map[string]any{"extra": 1}), {"count": 0}, {"contacts": map[string]any{}, "count": 0}, {"contacts": []any{"x"}, "count": 1}}
	for _, change := range []map[string]any{{"id": "1"}, {"id": true}, {"email": ""}, {"email": 5}, {"reverse_alias": ""}, {"reverse_alias": json.RawMessage("null")},
		{"blocked": "no"}, {"blocked": 0}, {"forwarded": "0"}, {"name": 5}, {"other": 1}} {
		bad = append(bad, map[string]any{"contacts": []any{with(contactRow, change)}, "count": 1})
	}
	for _, key := range []string{"id", "email", "reverse_alias"} {
		bad = append(bad, map[string]any{"contacts": []any{without(contactRow, key)}, "count": 1})
	}
	for i, doc := range bad {
		if _, err := community.ParseContacts(txt(doc)); !errors.Is(err, community.ErrMalformed) {
			t.Errorf("case %d (%v): %v", i, doc, err)
		}
	}
	if _, err := community.ParseContacts([]byte("not json")); !errors.Is(err, community.ErrMalformed) {
		t.Error(err)
	}
}

func TestACreateResultGivesTheContactIdOnlyWhenItIsTheProducersObjectForThisAddress(t *testing.T) {
	for _, doc := range []map[string]any{contactWrite, without(contactWrite, "name"), with(contactWrite, map[string]any{"skipped": 0}),
		with(contactWrite, map[string]any{"skipped": 0, "type": "item"})} { // every key the producer's object can carry
		if got := community.ParseContactCreated(txt(doc), aliasContact); got != "1" {
			t.Errorf("%v: %q", doc, got)
		}
	}
	for i, change := range []map[string]any{{"action": "updated"}, {"count": 2}, {"count": 0}, {"dry_run": true}, {"dry_run": json.RawMessage("null")},
		{"kind": "alias"}, {"ids": []any{}}, {"ids": []any{"1", "2"}}, {"ids": []any{1}}, {"ids": []any{"S-1/1"}}, {"ids": []any{""}}, {"ids": "1"},
		{"name": aliasOther}, {"extra": 1}} {
		if got := community.ParseContactCreated(txt(with(contactWrite, change)), aliasContact); got != "" {
			t.Errorf("change %d: %q", i, got)
		}
	}
	for _, key := range []string{"action", "count", "dry_run", "kind", "ids"} {
		if got := community.ParseContactCreated(txt(without(contactWrite, key)), aliasContact); got != "" {
			t.Errorf("without %s: %q", key, got)
		}
	}
	for _, raw := range []string{"", "[]", "not json", "null"} {
		if got := community.ParseContactCreated([]byte(raw), aliasContact); got != "" {
			t.Errorf("%q: %q", raw, got)
		}
	}
}

// ---- AdapterRoles --------------------------------------------------------------------------------------------------

// unbound is the contract without these operations.
func unbound(ops ...string) *contract.Contract {
	c := testContract()
	for _, o := range ops {
		delete(c.Operations, o)
	}
	return c
}

// doWith runs one request under another contract than the rig's.
func (g *rig) doWith(c *contract.Contract, role string, opts ...opt) contract.PortResult {
	g.t.Helper()
	saved := g.c
	g.c = c
	defer func() { g.c = saved }()
	return g.do(role, opts...)
}

func TestAStepAskedForByAnotherOperationOrAnUnboundContractNeverStartsAProcess(t *testing.T) {
	g := newRig(t)
	un := unbound("alias.create", "alias.mailboxes")
	f := func(prefix, mailbox string) opt {
		return fields(map[string]string{"prefix": prefix, "mailbox": mailbox})
	}
	type tc struct {
		name, role string
		c          *contract.Contract
		opts       []opt
	}
	for _, c := range []tc{
		{"mailboxes under disable", "mailboxes", nil, []opt{selector("alias.disable")}},
		{"mailboxes under discover", "mailboxes", nil, []opt{selector("discover")}},
		{"alias_get under list", "alias_get", nil, []opt{selector("alias.list"), item("A-1")}},
		{"alias_get empty item", "alias_get", nil, []opt{selector("alias.create"), item("")}},
		{"enable under disable", "alias_enable", nil, []opt{selector("alias.disable"), item("A-1")}},
		{"disable under enable", "alias_disable", nil, []opt{selector("alias.enable"), item("A-1")}},
		{"create without title", "alias_create", nil, []opt{selector("alias.create")}},
		{"create without mailbox", "alias_create", nil, []opt{selector("alias.create"), title(aliasTitleTxt), fields(map[string]string{"prefix": "a"})}},
		{"create with a suffix", "alias_create", nil, []opt{selector("alias.create"), title(aliasTitleTxt),
			fields(map[string]string{"prefix": "a", "mailbox": aliasMailbox, "suffix": "x"})}},
		{"create bad prefix", "alias_create", nil, []opt{selector("alias.create"), title(aliasTitleTxt), f("A", aliasMailbox)}},
		{"create under disable", "alias_create", nil, []opt{selector("alias.disable"), title(aliasTitleTxt), f("a", aliasMailbox)}},
		{"mailboxes unbound", "mailboxes", un, []opt{selector("alias.mailboxes")}},
		{"create unbound", "alias_create", un, []opt{selector("alias.create"), title(aliasTitleTxt), f("a", aliasMailbox)}},
	} {
		contr := c.c
		if contr == nil {
			contr = g.c
		}
		if res := g.doWith(contr, c.role, c.opts...); res.Termination != contract.SpawnFailed {
			t.Errorf("%s: %+v", c.name, res)
		}
	}
	if len(g.cli.Calls) != 0 {
		t.Fatalf("a process was asked for: %v", g.cli.Verbs())
	}
	if res := g.doWith(un, "alias_create", selector("alias.create"), title(aliasTitleTxt), f("a", aliasMailbox)); res.Dispatch != contract.NotStarted {
		t.Errorf("%+v", res)
	}
}

func TestAStepOfItsOwnOperationRuns(t *testing.T) {
	g := newRig(t)
	g.cli.AddMailbox(aliasMailbox, true, true)
	res := g.do("mailboxes", selector("alias.mailboxes"))
	boxes, _ := res.Value.([]contract.Mailbox)
	if res.Completion != contract.QualifiedSuccess || len(boxes) != 1 || boxes[0].Email != aliasMailbox {
		t.Fatalf("%+v", res)
	}
	res = g.do("alias_create", selector("alias.create"), title(aliasTitleTxt), fields(map[string]string{"prefix": "pre", "mailbox": aliasMailbox}))
	created, _ := res.Value.(contract.AliasCreated)
	if res.Completion != contract.QualifiedSuccess || res.Dispatch != contract.Started || res.ItemID == nil || *res.ItemID != "A-1" ||
		created.Address != "pre"+fakecli.AliasSuffix {
		t.Fatalf("%+v", res)
	}
	// (Python also asserts that repr(result) hides the address; a Go value has no hidden fields, the core never prints a result)
	res = g.do("alias_get", selector("alias.disable"), item("A-1"))
	if got, _ := res.Value.(contract.AliasItem); res.Completion != contract.QualifiedSuccess || got.AliasStatus == nil || *got.AliasStatus != "enabled" {
		t.Fatalf("%+v", res)
	}
	res = g.do("alias_disable", selector("alias.disable"), item("A-1"))
	if res.Completion != contract.QualifiedSuccess || res.ItemID != nil {
		t.Fatalf("%+v", res)
	}
	if g.cli.Items[fakecli.Ref{"S-1", "A-1"}]["alias_status"] != "disabled" {
		t.Error("not disabled")
	}
	res = g.do("alias_get", selector("alias.disable"), item("A-1"))
	if got, _ := res.Value.(contract.AliasItem); got.AliasStatus == nil || *got.AliasStatus != "disabled" {
		t.Fatalf("%+v", res)
	}
}

func TestAnItemOfAnotherShareInAStepIsAScopeMismatch(t *testing.T) {
	g := newRig(t)
	address := "x" + fakecli.AliasSuffix
	g.cli.AddItem(fakecli.SeedAlias("S-1", "A-1", address, "enabled", []string{aliasMailbox}, nil))
	foreign := fakecli.SeedAlias("S-2", "A-1", address, "enabled", []string{aliasMailbox}, nil)
	g.cli.Faults["get"] = exit(0, string(txt(foreign)), "", true)
	if res := g.do("alias_get", selector("alias.disable"), item("A-1")); res.Completion != contract.ScopeMismatch {
		t.Fatalf("%+v", res)
	}
}

// contactRig is the Python ContactCase of the adapter level: A-1 is an active alias forwarding to the one mailbox, A-3 is in the trash.
func contactRig(t *testing.T) *rig {
	g := newRig(t)
	g.cli.AddMailbox(aliasMailbox, true, true)
	g.cli.AddItem(fakecli.SeedAlias("S-1", "A-1", "one"+fakecli.AliasSuffix, "enabled", []string{aliasMailbox}, nil))
	g.cli.AddItem(fakecli.SeedAlias("S-1", "A-3", "gone"+fakecli.AliasSuffix, "enabled", []string{aliasMailbox}, map[string]any{"state": 2}))
	return g
}

func TestAContactStepAskedForByAnotherOperationOrAnUnboundContractNeverStartsAProcess(t *testing.T) {
	g := contactRig(t)
	un := unbound("alias.contact_create", "alias.contact_list", "alias.set_mailbox")
	email, box := map[string]string{"email": aliasContact}, map[string]string{"mailbox": aliasMailbox}
	a1 := item("A-1")
	type tc struct {
		name, role string
		c          *contract.Contract
		opts       []opt
	}
	for _, c := range []tc{
		{"contacts under disable", "contacts", nil, []opt{selector("alias.disable"), a1}},
		{"contacts under list", "contacts", nil, []opt{selector("alias.list"), a1}},
		{"contacts unbound", "contacts", un, []opt{selector("alias.contact_list"), a1}},
		{"contacts empty item", "contacts", nil, []opt{selector("alias.contact_list"), item("")}},
		{"contacts slash item", "contacts", nil, []opt{selector("alias.contact_list"), item("A/1")}},
		{"create under list", "contact_create", nil, []opt{selector("alias.contact_list"), a1, fields(email)}},
		{"create without fields", "contact_create", nil, []opt{selector("alias.contact_create"), a1}},
		{"create empty fields", "contact_create", nil, []opt{selector("alias.contact_create"), a1, fields(map[string]string{})}},
		{"create a mailbox", "contact_create", nil, []opt{selector("alias.contact_create"), a1, fields(box)}},
		{"create a name", "contact_create", nil, []opt{selector("alias.contact_create"), a1, fields(map[string]string{"email": aliasContact, "name": "x"})}},
		{"create dash email", "contact_create", nil, []opt{selector("alias.contact_create"), a1, fields(map[string]string{"email": "-x@y"})}},
		{"create unbound", "contact_create", un, []opt{selector("alias.contact_create"), a1, fields(email)}},
		{"mailbox_set without fields", "mailbox_set", nil, []opt{selector("alias.set_mailbox"), a1}},
		{"mailbox_set under disable", "mailbox_set", nil, []opt{selector("alias.disable"), a1, fields(box)}},
		{"mailbox_set an email", "mailbox_set", nil, []opt{selector("alias.set_mailbox"), a1, fields(email)}},
		{"mailbox_set dash", "mailbox_set", nil, []opt{selector("alias.set_mailbox"), a1, fields(map[string]string{"mailbox": "-x"})}},
		{"mailbox_set unbound", "mailbox_set", un, []opt{selector("alias.set_mailbox"), a1, fields(box)}},
		{"alias_get unbound", "alias_get", un, []opt{selector("alias.contact_list"), a1}},
	} {
		contr := c.c
		if contr == nil {
			contr = g.c
		}
		if res := g.doWith(contr, c.role, c.opts...); res.Termination != contract.SpawnFailed {
			t.Errorf("%s: %+v", c.name, res)
		}
	}
	if len(g.cli.Calls) != 0 {
		t.Fatalf("a process was asked for: %v", g.cli.Verbs())
	}
	if res := g.doWith(un, "contact_create", selector("alias.contact_create"), a1, fields(email)); res.Dispatch != contract.NotStarted {
		t.Errorf("%+v", res)
	}
	if res := g.doWith(un, "mailbox_set", selector("alias.set_mailbox"), a1, fields(box)); res.Dispatch != contract.NotStarted {
		t.Errorf("%+v", res)
	}
}

func TestAContactStepOfItsOwnOperationRuns(t *testing.T) {
	g := contactRig(t)
	a1 := item("A-1")
	res := g.do("contact_create", selector("alias.contact_create"), a1, fields(map[string]string{"email": aliasContact}))
	if got, _ := res.Value.(contract.ContactCreated); res.Completion != contract.QualifiedSuccess || res.Dispatch != contract.Started || got.ContactID != "1" {
		t.Fatalf("%+v", res)
	}
	noLeak(t, res, aliasContact)
	res = g.do("contacts", selector("alias.contact_create"), a1)
	rows, _ := res.Value.([]contract.Contact)
	if res.Completion != contract.QualifiedSuccess || len(rows) != 1 || rows[0].ID != "1" || rows[0].Email != aliasContact {
		t.Fatalf("%+v", res)
	}
	g.cli.AddMailbox(aliasOther, false, true)
	res = g.do("mailbox_set", selector("alias.set_mailbox"), a1, fields(map[string]string{"mailbox": aliasOther}))
	if res.Completion != contract.QualifiedSuccess || res.Dispatch != contract.Started || res.ItemID != nil {
		t.Fatalf("%+v", res)
	}
	if got := g.cli.Items[fakecli.Ref{"S-1", "A-1"}]["alias_mailboxes"]; !reflect.DeepEqual(got, []any{aliasOther}) {
		t.Errorf("mailboxes %v", got)
	}
	if res := g.do("mailboxes", selector("alias.set_mailbox")); res.Completion != contract.QualifiedSuccess {
		t.Fatalf("%+v", res)
	}
}
