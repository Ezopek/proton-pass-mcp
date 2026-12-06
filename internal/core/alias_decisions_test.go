package core

import (
	"errors"
	"regexp"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// The pure decisions of the alias operations on their own (tests/test_alias.py::Decisions).

const (
	decMailbox = "me@example.invalid"
	decOther   = "other@example.invalid"
)

func decBoxes() []contract.Mailbox {
	return []contract.Mailbox{{Email: decMailbox, Default: true, Verified: true}, {Email: decOther, Verified: true},
		{Email: "off@example.invalid"}}
}

func tripleOf(t *testing.T, err error) Triple {
	t.Helper()
	var r *refusal
	if !errors.As(err, &r) {
		t.Fatalf("not a refusal: %v", err)
	}
	return r.triple
}

func TestTheDefaultMailboxIsUsedWhenNoneIsNamed(t *testing.T) {
	got, err := chooseMailbox(decBoxes(), nil)
	if err != nil || got != decMailbox {
		t.Fatalf("%q %v", got, err)
	}
}

func TestANamedMailboxMustBeListedExactlyAndVerified(t *testing.T) {
	other := decOther
	if got, err := chooseMailbox(decBoxes(), &other); err != nil || got != decOther {
		t.Fatalf("%q %v", got, err)
	}
	for _, wanted := range []string{"OTHER@EXAMPLE.INVALID", "other", "@example.invalid", decOther + " ", " " + decOther, "off@example.invalid", "nobody@example.invalid"} {
		_, err := chooseMailbox(decBoxes(), &wanted)
		if tripleOf(t, err) != InvalidRequest {
			t.Errorf("%q: %v", wanted, err)
		}
	}
}

func TestNoDefaultTwoDefaultsOrAnUnverifiedDefaultAreRefused(t *testing.T) {
	first, second := decBoxes()[0], decBoxes()[1]
	with := func(b contract.Mailbox, def, ver bool) contract.Mailbox { b.Default, b.Verified = def, ver; return b }
	for i, boxes := range [][]contract.Mailbox{
		{with(first, false, true), second}, {first, with(second, true, true)}, {with(first, true, false), second}, {},
		{with(first, false, true), with(second, true, false)}} {
		_, err := chooseMailbox(boxes, nil)
		if tripleOf(t, err) != InvalidRequest {
			t.Errorf("case %d: %v", i, err)
		}
	}
}

func TestAnAddressThatAnotherMailboxContainsIsNotUniqueWhoeverIsVerified(t *testing.T) {
	first := decBoxes()[0]
	mailbox := decMailbox
	for _, others := range []contract.Mailbox{{Email: "x" + decMailbox, Verified: true}, {Email: decMailbox + ".invalid2"}, {Email: decMailbox, Verified: true}} {
		for _, wanted := range []*string{nil, &mailbox} {
			_, err := chooseMailbox([]contract.Mailbox{first, others}, wanted)
			if tripleOf(t, err) != MailboxNotUnique {
				t.Errorf("%+v %v: %v", others, wanted, err)
			}
		}
	}
	if MailboxNotUnique != (Triple{"denied", "mailbox_not_unique", "contact_operator"}) {
		t.Errorf("%v", MailboxNotUnique)
	}
	// the case matters: a mailbox that differs in case from the chosen one does not contain it
	got, err := chooseMailbox([]contract.Mailbox{first, {Email: "ME@EXAMPLE.INVALID", Verified: true}}, nil)
	if err != nil || got != decMailbox {
		t.Fatalf("%q %v", got, err)
	}
}

func TestACreatedAliasMustBeTheOneAskedForInAllFourThings(t *testing.T) {
	address, enabled, disabled, other := "a@x", "enabled", "disabled", "b@x"
	good := contract.AliasItem{Type: "alias", State: "active", Alias: &address, AliasStatus: &enabled, AliasMailboxes: []string{decMailbox}, HasMailboxes: true}
	if !createdAsAsked(good, "a@x", decMailbox) {
		t.Fatal("the asked-for alias is refused")
	}
	change := func(f func(*contract.AliasItem)) contract.AliasItem { c := good; f(&c); return c }
	for name, item := range map[string]contract.AliasItem{
		"login": change(func(i *contract.AliasItem) { i.Type = "login" }), "another address": change(func(i *contract.AliasItem) { i.Alias = &other }),
		"no address": change(func(i *contract.AliasItem) { i.Alias = nil }), "disabled": change(func(i *contract.AliasItem) { i.AliasStatus = &disabled }),
		"no status":       change(func(i *contract.AliasItem) { i.AliasStatus = nil }),
		"two mailboxes":   change(func(i *contract.AliasItem) { i.AliasMailboxes = []string{decMailbox, decOther} }),
		"another mailbox": change(func(i *contract.AliasItem) { i.AliasMailboxes = []string{decOther} }),
		"empty mailboxes": change(func(i *contract.AliasItem) { i.AliasMailboxes = []string{} }),
		"no mailboxes":    change(func(i *contract.AliasItem) { i.AliasMailboxes, i.HasMailboxes = nil, false }),
	} {
		if createdAsAsked(item, "a@x", decMailbox) {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAToggleNeedsAnActiveAliasWithAStatus(t *testing.T) {
	enabled, disabled, paused, empty := "enabled", "disabled", "paused", ""
	good := contract.AliasItem{Type: "alias", State: "active", AliasStatus: &enabled}
	if err := requireAlias(good); err != nil {
		t.Fatal(err)
	}
	off := good
	off.AliasStatus = &disabled
	if err := requireAlias(off); err != nil {
		t.Fatal(err)
	}
	change := func(f func(*contract.AliasItem)) contract.AliasItem { c := good; f(&c); return c }
	for name, item := range map[string]contract.AliasItem{"login": change(func(i *contract.AliasItem) { i.Type = "login" }),
		"no type": change(func(i *contract.AliasItem) { i.Type = "" }), "trashed": change(func(i *contract.AliasItem) { i.State = "trashed" }),
		"no state": change(func(i *contract.AliasItem) { i.State = "" })} {
		if got := tripleOf(t, requireAlias(item)); got != FieldMissing {
			t.Errorf("%s: %v", name, got)
		}
	}
	for name, status := range map[string]*string{"paused": &paused, "none": nil, "empty": &empty} {
		if got := tripleOf(t, requireAlias(change(func(i *contract.AliasItem) { i.AliasStatus = status }))); got != SchemaMismatch {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestThePrefixIsTenCharactersOfTheAlphabetEachDrawnFromTheOperatingSystem(t *testing.T) {
	// Python mocks secrets.choice; Go draws each character from crypto/rand, which a test cannot replace, so the draw itself is
	// not asserted, only what the draw may produce.
	if prefixLength != 10 || prefixAlphabet != "abcdefghijklmnopqrstuvwxyz0123456789" {
		t.Fatalf("%d %q", prefixLength, prefixAlphabet)
	}
	re := regexp.MustCompile(`^[a-z0-9]{10}$`)
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		p := newPrefix()
		if !re.MatchString(p) {
			t.Fatalf("%q", p)
		}
		seen[p] = true
	}
	if len(seen) < 20 {
		t.Errorf("only %d distinct prefixes in 200 draws", len(seen))
	}
}
