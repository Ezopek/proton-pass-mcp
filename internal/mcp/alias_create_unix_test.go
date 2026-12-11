//go:build linux || darwin

package mcp

import (
	"encoding/json"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// Tests/test_alias.py: CreateAlias, OutOfTime, ThePortBehindTheCore.

func createReply(t *testing.T, obj any) contract.ProcessOutcome {
	t.Helper()
	data, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	zero := 0
	return contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &zero, Stdout: append(data, '\n'), Contained: true, StdinWritten: true}
}

func createExited(code int, stdout string) contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &code, Stdout: []byte(stdout), Contained: true, StdinWritten: true}
}

func createEnded(termination string) contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: termination, Contained: true, StdinWritten: true}
}

// createFields is the receipt's outcome, code, change and isError, the usual four things.
func createQuad(rc msg, isErr bool) []any {
	return []any{rc["outcome"], rc["code"], rc["change"], isErr}
}

func (r *toolsRig) createSteps() []string { return r.verbsCalled() }

func createNoWrites(t *testing.T, r *toolsRig) {
	t.Helper()
	if len(r.cli.Calls) != 0 || len(r.cli.Writes()) != 0 {
		t.Errorf("the backend was asked: %v", r.cli.Verbs())
	}
}

func TestACreateWithoutOptionsUsesARandomPrefixAndTheDefaultMailbox(t *testing.T) {
	r := newAliasRig(t)
	rc, isErr := r.createAlias(nil)
	wantEq(t, []any{rc["outcome"], rc["code"], rc["change"], isErr}, []any{"ok", "none", "made", false}, "outcome")
	keys := []string{}
	for k := range rc {
		keys = append(keys, k)
	}
	wantEq(t, createSorted(keys), createSorted([]string{"schema", "operation", "outcome", "code", "next_action", "observed_at", "change", "item_id", "vault",
		"address", "mailbox", "enabled"}), "receipt keys")
	wantEq(t, []any{rc["operation"], rc["vault"], rc["item_id"], rc["mailbox"], rc["enabled"]},
		[]any{"alias.create", "work", "A-1", aliasMailbox, true}, "fields")
	prefix := strings.TrimPrefix(r.callOf("aliases-create").Argv[5], "--prefix=")
	if !regexp.MustCompile(`^[a-z0-9]{10}$`).MatchString(prefix) {
		t.Errorf("prefix %q", prefix)
	}
	wantEq(t, rc["address"], prefix+fakecli.AliasSuffix, "address")
	wantEq(t, r.cli.Items[fakecli.Ref{"S-1", "A-1"}]["alias_mailboxes"], []any{aliasMailbox}, "mailboxes of the item")
	wantEq(t, r.aliasSteps(), []string{"mailboxes", "aliases-create", "get"}, "steps")
	for _, c := range r.cli.Calls {
		if len(c.Stdin) != 0 {
			t.Errorf("stdin on %v", c.Argv)
		}
	}
}

func createSorted(in []string) []string {
	out := append([]string{}, in...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func TestTheArgvOfTheCreateHasExactlyTheFiveOptionsWithTheDefaultMailboxNamed(t *testing.T) {
	r := newAliasRig(t)
	r.createAlias(nil)
	argv := r.callOf("aliases-create").Argv
	wantEq(t, argv[:4], []string{toolExe, "pass", "aliases", "create"}, "head")
	names := []string{}
	for _, a := range argv[4:] {
		names = append(names, strings.SplitN(a, "=", 2)[0])
	}
	wantEq(t, names, []string{"--vault", "--prefix", "--mailbox", "--name", "--output"}, "options")
	wantEq(t, []string{argv[4], argv[6], argv[7], argv[8]}, []string{"--vault=S-1", "--mailbox=" + aliasMailbox, "--name=" + aliasTitle, "--output=json"}, "values")
	boxes, _ := community.BuildMailboxesArgv(toolExe)
	wantEq(t, r.callOf("mailboxes").Argv, boxes, "mailboxes argv")
	get, _ := community.BuildGetArgv(toolExe, "S-1", "A-1")
	wantEq(t, r.callOf("get").Argv, get, "get argv")
}

func TestANamedMailboxIsUsedWhenItIsVerifiedAndListedExactly(t *testing.T) {
	r := newAliasRig(t)
	r.cli.AddMailbox(aliasOther, false, true)
	rc, _ := r.createAlias(map[string]any{"mailbox": aliasOther})
	wantEq(t, []any{rc["outcome"], rc["mailbox"]}, []any{"ok", aliasOther}, "receipt")
	if !contains(r.callOf("aliases-create").Argv, "--mailbox="+aliasOther) {
		t.Error("the mailbox is not in the argv")
	}
	wantEq(t, r.cli.Items[fakecli.Ref{"S-1", "A-1"}]["alias_mailboxes"], []any{aliasOther}, "item")
}

// not translated: TestThePrefixComesFromTheSecretsModuleAndIsTheOneInArgvAndInTheAddress (it patches Python's secrets.choice; the Go
// prefix is drawn from crypto/rand directly, and the first test above checks its shape and that it is the one in argv and address).

func TestAPrefixTheModelNamesIsUsedAtTheBoundsOfItsPattern(t *testing.T) {
	r := newAliasRig(t)
	for _, prefix := range []string{"a", "0", strings.Repeat("a", 40), aliasPrefix, "-", ".", "_", "a.b_c-d"} {
		r.cli.Calls = nil
		rc, _ := r.createAlias(map[string]any{"prefix": prefix})
		wantEq(t, []any{rc["outcome"], rc["address"]}, []any{"ok", prefix + fakecli.AliasSuffix}, "prefix "+prefix)
		if !contains(r.callOf("aliases-create").Argv, "--prefix="+prefix) {
			t.Errorf("prefix %q is not in the argv", prefix)
		}
	}
}

func TestAPrefixOutsideThePatternIsRefusedBeforeTheBackendIsAsked(t *testing.T) {
	r := newAliasRig(t)
	for _, prefix := range []any{"", strings.Repeat("a", 41), "A", "aB", "a b", "a@b", "a\n", "a\nb", " a", "a ", "é", "a/b", "a=b", "а", "--prefix=x",
		5, nil, []any{"a"}, true} {
		rc, isErr := r.createAlias(map[string]any{"prefix": prefix})
		wantEq(t, []any{rc["outcome"], rc["code"], rc["next_action"], rc["change"], isErr},
			[]any{"denied", "invalid_request", "correct_request", "none", true}, "prefix")
	}
	createNoWrites(t, r)
}

func TestOtherArgumentsAreRefusedBeforeTheBackendIsAsked(t *testing.T) {
	r := newAliasRig(t)
	for _, more := range []map[string]any{{"suffix": ".x@y"}, {"domain": "d"}, {"note": "n"}, {"mailboxes": []any{aliasMailbox}}, {"mailbox": ""},
		{"mailbox": 5}, {"mailbox": aliasMailbox + "\n"}, {"title": ""}, {"title": 5}, {"title": "a\nb"}, {"title": "a\x00b"}, {"item_id": "x"},
		{"fields": map[string]any{}}} {
		rc, isErr := r.createAlias(more)
		wantEq(t, []any{rc["code"], isErr}, []any{"invalid_request", true}, "arguments")
	}
	if rc, _ := r.tool("create_alias", map[string]any{"vault": "work"}); rc["code"] != "invalid_request" {
		t.Errorf("no title: %v", rc)
	}
	if rc, _ := r.tool("create_alias", map[string]any{"title": aliasTitle}); rc["code"] != "invalid_request" {
		t.Errorf("no vault: %v", rc)
	}
	for _, reason := range []any{"", "a\nb", 5, strings.Repeat("r", 300)} { // a reason is checked, then discarded
		want := "invalid_request"
		if _, isStr := reason.(string); isStr {
			want = "invalid_reason"
		}
		if rc, _ := r.createAlias(map[string]any{"reason": reason}); rc["code"] != want {
			t.Errorf("reason %v: %v", reason, rc)
		}
	}
	if rc, _ := r.tool("create_alias", map[string]any{"vault": "nowhere", "title": aliasTitle}); rc["code"] != "scope_denied" {
		t.Errorf("unknown vault: %v", rc)
	}
	createNoWrites(t, r)
}

func TestAReasonIsAcceptedAndNeverSent(t *testing.T) {
	r := newAliasRig(t)
	rc, _ := r.createAlias(map[string]any{"reason": "the user asked"})
	if rc["outcome"] != "ok" {
		t.Fatalf("%v", rc)
	}
	for _, c := range r.cli.Calls {
		if strings.Contains(strings.Join(c.Argv, " "), "the user asked") {
			t.Error("the reason reached the backend")
		}
	}
}

func TestAMailboxThatIsNotListedExactlyOrNotVerifiedIsRefusedBeforeAnythingIsWritten(t *testing.T) {
	r := newAliasRig(t)
	r.cli.AddMailbox(aliasOther, false, false)
	for _, wanted := range []string{"nobody@example.invalid", strings.ToUpper(aliasMailbox), "me", "@example.invalid", aliasMailbox + " ", aliasOther} {
		r.cli.Calls = nil
		rc, isErr := r.createAlias(map[string]any{"mailbox": wanted})
		wantEq(t, []any{rc["outcome"], rc["code"], rc["next_action"], rc["change"], isErr},
			[]any{"denied", "invalid_request", "correct_request", "none", true}, "mailbox "+wanted)
		wantEq(t, r.aliasSteps(), []string{"mailboxes"}, "steps")
	}
	if len(r.cli.Writes()) != 0 {
		t.Error("a write")
	}
}

func TestNoDefaultMailboxOrAnUnverifiedOneIsRefusedAndTheModelMayNameOne(t *testing.T) {
	r := newAliasRig(t)
	r.cli.Mailboxes[0]["verified"] = false
	rc, _ := r.createAlias(nil)
	wantEq(t, []any{rc["code"], rc["change"], r.aliasSteps()}, []any{"invalid_request", "none", []string{"mailboxes"}}, "unverified default")
	r.cli.Mailboxes[0]["default"], r.cli.Mailboxes[0]["verified"] = false, true
	if rc, _ = r.createAlias(nil); rc["code"] != "invalid_request" {
		t.Errorf("no default: %v", rc)
	}
	rc, _ = r.createAlias(map[string]any{"mailbox": aliasMailbox}) // naming it is the way out
	if rc["outcome"] != "ok" || len(r.cli.Writes()) != 1 {
		t.Errorf("%v, %d writes", rc, len(r.cli.Writes()))
	}
}

func TestAMailboxWhoseAddressAnotherContainsIsRefusedBecauseTheBackendWouldPickTheOther(t *testing.T) {
	r := newAliasRig(t)
	r.cli.AddMailbox("x"+aliasMailbox, false, true) // the backend picks from its own list in this order
	r.cli.AliasOptionsMailboxes = []map[string]any{r.cli.Mailboxes[1], r.cli.Mailboxes[0]}
	for _, more := range []map[string]any{nil, {"mailbox": aliasMailbox}} {
		r.cli.Calls = nil
		rc, isErr := r.createAlias(more)
		wantEq(t, []any{rc["outcome"], rc["code"], rc["next_action"], rc["change"], isErr},
			[]any{"denied", "mailbox_not_unique", "contact_operator", "none", true}, "not unique")
		wantEq(t, r.aliasSteps(), []string{"mailboxes"}, "steps")
	}
	aliases := 0
	for _, d := range r.cli.Items {
		if d["type"] == "alias" {
			aliases++
		}
	}
	if len(r.cli.Writes()) != 0 || aliases != 0 {
		t.Error("something was written")
	}
	rc, _ := r.createAlias(map[string]any{"mailbox": "x" + aliasMailbox}) // the longer one is contained in no other
	wantEq(t, []any{rc["outcome"], rc["mailbox"], r.cli.Items[fakecli.Ref{"S-1", "A-1"}]["alias_mailboxes"]},
		[]any{"ok", "x" + aliasMailbox, []any{"x" + aliasMailbox}}, "the longer mailbox")
}

func TestAnIncompleteOrOddMailboxListProvesNothingAndStopsTheCreate(t *testing.T) {
	r := newAliasRig(t)
	for _, extra := range []map[string]any{{"has_more": true}, {"skipped": 1}, {"total": 5}, {"limited": true}, {"other": 1}} {
		r.cli.MailboxExtra = extra
		r.cli.Calls = nil
		rc, isErr := r.createAlias(nil)
		wantEq(t, createQuad(rc, isErr), []any{"unavailable", "schema_mismatch", "none", true}, "extra")
		wantEq(t, r.aliasSteps(), []string{"mailboxes"}, "steps")
	}
	r.cli.MailboxExtra = nil
	for _, fault := range []contract.ProcessOutcome{cliFail(1, "error"), createEnded(contract.Timeout), createExited(0, "[]\n")} {
		r.cli.Faults["mailboxes"] = fault
		rc, _ := r.createAlias(nil)
		wantEq(t, []any{rc["outcome"], rc["change"]}, []any{"unavailable", "none"}, "fault")
	}
	if len(r.cli.Writes()) != 0 {
		t.Error("a write")
	}
}

// mutateTheNewAlias changes the new item at the moment the control read asks for it.
func (r *toolsRig) mutateTheNewAlias(change map[string]any) {
	r.cli.OnCall = func(verb string) {
		if verb == "get" {
			for k, v := range change {
				r.cli.Items[fakecli.Ref{"S-1", "A-1"}][k] = v
			}
		}
	}
}

func TestAControlReadThatDoesNotShowWhatWasAskedIsAnUncertainWriteWithTheIdAndNoSecondCreate(t *testing.T) {
	r := newAliasRig(t)
	for _, change := range []map[string]any{{"alias_mailboxes": []any{aliasOther}}, {"alias_mailboxes": []any{aliasMailbox, aliasOther}},
		{"alias_mailboxes": []any{}}, {"alias_mailboxes": nil}, {"alias_status": "disabled"}, {"alias": "other" + fakecli.AliasSuffix},
		{"type": "login", "alias": nil}} {
		clear(r.cli.Items)
		r.cli.Created = 0
		r.cli.Calls = nil
		r.mutateTheNewAlias(change)
		rc, isErr := r.createAlias(nil)
		wantEq(t, []any{rc["outcome"], rc["code"], rc["next_action"], rc["change"], isErr},
			[]any{"uncertain_write", "commit_unknown", "contact_operator", "unknown", true}, "change")
		wantEq(t, []any{rc["item_id"], rc["vault"]}, []any{"A-1", "work"}, "known")
		if _, has := rc["address"]; has {
			t.Error("an address")
		}
		if len(r.cli.Writes()) != 1 { // nothing is retried
			t.Errorf("%d writes", len(r.cli.Writes()))
		}
		wantEq(t, r.aliasSteps(), []string{"mailboxes", "aliases-create", "get"}, "steps")
	}
}

func TestAControlReadThatFailsOrIsOddIsAnUncertainWriteWithTheId(t *testing.T) {
	r := newAliasRig(t)
	for i := 0; i < 4; i++ {
		var fault contract.ProcessOutcome
		switch i {
		case 0:
			fault = cliFail(1, "error")
		case 1:
			fault = createEnded(contract.Timeout)
		case 2:
			fault = createExited(0, "{}\n")
		case 3: // another item than the one asked for
			fault = createReply(t, fakecli.SeedAlias("S-1", "A-7", "x"+fakecli.AliasSuffix, "enabled", []string{aliasMailbox}, nil))
		}
		clear(r.cli.Items)
		r.cli.Created = 0
		r.cli.Calls = nil
		r.cli.Faults["get"] = fault
		rc, _ := r.createAlias(nil)
		wantEq(t, []any{rc["outcome"], rc["code"], rc["change"], rc["item_id"]}, []any{"uncertain_write", "commit_unknown", "unknown", "A-1"}, "fault")
		if len(r.cli.Writes()) != 1 {
			t.Errorf("%d writes", len(r.cli.Writes()))
		}
	}
}

func TestAConfigurationThatChangesAfterTheWriteLeavesTheWriteUnprovedAndNamesTheItem(t *testing.T) {
	r := newAliasRig(t)
	r.cli.OnCall = func(verb string) {
		if verb == "aliases-create" {
			r.configure(with(aliasFlags(), map[string]any{"create": false}), nil)
		}
	}
	rc, _ := r.createAlias(nil)
	wantEq(t, []any{rc["outcome"], rc["code"], rc["change"], rc["item_id"]}, []any{"uncertain_write", "commit_unknown", "unknown", "A-1"}, "receipt")
	wantEq(t, r.aliasSteps(), []string{"mailboxes", "aliases-create"}, "steps")
}

func TestAConfigurationThatChangesBeforeTheWriteStopsIt(t *testing.T) {
	r := newAliasRig(t)
	r.cli.OnCall = func(verb string) {
		if verb == "mailboxes" {
			r.configure(with(aliasFlags(), map[string]any{"create": false}), nil)
		}
	}
	rc, _ := r.createAlias(nil)
	wantEq(t, []any{rc["code"], rc["change"], len(r.cli.Writes())}, []any{"scope_denied", "none", 0}, "receipt")
}

func TestAFailedCreateIsAnUncertainWriteAndIsNeverRepeated(t *testing.T) {
	r := newAliasRig(t)
	for _, fault := range []contract.ProcessOutcome{cliFail(1, "error"), createEnded(contract.Timeout), createEnded(contract.Limit),
		createExited(0, ""), createExited(0, "not json\n")} {
		r.cli.Calls = nil
		r.cli.Faults["aliases-create"] = fault
		rc, isErr := r.createAlias(nil)
		wantEq(t, []any{rc["outcome"], rc["code"], rc["next_action"], rc["change"], isErr},
			[]any{"uncertain_write", "commit_unknown", "contact_operator", "unknown", true}, "fault")
		if _, has := rc["item_id"]; has {
			t.Error("an item id")
		}
		wantEq(t, r.aliasSteps(), []string{"mailboxes", "aliases-create"}, "no control read, no second create")
	}
	if _, has := r.cli.Items[fakecli.Ref{"S-1", "A-1"}]; has {
		t.Error("an item was made")
	}
}

func TestACreateResultThatDoesNotFitTheRequestIsAnUncertainWrite(t *testing.T) {
	r := newAliasRig(t)
	r.cli.AddItem(fakecli.SeedAlias("S-1", "A-5", "fixed"+fakecli.AliasSuffix, "enabled", []string{aliasMailbox}, nil))
	good := func(over map[string]any, drop string) map[string]any {
		m := map[string]any{"action": "created", "alias": "fixed" + fakecli.AliasSuffix, "count": 1, "dry_run": false, "ids": []any{"S-1/A-5"}, "kind": "alias"}
		for k, v := range over {
			m[k] = v
		}
		if drop != "" {
			delete(m, drop)
		}
		return m
	}
	bad := []map[string]any{good(map[string]any{"alias": "other" + fakecli.AliasSuffix}, ""), good(map[string]any{"alias": "fixed"}, ""),
		good(map[string]any{"alias": nil}, ""), good(nil, "alias"), good(map[string]any{"action": "updated"}, ""), good(map[string]any{"count": 2}, ""),
		good(map[string]any{"dry_run": true}, ""), good(map[string]any{"ids": []any{"S-2/A-5"}}, ""), good(map[string]any{"ids": []any{}}, ""),
		good(map[string]any{"ids": []any{"S-1/A-5", "S-1/A-6"}}, ""), good(map[string]any{"extra": 1}, "")}
	for _, doc := range bad {
		r.cli.Calls = nil
		r.cli.Faults["aliases-create"] = createReply(t, doc)
		rc, _ := r.createAlias(map[string]any{"prefix": "fixed"})
		wantEq(t, []any{rc["outcome"], rc["code"], rc["change"]}, []any{"uncertain_write", "commit_unknown", "unknown"}, "doc")
		wantEq(t, r.aliasSteps(), []string{"mailboxes", "aliases-create"}, "steps")
	}
	r.cli.Faults["aliases-create"] = createReply(t, good(nil, ""))
	rc, _ := r.createAlias(map[string]any{"prefix": "fixed"}) // the one that fits is proved by the control read
	wantEq(t, []any{rc["outcome"], rc["item_id"], rc["address"]}, []any{"ok", "A-5", "fixed" + fakecli.AliasSuffix}, "the good one")
}

// createRaising is a runner that panics when the create is asked for.
type createRaising struct {
	inner    *fakecli.Fake
	attempts int
}

func (c *createRaising) Run(spec contract.ProcessSpec) contract.ProcessOutcome {
	if fakecli.Verb(spec.Argv) == "aliases-create" {
		c.attempts++
		panic("boom")
	}
	return c.inner.Run(spec)
}

func (r *toolsRig) createServeWithRunner(runner contract.ProcessRunner) {
	r.t.Helper()
	r.serveWith(community.New(runner))
}

func TestAPortThatRaisesAfterTheWriteStartedIsAnUncertainWrite(t *testing.T) {
	r := newAliasRig(t)
	runner := &createRaising{inner: r.cli}
	r.createServeWithRunner(runner)
	rc, _ := r.createAlias(nil)
	wantEq(t, []any{rc["outcome"], rc["code"], rc["change"]}, []any{"uncertain_write", "commit_unknown", "unknown"}, "receipt")
	if runner.attempts != 1 {
		t.Errorf("%d attempts", runner.attempts)
	}
}

func TestAnAliasInAVaultWithoutTheCreateFlagIsRefusedBeforeTheBackend(t *testing.T) {
	r := newAliasRig(t)
	r.configure(with(aliasFlags(), map[string]any{"create": false}), nil)
	rc, isErr := r.createAlias(nil)
	wantEq(t, []any{rc["code"], rc["change"], isErr, len(r.cli.Calls)}, []any{"scope_denied", "none", true, 0}, "receipt")
}

func TestTheAuditLineNamesTheVaultAndTheNewIdAndNoAddressPrefixMailboxOrTitle(t *testing.T) {
	r := newAliasRig(t)
	r.createAlias(map[string]any{"prefix": aliasPrefix})
	lines := r.auditLines()
	if len(lines) != 1 {
		t.Fatalf("%d lines", len(lines))
	}
	line := lines[0]
	wantEq(t, []any{line["tool"], line["vault"], line["item_id"], line["outcome"], line["code"]}, []any{"create_alias", "work", "A-1", "ok", "none"}, "line")
	keys := []string{}
	for k := range line {
		keys = append(keys, k)
	}
	wantEq(t, createSorted(keys), createSorted([]string{"tool", "vault", "item_id", "outcome", "code", "time"}), "keys")
}

func TestTheAuditLineOfAnUncertainCreateHasTheIdOnlyWhenItIsKnown(t *testing.T) {
	r := newAliasRig(t)
	r.mutateTheNewAlias(map[string]any{"alias_status": "disabled"})
	r.createAlias(nil)
	r.cli.OnCall = nil
	r.cli.Faults["aliases-create"] = cliFail(1, "error")
	r.createAlias(nil)
	lines := r.auditLines()
	if len(lines) != 2 {
		t.Fatalf("%d lines", len(lines))
	}
	first, second := lines[0], lines[1]
	wantEq(t, []any{first["item_id"], first["outcome"], first["code"]}, []any{"A-1", "uncertain_write", "commit_unknown"}, "first")
	wantEq(t, []any{second["item_id"], second["outcome"], second["code"]}, []any{nil, "uncertain_write", "commit_unknown"}, "second")
	keys := []string{}
	for k := range first {
		keys = append(keys, k)
	}
	wantEq(t, createSorted(keys), createSorted([]string{"tool", "vault", "item_id", "outcome", "code", "time"}), "keys")
}

// ---- OutOfTime: the wall clock runs out while a step runs ----

// createAt makes the clock read 0 until the CLI is asked for verb, then now; the returned function puts it back.
func (r *toolsRig) createAt(verb string, now time.Duration) func() {
	var cur atomic.Int64
	r.clock.set(func() time.Duration { return time.Duration(cur.Load()) })
	r.cli.OnCall = func(v string) {
		if v == verb {
			cur.Store(int64(now))
		}
	}
	return func() { r.clock.set(nil); r.cli.OnCall = nil }
}

func newOutOfTimeRig(t *testing.T) *toolsRig {
	r := newAliasRig(t)
	r.seedAliases([3]string{"Z-1", "one" + fakecli.AliasSuffix, "enabled"})
	return r
}

func TestAMailboxListThatComesTooLateIsAResourceLimitAndNothingIsCreated(t *testing.T) {
	r := newOutOfTimeRig(t)
	for _, now := range []time.Duration{60 * time.Second, 1_000_000_000 * time.Second} {
		done := r.createAt("mailboxes", now)
		r.cli.Calls = nil
		rc, isErr := r.createAlias(nil)
		wantEq(t, []any{rc["outcome"], rc["code"], rc["change"], isErr, r.aliasSteps()}, []any{"unavailable", "resource_limit", "none", true, []string{"mailboxes"}}, "create")
		done()
		done = r.createAt("mailboxes", now)
		rc, _ = r.aliasTool("list_mailboxes", map[string]any{"vault": "work"})
		_, has := rc["mailboxes"]
		wantEq(t, []any{rc["code"], has}, []any{"resource_limit", false}, "list_mailboxes")
		done()
	}
	done := r.createAt("mailboxes", 59500*time.Millisecond) // half a second is left: in time
	defer done()
	if rc, _ := r.aliasTool("list_mailboxes", map[string]any{"vault": "work"}); rc["outcome"] != "ok" {
		t.Errorf("%v", rc)
	}
}

func TestAnItemThatIsReadTooLateIsNotSwitched(t *testing.T) {
	r := newOutOfTimeRig(t)
	for _, now := range []time.Duration{60 * time.Second, 1_000_000_000 * time.Second} {
		done := r.createAt("get", now)
		rc, _ := r.aliasTool("disable_alias", map[string]any{"vault": "work", "item_id": "Z-1"})
		wantEq(t, []any{rc["code"], rc["change"], len(r.cli.Writes())}, []any{"resource_limit", "none", 0}, "disable")
		done()
	}
	done := r.createAt("get", 59500*time.Millisecond)
	defer done()
	if rc, _ := r.aliasTool("disable_alias", map[string]any{"vault": "work", "item_id": "Z-1"}); rc["outcome"] != "ok" {
		t.Errorf("%v", rc)
	}
}

func TestAListingThatComesTooLateIsIncompleteNeverAList(t *testing.T) {
	r := newOutOfTimeRig(t)
	for _, now := range []time.Duration{60 * time.Second, 1_000_000_000 * time.Second} {
		done := r.createAt("list", now)
		rc, isErr := r.aliasTool("list_aliases", map[string]any{"vault": "work"})
		_, has := rc["items"]
		wantEq(t, []any{rc["outcome"], rc["code"], isErr, has}, []any{"incomplete", "resource_limit", true, false}, "listing")
		done()
	}
	done := r.createAt("list", 59500*time.Millisecond)
	defer done()
	if rc, _ := r.aliasTool("list_aliases", map[string]any{"vault": "work"}); rc["outcome"] != "ok" {
		t.Errorf("%v", rc)
	}
}

func TestAControlReadThatComesTooLateLeavesTheCreateUnproved(t *testing.T) {
	r := newOutOfTimeRig(t)
	done := r.createAt("get", 1_000_000_000*time.Second)
	defer done()
	rc, _ := r.createAlias(nil)
	wantEq(t, []any{rc["outcome"], rc["change"], rc["item_id"]}, []any{"uncertain_write", "unknown", "A-1"}, "receipt")
}

// ---- ThePortBehindTheCore: a port that is not the community adapter ----

// createScripted answers in order; a createPanic answer makes the port panic, a createNoResult one is an answer that is no result
// (Python's object() and None: a negative byte count, which the core's sanity check refuses).
type createScripted struct {
	answers  []any
	requests []contract.PortRequest
}

type createPanic struct{}

var createNoResult = contract.PortResult{ConsumedStdout: -1}

func (p *createScripted) Execute(req contract.PortRequest) contract.PortResult {
	p.requests = append(p.requests, req)
	answer := p.answers[0]
	p.answers = p.answers[1:]
	if _, boom := answer.(createPanic); boom {
		panic("boom")
	}
	return answer.(contract.PortResult)
}

func createOKResult(value any) contract.PortResult {
	return contract.PortResult{Completion: contract.QualifiedSuccess, Termination: contract.Exited, Contained: true, ConsumedStdout: 10,
		Value: value, Dispatch: contract.Started}
}

func createStrp(s string) *string { return &s }

func createAliasItem(address *string) contract.AliasItem {
	return contract.AliasItem{Type: "alias", State: "active", Alias: address, AliasStatus: createStrp("enabled"),
		AliasMailboxes: []string{aliasMailbox}, HasMailboxes: true}
}

var (
	createBoxes = func() contract.PortResult {
		return createOKResult([]contract.Mailbox{{Email: aliasMailbox, Default: true, Verified: true}})
	}
	createItemRead = func() contract.PortResult {
		return createOKResult(createAliasItem(createStrp("x" + fakecli.AliasSuffix)))
	}
	createCalls = []struct {
		name string
		args map[string]any
	}{{"create_alias", map[string]any{"title": aliasTitle}}, {"list_aliases", map[string]any{}}, {"list_mailboxes", map[string]any{}},
		{"disable_alias", map[string]any{"item_id": "A-1"}}, {"enable_alias", map[string]any{"item_id": "A-1"}}}
)

func (r *toolsRig) createCall(name string, args map[string]any) (msg, bool) {
	return r.aliasTool(name, with(args, map[string]any{"vault": "work"}))
}

func TestAReadStepWhosePortRaisesOrAnswersWithNoResultIsUpstreamUnavailableAndChangesNothing(t *testing.T) {
	r := newAliasRig(t)
	for _, answer := range []any{createPanic{}, createNoResult} {
		for _, c := range createCalls {
			port := &createScripted{answers: []any{answer}}
			r.serveWith(port)
			rc, isErr := r.createCall(c.name, c.args)
			change, has := rc["change"]
			if !has {
				change = "none"
			}
			wantEq(t, []any{rc["outcome"], rc["code"], change, isErr, len(port.requests)}, []any{"unavailable", "upstream_unavailable", "none", true, 1}, c.name)
		}
	}
}

func TestAReadStepThatEndsInAnErrorTheContractDoesNotKnowIsUpstreamUnavailable(t *testing.T) {
	r := newAliasRig(t)
	for _, c := range createCalls {
		r.serveWith(&createScripted{answers: []any{contract.PortResult{Completion: contract.QualifiedError, Termination: contract.Exited,
			Contained: true, ErrorClass: createStrp("some_class"), Dispatch: contract.Started}}})
		rc, _ := r.createCall(c.name, c.args)
		change, has := rc["change"]
		if !has {
			change = "none"
		}
		wantEq(t, []any{rc["code"], change}, []any{"upstream_unavailable", "none"}, c.name)
	}
}

func TestAWriteThatGetsNoResultBackIsAnUncertainWrite(t *testing.T) {
	r := newAliasRig(t)
	for _, answer := range []any{createPanic{}, createNoResult} {
		r.serveWith(&createScripted{answers: []any{createBoxes(), answer}})
		rc, _ := r.createAlias(nil)
		wantEq(t, []any{rc["outcome"], rc["code"], rc["change"]}, []any{"uncertain_write", "commit_unknown", "unknown"}, "create")
		r.serveWith(&createScripted{answers: []any{createItemRead(), answer}})
		r.seedAliases([3]string{"A-1", "one" + fakecli.AliasSuffix, "enabled"})
		rc, _ = r.aliasTool("disable_alias", map[string]any{"vault": "work", "item_id": "A-1"})
		wantEq(t, []any{rc["outcome"], rc["code"], rc["change"]}, []any{"uncertain_write", "commit_unknown", "unknown"}, "disable")
	}
}

func TestACreateThatNamesNoAddressOrNoItemIsNeverCalledOk(t *testing.T) {
	r := newAliasRig(t)
	id := func(s string) *string { return &s }
	for _, c := range []struct {
		itemID *string
		value  any
		known  bool
	}{{id("A-1"), nil, true}, {id("A-1"), "5", true}, {id("A-1"), contract.AliasCreated{}, true},
		{nil, contract.AliasCreated{Address: "x" + fakecli.AliasSuffix}, false}, {id("a\nb"), contract.AliasCreated{Address: "x" + fakecli.AliasSuffix}, false}} {
		made := createOKResult(c.value)
		made.ItemID = c.itemID
		r.serveWith(&createScripted{answers: []any{createBoxes(), made, createItemRead()}})
		rc, _ := r.createAlias(nil)
		wantEq(t, []any{rc["outcome"], rc["code"], rc["change"]}, []any{"uncertain_write", "commit_unknown", "unknown"}, "receipt")
		_, hasID := rc["item_id"]
		_, hasAddress := rc["address"]
		wantEq(t, []any{hasID, hasAddress}, []any{c.known, false}, "what the receipt names")
	}
}

func TestACreateThatThePortProvedIsCalledOkOnlyAfterTheControlRead(t *testing.T) {
	r := newAliasRig(t)
	made := createOKResult(contract.AliasCreated{Address: "x" + fakecli.AliasSuffix})
	made.ItemID = createStrp("A-1")
	r.serveWith(&createScripted{answers: []any{createBoxes(), made, createItemRead()}})
	rc, _ := r.createAlias(nil)
	wantEq(t, []any{rc["outcome"], rc["item_id"], rc["address"], rc["mailbox"], rc["change"]},
		[]any{"ok", "A-1", "x" + fakecli.AliasSuffix, aliasMailbox, "made"}, "receipt")
	r.serveWith(&createScripted{answers: []any{createBoxes(), made, createOKResult(createAliasItem(nil))}})
	if rc, _ = r.createAlias(nil); rc["outcome"] != "uncertain_write" {
		t.Errorf("%v", rc)
	}
}

// not translated: TestAFailureOfTheCoreItselfAfterTheWriteWasStartedIsAnUncertainWrite (Python patches the private _write_triple
// to raise; the Go core has no such seam, and a panic of the port itself is covered by TestAWriteThatGetsNoResultBackIsAnUncertainWrite).

func TestAWriteThePortSaysWasNotStartedChangedNothing(t *testing.T) {
	r := newAliasRig(t)
	refused := contract.PortResult{Completion: contract.Unclassified, Termination: contract.SpawnFailed, Dispatch: contract.NotStarted}
	r.serveWith(&createScripted{answers: []any{createBoxes(), refused}})
	rc, _ := r.createAlias(nil)
	wantEq(t, []any{rc["outcome"], rc["code"], rc["change"]}, []any{"unavailable", "upstream_unavailable", "none"}, "receipt")
}
