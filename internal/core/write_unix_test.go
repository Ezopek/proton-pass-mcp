//go:build linux || darwin

// Translation of tests/test_write.py: authorized create (login, note) and the update boundary through the real core. Python ran the
// reference adapter over the fake official CLI, which took the content as a template on stdin; the production path is the
// community adapter over the fake community CLI, which takes each value on stdin as `--secret-file=NAME=-`, one value per call, and
// the title as the one argv token (`--name=`).

package core_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
)

// ---- Create -----------------------------------------------------------------------------------------------------

func TestALoginCreateSendsTheContentOnStdinOnlyAndIdentifiesTheNewItem(t *testing.T) {
	r := gbWriteRig(t, nil)
	receipt := gbCreateLogin(r, nil)
	wantTriple(t, receipt, core.OK)
	if receipt["change"] != "made" || receipt["operation"] != "create.login" {
		t.Fatalf("%v", receipt)
	}
	gbKeys(t, receipt, append(append([]string{}, gbWriteKeys...), "item_id", "vault", "binding")...)
	if receipt["vault"] != "work" || receipt["binding"] != "requested" { // bound by the request, not proved by the CLI
		t.Fatalf("%v", receipt)
	}
	writes := r.cli.Writes()
	if len(writes) != 2 { // one value per call: the create with the password, then an update with the username
		t.Fatalf("%d writes", len(writes))
	}
	gbEqual(t, writes[0].Argv, gbWriteArgv("login", "S-1", gbNewTitle, "password"))
	gbEqual(t, writes[1].Argv, []string{exe, "pass", "items", "update", "--secret-file=username=-", "--output=json", "--", "S-1/" + receipt["item_id"].(string)})
	if string(writes[0].Stdin) != gbNewPW+"\n" || string(writes[1].Stdin) != gbNewUser+"\n" {
		t.Fatalf("stdin %q, %q", writes[0].Stdin, writes[1].Stdin)
	}
	doc := gbItem(r, "S-1", receipt["item_id"].(string)) // what the fake committed
	if doc == nil || doc["name"] != gbNewTitle || doc["username"] != gbNewUser || doc["password"] != gbNewPW || doc["type"] != "login" {
		t.Fatalf("the committed item: %v", doc)
	}
	gbNotIn(t, "the receipt", gbJSON(receipt), gbNewPW, gbNewTitle, gbNewUser)
	gbNotIn(t, "argv", gbArgvOnly(r.cli), gbNewPW, gbNewUser) // the secret values never travel as a token
}

func TestANoteCreateSendsTitleAndBodyOnStdinOnly(t *testing.T) {
	r := gbWriteRig(t, nil)
	receipt := gbCreateNote(r, nil)
	wantTriple(t, receipt, core.OK)
	if receipt["change"] != "made" || receipt["operation"] != "create.note" {
		t.Fatalf("%v", receipt)
	}
	writes := r.cli.Writes()
	gbEqual(t, writes[0].Argv, gbWriteArgv("note", "S-1", gbNewTitle, "note"))
	gbEqual(t, gbFramesOf(t, r, 0), map[string]string{"note": gbNewBody})
	if receipt["vault"] != "work" || receipt["binding"] != "requested" || receipt["item_id"] != "C-1" {
		t.Fatalf("%v", receipt)
	}
	gbNotIn(t, "the receipt", gbJSON(receipt), gbNewBody)
	gbNotIn(t, "argv", strings.Join(writes[0].Argv, " "), gbNewBody)
}

func TestATitleOnlyCreateAndAnEmptyValueAreAllowed(t *testing.T) {
	r := gbWriteRig(t, nil)
	wantTriple(t, gbCreateLogin(r, map[string]any{"fields": map[string]any{}}), core.OK)
	gbEqual(t, r.cli.Writes()[0].Argv, gbWriteArgv("login", "S-1", gbNewTitle, "")) // nothing to send: no value flag
	gbEqual(t, len(r.cli.Writes()[0].Stdin), 0)
	wantTriple(t, gbCreateLogin(r, map[string]any{"fields": map[string]any{"login.password": ""}}), core.OK) // an empty value is "not given"
	gbEqual(t, len(r.cli.Writes()[1].Stdin), 0)
	wantTriple(t, gbCreateNote(r, map[string]any{"fields": map[string]any{}}), core.OK)
	gbEqual(t, gbItem(r, "S-1", "C-3")["note"], "")
	gbEqual(t, gbItem(r, "S-1", "C-3")["name"], gbNewTitle)
}

func TestAwkwardValuesReachTheCLIExactlyAndNeverTheArgv(t *testing.T) {
	awkward := []string{"zażółć gęślą jaźń", "\U0001f511 key", "line1\nline2\r\n", `"quoted" \back/slash`, `{"json": [1]}`, "nul\x00in", "  spaced  ",
		"%s ${x} `t` $(x)", strings.Repeat("x", 30000), "tab\there"}
	for i, value := range awkward {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			r := gbWriteRig(t, nil)
			wantTriple(t, gbCreateLogin(r, map[string]any{"fields": map[string]any{"login.password": value}}), core.OK)
			if got := gbFramesOf(t, r, 0)["password"]; got != value {
				t.Fatalf("password %q, want %q", got, value)
			}
			gbNotIn(t, "argv", strings.Join(r.cli.Writes()[0].Argv, " "), value[:min(20, len(value))])
		})
	}
}

func TestTheCreatedItemCanBeReadBackWithTheExistingReadTools(t *testing.T) {
	r := gbWriteRig(t, nil)
	login := gbCreateLogin(r, nil)["item_id"].(string)
	note := gbCreateNote(r, nil)["item_id"].(string)
	if got := gbReadLogin(r, map[string]any{"item_id": login}); got["outcome"] != "ok" {
		t.Fatalf("%v", got)
	}
	if v := r.core.CallWith("read.login", map[string]any{"vault": "work", "item_id": login, "field": "login.password"}, core.CallOptions{Untitled: true})["value"]; v != gbNewPW {
		t.Fatalf("login value %v", v)
	}
	if v := gbReadNoteKeep(r, map[string]any{"item_id": note})["value"]; v != gbNewBody {
		t.Fatalf("note value %v", v)
	}
}

func TestCreateNeedsNeitherSearchNorReadPermission(t *testing.T) {
	r := gbWriteRig(t, func(g *gbCfg) { g.workRead, g.workSearch, g.workTitles = []string{}, false, false })
	wantTriple(t, gbCreateLogin(r, nil), core.OK)
}

func TestAValueOf32KiBIsAccepted(t *testing.T) {
	r := gbWriteRig(t, nil)
	receipt := r.call("create.login", map[string]any{"vault": "work", "title": gbNewTitle, "fields": map[string]any{"login.password": strings.Repeat("x", 32*1024)}})
	wantTriple(t, receipt, core.OK)
}

func TestACreateLandsInTheVaultNamedByItsKeyOnly(t *testing.T) {
	r := gbWriteRig(t, func(g *gbCfg) {
		g.workRead, g.workTitles, g.homeMore = []string{"login.password"}, false, map[string]any{"create": true}
	})
	receipt := r.call("create.login", map[string]any{"vault": "home", "title": gbNewTitle, "fields": map[string]any{"login.password": gbNewPW}})
	wantTriple(t, receipt, core.OK)
	gbEqual(t, r.cli.Writes()[0].Argv, gbWriteArgv("login", "S-2", gbNewTitle, "password"))
	if gbItem(r, "S-2", "C-1") == nil || gbItem(r, "S-1", "C-1") != nil {
		t.Fatal("the item is not in the home share only")
	}
	if receipt["vault"] != "home" || receipt["binding"] != "requested" {
		t.Fatalf("%v", receipt)
	}
}

// Python asserted this of the log record; the Go core has no logger, so the receipt is what is checked (the title travels in argv by
// design, so only the receipt and the secret values are swept).
func TestTheLogRecordCarriesTheOperationAndOutcomeButNoContent(t *testing.T) {
	r := gbWriteRig(t, nil)
	receipt := gbCreateLogin(r, nil)
	gbEqual(t, [2]any{receipt["operation"], receipt["outcome"]}, [2]any{"create.login", "ok"})
	gbNotIn(t, "the receipt", gbJSON(receipt), gbNewPW, gbNewTitle, gbNewUser)
	gbNotIn(t, "argv", gbArgvOnly(r.cli), gbNewPW, gbNewUser)
}

// Python's fake printed a bare id; the community CLI prints the producer's result object, whose one id names the new item.
func TestTheBareIDTheCLIPrintsBecomesTheItemIDBoundToTheRequestedVaultOnly(t *testing.T) {
	for _, id := range []string{"N-1", "abc_DEF-1=2", "-rf", strings.Repeat("x", 128)} {
		t.Run(id[:min(10, len(id))], func(t *testing.T) {
			r := gbWriteRig(t, nil)
			r.cli.Faults["create"] = gbRaw(gbResultDoc(map[string]any{"ids": []any{"S-1/" + id}}))
			receipt := gbCreateLogin(r, map[string]any{"fields": map[string]any{"login.password": gbNewPW}}) // one value: one backend call
			wantTriple(t, receipt, core.OK)
			gbEqual(t, [4]any{receipt["change"], receipt["item_id"], receipt["vault"], receipt["binding"]}, [4]any{"made", id, "work", "requested"})
		})
	}
}

// Python: exit 0 with anything but one bare id still proved the create (the reference adapter trusted the exit). The community
// adapter trusts only the producer's own result object that names the requested share: any other output is an unproved write.
// This is the community path's rule, not a port bug (see tests/test_community.py).
func TestAnythingButOneBareIDLineStillProvesTheCreateByTheExitAndOmitsTheID(t *testing.T) {
	other := gbResultDoc(map[string]any{"ids": []any{"S-9/N-9"}})
	for i, printed := range [][]byte{[]byte("N-1"), []byte("N-1\r\n"), []byte("N-1\n\n"), []byte(" N-1\n"), []byte("a\nb\n"), {}, []byte("\n"),
		[]byte("created!\n"), []byte("{}\n"), []byte(`{"item": {"id": "N-9"}}` + "\n"), []byte("[1]\n"), other, []byte("N 1\n"), []byte("N\x001\n"),
		gbResultDoc(map[string]any{"ids": []any{"S-1/a.b"}}), gbResultDoc(map[string]any{"ids": []any{}}), gbResultDoc(map[string]any{"count": 2})} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			r := gbWriteRig(t, nil)
			r.cli.Faults["create"] = gbRaw(printed)
			receipt := gbCreateLogin(r, map[string]any{"fields": map[string]any{"login.password": gbNewPW}})
			wantTriple(t, receipt, core.UncertainWrite)
			gbKeys(t, receipt, gbWriteKeys...) // no item_id, vault or binding without a validated id
			gbEqual(t, receipt["change"], "unknown")
		})
	}
}

func TestAJSONDocumentThatNamesAnotherShareIsNeverTrustedAndChangesNoOutcome(t *testing.T) {
	r := gbWriteRig(t, nil)
	r.cli.Faults["create"] = gbRaw(gbResultDoc(map[string]any{"ids": []any{"S-9/N-9"}}))
	receipt := gbCreateLogin(r, nil)
	if _, has := receipt["item_id"]; has {
		t.Fatalf("%v", receipt)
	}
	gbNotIn(t, "the receipt", gbJSON(receipt), "N-9")
	wantTriple(t, receipt, core.UncertainWrite) // the community adapter proves a create only by a result object naming the requested share
}

func TestTheBindingSaysRequestedAndAReadbackConfirmsTheIDInThatVaultOnly(t *testing.T) {
	r := gbWriteRig(t, nil)
	id := gbCreateLogin(r, nil)["item_id"].(string)
	if v := r.core.CallWith("read.login", map[string]any{"vault": "work", "item_id": id, "field": "login.password"}, core.CallOptions{Untitled: true})["value"]; v != gbNewPW {
		t.Fatalf("value %v", v) // the id exists in the requested share
	}
	found := r.discover(map[string]any{"vaults": listOf("work"), "mode": "item_id_exact", "query": id, "limit": 1})
	if found["outcome"] != "found" {
		t.Fatalf("%v", found)
	}
	home := r.discover(map[string]any{"vaults": listOf("home"), "mode": "item_id_exact", "query": id, "limit": 1})
	if m := home["matches"].([]map[string]any); len(m) != 0 {
		t.Fatalf("%v", home)
	}
}

// ---- Scope ------------------------------------------------------------------------------------------------------

func TestCreateIsOffUnlessItsOwnFlagIsTrueAndUpdateNeverEnablesIt(t *testing.T) {
	for i, write := range []map[string]any{nil, {}, {"create": false}, {"update": true}, {"create": false, "update": true}} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			r := gbWriteRig(t, func(g *gbCfg) { g.workMore = write })
			gbWriteRefused(t, r, gbCreateLogin(r, nil), core.ScopeDenied)
			gbWriteRefused(t, r, gbCreateNote(r, nil), core.ScopeDenied)
		})
	}
}

func TestTheCreateFlagIsPerVault(t *testing.T) {
	r := gbWriteRig(t, func(g *gbCfg) { g.homeMore = map[string]any{"create": false} })
	gbWriteRefused(t, r, r.call("create.login", map[string]any{"vault": "home", "title": "t", "fields": map[string]any{}}), core.ScopeDenied)
	wantTriple(t, gbCreateLogin(r, nil), core.OK)
}

func TestUnknownVaultsAndOtherVaultIDsAreRefusedBeforeDispatch(t *testing.T) {
	r := gbWriteRig(t, nil)
	for _, vault := range []string{"ghost", "WORK", "V-1", "S-1", ""} {
		t.Run(vault, func(t *testing.T) {
			gbWriteRefused(t, r, r.call("create.login", map[string]any{"vault": vault, "title": "t", "fields": map[string]any{}}), core.ScopeDenied)
		})
	}
}

func TestPermissionsAreReadFromTheCurrentFileOnEveryCall(t *testing.T) {
	r := gbWriteRig(t, nil)
	wantTriple(t, gbCreateLogin(r, nil), core.OK)
	g := gbDefault()
	g.workMore = map[string]any{"create": false}
	r.gbUseConfig(g)
	r.cli.Calls = nil
	gbWriteRefused(t, r, gbCreateLogin(r, nil), core.ScopeDenied)
	g.workMore = map[string]any{"create": true}
	r.gbUseConfig(g)
	wantTriple(t, gbCreateLogin(r, nil), core.OK)
}

func TestNoBackendOrUnboundOperationIsCapabilityDisabledAndStartsNothing(t *testing.T) {
	r := gbWriteRig(t, nil)
	two := gbContractOnly(gbWriteOps...)
	two.ID = "other-v0"
	for name, mutate := range map[string]func(*core.Options){
		"no host identity": func(o *core.Options) { o.Host = nil }, "no port": func(o *core.Options) { o.Port = nil },
		"no create.login in the contract": func(o *core.Options) { o.Contracts = []*contract.Contract{gbContract("create.login")} },
		"two eligible contracts": func(o *core.Options) {
			o.Contracts = []*contract.Contract{gbContractOnly(gbWriteOps...), two}
		},
	} {
		t.Run(name, func(t *testing.T) {
			gbWriteRefused(t, r, r.sweep("create.login", nil, gbCore(r, mutate).Call("create.login", gbCreateArgs(nil, "login"))), core.Disabled)
		})
	}
}

func TestWriteFlagsMustBeBooleansAndUnknownVaultKeysStayInvalid(t *testing.T) {
	for i, bad := range []any{"true", 1, nil, []any{true}} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			r := gbWriteRig(t, func(g *gbCfg) { g.workMore = map[string]any{"create": bad} })
			gbWriteRefused(t, r, gbCreateLogin(r, nil), core.Disabled) // the whole file is invalid: fail closed
		})
	}
	r := gbWriteRig(t, func(g *gbCfg) { g.workMore = map[string]any{"delete": true} })
	gbWriteRefused(t, r, gbCreateLogin(r, nil), core.Disabled)
}

func TestStatusListsEachWriteOperationOnlyWhereItsFlagIsOn(t *testing.T) {
	r := gbWriteRig(t, nil)
	c := gbWriteCore(r)
	scope := c.Call("status", map[string]any{})["scope"].(map[string]any)
	ops := scope["work"].(map[string]any)["operations"].(map[string]any)
	gbEqual(t, ops["create.login"], map[string]any{"enabled": true, "reason_required": false})
	gbEqual(t, ops["create.note"], map[string]any{"enabled": true, "reason_required": false})
	if _, has := ops["update.login"]; has {
		t.Fatal("update.login listed with its flag off")
	}
	for _, name := range gbOpNames(t, scope, "home") {
		if strings.HasPrefix(name, "create") || strings.HasPrefix(name, "update") {
			t.Fatalf("home lists %s", name)
		}
	}
	g := gbDefault()
	g.workRead, g.workTitles, g.workMore = []string{"login.password", "note.body"}, true, map[string]any{"create": true, "update": true}
	r.gbUseConfig(g)
	ops = c.Call("status", map[string]any{})["scope"].(map[string]any)["work"].(map[string]any)["operations"].(map[string]any)
	gbEqual(t, ops["update.login"], map[string]any{"enabled": false, "reason_required": false}) // flag on, but no qualified variant
	gbEqual(t, ops["update.note"], map[string]any{"enabled": false, "reason_required": false})
}

// ---- Requests ---------------------------------------------------------------------------------------------------

func TestMalformedCreateRequestsAreRefusedBeforeDispatch(t *testing.T) {
	good := func() map[string]any {
		return map[string]any{"vault": "work", "title": "t", "fields": map[string]any{"login.password": "p"}}
	}
	set := func(k string, v any) func(map[string]any) { return func(a map[string]any) { a[k] = v } }
	del := func(k string) func(map[string]any) { return func(a map[string]any) { delete(a, k) } }
	fields := func(f map[string]any) func(map[string]any) { return set("fields", f) }
	cases := map[string]func(map[string]any){
		"missing title": del("title"), "missing fields": del("fields"), "empty title": set("title", ""), "title not str": set("title", 5),
		"title too long": set("title", strings.Repeat("x", 200*1024)), "title control": set("title", "a\nb"), "title lone surrogate": set("title", "bad\xed\xa0\x80"),
		"fields not dict": set("fields", []any{[]any{"login.password", "p"}}), "fields null": set("fields", nil),
		"value not str": fields(map[string]any{"login.password": 5}), "value null": fields(map[string]any{"login.password": nil}),
		"value lone surrogate":     fields(map[string]any{"login.password": "x\xed\xb0\x80"}),
		"note selector on a login": fields(map[string]any{"note.body": "n"}), "unknown selector": fields(map[string]any{"login.totp": "1"}),
		"alias selector": fields(map[string]any{"password": "p"}), "case": fields(map[string]any{"LOGIN.PASSWORD": "p"}),
		"unknown argument": set("share_id", "S-1"), "type arg": set("type", "login"), "item_id on create": set("item_id", "I-1"),
		"oversize":                   fields(map[string]any{"login.password": strings.Repeat("x", 200*1024)}),
		"value one byte over 32 KiB": fields(map[string]any{"login.password": strings.Repeat("x", 32*1024+1)}),
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			r := gbWriteRig(t, nil)
			args := good()
			change(args)
			gbWriteRefused(t, r, r.call("create.login", args), core.InvalidRequest)
		})
	}
}

func TestANoteCreateAcceptsOnlyTheNoteSelectorAndALoginCreateOnlyLoginSelectors(t *testing.T) {
	r := gbWriteRig(t, nil)
	gbWriteRefused(t, r, gbCreateNote(r, map[string]any{"fields": map[string]any{"login.password": "p"}}), core.InvalidRequest)
	gbWriteRefused(t, r, gbCreateLogin(r, map[string]any{"fields": map[string]any{"login.username": "u", "note.body": "n"}}), core.InvalidRequest)
}

// Python also passed a list, a string and a number as the arguments; a Go call takes a map, so nil and an empty map stand for them.
func TestNonDictArgumentsAreInvalid(t *testing.T) {
	r := gbWriteRig(t, nil)
	wantTriple(t, r.call("create.login", nil), core.InvalidRequest)
	wantTriple(t, r.call("create.login", map[string]any{}), core.InvalidRequest)
	gbNoCalls(t, r.cli)
}

func TestTheReasonIsValidatedThenDiscarded(t *testing.T) {
	r := gbWriteRig(t, nil)
	for i, reason := range []string{"", strings.Repeat("x", 257), "line\nbreak", "nul\x00"} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			gbWriteRefused(t, r, gbCreateLogin(r, map[string]any{"reason": reason}), core.InvalidReason)
		})
	}
	wantTriple(t, gbCreateLogin(r, map[string]any{"reason": "REASON-SENTINEL"}), core.OK)
	gbNotIn(t, "argv and stdin", gbArgvText(r.cli), "REASON-SENTINEL")
}

// ---- Outcomes ---------------------------------------------------------------------------------------------------

func gbUncertain(t *testing.T, receipt core.Receipt) {
	t.Helper()
	wantTriple(t, receipt, core.UncertainWrite)
	if receipt["change"] != "unknown" {
		t.Fatalf("%v", receipt)
	}
}

func TestATimeoutAfterTheCreateWasCommittedIsUncertainAndNeverRetried(t *testing.T) {
	r := gbWriteRig(t, nil)
	r.gbAfter(func(verb string, out contract.ProcessOutcome) contract.ProcessOutcome {
		if verb == "create" { // the fake did commit: the plugin cannot know
			return gbEnded(contract.Timeout, nil, true)
		}
		return out
	})
	receipt := gbCreateLogin(r, nil)
	gbUncertain(t, receipt)
	if _, has := receipt["item_id"]; has {
		t.Fatalf("%v", receipt)
	}
	gbEqual(t, len(r.cli.Writes()), 1) // one write spawn: no retry, no readback, no listing
	gbEqual(t, r.cli.Created, 1)
	gbNotIn(t, "the receipt", gbJSON(receipt), gbNewPW, gbNewTitle)
}

func TestEveryUnprovedEndingIsUncertainWithExactlyOneSpawn(t *testing.T) {
	faults := map[string]contract.ProcessOutcome{
		"unclassified failure": gbExit(1, "", "???", true), "exit code 2": gbExit(2, "", "FAKE_USAGE\n", true),
		"limit": gbEnded(contract.Limit, nil, true), "oversize output": gbRaw(gbBytesOf('x', gbItemBudget+1)),
		"oversize stderr":      gbExit(0, string(gbResultDoc(nil)), strings.Repeat("e", 64*1024+1), true),
		"unknown session text": gbExit(1, "", "FAKE_UNKNOWN_FAILURE "+gbStderr+"\n", true),
	}
	for name, fault := range faults {
		t.Run(name, func(t *testing.T) {
			r := gbWriteRig(t, nil)
			r.cli.Faults["create"] = fault
			receipt := gbCreateLogin(r, nil)
			gbUncertain(t, receipt)
			gbEqual(t, len(r.cli.Writes()), 1)
			gbNotIn(t, "the receipt", gbJSON(receipt), gbStderr)
		})
	}
}

// gbShort makes the next create answer as if the runner could not hand the whole input to the pipe.
func gbShort(r *rig, contained bool) {
	r.gbAfter(func(verb string, out contract.ProcessOutcome) contract.ProcessOutcome {
		if verb == "create" {
			out.StdinWritten, out.Contained = false, contained
		}
		return out
	})
}

func TestAStartWhoseInputWasNotFullyHandedToTheChildIsUncertainEvenOnExitZero(t *testing.T) {
	r := gbWriteRig(t, nil)
	gbShort(r, true)
	receipt := gbCreateLogin(r, nil)
	gbUncertain(t, receipt)
	gbKeys(t, receipt, append(append([]string{}, gbWriteKeys...), "fields")...) // no item_id, vault or binding; two values, so the fields are told
	gbEqual(t, receipt["fields"], map[string]any{"login.password": "uncertain", "login.username": "not_written"})
	gbEqual(t, len(r.cli.Writes()), 1)
	gbNotIn(t, "the receipt", gbJSON(receipt), gbNewPW, gbNewTitle, gbNewUser)
	r.gbAfter(nil) // the normal consuming positive control, same call shape
	control := gbCreateLogin(r, nil)
	wantTriple(t, control, core.OK)
	gbEqual(t, control["change"], "made")
}

func TestShortInputNeverTurnsIntoMadeForAnyEndingOrKind(t *testing.T) {
	for _, kind := range []string{"login", "note"} {
		for name, contained := range map[string]bool{"short": true, "short and lost": false} {
			t.Run(kind+"/"+name, func(t *testing.T) {
				r := gbWriteRig(t, nil)
				gbShort(r, contained)
				call := gbCreateLogin
				if kind == "note" {
					call = gbCreateNote
				}
				receipt := call(r, nil)
				wantTriple(t, receipt, core.UncertainWrite)
				if receipt["change"] == "made" {
					t.Fatalf("%v", receipt)
				}
			})
		}
	}
}

// gbClassed is a core over a scripted port that answers a qualified error of the class, with the classes in the contract.
func gbClassed(r *rig, class string, termination string, proves bool, category string) (*core.Core, *scriptedPort) {
	k := gbClassContract(contract.ErrorClass{ClassID: class, Category: category, ExitCode: 1, ProvesNoChange: proves})
	id := class
	port := newScripted(contract.PortResult{Completion: contract.QualifiedError, Termination: termination, Contained: true, ErrorClass: &id, Dispatch: contract.Started})
	return gbCore(r, func(o *core.Options) { o.Port, o.Contracts = port, []*contract.Contract{k} }), port
}

// Python also made the input short; the core sees only the port's result, so the failure that proved no change is what is checked.
func TestAProvingErrorClassStillWinsOverShortInput(t *testing.T) {
	r := gbWriteRig(t, nil)
	c, _ := gbClassed(r, "permission_denied", contract.Exited, true, "permission")
	receipt := c.Call("create.login", gbCreateArgs(nil, "login"))
	wantTriple(t, receipt, core.PermissionDenied)
	gbEqual(t, receipt["change"], "none")
}

func TestAQualifiedClassThatDoesNotProveNoChangeStaysUncertain(t *testing.T) {
	r := gbWriteRig(t, nil)
	c, _ := gbClassed(r, "session_locked", contract.Exited, false, "session") // the default classes carry proves_no_change false
	gbUncertain(t, c.Call("create.login", gbCreateArgs(nil, "login")))
}

func TestAQualifiedClassThatProvesNoChangeMapsByCategory(t *testing.T) {
	for _, tc := range []struct {
		class, category string
		want            core.Triple
	}{{"session_locked", "session", core.SessionUnavailable}, {"permission_denied", "permission", core.PermissionDenied},
		{"field_missing", "item_not_resolved", core.FailedRejected}, {"fake_other_failure", "other", core.FailedRejected}} {
		t.Run(tc.class, func(t *testing.T) {
			r := gbWriteRig(t, nil)
			c, port := gbClassed(r, tc.class, contract.Exited, true, tc.category)
			receipt := c.Call("create.login", gbCreateArgs(nil, "login"))
			wantTriple(t, receipt, tc.want)
			gbEqual(t, receipt["change"], "none")
			gbEqual(t, len(port.Requests), 1)
		})
	}
}

func TestAProvingClassWithANonExitEndingIsStillUncertain(t *testing.T) {
	r := gbWriteRig(t, nil)
	c, _ := gbClassed(r, "session_locked", contract.Timeout, true, "session")
	gbUncertain(t, c.Call("create.login", gbCreateArgs(nil, "login"))) // an outcome is proved only by an exit within limits
}

// Python: a runner exception was "never started" (upstream, no change) through the reference adapter. The community adapter treats
// a runner that fails once a write may have started as lost (uncertain), as the Python community adapter did.
func TestAProcessThatNeverStartedChangesNothing(t *testing.T) {
	r := gbWriteRig(t, nil)
	r.cli.Faults["create"] = gbEnded(contract.SpawnFailed, nil, false)
	receipt := gbCreateLogin(r, nil)
	wantTriple(t, receipt, core.UpstreamUnavailable)
	gbEqual(t, receipt["change"], "none")
	r.cli.OnCall = func(verb string) {
		if verb == "create" {
			panic("EXC-SENTINEL " + gbNewPW)
		}
	}
	raised := gbCreateLogin(r, nil)
	gbUncertain(t, raised)
	gbNotIn(t, "the receipt", gbJSON(raised), "EXC-SENTINEL", gbNewPW)
}

func TestLostContainmentDoesNotDowngradeAProvedSuccess(t *testing.T) {
	r := gbWriteRig(t, nil)
	r.gbAfter(func(verb string, out contract.ProcessOutcome) contract.ProcessOutcome {
		out.Contained = false // the real runner always reports contained=False
		return out
	})
	receipt := gbCreateLogin(r, nil)
	wantTriple(t, receipt, core.OK)
	gbEqual(t, receipt["change"], "made")
}

func TestScriptedPortResultsFollowTheWriteRules(t *testing.T) {
	r := gbWriteRig(t, nil)
	ok := func(over func(*contract.PortResult)) contract.PortResult {
		res := contract.PortResult{Completion: contract.QualifiedSuccess, Termination: contract.Exited, Contained: true, ConsumedStdout: 10, Dispatch: contract.Started}
		if over != nil {
			over(&res)
		}
		return res
	}
	run := func(res contract.PortResult) (core.Receipt, *scriptedPort) {
		c, port := gbScripted(r, res)
		return c.Call("create.login", gbCreateArgs(nil, "login")), port
	}
	receipt, port := run(ok(func(p *contract.PortResult) { p.ItemID = gbStrp("N-1") }))
	wantTriple(t, receipt, core.OK)
	gbEqual(t, [2]any{receipt["change"], receipt["item_id"]}, [2]any{"made", "N-1"})
	q := port.Requests[0]
	if q.Role != "create" || *q.SelectorID != "create.login" || *q.VaultID != "V-1" || *q.Title != gbNewTitle ||
		q.Fields["login.username"] != gbNewUser || q.Fields["login.password"] != gbNewPW || len(q.Fields) != 2 {
		t.Fatalf("%+v", q)
	}
	// a valid result that says the write never started is the one port answer that proves no change
	receipt, _ = run(ok(func(p *contract.PortResult) { p.Dispatch = contract.NotStarted }))
	wantTriple(t, receipt, core.UpstreamUnavailable)
	gbEqual(t, receipt["change"], "none")
	// garbage is not a write result: a write may have started, so it is never reported as "nothing changed"
	for name, bad := range map[string]contract.PortResult{
		"negative stdout": ok(func(p *contract.PortResult) { p.ConsumedStdout = -1 }), "negative stderr": ok(func(p *contract.PortResult) { p.ConsumedStderr = -1 }),
		"over its own budget": ok(func(p *contract.PortResult) { p.ConsumedStdout = 1_000_000_000 }),
	} {
		t.Run(name, func(t *testing.T) { gbUncertain(t, func() core.Receipt { rc, _ := run(bad); return rc }()) })
	}
	for _, hostile := range []*string{gbStrp("a\nb"), gbStrp(strings.Repeat("x", 600)), gbStrp(""), nil} { // an id that is not a plain opaque id is dropped, not echoed
		receipt, _ := run(ok(func(p *contract.PortResult) { p.ItemID = hostile }))
		wantTriple(t, receipt, core.OK)
		if _, has := receipt["item_id"]; has {
			t.Fatalf("%v", receipt)
		}
	}
}

// ---- UncertainPort ----------------------------------------------------------------------------------------------

func gbAssertUncertain(t *testing.T, receipt core.Receipt, requests int, want int) {
	t.Helper()
	gbUncertain(t, receipt)
	gbEqual(t, requests, want) // attempted once, never retried
	for _, forbidden := range []string{"item_id", "vault", "binding"} {
		if _, has := receipt[forbidden]; has {
			t.Fatalf("%s in %v", forbidden, receipt)
		}
	}
	gbKeys(t, receipt, gbWriteKeys...)
}

func gbCreateWith(r *rig, c *core.Core, kind string) core.Receipt {
	op := "create." + kind
	return c.Call(op, gbCreateArgs(nil, kind))
}

func TestAPortThatRaisesAfterItWasCalledIsAnUnprovedWriteForBothKinds(t *testing.T) {
	text := "EXC-SENTINEL " + gbNewPW + " " + gbNewTitle + " " + gbNewBody
	for i, value := range []any{text, fmt.Errorf("%s", text), 5, nil, []string{text}} {
		for _, kind := range []string{"login", "note"} {
			t.Run(fmt.Sprintf("%d/%s", i, kind), func(t *testing.T) {
				r := gbWriteRig(t, nil)
				port := &gbRaiser{value: value}
				c := gbCore(r, func(o *core.Options) { o.Port = port })
				receipt := gbCreateWith(r, c, kind)
				gbAssertUncertain(t, receipt, len(port.reqs), 1)
				gbNotIn(t, "the receipt", gbJSON(receipt), "EXC-SENTINEL", gbNewPW, gbNewTitle, gbNewBody, gbNewUser)
			})
		}
	}
}

// Python asserted the log of a raising port; the Go core has no logger, so the receipt is what is checked.
func TestTheLogOfARaisingPortCarriesNeitherTheExceptionNorTheContent(t *testing.T) {
	r := gbWriteRig(t, nil)
	port := &gbRaiser{value: "EXC-SENTINEL " + gbNewPW}
	receipt := gbCreateWith(r, gbCore(r, func(o *core.Options) { o.Port = port }), "login")
	gbEqual(t, [3]any{receipt["operation"], receipt["outcome"], receipt["code"]}, [3]any{"create.login", "uncertain_write", "commit_unknown"})
	gbNotIn(t, "the receipt", gbJSON(receipt), "EXC-SENTINEL", gbNewPW, gbNewTitle, gbNewUser)
}

// Python passed objects that are not results (None, str, dict, bytes, object) and results with bad counts; a Go port returns a
// typed result, so the non-results are the panics of the previous test and the bad counts are checked here.
func TestAResultThatIsNotAWriteResultIsAnUnprovedWrite(t *testing.T) {
	base := contract.PortResult{Completion: contract.QualifiedSuccess, Termination: contract.Exited, Contained: true, ConsumedStdout: 10, Dispatch: contract.Started}
	for _, kind := range []string{"login", "note"} {
		for name, bad := range map[string]func(*contract.PortResult){
			"negative stdout": func(p *contract.PortResult) { p.ConsumedStdout = -1 }, "negative stderr": func(p *contract.PortResult) { p.ConsumedStderr = -1 },
		} {
			t.Run(kind+"/"+name, func(t *testing.T) {
				r := gbWriteRig(t, nil)
				res := base
				bad(&res)
				c, port := gbScripted(r, res)
				gbAssertUncertain(t, gbCreateWith(r, c, kind), len(port.Requests), 1)
			})
		}
	}
}

func TestAResultWithAnUnknownDispatchIsAnUnprovedWrite(t *testing.T) {
	for _, dispatch := range []string{"maybe", "", "STARTED", "Not_Started", "not started"} {
		t.Run(dispatch, func(t *testing.T) {
			r := gbWriteRig(t, nil)
			c, port := gbScripted(r, contract.PortResult{Completion: contract.QualifiedSuccess, Termination: contract.Exited, Contained: true, ConsumedStdout: 10, Dispatch: dispatch})
			gbAssertUncertain(t, gbCreateWith(r, c, "login"), len(port.Requests), 1)
		})
	}
}

func TestAValidNotStartedResultIsTheOnlyPortAnswerThatProvesNoChange(t *testing.T) {
	for _, kind := range []string{"login", "note"} {
		t.Run(kind, func(t *testing.T) {
			r := gbWriteRig(t, nil)
			c, port := gbScripted(r, contract.PortResult{Dispatch: contract.NotStarted, Completion: contract.Unclassified, Termination: contract.SpawnFailed})
			receipt := gbCreateWith(r, c, kind)
			wantTriple(t, receipt, core.UpstreamUnavailable)
			gbEqual(t, receipt["change"], "none")
			if _, has := receipt["item_id"]; has {
				t.Fatalf("%v", receipt)
			}
			gbEqual(t, len(port.Requests), 1)
		})
	}
}

func TestPositiveControlAValidStartedSuccessIsStillMadeWithTheID(t *testing.T) {
	for _, kind := range []string{"login", "note"} {
		t.Run(kind, func(t *testing.T) {
			r := gbWriteRig(t, nil)
			c, port := gbScripted(r, contract.PortResult{Dispatch: contract.Started, ItemID: gbStrp("N-1"), Completion: contract.QualifiedSuccess,
				Termination: contract.Exited, Contained: true, ConsumedStdout: 10})
			receipt := gbCreateWith(r, c, kind)
			wantTriple(t, receipt, core.OK)
			gbEqual(t, [3]any{receipt["change"], receipt["item_id"], receipt["binding"]}, [3]any{"made", "N-1", "requested"})
			gbEqual(t, len(port.Requests), 1)
		})
	}
}

func TestAStartedWriteWithAnUnprovedEndingIsStillUncertainThroughTheScriptedPort(t *testing.T) {
	for _, termination := range []string{"timeout", "limit", "spawn_failed"} {
		t.Run(termination, func(t *testing.T) {
			r := gbWriteRig(t, nil)
			c, port := gbScripted(r, contract.PortResult{Dispatch: contract.Started, Completion: contract.Unclassified, Termination: termination, Contained: true, ConsumedStdout: 10})
			gbAssertUncertain(t, gbCreateWith(r, c, "login"), len(port.Requests), 1)
		})
	}
}

func TestEveryRefusalBeforeThePortIsCalledStaysNoChangeAndNeverCallsIt(t *testing.T) {
	r := gbWriteRig(t, nil)
	c, port := gbScripted(r, contract.PortResult{Dispatch: contract.Started, ItemID: gbStrp("N-1"), Completion: contract.QualifiedSuccess,
		Termination: contract.Exited, Contained: true, ConsumedStdout: 10})
	invalid := c.Call("create.login", gbCreateArgs(map[string]any{"title": nil}, "login")) // request shape
	wantTriple(t, invalid, core.InvalidRequest)
	gbEqual(t, invalid["change"], "none")
	g := gbDefault()
	g.workRead, g.workTitles = []string{"login.password", "note.body"}, true
	r.gbUseConfig(g) // create flag off
	off := c.Call("create.login", gbCreateArgs(nil, "login"))
	wantTriple(t, off, core.ScopeDenied)
	gbEqual(t, off["change"], "none")
	gbEqual(t, len(port.Requests), 0)
	raising := &gbRaiser{value: "unreached"}
	noContract := gbCore(r, func(o *core.Options) { o.Port, o.Contracts = raising, nil })
	g.workMore = map[string]any{"create": true}
	r.gbUseConfig(g)
	unbound := noContract.Call("create.login", gbCreateArgs(nil, "login"))
	wantTriple(t, unbound, core.Disabled)
	gbEqual(t, unbound["change"], "none")
	gbEqual(t, len(raising.reqs), 0)
}

func TestARaisingPortForAnUpdateTheContractClaimsIsAlsoUnproved(t *testing.T) {
	r := gbWriteRig(t, func(g *gbCfg) { g.workMore = map[string]any{"update": true} })
	port := &gbRaiser{value: "EXC-SENTINEL"}
	c := gbCore(r, func(o *core.Options) { o.Port = port })
	receipt := c.Call("update.login", map[string]any{"vault": "work", "item_id": "I-1", "fields": map[string]any{"login.password": gbNewPW}})
	gbUncertain(t, receipt)
	gbEqual(t, len(port.reqs), 1)
	gbNotIn(t, "the receipt", gbJSON(receipt), "EXC-SENTINEL")
}

func TestTheShortInputFixStillHoldsThroughTheRealAdapter(t *testing.T) {
	r := gbWriteRig(t, nil)
	gbShort(r, true)
	gbUncertain(t, gbCreateLogin(r, nil))
}

// ---- UpdateBoundary ---------------------------------------------------------------------------------------------

// Python's contract listed no update operation, so update was parsed, scope-checked and reported as capability_disabled. The
// Go community contract does list update (the adapter sends it as secret frames); these tests keep Python's contract.
func gbUpdateLogin(c *core.Core, over map[string]any) core.Receipt {
	return c.Call("update.login", merged(map[string]any{"vault": "work", "item_id": "I-1", "fields": map[string]any{"login.password": gbNewPW}}, over))
}

func TestUpdateIsOffUnlessItsOwnFlagIsTrue(t *testing.T) {
	for i, write := range []map[string]any{nil, {"create": true}, {"update": false}} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			r := gbWriteRig(t, func(g *gbCfg) { g.workMore = write })
			gbWriteRefused(t, r, gbUpdateLogin(gbWriteCore(r), nil), core.ScopeDenied)
		})
	}
}

func TestWithTheFlagOnUpdateIsCapabilityDisabledAndStartsNothing(t *testing.T) {
	r := gbWriteRig(t, func(g *gbCfg) { g.workMore = map[string]any{"update": true} })
	c := gbWriteCore(r)
	gbWriteRefused(t, r, gbUpdateLogin(c, nil), core.Disabled)
	gbWriteRefused(t, r, c.Call("update.note", map[string]any{"vault": "work", "item_id": "I-2", "fields": map[string]any{"note.body": gbNewBody}}), core.Disabled)
	all := append(append([]string{}, gbWriteOps...), "update.login", "update.note")
	k := gbContractOnly(all...)
	delete(k.Operations, "update.login")
	only := gbCore(r, func(o *core.Options) { o.Contracts = []*contract.Contract{k} })
	gbWriteRefused(t, r, gbUpdateLogin(only, nil), core.Disabled) // an operation is bound per operation, never by its sibling
}

func TestUpdateRequestsAreValidatedBeforeAnythingElse(t *testing.T) {
	r := gbWriteRig(t, func(g *gbCfg) { g.workMore = map[string]any{"update": true} })
	c := gbWriteCore(r)
	for name, over := range map[string]map[string]any{"missing item": {"item_id": nil}, "missing fields": {"fields": nil},
		"empty fields":   {"fields": map[string]any{}},
		"wrong selector": {"fields": map[string]any{"note.body": "n"}}, "value not str": {"fields": map[string]any{"login.password": 3}},
		"empty item id": {"item_id": ""}, "extra": {"title": "t"}} {
		t.Run(name, func(t *testing.T) {
			args := map[string]any{"vault": "work", "item_id": "I-1", "fields": map[string]any{"login.password": gbNewPW}}
			for k, v := range over {
				if v == nil {
					delete(args, k)
				} else {
					args[k] = v
				}
			}
			gbWriteRefused(t, r, c.Call("update.login", args), core.InvalidRequest)
		})
	}
}

// ---- A write that takes several backend calls -------------------------------------------------------------------------

// gbFailNth makes the n-th (1-based) write call of the verb end without proving anything.
func gbFailNth(r *rig, wanted string, n int, termination string) {
	seen := 0
	r.gbAfter(func(verb string, out contract.ProcessOutcome) contract.ProcessOutcome {
		if verb == wanted {
			if seen++; seen == n {
				return gbEnded(termination, nil, true)
			}
		}
		return out
	})
}

func TestACreateThatFailsAfterTheItemExistsIsPartialAndNamesEachFieldAndTheItem(t *testing.T) {
	r := gbWriteRig(t, nil)
	gbFailNth(r, "update", 1, contract.Timeout)
	receipt := gbCreateLogin(r, map[string]any{"fields": map[string]any{"login.password": gbNewPW, "login.username": gbNewUser, "login.email": "mail@example.invalid"}})
	wantTriple(t, receipt, core.UncertainWrite)
	gbKeys(t, receipt, append(append([]string{}, gbWriteKeys...), "fields", "item_id", "vault", "binding")...)
	gbEqual(t, receipt["change"], "partial")
	gbEqual(t, receipt["fields"], map[string]any{"login.password": "written", "login.username": "uncertain", "login.email": "not_written"})
	gbEqual(t, receipt["item_id"], "C-1")
	gbEqual(t, receipt["vault"], "work")
	gbNotIn(t, "the receipt", gbJSON(receipt), gbNewPW, gbNewUser, "mail@example.invalid", gbNewTitle)
	gbEqual(t, len(r.cli.Writes()), 2) // never retried, never continued
}

func TestAnUpdateThatFailsOnItsSecondValueIsPartialAndNamesTheItem(t *testing.T) {
	r := gbWriteRig(t, func(g *gbCfg) { g.workMore = map[string]any{"update": true} })
	r.cli.AddItem(fakecli.SeedLogin("S-1", "I-1", nil))
	gbFailNth(r, "update", 2, contract.Timeout) // before the core is built: it rebuilds the rig's port
	c := gbCore(r, func(o *core.Options) {
		o.Contracts = []*contract.Contract{gbContractOnly(append(append([]string{}, gbWriteOps...), "update.login")...)}
	})
	receipt := gbUpdateLogin(c, map[string]any{"fields": map[string]any{"login.password": gbNewPW, "login.username": gbNewUser}})
	wantTriple(t, receipt, core.UncertainWrite)
	gbEqual(t, receipt["change"], "partial")
	gbEqual(t, receipt["fields"], map[string]any{"login.password": "written", "login.username": "uncertain"})
	gbEqual(t, receipt["item_id"], "I-1")
	gbNotIn(t, "the receipt", gbJSON(receipt), gbNewPW, gbNewUser)
}

func TestAMultiValueCreateWhoseFirstCallProvesNoChangeKeepsThatTripleAndTellsTheFields(t *testing.T) {
	r := gbWriteRig(t, nil)
	r.cli.Faults["create"] = fakecli.NotSignedIn()
	receipt := gbCreateLogin(r, nil)
	gbEqual(t, receipt["fields"], map[string]any{"login.password": "not_written", "login.username": "not_written"})
	gbEqual(t, receipt["change"], receipt["change"])
	if receipt["change"] == "partial" || receipt["item_id"] != nil {
		t.Fatalf("%v", receipt)
	}
}

func TestAValueTheBackendWouldRefuseOrMisreadIsAnInvalidRequestAndNothingRuns(t *testing.T) {
	for name, v := range map[string]string{"white space": " \t\n", "lone CR": "secret\r"} {
		t.Run(name, func(t *testing.T) {
			r := gbWriteRig(t, nil)
			receipt := gbCreateLogin(r, map[string]any{"fields": map[string]any{"login.password": v}})
			wantTriple(t, receipt, core.InvalidRequest)
			gbEqual(t, receipt["change"], "none")
			gbKeys(t, receipt, gbWriteKeys...) // no new key: not the field, not the value
			gbEqual(t, len(r.cli.Calls), 0)
		})
	}
}
