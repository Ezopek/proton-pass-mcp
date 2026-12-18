package community_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// the field states of a result, by selector
func states(res contract.PortResult) string {
	return strings.Join([]string{res.FieldStates["login.password"], res.FieldStates["login.username"], res.FieldStates["login.email"]}, ",")
}

var threeFields = map[string]string{"login.password": pw, "login.username": user, "login.email": mail}

func TestEveryValueVectorReachesTheBackendAsTheValueAndOneLineFeedAndNothingElse(t *testing.T) {
	for name, value := range valueVectors {
		t.Run(name, func(t *testing.T) {
			g := newRig(t)
			res := g.update("login", "L-1", map[string]string{"login.password": value})
			if !isOK(res) {
				t.Fatalf("%+v", res)
			}
			w, values := writeOnce(t, g)
			if string(w.Stdin) != value+"\n" || values["password"] != value {
				t.Fatalf("stdin is not exactly the value and one line feed (%d bytes)", len(w.Stdin))
			}
			eqStrings(t, w.Argv, []string{exe, "pass", "items", "update", "--secret-file=password=-", "--output=json", "--", "S-1/L-1"})
			if len(value) < 1000 { // the long one would match any token by accident
				g.checkNoSecretInArgv(value)
			}
			if got := g.cli.Items[fakecli.Ref{"S-1", "L-1"}]["password"]; got != value {
				t.Fatal("the stored value is not the value that was sent")
			}
		})
	}
}

func TestEveryRefusedValueVectorStartsNoProcessAndTheMessageNamesTheFieldNotTheValue(t *testing.T) {
	for name, value := range map[string]string{"whitespace only": " \t\n", "empty": "", "lone CR": "secret\r", "invalid UTF-8": pw + "\xff"} {
		t.Run(name, func(t *testing.T) {
			g := newRig(t)
			res := g.update("login", "L-1", map[string]string{"login.username": user, "login.password": value})
			if !isNotStarted(res) || len(g.cli.Calls) != 0 || res.Completion != contract.InvalidValue {
				t.Fatalf("%+v", res)
			}
			noLeak(t, res, pw, user)
			err := community.CheckValue("password", value)
			if err == nil || !strings.Contains(err.Error(), "password") || strings.Contains(err.Error(), pw) {
				t.Fatalf("%v", err)
			}
		})
	}
}

func TestAFailureMidSequenceOfACreateReportsEachFieldAndTheItemId(t *testing.T) {
	notSigned := fakecli.NotSignedIn()
	for name, c := range map[string]struct {
		fault  contract.ProcessOutcome
		want   string
		itemID bool
	}{
		"exit 1":     {exit(1, "", "nope "+pw, false), "written,uncertain,not_written", true},
		"timeout":    {timeoutOutcome(), "written,uncertain,not_written", true},
		"not exact":  {result(map[string]any{"action": "updated", "ids": []any{"S-2/C-1"}}), "written,uncertain,not_written", true},
		"signed out": {notSigned, "written,not_written,not_written", true},
	} {
		t.Run(name, func(t *testing.T) {
			g := newRig(t)
			g.c.ErrorClasses = []contract.ErrorClass{{ClassID: "not_signed_in", Category: "session", ExitCode: 2, ProvesNoChange: true,
				StderrExact: []byte("Error: You are not signed in.\nTry:   proton account login\n")}}
			g.cli.OnCall = func(verb string) {
				if verb == "update" {
					g.cli.Faults["update"] = c.fault
					g.cli.OnCall = nil
				}
			}
			res := g.create("login", "T", threeFields)
			if res.Completion == contract.QualifiedSuccess || res.Dispatch != contract.Started || states(res) != c.want {
				t.Fatalf("%q %+v", states(res), res)
			}
			if res.ItemID == nil || *res.ItemID != "C-1" {
				t.Fatalf("the item exists and its id is reported: %+v", res)
			}
			eqStrings(t, writeVerbs(g), []string{"create", "update"}) // stopped at the failure: never retried, never continued
			noLeak(t, res, pw, user, mail)
		})
	}
}

func TestAFailureOfTheFirstCallOfACreateSequenceReportsNothingWrittenAndNoItem(t *testing.T) {
	g := newRig(t)
	g.cli.Faults["create"] = exit(1, "", "nope", false)
	res := g.create("login", "T", threeFields)
	if !isUncertain(res) || res.ItemID != nil || states(res) != "uncertain,not_written,not_written" {
		t.Fatalf("%q %+v", states(res), res)
	}
	eqStrings(t, writeVerbs(g), []string{"create"})
}

func TestAFailureMidSequenceOfAnUpdateReportsEachField(t *testing.T) {
	g := newRig(t)
	g.cli.OnCall = func(verb string) {
		if verb == "update" && len(g.cli.Writes()) == 2 { // the second update is the one that fails
			g.cli.Faults["update"] = exit(1, "", "nope", false)
			g.cli.OnCall = nil
		}
	}
	res := g.update("login", "L-1", threeFields)
	if !isUncertain(res) || states(res) != "written,uncertain,not_written" || res.ItemID != nil {
		t.Fatalf("%q %+v", states(res), res)
	}
	eqStrings(t, g.verbs(), []string{"vaults", "get", "update", "update"})
	if g.cli.Items[fakecli.Ref{"S-1", "L-1"}]["password"] != pw || g.cli.Items[fakecli.Ref{"S-1", "L-1"}]["username"] == user {
		t.Fatal("the first value is stored, the second is not")
	}
	noLeak(t, res, pw, user, mail)
}

func TestASingleValueWriteHasNoFieldStates(t *testing.T) {
	g := newRig(t)
	g.cli.Faults["update"] = exit(1, "", "nope", false)
	if res := g.update("login", "L-1", map[string]string{"login.password": pw}); !isUncertain(res) || res.FieldStates != nil {
		t.Fatalf("%+v", res)
	}
}

func TestTheWholeSequenceStaysInOneBudgetAndAnExhaustedOneGivesThePartialResult(t *testing.T) {
	cli := fakecli.New(exe)
	cli.AddVault("S-1", "V-1")
	cli.AddItem(fakecli.SeedLogin("S-1", "L-1", nil))
	var timeouts []time.Duration
	g := &rig{t: t, cli: cli, c: testContract()}
	g.ad = community.New(runnerFunc(func(s contract.ProcessSpec) contract.ProcessOutcome {
		timeouts = append(timeouts, s.Timeout)
		time.Sleep(30 * time.Millisecond) // more than the clock's tick on Windows, so each call sees less time than the one before
		if len(timeouts) == 4 {           // the second update uses up what is left
			time.Sleep(s.Timeout + 5*time.Millisecond)
			return contract.ProcessOutcome{Termination: contract.Timeout, StdinWritten: true}
		}
		return cli.Run(s)
	}))
	res := g.update("login", "L-1", threeFields, func(r *contract.PortRequest) { r.Remaining = 300 * time.Millisecond })
	if !isUncertain(res) || res.Termination != contract.Timeout || states(res) != "written,uncertain,not_written" {
		t.Fatalf("%q %+v", states(res), res)
	}
	for i := 1; i < len(timeouts); i++ {
		if timeouts[i] >= timeouts[i-1] || timeouts[i] > 300*time.Millisecond {
			t.Fatalf("one deadline for all calls: %v", timeouts)
		}
	}
	if len(timeouts) != 4 { // the vault check, the item check, two updates
		t.Fatalf("%d processes", len(timeouts))
	}
}

func TestABudgetGoneBetweenTwoCallsLeavesTheNextFieldsNotWrittenAndNeverNotStarted(t *testing.T) {
	cli := fakecli.New(exe)
	cli.AddVault("S-1", "V-1")
	cli.AddItem(fakecli.SeedLogin("S-1", "L-1", nil))
	g := &rig{t: t, cli: cli, c: testContract()}
	n := 0
	g.ad = community.New(runnerFunc(func(s contract.ProcessSpec) contract.ProcessOutcome {
		if n++; n == 3 { // the first update: after it nothing is left
			time.Sleep(60 * time.Millisecond)
		}
		return cli.Run(s)
	}))
	res := g.update("login", "L-1", threeFields, func(r *contract.PortRequest) { r.Remaining = 50 * time.Millisecond })
	if states(res) != "written,not_written,not_written" || res.Dispatch != contract.Started || res.Completion == contract.QualifiedSuccess {
		t.Fatalf("%q %+v", states(res), res)
	}
	if len(cli.Writes()) != 1 {
		t.Fatalf("%d writes", len(cli.Writes()))
	}
}

func TestANoteCreateIsOneCallWithTheNoteField(t *testing.T) {
	g := newRig(t)
	res := g.create("note", "N", map[string]string{"note.body": trickyNote})
	w, values := writeOnce(t, g)
	if !isOK(res) || values["note"] != trickyNote {
		t.Fatalf("%+v", res)
	}
	eqStrings(t, w.Argv, []string{exe, "pass", "items", "create", "--type=note", "--vault=S-1", "--name=N", "--secret-file=note=-", "--output=json"})
}
