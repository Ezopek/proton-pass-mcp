//go:build linux || darwin

package boundary

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
	"github.com/Ezopek/proton-pass-mcp/internal/runner"
)

var fixedEnvNames = []string{"HOME", "PROTON_LOG_LEVEL", "PROTON_NO_INPUT", "PROTON_NO_LOG", "PROTON_NO_UPDATE_CHECK", "XDG_CONFIG_HOME"}

func eq[T comparable](t *testing.T, got, want T) {
	t.Helper()
	if got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func eqList(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestABinaryWhoseDigestIsNotTheCodePinIsNeverRun(t *testing.T) {
	ws := newWorkspace(t)
	if ws.sha == live.CommunityPin {
		t.Fatal("the stand-in has the pinned digest")
	}
	port := live.NewPort(live.CommunityPin,
		func(exe, dir, pin string) (contract.ProcessRunner, error) {
			return runner.New(exe, dir, pin, community.RunnerProfile{})
		},
		func(r contract.ProcessRunner) live.Adapter { return community.New(r) })
	res := port.Execute(ws.request("discovery"))
	if res.Completion == contract.QualifiedSuccess || res.Termination != contract.SpawnFailed {
		t.Fatalf("%+v", res)
	}
	eq(t, len(ws.records()), 0)
}

func TestAPasswordUpdateReachesTheChildOnlyAsTheValueAndOneLineFeedOnStdinWithAFixedEnvironment(t *testing.T) {
	ws := newWorkspace(t)
	ws.state(map[string]any{"vaults": scripted(vaultsDoc, 0), "get": scripted(itemDoc("login", "L-1", map[string]any{"password": "old"}), 0),
		"update": scripted(mutation("updated", "S-1/L-1"), 0)})
	res := ws.adapter().Execute(ws.request("update", selector("update.login"), item("L-1"), fields(map[string]string{"login.password": password})))
	if res.Completion != contract.QualifiedSuccess {
		t.Fatalf("%+v", res)
	}
	records := ws.records()
	eqList(t, ws.verbs(), []string{"vaults", "get", "update"})
	want := community.SecretStdin(password)
	if string(ws.stdin(records[2])) != string(want) {
		t.Fatalf("stdin %q", ws.stdin(records[2]))
	}
	for _, r := range records {
		if strings.Contains(strings.Join(r.Argv, " "), strings.TrimSpace(password)) {
			t.Fatal("the password is in argv")
		}
		eqList(t, r.EnvNames, fixedEnvNames)
		eq(t, r.Home, ws.session)
		eq(t, r.XDG, ws.session)
	}
	eqList(t, records[2].Argv[len(records[2].Argv)-3:], []string{"--output=json", "--", "S-1/L-1"})
}

func TestANoteCreateAndTheNoteReadWorkEndToEndWithExactText(t *testing.T) {
	ws := newWorkspace(t)
	ws.state(map[string]any{"vaults": scripted(vaultsDoc, 0),
		"create": scripted(map[string]any{"action": "created", "count": 1, "dry_run": false, "ids": []string{"S-1/N-9"}, "kind": "item", "type": "note"}, 0),
		"get":    scripted(itemDoc("note", "N-9", map[string]any{"note": note}), 0)})
	a := ws.adapter()
	created := a.Execute(ws.request("create", selector("create.note"), title("A title"), fields(map[string]string{"note.body": note})))
	if created.Completion != contract.QualifiedSuccess || created.ItemID == nil || *created.ItemID != "N-9" {
		t.Fatalf("%+v", created)
	}
	want := community.SecretStdin(note)
	if string(ws.stdin(ws.records()[1])) != string(want) {
		t.Fatal("the note did not arrive as the value and one line feed")
	}
	read := a.Execute(ws.request("note", selector("note.body"), item("N-9")))
	if read.Completion != contract.QualifiedSuccess || read.Value != note {
		t.Fatalf("%+v", read)
	}
}

func TestADiscoveryListingAndOneTrashGoThroughTheRealRunnerWithExactArgvAndNoStdin(t *testing.T) {
	ws := newWorkspace(t)
	rows := []any{}
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("Other %d", i)
		if i == 0 {
			name = "3D Portal"
		}
		rows = append(rows, map[string]any{"id": fmt.Sprintf("S-1/B-%d", i), "share_id": "S-1", "item_id": fmt.Sprintf("B-%d", i), "revision": 1, "state": 1, "type": "login", "name": name})
	}
	ws.state(map[string]any{"vaults": scripted(vaultsDoc, 0), "list": scripted(map[string]any{"items": rows, "count": 5, "total": 5}, 0),
		"get":   scripted(itemDoc("login", "B-0", map[string]any{"name": "3D Portal"}), 0),
		"trash": scripted(mutation("trashed", "S-1/B-0"), 0)})
	a := ws.adapter()
	listed := a.Execute(ws.request("discovery"))
	if listed.Completion != contract.QualifiedSuccess || !listed.ListingComplete || len(listed.Records) != 5 {
		t.Fatalf("%+v", listed)
	}
	trashed := a.Execute(ws.request("trash", selector("trash.item"), item("B-0")))
	if trashed.Completion != contract.QualifiedSuccess {
		t.Fatalf("%+v", trashed)
	}
	records := ws.records()
	eqList(t, ws.verbs(), []string{"vaults", "list", "vaults", "get", "trash"})
	eqList(t, records[1].Argv[len(records[1].Argv)-3:], []string{"--vault=S-1", "--limit=0", "--output=json"})
	eqList(t, records[4].Argv[len(records[4].Argv)-4:], []string{"trash", "--output=json", "--", "S-1/B-0"})
	eq(t, records[4].StdinHex, "")
	for _, r := range records {
		for _, arg := range r.Argv {
			if arg == "delete" || arg == "--yes" || arg == "--all" {
				t.Fatalf("argv has %s", arg)
			}
		}
	}
}

func TestOneTrashListingAndOneRestoreGoThroughTheRealRunnerWithExactArgvAndNoStdin(t *testing.T) {
	ws := newWorkspace(t)
	rows := []any{}
	for i := 0; i < 2; i++ {
		rows = append(rows, map[string]any{"id": fmt.Sprintf("S-1/T-%d", i), "share_id": "S-1", "item_id": fmt.Sprintf("T-%d", i), "revision": 2, "state": 2, "type": "login", "name": fmt.Sprintf("Gone %d", i)})
	}
	ws.state(map[string]any{"vaults": scripted(vaultsDoc, 0), "trash-list": scripted(map[string]any{"items": rows, "count": 2, "total": 2}, 0),
		"get":           scripted(itemDoc("login", "T-0", map[string]any{"name": "Gone 0", "state": 2}), 0),
		"trash-restore": scripted(mutation("restored", "S-1/T-0"), 0)})
	a := ws.adapter()
	listed := a.Execute(ws.request("trash_list", selector("trash.list")))
	if listed.Completion != contract.QualifiedSuccess || !listed.ListingComplete || len(listed.Records) != 2 {
		t.Fatalf("%+v", listed)
	}
	restored := a.Execute(ws.request("restore", selector("trash.restore"), item("T-0")))
	if restored.Completion != contract.QualifiedSuccess {
		t.Fatalf("%+v", restored)
	}
	records := ws.records()
	eqList(t, ws.verbs(), []string{"vaults", "trash-list", "vaults", "get", "trash-restore"})
	eqList(t, records[1].Argv[len(records[1].Argv)-5:], []string{"pass", "trash", "list", "--vault=S-1", "--output=json"})
	eqList(t, records[4].Argv[len(records[4].Argv)-6:], []string{"pass", "trash", "restore", "--output=json", "--", "S-1/T-0"})
	eq(t, records[1].StdinHex+records[4].StdinHex, "")
}

func TestARestoreWithoutTheProducersResultObjectIsUncertainAndNeverRetriedThroughTheRealRunner(t *testing.T) {
	scenarios := map[string]map[string]any{
		"exit 1":            scripted(nil, 1),
		"exit 0, no object": scripted(nil, 0),
		"another action":    scripted(mutation("trashed", "S-1/T-0"), 0),
	}
	for name, sc := range scenarios {
		t.Run(name, func(t *testing.T) {
			ws := newWorkspace(t)
			ws.state(map[string]any{"vaults": scripted(vaultsDoc, 0), "get": scripted(itemDoc("login", "T-0", map[string]any{"state": 2}), 0), "trash-restore": sc})
			res := ws.adapter().Execute(ws.request("restore", selector("trash.restore"), item("T-0")))
			if !uncertain(res) {
				t.Fatalf("%+v", res)
			}
			eqList(t, ws.verbs(), []string{"vaults", "get", "trash-restore"})
		})
	}
}

func TestAUsernameAndAnEmailReachTheChildOneAtATimeOnStdinThroughTheRealRunner(t *testing.T) {
	user, mail := "API-TOKEN-AS-USERNAME-SENTINEL-77aa", "api-key-as-email-sentinel@example.invalid"
	ws := newWorkspace(t)
	ws.state(map[string]any{"vaults": scripted(vaultsDoc, 0),
		"create": scripted(map[string]any{"action": "created", "count": 1, "dry_run": false, "ids": []string{"S-1/L-9"}, "kind": "item", "type": "login"}, 0),
		"update": scripted(mutation("updated", "S-1/L-9"), 0)})
	res := ws.adapter().Execute(ws.request("create", selector("create.login"), title("A title"),
		fields(map[string]string{"login.username": user, "login.email": mail, "login.password": password})))
	if res.Completion != contract.QualifiedSuccess || res.ItemID == nil || *res.ItemID != "L-9" {
		t.Fatalf("%+v", res)
	}
	eqList(t, ws.verbs(), []string{"vaults", "create", "update", "update"}) // one value per call
	records := ws.records()
	eqList(t, records[1].Argv, []string{"pass", "items", "create", "--type=login", "--vault=S-1", "--name=A title", "--secret-file=password=-", "--output=json"})
	eqList(t, records[2].Argv, []string{"pass", "items", "update", "--secret-file=username=-", "--output=json", "--", "S-1/L-9"})
	eqList(t, records[3].Argv, []string{"pass", "items", "update", "--secret-file=email=-", "--output=json", "--", "S-1/L-9"})
	for i, value := range []string{password, user, mail} {
		if string(ws.stdin(records[i+1])) != value+"\n" {
			t.Fatalf("call %d: the stdin is not the value and one line feed", i+1)
		}
	}
	for _, r := range ws.records() {
		blob := strings.Join(r.Argv, " ") + strings.Join(r.EnvNames, " ") + r.Home
		for _, s := range []string{user, mail, strings.TrimSpace(password)} {
			if strings.Contains(blob, s) {
				t.Fatalf("%q reached argv or the environment", s)
			}
		}
	}
}

func TestAnEmptyListingIsCompleteUnlessTheProducerCountsASkippedVault(t *testing.T) {
	ws := newWorkspace(t)
	ws.state(map[string]any{"vaults": scripted(vaultsDoc, 0), "list": scripted(map[string]any{"items": []any{}, "count": 0, "total": 0}, 0)})
	res := ws.adapter().Execute(ws.request("discovery"))
	if res.Completion != contract.QualifiedSuccess || !res.ListingComplete || len(res.Records) != 0 {
		t.Fatalf("%+v", res)
	}
	ws.state(map[string]any{"vaults": scripted(vaultsDoc, 0), "list": scripted(map[string]any{"items": []any{}, "count": 0, "total": 0, "skipped": 1}, 0)})
	res = ws.adapter().Execute(ws.request("discovery"))
	if res.ListingComplete {
		t.Fatalf("a skipped vault left the listing complete: %+v", res)
	}
}

func TestAWrongTypeUpdateTargetIsRefusedBeforeTheWriteProcessIsStarted(t *testing.T) {
	ws := newWorkspace(t)
	ws.state(map[string]any{"vaults": scripted(vaultsDoc, 0), "get": scripted(itemDoc("note", "N-1", map[string]any{"note": "x"}), 0), "update": scripted(nil, 0)})
	res := ws.adapter().Execute(ws.request("update", selector("update.login"), item("N-1"), fields(map[string]string{"login.password": password})))
	eq(t, res.Dispatch, contract.NotStarted)
	eqList(t, ws.verbs(), []string{"vaults", "get"})
}

func TestAChildThatNeverReadsALargeStdinMakesAnExitZeroUpdateUncertain(t *testing.T) {
	ws := newWorkspace(t)
	big := strings.Repeat("n", 65_536) // its frames exceed what the pipe holds and the child exits without reading
	ws.state(map[string]any{"vaults": scripted(vaultsDoc, 0), "get": scripted(itemDoc("note", "N-1", map[string]any{"note": "x"}), 0),
		"update": scripted(mutation("updated", "S-1/N-1"), 0, map[string]any{"ignore_stdin": true})})
	res := ws.adapter().Execute(ws.request("update", selector("update.note"), item("N-1"), fields(map[string]string{"note.body": big})))
	if !uncertain(res) {
		t.Fatalf("%+v", res)
	}
	eqList(t, ws.verbs(), []string{"vaults", "get", "update"})
}

func TestAFailingWriteIsUncertainAndRevealsNothing(t *testing.T) {
	ws := newWorkspace(t)
	ws.state(map[string]any{"vaults": scripted(vaultsDoc, 0), "create": scripted(nil, 1)})
	res := ws.adapter().Execute(ws.request("create", selector("create.login"), title("T"), fields(map[string]string{"login.password": password})))
	if !uncertain(res) || strings.Contains(fmt.Sprintf("%+v", res), strings.TrimSpace(password)) {
		t.Fatalf("%+v", res)
	}
	eqList(t, ws.verbs(), []string{"vaults", "create"})
}

// ProfileBoundary

func (ws *workspace) spec(argv []string, stdin []byte) contract.ProcessSpec {
	return contract.ProcessSpec{Argv: argv, SessionDirectory: ws.session, StdoutLimit: 1 << 20, StderrLimit: 1 << 16, Timeout: 10e9, Stdin: stdin}
}

func TestTheCommunityProfileRefusesTheOfficialShapes(t *testing.T) {
	ws := newWorkspace(t)
	r, err := ws.runnerFor(ws.sha)
	if err != nil {
		t.Fatal(err)
	}
	official := []string{ws.exe, "item", "list", "--share-id=S-1", "--output=json"}
	eq(t, r.Run(ws.spec(official, nil)).Termination, contract.SpawnFailed)
	eq(t, len(ws.records()), 0)
	vaults, _ := community.BuildVaultsArgv(ws.exe)
	eq(t, r.Run(ws.spec(vaults, nil)).Termination, contract.Exited)
}

func TestTheCommunityProfileRefusesAnAliasShapeThatIsNotOneOfTheThreeBeforeASpawn(t *testing.T) {
	ws := newWorkspace(t)
	r, _ := ws.runnerFor(ws.sha)
	create, err := community.BuildAliasCreateArgv(ws.exe, "S-1", "abc", "me@example.invalid", "T")
	if err != nil {
		t.Fatal(err)
	}
	with := func(f func(a []string) []string) []string { return f(slices.Clone(create)) }
	cases := [][]string{
		append(slices.Clone(create), "--suffix=.x@y"),
		with(func(a []string) []string { a[5] = "--prefix=ABC"; return a }),
		with(func(a []string) []string { a[6] = "--mailbox=-x"; return a }),
		{ws.exe, "pass", "aliases", "list", "--output=json"},
		{ws.exe, "pass", "aliases", "contacts", "list", "--output=json"},
		{ws.exe, "pass", "aliases", "disable", "--output=json", "--", "S-1/A-1", "S-1/A-2"},
		{ws.exe, "pass", "settings", "mailboxes", "delete", "me@example.invalid"},
		{ws.exe, "pass", "settings", "mailboxes", "list", "--output=json"},
	}
	for i, argv := range cases {
		if got := r.Run(ws.spec(argv, nil)).Termination; got != contract.SpawnFailed {
			t.Errorf("case %d %q: %s", i, argv, got)
		}
	}
	eq(t, len(ws.records()), 0)
}

func TestStdinRulesAreEnforcedByTheProfileBeforeASpawn(t *testing.T) {
	ws := newWorkspace(t)
	r, _ := ws.runnerFor(ws.sha)
	update, _ := community.BuildUpdateArgv(ws.exe, "S-1", "L-1", "password")
	get, _ := community.BuildGetArgv(ws.exe, "S-1", "L-1")
	for _, c := range []struct {
		argv  []string
		stdin []byte
	}{{update, nil}, {update, []byte(strings.Repeat("x", community.MaxStdinBytes+1))}, {get, []byte("x")}} {
		eq(t, r.Run(ws.spec(c.argv, c.stdin)).Termination, contract.SpawnFailed)
	}
	eq(t, len(ws.records()), 0)
}

func TestAProfileMustBeGiven(t *testing.T) {
	ws := newWorkspace(t)
	_, err := runner.New(ws.exe, ws.session, ws.sha, nil)
	ce, ok := err.(*runner.ConfigError)
	if !ok || ce.Code != "profile_invalid" {
		t.Fatalf("%v", err)
	}
}

func TestTheLongestValueGoesThroughWhole(t *testing.T) {
	ws := newWorkspace(t)
	data := community.SecretStdin(strings.Repeat("a", community.MaxValueBytes))
	eq(t, len(data), community.MaxStdinBytes)
	ws.state(map[string]any{"vaults": scripted(vaultsDoc, 0), "update": scripted(nil, 0)})
	r, err := ws.runnerFor(ws.sha, runner.WithMaxTimeout(60e9))
	if err != nil {
		t.Fatal(err)
	}
	argv, _ := community.BuildUpdateArgv(ws.exe, "S-1", "N-1", "note")
	spec := ws.spec(argv, data)
	spec.Timeout = 30e9
	out := r.Run(spec)
	if out.Termination != contract.Exited || out.ExitCode == nil || *out.ExitCode != 0 || !out.StdinWritten {
		t.Fatalf("%+v", out)
	}
	if string(ws.stdin(ws.records()[0])) != string(data) {
		t.Fatal("the value did not arrive whole")
	}
}
