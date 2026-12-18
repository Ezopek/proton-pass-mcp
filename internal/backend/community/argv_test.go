package community_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// valueVectors are the values the adapter must hand over byte for byte: each one reaches the backend as value + one line feed.
var valueVectors = map[string]string{
	"ends in CRLF": "secret\r\n", "ends in LF": "secret\n", "UTF-8": "z\u00f3\u0142\u0107 \U0001F510 \u4e2d\u6587",
	"inner CR and LF": "a\rb\nc", "leading and trailing space": "  secret  ", "the longest": strings.Repeat("x", community.MaxValueBytes),
}

func TestEveryAcceptedValueIsSentAsTheValueAndOneLineFeedAndTheFakeCliReadsItBackExactly(t *testing.T) {
	for name, value := range valueVectors {
		t.Run(name, func(t *testing.T) {
			if err := community.CheckValue("password", value); err != nil {
				t.Fatal(err)
			}
			stdin := community.SecretStdin(value)
			if string(stdin) != value+"\n" {
				t.Fatal("stdin is not the value and one line feed")
			}
			got, ok := fakecli.ReadSecret(stdin)
			if !ok || got != value {
				t.Fatalf("not read back exactly: %v", ok)
			}
			argv, err := community.BuildUpdateArgv(exe, "S-1", "L-1", "password")
			if err != nil || !community.PROFILE.StdinFits(spec(argv, stdin), exe) {
				t.Fatalf("the profile refuses the stdin: %v", err)
			}
		})
	}
}

func TestWhatTheBackendWouldRefuseOrMisreadIsRefusedBeforeAProcessWithoutEchoingIt(t *testing.T) {
	for name, value := range map[string]string{
		"empty": "", "spaces": "   ", "tab and line feed": "\t\n", "no-break space": "\u00a0", "ideographic space": "\u3000",
		"lone CR": "secret\r", "only CR": "\r", "invalid UTF-8": pw + "\xed\xa0\x80", "too long": strings.Repeat("x", community.MaxValueBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			err := community.CheckValue("password", value)
			var ev *community.ErrValue
			if !errors.As(err, &ev) {
				t.Fatalf("not refused: %v", err)
			}
			if !strings.Contains(err.Error(), "password") || strings.Contains(err.Error(), pw) {
				t.Fatalf("the refusal must name the field and never the value: %q", err)
			}
		})
	}
	// the backend's reader refuses what CheckValue refuses (blank) and drops the lone CR, which is why that one is refused here
	if _, ok := fakecli.ReadSecret([]byte("  \n")); ok {
		t.Fatal("the fake accepts a blank value")
	}
	if got, _ := fakecli.ReadSecret(community.SecretStdin("secret\r")); got != "secret" {
		t.Fatalf("the backend keeps the lone CR: %q", got)
	}
}

func TestOnlyTheFourListedFieldNamesAreEverNamedInAnArgv(t *testing.T) {
	for _, name := range []string{"password", "username", "email", "note"} {
		t.Run(name, func(t *testing.T) {
			update, err := community.BuildUpdateArgv(exe, "S-1", "L-1", name)
			if err != nil || !community.PROFILE.ArgvAllowed(update, exe) {
				t.Fatalf("update: %v", err)
			}
			kind := "login"
			if name == "note" {
				kind = "note"
			}
			create, err := community.BuildCreateArgv(exe, kind, "S-1", "T", name)
			if err != nil || !community.PROFILE.ArgvAllowed(create, exe) {
				t.Fatalf("create: %v", err)
			}
			if community.SecretFlag(name) != "--secret-file="+name+"=-" {
				t.Fatal(community.SecretFlag(name))
			}
		})
	}
	// every other name would silently make a custom hidden field, or is a field this server never writes
	for _, name := range []string{"totp-uri", "cvv", "number", "pin", "private-key", "token", "Password", "name", "", "password=-", "x=y"} {
		t.Run("not "+name, func(t *testing.T) {
			if _, err := community.BuildUpdateArgv(exe, "S-1", "L-1", name); err == nil {
				t.Fatal("update built")
			}
			if _, err := community.BuildCreateArgv(exe, "login", "S-1", "T", name); err == nil && name != "" {
				t.Fatal("create built")
			}
			for _, argv := range [][]string{
				{exe, "pass", "items", "update", "--secret-file=" + name + "=-", "--output=json", "--", "S-1/L-1"},
				{exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--secret-file=" + name + "=-", "--output=json"},
			} {
				if community.PROFILE.ArgvAllowed(argv, exe) {
					t.Fatalf("allowed: %q", argv)
				}
			}
		})
	}
}

func mustBuild(t *testing.T, argv []string, err error) []string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return argv
}

func TestTheBuildersMakeOnlyShapesTheRunnerProfileAllows(t *testing.T) {
	var shapes [][]string
	add := func(a []string, err error) { shapes = append(shapes, mustBuild(t, a, err)) }
	add(community.BuildVaultsArgv(exe))
	add(community.BuildListArgv(exe, "S-1"))
	add(community.BuildGetArgv(exe, "S-1", "L-1"))
	add(community.BuildUpdateArgv(exe, "S-1", "L-1", "password"))
	add(community.BuildCreateArgv(exe, "note", "S-1", "T", ""))
	add(community.BuildCreateArgv(exe, "note", "S-1", "T", "note"))
	add(community.BuildCreateArgv(exe, "login", "S-1", "T", "password"))
	add(community.BuildGetArgv(exe, "-lead_dash==", "-item_id=="))
	add(community.BuildTOTPArgv(exe, "S-1", "L-1"))
	add(community.BuildTrashArgv(exe, "S-1", "L-1"))
	add(community.BuildTrashListArgv(exe, "S-1"))
	add(community.BuildRestoreArgv(exe, "S-1", "L-1"))
	add(community.BuildMailboxesArgv(exe))
	add(community.BuildAliasCreateArgv(exe, "S-1", "abc", "me@example.invalid", "T"))
	add(community.BuildAliasToggleArgv(exe, true, "S-1", "A-1"))
	add(community.BuildAliasToggleArgv(exe, false, "S-1", "A-1"))
	add(community.BuildContactsArgv(exe, "S-1", "A-1"))
	add(community.BuildContactCreateArgv(exe, "S-1", "A-1", "who@example.invalid"))
	add(community.BuildMailboxSetArgv(exe, "S-1", "A-1", "me@example.invalid"))
	for _, argv := range shapes {
		if !community.PROFILE.ArgvAllowed(argv, exe) {
			t.Errorf("the profile refuses a built shape: %q", argv)
		}
	}
}

func TestTheProfileRefusesEverythingElse(t *testing.T) {
	ok, _ := community.BuildGetArgv(exe, "S-1", "L-1")
	cp := func(a []string, more ...string) []string { return append(append([]string{}, a...), more...) }
	with := func(i int, v string) []string { a := cp(ok); a[i] = v; return a }
	bad := map[string][]string{
		"only exe": {exe}, "short": ok[:len(ok)-1], "extra": cp(ok, "--extra"), "other exe": append([]string{"/other"}, ok[1:]...),
		"yaml": {exe, "pass", "items", "get", "--output=yaml", "--", "S-1/L-1"}, "no dashes": {exe, "pass", "items", "get", "--output=json", "S-1/L-1"},
		"slash in item": {exe, "pass", "items", "get", "--output=json", "--", "S-1/L/1"}, "no item": {exe, "pass", "items", "get", "--output=json", "--", "S-1"},
		"space": {exe, "pass", "items", "get", "--output=json", "--", "S 1/L-1"}, "trash without output": {exe, "pass", "items", "trash", "--", "S-1/L-1"},
		"list without limit": {exe, "pass", "items", "list", "--vault=S-1", "--output=json"},
		"list limit 5":       {exe, "pass", "items", "list", "--vault=S-1", "--limit=5", "--output=json"},
		"vaults all":         {exe, "pass", "vaults", "list", "--output=json", "--all"}, "export": {exe, "pass", "items", "export"},
		"account login":        {exe, "account", "login"},
		"create note flag":     {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--note=x", "--output=json"},
		"create password":      {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--password=x", "--output=json"},
		"create two secrets":   {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--secret-file=password=-", "--secret-file=username=-", "--output=json"},
		"create secret path":   {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--secret-file=password=/tmp/x", "--output=json"},
		"create secret space":  {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--secret-file", "password=-", "--output=json"},
		"create frames":        {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--secret-frames=-", "--output=json"},
		"update two secrets":   {exe, "pass", "items", "update", "--secret-file=password=-", "--secret-file=username=-", "--output=json", "--", "S-1/L-1"},
		"update secret path":   {exe, "pass", "items", "update", "--secret-file=password=/tmp/x", "--output=json", "--", "S-1/L-1"},
		"create note username": {exe, "pass", "items", "create", "--type=note", "--vault=S-1", "--name=T", "--username=u", "--output=json"},
		"create card":          {exe, "pass", "items", "create", "--type=card", "--vault=S-1", "--name=T", "--output=json"},
		"create newline":       {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T\nx", "--output=json"},
		"create empty name":    {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=", "--output=json"},
		"update no flag":       {exe, "pass", "items", "update", "--output=json", "--", "S-1/L-1"},
		"update secret+note":   {exe, "pass", "items", "update", "--secret-file=password=-", "--note=x", "--output=json", "--", "S-1/L-1"},
		"username flag create": {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--username=u", "--output=json"},
		"email flag create":    {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--email=e@example.invalid", "--output=json"},
		"username+secret":      {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--username=u", "--secret-file=password=-", "--output=json"},
		"update username":      {exe, "pass", "items", "update", "--secret-file=password=-", "--username=u", "--output=json", "--", "S-1/L-1"},
		"update email":         {exe, "pass", "items", "update", "--email=e", "--secret-file=password=-", "--output=json", "--", "S-1/L-1"},
		"wrong verb":           with(3, "delete"),
	}
	for name, argv := range bad {
		t.Run(name, func(t *testing.T) {
			if community.PROFILE.ArgvAllowed(argv, exe) {
				t.Fatalf("allowed: %q", argv)
			}
		})
	}
}

func TestTheProfileRefusesAnAliasShapeThatIsNotOneOfTheThree(t *testing.T) {
	create, _ := community.BuildAliasCreateArgv(exe, "S-1", "abc", "me@example.invalid", "T")
	repl := func(i int, v string) []string { a := append([]string{}, create...); a[i] = v; return a }
	for name, argv := range map[string][]string{
		"suffix": append(append([]string{}, create...), "--suffix=.x@y"), "upper prefix": repl(5, "--prefix=ABC"), "dash mailbox": repl(6, "--mailbox=-x"),
		"aliases list": {exe, "pass", "aliases", "list", "--output=json"}, "contacts list short": {exe, "pass", "aliases", "contacts", "list", "--output=json"},
		"disable two refs":   {exe, "pass", "aliases", "disable", "--output=json", "--", "S-1/A-1", "S-1/A-2"},
		"delete mailbox":     {exe, "pass", "settings", "mailboxes", "delete", "me@example.invalid"},
		"mailboxes no limit": {exe, "pass", "settings", "mailboxes", "list", "--output=json"},
		"contact block":      {exe, "pass", "aliases", "contacts", "block", "--output=json", "--", "S-1/A-1", "x@example.invalid"},
		"contact bad email":  {exe, "pass", "aliases", "contacts", "create", "--output=json", "--", "S-1/A-1", "@x"},
		"trash empty":        {exe, "pass", "trash", "empty", "--output=json"},
		"trash list all":     {exe, "pass", "trash", "list", "--vault=S-1", "--output=json", "--all"},
	} {
		t.Run(name, func(t *testing.T) {
			if community.PROFILE.ArgvAllowed(argv, exe) {
				t.Fatalf("allowed: %q", argv)
			}
		})
	}
}

func TestTheBuildersRefuseWhatTheProfileWouldRefuse(t *testing.T) {
	for name, call := range map[string]func() ([]string, error){
		"slash in share": func() ([]string, error) { return community.BuildGetArgv(exe, "S/1", "L-1") },
		"empty item":     func() ([]string, error) { return community.BuildGetArgv(exe, "S-1", "") },
		"nul in title":   func() ([]string, error) { return community.BuildCreateArgv(exe, "login", "S-1", "T\x00", "") },
		"card":           func() ([]string, error) { return community.BuildCreateArgv(exe, "card", "S-1", "T", "") },
		"newline":        func() ([]string, error) { return community.BuildCreateArgv(exe, "login", "S-1", "T\nx", "") },
		"empty title":    func() ([]string, error) { return community.BuildCreateArgv(exe, "login", "S-1", "", "") },
		"bad prefix": func() ([]string, error) {
			return community.BuildAliasCreateArgv(exe, "S-1", "A B", "me@example.invalid", "T")
		},
		"spaced mailbox": func() ([]string, error) {
			return community.BuildMailboxSetArgv(exe, "S-1", "A-1", "me @example.invalid")
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := call(); err == nil {
				t.Fatal("built")
			}
		})
	}
}

func spec(argv []string, stdin []byte) contract.ProcessSpec {
	return contract.ProcessSpec{Argv: argv, SessionDirectory: "/syn/d1", StdoutLimit: 1 << 20, StderrLimit: 1 << 16, Stdin: stdin}
}

func TestStdinIsAllowedOnlyForTheShapesThatNameAValueAndIsExactlyThatValueAndOneLineFeed(t *testing.T) {
	withValue, _ := community.BuildUpdateArgv(exe, "S-1", "L-1", "password")
	without, _ := community.BuildGetArgv(exe, "S-1", "L-1")
	noValue, _ := community.BuildCreateArgv(exe, "note", "S-1", "T", "")
	p := community.PROFILE
	for name, c := range map[string]struct {
		argv  []string
		stdin []byte
		want  bool
	}{
		"value with data": {withValue, []byte("x\n"), true}, "value empty": {withValue, nil, false}, "line feed only": {withValue, []byte("\n"), false},
		"no line feed":     {withValue, []byte("x"), false},
		"value too long":   {withValue, append(bytes.Repeat([]byte("x"), community.MaxStdinBytes), '\n'), false},
		"value at the max": {withValue, append(bytes.Repeat([]byte("x"), community.MaxValueBytes), '\n'), true},
		"get with data":    {without, []byte("x\n"), false}, "get empty": {without, nil, true},
		"create no value empty": {noValue, nil, true}, "create no value data": {noValue, []byte("x\n"), false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := p.StdinFits(spec(c.argv, c.stdin), exe); got != c.want {
				t.Fatalf("got %v", got)
			}
		})
	}
}

func TestTheChildEnvironmentIsTheSessionDirectoryAndFixedConstantsOnly(t *testing.T) {
	env := community.PROFILE.Environment(syntheticSession)
	for _, k := range sessionVariables {
		if env[k] != syntheticSession {
			t.Fatalf("%v", env)
		}
	}
	if env["PROTON_NO_INPUT"] == "" {
		t.Fatalf("%v", env)
	}
	want := append([]string{"PROTON_NO_INPUT", "PROTON_NO_LOG", "PROTON_NO_UPDATE_CHECK", "PROTON_LOG_LEVEL"}, append(sessionVariables, otherVariables...)...)
	if len(env) != len(want) {
		t.Fatalf("%v", env)
	}
	for _, k := range want {
		if _, ok := env[k]; !ok {
			t.Fatalf("missing %s", k)
		}
	}
}

func TestTheServerNeverRunsTheBackendUpdate(t *testing.T) {
	exe := "proton"
	for _, rest := range [][]string{{"update"}, {"update", "--output=json"}, {"self-update"}, {"pass", "update"}, {"account", "update"}} {
		if community.ArgvAllowed(append([]string{exe}, rest...), exe) {
			t.Fatalf("admitted %v", rest)
		}
	}
	if community.PROFILE.Environment(syntheticSession)["PROTON_NO_UPDATE_CHECK"] != "1" {
		t.Fatal("the update check is not off")
	}
}
