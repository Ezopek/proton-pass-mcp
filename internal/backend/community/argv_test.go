package community_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

const vectorsPath = "../../../testdata/vectors/secret-frames-vectors.json"

func TestEveryAcceptedVectorIsReproducedByteForByteAndReadBackByTheFakeCli(t *testing.T) {
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name      string            `json:"name"`
		InputHex  string            `json:"input_hex"`
		OK        bool              `json:"ok"`
		FieldsHex map[string]string `json:"fields_hex"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) < 40 {
		t.Fatalf("only %d vectors", len(vectors))
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			in, _ := hex.DecodeString(v.InputHex)
			got := fakecli.ReadFrames(in)
			if !v.OK {
				if got != nil {
					t.Fatalf("a refused input was read: %v", got)
				}
				return
			}
			want := map[string]string{}
			for k, h := range v.FieldsHex {
				b, _ := hex.DecodeString(h)
				want[k] = string(b)
			}
			if len(got) != len(want) {
				t.Fatalf("got %v, want %v", got, want)
			}
			for k := range want {
				if got[k] != want[k] {
					t.Fatalf("field %s differs", k)
				}
			}
			enc, err := community.EncodeFrames(want)
			if err != nil || !bytes.Equal(enc, in) {
				t.Fatalf("encode: %v %q", err, enc)
			}
		})
	}
}

func TestValuesAreNeverTrimmedAndTheLengthIsTheByteLength(t *testing.T) {
	data, err := community.EncodeFrames(map[string]string{"password": trickyPassword, "note": trickyNote})
	if err != nil {
		t.Fatal(err)
	}
	got := fakecli.ReadFrames(data)
	if got["password"] != trickyPassword || got["note"] != trickyNote {
		t.Fatalf("not read back exactly: %q", got)
	}
	enc, _ := community.EncodeFrames(map[string]string{"note": "é\U0001F510"})
	if string(enc) != "secret-frames/1\nnote:6\n\xc3\xa9\xf0\x9f\x94\x90\n" {
		t.Fatalf("%q", enc)
	}
}

func TestWhatTheCliWouldRefuseIsRefusedBeforeAProcessWithoutEchoingIt(t *testing.T) {
	bad := map[string]map[string]string{
		"nil": nil, "empty": {}, "empty password": {"password": ""}, "empty note": {"note": ""},
		"unknown totp-uri": {"totp-uri": "x"}, "unknown token": {"token": "x"}, "unknown with note": {"x": "x", "note": "n"},
		"invalid utf-8": {"password": pw + "\xed\xa0\x80"}, "too long": {"note": strings.Repeat("x", community.MaxFrameBytes+1)},
		"capitalised": {"Username": "x"}, "name": {"name": "x"},
	}
	for name, fields := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := community.EncodeFrames(fields)
			var fe *community.ErrFrame
			if err == nil || !asFrameErr(err, &fe) {
				t.Fatalf("not refused: %v", err)
			}
			if strings.Contains(err.Error(), pw) {
				t.Fatal("the refusal repeats a value")
			}
		})
	}
}

func asFrameErr(err error, target **community.ErrFrame) bool {
	fe, ok := err.(*community.ErrFrame)
	*target = fe
	return ok
}

func TestTheFramesWriterKnowsTheFourFieldsAndStillRefusesTheRest(t *testing.T) {
	user, mail := "API-TOKEN-AS-USERNAME-SENTINEL-77aa", "api-key-as-email-sentinel-91cd@example.invalid"
	in := map[string]string{"username": user, "email": mail, "password": pw, "note": "n"}
	data, err := community.EncodeFrames(in)
	if err != nil {
		t.Fatal(err)
	}
	got := fakecli.ReadFrames(data)
	for k, v := range in {
		if got[k] != v {
			t.Fatalf("%s differs", k)
		}
	}
	enc, _ := community.EncodeFrames(map[string]string{"username": "é"})
	if string(enc) != "secret-frames/1\nusername:2\n\xc3\xa9\n" {
		t.Fatalf("%q", enc)
	}
	for _, bad := range []map[string]string{{"username": ""}, {"email": ""}, {"Username": "x"}, {"totp-uri": "x"}, {"name": "x"}} {
		if _, err := community.EncodeFrames(bad); err == nil {
			t.Fatalf("accepted %v", bad)
		}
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
	add(community.BuildUpdateArgv(exe, "S-1", "L-1"))
	add(community.BuildCreateArgv(exe, "note", "S-1", "T", false))
	add(community.BuildCreateArgv(exe, "login", "S-1", "T", true))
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
		"create secret-file":   {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--secret-file=password=-", "--output=json"},
		"create note username": {exe, "pass", "items", "create", "--type=note", "--vault=S-1", "--name=T", "--username=u", "--output=json"},
		"create card":          {exe, "pass", "items", "create", "--type=card", "--vault=S-1", "--name=T", "--output=json"},
		"create newline":       {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T\nx", "--output=json"},
		"create empty name":    {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=", "--output=json"},
		"update no flag":       {exe, "pass", "items", "update", "--output=json", "--", "S-1/L-1"},
		"update frames+note":   {exe, "pass", "items", "update", "--secret-frames=-", "--note=x", "--output=json", "--", "S-1/L-1"},
		"username flag create": {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--username=u", "--output=json"},
		"email flag create":    {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--email=e@example.invalid", "--output=json"},
		"username+frames":      {exe, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--username=u", "--secret-frames=-", "--output=json"},
		"update username":      {exe, "pass", "items", "update", "--secret-frames=-", "--username=u", "--output=json", "--", "S-1/L-1"},
		"update email":         {exe, "pass", "items", "update", "--email=e", "--secret-frames=-", "--output=json", "--", "S-1/L-1"},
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
		"nul in title":   func() ([]string, error) { return community.BuildCreateArgv(exe, "login", "S-1", "T\x00", false) },
		"card":           func() ([]string, error) { return community.BuildCreateArgv(exe, "card", "S-1", "T", false) },
		"newline":        func() ([]string, error) { return community.BuildCreateArgv(exe, "login", "S-1", "T\nx", false) },
		"empty title":    func() ([]string, error) { return community.BuildCreateArgv(exe, "login", "S-1", "", false) },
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

func TestStdinIsAllowedOnlyForTheShapesThatNameTheFramesFlagAndIsBounded(t *testing.T) {
	withFrames, _ := community.BuildUpdateArgv(exe, "S-1", "L-1")
	without, _ := community.BuildGetArgv(exe, "S-1", "L-1")
	noFrames, _ := community.BuildCreateArgv(exe, "note", "S-1", "T", false)
	p := community.PROFILE
	for name, c := range map[string]struct {
		argv  []string
		stdin []byte
		want  bool
	}{
		"frames with data": {withFrames, []byte("x"), true}, "frames empty": {withFrames, nil, false},
		"frames too long":   {withFrames, bytes.Repeat([]byte("x"), community.MaxFrameBytes+1), false},
		"frames at the max": {withFrames, bytes.Repeat([]byte("x"), community.MaxFrameBytes), true},
		"get with data":     {without, []byte("x"), false}, "get empty": {without, nil, true},
		"create no frames empty": {noFrames, nil, true}, "create no frames data": {noFrames, []byte("x"), false},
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

func TestTheMaximumFramesInputEncodesWhole(t *testing.T) {
	size := community.MaxFrameBytes - len(community.FrameHeader) - len("note:") - 7 - 2
	data, err := community.EncodeFrames(map[string]string{"note": strings.Repeat("a", size)})
	if err != nil || len(data) != community.MaxFrameBytes {
		t.Fatalf("%v %d", err, len(data))
	}
	up, _ := community.BuildUpdateArgv(exe, "S-1", "N-1")
	if !community.PROFILE.StdinFits(spec(up, data), exe) {
		t.Fatal("the profile refuses the maximum frames")
	}
	if _, err := community.EncodeFrames(map[string]string{"note": strings.Repeat("a", size+1)}); err == nil {
		t.Fatal("one byte more was accepted")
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
