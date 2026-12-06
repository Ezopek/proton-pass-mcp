package secretrun

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/child"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/strictjson"
)

const pw = "pw-SYNTHETIC-4f2a"

var limits = contract.DefaultLimits()

// The good request of tests/test_run_with_secret.py.
func good() map[string]any {
	return map[string]any{"vault": "work", "item_id": "L-1", "field": "login.password", "command": []any{"tool", "--flag"}}
}

func with(overrides map[string]any) map[string]any {
	m := good()
	for k, v := range overrides {
		m[k] = v
	}
	return m
}

// object is the arguments as the server hands them over: strictly parsed JSON.
func object(t testing.TB, arguments map[string]any) *strictjson.Object {
	t.Helper()
	data, err := json.Marshal(arguments)
	if err != nil {
		t.Fatal(err)
	}
	return parse(t, string(data))
}

func parse(t testing.TB, text string) *strictjson.Object {
	t.Helper()
	doc, err := strictjson.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return doc.(*strictjson.Object)
}

// fakeReader answers every selected read the same way and records what it was asked.
type fakeReader struct {
	receipt core.Receipt
	asked   []map[string]any
	ops     []string
}

func okRead(value any) core.Receipt {
	return core.Receipt{"outcome": "ok", "code": "none", "next_action": "none", "value": value}
}

func (f *fakeReader) ReadSelected(operation string, args map[string]any) core.Receipt {
	f.ops = append(f.ops, operation)
	f.asked = append(f.asked, args)
	return f.receipt
}

// fakeChild is the process boundary: it records every start, replays out and err into the sinks.
type fakeChild struct {
	out, err    [][]byte
	termination string
	exit        *int
	echo        bool
	starts      []child.Spec
}

func (f *fakeChild) run(spec child.Spec) child.Result {
	f.starts = append(f.starts, spec)
	for _, chunk := range f.out {
		spec.Out.Feed(chunk)
	}
	if f.echo && len(spec.Stdin) > 0 {
		spec.Out.Feed(spec.Stdin)
	}
	for _, chunk := range f.err {
		spec.Err.Feed(chunk)
	}
	return child.Result{Termination: f.termination, ExitCode: f.exit}
}

func newCase(value any) (*fakeReader, *fakeChild, Env) {
	r := &fakeReader{receipt: okRead(value)}
	c := &fakeChild{termination: child.Exited, exit: intp(0)}
	return r, c, Env{Reader: r, Spawn: c.run, Limits: limits, Now: func() time.Time { return time.Unix(0, 0) }}
}

func intp(n int) *int { return &n }

func triple(r core.Receipt) core.Triple {
	return core.Triple{r["outcome"].(string), r["code"].(string), r["next_action"].(string)}
}

var invalid = core.Triple{"denied", "invalid_request", "correct_request"}

// Refusals: everything wrong with the arguments is refused as invalid_request before any secret is read.

func TestRefusedBeforeTheReadAndWithoutAStart(t *testing.T) {
	cases := map[string]map[string]any{}
	add := func(name string, overrides map[string]any) { cases[name] = with(overrides) }
	for i, command := range []any{[]any{}, []any{""}, []any{"", "x"}, "ls", []any{"ls", 1.0}, []any{"ls", nil}, []any{[]any{"ls"}}, nil,
		map[string]any{"a": "b"}, []any{"ls\x00"}, []any{"ls", "a\x00b"}} {
		add("command "+string(rune('a'+i)), map[string]any{"command": command})
	}
	for i, env := range []any{"", "path", "Path", "1A", "A-B", "A B", "A.B", "a", "ÄB", 5.0, nil, []any{"A"}, "A\n", "A\x00", "$A", "A=1"} {
		add("env "+string(rune('a'+i)), map[string]any{"env": env})
	}
	for i, cwd := range []any{"", 5.0, []any{"/"}, "\x00/x", "a\x00", nil} {
		add("cwd "+string(rune('a'+i)), map[string]any{"cwd": cwd})
	}
	for i, timeout := range []any{0.0, -1.0, -0.001, "5", nil, true, false, []any{5.0}, limits.CommandMaxTimeout.Seconds() + 0.001, 1e9} {
		add("timeout "+string(rune('a'+i)), map[string]any{"timeout_s": timeout})
	}
	for i, overrides := range []map[string]any{{"extra": 1.0}, {"field": "login.otp"}, {"field": "note"}, {"field": 5.0}, {"vault": 5.0},
		{"vault": []any{"work"}}, {"item_id": 5.0}, {"vault": "w\x00"}, {"item_id": "L\x00"}} {
		add("shape "+string(rune('a'+i)), overrides)
	}
	for name, arguments := range cases {
		r, c, env := newCase(pw)
		got := Run(env, object(t, arguments))
		if triple(got) != invalid || len(r.asked) != 0 || len(c.starts) != 0 {
			t.Errorf("%s (%v): %v, asked %d, started %d", name, arguments, got, len(r.asked), len(c.starts))
		}
	}
}

func TestEachRequiredArgumentIsRequired(t *testing.T) {
	for _, name := range []string{"vault", "item_id", "field", "command"} {
		arguments := good()
		delete(arguments, name)
		if got := Run(newEnv(), object(t, arguments)); triple(got) != invalid {
			t.Errorf("%s: %v", name, got)
		}
	}
	if got := Run(newEnv(), &strictjson.Object{Values: map[string]any{}}); triple(got) != invalid {
		t.Error(got)
	}
	if got := Run(newEnv(), nil); triple(got) != invalid {
		t.Error(got)
	}
}

func newEnv() Env {
	_, _, env := newCase(pw)
	return env
}

func TestNotAFiniteNumberIsNotATimeLimit(t *testing.T) {
	// the strict parser has no NaN or Infinity, and an out-of-range literal is no finite number either
	for _, literal := range []string{"1e999", "-1e999", "1e400", strings.Repeat("9", 400)} {
		o := parse(t, `{"vault":"work","item_id":"L-1","field":"login.password","command":["x"],"timeout_s":`+literal+`}`)
		if ParseRequest(o, limits) != nil {
			t.Errorf("%s accepted", literal)
		}
	}
	for _, text := range []string{`NaN`, `Infinity`, `-Infinity`} {
		if _, err := strictjson.Parse([]byte(`{"timeout_s":` + text + `}`)); err == nil {
			t.Errorf("%s parsed", text)
		}
	}
}

func TestAGoodVariableNameIsAcceptedWhateverItsShape(t *testing.T) {
	for _, name := range []string{"A", "_", "A1", "_9Z", "SOME_SECRET_9", strings.Repeat("Z", 200)} {
		_, c, env := newCase(pw)
		got := Run(env, object(t, with(map[string]any{"env": name})))
		if got["outcome"] != "ok" || c.starts[len(c.starts)-1].EnvName != name || c.starts[len(c.starts)-1].EnvValue != pw {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestTheDirectoryIsANonEmptyPathWithoutNulAbsoluteOrNot(t *testing.T) {
	for _, cwd := range []string{"/", ".", "relative/dir", "~"} {
		_, c, env := newCase(pw)
		if got := Run(env, object(t, with(map[string]any{"cwd": cwd}))); got["outcome"] != "ok" || c.starts[0].Dir != cwd {
			t.Errorf("%s: %v", cwd, got)
		}
	}
	_, c, env := newCase(pw)
	Run(env, object(t, good()))
	if c.starts[0].Dir != "" {
		t.Error("none given: the server's own directory")
	}
}

func TestTheTimeLimitIsANumberAboveZeroUpToTheMaximum(t *testing.T) {
	for _, s := range []float64{0.001, 1, 2.5, limits.CommandMaxTimeout.Seconds()} {
		_, c, env := newCase(pw)
		if got := Run(env, object(t, with(map[string]any{"timeout_s": s}))); got["outcome"] != "ok" ||
			c.starts[0].Timeout != time.Duration(s*float64(time.Second)) {
			t.Errorf("%v: %v", s, got)
		}
	}
	_, c, env := newCase(pw)
	Run(env, object(t, good()))
	if c.starts[0].Timeout != limits.CommandTimeout {
		t.Errorf("the default is the limit's: %v", c.starts[0].Timeout)
	}
}

func TestARequestJustWithinTheSizeLimitIsAcceptedAndOneByteMoreIsNot(t *testing.T) {
	base := with(map[string]any{"command": []any{"x"}})
	data, _ := json.Marshal(base)
	room := limits.RequestBytes - len(data)
	for _, c := range []struct {
		extra int
		ok    bool
	}{{room + 1, true}, {room + 2, false}} {
		_, _, env := newCase(pw)
		got := Run(env, object(t, with(map[string]any{"command": []any{"x" + strings.Repeat("x", c.extra-1)}})))
		if (got["outcome"] == "ok") != c.ok {
			t.Errorf("%d: %v", c.extra, got["code"])
		}
	}
}

func TestTheSizeIsCountedOnPythonsText(t *testing.T) {
	// non-ASCII is its UTF-8 length, an escape is as long as Python writes it, a number as Python writes it
	a := parse(t, `{"vault":"w","item_id":"i","field":"login.password","command":["é\u0001\n\"\\"],"timeout_s":1E2}`)
	want := len(`{"vault":"w","item_id":"i","field":"login.password","command":["é\u0001\n\"\\"],"timeout_s":100.0}`)
	if got := sizeOf(a, "1E2"); got != want {
		t.Errorf("%d != %d", got, want)
	}
	for in, out := range map[string]string{"2.5": "2.5", "1e16": "1e+16", "1e15": "1000000000000000.0", "0.0001": "0.0001", "0.00001": "1e-05",
		"1.5e-7": "1.5e-07", "123456789012345678": "123456789012345678", "-0": "0", "100.0": "100.0", "0.1": "0.1", "12345.678": "12345.678"} {
		if got := pyNumber(strictjson.Number(in)); got != out {
			t.Errorf("%s: %s != %s", in, got, out)
		}
	}
}

func TestADecisionFunctionTakesOnlyAnObject(t *testing.T) {
	if ParseRequest(nil, limits) != nil {
		t.Fatal("nil")
	}
	r := ParseRequest(object(t, with(map[string]any{"env": "TOKEN", "cwd": "/tmp", "timeout_s": 3})), limits)
	want := Request{Vault: "work", ItemID: "L-1", Field: "login.password", Command: []string{"tool", "--flag"}, Env: "TOKEN", Cwd: "/tmp",
		Timeout: 3 * time.Second, timeoutS: 3}
	if r == nil || !reflect.DeepEqual(*r, want) {
		t.Fatalf("%+v", r)
	}
}

// The read.

func TestTheReadIsOfTheFieldAndBindsNothingElse(t *testing.T) {
	r, _, env := newCase(pw)
	Run(env, object(t, good()))
	Run(env, object(t, with(map[string]any{"field": "note.body", "item_id": "N-1"})))
	Run(env, object(t, with(map[string]any{"field": "login.totp"})))
	if !reflect.DeepEqual(r.ops, []string{"read.login", "read.note", "read.login"}) ||
		!reflect.DeepEqual(r.asked, []map[string]any{{"vault": "work", "item_id": "L-1", "field": "login.password"},
			{"vault": "work", "item_id": "N-1"}, {"vault": "work", "item_id": "L-1", "field": "login.totp"}}) {
		t.Fatalf("%v %v", r.ops, r.asked)
	}
}

func TestTheCoresRefusalIsTheReceiptWithNothingElseItCarries(t *testing.T) {
	r, c, env := newCase(pw)
	r.receipt = core.Receipt{"outcome": "denied", "code": "scope_denied", "next_action": "contact_operator", "value": pw, "vault": "work"}
	got := Run(env, object(t, good()))
	if triple(got) != (core.Triple{"denied", "scope_denied", "contact_operator"}) || len(c.starts) != 0 {
		t.Fatal(got)
	}
	keys := map[string]bool{}
	for k := range got {
		keys[k] = true
	}
	if !reflect.DeepEqual(keys, map[string]bool{"schema": true, "operation": true, "outcome": true, "code": true, "next_action": true, "observed_at": true}) ||
		got["operation"] != "run_with_secret" || got["schema"] != "v1" {
		t.Fatal(got)
	}
}

func TestAnItemThatCannotBeResolvedIsNotFoundAndStartsNothing(t *testing.T) {
	r, c, env := newCase(pw)
	r.receipt = core.Receipt{"outcome": "unavailable", "code": "field_missing", "next_action": "correct_request"}
	got := Run(env, object(t, good()))
	if triple(got) != (core.Triple{"not_found", "none", "correct_request"}) || len(c.starts) != 0 || got["stdout"] != nil {
		t.Fatal(got)
	}
}

func TestACoreThatReturnsNoUsableTextValueIsAnUpstreamFailureAndStartsNothing(t *testing.T) {
	for _, value := range []any{5, nil, []byte("bytes"), "\xff\xfe"} {
		r, c, env := newCase(value)
		r.receipt = okRead(value)
		got := Run(env, object(t, good()))
		if triple(got) != (core.Triple{"unavailable", "upstream_unavailable", "contact_operator"}) || len(c.starts) != 0 {
			t.Errorf("%v: %v", value, got)
		}
	}
}

func TestAReadThatIsNotAReceiptPanicsAndStartsNothing(t *testing.T) {
	r, c, env := newCase(pw)
	r.receipt = core.Receipt{}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		Run(env, object(t, good()))
	}()
	if len(c.starts) != 0 {
		t.Error("started")
	}
}

// Delivery.

func TestTheValueGoesToStdinAsItsExactBytesByDefaultAndNowhereElse(t *testing.T) {
	_, c, env := newCase(pw)
	got := Run(env, object(t, good()))
	if got["outcome"] != "ok" || got["code"] != "none" || len(c.starts) != 1 {
		t.Fatal(got)
	}
	s := c.starts[0]
	if string(s.Stdin) != pw || s.EnvName != "" || !reflect.DeepEqual(s.Argv, []string{"tool", "--flag"}) {
		t.Fatalf("%+v", s)
	}
}

func TestTheBytesAreThoseOfTheFieldWhateverTheyAre(t *testing.T) {
	tricky := "  lead\x00and trail\t\nż\U0001F510 "
	_, c, env := newCase(tricky)
	Run(env, object(t, good()))
	if string(c.starts[0].Stdin) != tricky {
		t.Fatal(c.starts[0].Stdin)
	}
}

func TestWithEnvTheValueIsInThatOneVariableAndStdinIsNotUsed(t *testing.T) {
	_, c, env := newCase(pw)
	got := Run(env, object(t, with(map[string]any{"env": "API_TOKEN", "cwd": "/work", "timeout_s": 7})))
	if got["outcome"] != "ok" {
		t.Fatal(got)
	}
	s := c.starts[0]
	if s.Stdin != nil || s.EnvName != "API_TOKEN" || s.EnvValue != pw || s.Dir != "/work" || s.Timeout != 7*time.Second ||
		!reflect.DeepEqual(s.Argv, []string{"tool", "--flag"}) {
		t.Fatalf("%+v", s)
	}
}

func TestAValueWithANulByteCannotBePutInAVariableAndIsNotStarted(t *testing.T) {
	_, c, env := newCase("ab\x00cd")
	got := Run(env, object(t, with(map[string]any{"env": "API_TOKEN"})))
	if triple(got) != invalid || len(c.starts) != 0 {
		t.Fatal(got)
	}
	if got := Run(env, object(t, good())); got["outcome"] != "ok" || string(c.starts[0].Stdin) != "ab\x00cd" { // on stdin it is just bytes
		t.Fatal(got)
	}
}

func TestTheCommandIsHandedOverAsTheArgvItWas(t *testing.T) {
	_, c, env := newCase(pw)
	Run(env, object(t, with(map[string]any{"command": []any{"a b", "", "--x=$HOME", "*"}})))
	if !reflect.DeepEqual(c.starts[0].Argv, []string{"a b", "", "--x=$HOME", "*"}) {
		t.Fatal(c.starts[0].Argv)
	}
}

func TestAnEmptyValueIsDeliveredAsNoBytesAndNothingIsMasked(t *testing.T) {
	_, c, env := newCase("")
	c.out = [][]byte{[]byte("some output")}
	got := Run(env, object(t, good()))
	if got["outcome"] != "ok" || c.starts[0].Stdin == nil || len(c.starts[0].Stdin) != 0 || got["stdout"] != "some output" || got["masked_count"] != 0 {
		t.Fatalf("%v %#v", got, c.starts[0].Stdin)
	}
}

// Results.

func TestACommandThatRanIsOkWithItsExitCodeWhateverItIs(t *testing.T) {
	for _, code := range []int{0, 1, 3, 127, -9} {
		_, c, env := newCase(pw)
		c.exit = intp(code)
		got := Run(env, object(t, good()))
		if triple(got) != core.OK || got["exit_code"] != code {
			t.Errorf("%d: %v", code, got)
		}
	}
}

func TestTheResultHasExactlyTheseFieldsAndNeverTheValue(t *testing.T) {
	_, c, env := newCase(pw)
	c.out, c.err = [][]byte{[]byte("out")}, [][]byte{[]byte("err")}
	got := Run(env, object(t, good()))
	keys := map[string]bool{}
	for k := range got {
		keys[k] = true
	}
	want := map[string]bool{}
	for _, k := range strings.Fields("schema operation outcome code next_action observed_at exit_code stdout stderr masked_count truncated") {
		want[k] = true
	}
	if !reflect.DeepEqual(keys, want) || got["operation"] != "run_with_secret" || got["stdout"] != "out" || got["stderr"] != "err" ||
		got["masked_count"] != 0 || got["truncated"] != false || got["observed_at"] != "1970-01-01T00:00:00Z" {
		t.Fatal(got)
	}
}

func TestTheValueOnStdoutAndOnStderrIsMaskedAndCounted(t *testing.T) {
	_, c, env := newCase(pw)
	c.out = [][]byte{[]byte("before " + pw + " and " + pw + " after")}
	c.err = [][]byte{[]byte(pw)}
	got := Run(env, object(t, good()))
	if got["stdout"] != "before [masked] and [masked] after" || got["stderr"] != "[masked]" || got["masked_count"] != 3 {
		t.Fatal(got)
	}
}

func TestAValueSplitOverTwoReadsIsMasked(t *testing.T) {
	for cut := 1; cut < len(pw); cut++ {
		_, c, env := newCase(pw)
		c.out = [][]byte{[]byte("x" + pw[:cut]), []byte(pw[cut:] + "y")}
		c.err = [][]byte{[]byte(pw[:cut]), []byte(pw[cut:] + "mid")}
		got := Run(env, object(t, good()))
		if got["stdout"] != "x[masked]y" || got["stderr"] != "[masked]mid" || got["masked_count"] != 2 {
			t.Errorf("cut %d: %v", cut, got)
		}
	}
}

func TestAValueSplitAcrossManySingleByteReadsIsMasked(t *testing.T) {
	_, c, env := newCase(pw)
	for _, b := range []byte("<" + pw + ">") {
		c.out = append(c.out, []byte{b})
	}
	got := Run(env, object(t, good()))
	if got["stdout"] != "<[masked]>" || got["masked_count"] != 1 {
		t.Fatal(got)
	}
}

func TestAValueThatStraddlesTheOutputLimitIsMaskedBeforeTheCut(t *testing.T) {
	limit := limits.CommandOutputBytes
	for _, start := range []int{limit - len(pw) - 1, limit - len(pw)/2, limit - 1, limit, limit - 8} {
		_, c, env := newCase(pw)
		c.out = [][]byte{[]byte(strings.Repeat(".", start) + pw + strings.Repeat("T", limit))}
		got := Run(env, object(t, good()))
		want := (strings.Repeat(".", start) + "[masked]" + strings.Repeat("T", limit))[:limit]
		if got["truncated"] != true || strings.Contains(got["stdout"].(string), pw[:8]) || got["stdout"] != want || got["masked_count"] != 1 {
			t.Errorf("start %d: truncated %v, count %v", start, got["truncated"], got["masked_count"])
		}
	}
}

func TestTheOutputIsCutAfterTheMaskSoAMaskedValueShortensIt(t *testing.T) {
	_, c, env := newCase(pw)
	c.out = [][]byte{[]byte(strings.Repeat("a", limits.CommandOutputBytes-8) + pw)}
	got := Run(env, object(t, good()))
	if got["truncated"] != false || got["masked_count"] != 1 || len(got["stdout"].(string)) != limits.CommandOutputBytes ||
		!strings.HasSuffix(got["stdout"].(string), "[masked]") {
		t.Fatal(got["truncated"], got["masked_count"])
	}
}

func TestEachStreamIsCutOnItsOwnAndAValueAfterTheCutIsStillCounted(t *testing.T) {
	limit := limits.CommandOutputBytes
	_, c, env := newCase(pw)
	c.out = [][]byte{[]byte(strings.Repeat("o", limit) + "more" + pw)}
	c.err = [][]byte{[]byte(strings.Repeat("e", 10))}
	got := Run(env, object(t, good()))
	if got["stdout"] != strings.Repeat("o", limit) || got["stderr"] != strings.Repeat("e", 10) || got["truncated"] != true || got["masked_count"] != 1 {
		t.Fatal(got["truncated"], got["masked_count"])
	}
}

func TestATimeoutIsUnknownNeverAResultOfTheCommandAndItStartedOnce(t *testing.T) {
	_, c, env := newCase(pw)
	c.termination, c.exit = child.Timeout, nil
	c.out = [][]byte{[]byte("partial " + pw[:5])}
	got := Run(env, object(t, good()))
	if triple(got) != timeoutTriple || got["exit_code"] != nil || len(c.starts) != 1 || got["stdout"] != "partial "+pw[:5] {
		t.Fatal(got)
	}
	c.out = [][]byte{[]byte(pw)}
	if got := Run(env, object(t, good())); got["stdout"] != "[masked]" {
		t.Fatal(got)
	}
}

func TestATimeoutWithAnExitCodeFromTheBoundaryStillHasNone(t *testing.T) {
	_, c, env := newCase(pw)
	c.termination, c.exit = child.Timeout, intp(0)
	if got := Run(env, object(t, good())); got["code"] != "timeout" || got["exit_code"] != nil {
		t.Fatal(got)
	}
}

func TestACommandThatCouldNotBeStartedIsFailedWithNoOutput(t *testing.T) {
	_, c, env := newCase(pw)
	c.termination, c.exit = child.SpawnFailed, intp(0)
	got := Run(env, object(t, good()))
	if triple(got) != (core.Triple{"failed", "spawn_failed", "correct_request"}) || got["exit_code"] != nil || got["stdout"] != "" || got["stderr"] != "" ||
		len(c.starts) != 1 {
		t.Fatal(got)
	}
}

func TestAnyOtherReportOfTheBoundaryIsTakenAsUnknown(t *testing.T) {
	_, c, env := newCase(pw)
	c.termination, c.exit = "gone", intp(0)
	if got := Run(env, object(t, good())); triple(got) != timeoutTriple || got["exit_code"] != nil {
		t.Fatal(got)
	}
}

func TestTheLimitsItIsGivenAreTheOnesApplied(t *testing.T) {
	_, c, env := newCase(pw)
	env.Limits = contract.Limits{CommandOutputBytes: 10, CommandMaxTimeout: 5 * time.Second, CommandTimeout: 2 * time.Second, RequestBytes: 200}
	c.out = [][]byte{[]byte("0123456789ABC")}
	got := Run(env, object(t, good()))
	if got["stdout"] != "0123456789" || got["truncated"] != true || c.starts[0].Timeout != 2*time.Second {
		t.Fatal(got)
	}
	for _, arguments := range []map[string]any{with(map[string]any{"timeout_s": 5.5}), with(map[string]any{"command": []any{strings.Repeat("x", 300)}})} {
		if got := Run(env, object(t, arguments)); got["code"] != "invalid_request" {
			t.Error(got)
		}
	}
	if len(c.starts) != 1 {
		t.Error("started")
	}
}

// The audit fields.

func TestTheFieldAndTheProgramAreLoggedOnlyWhenTheyHaveTheShapeOfANameAndAKnownSelector(t *testing.T) {
	for _, c := range []struct {
		arguments    map[string]any
		argv0, field any
	}{
		{good(), "tool", "login.password"},
		{with(map[string]any{"field": []any{"login.password"}}), "tool", nil},
		{with(map[string]any{"field": "PW=" + pw}), "tool", nil},
		{with(map[string]any{"field": "login.totp"}), "tool", "login.totp"},
		{with(map[string]any{"command": []any{"a\nb", "y"}}), nil, "login.password"},
		{with(map[string]any{"command": []any{strings.Repeat("x", 257), "y"}}), nil, "login.password"},
		{with(map[string]any{"command": []any{"\x1b[31m"}}), nil, "login.password"},
		{with(map[string]any{"command": []any{strings.Repeat("x", 256)}}), strings.Repeat("x", 256), "login.password"},
		{with(map[string]any{"command": []any{}}), nil, "login.password"},
		{with(map[string]any{"command": "ls"}), nil, "login.password"},
		{with(map[string]any{"command": []any{"żółć"}}), "żółć", "login.password"},
	} {
		got := AuditFields(object(t, c.arguments))
		if got["argv0"] != c.argv0 || got["field"] != c.field {
			t.Errorf("%v: %v", c.arguments, got)
		}
	}
}
