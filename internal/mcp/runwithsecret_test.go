package mcp

import (
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/child"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
)

// Translation of the server-level tests of tests/test_run_with_secret.py (Listing, Audit and the
// parts of Results that are the server's): the tool through the real transport, audit log and
// receipt rendering, over a fake selected read and a fake process boundary.

const secret = "pw-SYNTHETIC-4f2a"

type readerFunc func(operation string, args map[string]any) core.Receipt

func (f readerFunc) ReadSelected(operation string, args map[string]any) core.Receipt {
	return f(operation, args)
}

type recorder struct {
	starts []child.Spec
	out    string
}

func (r *recorder) run(spec child.Spec) child.Result {
	r.starts = append(r.starts, spec)
	spec.Out.Feed([]byte(r.out))
	code := 0
	return child.Result{Termination: child.Exited, ExitCode: &code}
}

func okReader(value any) readerFunc {
	return func(string, map[string]any) core.Receipt {
		return core.Receipt{"outcome": "ok", "code": "none", "next_action": "none", "value": value}
	}
}

func call(h *harness, arguments map[string]any) (map[string]any, bool) {
	h.t.Helper()
	replies := h.exchange(initMsg("2025-06-18"), inited, rpc(2, "tools/call", msg{"name": "run_with_secret", "arguments": arguments}))
	r := replies[1]
	return receipt(h.t, r), r["result"].(msg)["isError"].(bool)
}

func goodArguments(overrides map[string]any) map[string]any {
	m := map[string]any{"vault": "work", "item_id": "L-1", "field": "login.password", "command": []string{"/usr/bin/curl", "--fail", "-d", "@-", "https://example.invalid"}}
	for k, v := range overrides {
		m[k] = v
	}
	return m
}

func TestTheToolIsListedBetweenSearchAndTheReadsWithAClosedSchema(t *testing.T) {
	tools, err := Tools()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range tools {
		names = append(names, tool.Name)
	}
	if !reflect.DeepEqual(names[2:5], []string{"search", "run_with_secret", "read_login"}) {
		t.Fatal(names)
	}
	var text string
	for _, tool := range tools {
		if tool.Name == "run_with_secret" {
			text = tool.Description
			schema := string(tool.InputSchema)
			for _, want := range []string{`"additionalProperties":false`, `"required":["vault","item_id","field","command"]`, `"minItems":1`, `"pattern":"[A-Z_][A-Z0-9_]*"`} {
				if !strings.Contains(strings.ReplaceAll(strings.ReplaceAll(schema, " ", ""), "\n", ""), want) {
					t.Errorf("schema lacks %s", want)
				}
			}
		}
	}
	for _, phrase := range []string{"Masking hides only the exact value", "must never print, transform or store a secret", "stdin by default", "/dev/stdin",
		"no newline", "[masked]", "timeout", "not run again", "no shell", "30 s", "300 s", "65536"} {
		if !strings.Contains(text, phrase) {
			t.Errorf("the description lacks %q", phrase)
		}
	}
}

func TestOneLinePerCallWithToolVaultItemProgramAndOutcomeAndNoValue(t *testing.T) {
	h := newHarness(t)
	rec := &recorder{out: secret}
	h.reader, h.spawn = okReader(secret), rec.run
	got, isError := call(h, goodArguments(nil))
	if got["outcome"] != "ok" || isError || got["stdout"] != "[masked]" {
		t.Fatal(got)
	}
	want := []map[string]any{{"tool": "run_with_secret", "vault": "work", "item_id": "L-1", "argv0": "/usr/bin/curl", "field": "login.password",
		"outcome": "ok", "code": "none"}}
	lines := h.auditLines()
	delete(lines[0], "time")
	if !reflect.DeepEqual(lines, want) {
		t.Fatalf("%v", lines)
	}
	data, _ := os.ReadFile(h.auditPath)
	for _, s := range []string{secret, "--fail", "example.invalid", "@-"} {
		if strings.Contains(string(data), s) {
			t.Errorf("the line holds %q", s)
		}
	}
}

func TestARefusalAndATimeoutAreAuditedWithTheirCodes(t *testing.T) {
	h := newHarness(t)
	h.reader = readerFunc(func(string, map[string]any) core.Receipt {
		return core.Receipt{"outcome": "denied", "code": "scope_denied", "next_action": "contact_operator"}
	})
	h.spawn = func(child.Spec) child.Result { t.Error("started"); return child.Result{} }
	call(h, goodArguments(map[string]any{"command": []string{}}))
	call(h, goodArguments(map[string]any{"command": []string{"tool"}}))
	h2 := newHarness(t)
	h2.reader = okReader(secret)
	h2.spawn = func(child.Spec) child.Result { return child.Result{Termination: child.Timeout} }
	call(h2, goodArguments(map[string]any{"command": []string{"sleep", "99"}}))
	var got [][3]any
	for _, l := range append(h.auditLines(), h2.auditLines()...) {
		got = append(got, [3]any{l["outcome"], l["code"], l["argv0"]})
	}
	want := [][3]any{{"denied", "invalid_request", nil}, {"denied", "scope_denied", "tool"}, {"unknown", "timeout", "sleep"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
}

func TestTheFieldAndTheVaultAndTheItemInTheLineAreOnlyWhatHasTheShapeOfThem(t *testing.T) {
	h := newHarness(t)
	h.reader = readerFunc(func(string, map[string]any) core.Receipt {
		return core.Receipt{"outcome": "denied", "code": "scope_denied", "next_action": "contact_operator"}
	})
	call(h, goodArguments(map[string]any{"vault": "WORK key", "item_id": "a b", "field": "login.totp"}))
	call(h, goodArguments(map[string]any{"field": []string{"login.password"}}))
	call(h, goodArguments(map[string]any{"field": "PW=" + secret}))
	call(h, goodArguments(map[string]any{"vault": []string{"work", "Bad", "home"}})) // a list is still written, key by key
	lines := h.auditLines()
	var got [][3]any
	for _, l := range lines {
		got = append(got, [3]any{l["vault"], l["item_id"], l["field"]})
	}
	want := [][3]any{{nil, nil, "login.totp"}, {"work", "L-1", nil}, {"work", "L-1", nil}, {"work,home", "L-1", "login.password"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	data, _ := os.ReadFile(h.auditPath)
	if strings.Contains(string(data), secret) {
		t.Error("the value is in the log")
	}
}

func TestAnOddProgramNameIsNotWrittenDown(t *testing.T) {
	h := newHarness(t)
	h.reader, h.spawn = okReader(secret), (&recorder{}).run
	for _, first := range []string{"a\nb", strings.Repeat("x", 257), "\x1b[31m", strings.Repeat("x", 256)} {
		call(h, goodArguments(map[string]any{"command": []string{first, "y"}}))
	}
	var got []any
	for _, l := range h.auditLines() {
		got = append(got, l["argv0"])
	}
	if !reflect.DeepEqual(got, []any{nil, nil, nil, strings.Repeat("x", 256)}) {
		t.Fatalf("%v", got)
	}
}

func TestABoundaryThatPanicsEndsAsAnInternalFailureWithoutTextAndIsAudited(t *testing.T) {
	h := newHarness(t)
	h.reader = okReader(secret)
	h.spawn = func(child.Spec) child.Result { panic(secret) }
	got, isError := call(h, goodArguments(nil))
	if got["outcome"] != "unavailable" || got["code"] != "capability_disabled" || !isError {
		t.Fatal(got)
	}
	lines := h.auditLines()
	if len(lines) != 1 || lines[0]["tool"] != "run_with_secret" || lines[0]["code"] != "capability_disabled" {
		t.Fatal(lines)
	}
	if _, has := lines[0]["argv0"]; has || lines[0]["vault"] != nil || lines[0]["item_id"] != nil { // audited without any of the details
		t.Fatal(lines[0])
	}
	if got["operation"] != "unknown" { // as in Python: run_with_secret is not an operation of the core
		t.Fatal(got["operation"])
	}
	data, _ := os.ReadFile(h.auditPath)
	if strings.Contains(string(data), secret) || strings.Contains(fmtAll(got), secret) {
		t.Error("the value is in the receipt or the log")
	}
}

func fmtAll(m map[string]any) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(fmt.Sprint(m), "\n", " ")), " ")
}

func TestTheAuditLineThatCannotBeWrittenWithholdsTheResult(t *testing.T) {
	h := newHarness(t)
	h.reader, h.spawn = okReader(secret), (&recorder{out: "x"}).run
	if err := os.MkdirAll(h.auditPath, 0o700); err != nil { // a directory where the file should be
		t.Fatal(err)
	}
	got, isError := call(h, goodArguments(nil))
	if got["outcome"] != "unavailable" || got["code"] != "audit_unavailable" || !isError || got["stdout"] != nil {
		t.Fatal(got)
	}
}

func TestTheServerStartsCommandsThroughTheRealProcessBoundaryByDefault(t *testing.T) {
	// the default Spawn is child.Run: a request that is well formed, with a program that does not exist, ends as spawn_failed
	h := newHarness(t)
	h.reader = okReader(secret)
	got, isError := call(h, goodArguments(map[string]any{"command": []string{"/nonexistent/program"}}))
	if got["code"] != "spawn_failed" || got["outcome"] != "failed" || !isError {
		t.Fatal(got)
	}
}

func TestWithoutAConfigurationTheCoreItselfAnswersCapabilityDisabledAndNothingStarts(t *testing.T) {
	h := newHarness(t)
	h.spawn = func(child.Spec) child.Result { t.Error("started"); return child.Result{} }
	got, isError := call(h, goodArguments(nil)) // the default reader is the core, which cannot read before the core stage
	if got["outcome"] != "unavailable" || got["code"] != "capability_disabled" || got["next_action"] != "inspect_capability" || !isError {
		t.Fatal(got)
	}
	if got["operation"] != "run_with_secret" {
		t.Fatal(got)
	}
}
