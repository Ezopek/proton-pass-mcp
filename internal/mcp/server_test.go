package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/Ezopek/proton-pass-mcp/internal/child"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/fill"
	"github.com/Ezopek/proton-pass-mcp/internal/secretrun"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

type harness struct {
	t         *testing.T
	auditPath string
	maxLine   int
	core      *core.Core
	reader    secretrun.Reader // the selected read of run_with_secret; the core's own when nil
	spawn     child.Func       // its process boundary; the real one when nil
	open      fill.OpenPage    // the browser of the login tool; none when nil
}

func newHarness(t *testing.T) *harness {
	return &harness{t: t, auditPath: filepath.Join(t.TempDir(), "state", "audit.jsonl")}
}

// exchange sends every message (a map, a string or []byte sent as is) on a line of its own and returns the parsed reply lines.
func (h *harness) exchange(messages ...any) []map[string]any {
	h.t.Helper()
	var in bytes.Buffer
	for _, m := range messages {
		switch v := m.(type) {
		case string:
			in.WriteString(v)
		case []byte:
			in.Write(v)
		default:
			data, err := json.Marshal(v)
			if err != nil {
				h.t.Fatal(err)
			}
			in.Write(data)
		}
		in.WriteByte('\n')
	}
	var out bytes.Buffer
	srv, err := New(Options{Version: "test", AuditPath: h.auditPath, Core: h.core, Reader: h.reader, Spawn: h.spawn, OpenPage: h.open})
	if err != nil {
		h.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := Serve(ctx, srv, &StrictTransport{In: &in, Out: &out, MaxLine: h.maxLine}); err != nil {
		h.t.Fatalf("serve: %v", err)
	}
	raw := out.Bytes()
	for _, b := range raw {
		if b >= 0x80 {
			h.t.Fatalf("a non-ASCII byte on the output: %q", raw)
		}
	}
	var replies []map[string]any
	for _, line := range bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			h.t.Fatalf("not JSON: %q", line)
		}
		replies = append(replies, m)
	}
	return replies
}

func (h *harness) auditLines() []map[string]any {
	h.t.Helper()
	data, err := os.ReadFile(h.auditPath)
	if err != nil {
		h.t.Fatal(err)
	}
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			h.t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

type msg = map[string]any

func rpc(id any, method string, params any) msg {
	m := msg{"jsonrpc": "2.0", "method": method}
	if id != nil {
		m["id"] = id
	}
	if params != nil {
		m["params"] = params
	}
	return m
}

func initMsg(version string) msg {
	return rpc(1, "initialize", msg{"protocolVersion": version, "capabilities": msg{}, "clientInfo": msg{"name": "t", "version": "0"}})
}

var inited = rpc(nil, "notifications/initialized", nil)

func receipt(t *testing.T, reply msg) msg {
	t.Helper()
	if _, bad := reply["error"]; bad {
		t.Fatalf("error reply: %v", reply)
	}
	content := reply["result"].(msg)["content"].([]any)[0].(msg)["text"].(string)
	var r msg
	if err := json.Unmarshal([]byte(content), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestInitializeListAndCall(t *testing.T) {
	h := newHarness(t)
	replies := h.exchange(initMsg("2025-03-26"), inited, rpc(2, "tools/list", nil),
		rpc("x3", "tools/call", msg{"name": "status", "arguments": msg{}}), rpc(4, "ping", nil))
	if len(replies) != 4 { // the notification got no reply
		t.Fatalf("%d replies: %v", len(replies), replies)
	}
	for i, id := range []any{float64(1), float64(2), "x3", float64(4)} {
		if replies[i]["id"] != id || replies[i]["jsonrpc"] != "2.0" {
			t.Errorf("reply %d: %v", i, replies[i])
		}
	}
	init := replies[0]["result"].(msg)
	if init["protocolVersion"] != "2025-03-26" || init["serverInfo"].(msg)["name"] != "proton-pass-mcp" || init["serverInfo"].(msg)["version"] != "test" {
		t.Errorf("initialize: %v", init)
	}
	caps, _ := json.Marshal(init["capabilities"])
	if string(caps) != `{"tools":{"listChanged":false}}` || init["instructions"] != Instructions {
		t.Errorf("capabilities %s", caps)
	}
	var names []string
	for _, tool := range replies[1]["result"].(msg)["tools"].([]any) {
		names = append(names, tool.(msg)["name"].(string))
		if tool.(msg)["inputSchema"].(msg)["type"] != "object" {
			t.Errorf("%v: schema is no object", tool)
		}
	}
	want := "status login search run_with_secret read_login read_note create_login create_note update_login update_note trash_item " +
		"trash_list trash_restore create_alias list_aliases list_mailboxes disable_alias enable_alias create_alias_contact " +
		"list_alias_contacts set_alias_mailbox"
	if strings.Join(names, " ") != want {
		t.Errorf("tools: %v", names)
	}
	if len(replies[3]["result"].(msg)) != 0 {
		t.Errorf("ping: %v", replies[3])
	}
}

func TestEveryToolAnswersAndTheOnesOfLaterStagesWithAFixedDisabledReceipt(t *testing.T) {
	h := newHarness(t)
	tools, err := Tools()
	if err != nil || len(tools) != 21 {
		t.Fatalf("%v %d", err, len(tools))
	}
	messages := []any{initMsg("2025-06-18"), inited}
	for _, tool := range tools {
		params := msg{"name": tool.Name}
		if tool.Name == "run_with_secret" { // a request that is well formed reaches the read, which the core cannot serve yet
			params["arguments"] = msg{"vault": "work", "item_id": "L-1", "field": "login.password", "command": []string{"true"}}
		}
		messages = append(messages, rpc(tool.Name, "tools/call", params))
	}
	replies := h.exchange(messages...)
	for i, tool := range tools {
		r := replies[i+1]
		rc := receipt(t, r)
		operation, isServed := servedTools[tool.Name]
		if tool.Name == "login" { // served by the fill package: a call without an origin is an invalid request
			operation, isServed = "login", true
		}
		if !isServed { // a tool of a later stage
			if rc["outcome"] != "unavailable" || rc["code"] != "capability_disabled" || rc["next_action"] != "inspect_capability" ||
				rc["operation"] != tool.Name || r["result"].(msg)["isError"] != true {
				t.Errorf("%s: %v", tool.Name, r)
			}
			continue
		}
		// no configuration, no arguments: the core refuses, whatever the tool
		if rc["operation"] != operation || r["result"].(msg)["isError"] != true || (rc["code"] != "invalid_request" && rc["code"] != "capability_disabled") {
			t.Errorf("%s: %v", tool.Name, r)
		}
	}
	if got := len(h.auditLines()); got != 21 {
		t.Errorf("audit lines: %d", got)
	}
}

func TestUnknownClientVersionGetsTheNewestSupportedOne(t *testing.T) {
	r := newHarness(t).exchange(initMsg("1999-01-01"))[0]["result"].(msg)
	if r["protocolVersion"] != ProtocolVersions[0] {
		t.Fatal(r["protocolVersion"])
	}
}

func TestJSONRPCErrors(t *testing.T) {
	h := newHarness(t)
	replies := h.exchange(
		initMsg("2025-06-18"),
		inited,
		"{not json",
		[]byte("\xff\xfe"),
		"[1, 2]",
		msg{"jsonrpc": "1.0", "id": 1, "method": "ping"},
		msg{"jsonrpc": "2.0", "id": nil, "method": "ping"},
		rpc(5, "no/such", nil),
		rpc(6, "tools/call", msg{"name": "nope"}),
		rpc(8, "tools/call", msg{"name": "status", "arguments": "x"}),
		"",
		rpc(9, "ping", nil),
	)
	var codes []float64
	var ids []any
	for _, r := range replies[1 : len(replies)-1] {
		codes = append(codes, r["error"].(msg)["code"].(float64))
		ids = append(ids, r["id"])
	}
	wantCodes := []float64{-32700, -32700, -32600, -32600, -32600, -32601, -32602, -32602}
	if len(codes) != len(wantCodes) {
		t.Fatalf("%v", replies)
	}
	for i := range wantCodes {
		if codes[i] != wantCodes[i] {
			t.Errorf("code %d: %v", i, codes)
		}
	}
	if ids[0] != nil || ids[4] != nil || ids[5] != float64(5) || ids[6] != float64(6) || ids[7] != float64(8) {
		t.Errorf("ids %v", ids)
	}
	if replies[6]["error"].(msg)["message"] != "method not found" || replies[7]["error"].(msg)["message"] != "unknown tool" {
		t.Errorf("an error message echoes the client: %v %v", replies[6], replies[7])
	}
	if last := replies[len(replies)-1]; last["id"] != float64(9) || len(last["result"].(msg)) != 0 {
		t.Errorf("last: %v", last)
	}
}

func TestIdMustBeAStringOrAnInteger(t *testing.T) {
	h := newHarness(t)
	bad := []string{`1.5`, `1.0`, `1e2`, `true`, `[]`, `{}`, `null`}
	var messages []any
	for _, id := range bad {
		messages = append(messages, `{"jsonrpc":"2.0","id":`+id+`,"method":"ping"}`)
	}
	messages = append(messages, `{"jsonrpc":"2.0","id":"s","method":"ping"}`, `{"jsonrpc":"2.0","id":-3,"method":"ping"}`)
	replies := h.exchange(messages...)
	if len(replies) != len(bad)+2 {
		t.Fatalf("%v", replies)
	}
	for i := range bad {
		if replies[i]["error"].(msg)["code"] != float64(-32600) || replies[i]["id"] != nil {
			t.Errorf("id %s: %v", bad[i], replies[i])
		}
	}
	if replies[len(bad)]["id"] != "s" || replies[len(bad)+1]["id"] != float64(-3) {
		t.Errorf("%v", replies[len(bad):])
	}
}

func TestMessagesWithDuplicateKeysNaNOrInfinityAreRejectedAndNothingRuns(t *testing.T) {
	h := newHarness(t)
	for name, line := range map[string]string{
		"duplicate method":   `{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/list"}`,
		"duplicate name":     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","name":"login"}}`,
		"duplicate argument": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","arguments":{"a":1,"a":2}}}`,
		"duplicate escaped":  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","\u006eame":"login"}}`,
		"NaN":                `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","arguments":{"x":NaN}}}`,
		"Infinity":           `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","arguments":{"x":Infinity}}}`,
		"negative Infinity":  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","arguments":{"x":-Infinity}}}`,
		"trailing data":      `{"jsonrpc":"2.0","id":1,"method":"ping"} {}`,
		"lone surrogate":     `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"\ud800"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			replies := h.exchange(initMsg("2025-06-18"), inited, line, rpc(9, "ping", nil))
			if len(replies) != 3 {
				t.Fatalf("%v", replies)
			}
			e := replies[1]["error"].(msg)
			if e["code"] != float64(-32700) || e["message"] != "parse error" || replies[1]["id"] != nil {
				t.Errorf("%v", replies[1])
			}
			if replies[2]["id"] != float64(9) { // the next message is served
				t.Errorf("%v", replies[2])
			}
			if _, err := os.Stat(h.auditPath); err == nil {
				t.Error("something ran: the audit log exists")
			}
		})
	}
	_ = h
}

func TestANotificationIsNeverExecuted(t *testing.T) {
	h := newHarness(t)
	replies := h.exchange(initMsg("2025-06-18"), inited, rpc(nil, "tools/call", msg{"name": "status"}), rpc(nil, "notifications/unknown", nil))
	if len(replies) != 1 {
		t.Fatalf("%v", replies)
	}
	if _, err := os.Stat(h.auditPath); err == nil {
		t.Fatal("the notification ran a tool")
	}
}

func TestAnOversizedMessageIsRefusedAndTheNextOneIsServed(t *testing.T) {
	h := newHarness(t)
	h.maxLine = 64
	replies := h.exchange(strings.Repeat("x", 500), rpc(1, "ping", nil))
	if len(replies) != 2 || replies[0]["error"].(msg)["code"] != float64(-32600) || replies[0]["error"].(msg)["message"] != "message too large" || len(replies[1]["result"].(msg)) != 0 {
		t.Fatalf("%v", replies)
	}
	exactly := strings.Repeat(" ", 63) + "1" // the limit itself is a message, not a size error
	if r := h.exchange(exactly); r[0]["error"].(msg)["code"] != float64(-32600) || r[0]["error"].(msg)["message"] == "message too large" {
		t.Fatalf("%v", r)
	}
}

func TestOnlyJSONRPCReachesStdoutAndItIsASCII(t *testing.T) {
	replies := newHarness(t).exchange(rpc("\u017c\u00f3\u0142w \U0001F600", "ping", nil)) // exchange fails on any non-ASCII byte
	if replies[0]["id"] != "\u017c\u00f3\u0142w \U0001F600" {
		t.Fatalf("%v", replies)
	}
}

func TestAuditOneLinePerToolCallAndNoneForOtherMethods(t *testing.T) {
	h := newHarness(t)
	h.exchange(initMsg("2025-06-18"), inited, rpc(2, "tools/list", nil),
		rpc(3, "tools/call", msg{"name": "status"}),
		rpc(4, "tools/call", msg{"name": "status", "arguments": msg{"a": 1}}),
		rpc(5, "tools/call", msg{"name": "secret-tool-name"}),
		rpc(6, "tools/call", msg{"name": "status", "arguments": []any{}}))
	lines := h.auditLines()
	want := [][3]string{{"status", "unavailable", "capability_disabled"}, {"status", "denied", "invalid_request"},
		{"unknown", "denied", "unknown_operation"}, {"status", "denied", "invalid_request"}}
	if len(lines) != len(want) {
		t.Fatalf("%v", lines)
	}
	timeShape := regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`)
	for i, l := range lines {
		if got := [3]string{l["tool"].(string), l["outcome"].(string), l["code"].(string)}; got != want[i] {
			t.Errorf("line %d: %v", i, l)
		}
		if len(l) != 6 || l["vault"] != nil || l["item_id"] != nil || !timeShape.MatchString(l["time"].(string)) {
			t.Errorf("line %d: %v", i, l)
		}
	}
	text, _ := os.ReadFile(h.auditPath)
	if bytes.Contains(text, []byte("secret-tool-name")) { // client-chosen text is not logged
		t.Error("the unknown tool name reached the log")
	}
}

func TestACallWhoseAuditLineCannotBeWrittenFailsClosed(t *testing.T) {
	h := newHarness(t)
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.auditPath = filepath.Join(blocker, "audit.jsonl") // the parent is a file
	replies := h.exchange(initMsg("2025-06-18"), inited, rpc(2, "tools/call", msg{"name": "status"}))
	rc := receipt(t, replies[1])
	if replies[1]["result"].(msg)["isError"] != true || rc["outcome"] != "unavailable" || rc["code"] != "audit_unavailable" || rc["next_action"] != "contact_operator" {
		t.Fatalf("%v", replies[1])
	}
	if _, has := rc["scope"]; has {
		t.Fatal("a result is returned")
	}
}

func TestTheReceiptTextIsPythonStyleJSON(t *testing.T) {
	got, err := pythonDumps(msg{"b": "z\u00f3,:", "a": []any{1, msg{"c": nil}}, "d": "q\"uo,te:"})
	if err != nil {
		t.Fatal(err)
	}
	if got != `{"a": [1, {"c": null}], "b": "z\u00f3,:", "d": "q\"uo,te:"}` {
		t.Fatalf("%s", got)
	}
}

func TestToolsJSONIsCompleteAndWellFormed(t *testing.T) {
	tools, err := Tools()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, tool := range tools {
		if seen[tool.Name] || tool.Description == "" || len(tool.InputSchema) == 0 || len(tool.Annotations) == 0 {
			t.Errorf("tool %q is incomplete or repeated", tool.Name)
		}
		seen[tool.Name] = true
	}
	if len(tools) != 21 {
		t.Errorf("%d tools", len(tools))
	}
}

func TestLifecycleIsNotEnforced(t *testing.T) {
	// Python serves any request in any order and answers every initialize; so does the Go server.
	h := newHarness(t)
	replies := h.exchange(rpc(1, "tools/list", nil), rpc(2, "tools/call", msg{"name": "status"}))
	if len(replies) != 2 || replies[0]["result"].(msg)["tools"] == nil || receipt(t, replies[1])["operation"] != "status" {
		t.Fatalf("before initialize: %v", replies)
	}
	replies = h.exchange(initMsg("2025-06-18"), rpc(2, "initialize", msg{"protocolVersion": "2024-11-05"}), rpc(3, "initialize", msg{"protocolVersion": "1999-01-01"}))
	got := []any{replies[0]["result"].(msg)["protocolVersion"], replies[1]["result"].(msg)["protocolVersion"], replies[2]["result"].(msg)["protocolVersion"]}
	if got[0] != "2025-06-18" || got[1] != "2024-11-05" || got[2] != "2025-06-18" {
		t.Fatalf("repeated initialize: %v", got)
	}
}

func statusConfig(t *testing.T, vault string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	text := `{"schema": "protonpass-tools.config/v1", "session": {"directory": "/syn/s", "type": "user", "executable": "/syn/p"}, "vaults": ` + vault + `}`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestStatusReportsTheScopeNotAnErrorAndLogsOneOkLine(t *testing.T) {
	skipOffLinux(t)
	h := newHarness(t)
	h.core = core.New(core.Options{ConfigLocator: statusConfig(t,
		`{"example-vault": {"vault_id": "V-1", "share_id": "S-1", "search": true, "titles": true, "read": ["login.password"], "fill": true}}`)})
	replies := h.exchange(initMsg("2025-06-18"), inited, rpc(2, "tools/call", msg{"name": "status"}),
		rpc(3, "tools/call", msg{"name": "status", "arguments": nil}))
	for _, reply := range replies[1:] {
		result := reply["result"].(msg)
		if result["isError"] != false { // Python always sends isError
			t.Fatalf("%v", reply)
		}
		rc := receipt(t, reply)
		scope := rc["scope"].(msg)["example-vault"].(msg)
		if rc["outcome"] != "ok" || rc["code"] != "none" || scope["titles"] != true {
			t.Fatalf("%v", rc)
		}
		if text := result["content"].([]any)[0].(msg)["text"].(string); strings.Contains(text, "V-1") || strings.Contains(text, "S-1") {
			t.Fatalf("an id leaked: %s", text)
		}
	}
	for _, l := range h.auditLines() {
		if l["tool"] != "status" || l["outcome"] != "ok" || l["code"] != "none" || l["vault"] != nil || l["item_id"] != nil {
			t.Errorf("%v", l)
		}
	}
}

func TestAStatusWithArgumentsIsInvalidAndAnErrorResult(t *testing.T) {
	h := newHarness(t)
	h.core = core.New(core.Options{ConfigLocator: statusConfig(t, `{}`)})
	replies := h.exchange(initMsg("2025-06-18"), inited, rpc(2, "tools/call", msg{"name": "status", "arguments": msg{"vault": "x"}}))
	rc := receipt(t, replies[1])
	if replies[1]["result"].(msg)["isError"] != true || rc["outcome"] != "denied" || rc["code"] != "invalid_request" {
		t.Fatalf("%v", replies[1])
	}
}

// skipOffLinux: these tests drive POSIX paths and the Linux platform pin; the Windows job runs the
// OS-independent tests until Windows support (G11).
func skipOffLinux(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only until Windows support")
	}
}

func TestLargeNumericIDIsEchoedExactly(t *testing.T) {
	// the SDK decodes an integer id exactly since v1.9.0; a float would round this one to ...992
	h := newHarness(t)
	var out bytes.Buffer
	srv, err := New(Options{Version: "test", AuditPath: h.auditPath, Core: h.core, Reader: h.reader, Spawn: h.spawn, OpenPage: h.open})
	if err != nil {
		t.Fatal(err)
	}
	in := strings.NewReader(`{"jsonrpc":"2.0","id":9007199254740993,"method":"ping"}` + "\n")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := Serve(ctx, srv, &StrictTransport{In: in, Out: &out, MaxLine: h.maxLine}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"id":9007199254740993,`) {
		t.Fatalf("reply: %s", out.String())
	}
}
