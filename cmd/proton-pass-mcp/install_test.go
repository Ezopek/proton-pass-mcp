package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Translation of process_tests/test_server_process.py: the documented install command and the default paths, in process.

const installScript = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"status","arguments":{}}}
`

// serve runs the command over the script and returns the JSON-RPC replies; stdout holds nothing else, stderr nothing at all.
func serve(t *testing.T, args ...string) []map[string]any {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(context.Background(), args, strings.NewReader(installScript), &out, &errOut)
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	var replies []map[string]any
	for _, line := range bytes.Split(bytes.TrimSuffix(out.Bytes(), []byte("\n")), []byte("\n")) {
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatalf("not JSON-RPC: %q", line)
		}
		replies = append(replies, m)
	}
	return replies
}

func statusReceipt(t *testing.T, reply map[string]any) map[string]any {
	t.Helper()
	text := reply["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	var rc map[string]any
	if err := json.Unmarshal([]byte(text), &rc); err != nil {
		t.Fatal(err)
	}
	return rc
}

func TestTheInstallCommandServesTheSessionFromAnotherDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the configuration of this test names POSIX paths; Windows support is stage G11")
	}
	example, err := filepath.Abs(filepath.Join("..", "..", "examples", "config.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Chdir(dir) // another directory than the repository
	audit := filepath.Join(dir, "state", "audit.jsonl")
	replies := serve(t, "--config", example, "--audit-log", audit)
	if len(replies) != 3 || replies[0]["id"] != float64(1) || replies[1]["id"] != float64(2) || replies[2]["id"] != float64(3) {
		t.Fatalf("replies %v", replies)
	}
	if name := replies[0]["result"].(map[string]any)["serverInfo"].(map[string]any)["name"]; name != "proton-pass-mcp" {
		t.Errorf("server name %v", name)
	}
	var names []string
	for _, x := range replies[1]["result"].(map[string]any)["tools"].([]any) {
		names = append(names, x.(map[string]any)["name"].(string))
	}
	want := []string{"status", "login", "search", "run_with_secret", "read_login", "read_note", "create_login", "create_note",
		"update_login", "update_note", "trash_item", "trash_list", "trash_restore", "create_alias", "list_aliases", "list_mailboxes",
		"disable_alias", "enable_alias", "create_alias_contact", "list_alias_contacts", "set_alias_mailbox"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("tools %v", names)
	}
	rc := statusReceipt(t, replies[2])
	// The example names a session directory that does not exist, which the backend's pre-start checks refuse: status says so
	// instead of answering ok.
	if rc["outcome"] != "unavailable" || rc["code"] != "session_directory_refused" || rc["next_action"] != "fix_permissions" {
		t.Errorf("status %v", rc)
	}
	data, err := os.ReadFile(audit)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	var line map[string]any
	if len(lines) != 1 || json.Unmarshal([]byte(lines[0]), &line) != nil || line["tool"] != "status" || line["code"] != "session_directory_refused" {
		t.Errorf("audit %q", data)
	}
	if info, err := os.Stat(audit); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("audit mode %v", info.Mode().Perm())
	}
}

func TestDefaultPathsComeFromTheHomeDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Chdir(home)
	replies := serve(t) // no configuration file under HOME: the fixed fail-closed code
	rc := statusReceipt(t, replies[2])
	if rc["outcome"] != "unavailable" || rc["code"] != "capability_disabled" {
		t.Errorf("status %v", rc)
	}
	if info, err := os.Stat(filepath.Join(home, ".local", "state", "proton-pass-mcp", "audit.jsonl")); err != nil || !info.Mode().IsRegular() {
		t.Errorf("no audit log under HOME: %v", err)
	}
}
