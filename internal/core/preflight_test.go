//go:build linux || darwin || windows

// The refused-session fixture exists for the platforms that have a runner boundary; on macOS the boundary is not built yet.

package core_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/qualification"
	"github.com/Ezopek/proton-pass-mcp/internal/runner"
)

type countingPort struct{ calls int }

func (p *countingPort) Execute(contract.PortRequest) contract.PortResult {
	p.calls++
	return contract.PortResult{Completion: contract.Unclassified, Termination: contract.SpawnFailed, Dispatch: contract.NotStarted}
}

// preflightCore is a core over the real pre-start checks of the runner and a port that counts its calls.
func preflightCore(t *testing.T, exe, dir string) (*core.Core, *countingPort) {
	t.Helper()
	pin, err := runner.SHA256File(exe)
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := json.Marshal(map[string]any{"schema": "protonpass-tools.config/v1",
		"session": map[string]any{"directory": dir, "type": "user", "executable": exe},
		"vaults":  map[string]any{"work": map[string]any{"vault_id": "V-1", "share_id": "S-1", "search": true, "titles": false, "read": []any{}}}})
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	host := contract.HostIdentity{Product: "p", Version: "1"}
	k := &contract.Contract{ID: "c", SessionTypes: map[string]bool{"user": true}, HostPin: host, PlatformPin: qualification.PlatformPin(),
		Operations: map[string]bool{"discover": true}}
	port := &countingPort{}
	c := core.New(core.Options{Host: &host, ConfigLocator: cfg, Port: port, Contracts: []*contract.Contract{k},
		Preflight: func(executable, directory string) string { return runner.Preflight(executable, directory, pin) }})
	return c, port
}

func discoverArgs() map[string]any {
	return map[string]any{"mode": "enumerate", "vaults": []any{"work"}, "projection": "id_type", "limit": 5}
}

// A session directory the runner refuses (fixture: a mode, or a grant inherited from the parent folder) is named by status and by a
// tool call, nothing is started, and once it is fixed both go on as before.
func TestARefusedSessionDirectoryIsNamedByStatusAndByTheTools(t *testing.T) {
	exe, dir, fix := refusedSessionFixture(t)
	c, port := preflightCore(t, exe, dir)

	for name, r := range map[string]core.Receipt{"status": c.Call("status", map[string]any{}), "discover": c.Call("discover", discoverArgs())} {
		if r["outcome"] != "unavailable" || r["code"] != "session_directory_refused" || r["next_action"] != "fix_permissions" {
			t.Fatalf("%s: %v", name, r)
		}
		if _, has := r["scope"]; has {
			t.Fatalf("%s: a refused directory still shows a scope", name)
		}
		text, _ := json.Marshal(r)
		if strings.Contains(string(text), dir) {
			t.Fatalf("%s: the path is in the receipt: %s", name, text)
		}
	}
	if port.calls != 0 {
		t.Fatalf("the backend was reached %d times", port.calls)
	}

	fix()
	if r := c.Call("status", map[string]any{}); r["outcome"] != "ok" || r["code"] != "none" {
		t.Fatalf("status after the fix: %v", r)
	}
	c.Call("discover", discoverArgs())
	if port.calls != 1 {
		t.Fatalf("the backend was not reached after the fix: %d", port.calls)
	}
}

func TestAWrongHashAndAnUnusableBackendFileAreNamedToo(t *testing.T) {
	exe, dir, fix := refusedSessionFixture(t)
	fix()
	good, port := preflightCore(t, exe, dir)
	if r := good.Call("status", map[string]any{}); r["outcome"] != "ok" {
		t.Fatalf("%v", r)
	}
	host := contract.HostIdentity{Product: "p", Version: "1"}
	for code, executable := range map[string]string{"executable_refused": filepath.Join(filepath.Dir(exe), "absent"), "executable_hash_mismatch": exe} {
		c := core.New(core.Options{Host: &host, ConfigLocator: configOf(t, executable, dir), Port: port,
			Contracts: []*contract.Contract{{ID: "c", SessionTypes: map[string]bool{"user": true}, HostPin: host, PlatformPin: qualification.PlatformPin(),
				Operations: map[string]bool{"discover": true}}},
			Preflight: func(e, d string) string { return runner.Preflight(e, d, strings.Repeat("0", 64)) }})
		if r := c.Call("status", map[string]any{}); r["code"] != code {
			t.Fatalf("%s: %v", code, r)
		}
	}
}

func configOf(t *testing.T, exe, dir string) string {
	t.Helper()
	doc, _ := json.Marshal(map[string]any{"schema": "protonpass-tools.config/v1",
		"session": map[string]any{"directory": dir, "type": "user", "executable": exe},
		"vaults":  map[string]any{"work": map[string]any{"vault_id": "V-1", "share_id": "S-1", "search": true, "titles": false, "read": []any{}}}})
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}
