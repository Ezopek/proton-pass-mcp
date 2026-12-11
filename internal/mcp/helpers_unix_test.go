//go:build linux || darwin

package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
	"github.com/Ezopek/proton-pass-mcp/internal/qualification"
)

// Helpers of the tool-level tests: the real server, the real core and the real community adapter over the fake CLI.

const (
	toolExe  = "/syn/bin/pass-cli"
	toolPW   = "SYNTHETIC-PASSWORD-SENTINEL-4d1e"
	toolNote = "SYNTHETIC-NOTE-SENTINEL-8a07"
	// the titles the seeds of the fake give
	loginTitle = "Synthetic login"
	noteTitle  = "Synthetic note"
)

var titledReads = map[string]any{"read": []any{"login.password", "note.body"}, "titles": true}

// monoClock is the core's monotonic clock: fixed at zero unless a test installs a function.
type monoClock struct {
	mu sync.Mutex
	fn func() time.Duration
}

func (m *monoClock) Mono() time.Duration {
	m.mu.Lock()
	fn := m.fn
	m.mu.Unlock()
	if fn == nil {
		return 0
	}
	return fn()
}

func (m *monoClock) set(fn func() time.Duration) { m.mu.Lock(); m.fn = fn; m.mu.Unlock() }

// communityCore is a core bound to the community contract over the fake CLI.
func communityCore(cli *fakecli.Fake, locator string, clock *monoClock) *core.Core {
	host := live.CommunityHost
	pin := qualification.PlatformPin()
	return core.New(core.Options{Host: &host, ConfigLocator: locator, Port: community.New(cli),
		Contracts: []*contract.Contract{live.CommunityContract()}, PlatformPin: &pin, Mono: clock.Mono, Sleep: func(time.Duration) {}})
}

// toolsRig is the Python ToolsCase: `work` and `home` over a fake CLI with two vaults.
type toolsRig struct {
	*harness
	cli     *fakecli.Fake
	cfgDir  string
	cfgPath string
	clock   *monoClock
	texts   []string
	id      int
}

func newToolsRig(t *testing.T) *toolsRig {
	t.Helper()
	h := newHarness(t)
	dir := t.TempDir()
	h.auditPath = filepath.Join(dir, "state", "audit.jsonl") // the only thing a call may add to the directory
	cli := fakecli.New(toolExe)
	cli.AddVault("S-1", "V-1")
	cli.AddVault("S-2", "V-2")
	cli.AddItem(fakecli.SeedLogin("S-1", "L-1", map[string]any{"password": toolPW}))
	cli.AddItem(fakecli.SeedNote("S-1", "N-1", map[string]any{"note": toolNote}))
	cli.AddItem(fakecli.SeedLogin("S-2", "X-1", nil))
	r := &toolsRig{harness: h, cli: cli, cfgDir: dir, cfgPath: filepath.Join(dir, "config.json"), clock: &monoClock{}}
	r.configure(nil, nil)
	h.core = communityCore(cli, r.cfgPath, r.clock)
	t.Cleanup(r.sweep)
	return r
}

func vaultCfg(vaultID, shareID string, flags map[string]any) map[string]any {
	m := map[string]any{"vault_id": vaultID, "share_id": shareID, "search": true, "titles": false, "read": []any{}}
	for k, v := range flags {
		m[k] = v
	}
	return m
}

func configDocument(vaults map[string]any) map[string]any {
	return map[string]any{"schema": "protonpass-tools.config/v1",
		"session": map[string]any{"directory": "/syn/d1", "type": "user", "executable": toolExe}, "vaults": vaults}
}

// writeRaw replaces the configuration file atomically.
func writeRawConfig(t *testing.T, path string, data []byte) {
	t.Helper()
	staging := path + ".staging"
	if err := os.WriteFile(staging, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(staging, path); err != nil {
		t.Fatal(err)
	}
}

func writeConfigDoc(t *testing.T, path string, doc any) {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	writeRawConfig(t, path, data)
}

// configure: work defaults to reading the password and the note body, home to titles (nothing to read).
func (r *toolsRig) configure(work, home map[string]any) {
	r.t.Helper()
	if len(work) == 0 {
		work = map[string]any{"read": []any{"login.password", "note.body"}}
	}
	if len(home) == 0 {
		home = map[string]any{"titles": true}
	}
	writeConfigDoc(r.t, r.cfgPath, configDocument(map[string]any{"work": vaultCfg("V-1", "S-1", work), "home": vaultCfg("V-2", "S-2", home)}))
}

// tool calls one tool and returns its receipt and isError.
func (r *toolsRig) tool(name string, args map[string]any) (msg, bool) {
	r.t.Helper()
	r.id++
	reply := r.exchange(rpc(r.id, "tools/call", msg{"name": name, "arguments": args}))[0]
	rc := receipt(r.t, reply)
	r.texts = append(r.texts, reply["result"].(msg)["content"].([]any)[0].(msg)["text"].(string))
	return rc, reply["result"].(msg)["isError"].(bool)
}

func (r *toolsRig) search(overrides map[string]any) (msg, bool) {
	r.t.Helper()
	args := map[string]any{"vaults": []any{"work"}, "projection": "id_type", "limit": 50}
	for k, v := range overrides {
		args[k] = v
	}
	return r.tool("search", args)
}

// sweep: a value appears only in the one tool that returns it, as `value`; no value or id of the configuration is in the audit log.
func (r *toolsRig) sweep() {
	for _, text := range r.texts {
		var rc msg
		if err := json.Unmarshal([]byte(text), &rc); err != nil {
			r.t.Error(err)
			continue
		}
		delete(rc, "value")
		shown, _ := json.Marshal(rc)
		for _, s := range []string{toolPW, toolNote} {
			if strings.Contains(string(shown), s) {
				r.t.Errorf("a value in a receipt: %s", shown)
			}
		}
	}
	if data, err := os.ReadFile(r.auditPath); err == nil {
		for _, s := range []string{toolPW, toolNote, "V-1", "S-1"} {
			if strings.Contains(string(data), s) {
				r.t.Errorf("%q is in the audit log", s)
			}
		}
	}
}

func idsOf(rc msg) []string {
	out := []string{}
	for _, m := range rc["matches"].([]any) {
		out = append(out, m.(msg)["id"].(string))
	}
	return out
}

func strs(v any) []string {
	out := []string{}
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func same(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func wantEq(t *testing.T, got, want any, what string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) && !same(got, want) {
		t.Errorf("%s: got %v, want %v", what, got, want)
	}
}

// toolList is tools/list by name, in order.
func (r *toolsRig) toolList() ([]string, map[string]msg) {
	r.t.Helper()
	reply := r.exchange(rpc(2, "tools/list", nil))[0]
	var names []string
	by := map[string]msg{}
	for _, x := range reply["result"].(msg)["tools"].([]any) {
		tm := x.(msg)
		names = append(names, tm["name"].(string))
		by[tm["name"].(string)] = tm
	}
	return names, by
}

var allToolNames = []string{"status", "login", "search", "run_with_secret", "read_login", "read_note", "create_login", "create_note",
	"update_login", "update_note", "trash_item", "trash_list", "trash_restore", "create_alias", "list_aliases", "list_mailboxes",
	"disable_alias", "enable_alias", "create_alias_contact", "list_alias_contacts", "set_alias_mailbox"}
