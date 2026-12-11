//go:build linux || darwin

// The test rig of the core's translated tests (stage G3). External test package: it may use the community adapter, its
// fake CLI and the live contract, none of which the core imports.

package core_test

import (
	"encoding/json"
	"os"
	"path/filepath"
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

const exe = "/syn/bin/pass-cli"

var hostPin = qualification.PlatformPin() // the contract of live.CommunityContract is bound to this process's platform

// Receipt triples, as the Python suite's tests/support spells them.
var (
	triOK       = core.OK
	triDisabled = core.Disabled
)

func triple(r core.Receipt) core.Triple {
	return core.Triple{r["outcome"].(string), r["code"].(string), r["next_action"].(string)}
}

// wantTriple fails the test unless the receipt has exactly this outcome, code and next action.
func wantTriple(t *testing.T, r core.Receipt, want core.Triple) {
	t.Helper()
	if got := triple(r); got != want {
		t.Fatalf("receipt %v, want %v", r, want)
	}
}

// ---- configuration ----------------------------------------------------------------------------------------------

// vaultEntry is one vault of a configuration file (the keys of the file); more keys are merged over it.
func vaultEntry(vaultID, shareID string, search, titles bool, read []string, more map[string]any) map[string]any {
	if read == nil {
		read = []string{}
	}
	m := map[string]any{"vault_id": vaultID, "share_id": shareID, "search": search, "titles": titles, "read": read}
	for k, v := range more {
		m[k] = v
	}
	return m
}

// configDoc is a whole configuration file.
func configDoc(vaults map[string]any, directory, sessionType string) map[string]any {
	return map[string]any{"schema": "protonpass-tools.config/v1",
		"session": map[string]any{"directory": directory, "type": sessionType, "executable": exe}, "vaults": vaults}
}

// twoVaults is tests/support two_vault_config: `work` (V-1 / S-1) and `home` (V-2 / S-2).
func twoVaults(workTitles, homeTitles bool, workRead, homeRead []string, more ...map[string]any) map[string]any {
	var workMore, homeMore map[string]any
	if len(more) > 0 {
		workMore = more[0]
	}
	if len(more) > 1 {
		homeMore = more[1]
	}
	return configDoc(map[string]any{
		"work": vaultEntry("V-1", "S-1", true, workTitles, workRead, workMore),
		"home": vaultEntry("V-2", "S-2", true, homeTitles, homeRead, homeMore),
	}, "/syn/d1", "user")
}

func writeConfigFile(t *testing.T, path string, doc any) {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	writeConfigRaw(t, path, data)
}

// writeConfigRaw replaces the file atomically: a concurrent reader never sees a torn file.
func writeConfigRaw(t *testing.T, path string, data []byte) {
	t.Helper()
	staging := path + ".staging"
	if err := os.WriteFile(staging, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(staging, path); err != nil {
		t.Fatal(err)
	}
}

// ---- clock ------------------------------------------------------------------------------------------------------

// fakeClock is the core's monotonic clock and sleep: time moves only when a test moves it (or Sleep does).
type fakeClock struct {
	mu  sync.Mutex
	now time.Duration
}

func (c *fakeClock) Mono() time.Duration { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now += d
	c.mu.Unlock()
}
func (c *fakeClock) Sleep(d time.Duration) { c.Advance(d) }

// ---- ports ------------------------------------------------------------------------------------------------------

// scriptedPort returns pre-built results in order (the last one repeats) and records every request. After(i) moves a clock
// after the i-th request was served (the Python suite's ClockedPort).
type scriptedPort struct {
	mu       sync.Mutex
	results  []contract.PortResult
	Requests []contract.PortRequest
	Panic    bool
	OnCall   func(index int, req contract.PortRequest) // before the answer
}

func newScripted(results ...contract.PortResult) *scriptedPort {
	return &scriptedPort{results: results}
}

func (p *scriptedPort) Execute(req contract.PortRequest) contract.PortResult {
	p.mu.Lock()
	index := len(p.Requests)
	p.Requests = append(p.Requests, req)
	hook, fail := p.OnCall, p.Panic
	var res contract.PortResult
	if len(p.results) > 0 {
		at := index
		if at >= len(p.results) {
			at = len(p.results) - 1
		}
		res = p.results[at]
	}
	p.mu.Unlock()
	if hook != nil {
		hook(index, req)
	}
	if fail {
		panic("a misbehaving port")
	}
	return res
}

// forbiddenPort must never be used.
type forbiddenPort struct {
	t     *testing.T
	calls int
}

func (p *forbiddenPort) Execute(contract.PortRequest) contract.PortResult {
	p.calls++
	p.t.Error("the port must not be called")
	return contract.PortResult{}
}

// okListing is a qualified, complete listing of records.
func okListing(consumedStdout int, records ...contract.SummaryRecord) contract.PortResult {
	return contract.PortResult{Completion: contract.QualifiedSuccess, Termination: contract.Exited, Contained: true,
		ConsumedStdout: consumedStdout, Records: records, ListingComplete: true, Dispatch: contract.Started}
}

// record is a summary record of the two-vault rig: share S-<n>, vault V-<n>.
func record(id string, n int, state, itemType, title string) contract.SummaryRecord {
	return contract.SummaryRecord{ID: id, ShareID: "S-" + string(rune('0'+n)), VaultID: "V-" + string(rune('0'+n)), State: state,
		ItemType: itemType, Title: title}
}

// ---- the rig ----------------------------------------------------------------------------------------------------

// rig is a core over the real community adapter and the fake CLI (the production path), with the two vaults of the Python
// suite's AdapterCase: work (S-1) holds I-1 a login "Alpha", I-2 a note, I-3 a trashed login; home (S-2) holds I-4 a login
// "Alpha", I-5 a login.
type rig struct {
	t       *testing.T
	cli     *fakecli.Fake
	port    core.Port
	core    *core.Core
	cfgPath string
	clock   *fakeClock
	opts    core.Options
}

const (
	sentinelPassword = "SYNTHETIC-PASSWORD-SENTINEL-4d1e"
	sentinelNote     = "SYNTHETIC-NOTE-SENTINEL-8a07"
)

func newRig(t *testing.T) *rig {
	t.Helper()
	cli := fakecli.New(exe)
	cli.AddVault("S-1", "V-1")
	cli.AddVault("S-2", "V-2")
	cli.AddItem(fakecli.SeedLogin("S-1", "I-1", map[string]any{"name": "Alpha", "password": sentinelPassword}))
	cli.AddItem(fakecli.SeedNote("S-1", "I-2", map[string]any{"name": "Memo", "note": sentinelNote}))
	cli.AddItem(fakecli.SeedLogin("S-1", "I-3", map[string]any{"name": "Gone", "state": 2}))
	cli.AddItem(fakecli.SeedLogin("S-2", "I-4", map[string]any{"name": "Alpha"}))
	cli.AddItem(fakecli.SeedLogin("S-2", "I-5", nil))
	r := &rig{t: t, cli: cli, port: community.New(cli), cfgPath: filepath.Join(t.TempDir(), "config.json"), clock: &fakeClock{}}
	r.writeConfig(twoVaults(false, true, []string{"login.password"}, nil))
	r.rebuild()
	return r
}

func (r *rig) writeConfig(doc any) { writeConfigFile(r.t, r.cfgPath, doc) }

// rebuild makes the core again from the rig's options; set r.opts fields before (Options.Port/Host/Contracts/Limits default
// to the community backend).
func (r *rig) rebuild() *core.Core {
	host := live.CommunityHost
	o := r.opts
	o.Host, o.ConfigLocator, o.PlatformPin = &host, r.cfgPath, &hostPin
	if o.Port == nil {
		o.Port = r.port
	}
	if o.Contracts == nil {
		o.Contracts = []*contract.Contract{live.CommunityContract()}
	}
	if o.Mono == nil {
		o.Mono, o.Sleep = r.clock.Mono, r.clock.Sleep
	}
	r.core = core.New(o)
	return r.core
}

// call runs one operation and sweeps the receipt for the sentinels the rig plants in items (a value reaches only the one
// field of a successful read).
func (r *rig) call(operation string, args map[string]any) core.Receipt {
	r.t.Helper()
	return r.sweep(operation, args, r.core.Call(operation, args))
}

// callUntitled is a read as run_with_secret makes it: no item_title.
func (r *rig) callUntitled(operation string, args map[string]any) core.Receipt {
	r.t.Helper()
	return r.sweep(operation, args, r.core.CallWith(operation, args, core.CallOptions{Untitled: true}))
}

func (r *rig) sweep(operation string, args map[string]any, receipt core.Receipt) core.Receipt {
	r.t.Helper()
	shown, _ := json.Marshal(receipt)
	text := string(shown)
	if (operation == "read.login" || operation == "read.note") && receipt["outcome"] == "ok" {
		delete(receipt, "value") // the one authorized disclosure channel
		shown, _ = json.Marshal(receipt)
		text = string(shown)
	}
	for _, s := range []string{sentinelPassword, sentinelNote} {
		if strings.Contains(text, s) {
			r.t.Fatalf("%s: a sentinel in the receipt: %v", operation, receipt)
		}
	}
	if receipt["outcome"] != "ok" {
		if _, has := receipt["value"]; has {
			r.t.Fatalf("%s: a value in a refusal: %v", operation, receipt)
		}
	}
	return receipt
}

// callKeepValue is call without removing the value (a test that selects a read looks at it).
func (r *rig) callKeepValue(operation string, args map[string]any) core.Receipt {
	r.t.Helper()
	return r.core.Call(operation, args)
}

// discover runs a search with the defaults of the Python suite's helper; overrides replace keys, a nil value removes one.
func (r *rig) discover(overrides map[string]any) core.Receipt {
	r.t.Helper()
	return r.call("discover", merged(map[string]any{"mode": "enumerate", "vaults": []any{"work"}, "projection": "id_type", "limit": 50}, overrides))
}

// read runs a titled read.login of I-1 with the defaults of the Python suite's helper.
func (r *rig) read(overrides map[string]any) core.Receipt {
	r.t.Helper()
	return r.callKeepValue("read.login", merged(map[string]any{"vault": "work", "item_id": "I-1", "field": "login.password", "item_title": "Alpha"}, overrides))
}

// merged is base with the overrides applied; a nil override value removes the key.
func merged(base, overrides map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range overrides {
		if v == nil {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out
}

// verbs are the CLI verbs the fake saw, in order.
func (r *rig) verbs() []string { return r.cli.Verbs() }

func (r *rig) writes() int { return len(r.cli.Writes()) }

// listOf makes []any of strings, the shape a decoded JSON array has.
func listOf(items ...string) []any {
	out := make([]any, len(items))
	for i, s := range items {
		out[i] = s
	}
	return out
}
