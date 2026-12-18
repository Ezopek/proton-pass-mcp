package community_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

const (
	exe    = "/syn/bin/pass-cli"
	pw     = "SYNTHETIC-PASSWORD-SENTINEL-4d1e"
	noteTx = "SYNTHETIC-NOTE-SENTINEL-8a07"

	trickyPassword = "  lead\x00and trail\t\n"
	trickyNote     = "\n  multi\r\nline é日\U0001F510\n\n"
)

func ptr[T any](v T) *T { return &v }

// testContract is the community contract's shape: every operation of this stage bound.
func testContract() *contract.Contract {
	ops := map[string]bool{}
	for _, o := range strings.Fields("discover read.login read.note create.login create.note update.login update.note trash.item " +
		"trash.list trash.restore fill fill.otp alias.create alias.list alias.mailboxes alias.disable alias.enable " +
		"alias.contact_create alias.contact_list alias.set_mailbox") {
		ops[o] = true
	}
	return &contract.Contract{
		ID: "test-contract", SessionTypes: map[string]bool{"user": true}, Operations: ops,
		SelectorMap: map[string]string{"login.username": "username", "login.email": "email", "login.password": "password", "login.totp": "totp"},
		StateMap:    map[string]string{"Active": "active", "Trashed": "trashed"}, CoveredStates: map[string]bool{"active": true},
		RestrictionsProved: true,
	}
}

type rig struct {
	t   *testing.T
	cli *fakecli.Fake
	ad  *community.Adapter
	c   *contract.Contract
}

func newRig(t *testing.T) *rig {
	t.Helper()
	cli := fakecli.New(exe)
	cli.AddVault("S-1", "V-1")
	cli.AddVault("S-2", "V-2")
	cli.AddItem(fakecli.SeedLogin("S-1", "L-1", nil))
	cli.AddItem(fakecli.SeedNote("S-1", "N-1", nil))
	cli.AddItem(fakecli.SeedLogin("S-2", "X-1", nil))
	return &rig{t: t, cli: cli, ad: community.New(cli), c: testContract()}
}

type opt func(*contract.PortRequest)

func item(id string) opt             { return func(r *contract.PortRequest) { r.ItemID = &id } }
func selector(s string) opt          { return func(r *contract.PortRequest) { r.SelectorID = &s } }
func title(s string) opt             { return func(r *contract.PortRequest) { r.Title = &s } }
func fields(f map[string]string) opt { return func(r *contract.PortRequest) { r.Fields = f } }

// do runs one request with the standard shares S-1 / V-1.
func (g *rig) do(role string, opts ...opt) contract.PortResult {
	g.t.Helper()
	r := contract.PortRequest{Contract: g.c, Role: role, Executable: exe, SessionDirectory: "/syn/d1", ShareID: "S-1", VaultID: ptr("V-1"),
		StdoutBudget: 1 << 20, StderrBudget: 1 << 16, Remaining: 10 * time.Second}
	for _, o := range opts {
		o(&r)
	}
	return g.ad.Execute(r)
}

func (g *rig) read(id, sel string) contract.PortResult { return g.do("read", item(id), selector(sel)) }
func (g *rig) note(id string) contract.PortResult {
	return g.do("note", item(id), selector("note.body"))
}
func (g *rig) create(kind, ttl string, f map[string]string) contract.PortResult {
	return g.do("create", selector("create."+kind), title(ttl), fields(f))
}
func (g *rig) update(kind, id string, f map[string]string, more ...opt) contract.PortResult {
	return g.do("update", append([]opt{selector("update." + kind), item(id), fields(f)}, more...)...)
}

func exit(code int, stdout, stderr string, contained bool) contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &code, Stdout: []byte(stdout), Stderr: []byte(stderr),
		Contained: contained, StdinWritten: true}
}

func timeoutOutcome() contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: contract.Timeout, StdinWritten: true}
}

// result is the producer's result object of a write, as the fake prints it; a nil value drops the key.
func result(over map[string]any) contract.ProcessOutcome {
	doc := map[string]any{"action": "created", "count": 1, "dry_run": false, "ids": []any{"S-1/ZZ-9"}, "kind": "item", "type": "note", "name": "T"}
	for k, v := range over {
		doc[k] = v
	}
	for k, v := range doc {
		if v == nil {
			delete(doc, k)
		}
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return exit(0, string(b)+"\n", "", true)
}

func (g *rig) verbs() []string { return g.cli.Verbs() }

func eqStrings(t *testing.T, got, want []string) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func isOK(res contract.PortResult) bool {
	return res.Completion == contract.QualifiedSuccess && res.Termination == contract.Exited
}

// uncertain: a write that was started and not proved.
func isUncertain(res contract.PortResult) bool {
	return res.Completion == contract.Unclassified && res.Dispatch == contract.Started
}

// notStarted: nothing was written.
func isNotStarted(res contract.PortResult) bool {
	return res.Termination == contract.SpawnFailed && res.Dispatch == contract.NotStarted
}

func noLeak(t *testing.T, res contract.PortResult, secrets ...string) {
	t.Helper()
	shown := fmt.Sprintf("%+v", res)
	for _, s := range secrets {
		if strings.Contains(shown, s) {
			t.Fatalf("a secret is in the result: %s", shown)
		}
	}
}

// checkNoSecretInArgv is the tearDown of the Python cases: no value belongs in argv.
func (g *rig) checkNoSecretInArgv(secrets ...string) {
	g.t.Helper()
	for _, c := range g.cli.Calls {
		joined := strings.Join(c.Argv, "\x00")
		for _, s := range secrets {
			if strings.Contains(joined, s) {
				g.t.Fatalf("a secret is in argv: %q", c.Argv)
			}
		}
		for _, a := range c.Argv {
			for _, p := range []string{"--password", "--note=", "--username", "--email"} {
				if strings.HasPrefix(a, p) {
					g.t.Fatalf("argv carries %s", a)
				}
			}
			if strings.HasPrefix(a, "--secret-file") && !listedSecretFlag[a] {
				g.t.Fatalf("argv names a field that is not listed: %s", a)
			}
		}
		if n := len(fakecli.SecretFiles(c.Argv)); n > 1 {
			g.t.Fatalf("a call carries %d values: %q", n, c.Argv)
		}
	}
}

var listedSecretFlag = map[string]bool{"--secret-file=password=-": true, "--secret-file=username=-": true, "--secret-file=email=-": true,
	"--secret-file=note=-": true}

func str(doc fakecli.Doc, k string) string { s, _ := doc[k].(string); return s }
