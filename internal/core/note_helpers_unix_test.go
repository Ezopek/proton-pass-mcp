//go:build linux || darwin

// Helpers of the translated note, write and trash tests (group B). Every name starts with gb so that it cannot collide with
// the helpers of another group's files.

package core_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
)

// The sentinels of the Python suite's fake CLI (SENT).
const (
	gbUser   = "SENT-USERNAME-7c1e"
	gbEmail  = "SENT-EMAIL-52ab"
	gbPass   = "SENT-PASSWORD-9d04"
	gbNote   = sentinelNote
	gbTotp   = "SENT-TOTP-a8e2"
	gbCustom = "SENT-CUSTOM-6b70"
	gbTitle  = "SENT-TITLE-e419"
	gbAttach = "SENT-ATTACH-b3d5"
	gbStderr = "SENT-STDERR-04cd"
)

var (
	gbUnselected = []string{gbUser, gbEmail, gbPass, gbTotp, gbCustom, gbTitle, gbAttach, gbStderr}
	gbGetNote    = []string{exe, "pass", "items", "get", "--output=json", "--", "S-1/I-2"}
	gbReadKeys   = []string{"schema", "operation", "outcome", "code", "next_action", "observed_at", "value"}
	gbBareKeys   = []string{"schema", "operation", "outcome", "code", "next_action", "observed_at"}
)

// ---- configuration ---------------------------------------------------------------------------------------------

// gbCfg is the Python suite's two_vault_config / note_config as data.
type gbCfg struct {
	directory, sessionType string
	workTitles, homeTitles bool
	workRead, homeRead     []string
	workSearch, homeSearch bool
	workMore, homeMore     map[string]any
}

// gbDefault is note_config(): work reads note.body and login.password, home reads note.body and shows titles.
func gbDefault() gbCfg {
	return gbCfg{directory: "/syn/d1", sessionType: "user", homeTitles: true, workRead: []string{"note.body", "login.password"},
		homeRead: []string{"note.body"}, workSearch: true, homeSearch: true}
}

func (g gbCfg) doc() map[string]any {
	return configDoc(map[string]any{
		"work": vaultEntry("V-1", "S-1", g.workSearch, g.workTitles, g.workRead, g.workMore),
		"home": vaultEntry("V-2", "S-2", g.homeSearch, g.homeTitles, g.homeRead, g.homeMore),
	}, g.directory, g.sessionType)
}

// gbUseConfig writes the configuration of g.
func (r *rig) gbUseConfig(g gbCfg) { r.writeConfig(g.doc()) }

// ---- cores -----------------------------------------------------------------------------------------------------

// gbCore is a core built like the rig's, with the options changed by mutate (the Python suite's make_core(...)).
func gbCore(r *rig, mutate func(*core.Options)) *core.Core {
	host := live.CommunityHost
	o := core.Options{Host: &host, ConfigLocator: r.cfgPath, PlatformPin: &linuxPin, Port: r.port,
		Contracts: []*contract.Contract{live.CommunityContract()}, Mono: r.clock.Mono, Sleep: r.clock.Sleep}
	if mutate != nil {
		mutate(&o)
	}
	return core.New(o)
}

// gbContract is the community contract with the operations removed.
func gbContract(without ...string) *contract.Contract {
	k := live.CommunityContract()
	for _, op := range without {
		delete(k.Operations, op)
	}
	return k
}

// gbContractOnly is the community contract limited to the operations listed.
func gbContractOnly(ops ...string) *contract.Contract {
	k := live.CommunityContract()
	k.Operations = map[string]bool{}
	for _, op := range ops {
		k.Operations[op] = true
	}
	return k
}

// gbCall runs one operation on c as run_with_secret would (no item_title) and sweeps the receipt for sentinels.
func gbCall(r *rig, c *core.Core, operation string, args map[string]any) core.Receipt {
	r.t.Helper()
	return r.sweep(operation, args, c.CallWith(operation, args, core.CallOptions{Untitled: true}))
}

// gbReadNote is the Python suite's read_note(): vault work, item I-2; a nil override removes the key.
func gbReadNote(r *rig, over map[string]any) core.Receipt {
	r.t.Helper()
	return r.callUntitled("read.note", merged(map[string]any{"vault": "work", "item_id": "I-2"}, over))
}

// gbReadLogin is the Python suite's read(): vault work, item I-1, login.password.
func gbReadLogin(r *rig, over map[string]any) core.Receipt {
	r.t.Helper()
	return r.callUntitled("read.login", merged(map[string]any{"vault": "work", "item_id": "I-1", "field": "login.password"}, over))
}

// ---- assertions ------------------------------------------------------------------------------------------------

// gbDenied is assertDenied: the triple, and no value.
func gbDenied(t *testing.T, r core.Receipt, want core.Triple) {
	t.Helper()
	wantTriple(t, r, want)
	if _, has := r["value"]; has {
		t.Fatalf("a value in a refusal: %v", r)
	}
}

func gbKeys(t *testing.T, r core.Receipt, want ...string) {
	t.Helper()
	got := map[string]bool{}
	for k := range r {
		got[k] = true
	}
	if len(got) != len(want) {
		t.Fatalf("receipt keys %v, want %v", r, want)
	}
	for _, k := range want {
		if !got[k] {
			t.Fatalf("receipt keys %v, want %v", r, want)
		}
	}
}

func gbJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

// gbWithout is the receipt without the keys.
func gbWithout(r core.Receipt, keys ...string) core.Receipt {
	out := core.Receipt{}
	for k, v := range r {
		out[k] = v
	}
	for _, k := range keys {
		delete(out, k)
	}
	return out
}

func gbNotIn(t *testing.T, what, text string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s != "" && strings.Contains(text, s) {
			t.Fatalf("%s contains %q: %.200s", what, s, text)
		}
	}
}

// gbArgvText is every argv and stdin the fake CLI saw, as one text.
func gbArgvText(cli *fakecli.Fake) string {
	var b strings.Builder
	for _, c := range cli.Calls {
		b.WriteString(strings.Join(c.Argv, " "))
		b.WriteByte(' ')
		b.Write(c.Stdin)
		b.WriteByte('\n')
	}
	return b.String()
}

// gbCount is how many recorded calls had the verb.
func gbCount(cli *fakecli.Fake, verb string) int {
	n := 0
	for _, v := range cli.Verbs() {
		if v == verb {
			n++
		}
	}
	return n
}

// gbNoCalls fails the test if the fake CLI saw any process.
func gbNoCalls(t *testing.T, cli *fakecli.Fake) {
	t.Helper()
	if len(cli.Calls) != 0 {
		t.Fatalf("the CLI must not run: %v", cli.Verbs())
	}
}

func gbVerbs(t *testing.T, cli *fakecli.Fake, want ...string) {
	t.Helper()
	if got := cli.Verbs(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("verbs %v, want %v", got, want)
	}
}

func gbEqual(t *testing.T, got, want any) {
	t.Helper()
	if fmt.Sprintf("%#v", got) != fmt.Sprintf("%#v", want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

// ---- outcomes and documents the fake prints --------------------------------------------------------------------

func gbExit(code int, stdout, stderr string, contained bool) contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &code, Stdout: []byte(stdout), Stderr: []byte(stderr),
		Contained: contained, StdinWritten: true}
}

func gbRaw(stdout []byte) contract.ProcessOutcome {
	zero := 0
	return contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &zero, Stdout: stdout, Contained: true, StdinWritten: true}
}

func gbEnded(termination string, stdout []byte, contained bool) contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: termination, Stdout: stdout, Contained: contained, StdinWritten: true}
}

// gbPrinted is what the fake prints for `items get` of doc: the CLI's JSON document and one LF.
func gbPrinted(doc fakecli.Doc) []byte {
	probe := fakecli.New(exe)
	probe.Items[fakecli.Ref{"P-S", "P-I"}] = doc // the document is printed as it is: its own ids are not the key
	out := probe.Run(contract.ProcessSpec{Argv: []string{exe, "pass", "items", "get", "--output=json", "--", "P-S/P-I"}})
	return out.Stdout
}

// gbNoteDoc is the rig's note I-2 with the keys changed (a nil value removes the key).
func gbNoteDoc(over map[string]any) fakecli.Doc {
	doc := fakecli.SeedNote("S-1", "I-2", map[string]any{"name": "Memo", "note": sentinelNote})
	for k, v := range over {
		if v == nil {
			delete(doc, k)
		} else {
			doc[k] = v
		}
	}
	return doc
}

// gbNoteGet is the printed document of the rig's note I-2 with the keys changed.
func gbNoteGet(over map[string]any) []byte { return gbPrinted(gbNoteDoc(over)) }

// gbRunner wraps the fake: after sees what the fake answered (the world already changed) and may replace the outcome.
type gbRunner struct {
	inner contract.ProcessRunner
	after func(verb string, out contract.ProcessOutcome) contract.ProcessOutcome
}

func (g *gbRunner) Run(spec contract.ProcessSpec) contract.ProcessOutcome {
	out := g.inner.Run(spec)
	if g.after != nil {
		return g.after(fakecli.Verb(spec.Argv), out)
	}
	return out
}

// gbAfter makes the rig's community adapter run over a runner that post-processes the fake's answers, and rebuilds the core.
func (r *rig) gbAfter(after func(verb string, out contract.ProcessOutcome) contract.ProcessOutcome) {
	r.port = community.New(&gbRunner{inner: r.cli, after: after})
	r.rebuild()
}

// gbTap is a port that records every request and hands it to the inner port.
type gbTap struct {
	inner core.Port
	mu    sync.Mutex
	reqs  []contract.PortRequest
}

func (p *gbTap) Execute(req contract.PortRequest) contract.PortResult {
	p.mu.Lock()
	p.reqs = append(p.reqs, req)
	p.mu.Unlock()
	return p.inner.Execute(req)
}

func (p *gbTap) requests() []contract.PortRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]contract.PortRequest(nil), p.reqs...)
}

// gbGate is a port that holds the request with the given index until released; the inner port is never entered by two
// requests at once (the fake CLI is not safe for concurrent use).
type gbGate struct {
	inner   core.Port
	at      int
	entered chan struct{}
	release chan struct{}
	mu      sync.Mutex
	reqs    []contract.PortRequest
	run     sync.Mutex
}

func newGbGate(inner core.Port, at int) *gbGate {
	return &gbGate{inner: inner, at: at, entered: make(chan struct{}), release: make(chan struct{})}
}

func (g *gbGate) Execute(req contract.PortRequest) contract.PortResult {
	g.mu.Lock()
	index := len(g.reqs)
	g.reqs = append(g.reqs, req)
	g.mu.Unlock()
	if index == g.at {
		close(g.entered)
		select {
		case <-g.release:
		case <-time.After(10 * time.Second): // a failed test never hangs the suite
		}
	}
	g.run.Lock()
	defer g.run.Unlock()
	return g.inner.Execute(req)
}

func (g *gbGate) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.reqs)
}

func (g *gbGate) directory(i int) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reqs[i].SessionDirectory
}

func (g *gbGate) waitEntered(t *testing.T) {
	t.Helper()
	select {
	case <-g.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the gated call never reached the port")
	}
}

// gbBg runs fn in the background; wait returns its receipt.
type gbBg struct {
	done chan struct{}
	r    core.Receipt
}

func gbGo(fn func() core.Receipt) *gbBg {
	b := &gbBg{done: make(chan struct{})}
	go func() {
		defer close(b.done)
		b.r = fn()
	}()
	return b
}

func (b *gbBg) wait(t *testing.T) core.Receipt {
	t.Helper()
	select {
	case <-b.done:
	case <-time.After(10 * time.Second):
		t.Fatal("a background call never ended")
	}
	return b.r
}

func (b *gbBg) alive() bool {
	select {
	case <-b.done:
		return false
	default:
		return true
	}
}

// ---- scripted results ------------------------------------------------------------------------------------------

// gbNoteResult is a qualified note result; consumed -1 means the value's UTF-8 bytes plus a JSON envelope of 100 bytes.
func gbNoteResult(value any, consumed int, over func(*contract.PortResult)) contract.PortResult {
	if consumed < 0 {
		n := 0
		if s, ok := value.(string); ok {
			n = len(s)
		}
		consumed = n + 100
	}
	res := contract.PortResult{Completion: contract.QualifiedSuccess, Termination: contract.Exited, Contained: true,
		ConsumedStdout: consumed, Value: value, Dispatch: contract.Started}
	if over != nil {
		over(&res)
	}
	return res
}

// gbScripted is a core whose port answers with the results (the last one repeats), over the community contract.
func gbScripted(r *rig, results ...contract.PortResult) (*core.Core, *scriptedPort) {
	p := newScripted(results...)
	return gbCore(r, func(o *core.Options) { o.Port = p }), p
}

// gbDump spells a JSON document the way the fake CLI prints it (sorted keys, two spaces, one LF).
func gbDump(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// gbNoteRig is the rig with the Python suite's note_config() written.
func gbNoteRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	r.gbUseConfig(gbDefault())
	return r
}

// gbReadNoteKeep is gbReadNote that keeps the value in the receipt (the one authorized disclosure) and does not sweep.
func gbReadNoteKeep(r *rig, over map[string]any) core.Receipt {
	r.t.Helper()
	return r.core.CallWith("read.note", merged(map[string]any{"vault": "work", "item_id": "I-2"}, over), core.CallOptions{Untitled: true})
}

// gbItem is the stored document of the rig's item (share, id), for a test that changes it.
func gbItem(r *rig, share, id string) fakecli.Doc { return r.cli.Items[fakecli.Ref{share, id}] }

// gbRefused is the Python suite's refused(): the refusal, no value and no process at all.
func gbRefused(t *testing.T, r *rig, want core.Triple, over map[string]any) core.Receipt {
	t.Helper()
	receipt := gbReadNote(r, over)
	gbDenied(t, receipt, want)
	gbNoCalls(t, r.cli)
	return receipt
}

// gbServed queues the next item read to answer with the bytes and checks it dispatches the one process of the read.
func gbServed(t *testing.T, r *rig, want core.Triple, raw []byte) core.Receipt {
	t.Helper()
	before := gbCount(r.cli, "get")
	r.cli.Faults["get"] = gbRaw(raw)
	receipt := gbReadNote(r, nil)
	if got := gbCount(r.cli, "get"); got != before+1 {
		t.Fatalf("%d item reads, want exactly one dispatch", got-before)
	}
	gbDenied(t, receipt, want)
	return receipt
}

// gbOpNames is the sorted operation names of one vault of a status scope.
func gbOpNames(t *testing.T, scope map[string]any, vault string) []string {
	t.Helper()
	ops := scope[vault].(map[string]any)["operations"].(map[string]any)
	names := make([]string, 0, len(ops))
	for k := range ops {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}
