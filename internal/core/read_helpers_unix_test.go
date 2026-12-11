//go:build linux || darwin

// Helpers of the translated read tests (tests/test_read.py, tests/test_selected_read.py, tests/test_read_title.py). They sit on
// the shared rig of rig_linux_test.go and add what the reads need: the Python ReadCase configuration, a recording and gating port
// around the production port, a stepping clock and the fault builders of the fake CLI.

package core_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
)

// rdDelete marks a key that rdArgs removes; a nil value stays a JSON null (Python's DEL against None).
type rdDelete struct{}

var rdDel = rdDelete{}

func rdArgs(base, over map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		if _, del := v.(rdDelete); del {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out
}

// rdConfig is tests/support two_vault_config for a read: work (titles off) and home (titles on), both searchable.
func rdConfig(directory, sessionType string, workRead, homeRead []string) map[string]any {
	return configDoc(map[string]any{
		"work": vaultEntry("V-1", "S-1", true, false, workRead, nil),
		"home": vaultEntry("V-2", "S-2", true, true, homeRead, nil),
	}, directory, sessionType)
}

func rdStrings(items ...string) []string { return items }

// ---- the port seam -----------------------------------------------------------------------------------------------------

// rdGate holds one dispatch inside the port (Python's FakePassCli.gate_call).
type rdGate struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *rdGate) Release() { g.once.Do(func() { close(g.release) }) }

func (g *rdGate) waitEntered(t *testing.T) {
	t.Helper()
	select {
	case <-g.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the held call never reached the port")
	}
}

// rdPort records every request before the production port serves it (the dispatches the Python suite counted as specs), and
// can hold one. The fake CLI is not safe for concurrent use, so the inner call is serialised after the gate.
type rdPort struct {
	inner core.Port
	mu    sync.Mutex
	run   sync.Mutex
	reqs  []contract.PortRequest
	gates map[int]*rdGate
}

func (p *rdPort) Execute(req contract.PortRequest) contract.PortResult {
	p.mu.Lock()
	index := len(p.reqs)
	p.reqs = append(p.reqs, req)
	g := p.gates[index]
	p.mu.Unlock()
	if g != nil {
		close(g.entered)
		<-g.release
	}
	p.run.Lock()
	defer p.run.Unlock()
	return p.inner.Execute(req)
}

// gate holds the index-th dispatch counted from now.
func (p *rdPort) gate(index int) *rdGate {
	p.mu.Lock()
	defer p.mu.Unlock()
	g := &rdGate{entered: make(chan struct{}), release: make(chan struct{})}
	if p.gates == nil {
		p.gates = map[int]*rdGate{}
	}
	p.gates[len(p.reqs)+index] = g
	return g
}

func (p *rdPort) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.reqs)
}

func (p *rdPort) requests() []contract.PortRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]contract.PortRequest(nil), p.reqs...)
}

func (p *rdPort) sessions() []string {
	var out []string
	for _, r := range p.requests() {
		out = append(out, r.SessionDirectory)
	}
	return out
}

func (p *rdPort) reset() {
	p.mu.Lock()
	p.reqs, p.gates = nil, nil
	p.mu.Unlock()
}

// ---- background calls ---------------------------------------------------------------------------------------------------

type rdBackground struct {
	done     chan core.Receipt
	finished atomic.Bool
}

func rdGo(fn func() core.Receipt) *rdBackground {
	b := &rdBackground{done: make(chan core.Receipt, 1)}
	go func() {
		receipt := fn()
		b.finished.Store(true)
		b.done <- receipt
	}()
	return b
}

func (b *rdBackground) alive() bool { return !b.finished.Load() }

func (b *rdBackground) join(t *testing.T) core.Receipt {
	t.Helper()
	select {
	case receipt := <-b.done:
		return receipt
	case <-time.After(10 * time.Second):
		t.Fatal("call did not finish")
		return nil
	}
}

// ---- clock --------------------------------------------------------------------------------------------------------------

// rdClock is the Python FakeClock: every read returns the time and then moves it by step.
type rdClock struct {
	mu        sync.Mutex
	now, step time.Duration
}

func newRdClock(step time.Duration) *rdClock { return &rdClock{now: 1000 * time.Second, step: step} }

func (c *rdClock) Mono() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	v := c.now
	c.now += c.step
	return v
}

func (c *rdClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now += d
	c.mu.Unlock()
}

func (c *rdClock) Sleep(d time.Duration) { c.Advance(d) }

// seconds is a time.Duration of a (fractional) number of seconds.
func seconds(s float64) time.Duration { return time.Duration(s * float64(time.Second)) }

// ---- fault builders -----------------------------------------------------------------------------------------------------

func rdExit(code int, stdout, stderr string, contained bool) contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &code, Stdout: []byte(stdout), Stderr: []byte(stderr),
		Contained: contained, StdinWritten: true}
}

func rdOutcome(stdout []byte, contained bool) contract.ProcessOutcome {
	zero := 0
	return contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &zero, Stdout: stdout, Contained: contained, StdinWritten: true}
}

func rdEnded(termination string, stdout string, contained bool) contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: termination, Stdout: []byte(stdout), Contained: contained, StdinWritten: true}
}

// ---- the read rig -------------------------------------------------------------------------------------------------------

// rdRig is the rig with the Python ReadCase configuration: work reads the password and the username, home the email.
type rdRig struct {
	*rig
	port *rdPort
}

func newRdRig(t *testing.T) *rdRig {
	t.Helper()
	r := newRig(t)
	r.writeConfig(rdConfig("/syn/d1", "user", rdStrings("login.password", "login.username"), rdStrings("login.email")))
	x := &rdRig{rig: r, port: &rdPort{inner: r.port}}
	r.opts.Port = x.port
	r.rebuild()
	t.Cleanup(func() { rdSweepCalls(r) })
	return x
}

// rdSweepCalls is the Python tearDown: no sentinel value in any argv or stdin the fake CLI saw.
func rdSweepCalls(r *rig) {
	for _, c := range r.cli.Calls {
		text := strings.Join(c.Argv, " ") + string(c.Stdin)
		for _, s := range []string{sentinelPassword, sentinelNote} {
			if strings.Contains(text, s) {
				r.t.Errorf("a sentinel in argv or stdin: %v", c.Argv)
			}
		}
	}
}

func (x *rdRig) item() fakecli.Doc { return x.cli.Items[fakecli.Ref{"S-1", "I-1"}] }

func (x *rdRig) setPassword(v any) { x.item()["password"] = v }

// reset forgets the calls so far (Python's cli.specs.clear()).
func (x *rdRig) reset() {
	x.cli.Calls, x.cli.SessionDirs = nil, nil
	x.port.reset()
}

func (x *rdRig) calls() int { return len(x.cli.Calls) }

// gets is how many `items get` the fake saw.
func (x *rdRig) gets() int {
	n := 0
	for _, v := range x.cli.Verbs() {
		if v == "get" {
			n++
		}
	}
	return n
}

// readArgs are the defaults of the Python suite's AdapterCase.read.
func rdReadArgs(over map[string]any) map[string]any {
	return rdArgs(map[string]any{"vault": "work", "item_id": "I-1", "field": "login.password"}, over)
}

// finish sweeps a receipt like rig.call does but leaves the value in a delivered read: the test looks at it.
func (x *rdRig) finish(operation string, args map[string]any, receipt core.Receipt) core.Receipt {
	x.t.Helper()
	return rdFinish(x.rig, operation, args, receipt)
}

func rdFinish(r *rig, operation string, args map[string]any, receipt core.Receipt) core.Receipt {
	r.t.Helper()
	value, has := receipt["value"]
	r.sweep(operation, args, receipt)
	if has && receipt["outcome"] == "ok" {
		receipt["value"] = value
	}
	return receipt
}

// read is a read.login as run_with_secret makes it (no item_title) on the rig's core.
func (x *rdRig) read(over map[string]any) core.Receipt {
	x.t.Helper()
	return x.readOn(x.core, "read.login", rdReadArgs(over))
}

// note is a read.note of I-2 without an item_title.
func (x *rdRig) note(over map[string]any) core.Receipt {
	x.t.Helper()
	return x.readOn(x.core, "read.note", rdArgs(map[string]any{"vault": "work", "item_id": "I-2"}, over))
}

func (x *rdRig) readOn(c *core.Core, operation string, args map[string]any) core.Receipt {
	x.t.Helper()
	return x.finish(operation, args, c.CallWith(operation, args, core.CallOptions{Untitled: true}))
}

// build makes another core of the rig's configuration; mutate may change what the rig would have set.
func (x *rdRig) build(mutate func(*core.Options)) *core.Core {
	host := live.CommunityHost
	o := core.Options{Host: &host, ConfigLocator: x.cfgPath, PlatformPin: &linuxPin, Port: x.port,
		Contracts: []*contract.Contract{live.CommunityContract()}, Mono: x.clock.Mono, Sleep: x.clock.Sleep}
	if mutate != nil {
		mutate(&o)
	}
	return core.New(o)
}

// scripted serves the rig's core from a scripted port.
func (x *rdRig) scripted(results ...contract.PortResult) (core.Receipt, *scriptedPort) {
	x.t.Helper()
	p := newScripted(results...)
	c := x.build(func(o *core.Options) { o.Port = p })
	return x.readOn(c, "read.login", rdReadArgs(nil)), p
}

// ---- assertions ---------------------------------------------------------------------------------------------------------

// rdDenied is the Python assertDenied: the triple, and no value.
func rdDenied(t *testing.T, receipt core.Receipt, want core.Triple) {
	t.Helper()
	wantTriple(t, receipt, want)
	if _, has := receipt["value"]; has {
		t.Fatalf("a value in a refusal: %v", receipt)
	}
}

// rdShown is the receipt without its value, as JSON text.
func rdShown(receipt core.Receipt) string {
	copied := map[string]any{}
	for k, v := range receipt {
		if k != "value" {
			copied[k] = v
		}
	}
	b, _ := json.Marshal(copied)
	return string(b)
}

func rdNotContains(t *testing.T, text string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s != "" && strings.Contains(text, s) {
			t.Fatalf("%q appears in %q", s, text)
		}
	}
}

func rdKeys(receipt core.Receipt) []string {
	var keys []string
	for k := range receipt {
		keys = append(keys, k)
	}
	return keys
}

func rdKeySet(t *testing.T, receipt core.Receipt, want ...string) {
	t.Helper()
	got := map[string]bool{}
	for _, k := range rdKeys(receipt) {
		got[k] = true
	}
	w := map[string]bool{}
	for _, k := range want {
		w[k] = true
	}
	if !reflect.DeepEqual(got, w) {
		t.Fatalf("receipt keys %v, want %v", rdKeys(receipt), want)
	}
}

// rdShape is the Python assertReceiptShape.
func rdShape(t *testing.T, receipt core.Receipt, operation string) {
	t.Helper()
	if receipt["schema"] != "v1" || receipt["operation"] != operation {
		t.Fatalf("receipt shape: %v", receipt)
	}
	at, _ := receipt["observed_at"].(string)
	if len(at) != 20 || at[4] != '-' || at[10] != 'T' || at[19] != 'Z' {
		t.Fatalf("observed_at: %q", at)
	}
}

func rdValue(t *testing.T, receipt core.Receipt, want string) {
	t.Helper()
	wantTriple(t, receipt, core.OK)
	if got, _ := receipt["value"].(string); got != want {
		t.Fatalf("value %q, want %q", got, want)
	}
}

// rdGetArgv is the argv of the one `items get` of the community adapter.
func rdGetArgv(share, item string) []string {
	return []string{exe, "pass", "items", "get", "--output=json", "--", share + "/" + item}
}

// rdGetCalls are the argvs of the `items get` calls the fake saw.
func (x *rdRig) getArgvs() [][]string {
	var out [][]string
	for _, c := range x.cli.Calls {
		if fakecli.Verb(c.Argv) == "get" {
			out = append(out, c.Argv)
		}
	}
	return out
}

func rdVerbs(t *testing.T, x *rig, want ...string) {
	t.Helper()
	if got := x.cli.Verbs(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("verbs %v, want %v", got, want)
	}
}

// rawGet is the stdout the fake prints for `items get` of one item (a good document to damage).
func (x *rdRig) rawGet(share, item string) []byte {
	out := x.cli.Run(contract.ProcessSpec{Argv: rdGetArgv(share, item), SessionDirectory: "/syn/d1", StdoutLimit: 1 << 20, StderrLimit: 1 << 16,
		Timeout: time.Second})
	x.reset()
	return out.Stdout
}

// withClasses is the community contract with error classes, for the tests that script a classified failure at the port seam.
func rdClassedContract() *contract.Contract {
	c := live.CommunityContract()
	c.ErrorClasses = []contract.ErrorClass{
		{ClassID: "session_locked", Category: "session"}, {ClassID: "session_expired", Category: "session"},
		{ClassID: "permission_denied", Category: "permission"}, {ClassID: "item_not_found", Category: "item_not_resolved"},
		{ClassID: "other_failure", Category: "other"},
	}
	return c
}

func rdClassed(class string) contract.PortResult {
	return contract.PortResult{Completion: contract.QualifiedError, Termination: contract.Exited, Contained: true, ConsumedStdout: 0,
		ErrorClass: &class, Dispatch: contract.Started}
}

// rdReadResult is a qualified read result; consumed is the least a JSON string literal takes: the UTF-8 bytes of the value plus
// the two quotes.
func rdReadResult(value string, mutate ...func(*contract.PortResult)) contract.PortResult {
	res := contract.PortResult{Completion: contract.QualifiedSuccess, Termination: contract.Exited, Contained: true,
		ConsumedStdout: len(value) + 2, Value: value, Dispatch: contract.Started}
	for _, m := range mutate {
		m(&res)
	}
	return res
}

func rdConsumed(stdout, stderr int) func(*contract.PortResult) {
	return func(r *contract.PortResult) { r.ConsumedStdout, r.ConsumedStderr = stdout, stderr }
}

func rdLost(r *contract.PortResult) { r.Contained = false }

// rdRaising is a port that raises with a text that must not reach a receipt.
type rdRaising struct {
	mu       sync.Mutex
	requests int
}

func (p *rdRaising) Execute(contract.PortRequest) contract.PortResult {
	p.mu.Lock()
	p.requests++
	p.mu.Unlock()
	panic("EXC-SENTINEL")
}

// rdSelectors are the fake's own values of I-1 and I-4 (SeedLogin).
const (
	rdUsername = "user@example.invalid"
	rdEmail    = "mail@example.invalid"
)
