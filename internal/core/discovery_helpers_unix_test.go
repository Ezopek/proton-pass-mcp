//go:build linux || darwin

// Helpers of the translated discovery, search and limit-reason tests (group C). Every name starts with dsc so that it cannot
// meet another group's helpers.

package core_test

import (
	"encoding/json"
	"reflect"
	"regexp"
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

// dscDefaultTitle is the name of a login the rig's fake CLI seeds without one (the Python suite's title sentinel).
const dscDefaultTitle = "Synthetic login"

var dscObserved = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)

// dscCoverageKeys are the keys of a discovery receipt's coverage object.
var dscCoverageKeys = []string{"vaults", "states", "type_filter", "visibility_contract", "started_at", "ended_at", "complete", "limit_reached"}

// dscDeleteKey in the overrides of dscArgs removes the key; a nil value stays JSON null.
type dscDeleteKey struct{}

var dscDel = dscDeleteKey{}

// dscArgs is the discovery request of the Python suite's helper with the overrides applied.
func dscArgs(over map[string]any) map[string]any {
	args := map[string]any{"mode": "enumerate", "vaults": []any{"work"}, "projection": "id_type", "limit": 50}
	for k, v := range over {
		if _, del := v.(dscDeleteKey); del {
			delete(args, k)
		} else {
			args[k] = v
		}
	}
	return args
}

// dscOn runs a discovery on a core that is not the rig's own.
func (r *rig) dscOn(c *core.Core, over map[string]any) core.Receipt {
	r.t.Helper()
	args := dscArgs(over)
	return r.sweep("discover", args, c.Call("discover", args))
}

func (r *rig) dscDiscover(over map[string]any) core.Receipt {
	r.t.Helper()
	return r.dscOn(r.core, over)
}

// dscNewCore is the Python suite's make_core: a core over the rig's port, the full contract and the default limits, with the
// overrides applied last.
func (r *rig) dscNewCore(fn func(*core.Options)) *core.Core {
	host := live.CommunityHost
	o := core.Options{Host: &host, ConfigLocator: r.cfgPath, PlatformPin: &hostPin, Port: r.port,
		Contracts: []*contract.Contract{dscFullContract()}, Mono: r.clock.Mono, Sleep: r.clock.Sleep}
	if fn != nil {
		fn(&o)
	}
	return core.New(o)
}

// dscFullContract is the community contract made to cover the trashed state too (the Python suite's fake contract).
func dscFullContract(mut ...func(*contract.Contract)) *contract.Contract {
	k := live.CommunityContract()
	k.CoveredStates = map[string]bool{"active": true, "trashed": true}
	for _, m := range mut {
		m(k)
	}
	return k
}

// dscContracts is Options.Contracts for a core made by dscNewCore.
func dscContracts(mut ...func(*contract.Contract)) func(*core.Options) {
	return func(o *core.Options) { o.Contracts = []*contract.Contract{dscFullContract(mut...)} }
}

func dscUnproved(k *contract.Contract) { k.RestrictionsProved = false }

func dscCovered(states ...string) func(*contract.Contract) {
	return func(k *contract.Contract) {
		k.CoveredStates = map[string]bool{}
		for _, s := range states {
			k.CoveredStates[s] = true
		}
	}
}

func dscLimits(mut func(*contract.Limits)) func(*core.Options) {
	return func(o *core.Options) {
		o.Limits = contract.DefaultLimits()
		mut(&o.Limits)
	}
}

// ---- the fake CLI as the Python suite's fake official CLI modelled it -----------------------------------------------

type dscGate struct {
	entered, release chan struct{}
	once             sync.Once
}

// open lets the gated process go on; it is safe to call twice.
func (g *dscGate) open() { g.once.Do(func() { close(g.release) }) }

// dscProbe wraps the fake CLI as the runner of the adapter. It serializes the fake (which is not safe for concurrent use),
// records every process spec, gates and hooks the item listings by their index, and answers a listing from a queue of faults.
// The community CLI lists only the active items; allStates makes it list every state, as the Python suite's fake did.
type dscProbe struct {
	inner       *fakecli.Fake
	mu          sync.Mutex
	specs       []contract.ProcessSpec
	lists       int
	queue       []*contract.ProcessOutcome
	allStates   bool
	uncontained map[int]bool
	onList      func(index int)
	gates       map[int]*dscGate
}

// dscInstall puts a probe between the rig's adapter and its fake CLI.
func (r *rig) dscInstall() *dscProbe {
	p := &dscProbe{inner: r.cli, uncontained: map[int]bool{}, gates: map[int]*dscGate{}}
	r.port = community.New(p)
	r.rebuild()
	return p
}

// dscWorld is the Python suite's AdapterCase: the full contract and a CLI that lists every state.
func dscWorld(t *testing.T) (*rig, *dscProbe) {
	t.Helper()
	r := newRig(t)
	r.opts.Contracts = []*contract.Contract{dscFullContract()}
	p := r.dscInstall()
	p.allStates = true
	return r, p
}

func (p *dscProbe) Run(spec contract.ProcessSpec) contract.ProcessOutcome {
	if fakecli.Verb(spec.Argv) != "list" {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.specs = append(p.specs, spec)
		return p.inner.Run(spec)
	}
	p.mu.Lock()
	index := p.lists
	p.lists++
	p.specs = append(p.specs, spec)
	var fault *contract.ProcessOutcome
	if len(p.queue) > 0 {
		fault, p.queue = p.queue[0], p.queue[1:]
	}
	hook, gate := p.onList, p.gates[index]
	p.mu.Unlock()
	if hook != nil {
		hook(index)
	}
	if gate != nil {
		close(gate.entered)
		<-gate.release
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case fault != nil:
		p.inner.Faults["list"] = *fault
	case p.allStates:
		p.inner.Faults["list"] = dscEveryState(p.inner, dscShareOf(spec.Argv))
	}
	out := p.inner.Run(spec)
	if p.uncontained[index] {
		out.Contained = false
	}
	return out
}

// dscQueue answers the next item listings with these faults (nil: the normal answer).
func (p *dscProbe) dscQueue(faults ...*contract.ProcessOutcome) {
	p.mu.Lock()
	p.queue = append(p.queue, faults...)
	p.mu.Unlock()
}

// dscGateList blocks the listing of this index inside the process until release is closed.
func (p *dscProbe) dscGateList(index int) *dscGate {
	g := &dscGate{entered: make(chan struct{}), release: make(chan struct{})}
	p.mu.Lock()
	p.gates[index] = g
	p.mu.Unlock()
	return g
}

func (p *dscProbe) dscOnList(fn func(index int)) {
	p.mu.Lock()
	p.onList = fn
	p.mu.Unlock()
}

// dscListSpecs are the item listings the CLI ran, in the order they began.
func (p *dscProbe) dscListSpecs() []contract.ProcessSpec {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []contract.ProcessSpec
	for _, s := range p.specs {
		if fakecli.Verb(s.Argv) == "list" {
			out = append(out, s)
		}
	}
	return out
}

func (p *dscProbe) dscListCount() int { return len(p.dscListSpecs()) }

func (p *dscProbe) dscDirectories() []string {
	var out []string
	for _, s := range p.dscListSpecs() {
		out = append(out, s.SessionDirectory)
	}
	return out
}

func dscShareOf(argv []string) string {
	for _, a := range argv {
		if strings.HasPrefix(a, "--vault=") {
			return strings.TrimPrefix(a, "--vault=")
		}
	}
	return ""
}

// dscEveryState is the listing of one share with the items of every state.
func dscEveryState(f *fakecli.Fake, share string) contract.ProcessOutcome {
	var refs []fakecli.Ref
	for ref := range f.Items {
		if ref[0] == share {
			refs = append(refs, ref)
		}
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i][1] < refs[j][1] })
	rows := []map[string]any{}
	for _, ref := range refs {
		doc := f.Items[ref]
		row := map[string]any{"id": ref[0] + "/" + ref[1], "share_id": ref[0], "item_id": ref[1], "revision": doc["revision"], "state": doc["state"], "type": doc["type"]}
		if name, ok := doc["name"]; ok {
			row["name"] = name
		}
		rows = append(rows, row)
	}
	return dscItemsOut(rows...)
}

// ---- faults ------------------------------------------------------------------------------------------------------

func dscOK(stdout []byte) contract.ProcessOutcome {
	zero := 0
	return contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &zero, Stdout: stdout, Contained: true, StdinWritten: true}
}

func dscJSONOut(v any) contract.ProcessOutcome {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return dscOK(append(data, '\n'))
}

// dscRow is one row of a listing as the CLI prints it (a login named t, active); over replaces keys.
func dscRow(id, share string, over map[string]any) map[string]any {
	row := map[string]any{"id": share + "/" + id, "share_id": share, "item_id": id, "revision": 3, "state": 1, "type": "login", "name": "t"}
	for k, v := range over {
		row[k] = v
	}
	if _, set := over["id"]; !set { // a row that names another share or item is that row's id, as the backend prints it
		share, _ := row["share_id"].(string)
		item, _ := row["item_id"].(string)
		row["id"] = share + "/" + item
	}
	return row
}

// dscItemsOut is a well-formed listing of these rows.
func dscItemsOut(rows ...map[string]any) contract.ProcessOutcome {
	list := make([]any, len(rows))
	for i, r := range rows {
		list[i] = r
	}
	return dscJSONOut(map[string]any{"items": list, "count": len(rows), "total": len(rows)})
}

func dscFault(o contract.ProcessOutcome) *contract.ProcessOutcome { return &o }

func dscExit(code int, stderr string) contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &code, Stderr: []byte(stderr), Contained: true, StdinWritten: true}
}

func dscEnded(termination string, stdout string) contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: termination, Stdout: []byte(stdout), Contained: true, StdinWritten: true}
}

func dscUncontained(o contract.ProcessOutcome) contract.ProcessOutcome {
	o.Contained = false
	return o
}

// ---- items -------------------------------------------------------------------------------------------------------

// dscDoc is an item of the fake CLI: kind is login or note, state 1 active or 2 trashed.
func dscDoc(share, id, title, kind string, state int) fakecli.Doc {
	over := map[string]any{"name": title, "state": state}
	if kind == "note" {
		return fakecli.SeedNote(share, id, over)
	}
	return fakecli.SeedLogin(share, id, over)
}

func dscLogin(share, id, title string) fakecli.Doc { return dscDoc(share, id, title, "login", 1) }

func dscNoteDoc(share, id, title string) fakecli.Doc { return dscDoc(share, id, title, "note", 1) }

func dscTrashedLogin(share, id, title string) fakecli.Doc {
	return dscDoc(share, id, title, "login", 2)
}

// dscUntitled is an item the producer lists without a name.
func dscUntitled(d fakecli.Doc) fakecli.Doc {
	delete(d, "name")
	return d
}

// dscSetItems replaces every item of the share.
func (r *rig) dscSetItems(share string, docs ...fakecli.Doc) {
	for ref := range r.cli.Items {
		if ref[0] == share {
			delete(r.cli.Items, ref)
		}
	}
	for _, d := range docs {
		r.cli.AddItem(d)
	}
}

// dscClear removes every item of the fake CLI.
func (r *rig) dscClear() { r.cli.Items = map[fakecli.Ref]fakecli.Doc{} }

// ---- receipts ----------------------------------------------------------------------------------------------------

func dscMatchList(t *testing.T, r core.Receipt) []map[string]any {
	t.Helper()
	m, ok := r["matches"].([]map[string]any)
	if !ok {
		t.Fatalf("no matches in %v", r)
	}
	return m
}

func dscIDs(t *testing.T, r core.Receipt) []string {
	t.Helper()
	out := []string{}
	for _, m := range dscMatchList(t, r) {
		out = append(out, m["id"].(string))
	}
	return out
}

// dscPairs are the (vault, id) pairs of the matches.
func dscPairs(t *testing.T, r core.Receipt) [][2]string {
	t.Helper()
	out := [][2]string{}
	for _, m := range dscMatchList(t, r) {
		out = append(out, [2]string{m["vault"].(string), m["id"].(string)})
	}
	return out
}

func dscMatch(vault, id, typ string) map[string]any {
	return map[string]any{"vault": vault, "id": id, "type": typ}
}

func dscTitled(vault, id, typ, title string) map[string]any {
	return map[string]any{"vault": vault, "id": id, "type": typ, "title": title}
}

func dscCoverage(t *testing.T, r core.Receipt) map[string]any {
	t.Helper()
	c, ok := r["coverage"].(map[string]any)
	if !ok {
		t.Fatalf("no coverage in %v", r)
	}
	return c
}

// dscSame fails unless got deep-equals want.
func dscSame(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s: got %#v, want %#v", what, got, want)
	}
}

func dscKeys(m map[string]any) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func dscSorted(keys ...string) []string {
	out := append([]string{}, keys...)
	sort.Strings(out)
	return out
}

// dscWantMatches fails unless the matches are exactly these.
func dscWantMatches(t *testing.T, r core.Receipt, want ...map[string]any) {
	t.Helper()
	got := dscMatchList(t, r)
	if len(got) != len(want) {
		t.Fatalf("matches %v, want %v", got, want)
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Fatalf("matches %v, want %v", got, want)
		}
	}
}

// dscWantNoMatches fails unless the receipt carries an empty list of matches.
func dscWantNoMatches(t *testing.T, r core.Receipt) {
	t.Helper()
	dscWantMatches(t, r)
}

// dscWantCoverage fails unless coverage.complete and coverage.limit_reached are these.
func dscWantCoverage(t *testing.T, r core.Receipt, complete, limitReached bool) {
	t.Helper()
	c := dscCoverage(t, r)
	if c["complete"] != complete || c["limit_reached"] != limitReached {
		t.Fatalf("coverage complete=%v limit_reached=%v, want %v %v: %v", c["complete"], c["limit_reached"], complete, limitReached, r)
	}
}

func dscWantComplete(t *testing.T, r core.Receipt, complete bool) {
	t.Helper()
	if c := dscCoverage(t, r); c["complete"] != complete {
		t.Fatalf("coverage.complete %v, want %v: %v", c["complete"], complete, r)
	}
}

// dscDiscarded is a refusal that keeps nothing: the triple, no matches, an incomplete coverage.
func dscDiscarded(t *testing.T, r core.Receipt, want core.Triple) {
	t.Helper()
	wantTriple(t, r, want)
	dscWantNoMatches(t, r)
	dscWantComplete(t, r, false)
}

// dscShape is Python's assertReceiptShape.
func dscShape(t *testing.T, r core.Receipt, operation string) {
	t.Helper()
	if r["schema"] != "v1" || r["operation"] != operation {
		t.Fatalf("receipt shape: %v", r)
	}
	if s, _ := r["observed_at"].(string); !dscObserved.MatchString(s) {
		t.Fatalf("observed_at: %v", r)
	}
}

func dscJSON(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(data)
}

// dscCalled is the number of processes the fake CLI ran.
func (r *rig) dscCalled() int { return len(r.cli.Calls) }

// ---- scripted ports ----------------------------------------------------------------------------------------------

// dscGood is a qualified, complete listing of one login I-1 of the work vault (Python's good_result).
func dscGood() contract.PortResult {
	return okListing(10, record("I-1", 1, "active", "login", "t"))
}

// dscGoodHome is the same for I-4 of the home vault.
func dscGoodHome() contract.PortResult {
	return okListing(10, record("I-4", 2, "active", "login", "t"))
}

// dscPartial is a listing the producer marked partial.
func dscPartial(records ...contract.SummaryRecord) contract.PortResult {
	res := okListing(10, records...)
	res.ListingComplete = false
	return res
}

func dscWithStderr(res contract.PortResult, n int) contract.PortResult {
	res.ConsumedStderr = n
	return res
}

// dscOnPort is a core over the scripted port.
func (r *rig) dscOnPort(p core.Port, fn ...func(*core.Options)) *core.Core {
	return r.dscNewCore(func(o *core.Options) {
		o.Port = p
		for _, f := range fn {
			f(o)
		}
	})
}

// dscStepClock advances by step at every reading (Python's FakeClock(step=...)).
type dscStepClock struct {
	mu        sync.Mutex
	now, step time.Duration
}

func (c *dscStepClock) Mono() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	v := c.now
	c.now += c.step
	return v
}

func (c *dscStepClock) Sleep(time.Duration) {}

// ---- background calls --------------------------------------------------------------------------------------------

// dscBackground runs a call on a goroutine; join bounds the wait so that a failure cannot hang the suite.
type dscBackground struct {
	done   chan struct{}
	result core.Receipt
}

func (r *rig) dscBG(fn func() core.Receipt) *dscBackground {
	b := &dscBackground{done: make(chan struct{})}
	go func() {
		defer close(b.done)
		b.result = fn()
	}()
	return b
}

// dscBGDiscover is a discovery of the rig's core on a goroutine.
func (r *rig) dscBGDiscover(over map[string]any) *dscBackground {
	args := dscArgs(over)
	c := r.core
	return r.dscBG(func() core.Receipt { return c.Call("discover", args) })
}

func (b *dscBackground) alive() bool {
	select {
	case <-b.done:
		return false
	default:
		return true
	}
}

// dscJoin waits for the call and sweeps its receipt.
func (r *rig) dscJoin(b *dscBackground, over map[string]any) core.Receipt {
	r.t.Helper()
	select {
	case <-b.done:
	case <-time.After(10 * time.Second):
		r.t.Fatal("call did not finish")
	}
	return r.sweep("discover", dscArgs(over), b.result)
}

func dscWait(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("the call never reached the gate")
	}
}

// dscArgvText is every argv and stdin the fake CLI recorded, as one text.
func (r *rig) dscArgvText() string {
	var b strings.Builder
	for _, c := range r.cli.Calls {
		b.WriteString(strings.Join(c.Argv, " "))
		b.WriteByte(' ')
		b.Write(c.Stdin)
		b.WriteByte(' ')
	}
	return b.String()
}

// dscErrorContract is the full contract with the error classes of the Python suite's fake contract.
func dscErrorContract() *contract.Contract {
	k := dscFullContract()
	for _, c := range []struct{ id, category, line string }{
		{"session_locked", "session", "FAKE_SESSION_LOCKED\n"}, {"session_expired", "session", "FAKE_SESSION_EXPIRED\n"},
		{"permission_denied", "permission", "FAKE_PERMISSION_DENIED\n"}, {"item_not_in_share", "item_not_resolved", "FAKE_ITEM_NOT_IN_SHARE\n"},
		{"field_missing", "item_not_resolved", "FAKE_FIELD_MISSING\n"}, {"fake_other_failure", "other", "FAKE_OTHER_FAILURE\n"},
	} {
		k.ErrorClasses = append(k.ErrorClasses, contract.ErrorClass{ClassID: c.id, Category: c.category, ExitCode: 1, StderrExact: []byte(c.line)})
	}
	return k
}

// dscErrorResult is a listing that ended with a qualified error of this class.
func dscErrorResult(class string) contract.PortResult {
	return contract.PortResult{Completion: contract.QualifiedError, Termination: contract.Exited, Contained: true, ConsumedStderr: 20,
		ErrorClass: &class, Dispatch: contract.Started}
}

// dscSetDir rewrites the configuration with another session directory.
func (r *rig) dscSetDir(directory string) {
	doc := twoVaults(false, true, []string{"login.password"}, nil)
	doc["session"].(map[string]any)["directory"] = directory
	r.writeConfig(doc)
}

// dscCommunityContract is the community contract as shipped (it covers the active state only).
func dscCommunityContract() *contract.Contract { return live.CommunityContract() }
