// Package core is the one place that decides what a tool call may do. It re-reads the operator's
// configuration on every call, applies one fixed check order, and answers with a receipt: fixed words and
// opaque ids, never a value (except the one value a read returns). It never panics out of Call.
//
// Stage G3 ports status, discover, read.login, read.note, the three write kinds and trash.list, stage G4 the eight alias
// operations. The operations of later stages (fill) answer the fixed "capability disabled" receipt until their stage ports them. Port of the Python server's core.py.
package core

import (
	"errors"
	"sync"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/audit"
	"github.com/Ezopek/proton-pass-mcp/internal/config"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/qualification"
)

// A Triple is the outcome, the code and the next action of a receipt.
type Triple [3]string

// The fixed receipt triples.
var (
	OK                  = Triple{"ok", "none", "none"}
	Found               = Triple{"found", "none", "none"}
	NotFound            = Triple{"not_found", "none", "none"}
	Ambiguous           = Triple{"ambiguous", "none", "narrow_scope"}
	Disabled            = Triple{"unavailable", "capability_disabled", "inspect_capability"}
	UnknownOperation    = Triple{"denied", "unknown_operation", "correct_request"}
	InvalidRequest      = Triple{"denied", "invalid_request", "correct_request"}
	InvalidReason       = Triple{"denied", "invalid_reason", "correct_request"}
	ScopeDenied         = Triple{"denied", "scope_denied", "contact_operator"}
	PermissionDenied    = Triple{"denied", "permission_denied", "contact_operator"}
	SessionUnavailable  = Triple{"unavailable", "session_unavailable", "contact_operator"}
	UpstreamUnavailable = Triple{"unavailable", "upstream_unavailable", "contact_operator"}
	// The pre-start checks of the runner refused: the session directory's owner and permissions, the backend file, or its pinned hash.
	SessionDirectoryRefused = Triple{"unavailable", "session_directory_refused", "fix_permissions"}
	ExecutableRefused       = Triple{"unavailable", "executable_refused", "fix_permissions"}
	ExecutableHashMismatch  = Triple{"unavailable", "executable_hash_mismatch", "reinstall_backend"}
	SchemaMismatch          = Triple{"unavailable", "schema_mismatch", "inspect_capability"}
	FieldMissing            = Triple{"unavailable", "field_missing", "correct_request"}
	ScopeFailure            = Triple{"unavailable", "scope_denied", "inspect_capability"}
	ResourceUnavailable     = Triple{"unavailable", "resource_limit", "narrow_scope"}
	ResourceIncomplete      = Triple{"incomplete", "resource_limit", "narrow_scope"}
	FailedRejected          = Triple{"failed", "upstream_rejected", "correct_request"}
	UncertainWrite          = Triple{"uncertain_write", "commit_unknown", "contact_operator"}
	CoverageUnknown         = Triple{"incomplete", "coverage_unknown", "inspect_capability"}
	// CoverageOneTitle is exactly one observed title match under unknown coverage: usable, uniqueness and absence stay unknown.
	CoverageOneTitle = Triple{"incomplete", "coverage_unknown", "none"}
	OTPExpiring      = Triple{"unavailable", "otp_expiring", "none"}
	NoTOTP           = Triple{"unavailable", "no_totp", "correct_request"}

	NoMatchingLogin    = Triple{"not_found", "no_matching_login", "correct_request"}
	SnapshotChanged    = Triple{"denied", "snapshot_changed", "none"}
	FormNotSubmittable = Triple{"denied", "form_not_submittable", "none"}
	TitleMismatch      = Triple{"denied", "title_mismatch", "correct_request"}
	TitleNotUnique     = Triple{"denied", "title_not_unique", "contact_operator"}
)

// The reasons a discovery says which limit it reached (fixed words, never data).
var limitReasons = []string{"matches_over_limit", "output_limit", "records_limit", "timeout", "busy"}

var writeOperations = []string{"create.login", "create.note", "update.login", "update.note", "trash.item", "trash.restore"}

var aliasOperations = []string{"alias.create", "alias.list", "alias.mailboxes", "alias.disable", "alias.enable", "alias.contact_create",
	"alias.contact_list", "alias.set_mailbox"}

var aliasWrites = []string{"alias.create", "alias.contact_create", "alias.disable", "alias.enable", "alias.set_mailbox"}

// operations are the operations the core knows by name; served are those this package answers beyond a fixed disabled receipt.
var operations = map[string]bool{
	"status": true, "discover": true, "read.login": true, "read.note": true, "trash.list": true, "fill": true,
	"create.login": true, "create.note": true, "update.login": true, "update.note": true, "trash.item": true, "trash.restore": true,
	"alias.create": true, "alias.list": true, "alias.mailboxes": true, "alias.disable": true, "alias.enable": true,
	"alias.contact_create": true, "alias.contact_list": true, "alias.set_mailbox": true,
}

func served(operation string) bool { return parsers[operation] != nil }

// Port runs one backend call of the core.
type Port interface {
	Execute(contract.PortRequest) contract.PortResult
}

// Options build a Core. Host, Port and Contracts are empty for a core that can serve no backend call:
// it answers status and fails closed for everything else.
type Options struct {
	Host          *contract.HostIdentity
	ConfigLocator string
	Port          Port
	// Preflight runs the runner's pre-start checks for (executable, session directory) without starting the backend and
	// returns "" when they pass, else the code of the check that refused. Nil: no check (a core with no real runner).
	Preflight func(executable, sessionDirectory string) string
	Contracts []*contract.Contract
	Limits    contract.Limits
	// MinOTPValiditySeconds is the minimum validity of a TOTP code (login and run_with_secret use it).
	MinOTPValiditySeconds int
	Now                   func() time.Time // wall clock of the receipts; default time.Now
	// PlatformPin is the (system, machine) pair the contract must name; the default is this process's.
	PlatformPin *[2]string
	// Mono is a monotonic clock for deadlines and Sleep waits for the next TOTP code; the defaults are real time.
	Mono  func() time.Duration
	Sleep func(time.Duration)
}

// Core serves the operations of the tools.
type Core struct {
	opts    Options
	permits chan struct{}
	mu      sync.Mutex
	slots   map[string]chan struct{} // declared session directory -> slot; entries are never removed or replaced
}

var processStart = time.Now()

// New builds a Core.
func New(o Options) *Core {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.PlatformPin == nil {
		pin := qualification.PlatformPin()
		o.PlatformPin = &pin
	}
	o.Contracts = append([]*contract.Contract(nil), o.Contracts...) // the caller's slice is not ours
	if o.Host != nil {
		host := *o.Host
		o.Host = &host
	}
	if o.Limits == (contract.Limits{}) {
		o.Limits = contract.DefaultLimits()
	}
	if o.Mono == nil {
		o.Mono = func() time.Duration { return time.Since(processStart) }
	}
	if o.Sleep == nil {
		o.Sleep = time.Sleep
	}
	return &Core{opts: o, permits: make(chan struct{}, o.Limits.ConcurrentCalls), slots: map[string]chan struct{}{}}
}

// Receipt is a receipt as a plain map.
type Receipt = map[string]any

func (c *Core) receipt(operation string, t Triple, extra Receipt) Receipt {
	r := Receipt{"schema": "v1", "operation": operation, "outcome": t[0], "code": t[1], "next_action": t[2],
		"observed_at": audit.Time(c.opts.Now())}
	for k, v := range extra {
		r[k] = v
	}
	return r
}

// FailureReceipt is the fixed receipt of an unexpected internal failure.
func (c *Core) FailureReceipt(operation string) Receipt {
	if !operations[operation] {
		operation = "unknown"
	}
	return c.receipt(operation, Disabled, nil)
}

// callState is what one call remembers for its receipt.
type callState struct {
	operation  string
	keys       []string
	t0         time.Duration
	cov        *coverage
	observedAt string
}

// coverage is what a discover receipt says about how far the search went.
type coverage struct {
	vaults     []string
	states     []string
	typeFilter *string
	contractID *string // nil until a dispatch is attempted
}

// CallOptions change how one call is parsed.
type CallOptions struct {
	// Untitled is for the host's own code whose call no one approves by entry name (run_with_secret, the process-local
	// selected read): a read then takes no item_title and compares none. It is never part of the arguments, so no tool
	// argument can switch the check off.
	Untitled bool
}

// Call runs one operation with its arguments (a JSON object, already decoded).
func (c *Core) Call(operation string, args map[string]any) Receipt {
	return c.CallWith(operation, args, CallOptions{})
}

// CallWith is Call with options. It never panics and never returns exception text.
func (c *Core) CallWith(operation string, args map[string]any, o CallOptions) (receipt Receipt) {
	st := &callState{operation: "unknown", t0: c.opts.Mono(), observedAt: audit.Time(c.opts.Now())}
	defer func() {
		if recover() != nil { // never leak what failed; fail closed
			receipt = c.decorate(c.receipt(st.operation, Disabled, nil), st, false, nil, false, "")
		}
		if contains(writeOperations, st.operation) || contains(aliasWrites, st.operation) {
			if _, ok := receipt["change"]; !ok {
				receipt["change"] = "none" // every refusal before a write process started provably changed nothing
			}
		}
	}()
	rcpt, err := c.run(operation, args, st, o)
	if err != nil {
		var r *refusal
		if !errors.As(err, &r) {
			r = &refusal{triple: Disabled}
		}
		return c.decorate(c.receipt(st.operation, r.triple, nil), st, r.limit, nil, false, r.reason)
	}
	return rcpt
}

func (c *Core) run(operation string, args map[string]any, st *callState, o CallOptions) (Receipt, error) {
	if !operations[operation] {
		return nil, refuse(UnknownOperation)
	}
	st.operation = operation
	if !served(operation) {
		return nil, refuse(Disabled) // until the stage that ports the operation
	}
	parse := parsers[operation]
	if o.Untitled && untitledParsers[operation] != nil {
		parse = untitledParsers[operation]
	}
	if args == nil {
		args = map[string]any{}
	}
	req, err := parse(args, c.opts.Limits) // step 2: shape
	if err != nil {
		return nil, err
	}
	if operation != "status" {
		if err := checkReason(args, c.opts.Limits); err != nil { // step 3
			return nil, err
		}
	}
	snap, err := c.snapshot() // step 4
	if err != nil {
		return nil, err
	}
	if operation == "fill" && len(req.names) == 0 { // no vault named: every vault whose `fill` setting is on is a candidate source
		for _, v := range snap.Vaults {
			if v.Fill {
				req.names = append(req.names, v.Key)
			}
		}
		if len(req.names) == 0 {
			return nil, refuse(ScopeDenied)
		}
	}
	for _, name := range req.names {
		if _, ok := snap.Vault(name); ok {
			st.keys = append(st.keys, name)
		}
	}
	if operation == "status" {
		if err := c.preflight(snap); err != nil {
			return nil, err
		}
		return c.receipt(operation, OK, Receipt{"scope": c.scope(snap)}), nil
	}
	if err := c.checkScope(operation, req, snap); err != nil { // step 5
		return nil, err
	}
	if operation == "discover" {
		st.cov = &coverage{vaults: req.names, states: req.states, typeFilter: req.typeFilter}
	}
	k, err := c.eligible(operation, req, snap) // step 6
	if err != nil {
		return nil, err
	}
	if err := c.preflight(snap); err != nil { // the runner's own checks, named instead of a bare upstream failure
		return nil, err
	}
	switch {
	case operation == "discover":
		return c.discover(req, snap, k, st)
	case contains(writeOperations, operation):
		return c.write(operation, req, snap, k, st)
	case operation == trashList:
		return c.trashList(req, snap, k, st)
	case contains(aliasOperations, operation):
		return c.alias(operation, req, snap, k, st)
	case operation == "fill":
		return c.fill(req, snap, k, st)
	}
	return c.read(operation, req, snap, k, st)
}

// preflight refuses with the code of the runner's pre-start check that fails. It does nothing for a core with no backend bound.
func (c *Core) preflight(s config.Snapshot) error {
	if c.opts.Preflight == nil || c.opts.Port == nil || c.opts.Host == nil {
		return nil
	}
	switch c.opts.Preflight(s.Session.Executable, s.Session.Directory) {
	case "":
		return nil
	case "session_directory_refused":
		return refuse(SessionDirectoryRefused)
	case "executable_hash_mismatch":
		return refuse(ExecutableHashMismatch)
	}
	return refuse(ExecutableRefused)
}

func (c *Core) snapshot() (config.Snapshot, error) {
	s, err := config.Load(c.opts.ConfigLocator)
	if err != nil {
		return config.Snapshot{}, refuse(Disabled)
	}
	return s, nil
}

// allows reports whether the vault's own settings permit the operation.
func allows(operation string, req *request, v config.Vault) bool {
	switch {
	case operation == "discover":
		// matching on titles reveals title content whatever the projection shows, so both title modes need the titles permission
		needsTitles := req.projection == "id_type_title" || req.mode == "title_exact" || req.mode == "title_contains"
		return v.Search && (v.Titles || !needsTitles)
	case operation == trashList: // the listing shows titles, so it needs the vault's titles setting as well as its trash setting
		return v.Trash && v.Titles
	case operation == "trash.item" || operation == "trash.restore":
		return v.Trash
	case operation == "alias.create" || operation == "alias.contact_create": // the vault's existing flags: create for a new alias or contact,
		return v.Create // update for the other writes, titles for the listings
	case contains(aliasWrites, operation):
		return v.Update
	case contains(aliasOperations, operation):
		return v.Titles
	case operation == "fill": // the vault's own settings; neither search, titles nor any read selector is involved
		return v.Fill && (v.FillOTP || !req.otpGranted) && (v.FillFormless || !req.formlessGranted) && (v.FillWWW || !req.wwwGranted)
	case operation == "create.login" || operation == "create.note":
		return v.Create
	case operation == "update.login" || operation == "update.note":
		return v.Update
	}
	return contains(v.Read, req.field)
}

func (c *Core) checkScope(operation string, req *request, snap config.Snapshot) error {
	for _, name := range req.names {
		v, ok := snap.Vault(name)
		if !ok || !allows(operation, req, v) {
			return refuse(ScopeDenied)
		}
	}
	return nil
}

// boundContract is the one eligible contract, or nil when nothing can be dispatched.
func (c *Core) boundContract(s config.Snapshot) *contract.Contract {
	if c.opts.Port == nil || c.opts.Host == nil {
		return nil
	}
	var eligible []*contract.Contract
	for _, k := range c.opts.Contracts {
		if k.SessionTypes[s.Session.Type] && k.HostPin == *c.opts.Host && k.PlatformPin == *c.opts.PlatformPin {
			eligible = append(eligible, k)
		}
	}
	if len(eligible) != 1 {
		return nil
	}
	return eligible[0]
}

func (c *Core) eligible(operation string, req *request, snap config.Snapshot) (*contract.Contract, error) {
	k := c.boundContract(snap)
	if k == nil || !k.Operations[operation] {
		return nil, refuse(Disabled)
	}
	if operation == "read.login" {
		if _, ok := k.SelectorMap[req.field]; !ok {
			return nil, refuse(Disabled)
		}
	}
	return k, nil
}

var loginSelectors = map[string]bool{"login.username": true, "login.email": true, "login.password": true, "login.totp": true}

func (c *Core) scope(s config.Snapshot) map[string]any {
	k := c.boundContract(s)
	has := func(op string) bool { return k != nil && k.Operations[op] }
	scope := map[string]any{}
	for _, v := range s.Vaults {
		reads, notes := has("read.login"), has("read.note")
		ops := map[string]any{}
		entry := func(name, bound string) {
			ops[name] = map[string]any{"enabled": has(bound), "reason_required": false}
		}
		if v.Search {
			entry("discover", "discover")
		}
		anyLogin := false
		for _, sel := range v.Read {
			anyLogin = anyLogin || loginSelectors[sel]
		}
		if anyLogin {
			ops["read.login"] = map[string]any{"enabled": reads, "reason_required": false}
		}
		if contains(v.Read, noteSelector) {
			ops["read.note"] = map[string]any{"enabled": notes, "reason_required": false}
		}
		type group struct {
			on    bool
			names []string
		}
		for _, g := range []group{
			{v.Create, []string{"create.login", "create.note"}},
			{v.Update, []string{"update.login", "update.note"}},
			{v.Trash, []string{"trash.item", "trash.restore"}},
			{v.Trash && v.Titles, []string{trashList}},
			{v.Fill, []string{"fill"}},
			{v.Fill && v.FillOTP, []string{"fill.otp"}},
			{v.Fill && v.FillFormless, []string{"fill.formless"}},
			{v.Fill && v.FillWWW, []string{"fill.www"}},
			{v.Create, []string{"alias.create", "alias.contact_create"}},
			{v.Update, []string{"alias.disable", "alias.enable", "alias.set_mailbox"}},
			{v.Titles, []string{"alias.list", "alias.mailboxes", "alias.contact_list"}},
		} {
			if !g.on {
				continue
			}
			for _, name := range g.names {
				bound := name
				if name == "fill.formless" || name == "fill.www" { // settings of `fill`, not a backend operation of their own
					bound = "fill"
				}
				entry(name, bound)
			}
		}
		read := map[string]any{}
		for _, sel := range v.Read {
			enabled := notes
			if sel != noteSelector {
				enabled = false
				if reads {
					_, enabled = k.SelectorMap[sel]
				}
			}
			read[sel] = map[string]any{"enabled": enabled}
		}
		scope[v.Key] = map[string]any{"titles": v.Titles, "operations": ops, "read": read}
	}
	return scope
}

// deadline bookkeeping -----------------------------------------------------------------------------

func (c *Core) busy() error { return refuseLimit(ResourceUnavailable, "busy") }

// acquire takes the instance permit (without waiting), then the slot of the bound session directory. It returns the release.
func (c *Core) acquire(directory string, deadline time.Duration) (func(), error) {
	select {
	case c.permits <- struct{}{}:
	default:
		return nil, c.busy()
	}
	c.mu.Lock() // held only for the lookup, never while waiting
	slot := c.slots[directory]
	if slot == nil {
		slot = make(chan struct{}, 1)
		c.slots[directory] = slot
	}
	c.mu.Unlock()
	remaining := deadline - c.opts.Mono()
	if remaining <= 0 {
		<-c.permits
		return nil, c.busy()
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case slot <- struct{}{}:
	case <-timer.C:
		<-c.permits
		return nil, c.busy()
	}
	return func() { <-slot; <-c.permits }, nil
}

// binding is the part of the session a call is bound to.
type binding struct{ directory, typ, executable string }

func boundOf(s config.Session) binding { return binding{s.Directory, s.Type, s.Executable} }

// precheck re-reads the configuration and refuses (never retargets) if anything bound has changed. It returns the exact
// positive allowance that goes into the PortRequest.
func (c *Core) precheck(operation string, req *request, key string, v config.Vault, b binding, k *contract.Contract, deadline time.Duration) (time.Duration, error) {
	snap, err := c.snapshot()
	if err != nil {
		return 0, err
	}
	now, ok := snap.Vault(key)
	if !ok || now.VaultID != v.VaultID || now.ShareID != v.ShareID || !allows(operation, req, now) {
		return 0, refuse(ScopeDenied)
	}
	if boundOf(snap.Session) != b || c.boundContract(snap) != k {
		return 0, refuse(Disabled)
	}
	remaining := deadline - c.opts.Mono()
	if remaining <= 0 {
		return 0, refuseLimit(ResourceUnavailable, "timeout")
	}
	return remaining, nil
}

// execute runs one port request; a port that panics is an upstream failure, never raw text: nil.
func (c *Core) execute(pr contract.PortRequest) (res *contract.PortResult) {
	defer func() {
		if recover() != nil {
			res = nil
		}
	}()
	r := c.opts.Port.Execute(pr)
	return &r
}

// sane is the port contract itself: a result with non-negative byte counts.
func sane(r *contract.PortResult) bool {
	return r != nil && r.ConsumedStdout >= 0 && r.ConsumedStderr >= 0
}

func strp(s string) *string { return &s }

// decorate adds, to a discover receipt that passed shape and scope, its matches and its coverage. limit_reason (one of
// limitReasons) is added only when a limit was reached and its cause is known.
func (c *Core) decorate(r Receipt, st *callState, limitReached bool, matches []map[string]any, complete bool, reason string) Receipt {
	cov := st.cov
	if cov == nil {
		return r
	}
	if _, ok := r["matches"]; ok {
		return r
	}
	dispatched := cov.contractID != nil
	if matches == nil {
		matches = []map[string]any{}
	}
	r["matches"] = matches
	var contractID, typeFilter any
	if cov.contractID != nil {
		contractID = *cov.contractID
	}
	if cov.typeFilter != nil {
		typeFilter = *cov.typeFilter
	}
	endedAt := st.observedAt
	if dispatched {
		endedAt = audit.Time(c.opts.Now())
	}
	coverage := map[string]any{
		"vaults": append([]string{}, cov.vaults...), "states": append([]string{}, cov.states...), "type_filter": typeFilter,
		"visibility_contract": contractID, "started_at": st.observedAt, "ended_at": endedAt,
		"complete": complete, "limit_reached": limitReached,
	}
	if limitReached && contains(limitReasons, reason) {
		coverage["limit_reason"] = reason
	}
	r["coverage"] = coverage
	return r
}
