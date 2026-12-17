package community

import (
	"bytes"
	"errors"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

const verifyStdout = 256 * 1024

var (
	writeRoles = map[string]bool{"create": true, "update": true, "trash": true, "restore": true, "alias_create": true,
		"alias_enable": true, "alias_disable": true, "contact_create": true, "mailbox_set": true}
	mutationActions = map[string]string{"create": "created", "update": "updated", "trash": "trashed", "restore": "restored",
		"alias_create": "created", "alias_enable": "enabled", "alias_disable": "disabled", "mailbox_set": "updated"}
	// role -> the operations whose step it may be (the request's selector); a role asked for by any other operation is refused
	aliasRoles = map[string][]string{
		"mailboxes":      {"alias.mailboxes", "alias.create", "alias.set_mailbox"},
		"alias_get":      {"alias.create", "alias.disable", "alias.enable", "alias.contact_create", "alias.contact_list", "alias.set_mailbox"},
		"alias_create":   {"alias.create"},
		"alias_enable":   {"alias.enable"},
		"alias_disable":  {"alias.disable"},
		"contacts":       {"alias.contact_list", "alias.contact_create"},
		"contact_create": {"alias.contact_create"},
		"mailbox_set":    {"alias.set_mailbox"},
	}
	// core selector -> frame name
	createFrames = []struct{ selector, frame string }{{"login.username", "username"}, {"login.email", "email"},
		{"login.password", "password"}, {"note.body", "note"}}
	loginSelectors = map[string]bool{"login.username": true, "login.email": true, "login.password": true, "login.totp": true}
)

// ValueRole is the type of the value a successful result carries, by role; see PortResult.Value.
//
//	discovery, fill_list, trash_list: Records and ListingComplete
//	read, note: string
//	fill_get, totp_get: FillItem
//	fill_totp, totp_code: TOTP
//	mailboxes: []Mailbox; alias_get: AliasItem; contacts: []Contact
//	contact_create: ContactCreated; alias_create: AliasCreated (and ItemID)
//	create: ItemID only.

// ContactCreated is the value of a proved `aliases contacts create`.
type ContactCreated = contract.ContactCreated

// AliasCreated is the value of a proved `aliases create`.
type AliasCreated = contract.AliasCreated

// Adapter is the execution port over an injected ProcessRunner for the community CLI.
type Adapter struct{ runner contract.ProcessRunner }

// New returns an adapter over the runner.
func New(runner contract.ProcessRunner) *Adapter { return &Adapter{runner: runner} }

func failed(termination string, contained bool, outN, errN int) contract.PortResult {
	return contract.PortResult{Completion: contract.Unclassified, Termination: termination, Contained: contained,
		ConsumedStdout: outN, ConsumedStderr: errN, Dispatch: contract.Started}
}

// stop is the internal panic value that ends an operation with a ready result; it carries no output.
type stop struct{ result contract.PortResult }

func sel(r *contract.PortRequest) string {
	if r.SelectorID == nil {
		return ""
	}
	return *r.SelectorID
}

// Execute runs one port request. It never returns an error and never carries process output or a
// value in anything but a successful result.
func (a *Adapter) Execute(req contract.PortRequest) contract.PortResult {
	res := a.execute(&req)
	if writeRoles[req.Role] {
		res.Dispatch = contract.Started
		if res.Termination == contract.SpawnFailed {
			res.Dispatch = contract.NotStarted
		}
	} else if res.Dispatch == "" {
		res.Dispatch = contract.Started
	}
	return res
}

type plan struct {
	main      []string
	preflight []string
	stdin     []byte
	kind      string // "" = none
	key       string
	state     int // 0 = none
	prefix    string
	email     string
}

func (a *Adapter) plan(r *contract.PortRequest) (*plan, error) {
	bad := errors.New("refused")
	exe, share := r.Executable, r.ShareID
	if exe == "" || share == "" || r.VaultID == nil || *r.VaultID == "" || r.Remaining <= 0 || r.Contract == nil {
		return nil, bad
	}
	role, c, s := r.Role, r.Contract, sel(r)
	item := func() (string, error) {
		if r.ItemID == nil {
			return "", bad
		}
		return *r.ItemID, nil
	}
	one := func(f func(string, string, string) ([]string, error)) (*plan, error) {
		id, err := item()
		if err != nil {
			return nil, err
		}
		argv, err := f(exe, share, id)
		return &plan{main: argv}, err
	}
	switch role {
	case "discovery", "fill_list":
		if role == "fill_list" && (s != "fill" || !c.Operations["fill"]) {
			return nil, bad
		}
		argv, err := BuildListArgv(exe, share)
		return &plan{main: argv}, err
	case "totp_get", "totp_code":
		if s != "login.totp" || c.SelectorMap[s] == "" || !c.Operations["read.login"] {
			return nil, bad
		}
		if role == "totp_get" {
			return one(BuildGetArgv)
		}
		return one(BuildTOTPArgv)
	case "fill_get", "fill_totp":
		if s != "fill" || !c.Operations["fill"] {
			return nil, bad
		}
		if role == "fill_get" {
			return one(BuildGetArgv)
		}
		return one(BuildTOTPArgv)
	case "read":
		key := c.SelectorMap[s]
		if !loginSelectors[s] || s == "login.totp" || key == "" { // the seed is never a value to read
			return nil, bad
		}
		p, err := one(BuildGetArgv)
		if err == nil {
			p.kind, p.key = "login", key
		}
		return p, err
	case "note":
		if !c.Operations["read.note"] || s != "note.body" {
			return nil, bad
		}
		p, err := one(BuildGetArgv)
		if err == nil {
			p.kind, p.key = "note", "note"
		}
		return p, err
	case "create":
		return planCreate(r)
	case "update":
		return planUpdate(r)
	case "trash", "restore":
		op, build, state := "trash.item", BuildTrashArgv, activeState
		if role == "restore" {
			op, build, state = "trash.restore", BuildRestoreArgv, trashedState
		}
		if s != op || !c.Operations[op] || r.Fields != nil {
			return nil, bad
		}
		p, err := one(build)
		if err != nil {
			return nil, err
		}
		p.state = state
		p.preflight, err = BuildGetArgv(exe, share, *r.ItemID)
		return p, err
	case "trash_list":
		if s != "trash.list" || !c.Operations["trash.list"] {
			return nil, bad
		}
		argv, err := BuildTrashListArgv(exe, share)
		return &plan{main: argv}, err
	}
	if _, ok := aliasRoles[role]; ok {
		return planAlias(r)
	}
	return nil, bad
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func planAlias(r *contract.PortRequest) (*plan, error) {
	bad := errors.New("refused")
	exe, share, role, op := r.Executable, r.ShareID, r.Role, sel(r)
	if !contains(aliasRoles[role], op) || !r.Contract.Operations[op] {
		return nil, bad
	}
	item := ""
	if r.ItemID != nil {
		item = *r.ItemID
	}
	needItem := role != "mailboxes" && role != "alias_create"
	if needItem && r.ItemID == nil {
		return nil, bad
	}
	var (
		p   plan
		err error
	)
	switch role {
	case "mailboxes":
		p.main, err = BuildMailboxesArgv(exe)
	case "alias_create":
		f := r.Fields
		prefix, mailbox := f["prefix"], f["mailbox"]
		_, hp := f["prefix"]
		_, hm := f["mailbox"]
		if r.Title == nil || len(f) != 2 || !hp || !hm {
			return nil, bad
		}
		p.main, err = BuildAliasCreateArgv(exe, share, prefix, mailbox, *r.Title)
		p.prefix = prefix
	case "alias_get":
		p.main, err = BuildGetArgv(exe, share, item)
	case "contacts":
		p.main, err = BuildContactsArgv(exe, share, item)
	case "contact_create", "mailbox_set":
		name := "email"
		if role == "mailbox_set" {
			name = "mailbox"
		}
		v, ok := r.Fields[name]
		if len(r.Fields) != 1 || !ok {
			return nil, bad
		}
		if role == "mailbox_set" {
			p.main, err = BuildMailboxSetArgv(exe, share, item, v)
		} else {
			p.main, err = BuildContactCreateArgv(exe, share, item, v)
			p.email = v
		}
	default:
		p.main, err = BuildAliasToggleArgv(exe, role == "alias_enable", share, item)
	}
	return &p, err
}

func planCreate(r *contract.PortRequest) (*plan, error) {
	bad := errors.New("refused")
	kind := map[string]string{"create.login": "login", "create.note": "note"}[sel(r)]
	if kind == "" || !r.Contract.Operations[sel(r)] || r.Fields == nil || r.Title == nil {
		return nil, bad
	}
	own := map[string]bool{"note.body": true}
	if kind == "login" {
		own = map[string]bool{"login.username": true, "login.email": true, "login.password": true}
	}
	for k := range r.Fields {
		if !own[k] {
			return nil, bad
		}
	}
	frames := map[string]string{} // an empty value is "not given"
	for _, cf := range createFrames {
		if v := r.Fields[cf.selector]; v != "" {
			frames[cf.frame] = v
		}
	}
	argv, err := BuildCreateArgv(r.Executable, kind, r.ShareID, *r.Title, len(frames) > 0)
	if err != nil {
		return nil, err
	}
	p := &plan{main: argv, kind: kind}
	if len(frames) > 0 {
		if p.stdin, err = EncodeFrames(frames); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func planUpdate(r *contract.PortRequest) (*plan, error) {
	bad := errors.New("refused")
	kind, allowed := "", []string(nil)
	switch sel(r) {
	case "update.login":
		kind, allowed = "login", []string{"login.username", "login.email", "login.password"}
	case "update.note":
		kind, allowed = "note", []string{"note.body"}
	}
	if kind == "" || !r.Contract.Operations[sel(r)] || len(r.Fields) == 0 || r.ItemID == nil {
		return nil, bad
	}
	frames := map[string]string{}
	for sl, v := range r.Fields {
		if !contains(allowed, sl) {
			return nil, bad
		}
		for _, cf := range createFrames {
			if cf.selector == sl {
				frames[cf.frame] = v
			}
		}
	}
	stdin, err := EncodeFrames(frames)
	if err != nil {
		return nil, err
	}
	main, err := BuildUpdateArgv(r.Executable, r.ShareID, *r.ItemID)
	if err != nil {
		return nil, err
	}
	pre, err := BuildGetArgv(r.Executable, r.ShareID, *r.ItemID)
	return &plan{main: main, stdin: stdin, kind: kind, preflight: pre}, err
}

var errNotOutcome = errors.New("not a process outcome")

// run starts one process within the deadline. A runner that panics or returns an impossible
// outcome is an error; the caller decides what that means for the step it was running.
func (a *Adapter) run(r *contract.PortRequest, argv []string, stdoutLimit int, deadline time.Time, stdin []byte) (out contract.ProcessOutcome, spec contract.ProcessSpec, err error) {
	remaining := time.Until(deadline)
	if remaining <= 0 {
		panic(stop{failed(contract.SpawnFailed, false, 0, 0)}) // the budget is gone before this process: nothing was started
	}
	spec = contract.ProcessSpec{Argv: argv, SessionDirectory: r.SessionDirectory, StdoutLimit: stdoutLimit, StderrLimit: r.StderrBudget,
		Timeout: remaining, Stdin: stdin}
	defer func() {
		if recover() != nil { // never carry what the runner panicked with
			err = errNotOutcome
		}
	}()
	out = a.runner.Run(spec)
	switch out.Termination {
	case contract.Exited, contract.Limit, contract.Timeout, contract.SpawnFailed:
	default:
		err = errNotOutcome
	}
	return out, spec, err
}

// ended is nil when the process exited 0 within its limits; otherwise the result that says how it ended.
// A non-zero exit whose code and whole stderr equal one of the contract's error classes is a qualified error that names it.
func ended(out contract.ProcessOutcome, spec contract.ProcessSpec, k *contract.Contract, stdinNeeded bool) *contract.PortResult {
	outN, errN := len(out.Stdout), len(out.Stderr)
	var res contract.PortResult
	switch {
	case outN > spec.StdoutLimit || errN > spec.StderrLimit:
		res = failed(contract.Limit, out.Contained, outN, errN)
	case out.Termination != contract.Exited:
		res = failed(out.Termination, out.Contained, outN, errN)
	case out.ExitCode == nil || *out.ExitCode != 0:
		res = failed(contract.Exited, out.Contained, outN, errN)
		if id := errorClass(out, k); id != nil {
			res.Completion, res.ErrorClass = contract.QualifiedError, id
		}
	case stdinNeeded && !out.StdinWritten:
		res = failed(contract.Exited, out.Contained, outN, errN) // exit 0 with part of the frames never handed over proves nothing
	default:
		return nil
	}
	return &res
}

func errorClass(out contract.ProcessOutcome, k *contract.Contract) *string {
	if k == nil || out.ExitCode == nil || len(out.Stdout) != 0 {
		return nil
	}
	for _, ec := range k.ErrorClasses {
		if ec.ExitCode == *out.ExitCode && bytes.Equal(ec.StderrExact, out.Stderr) {
			id := ec.ClassID
			return &id
		}
	}
	return nil
}

func (a *Adapter) execute(r *contract.PortRequest) (res contract.PortResult) {
	writing := writeRoles[r.Role]
	p, err := a.plan(r)
	if err != nil {
		return failed(contract.SpawnFailed, false, 0, 0)
	}
	deadline := time.Now().Add(r.Remaining)
	defer func() { // a stop panic is the one way a step ends the whole operation
		if v := recover(); v != nil {
			s, ok := v.(stop)
			if !ok {
				panic(v)
			}
			res = s.result
		}
	}()
	if pre := a.before(r, p, deadline, writing); pre != nil {
		return *pre
	}
	return a.main(r, p, deadline, writing)
}

// before runs the vault check and the preflight; a non-nil result ends the operation.
func (a *Adapter) before(r *contract.PortRequest, p *plan, deadline time.Time, writing bool) (res *contract.PortResult) {
	defer func() {
		if v := recover(); v != nil {
			s, ok := v.(stop)
			if !ok {
				panic(v)
			}
			out := s.result
			if writing && out.Completion != contract.QualifiedError { // a step before the write is not the write; a session error proves no change
				out = failed(contract.SpawnFailed, false, 0, 0)
			}
			res = &out
		}
	}()
	if err := a.verifyVault(r, deadline, writing); err != nil { // nothing has been written yet
		out := failed(contract.SpawnFailed, false, 0, 0)
		return &out
	}
	if p.preflight != nil {
		if err := a.preflight(r, p, deadline); err != nil {
			out := failed(contract.SpawnFailed, false, 0, 0)
			return &out
		}
	}
	return nil
}

func (a *Adapter) main(r *contract.PortRequest, p *plan, deadline time.Time, writing bool) (res contract.PortResult) {
	lost := func() contract.PortResult { // once a write may have started a failure is "lost", never "not started"
		if writing {
			return failed(contract.Timeout, false, 0, 0)
		}
		return failed(contract.SpawnFailed, false, 0, 0)
	}
	defer func() {
		if v := recover(); v != nil {
			if _, ok := v.(stop); !ok {
				res = lost() // an unexpected panic of a step: never carry its text
			} else {
				res = v.(stop).result
			}
		}
	}()
	out, spec, err := a.run(r, p.main, r.StdoutBudget, deadline, p.stdin)
	if err != nil {
		return lost()
	}
	if early := ended(out, spec, r.Contract, len(p.stdin) > 0); early != nil {
		return *early
	}
	return parse(r, p, out)
}

var errStep = errors.New("step failed")

func (a *Adapter) verifyVault(r *contract.PortRequest, deadline time.Time, writing bool) error {
	argv, err := BuildVaultsArgv(r.Executable)
	if err != nil {
		return err
	}
	out, spec, err := a.run(r, argv, min(verifyStdout, r.StdoutBudget), deadline, nil)
	if err != nil {
		return errStep
	}
	if early := ended(out, spec, r.Contract, false); early != nil {
		panic(stop{*early})
	}
	bound, perr := ParseVaultBinding(out.Stdout, r)
	if perr != nil {
		if writing {
			panic(stop{failed(contract.Exited, false, 0, 0)})
		}
		panic(stop{contract.PortResult{Completion: contract.Malformed, Termination: contract.Exited, Contained: out.Contained, Dispatch: contract.Started}})
	}
	if !bound {
		panic(stop{contract.PortResult{Completion: contract.ScopeMismatch, Termination: contract.Exited, Contained: out.Contained, Dispatch: contract.Started}})
	}
	return nil
}

// preflight: an update's, trash's or restore's target must be the requested item (of the kind the
// operation edits; active for a trash, trashed for a restore), before the write is started.
func (a *Adapter) preflight(r *contract.PortRequest, p *plan, deadline time.Time) error {
	out, spec, err := a.run(r, p.preflight, r.StdoutBudget, deadline, nil)
	if err != nil {
		return errStep
	}
	if early := ended(out, spec, r.Contract, false); early != nil {
		panic(stop{*early})
	}
	itemType, state, perr := ParseItem(out.Stdout, r)
	if perr != nil {
		return perr
	}
	if p.kind != "" && itemType != p.kind {
		return ErrWrongType
	}
	if p.state != 0 && state != p.state {
		return errWrongState
	}
	return nil
}

func parse(r *contract.PortRequest, p *plan, out contract.ProcessOutcome) contract.PortResult {
	ok := func() contract.PortResult {
		return contract.PortResult{Completion: contract.QualifiedSuccess, Termination: contract.Exited, Contained: out.Contained,
			ConsumedStdout: len(out.Stdout), ConsumedStderr: len(out.Stderr), Dispatch: contract.Started}
	}
	withErr := func(err error) contract.PortResult {
		res := ok()
		switch {
		case errors.Is(err, ErrForeign):
			res.Completion = contract.ScopeMismatch
		case errors.Is(err, ErrWrongType):
			res.Completion = contract.Unresolved
		default:
			res.Completion = contract.Malformed
		}
		return res
	}
	unproved := func() contract.PortResult {
		return failed(contract.Exited, out.Contained, len(out.Stdout), len(out.Stderr))
	}
	c := r.Contract
	var err error
	res := ok()
	switch r.Role {
	case "discovery", "fill_list":
		res.Records, res.ListingComplete, err = ParseItemList(out.Stdout, r, c, r.Role == "fill_list")
	case "fill_get", "totp_get":
		res.Value, err = ParseFillItem(out.Stdout, r, c)
	case "fill_totp", "totp_code":
		res.Value, err = ParseTOTP(out.Stdout)
	case "read", "note":
		res.Value, err = ParseItemValue(out.Stdout, r, p.kind, p.key)
	case "trash_list":
		res.Records, res.ListingComplete, err = ParseTrashList(out.Stdout, r, c)
	case "mailboxes":
		res.Value, err = ParseMailboxes(out.Stdout)
	case "alias_get":
		res.Value, err = ParseAliasItem(out.Stdout, r, c)
	case "contacts":
		res.Value, err = ParseContacts(out.Stdout)
	case "contact_create":
		id := ParseContactCreated(out.Stdout, p.email)
		if id == "" { // only the producer's own result object proves the create
			return unproved()
		}
		res.Value = ContactCreated{ContactID: id}
	case "alias_create":
		state, id, address := ParseAliasCreated(out.Stdout, r.ShareID, p.prefix)
		if state != MutationID {
			return unproved()
		}
		res.Value, res.ItemID = AliasCreated{Address: address}, &id
	default:
		itemID := ""
		if r.Role != "create" && r.ItemID != nil {
			itemID = *r.ItemID
		}
		state, id := ParseMutation(out.Stdout, mutationActions[r.Role], r.ShareID, itemID)
		if state != MutationID { // only the producer's own result object, matching the request, proves the write
			return unproved()
		}
		if r.Role == "create" {
			res.ItemID = &id
		}
	}
	if err != nil {
		return withErr(err)
	}
	return res
}
