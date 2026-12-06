// Package core is the one place that decides what a tool call may do. It re-reads the operator's
// configuration on every call and answers with a receipt: fixed words and opaque ids, never a value.
//
// Stage G2 ports the `status` operation, which needs the configuration and the bound contract.
// Every other operation answers the fixed "capability disabled" receipt until its stage ports it.
// Port of protonpass_tools/core.py.
package core

import (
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
	OK               = Triple{"ok", "none", "none"}
	Disabled         = Triple{"unavailable", "capability_disabled", "inspect_capability"}
	UnknownOperation = Triple{"denied", "unknown_operation", "correct_request"}
	InvalidRequest   = Triple{"denied", "invalid_request", "correct_request"}
)

// Operations the core knows by name. The core only serves Status so far.
var operations = map[string]bool{
	"status": true, "discover": true, "read.login": true, "read.note": true, "trash.list": true, "fill": true,
	"create.login": true, "create.note": true, "update.login": true, "update.note": true, "trash.item": true, "trash.restore": true,
	"alias.create": true, "alias.list": true, "alias.mailboxes": true, "alias.disable": true, "alias.enable": true,
	"alias.contact_create": true, "alias.contact_list": true, "alias.set_mailbox": true,
}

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
	Contracts     []*contract.Contract
	Limits        contract.Limits
	// MinOTPValiditySeconds is the minimum validity of a TOTP code (login and run_with_secret use it).
	MinOTPValiditySeconds int
	Now                   func() time.Time // default time.Now
	// PlatformPin is the (system, machine) pair the contract must name; the default is this process's.
	PlatformPin *[2]string
}

// Core serves the operations of the tools.
type Core struct {
	opts Options
}

// New builds a Core.
func New(o Options) *Core {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.PlatformPin == nil {
		pin := qualification.PlatformPin()
		o.PlatformPin = &pin
	}
	if o.Limits == (contract.Limits{}) {
		o.Limits = contract.DefaultLimits()
	}
	return &Core{opts: o}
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

// Call runs one operation with its arguments (a JSON object, already decoded).
func (c *Core) Call(operation string, args map[string]any) Receipt {
	if !operations[operation] {
		return c.receipt("unknown", UnknownOperation, nil)
	}
	if operation != "status" {
		return c.receipt(operation, Disabled, nil) // until the stage that ports the operation
	}
	if len(args) != 0 {
		return c.receipt(operation, InvalidRequest, nil)
	}
	snapshot, err := config.Load(c.opts.ConfigLocator)
	if err != nil {
		return c.receipt(operation, Disabled, nil)
	}
	return c.receipt(operation, OK, Receipt{"scope": c.scope(snapshot)})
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

var loginSelectors = map[string]bool{"login.username": true, "login.email": true, "login.password": true, "login.totp": true}

const noteSelector = "note.body"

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
			{v.Trash && v.Titles, []string{"trash.list"}},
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
			enabled := reads && k.SelectorMap[sel] != ""
			if sel == noteSelector {
				enabled = notes
			}
			read[sel] = map[string]any{"enabled": enabled}
		}
		scope[v.Key] = map[string]any{"titles": v.Titles, "operations": ops, "read": read}
	}
	return scope
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
