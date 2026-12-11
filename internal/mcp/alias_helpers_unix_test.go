//go:build linux || darwin

package mcp

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
	"github.com/Ezopek/proton-pass-mcp/internal/qualification"
)

// Helpers of the alias tests (tests/test_alias.py, tests/test_alias_contacts.py): the Python AliasCase over the toolsRig.

const (
	aliasMailbox = "me@example.invalid"
	aliasOther   = "other@example.invalid"
	aliasTitle   = "Synthetic shop 7c1d"
	aliasPrefix  = "shop.zxcv-9"
	aliasContact = "friend@example.invalid"
	aliasPair    = "S-1/A-1"
)

// aliasOperation is the operation each alias tool is one of.
var aliasOperation = map[string]string{"create_alias": "alias.create", "list_aliases": "alias.list", "list_mailboxes": "alias.mailboxes",
	"disable_alias": "alias.disable", "enable_alias": "alias.enable", "create_alias_contact": "alias.contact_create",
	"list_alias_contacts": "alias.contact_list", "set_alias_mailbox": "alias.set_mailbox"}

var utcStamp = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`)

// aliasFlags: `work` may create, update and list titles.
func aliasFlags() map[string]any {
	return map[string]any{"create": true, "update": true, "titles": true, "read": []any{}}
}

// newAliasRig is the Python AliasCase: `work` may create, update and list titles and has one verified default mailbox; `home` has the
// titles flag only. Its cleanup checks that every process ran in the configured session and that no address, prefix, mailbox or title
// is in the audit log.
func newAliasRig(t *testing.T) *toolsRig {
	t.Helper()
	r := newToolsRig(t)
	r.cli.AddMailbox(aliasMailbox, true, true)
	r.configure(aliasFlags(), nil)
	t.Cleanup(func() {
		for _, dir := range r.cli.SessionDirs {
			if dir != "/syn/d1" {
				t.Errorf("a process ran in %q, not in the configured session", dir)
			}
		}
		if data, err := os.ReadFile(r.auditPath); err == nil {
			for _, s := range []string{aliasMailbox, aliasOther, aliasTitle, aliasPrefix, fakecli.AliasSuffix, aliasContact, fakecli.ReverseSuffix, "@"} {
				if strings.Contains(string(data), s) {
					t.Errorf("%q (an address, a prefix, a mailbox or a title) is in the audit log", s)
				}
			}
		}
	})
	return r
}

// aliasTool is tool(): every receipt of an alias tool names its operation and says when it was made, whatever the outcome.
func (r *toolsRig) aliasTool(name string, args map[string]any) (msg, bool) {
	r.t.Helper()
	rc, isErr := r.tool(name, args)
	if want, ok := aliasOperation[name]; ok {
		if rc["operation"] != want {
			r.t.Errorf("%s: operation %v, want %s", name, rc["operation"], want)
		}
		if at, _ := rc["observed_at"].(string); !utcStamp.MatchString(at) {
			r.t.Errorf("%s: observed_at %v", name, rc["observed_at"])
		}
	}
	return rc, isErr
}

// createAlias is the Python create(): a create_alias of the title `aliasTitle` in `work`; more arguments replace or add.
func (r *toolsRig) createAlias(more map[string]any) (msg, bool) {
	r.t.Helper()
	args := map[string]any{"vault": "work", "title": aliasTitle}
	for k, v := range more {
		args[k] = v
	}
	return r.aliasTool("create_alias", args)
}

// seedAliases adds aliases {item, address, status} to S-1; the name of each is its item id. Their one mailbox is aliasMailbox.
func (r *toolsRig) seedAliases(rows ...[3]string) {
	r.t.Helper()
	for _, row := range rows {
		r.cli.AddItem(fakecli.SeedAlias("S-1", row[0], row[1], row[2], []string{aliasMailbox}, map[string]any{"name": row[0]}))
	}
}

// aliasSteps are the CLI verbs the fake saw, without the vault listing.
func (r *toolsRig) aliasSteps() []string { return r.verbsCalled() }

// serveWith replaces the core by one over this port (the real adapter is not involved).
func (r *toolsRig) serveWith(port core.Port) {
	r.t.Helper()
	host := live.CommunityHost
	pin := qualification.PlatformPin()
	r.core = core.New(core.Options{Host: &host, ConfigLocator: r.cfgPath, Port: port,
		Contracts: []*contract.Contract{live.CommunityContract()}, PlatformPin: &pin, Mono: r.clock.Mono})
}
