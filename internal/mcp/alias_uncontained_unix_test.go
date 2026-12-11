//go:build linux || darwin

package mcp

import (
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// uncontainedRunner is a runner that never says a process was contained, as the real one.
type uncontainedRunner struct{ inner contract.ProcessRunner }

func (u uncontainedRunner) Run(spec contract.ProcessSpec) contract.ProcessOutcome {
	out := u.inner.Run(spec)
	out.Contained = false
	return out
}

// newUncontainedRig is the Python Uncontained.setUp: the server over a core whose runner reports no containment, and one enabled alias A-1.
func newUncontainedRig(t *testing.T) *toolsRig {
	t.Helper()
	r := newAliasRig(t)
	r.serveWith(community.New(uncontainedRunner{r.cli}))
	r.seedAliases([3]string{"A-1", "one" + fakecli.AliasSuffix, "enabled"})
	return r
}

func TestAllFiveToolsWorkWithARunnerThatReportsNoContainment(t *testing.T) {
	r := newUncontainedRig(t)
	for _, c := range []struct {
		tool string
		args map[string]any
	}{{"list_mailboxes", nil}, {"list_aliases", nil}, {"disable_alias", map[string]any{"item_id": "A-1"}},
		{"enable_alias", map[string]any{"item_id": "A-1"}}, {"create_alias", map[string]any{"title": aliasTitle}}} {
		args := map[string]any{"vault": "work"}
		for k, v := range c.args {
			args[k] = v
		}
		if rc, _ := r.aliasTool(c.tool, args); rc["outcome"] != "ok" {
			t.Errorf("%s: %v", c.tool, rc)
		}
	}
}

func TestAStepThatIsNotValidatedIsStillUpstreamUnavailable(t *testing.T) {
	r := newUncontainedRig(t)
	r.cli.Faults["mailboxes"] = cliFail(1, "error")
	if rc, _ := r.aliasTool("list_mailboxes", map[string]any{"vault": "work"}); rc["code"] != "upstream_unavailable" {
		t.Errorf("%v", rc)
	}
	r.cli.Faults["list"] = cliFail(1, "error")
	if rc, _ := r.aliasTool("list_aliases", map[string]any{"vault": "work"}); rc["code"] != "upstream_unavailable" {
		t.Errorf("%v", rc)
	}
}

// newUncontainedContactRig is the Python contacts Uncontained.setUp: the ContactCase (A-1 active, A-3 in the trash) and a second mailbox.
func newUncontainedContactRig(t *testing.T) *toolsRig {
	t.Helper()
	r := newAliasRig(t)
	r.seedAliases([3]string{"A-1", "one" + fakecli.AliasSuffix, "enabled"})
	r.cli.AddItem(fakecli.SeedAlias("S-1", "A-3", "gone"+fakecli.AliasSuffix, "enabled", []string{aliasMailbox}, map[string]any{"state": 2}))
	r.cli.AddMailbox(aliasOther, false, true)
	r.serveWith(community.New(uncontainedRunner{r.cli}))
	return r
}

func TestAllThreeContactToolsWorkWithARunnerThatReportsNoContainmentOverTheAdapter(t *testing.T) {
	r := newUncontainedContactRig(t)
	for _, c := range []struct {
		tool string
		args map[string]any
	}{{"create_alias_contact", map[string]any{"vault": "work", "item_id": "A-1", "email": aliasContact}},
		{"list_alias_contacts", map[string]any{"vault": "work", "item_id": "A-1"}},
		{"set_alias_mailbox", map[string]any{"vault": "work", "item_id": "A-1", "mailbox": aliasOther}}} {
		if rc, _ := r.aliasTool(c.tool, c.args); rc["outcome"] != "ok" {
			t.Errorf("%s: %v", c.tool, rc)
		}
	}
}
