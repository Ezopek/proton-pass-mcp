package community_test

import (
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// Upstream v5.9.0 exits 9 (not 5) when a change may have reached Proton without an answer. The adapter's one error
// class is exit 2 "not signed in"; any other exit, 9 included, is an uncertain write, called once and never retried.
func TestExitNineOfAnyWriteIsUncertainAndTheBackendIsCalledOnce(t *testing.T) {
	cases := []struct {
		name  string
		verb  string // the fake's verb the fault is set on
		setup func(g *rig)
		run   func(g *rig) contract.PortResult
		calls []string
	}{
		{"create", "create", nil, func(g *rig) contract.PortResult {
			return g.create("login", "T", map[string]string{"login.password": pw})
		},
			[]string{"vaults", "create"}},
		{"update", "update", nil, func(g *rig) contract.PortResult {
			return g.update("login", "L-1", map[string]string{"login.password": pw})
		},
			[]string{"vaults", "get", "update"}},
		{"trash", "trash", nil, func(g *rig) contract.PortResult { return g.do("trash", selector("trash.item"), item("L-1")) },
			[]string{"vaults", "get", "trash"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := newRig(t)
			g.cli.Faults[c.verb] = exit(9, "", "Error: the change may have been applied\n", false)
			res := c.run(g)
			if !isUncertain(res) || res.Completion == contract.QualifiedError || res.ErrorClass != nil {
				t.Fatalf("%+v", res)
			}
			eqStrings(t, g.verbs(), c.calls)
		})
	}
}

func TestExitNineOfARestoreAnAliasAndAContactWriteIsUncertainAndCalledOnce(t *testing.T) {
	t.Run("restore", func(t *testing.T) {
		g := newRig(t)
		g.cli.AddItem(fakecli.SeedLogin("S-1", "T-0", map[string]any{"state": 2}))
		g.cli.Faults["trash-restore"] = exit(9, "", "", false)
		if res := g.do("restore", selector("trash.restore"), item("T-0")); !isUncertain(res) {
			t.Fatalf("%+v", res)
		}
		eqStrings(t, g.verbs(), []string{"vaults", "get", "trash-restore"})
	})
	t.Run("alias create", func(t *testing.T) {
		g := newRig(t)
		g.cli.AddMailbox(aliasMailbox, true, true)
		g.cli.Faults["aliases-create"] = exit(9, "", "", false)
		res := g.do("alias_create", selector("alias.create"), title(aliasTitleTxt), fields(map[string]string{"prefix": "pre", "mailbox": aliasMailbox}))
		if !isUncertain(res) || res.ItemID != nil {
			t.Fatalf("%+v", res)
		}
		if n := len(writeVerbs(g)); n != 1 {
			t.Fatalf("%v", g.verbs())
		}
	})
	for _, verb := range []string{"disable", "enable"} {
		t.Run("alias "+verb, func(t *testing.T) {
			g := contactRig(t)
			g.cli.Faults["aliases-"+verb] = exit(9, "", "", false)
			if res := g.do("alias_"+verb, selector("alias."+verb), item("A-1")); !isUncertain(res) {
				t.Fatalf("%+v", res)
			}
			if n := len(writeVerbs(g)); n != 1 {
				t.Fatalf("%v", g.verbs())
			}
		})
	}
	t.Run("contact create", func(t *testing.T) {
		g := contactRig(t)
		g.cli.Faults["aliases-contacts-create"] = exit(9, "", "", false)
		if res := g.do("contact_create", selector("alias.contact_create"), item("A-1"), fields(map[string]string{"email": aliasContact})); !isUncertain(res) {
			t.Fatalf("%+v", res)
		}
		if n := len(writeVerbs(g)); n != 1 {
			t.Fatalf("%v", g.verbs())
		}
	})
	t.Run("alias mailbox", func(t *testing.T) {
		g := contactRig(t)
		g.cli.AddMailbox(aliasOther, false, true)
		g.cli.Faults["update"] = exit(9, "", "", false)
		if res := g.do("mailbox_set", selector("alias.set_mailbox"), item("A-1"), fields(map[string]string{"mailbox": aliasOther})); !isUncertain(res) {
			t.Fatalf("%+v", res)
		}
		if n := len(writeVerbs(g)); n != 1 {
			t.Fatalf("%v", g.verbs())
		}
	})
}

// Under a confirmation policy that asks, v5.9.0 also asks for every create. The server sets PROTON_NO_INPUT, so the backend
// cannot prompt: it refuses with exit 1 before it writes. That is the same uncertain, once-only answer as any other failed write.
func TestARefusalToAskUnderAConfirmationPolicyIsAnUncertainCreateCalledOnce(t *testing.T) {
	g := newRig(t)
	g.cli.Faults["create"] = exit(1, "", "Error: running proton pass items create needs confirmation.\n", false)
	if res := g.create("login", "T", map[string]string{"login.password": pw}); !isUncertain(res) {
		t.Fatalf("%+v", res)
	}
	eqStrings(t, g.verbs(), []string{"vaults", "create"})
}
