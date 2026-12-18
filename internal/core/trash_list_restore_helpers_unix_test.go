//go:build linux || darwin

package core_test

import (
	"encoding/json"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
)

const gbMail = "private-address@example.invalid"

var (
	gbTrashListArgv = []string{exe, "pass", "trash", "list", "--vault=S-1", "--output=json"}
	gbRestoreArgv   = []string{exe, "pass", "trash", "restore", "--output=json", "--", "S-1/L-1"}
)

// gbLine is what the producer prints: one document and one LF.
func gbLine(doc any) []byte {
	b, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}

// gbRow is one row of a trash listing.
func gbRow(item string, over map[string]any) map[string]any {
	doc := map[string]any{"share_id": "S-1", "item_id": item, "revision": 4, "state": 2, "type": "login", "name": "Old " + item}
	for k, v := range over {
		doc[k] = v
	}
	share, _ := doc["share_id"].(string)
	doc["id"] = share + "/" + item
	return doc
}

// gbListing is a listing envelope of the rows.
func gbListing(rows []any, extra map[string]any) []byte {
	doc := map[string]any{"items": rows, "count": len(rows), "total": len(rows)}
	for k, v := range extra {
		doc[k] = v
	}
	return gbLine(doc)
}

// gbTrashConfig is the module-level config(**flags) of the Python trash tests.
func gbTrashConfig(flags map[string]any) map[string]any {
	return configDoc(map[string]any{
		"work": vaultEntry("V-1", "S-1", false, false, nil, flags),
		"home": vaultEntry("V-2", "S-2", true, true, []string{"login.password"}, map[string]any{"trash": true}),
	}, "/syn/d1", "user")
}

// gbTrashRig is Seeded: the work vault holds an active login L-1, trashed T-1 (login) and T-2 (note); home holds a trashed T-9.
func gbTrashRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	g := gbDefault()
	g.workTitles, g.homeTitles, g.workRead, g.homeRead = true, false, []string{"login.password", "note.body"}, []string{}
	g.workMore = map[string]any{"trash": true}
	r.gbUseConfig(g)
	r.cli.Items = map[fakecli.Ref]fakecli.Doc{}
	r.cli.AddItem(fakecli.SeedLogin("S-1", "L-1", map[string]any{"name": "Live portal", "password": sentinelPassword, "email": gbMail}))
	r.cli.AddItem(fakecli.SeedLogin("S-1", "T-1", map[string]any{"name": "Old portal", "password": sentinelPassword, "email": gbMail, "state": 2}))
	r.cli.AddItem(fakecli.SeedNote("S-1", "T-2", map[string]any{"name": "Old note", "note": sentinelNote, "state": 2}))
	r.cli.AddItem(fakecli.SeedLogin("S-2", "T-9", map[string]any{"name": "Other vault trash", "password": sentinelPassword, "state": 2}))
	return r
}

func gbTrashList(r *rig, vault string) core.Receipt {
	r.t.Helper()
	return r.call("trash.list", map[string]any{"vault": vault})
}

func gbRestore(r *rig, item string, extra map[string]any) core.Receipt {
	r.t.Helper()
	return r.call("trash.restore", merged(map[string]any{"vault": "work", "item_id": item}, extra))
}

func gbTrashCalls(r *rig, verb string) []fakecli.Call {
	var out []fakecli.Call
	for _, c := range r.cli.Calls {
		if fakecli.Verb(c.Argv) == verb {
			out = append(out, c)
		}
	}
	return out
}

func gbSnapshot(r *rig) map[fakecli.Ref]string {
	out := map[fakecli.Ref]string{}
	for k, doc := range r.cli.Items {
		out[k] = gbJSON(doc)
	}
	return out
}
