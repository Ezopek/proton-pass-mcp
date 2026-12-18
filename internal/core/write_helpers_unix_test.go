//go:build linux || darwin

package core_test

import (
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
)

// The values of the Python write suite.
const (
	gbNewPW    = "NEW-PASSWORD-SENTINEL-71c3"
	gbNewTitle = "NEW-TITLE-SENTINEL-1d9a"
	gbNewUser  = "new-user-sentinel-2b8e"
	gbNewBody  = "NEW-NOTE-SENTINEL-93f0"
)

var (
	gbWriteKeys = []string{"schema", "operation", "outcome", "code", "next_action", "observed_at", "change"}
	gbWriteOps  = []string{"discover", "read.login", "read.note", "create.login", "create.note"}
)

// gbWriteRig is WriteCase: work reads login.password and note.body, shows titles and may create; home is the default.
func gbWriteRig(t *testing.T, mutate func(*gbCfg)) *rig {
	t.Helper()
	r := newRig(t)
	g := gbDefault()
	g.workRead, g.workTitles, g.homeRead = []string{"login.password", "note.body"}, true, []string{}
	g.workMore = map[string]any{"create": true}
	if mutate != nil {
		mutate(&g)
	}
	r.gbUseConfig(g)
	return r
}

// gbWriteCore is the core of the Python write suite: a contract that lists create but no update.
func gbWriteCore(r *rig) *core.Core {
	return gbCore(r, func(o *core.Options) { o.Contracts = []*contract.Contract{gbContractOnly(gbWriteOps...)} })
}

func gbCreateArgs(over map[string]any, kind string) map[string]any {
	fields := map[string]any{"login.username": gbNewUser, "login.password": gbNewPW}
	if kind == "note" {
		fields = map[string]any{"note.body": gbNewBody}
	}
	return merged(map[string]any{"vault": "work", "title": gbNewTitle, "fields": fields}, over)
}

func gbCreateLogin(r *rig, over map[string]any) core.Receipt {
	r.t.Helper()
	return r.call("create.login", gbCreateArgs(over, "login"))
}

func gbCreateNote(r *rig, over map[string]any) core.Receipt {
	r.t.Helper()
	return r.call("create.note", gbCreateArgs(over, "note"))
}

// gbWriteRefused is refused(): the triple, change none, no item id and no process at all.
func gbWriteRefused(t *testing.T, r *rig, receipt core.Receipt, want core.Triple) {
	t.Helper()
	wantTriple(t, receipt, want)
	if receipt["change"] != "none" {
		t.Fatalf("change %v: %v", receipt["change"], receipt)
	}
	if _, has := receipt["item_id"]; has {
		t.Fatalf("an item id in a refusal: %v", receipt)
	}
	gbNoCalls(t, r.cli)
}

// gbFramesOf is the one value the n-th recorded write carries, by field name (empty when the call carries none).
func gbFramesOf(t *testing.T, r *rig, n int) map[string]string {
	t.Helper()
	w := r.cli.Writes()
	if n < 0 {
		n += len(w)
	}
	if n >= len(w) {
		t.Fatalf("%d writes", len(w))
	}
	files := fakecli.SecretFiles(w[n].Argv)
	if len(files) == 0 {
		if len(w[n].Stdin) != 0 {
			t.Fatalf("stdin without a value flag: %q", w[n].Argv)
		}
		return map[string]string{}
	}
	value, ok := fakecli.ReadSecret(w[n].Stdin)
	name, named := strings.CutSuffix(files[0], "=-")
	if len(files) != 1 || !ok || !named || string(w[n].Stdin) != value+"\n" {
		t.Fatalf("write %d does not carry exactly one value and its line feed on stdin: %q", n, w[n].Argv)
	}
	return map[string]string{name: value}
}

// gbWriteArgv is the argv of a create the adapter sends; field is the one value it carries on stdin ("" for none).
func gbWriteArgv(kind, share, title, field string) []string {
	argv := []string{exe, "pass", "items", "create", "--type=" + kind, "--vault=" + share, "--name=" + title}
	if field != "" {
		argv = append(argv, "--secret-file="+field+"=-")
	}
	return append(argv, "--output=json")
}

// gbResultDoc is the producer's result object of a create, printed as the fake prints it.
func gbResultDoc(over map[string]any) []byte {
	doc := map[string]any{"action": "created", "count": 1, "dry_run": false, "ids": []any{"S-1/Z-9"}, "kind": "item", "type": "login", "name": "T"}
	for k, v := range over {
		doc[k] = v
	}
	return gbDump(doc)
}

// gbClassContract is the community contract with the error classes.
func gbClassContract(classes ...contract.ErrorClass) *contract.Contract {
	k := live.CommunityContract()
	k.ErrorClasses = classes
	return k
}

// gbRaiser is a port that records the request and then fails with the value.
type gbRaiser struct {
	value any
	reqs  []contract.PortRequest
}

func (p *gbRaiser) Execute(req contract.PortRequest) contract.PortResult {
	p.reqs = append(p.reqs, req)
	panic(p.value)
}

// gbArgvOnly is every recorded argv, without any stdin.
func gbArgvOnly(cli *fakecli.Fake) string {
	var b strings.Builder
	for _, c := range cli.Calls {
		b.WriteString(strings.Join(c.Argv, " "))
		b.WriteByte('\n')
	}
	return b.String()
}
