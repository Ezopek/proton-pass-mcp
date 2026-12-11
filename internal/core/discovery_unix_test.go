//go:build linux || darwin

// Translation of tests/test_discovery.py: exact metadata discovery through the real core, the community adapter and its fake CLI
// (design section 7). The Python suite's fake official CLI listed every state; dscWorld gives the same world over the community
// adapter (the CLI there lists the active items only, so the probe answers every state for the tests that need the trashed ones).

package core_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/strictjson"
)

// dscEscapedControls are the Cf, Zl and Zp characters no id, title or reason may contain, and the controls (ESCAPED_CONTROLS and
// the list of test_B2_invalid_unicode_and_control_characters).
var dscEscapedControls = []string{"\u200b", "\u202e", "\ufeff", "\u2028", "\u2029"}

var dscMoreControls = []string{"\x00", "\n", "\t", "\x7f", "\u0085"}

// dscLoneSurrogate is how Python's "\ud800" arrives in a Go string: bytes that are no UTF-8.
const dscLoneSurrogate = "\xed\xa0\x80"

var dscListArgv = func(share string) []string {
	return []string{exe, "pass", "items", "list", "--vault=" + share, "--limit=0", "--output=json"}
}

// ---- Found ---------------------------------------------------------------------------------------------------------

func TestA1EnumerateOneVaultIdTypeAndExactArgv(t *testing.T) {
	r, p := dscWorld(t)
	receipt := r.dscDiscover(nil)
	wantTriple(t, receipt, core.Found)
	dscShape(t, receipt, "discover")
	dscSame(t, "keys", dscKeys(receipt), dscSorted("schema", "operation", "outcome", "code", "next_action", "observed_at", "matches", "coverage"))
	dscWantMatches(t, receipt, dscMatch("work", "I-1", "login"), dscMatch("work", "I-2", "note"))
	coverage := dscCoverage(t, receipt)
	dscSame(t, "coverage keys", dscKeys(coverage), dscSorted(dscCoverageKeys...))
	dscSame(t, "vaults", coverage["vaults"], []string{"work"})
	dscSame(t, "states", coverage["states"], []string{"active"})
	if coverage["type_filter"] != nil || coverage["complete"] != true || coverage["limit_reached"] != false {
		t.Fatalf("coverage %v", coverage)
	}
	if coverage["visibility_contract"] != dscFullContract().ID {
		t.Fatalf("visibility_contract %v", coverage["visibility_contract"])
	}
	for _, k := range []string{"started_at", "ended_at"} {
		if !dscObserved.MatchString(coverage[k].(string)) {
			t.Fatalf("%s: %v", k, coverage[k])
		}
	}
	if coverage["started_at"].(string) > coverage["ended_at"].(string) {
		t.Fatalf("started_at after ended_at: %v", coverage)
	}
	// the backend adapter first checks the vault binding, so the process list is `vaults list` then one `items list`
	dscSame(t, "verbs", r.verbs(), []string{"vaults", "list"})
	specs := p.dscListSpecs()
	if len(specs) != 1 {
		t.Fatalf("listings: %d", len(specs))
	}
	dscSame(t, "argv", specs[0].Argv, dscListArgv("S-1"))
	spec := specs[0]
	if spec.SessionDirectory != "/syn/d1" || spec.StdoutLimit != 8*1024*1024 || spec.StderrLimit != 64*1024 {
		t.Fatalf("spec %v %v %v", spec.SessionDirectory, spec.StdoutLimit, spec.StderrLimit)
	}
	if spec.Timeout <= 0 || spec.Timeout > 60*time.Second {
		t.Fatalf("timeout %v", spec.Timeout)
	}
}

func TestA1MatchesCarryOnlyVaultIdTypeAndNeverUpstreamIdsOrSecrets(t *testing.T) {
	r, _ := dscWorld(t)
	receipt := r.dscDiscover(map[string]any{"vaults": listOf("work", "home")})
	text := dscJSON(receipt)
	for _, needle := range []string{"V-1", "V-2", "S-1", "S-2", "/syn/", "bin/pass-cli", "user@example.invalid", "mail@example.invalid",
		sentinelPassword, dscDefaultTitle} {
		if strings.Contains(text, needle) {
			t.Fatalf("%q in %s", needle, text)
		}
	}
	for _, m := range dscMatchList(t, receipt) {
		dscSame(t, "match keys", dscKeys(m), dscSorted("vault", "id", "type"))
	}
}

func TestA1StatesTypeFilterAndNormalizedStateOrder(t *testing.T) {
	r, p := dscWorld(t)
	receipt := r.dscDiscover(map[string]any{"states": listOf("trashed", "active")})
	dscSame(t, "ids", dscIDs(t, receipt), []string{"I-1", "I-2", "I-3"})
	dscSame(t, "states", dscCoverage(t, receipt)["states"], []string{"active", "trashed"})
	dscSame(t, "trashed", dscIDs(t, r.dscDiscover(map[string]any{"states": listOf("trashed")})), []string{"I-3"})
	receipt = r.dscDiscover(map[string]any{"type_filter": "note"})
	dscWantMatches(t, receipt, dscMatch("work", "I-2", "note"))
	if dscCoverage(t, receipt)["type_filter"] != "note" {
		t.Fatalf("%v", receipt)
	}
	specs := p.dscListSpecs()
	dscSame(t, "filtered in core", specs[len(specs)-1].Argv, dscListArgv("S-1"))
}

func TestA1VaultsListedInRequestOrderMatchesSortedByUpstreamIds(t *testing.T) {
	r, p := dscWorld(t)
	receipt := r.dscDiscover(map[string]any{"vaults": listOf("home", "work")})
	shares := []string{}
	for _, s := range p.dscListSpecs() {
		shares = append(shares, s.Argv[4])
	}
	dscSame(t, "shares", shares, []string{"--vault=S-2", "--vault=S-1"})
	dscSame(t, "vaults", dscCoverage(t, receipt)["vaults"], []string{"home", "work"})
	// sorted by (vault_id, share_id, id), not by request order or vault key
	dscSame(t, "pairs", dscPairs(t, receipt), [][2]string{{"work", "I-1"}, {"work", "I-2"}, {"home", "I-4"}, {"home", "I-5"}})
}

func TestA1IdsAreOrdinalSorted(t *testing.T) {
	r, _ := dscWorld(t)
	r.dscSetItems("S-1", dscLogin("S-1", "b", "t"), dscLogin("S-1", "B", "t"), dscLogin("S-1", "a", "t"), dscLogin("S-1", "_", "t"),
		dscLogin("S-1", "\u00e9", "t"))
	dscSame(t, "ids", dscIDs(t, r.dscDiscover(nil)), []string{"B", "_", "a", "b", "\u00e9"})
}

func TestA2TitleExactFoundSingleIdentityAndTitleOnlyWithIdTypeTitle(t *testing.T) {
	r, _ := dscWorld(t)
	receipt := r.dscDiscover(map[string]any{"mode": "title_exact", "vaults": listOf("home"), "query": "Alpha"})
	wantTriple(t, receipt, core.Found)
	dscWantMatches(t, receipt, dscMatch("home", "I-4", "login"))
	receipt = r.dscDiscover(map[string]any{"mode": "title_exact", "vaults": listOf("home"), "query": "Alpha", "projection": "id_type_title"})
	wantTriple(t, receipt, core.Found)
	dscWantMatches(t, receipt, dscTitled("home", "I-4", "login", "Alpha"))
}

func TestA2ItemIdExactFoundAndTitleGatedByProjection(t *testing.T) {
	r, _ := dscWorld(t)
	receipt := r.dscDiscover(map[string]any{"mode": "item_id_exact", "query": "I-1"})
	wantTriple(t, receipt, core.Found)
	dscWantMatches(t, receipt, dscMatch("work", "I-1", "login"))
	receipt = r.dscDiscover(map[string]any{"mode": "item_id_exact", "vaults": listOf("home"), "query": "I-5", "projection": "id_type_title"})
	dscWantMatches(t, receipt, dscTitled("home", "I-5", "login", dscDefaultTitle))
}

func TestA2ItemIdExactDoesNotMatchOtherVaultsOrTrashedByDefault(t *testing.T) {
	r, _ := dscWorld(t)
	wantTriple(t, r.dscDiscover(map[string]any{"mode": "item_id_exact", "query": "I-4"}), core.NotFound) // an item of another vault
	wantTriple(t, r.dscDiscover(map[string]any{"mode": "item_id_exact", "query": "I-3"}), core.NotFound) // trashed, not requested
	wantTriple(t, r.dscDiscover(map[string]any{"mode": "item_id_exact", "query": "I-3", "states": listOf("trashed")}), core.Found)
}

func TestA2ComparisonIsExactCodePointEquality(t *testing.T) {
	r, _ := dscWorld(t)
	r.dscSetItems("S-2", dscLogin("S-2", "t1", "Alpha"), dscLogin("S-2", "t2", "alpha"), dscLogin("S-2", "t3", " Alpha "),
		dscLogin("S-2", "t4", "caf\u00e9"), dscLogin("S-2", "t5", "Alpha\n"))
	for _, c := range []struct {
		query string
		want  []string
	}{
		{"Alpha", []string{"t1"}}, {"alpha", []string{"t2"}}, {" Alpha ", []string{"t3"}}, {"caf\u00e9", []string{"t4"}},
		{"Alpha\n", []string{"t5"}}, {"cafe\u0301", []string{}}, {"ALPHA", []string{}}, {"Alph", []string{}}, {"lpha", []string{}},
		{"Alpha ", []string{}}, {"%", []string{}}, {".*", []string{}},
	} {
		t.Run(c.query, func(t *testing.T) {
			receipt := r.dscDiscover(map[string]any{"mode": "title_exact", "vaults": listOf("home"), "query": c.query})
			dscSame(t, "ids", dscIDs(t, receipt), c.want)
			if len(c.want) > 0 {
				wantTriple(t, receipt, core.Found)
			} else {
				wantTriple(t, receipt, core.NotFound)
			}
		})
	}
}

func TestA3CompleteLookupWithoutMatchIsNotFound(t *testing.T) {
	r, _ := dscWorld(t)
	for name, over := range map[string]map[string]any{
		"item id": {"mode": "item_id_exact", "query": "nope"},
		"title":   {"mode": "title_exact", "vaults": listOf("home"), "query": "Missing"},
		"type":    {"type_filter": "wifi"},
		"state":   {"states": listOf("trashed"), "vaults": listOf("home")},
	} {
		t.Run(name, func(t *testing.T) {
			receipt := r.dscDiscover(over)
			wantTriple(t, receipt, core.NotFound)
			dscWantNoMatches(t, receipt)
			dscWantCoverage(t, receipt, true, false)
		})
	}
	r.dscSetItems("S-1")
	wantTriple(t, r.dscDiscover(nil), core.NotFound) // an empty vault enumerates to complete absence
}

// ---- Disabled ------------------------------------------------------------------------------------------------------

func TestDisabledDiscoverCarriesEmptyMatchesAndNullContractCoverage(t *testing.T) {
	r, _ := dscWorld(t)
	c := r.dscNewCore(func(o *core.Options) { o.Host = nil })
	receipt := r.dscOn(c, map[string]any{"vaults": listOf("work", "home"), "states": listOf("trashed"), "type_filter": "login"})
	wantTriple(t, receipt, core.Disabled)
	dscWantNoMatches(t, receipt)
	coverage := dscCoverage(t, receipt)
	dscSame(t, "coverage keys", dscKeys(coverage), dscSorted(dscCoverageKeys...))
	dscSame(t, "vaults", coverage["vaults"], []string{"work", "home"})
	dscSame(t, "states", coverage["states"], []string{"trashed"})
	if coverage["type_filter"] != "login" || coverage["visibility_contract"] != nil || coverage["complete"] != false || coverage["limit_reached"] != false {
		t.Fatalf("coverage %v", coverage)
	}
	if coverage["started_at"] != receipt["observed_at"] || coverage["ended_at"] != receipt["observed_at"] {
		t.Fatalf("coverage times %v", receipt)
	}
	if r.dscCalled() != 0 {
		t.Fatalf("processes: %v", r.verbs())
	}
}

func TestDisabledWhenTheOperationIsMissingFromTheContract(t *testing.T) {
	r, _ := dscWorld(t)
	c := r.dscNewCore(dscContracts(func(k *contract.Contract) { k.Operations = map[string]bool{"read.login": true} }))
	wantTriple(t, r.dscOn(c, nil), core.Disabled)
	if r.dscCalled() != 0 {
		t.Fatalf("processes: %v", r.verbs())
	}
}

func TestDisabledWithTwoEligibleContractsOrNoPort(t *testing.T) {
	r, _ := dscWorld(t)
	two := r.dscNewCore(func(o *core.Options) {
		other := dscFullContract()
		other.ID = "other-v0"
		o.Contracts = []*contract.Contract{dscFullContract(), other}
	})
	wantTriple(t, r.dscOn(two, nil), core.Disabled)
	noPort := r.dscNewCore(func(o *core.Options) { o.Port = nil })
	wantTriple(t, r.dscOn(noPort, nil), core.Disabled)
	if r.dscCalled() != 0 {
		t.Fatalf("processes: %v", r.verbs())
	}
}

// ---- Scope ---------------------------------------------------------------------------------------------------------

// dscScopeDenied is assertScopeDenied: the refusal has neither matches nor coverage, echoes no unconfigured name and runs nothing.
func dscScopeDenied(t *testing.T, r *rig, over map[string]any) core.Receipt {
	t.Helper()
	receipt := r.dscDiscover(over)
	wantTriple(t, receipt, core.ScopeDenied)
	if _, has := receipt["matches"]; has {
		t.Fatalf("matches in %v", receipt)
	}
	if _, has := receipt["coverage"]; has {
		t.Fatalf("coverage in %v", receipt)
	}
	text := dscJSON(receipt)
	if names, ok := over["vaults"].([]any); ok {
		for _, n := range names {
			if s := n.(string); s != "" && s != "work" && s != "home" && strings.Contains(text, s) {
				t.Fatalf("%q echoed in %s", s, text)
			}
		}
	}
	if r.dscCalled() != 0 {
		t.Fatalf("processes: %v", r.verbs())
	}
	return receipt
}

func TestB1UnconfiguredVaultIsDeniedAndNotEchoed(t *testing.T) {
	r, _ := dscWorld(t)
	receipt := dscScopeDenied(t, r, map[string]any{"vaults": listOf("ghost-vault-sentinel")})
	if strings.Contains(dscJSON(receipt), "ghost") {
		t.Fatalf("%v", receipt)
	}
	dscScopeDenied(t, r, map[string]any{"vaults": listOf("work", "ghost-vault-sentinel")}) // one bad vault refuses the whole request
	for _, name := range []string{"WORK", "work ", "", "../work", "V-1", "S-1"} {          // V-1 and S-1: an upstream id is not a vault key
		dscScopeDenied(t, r, map[string]any{"vaults": listOf(name)})
	}
}

func TestB1SearchOffDeniesEvenAValidRequest(t *testing.T) {
	r, _ := dscWorld(t)
	r.writeConfig(twoVaults(false, true, []string{"login.password"}, nil, map[string]any{"search": false}))
	dscScopeDenied(t, r, nil)
	dscScopeDenied(t, r, map[string]any{"vaults": listOf("home", "work")})
	wantTriple(t, r.dscDiscover(map[string]any{"vaults": listOf("home")}), core.Found)
}

func TestB1TitlesOffDeniesTitleProjectionAndTitleQueryForTheWholeRequest(t *testing.T) {
	r, _ := dscWorld(t)
	dscScopeDenied(t, r, map[string]any{"projection": "id_type_title"})
	dscScopeDenied(t, r, map[string]any{"mode": "title_exact", "query": "Alpha"})
	dscScopeDenied(t, r, map[string]any{"vaults": listOf("home", "work"), "projection": "id_type_title"})
	dscScopeDenied(t, r, map[string]any{"vaults": listOf("home", "work"), "mode": "title_exact", "query": "Alpha"})
	wantTriple(t, r.dscDiscover(map[string]any{"vaults": listOf("work"), "mode": "item_id_exact", "query": "I-1"}), core.Found) // ids need no titles
	wantTriple(t, r.dscDiscover(map[string]any{"vaults": listOf("home"), "projection": "id_type_title"}), core.Found)
}

func TestB1ScopeIsReadFromTheCurrentFileNotCached(t *testing.T) {
	r, _ := dscWorld(t)
	wantTriple(t, r.dscDiscover(nil), core.Found)
	r.writeConfig(twoVaults(false, true, []string{"login.password"}, nil, map[string]any{"search": false}))
	wantTriple(t, r.dscDiscover(nil), core.ScopeDenied)
	r.writeConfig(twoVaults(false, true, []string{"login.password"}, nil))
	wantTriple(t, r.dscDiscover(nil), core.Found)
}

func TestB1ReadPermissionIsNotSearchPermission(t *testing.T) {
	r, _ := dscWorld(t)
	r.writeConfig(twoVaults(false, true, []string{"login.password"}, nil, map[string]any{"search": false}))
	wantTriple(t, r.dscDiscover(nil), core.ScopeDenied)
}

func TestB1ScopePrecedesEligibility(t *testing.T) {
	r, _ := dscWorld(t)
	c := r.dscNewCore(func(o *core.Options) { o.Host = nil })
	wantTriple(t, r.dscOn(c, map[string]any{"vaults": listOf("ghost")}), core.ScopeDenied)
}

func TestB1InvalidConfigPrecedesScope(t *testing.T) {
	r, _ := dscWorld(t)
	writeConfigRaw(t, r.cfgPath, []byte("{"))
	receipt := r.dscDiscover(map[string]any{"vaults": listOf("ghost")})
	wantTriple(t, receipt, core.Disabled)
	if _, has := receipt["matches"]; has {
		t.Fatalf("matches in %v", receipt)
	}
}

// ---- Shape ---------------------------------------------------------------------------------------------------------

// dscInvalid is assertInvalid: refused before any snapshot or dispatch, with neither matches nor coverage.
func dscInvalid(t *testing.T, r *rig, over map[string]any) {
	t.Helper()
	receipt := r.dscDiscover(over)
	wantTriple(t, receipt, core.InvalidRequest)
	if _, has := receipt["matches"]; has {
		t.Fatalf("matches in %v", receipt)
	}
	if _, has := receipt["coverage"]; has {
		t.Fatalf("coverage in %v", receipt)
	}
	if r.dscCalled() != 0 {
		t.Fatalf("processes for %v: %v", over, r.verbs())
	}
}

func TestB2UnknownAndUpstreamArguments(t *testing.T) {
	r, _ := dscWorld(t)
	for _, extra := range []map[string]any{{"share_id": "S-1"}, {"vault_id": "V-1"}, {"unknown": 1}, {"item_id": "I-1"}, {"field": "login.password"},
		{"vault": "work"}, {"include_secrets": true}, {"MODE": "enumerate"}} {
		dscInvalid(t, r, extra)
	}
}

func TestB2WrongJsonTypesAndNullForEveryField(t *testing.T) {
	r, _ := dscWorld(t)
	obj := map[string]any{}
	wrong := map[string][]any{
		"mode":   {1, nil, true, []any{"enumerate"}, obj},
		"vaults": {"work", nil, 1, true, obj, []any{[]any{"work"}}, []any{nil}, []any{1}, []any{true}},
		"states": {"active", nil, 1, true, []any{1}, []any{nil}, []any{true}}, "type_filter": {1, nil, true, []any{"note"}},
		"projection": {1, nil, true, []any{"id_type"}},
		"limit":      {"5", nil, true, false, 1.5, 5.0, []any{5}, nan()},
		"reason":     {1, nil, true, []any{"r"}},
	}
	for key, values := range wrong {
		for _, value := range values {
			dscInvalid(t, r, map[string]any{key: value})
		}
	}
	for _, value := range []any{1, nil, true, []any{"x"}, []byte("x")} {
		dscInvalid(t, r, map[string]any{"mode": "item_id_exact", "query": value})
	}
}

func nan() float64 {
	zero := 0.0
	return zero / zero
}

func TestB2LimitBounds(t *testing.T) {
	r, _ := dscWorld(t)
	for _, limit := range []any{0, -1, 101, 1000, strictjson.Number("9223372036854775808")} {
		dscInvalid(t, r, map[string]any{"limit": limit})
	}
	for _, limit := range []int{1, 100} {
		wantTriple(t, r.dscDiscover(map[string]any{"limit": limit, "mode": "item_id_exact", "query": "I-1"}), core.Found)
	}
}

func TestB2QueryRulesPerMode(t *testing.T) {
	r, _ := dscWorld(t)
	home := listOf("home")
	dscInvalid(t, r, map[string]any{"mode": "enumerate", "query": "x"})
	dscInvalid(t, r, map[string]any{"mode": "enumerate", "query": ""})
	dscInvalid(t, r, map[string]any{"mode": "item_id_exact"})
	dscInvalid(t, r, map[string]any{"mode": "title_exact", "vaults": home})
	dscInvalid(t, r, map[string]any{"mode": "item_id_exact", "query": ""})
	dscInvalid(t, r, map[string]any{"mode": "title_exact", "vaults": home, "query": ""})
	dscInvalid(t, r, map[string]any{"mode": "item_id_exact", "query": strings.Repeat("x", 513)})
	dscInvalid(t, r, map[string]any{"mode": "title_exact", "vaults": home, "query": strings.Repeat("x", 257)})
	dscInvalid(t, r, map[string]any{"mode": "title_exact", "vaults": home, "query": strings.Repeat("\u00e9", 129)}) // 258 bytes
	wantTriple(t, r.dscDiscover(map[string]any{"mode": "item_id_exact", "query": strings.Repeat("x", 512)}), core.NotFound)
	wantTriple(t, r.dscDiscover(map[string]any{"mode": "title_exact", "vaults": home, "query": strings.Repeat("\u00e9", 128)}), core.NotFound)
	wantTriple(t, r.dscDiscover(map[string]any{"mode": "title_exact", "vaults": home, "query": strings.Repeat("x", 256)}), core.NotFound)
}

func TestB2ItemIdExactNeedsExactlyOneVault(t *testing.T) {
	r, _ := dscWorld(t)
	dscInvalid(t, r, map[string]any{"mode": "item_id_exact", "query": "I-1", "vaults": listOf("work", "home")})
	dscInvalid(t, r, map[string]any{"mode": "item_id_exact", "query": "I-1", "vaults": []any{}})
}

func TestB2VaultListRules(t *testing.T) {
	r, _ := dscWorld(t)
	dscInvalid(t, r, map[string]any{"vaults": []any{}})
	dscInvalid(t, r, map[string]any{"vaults": listOf("work", "work")})
	nine := []any{}
	for i := 0; i < 9; i++ {
		nine = append(nine, "v"+string(rune('0'+i)))
	}
	dscInvalid(t, r, map[string]any{"vaults": nine})
	eight := listOf("work", "ghost0", "ghost1", "ghost2", "ghost3", "ghost4", "ghost5", "ghost6")
	wantTriple(t, r.dscDiscover(map[string]any{"vaults": eight}), core.ScopeDenied) // 8 allowed by shape
	dscInvalid(t, r, map[string]any{"vaults": "work"})
}

func TestB2EnumValues(t *testing.T) {
	r, _ := dscWorld(t)
	for _, over := range []map[string]any{
		{"mode": "substring"}, {"mode": ""}, {"mode": "ENUMERATE"}, {"mode": "exists"}, {"projection": "all"}, {"projection": ""},
		{"projection": "id"}, {"states": []any{}}, {"states": listOf("active", "active")}, {"states": listOf("deleted")},
		{"states": listOf("Active")}, {"type_filter": "passkey"}, {"type_filter": ""}, {"type_filter": "Login"},
	} {
		dscInvalid(t, r, over)
	}
}

func TestB2MissingRequiredKeys(t *testing.T) {
	r, _ := dscWorld(t)
	for _, key := range []string{"mode", "vaults", "projection", "limit"} {
		dscInvalid(t, r, map[string]any{key: dscDel})
	}
}

// The Python test passes seven kinds of non-dict arguments; Go's Call takes a map, so only the nil map (JSON null) and an empty one
// can arrive: the other six are ruled out by the type.
func TestB2ArgumentsThatAreNotADict(t *testing.T) {
	r, _ := dscWorld(t)
	for _, args := range []map[string]any{nil, {}} {
		wantTriple(t, r.sweep("discover", args, r.core.Call("discover", args)), core.InvalidRequest)
	}
	if r.dscCalled() != 0 {
		t.Fatalf("processes: %v", r.verbs())
	}
}

func TestB2OversizeRequest(t *testing.T) {
	r, _ := dscWorld(t)
	dscInvalid(t, r, map[string]any{"vaults": []any{strings.Repeat("x", 3000), strings.Repeat("x", 3000), strings.Repeat("x", 3000),
		strings.Repeat("x", 3000), strings.Repeat("x", 3000), strings.Repeat("x", 3000), strings.Repeat("x", 3000), strings.Repeat("x", 3000)}})
	args := map[string]any{"mode": "enumerate", "vaults": []any{"work"}, "projection": "id_type", "limit": 5}
	size := len(dscJSON(args))
	call := func(requestBytes int) core.Receipt {
		c := r.dscNewCore(dscLimits(func(l *contract.Limits) { l.RequestBytes = requestBytes }))
		return r.sweep("discover", args, c.Call("discover", args))
	}
	wantTriple(t, call(120), core.Found)
	wantTriple(t, call(size), core.Found)
	wantTriple(t, call(size-1), core.InvalidRequest)
}

func TestB2InvalidUnicodeAndControlCharacters(t *testing.T) {
	r, _ := dscWorld(t)
	dscInvalid(t, r, map[string]any{"mode": "item_id_exact", "query": "bad" + dscLoneSurrogate})
	dscInvalid(t, r, map[string]any{"vaults": listOf("work" + dscLoneSurrogate)})
	dscInvalid(t, r, map[string]any{"reason": "bad" + dscLoneSurrogate})
	for _, ch := range append(append([]string{}, dscEscapedControls...), dscMoreControls...) {
		dscInvalid(t, r, map[string]any{"mode": "item_id_exact", "query": "I-" + ch + "1"})
	}
	wantTriple(t, r.dscDiscover(map[string]any{"mode": "title_exact", "vaults": listOf("home"), "query": "has\nnewline"}), core.NotFound) // titles may differ
}

func TestB2ShapePrecedesReasonSnapshotAndScope(t *testing.T) {
	r, _ := dscWorld(t)
	writeConfigRaw(t, r.cfgPath, []byte("{"))
	wantTriple(t, r.dscDiscover(map[string]any{"vaults": listOf("ghost"), "limit": 0, "reason": ""}), core.InvalidRequest)
}

// Python also passes a dict with a non-string key (1, None), which a Go map cannot hold; the hostile list element it passes
// becomes a value of a type JSON has no word for.
func TestB2NonStringKeysAndHostileValuesNeverReachDispatch(t *testing.T) {
	r, _ := dscWorld(t)
	for _, over := range []map[string]any{{"vaults": []any{struct{}{}}}, {"vaults": []any{func() {}}}, {"limit": struct{}{}}} {
		dscInvalid(t, r, over)
	}
}

// ---- Reasons -------------------------------------------------------------------------------------------------------

func TestB4InvalidReasonsAreRefusedWithZeroInvocations(t *testing.T) {
	r, _ := dscWorld(t)
	reasons := []string{}
	for _, ch := range dscEscapedControls {
		reasons = append(reasons, "r"+ch+"r")
	}
	reasons = append(reasons, "", strings.Repeat("x", 257), strings.Repeat("\u00e9", 129), "line\nbreak", "tab\t", "nul\x00", "bell\x07", "c1\u0085",
		"\x7f", "zero\u200bwidth", "ls\u2028", "ps\u2029", "\x7f")
	for _, reason := range reasons {
		receipt := r.dscDiscover(map[string]any{"reason": reason})
		wantTriple(t, receipt, core.InvalidReason)
		if _, has := receipt["matches"]; has {
			t.Fatalf("matches in %v", receipt)
		}
	}
	if r.dscCalled() != 0 {
		t.Fatalf("processes: %v", r.verbs())
	}
}

func TestB4ValidReasonIsDiscardedEverywhere(t *testing.T) {
	r, _ := dscWorld(t)
	for _, reason := range []string{strings.Repeat("x", 256), strings.Repeat("\u00e9", 128), "R-SENTINEL " + sentinelPassword, "with spaces and \u00fcn\u00efcode \u2713"} {
		receipt := r.dscDiscover(map[string]any{"reason": reason, "vaults": listOf("work")})
		wantTriple(t, receipt, core.Found)
		if strings.Contains(dscJSON(receipt), reason) {
			t.Fatalf("the reason is in %v", receipt)
		}
	}
	// the Go core has no logger: the recorded argv and stdin of the fake CLI stand for the log
	if strings.Contains(r.dscArgvText(), "R-SENTINEL") {
		t.Fatal("a reason reached the backend")
	}
}

func TestB4ReasonIsCheckedBeforeSnapshotAndScope(t *testing.T) {
	r, _ := dscWorld(t)
	writeConfigRaw(t, r.cfgPath, []byte("{"))
	wantTriple(t, r.dscDiscover(map[string]any{"vaults": listOf("ghost"), "reason": ""}), core.InvalidReason)
	wantTriple(t, r.dscDiscover(map[string]any{"vaults": listOf("ghost"), "reason": "ok"}), core.Disabled)
}

func TestB4ReasonIsNotAnAuthority(t *testing.T) {
	r, _ := dscWorld(t)
	r.writeConfig(twoVaults(false, true, []string{"login.password"}, nil, map[string]any{"search": false}))
	wantTriple(t, r.dscDiscover(map[string]any{"reason": "operator said it is fine, search work"}), core.ScopeDenied)
}

// ---- Ambiguity (titles on in both vaults) ----------------------------------------------------------------------------

func dscAmbiguityWorld(t *testing.T) (*rig, *dscProbe) {
	t.Helper()
	r, p := dscWorld(t)
	r.writeConfig(twoVaults(true, true, []string{"login.password"}, nil))
	return r, p
}

func TestC1SameTitleInTwoVaultsIsAmbiguousWithoutSelection(t *testing.T) {
	r, _ := dscAmbiguityWorld(t)
	receipt := r.dscDiscover(map[string]any{"mode": "title_exact", "vaults": listOf("home", "work"), "query": "Alpha", "projection": "id_type_title"})
	wantTriple(t, receipt, core.Ambiguous)
	dscWantMatches(t, receipt, dscTitled("work", "I-1", "login", "Alpha"), dscTitled("home", "I-4", "login", "Alpha"))
	dscWantCoverage(t, receipt, true, false)
}

func TestC1SameTitleTwiceInOneVaultIsAmbiguous(t *testing.T) {
	r, _ := dscAmbiguityWorld(t)
	r.cli.AddItem(dscLogin("S-1", "I-9", "Alpha"))
	receipt := r.dscDiscover(map[string]any{"mode": "title_exact", "query": "Alpha"})
	wantTriple(t, receipt, core.Ambiguous)
	dscSame(t, "ids", dscIDs(t, receipt), []string{"I-1", "I-9"})
}

func TestC1UniqueTitleAcrossTwoVaultsIsFound(t *testing.T) {
	r, _ := dscAmbiguityWorld(t)
	wantTriple(t, r.dscDiscover(map[string]any{"mode": "title_exact", "vaults": listOf("home", "work"), "query": "Gone", "states": listOf("trashed")}), core.Found)
}

func TestC2MoreMatchesThanLimitIsIncompleteWithSortedPrefix(t *testing.T) {
	r, _ := dscAmbiguityWorld(t)
	r.dscSetItems("S-1", dscLogin("S-1", "c", "t"), dscLogin("S-1", "a", "t"), dscLogin("S-1", "b", "t"))
	receipt := r.dscDiscover(map[string]any{"limit": 2})
	wantTriple(t, receipt, core.ResourceIncomplete)
	dscSame(t, "ids", dscIDs(t, receipt), []string{"a", "b"})
	dscWantCoverage(t, receipt, false, true)
}

func TestC2ExactlyLimitMatchesIsComplete(t *testing.T) {
	r, _ := dscAmbiguityWorld(t)
	r.dscSetItems("S-1", dscLogin("S-1", "c", "t"), dscLogin("S-1", "a", "t"))
	receipt := r.dscDiscover(map[string]any{"limit": 2})
	wantTriple(t, receipt, core.Found)
	dscWantComplete(t, receipt, true)
	if dscCoverage(t, receipt)["limit_reached"] != false {
		t.Fatalf("%v", receipt)
	}
}

func TestC2ExactModesAlsoReportLimitNotAmbiguity(t *testing.T) {
	r, _ := dscAmbiguityWorld(t)
	r.dscSetItems("S-1", dscLogin("S-1", "c", "T"), dscLogin("S-1", "a", "T"), dscLogin("S-1", "b", "T"))
	receipt := r.dscDiscover(map[string]any{"mode": "title_exact", "query": "T", "limit": 2})
	wantTriple(t, receipt, core.ResourceIncomplete)
	dscSame(t, "ids", dscIDs(t, receipt), []string{"a", "b"})
	wantTriple(t, r.dscDiscover(map[string]any{"mode": "title_exact", "query": "T", "limit": 3}), core.Ambiguous)
}

func TestC2PrefixIsTakenAfterGlobalSortAcrossVaults(t *testing.T) {
	r, _ := dscAmbiguityWorld(t)
	receipt := r.dscDiscover(map[string]any{"vaults": listOf("home", "work"), "limit": 3})
	wantTriple(t, receipt, core.ResourceIncomplete)
	dscSame(t, "pairs", dscPairs(t, receipt), [][2]string{{"work", "I-1"}, {"work", "I-2"}, {"home", "I-4"}})
}

func TestC3UncoveredRequestedStateIsCoverageUnknownNeverNotFound(t *testing.T) {
	r, _ := dscAmbiguityWorld(t)
	c := r.dscNewCore(dscContracts(dscCovered("active")))
	for _, states := range [][]any{listOf("trashed"), listOf("active", "trashed")} {
		receipt := r.dscOn(c, map[string]any{"states": states, "mode": "item_id_exact", "query": "no-such-item"})
		wantTriple(t, receipt, core.CoverageUnknown)
		dscWantNoMatches(t, receipt)
		dscWantCoverage(t, receipt, false, false)
	}
	receipt := r.dscOn(c, map[string]any{"states": listOf("active", "trashed")})
	wantTriple(t, receipt, core.CoverageUnknown)
	dscSame(t, "retained, never a conclusion", dscIDs(t, receipt), []string{"I-1", "I-2", "I-3"})
	wantTriple(t, r.dscOn(c, map[string]any{"states": listOf("active")}), core.Found) // a covered state still works
}

func TestC3CoverageUnknownNeverEstablishesAUniqueResult(t *testing.T) {
	r, _ := dscAmbiguityWorld(t)
	c := r.dscNewCore(dscContracts(dscCovered("active")))
	// A validated positive exact id in one vault is observed existence: found, coverage.complete false (class PositiveExactId).
	receipt := r.dscOn(c, map[string]any{"mode": "item_id_exact", "query": "I-1", "states": listOf("active", "trashed")})
	wantTriple(t, receipt, core.Found)
	dscSame(t, "ids", dscIDs(t, receipt), []string{"I-1"})
	dscWantComplete(t, receipt, false)
	// Two observed distinct title matches are ambiguity whatever is unknown, with coverage.complete false.
	receipt = r.dscOn(c, map[string]any{"mode": "title_exact", "query": "Alpha", "states": listOf("active", "trashed"), "vaults": listOf("home", "work")})
	wantTriple(t, receipt, core.Ambiguous)
	if len(dscMatchList(t, receipt)) != 2 {
		t.Fatalf("%v", receipt)
	}
	dscWantComplete(t, receipt, false)
}

func TestC3UnprovedRestrictionsAreCoverageUnknown(t *testing.T) {
	r, _ := dscAmbiguityWorld(t)
	c := r.dscNewCore(dscContracts(dscUnproved))
	wantTriple(t, r.dscOn(c, nil), core.CoverageUnknown)
	wantTriple(t, r.dscOn(c, map[string]any{"mode": "item_id_exact", "query": "absent"}), core.CoverageUnknown)
}

func TestC3ListingCompleteFalseIsCoverageUnknown(t *testing.T) {
	r, _ := dscAmbiguityWorld(t)
	partial := dscPartial(record("I-1", 1, "active", "login", "t"))
	c := r.dscOnPort(newScripted(partial, partial))
	receipt := r.dscOn(c, nil)
	wantTriple(t, receipt, core.CoverageUnknown)
	dscSame(t, "ids", dscIDs(t, receipt), []string{"I-1"})
	receipt = r.dscOn(c, map[string]any{"mode": "item_id_exact", "query": "missing"})
	wantTriple(t, receipt, core.CoverageUnknown)
	dscWantNoMatches(t, receipt)
}

func TestC3OneIncompleteVaultMakesTheWholeAnswerIncomplete(t *testing.T) {
	r, _ := dscAmbiguityWorld(t)
	port := newScripted(dscGood(), dscPartial(record("I-4", 2, "active", "login", "t")))
	receipt := r.dscOn(r.dscOnPort(port), map[string]any{"vaults": listOf("work", "home")})
	wantTriple(t, receipt, core.CoverageUnknown)
	shares := []string{}
	for _, q := range port.Requests {
		shares = append(shares, q.ShareID)
	}
	dscSame(t, "calls", shares, []string{"S-1", "S-2"}) // listing continues past a coverage gap
	dscSame(t, "ids", dscIDs(t, receipt), []string{"I-1", "I-4"})
}

// ---- PositiveExactId -----------------------------------------------------------------------------------------------
//
// A validated positive exact item id in ONE configured vault is observed existence: found, whatever the coverage knowledge, with
// coverage.complete false and the match preserved. (The contract is used with restrictions_proved false, as the shipped one is.)

func dscUnknownCore(r *rig, covered ...string) *core.Core {
	if covered == nil {
		covered = []string{"active", "trashed"}
	}
	return r.dscNewCore(dscContracts(dscUnproved, dscCovered(covered...)))
}

func dscExact(r *rig, c *core.Core, query string, over map[string]any) core.Receipt {
	r.t.Helper()
	args := map[string]any{"mode": "item_id_exact", "query": query}
	for k, v := range over {
		args[k] = v
	}
	return r.dscOn(c, args)
}

func TestAValidatedPositiveExactIdIsFoundWithIncompleteCoverageAndTheMatchPreserved(t *testing.T) {
	r, _ := dscWorld(t)
	for _, c := range []*core.Core{dscUnknownCore(r), dscUnknownCore(r, []string{}...), dscUnknownCore(r, "active")} {
		receipt := dscExact(r, c, "I-1", nil)
		wantTriple(t, receipt, core.Found) // ("found", "none", "none"): code and next_action stay coherent
		dscShape(t, receipt, "discover")
		dscSame(t, "keys", dscKeys(receipt), dscSorted("schema", "operation", "outcome", "code", "next_action", "observed_at", "matches", "coverage"))
		dscWantMatches(t, receipt, dscMatch("work", "I-1", "login"))
		coverage := dscCoverage(t, receipt)
		dscSame(t, "coverage keys", dscKeys(coverage), dscSorted(dscCoverageKeys...))
		dscSame(t, "states", coverage["states"], []string{"active"})
		dscWantCoverage(t, receipt, false, false)
	}
}

func TestThePositiveExactIdAlsoWorksForARequestedStateTheContractDoesNotCover(t *testing.T) {
	r, _ := dscWorld(t)
	c := dscUnknownCore(r, "active")
	receipt := dscExact(r, c, "I-3", map[string]any{"states": listOf("active", "trashed")})
	wantTriple(t, receipt, core.Found)
	dscSame(t, "ids", dscIDs(t, receipt), []string{"I-3"})
	dscWantComplete(t, receipt, false)
	wantTriple(t, dscExact(r, c, "I-3", map[string]any{"states": listOf("trashed")}), core.Found)
}

func TestAbsenceStaysCoverageUnknownNeverNotFound(t *testing.T) {
	r, _ := dscWorld(t)
	c := dscUnknownCore(r)
	// I-3 is trashed, I-4 is in another vault, I-1 is not a note
	for _, over := range []struct {
		query string
		extra map[string]any
	}{{"absent", nil}, {"I-3", nil}, {"I-4", nil}, {"I-1", map[string]any{"type_filter": "note"}}} {
		receipt := dscExact(r, c, over.query, over.extra)
		wantTriple(t, receipt, core.CoverageUnknown)
		dscWantNoMatches(t, receipt)
		dscWantComplete(t, receipt, false)
	}
}

func TestTitleAndEnumerationStayCoverageUnknownEvenWithASingleMatch(t *testing.T) {
	r, _ := dscWorld(t)
	c := dscUnknownCore(r)
	wantTriple(t, r.dscOn(c, map[string]any{"mode": "title_exact", "vaults": listOf("home"), "query": "Gone", "states": listOf("trashed")}), core.CoverageUnknown)
	r.cli.AddItem(dscLogin("S-2", "I-9", "Alpha"))
	receipt := r.dscOn(c, map[string]any{"mode": "title_exact", "vaults": listOf("home"), "query": "Alpha"})
	// two observed matches are AMBIGUOUS (never found, never not_found), see ObservedTitleMultiplicity
	wantTriple(t, receipt, core.Ambiguous)
	dscSame(t, "ids", dscIDs(t, receipt), []string{"I-4", "I-9"})
	r.dscSetItems("S-1", dscLogin("S-1", "I-1", "t"))
	receipt = r.dscOn(c, nil)
	wantTriple(t, receipt, core.CoverageUnknown)
	dscSame(t, "ids", dscIDs(t, receipt), []string{"I-1"})
}

func TestConflictingDuplicatesForeignIdentityAndUnknownStateAreRefusedNotFound(t *testing.T) {
	r, p := dscWorld(t)
	c := dscUnknownCore(r)
	cases := []struct {
		name string
		out  contract.ProcessOutcome
		want core.Triple
	}{
		{"conflicting duplicate state", dscItemsOut(dscRow("I-1", "S-1", nil), dscRow("I-1", "S-1", map[string]any{"state": 2})), core.SchemaMismatch},
		{"conflicting duplicate title", dscItemsOut(dscRow("I-1", "S-1", map[string]any{"name": "a"}), dscRow("I-1", "S-1", map[string]any{"name": "b"})), core.SchemaMismatch},
		{"unknown state", dscItemsOut(dscRow("I-1", "S-1", map[string]any{"state": 3})), core.SchemaMismatch},
		{"foreign share row", dscItemsOut(dscRow("I-1", "S-1", nil), dscRow("I-9", "S-OTHER", nil)), core.ScopeFailure},
		// "foreign vault row" has no CLI form: a listing row carries no vault id, the adapter takes it from the request
		{"positive row itself foreign", dscItemsOut(dscRow("I-1", "S-OTHER", nil)), core.ScopeFailure},
	}
	for _, c2 := range cases {
		t.Run(c2.name, func(t *testing.T) {
			p.dscQueue(dscFault(c2.out))
			receipt := dscExact(r, c, "I-1", nil)
			wantTriple(t, receipt, c2.want)
			dscWantNoMatches(t, receipt)
		})
	}
}

func TestAnIdenticalDuplicateIsStillOneIdentityAndFound(t *testing.T) {
	r, p := dscWorld(t)
	same := map[string]any{"name": "same"}
	p.dscQueue(dscFault(dscItemsOut(dscRow("I-1", "S-1", same), dscRow("I-1", "S-1", same))))
	receipt := dscExact(r, dscUnknownCore(r), "I-1", nil)
	wantTriple(t, receipt, core.Found)
	if len(dscMatchList(t, receipt)) != 1 {
		t.Fatalf("%v", receipt)
	}
}

func TestTrueUpstreamFailuresAndBoundsAreNeverFound(t *testing.T) {
	r, p := dscWorld(t)
	c := dscUnknownCore(r)
	for _, f := range []struct {
		name string
		out  contract.ProcessOutcome
		want core.Triple
	}{
		{"oversize", dscOK(make([]byte, 8*1024*1024+1)), core.ResourceIncomplete},
		{"timeout", dscEnded(contract.Timeout, ""), core.ResourceIncomplete},
		{"spawn failure", dscEnded(contract.SpawnFailed, ""), core.UpstreamUnavailable},
		{"non-zero exit", dscExit(1, ""), core.UpstreamUnavailable},
		{"malformed", dscOK([]byte("nope")), core.SchemaMismatch},
	} {
		t.Run(f.name, func(t *testing.T) {
			p.dscQueue(dscFault(f.out))
			receipt := dscExact(r, c, "I-1", nil)
			wantTriple(t, receipt, f.want)
			dscWantNoMatches(t, receipt)
		})
	}
	small := r.dscNewCore(func(o *core.Options) {
		dscLimits(func(l *contract.Limits) { l.ScannedRecords = 2 })(o)
		dscContracts(dscUnproved)(o)
	})
	receipt := dscExact(r, small, "I-1", nil) // three records in the vault: beyond the scanned ceiling, nothing is retained
	wantTriple(t, receipt, core.ResourceIncomplete)
	dscWantNoMatches(t, receipt)
}

func TestAPartialListingStillProvesExistenceOfAListedIdButNotAbsence(t *testing.T) {
	r, _ := dscWorld(t)
	partial := dscPartial(record("I-1", 1, "active", "login", "t"))
	c := r.dscOnPort(newScripted(partial), dscContracts(dscUnproved))
	receipt := dscExact(r, c, "I-1", nil)
	wantTriple(t, receipt, core.Found)
	dscWantComplete(t, receipt, false)
	wantTriple(t, dscExact(r, c, "missing", nil), core.CoverageUnknown)
}

func TestADiscoveredMatchIsNotNecessarilyReadableBecauseReadsHaveTheirOwnPermission(t *testing.T) {
	// CONTROL for the tool description: the default config gives `home` search and titles but an EMPTY read list.
	r, _ := dscWorld(t)
	c := dscUnknownCore(r)
	found := dscExact(r, c, "I-5", map[string]any{"vaults": listOf("home")})
	wantTriple(t, found, core.Found)
	dscSame(t, "ids", dscIDs(t, found), []string{"I-5"})
	r.core = c
	wantTriple(t, r.callUntitled("read.login", map[string]any{"vault": "home", "item_id": "I-5", "field": "login.password"}), core.ScopeDenied)
	wantTriple(t, r.callUntitled("read.note", map[string]any{"vault": "home", "item_id": "I-5"}), core.ScopeDenied)
}

func TestAProvedCompleteContractIsUnchanged(t *testing.T) {
	r, _ := dscWorld(t)
	receipt := dscExact(r, r.core, "I-1", nil)
	wantTriple(t, receipt, core.Found)
	dscWantComplete(t, receipt, true) // complete only when the contract proves it
	wantTriple(t, dscExact(r, r.core, "absent", nil), core.NotFound)
}

// ---- ObservedTitleMultiplicity -------------------------------------------------------------------------------------
//
// Under unknown coverage a single exact title match is not uniqueness (coverage_unknown, matches returned); two or more observed
// distinct matches are ambiguity with coverage.complete false. Absence never becomes not_found; nothing else changes.

func dscTitleSearch(r *rig, c *core.Core, query string, over map[string]any) core.Receipt {
	r.t.Helper()
	args := map[string]any{"mode": "title_exact", "projection": "id_type_title", "query": query, "vaults": listOf("home")}
	for k, v := range over {
		args[k] = v
	}
	return r.dscOn(c, args)
}

func TestTwoObservedMatchesInOneVaultAreAmbiguousWithIncompleteCoverageAndTheMatchesListed(t *testing.T) {
	r, _ := dscWorld(t)
	r.cli.AddItem(dscLogin("S-2", "I-9", "Alpha"))
	for _, c := range []*core.Core{dscUnknownCore(r), dscUnknownCore(r, "active"), dscUnknownCore(r, []string{}...)} {
		receipt := dscTitleSearch(r, c, "Alpha", nil)
		wantTriple(t, receipt, core.Ambiguous) // the caller's next step is to narrow
		dscShape(t, receipt, "discover")
		dscWantMatches(t, receipt, dscTitled("home", "I-4", "login", "Alpha"), dscTitled("home", "I-9", "login", "Alpha"))
		dscWantCoverage(t, receipt, false, false)
	}
}

func TestTheSameTitleInTwoVaultsIsAmbiguousAcrossThem(t *testing.T) {
	r, _ := dscWorld(t)
	r.writeConfig(twoVaults(true, true, []string{"login.password"}, nil))
	receipt := dscTitleSearch(r, dscUnknownCore(r), "Alpha", map[string]any{"vaults": listOf("work", "home")})
	wantTriple(t, receipt, core.Ambiguous)
	dscSame(t, "pairs", dscPairs(t, receipt), [][2]string{{"work", "I-1"}, {"home", "I-4"}})
	dscWantComplete(t, receipt, false)
}

func TestAnActiveAndATrashedItemWithTheSameTitleAreAmbiguousOnlyWhenBothStatesAreRequested(t *testing.T) {
	r, _ := dscWorld(t)
	r.cli.AddItem(dscTrashedLogin("S-2", "I-9", "Alpha"))
	c := dscUnknownCore(r)
	wantTriple(t, dscTitleSearch(r, c, "Alpha", map[string]any{"states": listOf("active", "trashed")}), core.Ambiguous)
	single := dscTitleSearch(r, c, "Alpha", nil) // default states: the trashed twin is not requested
	wantTriple(t, single, core.CoverageOneTitle)
	dscSame(t, "ids", dscIDs(t, single), []string{"I-4"})
}

func TestASingleExactTitleMatchIsNeverFoundAndStaysCoverageUnknownWithTheMatchListed(t *testing.T) {
	// the triple differs from COVERAGE only in next_action (`none`, not `inspect_capability`)
	r, _ := dscWorld(t)
	for _, c := range []*core.Core{dscUnknownCore(r), dscUnknownCore(r, "active")} {
		receipt := dscTitleSearch(r, c, "Alpha", nil)
		wantTriple(t, receipt, core.CoverageOneTitle)
		if receipt["outcome"] != "incomplete" || receipt["code"] != "coverage_unknown" {
			t.Fatalf("%v", receipt)
		}
		dscSame(t, "ids", dscIDs(t, receipt), []string{"I-4"})
		dscWantCoverage(t, receipt, false, false)
	}
}

func TestTheSingleTitleMatchActionIsNoneForBothProjectionsAndEveryUnknownCoverageCause(t *testing.T) {
	r, _ := dscWorld(t)
	for _, c := range []*core.Core{dscUnknownCore(r), dscUnknownCore(r, []string{}...), dscUnknownCore(r, "active")} {
		for _, projection := range []string{"id_type", "id_type_title"} {
			receipt := dscTitleSearch(r, c, "Alpha", map[string]any{"projection": projection})
			wantTriple(t, receipt, core.CoverageOneTitle)
			dscSame(t, "ids", dscIDs(t, receipt), []string{"I-4"})
			if _, has := dscMatchList(t, receipt)[0]["title"]; has != (projection == "id_type_title") {
				t.Fatalf("projection %s: %v", projection, receipt)
			}
			dscShape(t, receipt, "discover")
		}
	}
}

func TestOnlyTheSingleTitleMatchChangesEveryOtherPartialAnswerKeepsInspectCapability(t *testing.T) {
	r, _ := dscWorld(t)
	c := dscUnknownCore(r)
	for label, receipt := range map[string]core.Receipt{
		"absent title":    dscTitleSearch(r, c, "No-Such-Title", nil),
		"absent exact id": r.dscOn(c, map[string]any{"mode": "item_id_exact", "vaults": listOf("home"), "query": "no-such-id"}),
		"enumeration":     r.dscOn(c, map[string]any{"vaults": listOf("home")}),
	} {
		wantTriple(t, receipt, core.CoverageUnknown)
		dscWantComplete(t, receipt, false)
		_ = label
	}
	r.cli.AddItem(dscLogin("S-2", "I-9", "Alpha"))
	wantTriple(t, dscTitleSearch(r, c, "Alpha", nil), core.Ambiguous) // two observed matches: unchanged
	five := []fakecli.Doc{}
	for n := 0; n < 5; n++ {
		five = append(five, dscLogin("S-2", "I-"+string(rune('0'+n)), "Alpha"))
	}
	r.dscSetItems("S-2", five...)
	wantTriple(t, dscTitleSearch(r, c, "Alpha", map[string]any{"limit": 3}), core.ResourceIncomplete) // above the limit: unchanged
	r.dscSetItems("S-2", dscLogin("S-2", "I-4", "Alpha"))
	wantTriple(t, r.dscOn(c, map[string]any{"mode": "item_id_exact", "vaults": listOf("home"), "query": "I-4"}), core.Found) // a positive exact id: unchanged
}

func TestAbsenceStaysCoverageUnknownAndEnumerationIsUnchanged(t *testing.T) {
	r, _ := dscWorld(t)
	c := dscUnknownCore(r)
	absent := dscTitleSearch(r, c, "No-Such-Title", nil)
	wantTriple(t, absent, core.CoverageUnknown)
	dscWantNoMatches(t, absent)
	r.cli.AddItem(dscLogin("S-2", "I-9", "Alpha"))
	enumerated := r.dscOn(c, map[string]any{"vaults": listOf("home")})
	wantTriple(t, enumerated, core.CoverageUnknown) // several observed rows in an enumeration are not an ambiguity claim
	if len(dscMatchList(t, enumerated)) < 2 {
		t.Fatalf("%v", enumerated)
	}
}

func TestAnIdenticalDuplicateRowIsOneIdentityNotAnAmbiguity(t *testing.T) {
	r, p := dscWorld(t)
	alpha := map[string]any{"name": "Alpha"}
	p.dscQueue(dscFault(dscItemsOut(dscRow("I-4", "S-2", alpha), dscRow("I-4", "S-2", alpha))))
	receipt := dscTitleSearch(r, dscUnknownCore(r), "Alpha", nil)
	wantTriple(t, receipt, core.CoverageOneTitle) // one identity: the single-title answer
	dscSame(t, "ids", dscIDs(t, receipt), []string{"I-4"})
}

func TestConflictingDuplicatesForeignRowsFailuresAndBoundsAreUnchanged(t *testing.T) {
	r, p := dscWorld(t)
	c := dscUnknownCore(r)
	named := func(name string) map[string]any { return map[string]any{"name": name} }
	for _, tc := range []struct {
		out  contract.ProcessOutcome
		want core.Triple
	}{
		{dscItemsOut(dscRow("I-4", "S-2", named("Alpha")), dscRow("I-4", "S-2", named("Beta"))), core.SchemaMismatch},
		{dscItemsOut(dscRow("I-4", "S-2", named("Alpha")), dscRow("I-5", "S-OTHER", named("Alpha"))), core.ScopeFailure},
		{dscItemsOut(dscRow("I-4", "S-2", map[string]any{"name": "Alpha", "state": 3}), dscRow("I-5", "S-2", named("Alpha"))), core.SchemaMismatch},
		{dscExit(1, ""), core.UpstreamUnavailable}, {dscEnded(contract.Timeout, ""), core.ResourceIncomplete}, {dscOK([]byte("nope")), core.SchemaMismatch},
	} {
		p.dscQueue(dscFault(tc.out))
		receipt := dscTitleSearch(r, c, "Alpha", nil)
		wantTriple(t, receipt, tc.want)
		dscWantNoMatches(t, receipt)
	}
	five := []fakecli.Doc{}
	for n := 0; n < 5; n++ {
		five = append(five, dscLogin("S-2", "I-"+string(rune('0'+n)), "Alpha"))
	}
	r.dscSetItems("S-2", five...)
	over := dscTitleSearch(r, c, "Alpha", map[string]any{"limit": 3})
	wantTriple(t, over, core.ResourceIncomplete) // more matches than the limit stays a resource answer, never ambiguity
	if len(dscMatchList(t, over)) != 3 {
		t.Fatalf("%v", over)
	}
	dscWantCoverage(t, over, false, true)
}

func TestAProvedCompleteContractIsUnchangedObservedTitleMultiplicity(t *testing.T) {
	r, _ := dscWorld(t)
	r.cli.AddItem(dscLogin("S-2", "I-9", "Alpha"))
	receipt := dscTitleSearch(r, r.core, "Alpha", nil)
	wantTriple(t, receipt, core.Ambiguous)
	dscWantComplete(t, receipt, true)
	wantTriple(t, dscTitleSearch(r, r.core, "No-Such-Title", nil), core.NotFound)
}
