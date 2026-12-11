//go:build linux || darwin

// Translation of tests/test_fill_www.py (the classes after Twin, which origin_test.go has): the `fill_www` flag, a login saved
// for the www / bare-host twin of the page origin, through the real core over the fake CLI. The Python classes Handler and Audit
// need the browser handler and the server of the Python suite; the Go counterparts live in internal/mcp.

package core_test

import (
	"reflect"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/config"
)

var (
	flTwinWork = flm{"fill": true, "fill_otp": true, "fill_www": true}
	flTwinHome = flm{"fill": true, "fill_www": true, "titles": true}
)

func newFlTwin(t *testing.T) *flCase { return newFlCase(t, flTwinWork, flTwinHome) }

func newFlOff(t *testing.T) *flCase {
	return newFlCase(t, flm{"fill": true}, flm{"fill": true, "titles": true})
}

// ---- TwinTier -----------------------------------------------------------------------------------------------------------

func TestTheTwinLoginIsUsedWhenNoLoginHasTheOriginAndTheReceiptNamesTheTwin(t *testing.T) {
	c := newFlTwin(t)
	c.configure(nil, flNone)
	r := c.fill(flm{"origin": flWWW, "vault": rdDel})
	if r["outcome"] != "ok" || r["vault"] != "work" || r["item_id"] != "L-1" || r["matched_origin"] != flOrigin {
		t.Fatalf("receipt %v", r)
	}
}

func TestTheExactOriginGivesNoMatchedOrigin(t *testing.T) {
	c := newFlTwin(t)
	if _, has := c.fill(flm{"origin": flOrigin})["matched_origin"]; has {
		t.Fatal("matched_origin on an exact match")
	}
}

func TestTheOtherDirectionTheBarePageUsesTheWwwLogin(t *testing.T) {
	c := newFlTwin(t)
	c.cli.AddItem(flLogin("S-1", "W-1", flm{"name": "Www", "urls": flURLs("https://www.three.example.invalid")}))
	r := c.fill(flm{"origin": "https://three.example.invalid"})
	if r["outcome"] != "ok" || r["item_id"] != "W-1" || r["matched_origin"] != "https://www.three.example.invalid" {
		t.Fatalf("receipt %v", r)
	}
}

func TestAnExactMatchAnywhereWinsAndTheTiersNeverMix(t *testing.T) {
	c := newFlTwin(t)
	c.cli.AddItem(flLogin("S-2", "E-1", flm{"name": "Exact", "urls": flURLs(flWWW)}))
	r := c.fill(flm{"origin": flWWW, "vault": rdDel})
	if r["outcome"] != "ok" || r["vault"] != "home" || r["item_id"] != "E-1" {
		t.Fatalf("receipt %v", r)
	}
	if _, has := r["matched_origin"]; has {
		t.Fatal("matched_origin on an exact match")
	}
}

func TestSeveralTwinLoginsAreAmbiguousWithMatchedOrigin(t *testing.T) {
	c := newFlTwin(t)
	r := c.fill(flm{"origin": flWWW, "vault": rdDel})
	if r["outcome"] != "ambiguous" || r["matched_origin"] != flOrigin {
		t.Fatalf("receipt %v", r)
	}
	var ids []string
	for _, cand := range r["candidates"].([]map[string]any) {
		ids = append(ids, cand["item_id"].(string))
	}
	if !reflect.DeepEqual(ids, []string{"X-1", "L-1"}) {
		t.Fatalf("candidates %v", ids)
	}
	c.wantNoVerb("get")
}

func TestANamedTwinItemIsChosenWithItsTitle(t *testing.T) {
	c := newFlTwin(t)
	r := c.fill(flm{"origin": flWWW, "vault": "home", "item_id": "X-1", "item_title": "Home one"})
	if r["outcome"] != "ok" || r["item_id"] != "X-1" || r["matched_origin"] != flOrigin {
		t.Fatalf("receipt %v", r)
	}
}

func TestAnItemOfTheOtherTierIsNoMatchingLogin(t *testing.T) {
	c := newFlTwin(t)
	c.cli.AddItem(flLogin("S-2", "E-1", flm{"name": "Exact", "urls": flURLs(flWWW)}))
	r := c.fill(flm{"origin": flWWW, "vault": rdDel, "item_id": "L-1", "item_title": "x"})
	c.wantTriple(r, flNoMatch)
	if _, has := r["near_origin"]; has {
		t.Fatal("near_origin")
	}
	c.wantNoVerb("get")
}

func TestAnItemThatIsNotATwinCandidateIsNoMatchingLogin(t *testing.T) {
	c := newFlTwin(t)
	c.wantCode(c.fill(flm{"origin": flWWW, "vault": rdDel, "item_id": "L-2", "item_title": "Other"}), "no_matching_login")
}

func TestTheItemUrlChangedBetweenTheListingAndGetIsASnapshotChange(t *testing.T) {
	c := newFlTwin(t)
	c.cli.OnCall = func(verb string) {
		if verb == "get" {
			flUpdate(c.login, flm{"urls": flURLs("https://elsewhere.example.invalid")})
		}
	}
	r := c.fill(flm{"origin": flWWW})
	c.wantTriple(r, flChanged)
	c.wantNoCredentials(r)
}

func TestThePageOriginAmongTheUrlsIsNotTheChoiceItWasMadeBy(t *testing.T) {
	c := newFlTwin(t)
	c.cli.OnCall = func(verb string) {
		if verb == "get" {
			flUpdate(c.login, flm{"urls": flURLs(flWWW)}) // the exact origin now, the twin gone: the choice was the twin
		}
	}
	c.wantCode(c.fill(flm{"origin": flWWW}), "snapshot_changed")
}

func TestAnotherSchemeOrPortIsNotATwin(t *testing.T) {
	c := newFlTwin(t)
	for _, origin := range []string{"http://www.one.example.invalid", "https://www.one.example.invalid:8443"} {
		c.wantCode(c.fill(flm{"origin": origin}), "no_matching_login")
	}
}

// ---- FlagOff ------------------------------------------------------------------------------------------------------------

func TestNoTwinLoginIsUsedAndNoMatchingLoginCarriesNearOrigin(t *testing.T) {
	c := newFlOff(t)
	r := c.fill(flm{"origin": flWWW, "vault": rdDel})
	c.wantTriple(r, flNoMatch)
	if r["near_origin"] != flOrigin {
		t.Fatalf("receipt %v", r)
	}
	c.wantNoVerb("get")
}

func TestNearOriginIsAbsentWithoutATwinItem(t *testing.T) {
	c := newFlOff(t)
	r := c.fill(flm{"origin": "https://none.example.invalid", "vault": rdDel})
	c.wantCode(r, "no_matching_login")
	if _, has := r["near_origin"]; has {
		t.Fatal("near_origin")
	}
}

func TestNearOriginOnlyWhenBothTiersAreEmpty(t *testing.T) {
	c := newFlOff(t)
	c.configure(flm{"fill": true, "fill_www": true}, nil) // the twin tier is not empty: the other vault's twin is not announced
	r := c.fill(flm{"origin": flWWW, "vault": rdDel})
	if r["outcome"] != "ok" || r["item_id"] != "L-1" {
		t.Fatalf("receipt %v", r)
	}
	if _, has := r["near_origin"]; has {
		t.Fatal("near_origin")
	}
}

func TestFillWwwWithoutFillGrantsNothingAndStatusShowsItOnlyWhenEffective(t *testing.T) {
	c := newFlOff(t)
	c.configure(flm{"fill_www": true}, flm{"fill": true, "fill_www": true})
	if _, has := c.statusOps("work")["fill.www"]; has {
		t.Fatal("fill.www without fill in work")
	}
	if _, has := c.statusOps("home")["fill.www"]; !has {
		t.Fatal("no fill.www in home")
	}
	c.wantCode(c.fill(flm{"origin": flWWW, "vault": "work"}), "scope_denied")
	c.configure(flm{"fill": true}, flNone)
	if _, has := c.statusOps("work")["fill.www"]; has {
		t.Fatal("fill.www without fill_www")
	}
	c.configure(flm{"fill": true, "fill_www": true}, flNone)
	if _, has := c.statusOps("work")["fill.www"]; !has {
		t.Fatal("no fill.www in work")
	}
}

// ---- Config -------------------------------------------------------------------------------------------------------------

func TestTheFlagMustBeABoolean(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.configure(flm{"fill": true, "fill_www": "yes"}, nil)
	if _, err := config.Load(c.cfgPath); err == nil {
		t.Fatal("a non-boolean fill_www was accepted")
	}
}

// A difference from the Python server, on purpose: `fill_www` is re-read like `fill_otp` and `fill_formless`, so that a revocation during
// the call stops the secret from going to the twin origin.
func TestFillWWWSwitchedOffAfterTheTwinWasSelectedReturnsNothing(t *testing.T) {
	for _, verb := range []string{"list", "get"} {
		c := newFlTwin(t)
		c.configure(nil, flNone)
		c.onVerb(verb, 1, func() { c.configure(flm{"fill": true, "fill_otp": true}, flNone) })
		r := c.fill(flm{"origin": flWWW, "vault": rdDel})
		c.wantCode(r, "scope_denied")
		if _, has := r["credentials"]; has {
			t.Fatalf("%s: credentials were returned", verb)
		}
	}
}
