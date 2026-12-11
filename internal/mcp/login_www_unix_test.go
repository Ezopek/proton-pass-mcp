//go:build linux || darwin

package mcp

import (
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/cdp/cdptest"
)

// Translation of the tests of tests/test_fill_www.py that go through the login tool or the server: the class Handler (the result passes
// the twin facts on, fixed words only) and the class Audit (the audit line names matched_origin only when there is one). The core's own
// tests of the flag (Twin, TwinTier, FlagOff, Config) are internal/core's.

const fillWWW = "https://www.one.example.invalid" // the page; the saved logins of the fixture have fillOrigin, its bare-host twin

// newWWWRig is the page on the www origin, whose submit leads to a new document of that origin.
func newWWWRig(t *testing.T, work map[string]any) *loginRig {
	t.Helper()
	r := newLoginRig(t)
	r.configure(work, map[string]any{})
	r.page.Origin = fillWWW
	r.page.OnSubmit = func(p *cdptest.Page) { p.Navigate(fillWWW) }
	return r
}

func TestMatchedOriginReachesTheResult(t *testing.T) {
	r := newWWWRig(t, map[string]any{"fill": true, "fill_www": true})
	result := r.callLogin(map[string]any{"origin": fillWWW})
	if result["outcome"] != "ok" || result["matched_origin"] != fillOrigin {
		t.Errorf("%v", result)
	}
}

func TestNearOriginReachesTheResult(t *testing.T) {
	r := newWWWRig(t, map[string]any{"fill": true})
	result := r.callLogin(map[string]any{"origin": fillWWW})
	if result["code"] != "no_matching_login" || result["near_origin"] != fillOrigin {
		t.Errorf("%v", result)
	}
}

func TestTheExactOriginAddsNeither(t *testing.T) {
	r := newLoginRig(t)
	r.navigateOnSubmit()
	result := r.callLogin(map[string]any{"origin": fillOrigin})
	if result["outcome"] != "ok" {
		t.Fatalf("%v", result)
	}
	for _, key := range []string{"matched_origin", "near_origin"} {
		if _, has := result[key]; has {
			t.Errorf("%s is in the result", key)
		}
	}
}

func TestTheAuditLineNamesMatchedOriginOnlyWhenThereIsOne(t *testing.T) {
	r := newWWWRig(t, map[string]any{"fill": true, "fill_www": true})
	r.callLogin(map[string]any{"origin": fillWWW})
	r.page.Origin = fillOrigin
	r.navigateOnSubmit()
	r.callLogin(map[string]any{"origin": fillOrigin})
	lines := r.audit()
	if len(lines) != 2 {
		t.Fatalf("%v", lines)
	}
	if lines[0]["vault"] != "work" || lines[0]["item_id"] != "L-1" || lines[0]["matched_origin"] != fillOrigin {
		t.Errorf("%v", lines[0])
	}
	if lines[1]["vault"] != "work" || lines[1]["item_id"] != "L-1" {
		t.Errorf("%v", lines[1])
	}
	if _, has := lines[1]["matched_origin"]; has {
		t.Errorf("an exact origin names no matched_origin: %v", lines[1])
	}
}
