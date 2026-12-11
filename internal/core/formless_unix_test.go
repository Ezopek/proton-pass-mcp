//go:build linux || darwin

// Translation of tests/test_formless.py, class CoreFlag: the per-vault `fill_formless` flag in the core, through the real core
// over the fake CLI. The other classes of that file (Formless, PageScripts) are the browser's: the page model, the click or
// Enter submit and the page scripts have no counterpart in the core.

package core_test

import (
	"reflect"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/core"
)

var flFormlessFlags = flm{"fill": true, "fill_otp": true, "titles": true, "fill_formless": true}

func TestAPageWithoutAFormIsRefusedBeforeTheItemIsReadWhenTheFlagIsOff(t *testing.T) {
	c := newFlCase(t, nil, nil)
	r := c.fill(flm{"formless": true})
	c.wantTriple(r, flFormNot)
	c.wantNoCredentials(r)
	c.wantVerbs("vaults", "list") // the listing chose the vault; no `items get`, no `items totp`
}

func TestTheSamePageIsFilledWhenTheFlagIsOnAndAPageWithAFormNeverNeedsIt(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.configure(flFormlessFlags, nil)
	c.wantCredentials(c.fill(flm{"formless": true}), flm{"username": flUser, "password": flPW})
	c.configure(flm{"fill": true}, nil)
	if c.fill(nil)["outcome"] != "ok" {
		t.Fatal("not ok")
	}
}

func TestACodeStepWithoutAFormNeedsBothFlagsAndTheCodeRefusalStillComesFirst(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.configure(flm{"fill": true, "fill_formless": true}, nil)
	c.wantTriple(c.fill(flm{"username": false, "password": false, "otp": true, "formless": true}), core.PermissionDenied)
	c.wantNoVerb("get")
}

func TestTheFlagDoesNothingWithoutFill(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.configure(flm{"fill_formless": true}, nil)
	c.wantCode(c.fill(flm{"formless": true}), "scope_denied")
	c.wantNoCalls()
}

func TestTheFlagSwitchedOffAfterTheSelectionReturnsNothing(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.configure(flFormlessFlags, nil)
	c.cli.OnCall = func(verb string) {
		if verb == "get" {
			c.configure(flm{"fill": true, "fill_otp": true, "titles": true}, nil)
		}
	}
	r := c.fill(flm{"formless": true})
	c.wantOutcomeCode(r, "denied", "scope_denied")
	c.wantNoCredentials(r)
}

func TestTheRequestFieldIsABoolean(t *testing.T) {
	c := newFlCase(t, nil, nil)
	c.wantCode(c.fill(flm{"formless": "yes"}), "invalid_request")
	c.wantNoCalls()
}

func TestStatusReportsTheFlagLikeTheOtherScopes(t *testing.T) {
	c := newFlCase(t, nil, nil)
	if _, has := c.statusOps("work")["fill.formless"]; has {
		t.Fatal("fill.formless without the flag")
	}
	c.configure(flFormlessFlags, nil)
	if got := c.statusOps("work")["fill.formless"]; !reflect.DeepEqual(got, flm{"enabled": true, "reason_required": false}) {
		t.Fatalf("fill.formless %v", got)
	}
	c.configure(flm{"fill_formless": true}, nil)
	if len(c.statusOps("work")) != 0 {
		t.Fatalf("operations %v", c.statusOps("work"))
	}
}

func TestANonBooleanFlagMakesTheConfigurationUnusable(t *testing.T) {
	c := newFlCase(t, nil, nil)
	writeConfigFile(t, c.cfgPath, flConfigDoc(flm{"fill": true, "fill_formless": "yes"}, nil))
	c.wantCode(c.fill(nil), "capability_disabled")
}
