//go:build linux || darwin

package mcp

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/cdp/cdptest"
	"github.com/Ezopek/proton-pass-mcp/internal/fill"
)

// Translation of tests/test_formless.py::Formless: `login` on a page without a form, through the whole stack. (The class CoreFlag is the
// core's; the class PageScripts is the script-text tests of internal/fill.) HARNESS: no browser and no JavaScript run here.

// newFormlessRig is the Python Formless.setUp: the formless flag on, a page whose fields sit in no form, and a submit that navigates.
func newFormlessRig(t *testing.T) *loginRig {
	t.Helper()
	r := newLoginRig(t)
	r.configure(formlessFlags(), nil)
	r.page.MakeFormless(true)
	r.navigateOnSubmit()
	return r
}

func keyTypes(r *loginRig) []string {
	out := []string{}
	for _, k := range r.keyEvents() {
		out = append(out, k["type"].(string))
	}
	return out
}

func TestTheOneButtonIsClickedAndNoKeyIsSent(t *testing.T) {
	r := newFormlessRig(t)
	result := r.callLogin(nil)
	if result["outcome"] != "ok" || result["code"] != "none" || result["submitted"] != true {
		t.Fatalf("%v", result)
	}
	wantEq(t, result["filled"], []string{"username", "password"}, "filled")
	if r.page.Submits != 1 || r.page.Enters != 0 || len(r.keyEvents()) != 0 {
		t.Errorf("submits %d, enters %d, keys %v", r.page.Submits, r.page.Enters, keyTypes(r))
	}
}

func TestWithoutOneButtonATrustedEnterIsSentOnTheLastFieldAndThatIsTheOnlySubmit(t *testing.T) {
	r := newFormlessRig(t)
	r.page.Button = false
	result := r.callLogin(nil)
	if result["outcome"] != "ok" || result["submitted"] != true {
		t.Fatalf("%v", result)
	}
	wantEq(t, result["filled"], []string{"username", "password"}, "filled")
	if r.page.Submits != 1 || r.page.Enters != 1 {
		t.Errorf("submits %d, enters %d", r.page.Submits, r.page.Enters)
	}
	if got := keyTypes(r); !reflect.DeepEqual(got, []string{"keyDown", "keyUp"}) {
		t.Errorf("%v", got)
	}
	sent := r.keyEvents()
	if sent[0]["key"] != "Enter" || sent[0]["code"] != "Enter" || sent[0]["windowsVirtualKeyCode"] != float64(13) || sent[0]["text"] != "\r" {
		t.Errorf("%v", sent[0])
	}
	if _, has := sent[1]["text"]; has {
		t.Error("the key-up has a text")
	}
}

func TestTheEnterIsNotSentWhenTheWriteCallHasUsedItsTime(t *testing.T) {
	r := newFormlessRig(t)
	r.page.Button = false
	old := fill.WriteTimeout
	t.Cleanup(func() { fill.WriteTimeout = old })
	// The write call is answered; its allowance is used up when the answer is read (the call's own deadline was set before).
	r.browser.OnAttach = func(_ string, c *cdptest.Capture) {
		c.Before = func(_, kind string) {
			if kind == "write" {
				fill.WriteTimeout = time.Nanosecond
			}
		}
	}
	result := r.callLogin(nil)
	if result["outcome"] != "ok" {
		t.Fatalf("%v", result)
	}
	wantEq(t, result["filled"], []string{"username", "password"}, "filled")
	if result["submitted"] != false {
		t.Errorf("submitted %v", result["submitted"])
	}
	if len(r.keyEvents()) != 0 || r.page.Enters != 0 {
		t.Errorf("a key was sent: %v", keyTypes(r))
	}
	if n := len(r.browser.SessionScripts("clear")); n != 1 {
		t.Errorf("the clean-up ran %d times", n)
	}
}

func TestALostEnterIsCommitUnknownAndTheCleanUpRuns(t *testing.T) {
	r := newFormlessRig(t)
	r.page.Button = false
	r.failOnAttach("Input.dispatchKeyEvent", errors.New("gone"))
	result := r.callLogin(nil)
	if result["outcome"] != "uncertain_write" || result["code"] != "commit_unknown" {
		t.Errorf("%v", result)
	}
	if n := len(r.browser.SessionScripts("clear")); n != 1 {
		t.Errorf("the clean-up ran %d times", n)
	}
}

func TestWithTheFlagOffNothingIsReadOrTypedAndNoKeyIsSent(t *testing.T) {
	r := newFormlessRig(t)
	r.configure(map[string]any{"fill": true, "fill_otp": true, "titles": true}, nil)
	r.refused(r.callLogin(nil), fill.FormNotSubmittable)
	if r.hasVerb("get") {
		t.Error("an item was read")
	}
	if len(r.keyEvents()) != 0 {
		t.Error("a key was sent")
	}
}

func TestAPageWithFieldsBothInAFormAndOutsideItIsFormNotSubmittableWithTheFlagOn(t *testing.T) {
	r := newFormlessRig(t)
	r.page.Formless = false // the inspection found fields in no one form and not all without a form
	r.refused(r.callLogin(nil), fill.FormNotSubmittable)
	if r.hasVerb("get") {
		t.Error("an item was read")
	}
}

func TestAFieldThatGainsAFormWhileTypingEndsOriginChangedWithoutAClickOrAKey(t *testing.T) {
	for _, button := range []bool{true, false} {
		r := newFormlessRig(t)
		r.page.Navigate(fillOrigin)
		r.page.Button, r.page.ActionSame, r.page.FlipActionAfter = button, true, "username"
		result := r.callLogin(nil)
		if result["outcome"] != "denied" || result["code"] != "origin_changed" {
			t.Errorf("button %v: %v", button, result)
		}
		if r.page.Submits != 0 || len(r.keyEvents()) != 0 {
			t.Errorf("button %v: submits %d, keys %v", button, r.page.Submits, keyTypes(r))
		}
		if !reflect.DeepEqual(r.page.DOM, map[string]string{"username": fillUser}) { // the password is never typed
			t.Errorf("button %v: %v", button, r.page.DOM)
		}
	}
}

func TestACodeStepWithoutAFormKeepsTheFillOTPRefusalBeforeAnyRead(t *testing.T) {
	r := newFormlessRig(t)
	r.configure(map[string]any{"fill": true, "fill_formless": true}, nil)
	r.page.SetFields("otp")
	r.refused(r.callLogin(nil), fillPermissionDenied)
	if r.hasVerb("get") || r.hasVerb("totp") {
		t.Errorf("an item or a code was read: %v", r.verbs())
	}
}

func TestTheCleanUpRunsAfterAnEnterOnAPageThatStays(t *testing.T) {
	r := newFormlessRig(t)
	r.page.Button = false
	r.page.OnSubmit = nil // a single-page app: the document does not change
	result := r.callLogin(nil)
	if result["outcome"] != "ok" || result["submitted"] != true {
		t.Fatalf("%v", result)
	}
	if !reflect.DeepEqual(r.page.DOM, map[string]string{"username": fillUser}) {
		t.Errorf("the password was cleared and the identifier stays: %v", r.page.DOM)
	}
}

func TestTheResultsAndTheAuditHoldNoValueAfterAnEnter(t *testing.T) {
	r := newFormlessRig(t)
	r.page.Button = false
	r.callLogin(nil) // the cleanup of the rig scans every answer, the audit and the CDP messages for each value
}
