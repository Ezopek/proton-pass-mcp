//go:build linux || darwin

package core_test

import (
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
)

// The pinned backend answers every `pass` command with no saved session (after `logout`) with exit 2 and two stderr lines. With the
// shipped contract that answer is session_unavailable on every operation, whichever of its steps meets it.

// uncontained is the port as the real runner makes it: it never claims the process was contained.
type uncontained struct{ core.Port }

func (u uncontained) Execute(req contract.PortRequest) contract.PortResult {
	res := u.Port.Execute(req)
	res.Contained = false
	return res
}

func TestNoSessionIsSessionUnavailableOnTheVaultListing(t *testing.T) {
	r := newRig(t)
	r.opts.Port = uncontained{r.port}
	r.rebuild()
	r.cli.Faults["vaults"] = fakecli.NotSignedIn()
	wantTriple(t, r.call("discover", dscArgs(nil)), core.SessionUnavailable)
}

func TestNoSessionIsSessionUnavailableOnTheItemListing(t *testing.T) {
	r := newRig(t)
	r.opts.Port = uncontained{r.port}
	r.rebuild()
	r.cli.Faults["list"] = fakecli.NotSignedIn()
	wantTriple(t, r.call("discover", dscArgs(nil)), core.SessionUnavailable)
}

func TestNoSessionIsSessionUnavailableOnEveryRead(t *testing.T) {
	x := newRdRig(t)
	x.opts.Port = uncontained{x.port}
	x.rebuild()
	x.cli.SignedOut = true
	wantTriple(t, x.read(nil), core.SessionUnavailable)
	x.cli.SignedOut = false
	x.cli.Faults["get"] = fakecli.NotSignedIn() // the read's own step, after the vault check
	wantTriple(t, x.read(nil), core.SessionUnavailable)
}

func TestNoSessionIsSessionUnavailableOnAWriteAndNothingIsWritten(t *testing.T) {
	r := gbWriteRig(t, nil)
	r.cli.SignedOut = true
	r.opts.Port = uncontained{r.port}
	r.rebuild()
	receipt := gbCreateLogin(r, nil)
	wantTriple(t, receipt, core.SessionUnavailable)
	if receipt["change"] != "none" || len(r.cli.Writes()) != 0 {
		t.Fatalf("%v %v", receipt, r.cli.Writes())
	}
	r.cli.SignedOut = false
	r.cli.Faults["create"] = fakecli.NotSignedIn() // the write's own step
	receipt = gbCreateLogin(r, nil)
	wantTriple(t, receipt, core.SessionUnavailable)
	if receipt["change"] != "none" {
		t.Fatalf("%v", receipt)
	}
}

func TestAnyOtherFailureKeepsItsCategory(t *testing.T) {
	r := newRig(t)
	for name, out := range map[string]string{"another line": "Error: You are not signed in.\n", "extra text": "Error: You are not signed in.\nTry:   proton account login\nmore\n",
		"another profile": "Error: Profile \"x\" is not signed in.\nTry:   proton account login\n"} {
		bad := fakecli.NotSignedIn()
		bad.Stderr = []byte(out)
		r.cli.Faults["vaults"] = bad
		if got := triple(r.call("discover", dscArgs(nil))); got != core.UpstreamUnavailable {
			t.Errorf("%s: %v", name, got)
		}
	}
	bad := fakecli.NotSignedIn()
	code := 1
	bad.ExitCode = &code
	r.cli.Faults["vaults"] = bad
	if got := triple(r.call("discover", dscArgs(nil))); got != core.UpstreamUnavailable {
		t.Errorf("exit 1: %v", got)
	}
}
