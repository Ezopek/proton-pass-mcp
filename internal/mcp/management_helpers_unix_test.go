//go:build linux || darwin

package mcp

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// Helpers of the management-tool tests (tests/test_server_management.py): the Python ManagementCase over the toolsRig.

const (
	newPassword = "SYNTHETIC-NEW-PASSWORD-61c2"
	newNote     = "SYNTHETIC-NEW-NOTE-27ae\n  with a second line"
	newUser     = "SYNTHETIC-NEW-USER-90bd"
	newTitle    = "Synthetic title 5e8f"
)

var mgmtValues = []string{newPassword, newNote, newUser}

// mgmtFlags: `work` may create, update, trash and list its trash; it reads nothing.
func mgmtFlags(over map[string]any) map[string]any {
	m := map[string]any{"create": true, "update": true, "trash": true, "titles": true, "read": []any{}}
	for k, v := range over {
		m[k] = v
	}
	return m
}

// newMgmtRig is the Python ManagementCase: `work` as mgmtFlags, `home` with titles only; and its teardown.
func newMgmtRig(t *testing.T) *toolsRig {
	t.Helper()
	r := newToolsRig(t)
	r.configure(mgmtFlags(nil), nil)
	t.Cleanup(func() { // no value of a create or an update is in a result, an audit line or an argv; the title is in no result or audit line
		var audit string
		if data, err := os.ReadFile(r.auditPath); err == nil {
			audit = string(data)
		}
		var results []string
		for _, text := range r.texts {
			var rc msg
			if err := json.Unmarshal([]byte(text), &rc); err != nil {
				t.Error(err)
				continue
			}
			again, _ := json.Marshal(rc)
			results = append(results, string(again), text)
		}
		texts := append(append([]string{}, results...), audit)
		for _, c := range r.cli.Calls {
			texts = append(texts, strings.Join(c.Argv, " "))
		}
		for _, value := range mgmtValues {
			for _, text := range texts {
				for _, s := range []string{value, strings.SplitN(value, "\n", 2)[0]} {
					if strings.Contains(text, s) {
						t.Errorf("a value is in %q", text)
					}
				}
			}
		}
		if strings.Contains(audit, newTitle) || strings.Contains(strings.Join(results, "\n"), newTitle) {
			t.Error("the title is in a result or an audit line")
		}
	})
	return r
}

// sub runs fn as a subtest whose rig failures belong to that subtest.
func (r *toolsRig) sub(name string, fn func()) {
	parent := r.t
	parent.Run(name, func(st *testing.T) {
		r.t = st
		defer func() { r.t = parent }()
		fn()
	})
}

func (r *toolsRig) verbsCalled() []string {
	out := []string{}
	for _, v := range r.cli.Verbs() {
		if v != "vaults" {
			out = append(out, v)
		}
	}
	return out
}

func (r *toolsRig) callOf(verb string) fakecli.Call {
	r.t.Helper()
	for _, c := range r.cli.Calls {
		if fakecli.Verb(c.Argv) == verb {
			return c
		}
	}
	r.t.Fatalf("no %s call", verb)
	return fakecli.Call{}
}

func cliFail(code int, text string) contract.ProcessOutcome {
	return contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &code, Stderr: []byte(text), Contained: true, StdinWritten: true}
}

func (r *toolsRig) wantCalls(n int, what string) {
	r.t.Helper()
	if len(r.cli.Calls) != n {
		r.t.Errorf("%s: %d backend calls, want %d", what, len(r.cli.Calls), n)
	}
}

// codeErr is (code, isError) of a call.
func (r *toolsRig) codeErr(name string, args map[string]any) []any {
	rc, isErr := r.tool(name, args)
	return []any{rc["code"], isErr}
}

func with(base map[string]any, over map[string]any) map[string]any {
	m := map[string]any{}
	for k, v := range base {
		m[k] = v
	}
	for k, v := range over {
		m[k] = v
	}
	return m
}

// valueOf is the one value a backend call carries on its stdin, by field name; a call that carries more than one, or one anywhere
// but the stdin (a flag that is not `--secret-file=NAME=-`), fails the test.
func valueOf(t *testing.T, c fakecli.Call) map[string]string {
	t.Helper()
	files := fakecli.SecretFiles(c.Argv)
	if len(files) != 1 {
		t.Fatalf("a call carries %d values: %q", len(files), c.Argv)
	}
	name, ok := strings.CutSuffix(files[0], "=-")
	value, read := fakecli.ReadSecret(c.Stdin)
	if !ok || !read || string(c.Stdin) != value+"\n" {
		t.Fatalf("stdin is not one value and its line feed: %q", c.Argv)
	}
	return map[string]string{name: value}
}

// callsOf are the recorded calls of a verb, in order.
func (r *toolsRig) callsOf(verb string) []fakecli.Call {
	var out []fakecli.Call
	for _, c := range r.cli.Calls {
		if fakecli.Verb(c.Argv) == verb {
			out = append(out, c)
		}
	}
	return out
}
