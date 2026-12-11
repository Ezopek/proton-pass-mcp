//go:build linux || darwin

package boundary

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
	"github.com/Ezopek/proton-pass-mcp/internal/mcp"
	"github.com/Ezopek/proton-pass-mcp/internal/runner"
)

// Helpers of the process-level management tests (process_tests/test_server_management.py): the real MCP server, core and
// adapter, and the real process runner over the synthetic stand-in child.

type mgmtRig struct {
	*workspace
	cfgPath   string
	auditPath string
	core      *core.Core
	texts     []string
	id        int
}

func newMgmtRig(t *testing.T) *mgmtRig {
	t.Helper()
	ws := newWorkspace(t)
	r := &mgmtRig{workspace: ws, cfgPath: filepath.Join(ws.base, "config.json"), auditPath: filepath.Join(ws.base, "state", "audit.jsonl")}
	r.writeConfig(map[string]any{"create": true, "update": true, "trash": true})
	host := live.CommunityHost
	port := live.NewPort(ws.sha, func(exe, dir, pin string) (contract.ProcessRunner, error) {
		return runner.New(exe, dir, pin, community.RunnerProfile{})
	}, func(rn contract.ProcessRunner) live.Adapter { return community.New(rn) })
	r.core = core.New(core.Options{Host: &host, ConfigLocator: r.cfgPath, Port: port, Contracts: []*contract.Contract{live.CommunityContract()},
		Sleep: func(time.Duration) {}})
	return r
}

func (r *mgmtRig) writeConfig(flags map[string]any) {
	r.t.Helper()
	work := map[string]any{"vault_id": "V-1", "share_id": "S-1", "search": true, "titles": true, "read": []any{"login.password", "note.body"}}
	for k, v := range flags {
		work[k] = v
	}
	doc := map[string]any{"schema": "protonpass-tools.config/v1",
		"session": map[string]any{"directory": r.session, "type": "user", "executable": r.exe}, "vaults": map[string]any{"work": work}}
	data, _ := json.Marshal(doc)
	if err := os.WriteFile(r.cfgPath, data, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// tool calls one tool through the real server and returns its receipt and isError.
func (r *mgmtRig) tool(name string, arguments map[string]any) (map[string]any, bool) {
	r.t.Helper()
	r.id++
	line, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": r.id, "method": "tools/call", "params": map[string]any{"name": name, "arguments": arguments}})
	var out bytes.Buffer
	srv, err := mcp.New(mcp.Options{Version: "test", AuditPath: r.auditPath, Core: r.core})
	if err != nil {
		r.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := mcp.Serve(ctx, srv, &mcp.StrictTransport{In: bytes.NewReader(append(line, '\n')), Out: &out}); err != nil {
		r.t.Fatalf("serve: %v", err)
	}
	var reply struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &reply); err != nil || len(reply.Result.Content) == 0 {
		r.t.Fatalf("reply %q: %v", out.Bytes(), err)
	}
	r.texts = append(r.texts, reply.Result.Content[0].Text)
	var rc map[string]any
	if err := json.Unmarshal([]byte(reply.Result.Content[0].Text), &rc); err != nil {
		r.t.Fatal(err)
	}
	return rc, reply.Result.IsError
}

func (r *mgmtRig) audit() string {
	data, _ := os.ReadFile(r.auditPath)
	return string(data)
}

// pyEscape is json.dumps(s)[1:-1] of Python (ensure_ascii).
func pyEscape(s string) string {
	var b strings.Builder
	for _, c := range s {
		switch {
		case c == '"':
			b.WriteString(`\"`)
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c == '\b':
			b.WriteString(`\b`)
		case c == '\f':
			b.WriteString(`\f`)
		case c < 0x20 || (c >= 0x7f && c < 0x10000):
			if c == 0x7f {
				b.WriteRune(c)
			} else {
				fmt.Fprintf(&b, `\u%04x`, c)
			}
		case c >= 0x10000:
			hi, lo := utf16.EncodeRune(c)
			fmt.Fprintf(&b, `\u%04x\u%04x`, hi, lo)
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// noValue: no value is in a result, an audit line, an argv or an environment name of any child that was started; the title is
// in no result and no audit line.
func (r *mgmtRig) noValue(values []string, title string) {
	r.t.Helper()
	texts := append([]string{}, r.texts...)
	results := strings.Join(r.texts, "\n")
	audit := r.audit()
	texts = append(texts, audit)
	for _, rec := range r.records() {
		texts = append(texts, strings.Join(rec.Argv, " ")+" "+strings.Join(rec.EnvNames, " "))
	}
	for _, text := range texts {
		for _, v := range values {
			jb, _ := json.Marshal(v)
			for _, s := range []string{strings.TrimSpace(v), pyEscape(v), string(jb[1 : len(jb)-1])} {
				if strings.Contains(text, s) {
					r.t.Errorf("a value is in %q", text)
				}
			}
		}
	}
	if strings.Contains(audit, title) || strings.Contains(results, title) {
		r.t.Error("the title is in a result or an audit line")
	}
}

func done(action string, extra map[string]any, ids ...string) map[string]any {
	m := mutation(action, ids...)
	for k, v := range extra {
		m[k] = v
	}
	return m
}
