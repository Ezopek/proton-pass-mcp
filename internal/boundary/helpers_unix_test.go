//go:build linux || darwin

package boundary

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/live"
	"github.com/Ezopek/proton-pass-mcp/internal/runner"
)

func TestMain(m *testing.M) {
	if isStub() {
		os.Exit(stubMain())
	}
	os.Exit(m.Run())
}

const (
	password = "  pass\x00word\t\n"
	note     = "\n  line one\r\nzażółć 日本語 \U0001F510\n\n"
)

type workspace struct {
	t                       *testing.T
	base, session, bin, exe string
	sha                     string
}

func privateDir(t *testing.T, path string) string {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func newWorkspace(t *testing.T) *workspace {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ws := &workspace{t: t, base: base}
	ws.session = privateDir(t, filepath.Join(base, "session"))
	ws.bin = privateDir(t, filepath.Join(base, "bin"))
	ws.exe = filepath.Join(ws.bin, stubName)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(ws.exe, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	ws.sha, err = runner.SHA256File(ws.exe)
	if err != nil {
		t.Fatal(err)
	}
	ws.state(map[string]any{"vaults": scripted(vaultsDoc, 0)})
	return ws
}

// scripted is one verb's scenario: the document the stand-in prints (nil: nothing) and its exit code.
func scripted(doc any, exit int, extra ...map[string]any) map[string]any {
	var raw []byte
	if doc != nil {
		raw, _ = json.MarshalIndent(doc, "", "  ")
		raw = append(raw, '\n')
	}
	sc := map[string]any{"stdout_b64": base64.StdEncoding.EncodeToString(raw), "exit": exit}
	for _, e := range extra {
		for k, v := range e {
			sc[k] = v
		}
	}
	return sc
}

var vaultsDoc = map[string]any{"vaults": []any{map[string]any{"id": "S-1", "vault_id": "V-1", "name": "Synthetic", "owner": true,
	"shared": false, "members": 1, "hidden": false}}, "count": 1}

func itemDoc(kind, id string, extra map[string]any) map[string]any {
	doc := map[string]any{"id": "S-1/" + id, "share_id": "S-1", "item_id": id, "revision": 1, "state": 1, "type": kind, "name": "Synthetic", "urls": nil,
		"identity": nil, "alias_mailboxes": nil, "fields": nil, "passkeys": nil, "attachments": nil}
	for k, v := range extra {
		doc[k] = v
	}
	return doc
}

func mutation(action string, ids ...string) map[string]any {
	return map[string]any{"action": action, "count": 1, "dry_run": false, "ids": ids, "kind": "item"}
}

func (ws *workspace) state(doc map[string]any) {
	ws.t.Helper()
	data, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(ws.session, "state.json"), data, 0o600); err != nil {
		ws.t.Fatal(err)
	}
}

type record struct {
	Argv     []string `json:"argv"`
	EnvNames []string `json:"env_names"`
	Home     string   `json:"home"`
	XDG      string   `json:"xdg"`
	StdinHex string   `json:"stdin_hex"`
	Verb     string   `json:"verb"`
}

func (ws *workspace) records() []record {
	ws.t.Helper()
	data, err := os.ReadFile(filepath.Join(ws.session, "record.jsonl"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		ws.t.Fatal(err)
	}
	var out []record
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		var r record
		if err := json.Unmarshal(line, &r); err != nil {
			ws.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func (ws *workspace) verbs() []string {
	var v []string
	for _, r := range ws.records() {
		v = append(v, r.Verb)
	}
	return v
}

func (ws *workspace) stdin(r record) []byte {
	b, err := hex.DecodeString(r.StdinHex)
	if err != nil {
		ws.t.Fatal(err)
	}
	return b
}

func (ws *workspace) exists(name string) bool {
	_, err := os.Lstat(filepath.Join(ws.session, name))
	return err == nil
}

// runnerFor builds the real runner with the community profile.
func (ws *workspace) runnerFor(pin string, opts ...runner.Option) (*runner.Runner, error) {
	return runner.New(ws.exe, ws.session, pin, community.RunnerProfile{}, opts...)
}

// adapter is the community adapter over the real runner, pinned to the stand-in's own digest.
func (ws *workspace) adapter() *community.Adapter {
	ws.t.Helper()
	r, err := ws.runnerFor(ws.sha)
	if err != nil {
		ws.t.Fatal(err)
	}
	return community.New(r)
}

func ptr[T any](v T) *T { return &v }

func (ws *workspace) request(role string, opts ...func(*contract.PortRequest)) contract.PortRequest {
	r := contract.PortRequest{Contract: live.CommunityContract(), Role: role, Executable: ws.exe, SessionDirectory: ws.session,
		ShareID: "S-1", VaultID: ptr("V-1"), StdoutBudget: 1 << 20, StderrBudget: 1 << 16, Remaining: 20 * time.Second}
	for _, o := range opts {
		o(&r)
	}
	return r
}

func item(id string) func(*contract.PortRequest) {
	return func(r *contract.PortRequest) { r.ItemID = &id }
}
func selector(s string) func(*contract.PortRequest) {
	return func(r *contract.PortRequest) { r.SelectorID = &s }
}
func title(s string) func(*contract.PortRequest) {
	return func(r *contract.PortRequest) { r.Title = &s }
}
func fields(f map[string]string) func(*contract.PortRequest) {
	return func(r *contract.PortRequest) { r.Fields = f }
}

func uncertain(res contract.PortResult) bool {
	return res.Completion == contract.Unclassified && res.Dispatch == contract.Started
}
