//go:build linux || darwin

package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backend/community/fakecli"
	"github.com/Ezopek/proton-pass-mcp/internal/config"
)

// Translation of the Python server tests: Status, FailClosed, and parts of ConfigIsReadOnly and AuditLog. The server here is the
// real one over a core bound to the community contract (the fake CLI never answers a status).

// statusServer is a server whose configuration file is cfgPath (the file need not exist).
type statusServer struct {
	*harness
	dir, cfgPath string
	id           int
}

func newStatusServer(t *testing.T, locator string) *statusServer {
	t.Helper()
	h := newHarness(t)
	dir := t.TempDir()
	h.auditPath = filepath.Join(dir, "state", "audit.jsonl")
	s := &statusServer{harness: h, dir: dir, cfgPath: filepath.Join(dir, "config.json")}
	if locator == "" {
		locator = s.cfgPath
	}
	h.core = communityCore(fakecli.New(toolExe), locator, &monoClock{})
	return s
}

func (s *statusServer) write(doc any)     { writeConfigDoc(s.t, s.cfgPath, doc) }
func (s *statusServer) writeRaw(b string) { writeRawConfig(s.t, s.cfgPath, []byte(b)) }

func (s *statusServer) call(name string, args map[string]any) (msg, bool) {
	s.t.Helper()
	s.id++
	params := msg{"name": name}
	if args != nil {
		params["arguments"] = args
	}
	reply := s.exchange(rpc(s.id, "tools/call", params))[0]
	return receipt(s.t, reply), reply["result"].(msg)["isError"].(bool)
}

func statusVaults(flags map[string]any) map[string]any {
	return map[string]any{"example-vault": vaultCfg("V-1", "S-1", flags)}
}

func sessionDoc(vaults map[string]any) map[string]any {
	return map[string]any{"schema": "protonpass-tools.config/v1",
		"session": map[string]any{"directory": "/syn/session", "type": "user", "executable": "/syn/bin/proton-cli"}, "vaults": vaults}
}

// ---- Status ----
// test_status_reports_the_scope_and_no_value is covered on the core by core.TestStatusReportsTheScopeAndNoValue and on the tool
// by TestStatusReportsTheScopeNotAnErrorAndLogsOneOkLine; this one adds the bound contract (the Python test asserts BACKEND_BOUND).

func TestStatusReportsTheScopeAndNoValue(t *testing.T) {
	s := newStatusServer(t, "")
	s.write(sessionDoc(statusVaults(map[string]any{"titles": true, "read": []any{"login.password"}, "fill": true})))
	rc, isErr := s.call("status", nil)
	if rc["outcome"] != "ok" || rc["code"] != "none" || isErr {
		t.Fatalf("%v", rc)
	}
	scope := rc["scope"].(msg)["example-vault"].(msg)
	if scope["titles"] != true {
		t.Error("titles")
	}
	ops := scope["operations"].(msg)
	got := []string{}
	for k := range ops {
		got = append(got, k)
	}
	wantEq(t, sortedCopy(got), sortedCopy([]string{"discover", "read.login", "fill", "alias.list", "alias.mailboxes", "alias.contact_list"}), "operations")
	if ops["fill"].(msg)["enabled"] != true {
		t.Error("fill not bound")
	}
	wantEq(t, scope["read"], msg{"login.password": msg{"enabled": true}}, "read")
	text := pythonText(rc)
	if strings.Contains(text, "V-1") || strings.Contains(text, "S-1") {
		t.Error("an id of the file is in the scope")
	}
}

func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func TestAChangeToTheFileTakesEffectOnTheNextCallOverTheServer(t *testing.T) {
	s := newStatusServer(t, "")
	s.write(sessionDoc(statusVaults(nil)))
	before, _ := s.call("status", nil)
	s.write(sessionDoc(map[string]any{"other-vault": vaultCfg("V-2", "S-2", nil)}))
	after, _ := s.call("status", nil)
	if _, ok := before["scope"].(msg)["example-vault"]; !ok || len(before["scope"].(msg)) != 1 {
		t.Errorf("%v", before)
	}
	if _, ok := after["scope"].(msg)["other-vault"]; !ok || len(after["scope"].(msg)) != 1 {
		t.Errorf("%v", after)
	}
}

func TestTheFileChangesBetweenTwoCallsOfOneRunningServer(t *testing.T) {
	s := newStatusServer(t, "")
	s.write(sessionDoc(statusVaults(nil)))
	first, _ := s.call("status", nil) // the same core serves both calls
	s.write(sessionDoc(statusVaults(map[string]any{"fill": true})))
	second, _ := s.call("status", nil)
	ops := func(r msg) msg { return r["scope"].(msg)["example-vault"].(msg)["operations"].(msg) }
	if _, has := ops(first)["fill"]; has {
		t.Error("fill before the change")
	}
	if _, has := ops(second)["fill"]; !has {
		t.Error("no fill after the change")
	}
}

func TestTheExampleConfigurationIsValidAndSynthetic(t *testing.T) {
	path, err := filepath.Abs(filepath.Join("..", "..", "examples", "config.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Vaults) != 1 || snap.Vaults[0].Key != "example-vault" {
		t.Fatalf("%v", snap.Vaults)
	}
	if v, _ := snap.Vault("example-vault"); v.Fill || v.FillOTP { // the example turns neither fill switch on
		t.Error("a fill switch is on")
	}
	s := newStatusServer(t, path)
	rc, _ := s.call("status", nil)
	if rc["outcome"] != "ok" {
		t.Fatalf("%v", rc)
	}
	if _, has := rc["scope"].(msg)["example-vault"].(msg)["operations"].(msg)["fill"]; has {
		t.Error("fill listed")
	}
}

// ---- FailClosed ----

func assertFixedCode(t *testing.T, rc msg, isErr bool) {
	t.Helper()
	if rc["outcome"] != "unavailable" || rc["code"] != "capability_disabled" || rc["next_action"] != "inspect_capability" || !isErr {
		t.Errorf("%v %v", rc, isErr)
	}
	if _, has := rc["scope"]; has {
		t.Error("a scope")
	}
}

func TestAMissingFileFailsClosed(t *testing.T) {
	s := newStatusServer(t, "")
	rc, isErr := s.call("status", nil)
	assertFixedCode(t, rc, isErr)
}

func TestInvalidFilesFailClosedWithTheSameCode(t *testing.T) {
	extra := sessionDoc(statusVaults(nil))
	extra["extra"] = 1
	for name, doc := range map[string]any{"not json": "not json", "empty object": "{}", "schema only": `{"schema": "protonpass-tools.config/v1"}`,
		"no vaults": sessionDoc(map[string]any{}), "extra key": extra, "fill as text": sessionDoc(statusVaults(map[string]any{"fill": "yes"}))} {
		t.Run(name, func(t *testing.T) {
			s := newStatusServer(t, "")
			if text, isText := doc.(string); isText {
				s.writeRaw(text)
			} else {
				s.write(doc)
			}
			rc, isErr := s.call("status", nil)
			assertFixedCode(t, rc, isErr)
		})
	}
}

func TestARelativeConfigPathFailsClosed(t *testing.T) {
	s := newStatusServer(t, "config.json")
	s.write(sessionDoc(statusVaults(nil)))
	rc, isErr := s.call("status", nil)
	assertFixedCode(t, rc, isErr)
}

func TestTheServerRecoversWhenTheFileBecomesValid(t *testing.T) {
	s := newStatusServer(t, "")
	rc, isErr := s.call("status", nil)
	assertFixedCode(t, rc, isErr)
	s.write(sessionDoc(statusVaults(nil)))
	if rc, _ := s.call("status", nil); rc["outcome"] != "ok" {
		t.Errorf("%v", rc)
	}
}

// ---- ConfigIsReadOnly, AuditLog ----

func TestCallsLeaveTheConfigurationUntouched(t *testing.T) {
	s := newStatusServer(t, "")
	s.write(sessionDoc(statusVaults(map[string]any{"fill": true})))
	snap := func() ([]byte, os.FileInfo, []string) {
		data, err := os.ReadFile(s.cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(s.cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		return data, info, dirListing(t, s.dir)
	}
	b0, i0, l0 := snap()
	s.call("status", nil)
	s.call("status", map[string]any{"x": 1})
	s.exchange(rpc(99, "tools/call", msg{"name": "nope"}))
	b1, i1, l1 := snap()
	if string(b0) != string(b1) || !i0.ModTime().Equal(i1.ModTime()) || i0.Mode() != i1.Mode() ||
		i0.Sys().(*syscall.Stat_t).Ino != i1.Sys().(*syscall.Stat_t).Ino {
		t.Error("the configuration file changed")
	}
	wantEq(t, append(l0, "state"), l1, "directory listing") // only the audit directory appeared
}

func TestAReadOnlyConfigurationWorks(t *testing.T) {
	s := newStatusServer(t, "")
	s.write(sessionDoc(statusVaults(nil)))
	if err := os.Chmod(s.cfgPath, 0o400); err != nil {
		t.Fatal(err)
	}
	if rc, _ := s.call("status", nil); rc["outcome"] != "ok" {
		t.Errorf("%v", rc)
	}
}

func TestNoValueReachesTheLog(t *testing.T) {
	s := newStatusServer(t, "")
	s.write(sessionDoc(map[string]any{"example-vault": map[string]any{"vault_id": "VAULT-ID-SENTINEL", "share_id": "SHARE-ID-SENTINEL",
		"search": true, "titles": true, "read": []any{"login.password"}}}))
	s.call("status", nil)
	data, err := os.ReadFile(s.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, sentinel := range []string{"VAULT-ID-SENTINEL", "SHARE-ID-SENTINEL", "/syn/", "login.password"} {
		if strings.Contains(string(data), sentinel) {
			t.Errorf("%q in the log", sentinel)
		}
	}
}
