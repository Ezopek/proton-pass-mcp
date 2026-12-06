package fill_test

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/fill"
)

// The page scripts are the Python server's, byte for byte, while that server exists: the three scripts as assembled by
// protonpass_tools/browser_fill.py are compared with the ones this package embeds. Removed with the Python server.
func TestThePageScriptsAreThePythonServersScripts(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed: the page scripts were not compared with the Python server's")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	const program = "import json, sys; sys.path.insert(0, sys.argv[1]); from protonpass_tools import browser_fill as b; " +
		"print(json.dumps({'inspect': b.INSPECT_JS, 'write': b.WRITE_JS, 'clear': b.CLEAR_JS, 'rules': b.CODE_RULES_JS}))"
	out, err := exec.Command(python, "-I", "-B", "-c", program, root).Output() //nolint:gosec // a fixed program and the repository root
	if err != nil {
		t.Fatalf("python3: %v", err)
	}
	var want map[string]string
	if err := json.Unmarshal(out, &want); err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]string{"inspect": fill.InspectJS, "write": fill.WriteJS, "clear": fill.ClearJS, "rules": fill.CodeRulesJS()} {
		if got != want[name] {
			t.Errorf("the %s script differs from the Python server's", name)
		}
	}
}
