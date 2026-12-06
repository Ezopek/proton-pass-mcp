package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func lines(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func rec(tool string) Record {
	return Record{"tool": tool, "vault": nil, "item_id": nil, "outcome": "ok", "code": "none", "time": Time(time.Unix(0, 0))}
}

func TestEncodeIsCompactSortedASCIIAndOneLine(t *testing.T) {
	line, err := Encode(Record{"b": "z\u00f3<&>", "a": nil, "c": 1})
	if err != nil {
		t.Fatal(err)
	}
	if string(line) != "{\"a\":null,\"b\":\"z\\u00f3<&>\",\"c\":1}\n" {
		t.Fatalf("%q", line)
	}
}

func TestTimeShape(t *testing.T) {
	if !regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`).MatchString(Time(time.Now())) {
		t.Fatal(Time(time.Now()))
	}
}

func TestOneLinePerAppendAndTheLogIsAppendedTo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "audit.jsonl")
	for _, tool := range []string{"status", "search"} {
		if err := Append(path, rec(tool)); err != nil {
			t.Fatal(err)
		}
	}
	got := lines(t, path)
	if len(got) != 2 || got[0]["tool"] != "status" || got[1]["tool"] != "search" {
		t.Fatalf("%v", got)
	}
	for _, key := range []string{"tool", "vault", "item_id", "outcome", "code", "time"} {
		if _, ok := got[0][key]; !ok {
			t.Errorf("missing %s", key)
		}
	}
}

func TestAppendFailsWhenTheParentIsAFile(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Append(filepath.Join(blocker, "audit.jsonl"), rec("status")); err == nil {
		t.Fatal("written below a file")
	}
}

func TestTheLogIsNotFollowedThroughASymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.jsonl")
	if err := os.Symlink(target, path); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	if err := Append(path, rec("status")); err == nil {
		t.Fatal("followed a symlink")
	}
	if info, _ := os.Stat(target); info.Size() != 0 {
		t.Fatal("the target was written")
	}
}

func TestAppendRefusesADirectory(t *testing.T) {
	if err := Append(t.TempDir(), rec("status")); err == nil {
		t.Fatal("wrote to a directory")
	}
}
