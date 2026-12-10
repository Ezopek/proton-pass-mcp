package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backendlock"
)

const (
	notes    = "https://github.com/Ezopek/proton-cli/releases/tag/v5.7.0-ezop.1"
	notes560 = "https://github.com/Ezopek/proton-cli/releases/tag/v5.6.0-ezop.1"
)

func lock(t *testing.T) *backendlock.Lock {
	t.Helper()
	l, err := backendlock.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// cli runs the command like the workflow does and returns the exit code, the
// stdout, the stderr and the body it wrote ("" when it wrote none).
func cli(t *testing.T, args ...string) (int, string, string, string) {
	t.Helper()
	body := filepath.Join(t.TempDir(), "body.md")
	var out, errOut bytes.Buffer
	code := run(append(args, "--body-file", body), &out, &errOut, lock(t))
	got, _ := os.ReadFile(body)
	return code, out.String(), errOut.String(), string(got)
}

func TestCleanAndCurrentDoesNothing(t *testing.T) {
	l := lock(t)
	code, out, errOut, body := cli(t, "--latest-tag", l.Tag, "--latest-url", notes560, "--govulncheck", "testdata/clean.json")
	if code != 0 || out != "none\n" || errOut != "" || body != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q, body %q", code, out, errOut, body)
	}
}

func TestCleanAndCurrentClosesAnOpenIssue(t *testing.T) {
	l := lock(t)
	code, out, _, body := cli(t, "--latest-tag", l.Tag, "--latest-url", notes560, "--govulncheck", "testdata/clean.json", "--issue-open=true")
	if code != 0 || out != "close\n" || body != "" {
		t.Fatalf("exit %d, stdout %q, body %q", code, out, body)
	}
}

func TestAnOlderPinCreatesTheIssueWithBothTagsAndTheNotesLink(t *testing.T) {
	code, out, _, body := cli(t, "--pinned-tag", "v5.6.0-ezop.1", "--latest-tag", "v5.7.0-ezop.1", "--latest-url", notes,
		"--govulncheck", "testdata/clean.json", "--run-url", "https://example.invalid/run/1")
	if code != 0 || out != "create\n" {
		t.Fatalf("exit %d, stdout %q", code, out)
	}
	for _, want := range []string{"`v5.6.0-ezop.1`", "`v5.7.0-ezop.1`", "(" + notes + ")", "none", "https://example.invalid/run/1", "Upgrading the binary"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
}

func TestAnOlderPinUpdatesAnOpenIssue(t *testing.T) {
	code, out, _, body := cli(t, "--pinned-tag", "v5.6.0-ezop.1", "--latest-tag", "v5.7.0-ezop.1", "--latest-url", notes,
		"--govulncheck", "testdata/clean.json", "--issue-open=true")
	if code != 0 || out != "update\n" || !strings.Contains(body, "`v5.7.0-ezop.1`") {
		t.Fatalf("exit %d, stdout %q, body %q", code, out, body)
	}
}

func TestAFindingCreatesTheIssueNamingEachIDOnce(t *testing.T) {
	l := lock(t)
	code, out, _, body := cli(t, "--latest-tag", l.Tag, "--latest-url", notes560, "--govulncheck", "testdata/finding.json")
	if code != 0 || out != "create\n" {
		t.Fatalf("exit %d, stdout %q", code, out)
	}
	if strings.Count(body, "`GO-2026-1234`") != 1 || strings.Count(body, "`GO-2026-0042`") != 1 {
		t.Fatalf("each ID should appear once:\n%s", body)
	}
	if strings.Index(body, "GO-2026-0042") > strings.Index(body, "GO-2026-1234") {
		t.Fatalf("IDs should be sorted:\n%s", body)
	}
	if !strings.Contains(body, "`"+l.Tag+"`, the same as the pin") {
		t.Fatalf("body should say the pin is current:\n%s", body)
	}
}

func TestAFindingUpdatesAnOpenIssue(t *testing.T) {
	l := lock(t)
	code, out, _, _ := cli(t, "--latest-tag", l.Tag, "--latest-url", notes560, "--govulncheck", "testdata/finding.json", "--issue-open=true")
	if code != 0 || out != "update\n" {
		t.Fatalf("exit %d, stdout %q", code, out)
	}
}

func TestOutputThatIsNotACompleteScanIsAnErrorWithNoAction(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"empty":     "",
		"truncated": `{"config":{"scan_mode":"binary"}` + "\n" + `{"finding":{"osv":"GO-2026-1`,
		"noconfig":  `{"progress":{"message":"x"}}` + "\n",
		"noid":      `{"config":{}}` + "\n" + `{"finding":{"trace":[]}}` + "\n",
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut, body := cli(t, "--pinned-tag", "v5.6.0-ezop.1", "--latest-tag", "v5.7.0-ezop.1", "--latest-url", notes, "--govulncheck", p, "--issue-open=true")
		if code != 1 || out != "" || body != "" || errOut == "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, body %q", name, code, out, errOut, body)
		}
	}
	if code, out, _, _ := cli(t, "--latest-tag", "v5.7.0-ezop.1", "--latest-url", notes, "--govulncheck", filepath.Join(dir, "missing")); code != 1 || out != "" {
		t.Errorf("a missing file: exit %d, stdout %q", code, out)
	}
}

func TestMissingOrExtraArgumentsAreAUsageError(t *testing.T) {
	for _, args := range [][]string{
		{"--latest-url", notes, "--govulncheck", "testdata/clean.json"},
		{"--latest-tag", "v5.7.0-ezop.1", "--govulncheck", "testdata/clean.json"},
		{"--latest-tag", "v5.7.0-ezop.1", "--latest-url", notes},
		{"--latest-tag", "v5.7.0-ezop.1", "--latest-url", notes, "--govulncheck", "testdata/clean.json", "extra"},
		{"--nope"},
	} {
		if code, out, _, _ := cli(t, args...); code != 2 || out != "" {
			t.Errorf("%v: exit %d, stdout %q", args, code, out)
		}
	}
}

func TestDecideTable(t *testing.T) {
	for _, c := range []struct {
		pinned, latest string
		findings       []string
		open           bool
		want           string
	}{
		{"v1", "v1", nil, false, ActionNone},
		{"v1", "v1", nil, true, ActionClose},
		{"v1", "v2", nil, false, ActionCreate},
		{"v1", "v2", nil, true, ActionUpdate},
		{"v1", "v1", []string{"GO-1"}, false, ActionCreate},
		{"v1", "v1", []string{"GO-1"}, true, ActionUpdate},
		{"v2", "v1", nil, false, ActionCreate}, // any difference counts
	} {
		if got, _ := Decide(Input{PinnedTag: c.pinned, LatestTag: c.latest, Findings: c.findings, IssueOpen: c.open}); got != c.want {
			t.Errorf("%+v: got %s, want %s", c, got, c.want)
		}
	}
}

// commentFor runs the command against an open issue whose body is oldBody and
// returns the comment it wrote ("" when none) and the action.
func commentFor(t *testing.T, oldBody string, args ...string) (comment, action string) {
	t.Helper()
	dir := t.TempDir()
	bodyFile := filepath.Join(dir, "issue-body.md")
	commentFile := filepath.Join(dir, "comment.md")
	if err := os.WriteFile(bodyFile, []byte(oldBody), 0o600); err != nil {
		t.Fatal(err)
	}
	args = append(args, "--issue-open=true", "--issue-body-file", bodyFile, "--comment-file", commentFile, "--run-url", "https://example.invalid/run/2")
	code, out, errOut, _ := cli(t, args...)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	got, _ := os.ReadFile(commentFile)
	return string(got), strings.TrimSpace(out)
}

func oldBodyFor(in Input) string { return Body(in) }

func TestCommentOnlyWhenTheResultDiffers(t *testing.T) {
	base := Input{PinnedTag: "v5.6.0-ezop.1", LatestTag: "v5.7.0-ezop.1", LatestURL: notes, PinnedRepo: "o/r"}
	withVuln := base
	withVuln.Findings = []string{"GO-2026-0042"}
	newer := base
	newer.LatestTag = "v5.8.0-ezop.1"

	clean := "testdata/clean.json"
	finding := "testdata/finding.json" // GO-2026-0042 and GO-2026-1234
	common := []string{"--pinned-tag", "v5.6.0-ezop.1", "--latest-url", notes}

	tests := []struct {
		name string
		old  string
		tag  string
		file string
		want []string // substrings of the comment; nil means no comment
	}{
		{"unchanged release and no findings", oldBodyFor(base), "v5.7.0-ezop.1", clean, nil},
		{"new latest release", oldBodyFor(base), "v5.8.0-ezop.1", clean, []string{"`v5.8.0-ezop.1`", "https://example.invalid/run/2"}},
		{"vulnerabilities added", oldBodyFor(base), "v5.7.0-ezop.1", finding, []string{"added", "`GO-2026-0042`", "`GO-2026-1234`"}},
		{"one vulnerability added to another", oldBodyFor(withVuln), "v5.7.0-ezop.1", finding, []string{"added", "`GO-2026-1234`"}},
		{"vulnerabilities removed while the release still differs", oldBodyFor(withVuln), "v5.7.0-ezop.1", clean, []string{"removed", "`GO-2026-0042`"}},
		{"unchanged with a vulnerability", oldBodyFor(Input{PinnedTag: "v5.6.0-ezop.1", LatestTag: "v5.7.0-ezop.1", LatestURL: notes, PinnedRepo: "o/r", Findings: []string{"GO-2026-0042", "GO-2026-1234"}}), "v5.7.0-ezop.1", finding, nil},
		{"older release recorded", oldBodyFor(newer), "v5.7.0-ezop.1", clean, []string{"`v5.7.0-ezop.1`"}},
		{"body without a readable result", "edited by hand", "v5.7.0-ezop.1", clean, []string{"did not record"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"--latest-tag", tc.tag, "--govulncheck", tc.file}, common...)
			got, action := commentFor(t, tc.old, args...)
			if action != "update" {
				t.Fatalf("action %q, want update", action)
			}
			if tc.want == nil {
				if got != "" {
					t.Fatalf("unexpected comment:\n%s", got)
				}
				return
			}
			if got == "" {
				t.Fatal("no comment")
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("comment lacks %q:\n%s", w, got)
				}
			}
		})
	}
}

func TestNoCommentForCreateOrClose(t *testing.T) {
	dir := t.TempDir()
	commentFile := filepath.Join(dir, "comment.md")
	bodyFile := filepath.Join(dir, "issue-body.md")
	if err := os.WriteFile(bodyFile, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := lock(t)
	for _, args := range [][]string{
		{"--pinned-tag", "v5.6.0-ezop.1", "--latest-tag", "v5.7.0-ezop.1", "--latest-url", notes, "--govulncheck", "testdata/clean.json"},
		{"--latest-tag", l.Tag, "--latest-url", notes560, "--govulncheck", "testdata/clean.json", "--issue-open=true"},
	} {
		code, _, _, _ := cli(t, append(args, "--issue-body-file", bodyFile, "--comment-file", commentFile)...)
		if code != 0 {
			t.Fatalf("exit %d", code)
		}
		if _, err := os.Stat(commentFile); err == nil {
			t.Fatalf("a comment was written for %v", args)
		}
	}
}
