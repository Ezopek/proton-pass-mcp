package main

import (
	"os"
	"strings"
	"testing"
)

// The release workflow is read as text: it must create a draft only, attest the archives,
// and use GitHub-hosted runners only.
func TestReleaseWorkflow(t *testing.T) {
	b, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	w := string(b)
	for _, must := range []string{
		"gh release create", "--draft", "actions/attest-build-provenance@", "subject-path:",
		"attestations: write", "id-token: write", "runs-on: ubuntu-24.04",
	} {
		if !strings.Contains(w, must) {
			t.Errorf("release.yml lacks %q", must)
		}
	}
	for _, mustNot := range []string{"self-hosted", "--latest", "--draft=false", "gh release edit", "gh release upload", "pull_request_target"} {
		if strings.Contains(w, mustNot) {
			t.Errorf("release.yml has %q", mustNot)
		}
	}
	if strings.Count(w, "gh release") != 1 {
		t.Error("release.yml runs more than the one `gh release create`")
	}
}
