package backendlock

import (
	"strings"
	"testing"

	lockdata "github.com/Ezopek/proton-pass-mcp"
)

// evidence is typed from the verified fork release record for v5.6.0-ezop.1; the lock
// must match it exactly.
type evidenceRow struct{ asset, archive, member, binary string }

var evidence = map[string]evidenceRow{
	"linux/amd64": {
		asset:   "proton-cli_5.6.0-ezop.1_linux_amd64.tar.gz",
		archive: "d9444d96de61656c602c078e2daeada35ebe4b03c1f3a180cd0b7d47040ab59b",
		member:  "proton",
		binary:  "def97a2929ed86dc78e768c220b847db723d24ba84b85c43d77daa4f64e83a29",
	},
	"windows/amd64": {
		asset:   "proton-cli_5.6.0-ezop.1_windows_amd64.zip",
		archive: "1519ac3a1fada2c9f7d02763207595f894307bc5fc9988ce36d38760e5b2f8bd",
		member:  "proton.exe",
		binary:  "032de6023e1f8e41484dbf37e501a28958e920f2c5858eaca0a8c4a8cf1cbef0",
	},
}

func TestEmbeddedLockMatchesTheEvidence(t *testing.T) {
	l, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if l.Repo != "Ezopek/proton-cli" || l.Tag != "v5.6.0-ezop.1" || l.Version != "5.6.0-ezop.1" {
		t.Fatalf("header: repo %q tag %q version %q", l.Repo, l.Tag, l.Version)
	}
	if len(l.Platforms) != len(evidence) {
		t.Fatalf("want %d platforms, got %d", len(evidence), len(l.Platforms))
	}
	for key, want := range evidence {
		got, ok := l.Platforms[key]
		if !ok {
			t.Errorf("%s: missing", key)
			continue
		}
		if got.Asset != want.asset || got.ArchiveSHA256 != want.archive || got.Member != want.member || got.BinarySHA256 != want.binary {
			t.Errorf("%s: lock %+v differs from the evidence %+v", key, got, want)
		}
	}
}

func TestEmbeddedLockNamesNoLauncherAndNoOtherPlatform(t *testing.T) {
	raw := string(lockdata.Data)
	for _, banned := range []string{"proton-cli.exe", "arm64", "darwin", "proton-cli_linux_amd64", "proton-cli_windows_amd64.exe"} {
		if strings.Contains(raw, banned) {
			t.Errorf("backend.lock.json must not mention %q", banned)
		}
	}
}
