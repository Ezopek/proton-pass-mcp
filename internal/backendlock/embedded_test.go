package backendlock

import (
	"strings"
	"testing"

	lockdata "github.com/Ezopek/proton-pass-mcp"
)

// evidence is typed from the verified fork release record for v5.6.0-ezop.2; the lock
// must match it exactly.
type evidenceRow struct{ asset, archive, member, binary string }

var evidence = map[string]evidenceRow{
	"darwin/amd64": {
		asset:   "proton-cli_5.6.0-ezop.2_darwin_amd64.tar.gz",
		archive: "46061dc36e60f1e81d1f69b9e7c770c975ec41f5ba1cb75d48e62d2992b4d656",
		member:  "proton",
		binary:  "85c72966ad72acf2b32ad3becd8e303829a24044c4cbfde61959874ad4d61ea2",
	},
	"darwin/arm64": {
		asset:   "proton-cli_5.6.0-ezop.2_darwin_arm64.tar.gz",
		archive: "3169c2faf5f4fff8816a8f4e3b2099155988434420965c64b88847193b20b1f0",
		member:  "proton",
		binary:  "348a99872ec35b1e476e2c4872fdb2030695f23f26c09839cbcf7a6a0afbd389",
	},
	"linux/amd64": {
		asset:   "proton-cli_5.6.0-ezop.2_linux_amd64.tar.gz",
		archive: "017f8fc0225efb4996f85da67ba556229683ec4c2d455cbdaca279a6d6732c7e",
		member:  "proton",
		binary:  "178f848cbefde5721798607d7431f22b7460c16884abe31db9536b8f9dc43746",
	},
	"windows/amd64": {
		asset:   "proton-cli_5.6.0-ezop.2_windows_amd64.zip",
		archive: "3c849ca4791c3406145f20c5848471be8d1d7a920cbe44e277106c0a17c681b4",
		member:  "proton.exe",
		binary:  "48acc8b5197f4732c945bc877bd1b6d82e295157d157c3ea21d00f44c7245cc1",
	},
}

func TestEmbeddedLockMatchesTheEvidence(t *testing.T) {
	l, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if l.Repo != "Ezopek/proton-cli" || l.Tag != "v5.6.0-ezop.2" || l.Version != "5.6.0-ezop.2" {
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
	for _, banned := range []string{"proton-cli.exe", "linux/arm64", "windows/arm64", "linux_arm64", "windows_arm64", "proton-cli_linux_amd64", "proton-cli_windows_amd64.exe"} {
		if strings.Contains(raw, banned) {
			t.Errorf("backend.lock.json must not mention %q", banned)
		}
	}
}
