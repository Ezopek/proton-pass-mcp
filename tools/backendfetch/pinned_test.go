package main

import (
	"context"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backendlock"
)

// pinned holds the SHA-256 values of the fork release v5.6.0-ezop.2, typed in
// full from its verification record (the executable values equal the raw
// assets proton-cli_{linux,darwin}_{amd64,arm64} and proton-cli_windows_amd64.exe).
var pinned = map[string]struct{ archive, binary string }{
	"darwin/amd64": {
		archive: "46061dc36e60f1e81d1f69b9e7c770c975ec41f5ba1cb75d48e62d2992b4d656",
		binary:  "85c72966ad72acf2b32ad3becd8e303829a24044c4cbfde61959874ad4d61ea2",
	},
	"darwin/arm64": {
		archive: "3169c2faf5f4fff8816a8f4e3b2099155988434420965c64b88847193b20b1f0",
		binary:  "348a99872ec35b1e476e2c4872fdb2030695f23f26c09839cbcf7a6a0afbd389",
	},
	"linux/amd64": {
		archive: "017f8fc0225efb4996f85da67ba556229683ec4c2d455cbdaca279a6d6732c7e",
		binary:  "178f848cbefde5721798607d7431f22b7460c16884abe31db9536b8f9dc43746",
	},
	"windows/amd64": {
		archive: "3c849ca4791c3406145f20c5848471be8d1d7a920cbe44e277106c0a17c681b4",
		binary:  "48acc8b5197f4732c945bc877bd1b6d82e295157d157c3ea21d00f44c7245cc1",
	},
}

// The real archives cannot be used offline, so this proves the two halves
// separately: the embedded lock carries exactly the pinned values, and Fetch
// installs only a member whose hash equals the one its lock carries (here a
// synthetic archive under the embedded asset and member names is refused).
// TestFetchFromThePublicRelease checks the real bytes when opted in.
func TestEmbeddedLockPinsTheReleaseAndFetchEnforcesIt(t *testing.T) {
	lock, err := backendlock.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	for platform, want := range pinned {
		t.Run(platform, func(t *testing.T) {
			p := lock.Platforms[platform]
			if p.ArchiveSHA256 != want.archive || p.BinarySHA256 != want.binary {
				t.Fatalf("lock %+v, pinned %+v", p, want)
			}
			var archive, binary []byte
			if platform != "windows/amd64" { // the tar.gz platforms share one layout
				archive, binary = tarGz(t, linuxEntries()), linuxBinary
			} else {
				archive, binary = zipBytes(t, windowsEntries()), windowsBinary
			}
			// The same layout with the synthetic data is installed under its own lock...
			s := newScenario(t, platform, p.Asset, p.Member, archive, binary)
			if r := fetchOK(t, s); r.BinarySHA256 != s.lock.Platforms[platform].BinarySHA256 {
				t.Fatalf("installed %s, its lock says %s", r.BinarySHA256, s.lock.Platforms[platform].BinarySHA256)
			}
			// ...and refused under the embedded one.
			s2 := newScenario(t, platform, p.Asset, p.Member, archive, binary)
			s2.lock = lock
			if _, err := Fetch(context.Background(), s2.options()); err == nil {
				t.Fatal("synthetic data was accepted under the embedded lock")
			}
			if after := snapshot(t, s2.target); after != "<absent>" {
				t.Fatalf("a refused fetch wrote %s", after)
			}
		})
	}
}
