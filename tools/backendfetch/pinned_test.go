package main

import (
	"context"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backendlock"
)

// pinned holds the SHA-256 values of the fork release v5.6.0-ezop.1, typed in
// full from its verification record (the executable values equal the raw
// assets proton-cli_{linux,darwin}_{amd64,arm64} and proton-cli_windows_amd64.exe).
var pinned = map[string]struct{ archive, binary string }{
	"darwin/amd64": {
		archive: "4a110dd7a29e0267e52635a8ba4c38ca1c2a76801a62e7b813021b356bcf718d",
		binary:  "a3ba7882d828bd64c852fe6faa55653206ce75fcd7631bbaaa8232b04d3b8a0d",
	},
	"darwin/arm64": {
		archive: "1cec041c9b717f02848aec07efdfeb5914647eea369eb64c08760bbbb7bc3c73",
		binary:  "a94513f8e3e501ac80be0702a6575cd543d8289aafbc4209f30b1946f439173c",
	},
	"linux/amd64": {
		archive: "d9444d96de61656c602c078e2daeada35ebe4b03c1f3a180cd0b7d47040ab59b",
		binary:  "def97a2929ed86dc78e768c220b847db723d24ba84b85c43d77daa4f64e83a29",
	},
	"windows/amd64": {
		archive: "1519ac3a1fada2c9f7d02763207595f894307bc5fc9988ce36d38760e5b2f8bd",
		binary:  "032de6023e1f8e41484dbf37e501a28958e920f2c5858eaca0a8c4a8cf1cbef0",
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
