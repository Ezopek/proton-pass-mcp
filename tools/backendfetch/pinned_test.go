package main

import (
	"context"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backendlock"
)

// pinned holds the SHA-256 values of the upstream release v5.8.1, typed in
// full from its checksums.txt (the executable values equal the raw
// assets proton-cli_{linux,darwin}_{amd64,arm64} and proton-cli_windows_amd64.exe).
var pinned = map[string]struct{ archive, binary string }{
	"darwin/amd64": {
		archive: "6e430e32fdaeec789adc3c5d9d560e2c9e81fbc892ef960898b2036d1632dcae",
		binary:  "3a4db53787c4004f8199dc7f3602a2481fe88c7f57810e155e7445eb7484c9ca",
	},
	"darwin/arm64": {
		archive: "2ea1233d4143c2a6f47da38041204d934d1374f8e5da6b10e7566ef8ecf0b782",
		binary:  "f796983a95acff62266a5e0588d2bfaedbbd9a82a69fa285c37e42fae2659997",
	},
	"linux/amd64": {
		archive: "5a4c820da0bbb69233a057a8c3acc52ffa5110ed3950d35b4d0f7dd0cbfc311b",
		binary:  "84f208e5c978e30bb2c39f1bd4d5a350615cedfd37f16bc466eb66c340c3c3aa",
	},
	"windows/amd64": {
		archive: "a983e0fa9cd0de41cfd2431a628f57ff66daf3bf1e1d4ecf2dca671d3910d002",
		binary:  "3f4a0e4a604a19f069874929d64b3c8049f32ed9497ee4f8000c5ff8d8301a29",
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
