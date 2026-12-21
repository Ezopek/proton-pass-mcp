package main

import (
	"context"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/backendlock"
)

// pinned holds the SHA-256 values of the upstream release v5.10.1, typed in
// full from its checksums.txt (the executable values equal the raw
// assets proton-cli_{linux,darwin}_{amd64,arm64} and proton-cli_windows_amd64.exe).
var pinned = map[string]struct{ archive, binary string }{
	"darwin/amd64": {
		archive: "1e47d9219baee02fc90d09268f6823849e13e2ad3c438959aa495fddfeed0503",
		binary:  "f83edec17c35dbd8e19fd69470a7d663c6338af75b2eda4c84d23a269b65334a",
	},
	"darwin/arm64": {
		archive: "db4c7144b50058eb36b7346bb0d625b40ec698c105783499b504553474cc44e8",
		binary:  "688bda8586f175419f83abe412d9e26abf0712d761a7779350ca14514f1b6478",
	},
	"linux/amd64": {
		archive: "8f99873cc97515a0edbe05bb619b91f985e6a39123a89315df8ef4795dbe88d8",
		binary:  "ec514b6b7c21a914c6aac585732d619cd0b51796a79fb76283d67a948254c49b",
	},
	"windows/amd64": {
		archive: "f3cda6ecf447d5f012c8f3ef3df6397d87a852c8f794d0dfc94f508373f38a30",
		binary:  "81d1b355b1418764bc298604dffe56ad1afd0fcd7b5b067917599b730f8254f5",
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
