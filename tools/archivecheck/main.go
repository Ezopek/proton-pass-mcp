// Command archivecheck checks the release archives that scripts/release.sh wrote:
//
//	archivecheck --version X.Y.Z DIR
//
// It fails unless DIR holds exactly the two archives and SHA256SUMS, SHA256SUMS
// covers both archives and matches them, each archive holds exactly the expected
// files under one top directory, the Backend in it is the file the lock pins,
// and the Windows THIRD_PARTY_NOTICES names the modules that only that
// Backend carries.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"

	"github.com/Ezopek/proton-pass-mcp/internal/backendlock"
)

var versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)

func main() {
	lock, err := backendlock.Embedded()
	if err != nil {
		fmt.Fprintf(os.Stderr, "archivecheck: %v\n", err)
		os.Exit(1)
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, lock))
}

func run(args []string, stdout, stderr io.Writer, lock *backendlock.Lock) int {
	fs := flag.NewFlagSet("archivecheck", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	version := fs.String("version", "", "release version, without a leading v")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 || !versionRE.MatchString(*version) {
		_, _ = fmt.Fprintln(stderr, "usage: archivecheck --version X.Y.Z DIR")
		return 2
	}
	if err := Check(fs.Arg(0), *version, lock); err != nil {
		_, _ = fmt.Fprintf(stderr, "archivecheck: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "archivecheck: the archives and SHA256SUMS are as expected")
	return 0
}
