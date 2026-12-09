// Package qualification holds executable and version facts plus an honest capability descriptor.
// It qualifies nothing: no capability contract is built, no operation is supported, no restriction is
// proved and no error class is recorded. The vendor claim is supplied by the controller and unverified.
// The only function that executes anything is ProbeVersion, through the runner's pinned `--version`
// method; everything else only stats, hashes or compares.
//
// The runner is not imported: the three things this package needs from it (the executable check, the
// hash, a runner that probes the version) arrive in a Host, which the program binds to the real runner.
//
// Port of the Python server's qualification.py.
package qualification

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

// maxVersionOutput bounds what ParseVersionOutput looks at.
const maxVersionOutput = 256

// versionLine is the exact shape observed from the real vendor binary:
// "Proton Pass CLI 2.6.0 (8bcac4c)\n". Anything else is unknown.
var versionLine = regexp.MustCompile(`^Proton Pass CLI ([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}) \(([0-9a-f]{7,40})\)\n$`)

// UnqualifiedClasses are the classes the descriptor says nothing is qualified for.
var UnqualifiedClasses = []string{"service", "session", "selector", "share_confinement", "list_visibility", "host",
	"error_classes", "containment"}

// ReleaseClaim is a vendor claim about one release asset.
type ReleaseClaim struct {
	Channel, Version, System, Machine, URL, SHA256, Source string
	Verified                                               bool
}

// VendorClaims is the one controller-supplied claim, unverified.
var VendorClaims = []ReleaseClaim{{
	Channel: "stable", Version: "2.6.0", System: "linux", Machine: "x86_64",
	URL:    "https://proton.me/download/pass-cli/2.6.0/pass-cli-linux-x86_64",
	SHA256: "36e5657688297cff66f66eef1db28528013be5387fecad2200a5cd4a904cb781",
	Source: "controller-supplied versions.json, not executed", Verified: false,
}}

// ExecutableFacts are what was observed of one file.
type ExecutableFacts struct {
	Path   string
	Size   int64
	SHA256 string
}

// Compatibility is the comparison of facts with the claims.
type Compatibility struct {
	Status         string // "matches_vendor_claim" | "incompatible" | "unknown"
	Reasons        []string
	Claim          *ReleaseClaim
	LiveCapability bool
}

// CandidateProposal is an lstat-only look at one fixed location.
type CandidateProposal struct {
	Path     string
	State    string // "absent" | "regular_file" | "symlink" | "other"
	Executed bool
}

// VersionProber runs the pinned executable with `--version`.
type VersionProber interface {
	ProbeVersion() contract.ProcessOutcome
}

// Host is what the program binds to the runner.
type Host struct {
	// CheckExecutableFile refuses an unusable executable path with an error that carries only a code.
	CheckExecutableFile func(path string) error
	// HashAndStat returns the SHA-256 (lowercase hex) and the size of the file.
	HashAndStat func(path string) (digest string, size int64, err error)
	// NewRunner builds the runner for one executable, session directory and hash pin.
	NewRunner func(path, sessionDirectory, pin string) (VersionProber, error)
}

// InspectExecutable observes one named executable: size and SHA-256. Nothing is executed.
func InspectExecutable(h Host, path string) (ExecutableFacts, error) {
	if err := h.CheckExecutableFile(path); err != nil {
		return ExecutableFacts{}, err
	}
	digest, size, err := h.HashAndStat(path)
	if err != nil {
		return ExecutableFacts{}, err
	}
	return ExecutableFacts{Path: path, Size: size, SHA256: digest}, nil
}

// Version is the version and commit of a recognised `--version` output.
type Version struct{ Version, Commit string }

// ParseVersionOutput accepts exactly "Proton Pass CLI <d.d.d> (<7-40 lowercase hex>)\n" (ASCII, at most
// 256 bytes) and reports whether it did.
func ParseVersionOutput(raw []byte) (Version, bool) {
	if len(raw) > maxVersionOutput {
		return Version{}, false
	}
	for _, b := range raw {
		if b >= 0x80 {
			return Version{}, false
		}
	}
	m := versionLine.FindStringSubmatch(string(raw))
	if m == nil {
		return Version{}, false
	}
	return Version{m[1], m[2]}, true
}

// ProbeVersion runs the executable with `--version` inside the caller's private session directory and
// returns its stdout only for exit code 0; every other outcome is nil. The caller must have compared
// facts.SHA256 with the vendor manifest first: this executes the file.
func ProbeVersion(h Host, facts ExecutableFacts, sessionDirectory string) []byte {
	runner, err := h.NewRunner(facts.Path, sessionDirectory, facts.SHA256)
	if err != nil {
		return nil
	}
	out := runner.ProbeVersion()
	if out.Termination == contract.Exited && out.ExitCode != nil && *out.ExitCode == 0 {
		if out.Stdout == nil {
			return []byte{}
		}
		return out.Stdout
	}
	return nil
}

// PlatformPin is the (system, machine) pair of this process, as the Python server names it.
func PlatformPin() [2]string {
	machine := runtime.GOARCH
	switch machine {
	case "amd64":
		machine = "x86_64"
	case "arm64":
		machine = "aarch64"
	case "386":
		machine = "i686"
	}
	return [2]string{runtime.GOOS, machine}
}

// Evaluate compares observed facts with vendor claims. A match is consistency with an unverified
// claim, nothing more. A nil pin means this process's platform; nil claims mean no claims.
func Evaluate(facts ExecutableFacts, versionOutput []byte, pin *[2]string, claims []ReleaseClaim) Compatibility {
	p := PlatformPin()
	if pin != nil {
		p = *pin
	}
	var relevant []ReleaseClaim
	for _, c := range claims {
		if c.System == p[0] && c.Machine == p[1] {
			relevant = append(relevant, c)
		}
	}
	if len(relevant) == 0 {
		return Compatibility{Status: "unknown", Reasons: []string{"no_claim_for_platform"}}
	}
	parsed, ok := ParseVersionOutput(versionOutput)
	if !ok {
		return Compatibility{Status: "unknown", Reasons: []string{"version_output_not_recognized"}}
	}
	same := false
	for i := range relevant {
		if relevant[i].Version != parsed.Version {
			continue
		}
		same = true
		if relevant[i].SHA256 == facts.SHA256 {
			claim := relevant[i]
			return Compatibility{Status: "matches_vendor_claim", Reasons: []string{}, Claim: &claim}
		}
	}
	if !same {
		return Compatibility{Status: "incompatible", Reasons: []string{"version_not_claimed"}}
	}
	return Compatibility{Status: "incompatible", Reasons: []string{"sha256_differs_from_claim"}}
}

// ErrHomeUnusable is returned for a home that is not an absolute, normalized path.
var ErrHomeUnusable = errors.New("home_unusable")

// ProposeCandidates is an lstat-only look at two fixed locations. It never hashes, executes or reads
// PATH. Only the final path component is lstat-ed.
func ProposeCandidates(home string) ([]CandidateProposal, error) {
	if home == "" || !strings.HasPrefix(home, "/") || strings.HasPrefix(home, "//") || strings.ContainsRune(home, 0) ||
		filepath.Clean(home) != home {
		return nil, ErrHomeUnusable
	}
	var out []CandidateProposal
	for _, path := range []string{filepath.Join(home, ".local", "bin", "pass-cli"), "/usr/local/bin/pass-cli"} {
		state := "absent"
		info, err := os.Lstat(path)
		switch {
		case err == nil && info.Mode()&os.ModeSymlink != 0:
			state = "symlink"
		case err == nil && info.Mode().IsRegular():
			state = "regular_file"
		case err == nil:
			state = "other"
		case errors.Is(err, os.ErrNotExist), isNotDir(err):
			state = "absent"
		default:
			state = "other"
		}
		out = append(out, CandidateProposal{Path: path, State: state})
	}
	return out, nil
}

// Describe is a plain, fresh map that keeps three different statements apart.
func Describe(facts *ExecutableFacts, compat *Compatibility) map[string]any {
	match := facts != nil && compat != nil && compat.Status == "matches_vendor_claim" &&
		compat.Claim != nil && compat.Claim.SHA256 == facts.SHA256
	var digest any
	if facts != nil {
		digest = facts.SHA256
	}
	return map[string]any{
		"synthetic_process_runner": map[string]any{
			"implemented":                            true,
			"contained":                              false,
			"process_group_only":                     true,
			"proven_with_synthetic_executables_only": true,
		},
		"official_executable": map[string]any{
			"observed": facts != nil, "sha256": digest, "vendor_claim_match": match, "version_verified": false,
		},
		"operation_contract": map[string]any{
			"status": "unqualified", "contract": nil, "operations": []any{}, "restrictions_proved": false,
			"error_classes": []any{}, "unqualified": append([]string(nil), UnqualifiedClasses...),
		},
	}
}
