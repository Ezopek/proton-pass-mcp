package qualification

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
)

const (
	vendorSHA       = "36e5657688297cff66f66eef1db28528013be5387fecad2200a5cd4a904cb781"
	realVersion     = "Proton Pass CLI 2.6.0 (8bcac4c)\n"
	sentinelVersion = "Proton Pass CLI 1.2.3 (abcdef0)\n"
)

var pinX86 = &[2]string{"linux", "x86_64"}

func synthetic(sha string) ReleaseClaim {
	return ReleaseClaim{"synthetic", "1.2.3", "linux", "x86_64", "https://example.invalid/sentinel", sha, "synthetic test claim", false}
}

func TestExactlyTheControllerSuppliedClaimAndItIsUnverified(t *testing.T) {
	if len(VendorClaims) != 1 {
		t.Fatal("want one claim")
	}
	c := VendorClaims[0]
	want := ReleaseClaim{"stable", "2.6.0", "linux", "x86_64", "https://proton.me/download/pass-cli/2.6.0/pass-cli-linux-x86_64",
		vendorSHA, "controller-supplied versions.json, not executed", false}
	if c != want {
		t.Fatalf("claim = %+v", c)
	}
}

func TestTheRealObservedOutputParses(t *testing.T) {
	v, ok := ParseVersionOutput([]byte(realVersion))
	if !ok || v != (Version{"2.6.0", "8bcac4c"}) {
		t.Fatalf("got %v %v", v, ok)
	}
}

func TestBoundariesOfTheAcceptedGrammar(t *testing.T) {
	for raw, want := range map[string]Version{
		"Proton Pass CLI 0.0.0 (0123456)\n":                                   {"0.0.0", "0123456"},
		"Proton Pass CLI 1234.5678.9012 (" + strings.Repeat("a1", 20) + ")\n": {"1234.5678.9012", strings.Repeat("a1", 20)},
		sentinelVersion: {"1.2.3", "abcdef0"},
	} {
		if v, ok := ParseVersionOutput([]byte(raw)); !ok || v != want {
			t.Errorf("%q: %v %v", raw, v, ok)
		}
	}
}

func TestNearNamesAndMalformedOutputAreUnknown(t *testing.T) {
	cases := []string{
		"Proton Pass CLl 2.6.0 (8bcac4c)\n", "proton pass cli 2.6.0 (8bcac4c)\n", "Proton  Pass CLI 2.6.0 (8bcac4c)\n",
		"Proton Pass CLI2.6.0 (8bcac4c)\n", "Proton Pass CLI  2.6.0 (8bcac4c)\n", " Proton Pass CLI 2.6.0 (8bcac4c)\n",
		"Proton Pass 2.6.0 (8bcac4c)\n", "Proton Pass CLI v2.6.0 (8bcac4c)\n", "pass-cli 2.6.0\n", "sentinel 1.2.3\n", "a 1.2.3\n",
		"", "\n", "Proton Pass CLI 2.6.0 (8bcac4c)", "Proton Pass CLI 2.6.0 (8bcac4c)\r\n", "Proton Pass CLI 2.6.0\n",
		"Proton Pass CLI 2.6.0 ()\n", "Proton Pass CLI 2.6.0 (8bcac4)\n", "Proton Pass CLI 2.6.0 (" + strings.Repeat("a", 41) + ")\n",
		"Proton Pass CLI 2.6.0 (8BCAC4C)\n", "Proton Pass CLI 2.6.0 (8bcac4g)\n", "Proton Pass CLI 2.6.0 8bcac4c\n",
		"Proton Pass CLI 2.6.0 (8bcac4c\n", "Proton Pass CLI 2.6.0 8bcac4c)\n", "Proton Pass CLI 2.6.0 (8bcac4c) extra\n",
		"Proton Pass CLI 2.6.0 (8bcac4c)\n\n", realVersion + realVersion, "Proton Pass CLI 2.6 (8bcac4c)\n",
		"Proton Pass CLI 2.6.0.1 (8bcac4c)\n", "Proton Pass CLI 2.6.0-beta (8bcac4c)\n", "Proton Pass CLI 12345.6.0 (8bcac4c)\n",
		"Proton Pass CLI 2.6.\xff0 (8bcac4c)\n", "Proton Pass CLI ٢.6.0 (8bcac4c)\n", "Proton Pass CLI ２.6.0 (8bcac4c)\n",
		"Proton Pass CLI 2.6.0 (" + strings.Repeat("a", 300) + ")\n",
	}
	for _, raw := range cases {
		if v, ok := ParseVersionOutput([]byte(raw)); ok {
			t.Errorf("%q parsed as %v", raw, v)
		}
	}
	if _, ok := ParseVersionOutput(nil); ok {
		t.Error("nil parsed")
	}
}

// fake host: the executable "exists" when the path is in files.
type fakeRunner struct{ out contract.ProcessOutcome }

func (f fakeRunner) ProbeVersion() contract.ProcessOutcome { return f.out }

func fakeHost(t *testing.T) (Host, string) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "sentinel")
	if err := os.WriteFile(exe, []byte("synthetic"), 0o700); err != nil {
		t.Fatal(err)
	}
	return Host{
		CheckExecutableFile: func(p string) error {
			if p != exe {
				return errors.New("path_unusable")
			}
			return nil
		},
		HashAndStat: func(p string) (string, int64, error) {
			b, err := os.ReadFile(p)
			if err != nil {
				return "", 0, err
			}
			s := sha256.Sum256(b)
			return hex.EncodeToString(s[:]), int64(len(b)), nil
		},
	}, exe
}

func TestInspectObservesSizeAndHashAndRefusesUnusablePaths(t *testing.T) {
	h, exe := fakeHost(t)
	f, err := InspectExecutable(h, exe)
	if err != nil || f.Path != exe || f.Size != 9 || len(f.SHA256) != 64 {
		t.Fatalf("%+v %v", f, err)
	}
	for _, p := range []string{"sentinel", "", filepath.Join(filepath.Dir(exe), "missing")} {
		if _, err := InspectExecutable(h, p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestProbeReturnsStdoutOnlyForExitZero(t *testing.T) {
	h, exe := fakeHost(t)
	facts, _ := InspectExecutable(h, exe)
	zero, one := 0, 1
	for name, c := range map[string]struct {
		out  contract.ProcessOutcome
		want []byte
	}{
		"exit 0":      {contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &zero, Stdout: []byte(sentinelVersion)}, []byte(sentinelVersion)},
		"exit 1":      {contract.ProcessOutcome{Termination: contract.Exited, ExitCode: &one, Stdout: []byte("x")}, nil},
		"timeout":     {contract.ProcessOutcome{Termination: contract.Timeout, Stdout: []byte("x")}, nil},
		"limit":       {contract.ProcessOutcome{Termination: contract.Limit, ExitCode: &zero}, nil},
		"no code":     {contract.ProcessOutcome{Termination: contract.Exited}, nil},
		"not spawned": {contract.ProcessOutcome{Termination: contract.SpawnFailed}, nil},
	} {
		h.NewRunner = func(path, dir, pin string) (VersionProber, error) {
			if path != exe || pin != facts.SHA256 || dir != "/session" {
				t.Errorf("%s: runner built with %q %q %q", name, path, dir, pin)
			}
			return fakeRunner{c.out}, nil
		}
		if got := ProbeVersion(h, facts, "/session"); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q want %q", name, got, c.want)
		}
	}
	h.NewRunner = func(string, string, string) (VersionProber, error) { return nil, errors.New("refused") }
	if got := ProbeVersion(h, facts, "/session"); got != nil {
		t.Errorf("refused runner gave %q", got)
	}
}

func TestMatchMeansConsistentWithAnUnverifiedClaimOnly(t *testing.T) {
	claim := synthetic(strings.Repeat("a", 64))
	facts := ExecutableFacts{"/x", 1, strings.Repeat("a", 64)}
	r := Evaluate(facts, []byte(sentinelVersion), pinX86, []ReleaseClaim{claim})
	if r.Status != "matches_vendor_claim" || len(r.Reasons) != 0 || r.Claim == nil || *r.Claim != claim || r.LiveCapability {
		t.Fatalf("%+v", r)
	}
	if r.Claim.Verified {
		t.Fatal("claim verified")
	}
}

func TestMismatchesAreIncompatibleAndUnrecognizedInputIsUnknown(t *testing.T) {
	sha := strings.Repeat("a", 64)
	facts := ExecutableFacts{"/x", 1, sha}
	claim := synthetic(sha)
	cases := map[string]struct {
		out    []byte
		pin    *[2]string
		claims []ReleaseClaim
		status string
		reason string
	}{
		"other version":         {[]byte("Proton Pass CLI 9.9.9 (abcdef0)\n"), pinX86, []ReleaseClaim{claim}, "incompatible", "version_not_claimed"},
		"other hash":            {[]byte(sentinelVersion), pinX86, []ReleaseClaim{synthetic(strings.Repeat("0", 64))}, "incompatible", "sha256_differs_from_claim"},
		"unparsable":            {[]byte("Proton Pass CLI one\n"), pinX86, []ReleaseClaim{claim}, "unknown", "version_output_not_recognized"},
		"old shape":             {[]byte("sentinel 1.2.3\n"), pinX86, []ReleaseClaim{claim}, "unknown", "version_output_not_recognized"},
		"none output":           {nil, pinX86, []ReleaseClaim{claim}, "unknown", "version_output_not_recognized"},
		"no claim for platform": {[]byte(sentinelVersion), &[2]string{"linux", "aarch64"}, []ReleaseClaim{claim}, "unknown", "no_claim_for_platform"},
		"no claims":             {[]byte(sentinelVersion), pinX86, nil, "unknown", "no_claim_for_platform"},
	}
	for name, c := range cases {
		r := Evaluate(facts, c.out, c.pin, c.claims)
		if r.Status != c.status || !reflect.DeepEqual(r.Reasons, []string{c.reason}) || r.Claim != nil || r.LiveCapability {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestTheVendorClaimMatchesOnlyItsOwnDigestVersionAndPlatform(t *testing.T) {
	facts := ExecutableFacts{"/synthetic/pass-cli", 1, vendorSHA}
	r := Evaluate(facts, []byte(realVersion), pinX86, VendorClaims)
	if r.Status != "matches_vendor_claim" || r.Claim == nil || *r.Claim != VendorClaims[0] || r.LiveCapability {
		t.Fatalf("%+v", r)
	}
	if got := Evaluate(facts, []byte(realVersion), &[2]string{"linux", "aarch64"}, VendorClaims).Status; got != "unknown" {
		t.Errorf("aarch64: %s", got)
	}
	other := ExecutableFacts{"/x", 1, strings.Repeat("1", 64)}
	if r := Evaluate(other, []byte(realVersion), pinX86, VendorClaims); r.Status != "incompatible" || r.Reasons[0] != "sha256_differs_from_claim" {
		t.Errorf("other digest: %+v", r)
	}
	for _, v := range []string{"Proton Pass CLI 2.5.1 (8bcac4c)\n", "Proton Pass CLI 2.6.1 (8bcac4c)\n"} {
		if r := Evaluate(facts, []byte(v), pinX86, VendorClaims); r.Status != "incompatible" || r.Reasons[0] != "version_not_claimed" {
			t.Errorf("%q: %+v", v, r)
		}
	}
	for _, raw := range []string{"Proton Pass CLI 2.6.0 (8bcac4c)", "Proton Pass CLI 2.6.0 (8bcac4c)\r\n", "Proton Pass CLI 2.6.0\n", "proton pass cli 2.6.0 (8bcac4c)\n"} {
		if r := Evaluate(facts, []byte(raw), pinX86, VendorClaims); r.Status != "unknown" {
			t.Errorf("%q matched: %+v", raw, r)
		}
	}
	d := Describe(&facts, &r)
	if !reflect.DeepEqual(d["official_executable"], map[string]any{"observed": true, "sha256": vendorSHA, "vendor_claim_match": true, "version_verified": false}) {
		t.Errorf("%v", d["official_executable"])
	}
}

func TestDefaultPlatformPinComesFromThisProcess(t *testing.T) {
	facts := ExecutableFacts{"/x", 1, strings.Repeat("1", 64)}
	got := Evaluate(facts, []byte(realVersion), nil, VendorClaims)
	if p := PlatformPin(); p == [2]string{"linux", "x86_64"} {
		if got.Status != "incompatible" {
			t.Errorf("%+v", got)
		}
	} else if got.Status != "unknown" {
		t.Errorf("%+v", got)
	}
}

func TestLstatOnlyStatesOverExactlyTwoFixedPaths(t *testing.T) {
	skipOffLinux(t)
	home := t.TempDir()
	bin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(bin, "pass-cli")
	p, err := ProposeCandidates(home)
	if err != nil || len(p) != 2 || p[0].Path != target || p[1].Path != "/usr/local/bin/pass-cli" || p[0].State != "absent" {
		t.Fatalf("%+v %v", p, err)
	}
	for name, c := range map[string]struct {
		make  func()
		state string
	}{
		"regular":          {func() { os.WriteFile(target, nil, 0o600) }, "regular_file"},
		"dangling symlink": {func() { os.Symlink(filepath.Join(home, "nowhere"), target) }, "symlink"},
		"directory":        {func() { os.Mkdir(target, 0o700) }, "other"},
	} {
		os.RemoveAll(target)
		c.make()
		p, _ := ProposeCandidates(home)
		if p[0].State != c.state || p[0].Executed {
			t.Errorf("%s: %+v", name, p[0])
		}
	}
}

func TestAPathComponentThatIsAFileMakesTheCandidateAbsent(t *testing.T) {
	skipOffLinux(t)
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, ".local"), []byte("x"), 0o600)
	p, _ := ProposeCandidates(home)
	if p[0].State != "absent" {
		t.Fatalf("%+v", p[0])
	}
}

func TestHomeMustBeAnAbsoluteNormalizedString(t *testing.T) {
	home := t.TempDir()
	for _, bad := range []string{"", "relative", home + "/", home + "/../home", "/a\x00b", "//x"} {
		if _, err := ProposeCandidates(bad); !errors.Is(err, ErrHomeUnusable) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func assertHonest(t *testing.T, d map[string]any) {
	t.Helper()
	oc := d["operation_contract"].(map[string]any)
	if oc["status"] != "unqualified" || oc["contract"] != nil || len(oc["operations"].([]any)) != 0 || oc["restrictions_proved"] != false ||
		len(oc["error_classes"].([]any)) != 0 || len(oc["unqualified"].([]string)) != 8 {
		t.Errorf("%v", oc)
	}
	if !reflect.DeepEqual(d["synthetic_process_runner"], map[string]any{"implemented": true, "contained": false,
		"process_group_only": true, "proven_with_synthetic_executables_only": true}) {
		t.Errorf("%v", d["synthetic_process_runner"])
	}
}

func TestDefaultDescriptorIsPlainAndFresh(t *testing.T) {
	d := Describe(nil, nil)
	assertHonest(t, d)
	if !reflect.DeepEqual(d["official_executable"], map[string]any{"observed": false, "sha256": nil, "vendor_claim_match": false, "version_verified": false}) {
		t.Errorf("%v", d["official_executable"])
	}
	if _, err := json.Marshal(d); err != nil || len(d) != 3 {
		t.Errorf("%v %d", err, len(d))
	}
	d["operation_contract"].(map[string]any)["unqualified"].([]string)[0] = "x"
	if UnqualifiedClasses[0] != "service" {
		t.Error("the descriptor shares the class list")
	}
}

func TestAMatchComputedForAnotherDigestIsNotAttributedToTheseFacts(t *testing.T) {
	a := ExecutableFacts{"/a", 1, strings.Repeat("a", 64)}
	matched := Evaluate(a, []byte(sentinelVersion), pinX86, []ReleaseClaim{synthetic(a.SHA256)})
	if matched.Status != "matches_vendor_claim" {
		t.Fatal(matched)
	}
	b := ExecutableFacts{"/b", 1, strings.Repeat("b", 64)}
	if Describe(&b, &matched)["official_executable"].(map[string]any)["vendor_claim_match"] != false {
		t.Error("attributed to another file")
	}
	if Describe(&a, &matched)["official_executable"].(map[string]any)["vendor_claim_match"] != true {
		t.Error("own match lost")
	}
	assertHonest(t, Describe(&a, &matched))
	unknown := Evaluate(a, []byte("???"), pinX86, []ReleaseClaim{synthetic(a.SHA256)})
	if Describe(&a, &unknown)["official_executable"].(map[string]any)["vendor_claim_match"] != false {
		t.Error("unknown matched")
	}
}

func TestAMatchWithoutFactsIsNotReportedAsObserved(t *testing.T) {
	c := Compatibility{Status: "matches_vendor_claim", Claim: &VendorClaims[0]}
	if !reflect.DeepEqual(Describe(nil, &c)["official_executable"], map[string]any{"observed": false, "sha256": nil, "vendor_claim_match": false, "version_verified": false}) {
		t.Error("observed without facts")
	}
}

// skipOffLinux: these tests drive POSIX paths and the Linux platform pin; the Windows job runs the
// OS-independent tests until Windows support (G11).
func skipOffLinux(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only until Windows support")
	}
}
