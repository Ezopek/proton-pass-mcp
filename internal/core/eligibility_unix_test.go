//go:build linux || darwin

// Translations of tests/test_config.py: the core side of H1 (configuration re-read on every call), the Eligibility class (H2) and
// the immutability tests that apply to the Go core's binding. The reader's own defects are in internal/config.

package core_test

import (
	"encoding/json"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/qualification"
)

// gdFakeHost and gdFakeContract are tests/support/fake_contract.py: a synthetic host identity and a contract of discover and
// read.login for the three session types, bound to this platform.
var gdFakeHost = contract.HostIdentity{Product: "host-synthetic", Version: "0-offline"}

func gdFakeContract(modify ...func(*contract.Contract)) *contract.Contract {
	k := &contract.Contract{
		ID:                 "fake-pass-cli-offline-v0",
		SessionTypes:       gdSet("user", "pat", "agent"),
		HostPin:            gdFakeHost,
		PlatformPin:        linuxPin,
		Operations:         gdSet("discover", "read.login"),
		SelectorMap:        map[string]string{"login.username": "username", "login.email": "email", "login.password": "password"},
		StateMap:           map[string]string{"Active": "active", "Trashed": "trashed"},
		CoveredStates:      gdSet("active", "trashed"),
		RestrictionsProved: true,
	}
	for _, m := range modify {
		m(k)
	}
	return k
}

type gdNopPort struct{}

func (gdNopPort) Execute(contract.PortRequest) contract.PortResult { return contract.PortResult{} }

// gdEligibleOptions are the options of the Python harness core: eligible by default; modify changes them.
func gdEligibleOptions(path string, modify ...func(*core.Options)) core.Options {
	host := gdFakeHost
	pin := linuxPin
	o := core.Options{Host: &host, ConfigLocator: path, Port: gdNopPort{}, Contracts: []*contract.Contract{gdFakeContract()}, PlatformPin: &pin}
	for _, m := range modify {
		m(&o)
	}
	return o
}

func gdOneVault(read []string, search, titles bool) map[string]any {
	return configDoc(map[string]any{"work": vaultEntry("V-1", "S-1", search, titles, read, nil)}, "/syn/d1", "user")
}

func gdWriteTemp(t *testing.T, doc any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	writeConfigFile(t, path, doc)
	return path
}

func gdSortedKeys(m map[string]any) []string {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func gdWorkScope(t *testing.T, r core.Receipt) map[string]any {
	t.Helper()
	wantTriple(t, r, core.OK)
	return r["scope"].(map[string]any)["work"].(map[string]any)
}

// ---- H1 ---------------------------------------------------------------------------------------------------------------

// Python: InvalidConfigs.test_H1_unusable_locators_on_a_direct_core (the core part; the Python locators None, bytes and an int
// are not strings).
func TestH1UnusableLocatorsOnADirectCore(t *testing.T) {
	path := gdWriteTemp(t, gdOneVault([]string{"login.password"}, true, false))
	dir := filepath.Dir(path)
	for name, locator := range map[string]string{
		"empty": "", "relative": "config.json", "dot relative": "./config.json", "unnormalized": dir + "/x/../config.json",
		"trailing slash": path + "/", "nul": path + "\x00",
	} {
		t.Run(name, func(t *testing.T) {
			c := core.New(gdEligibleOptions(locator))
			for op, args := range map[string]map[string]any{"status": {}, "discover": {"x": 1}, "read.login": {}} {
				got := triple(c.Call(op, args))
				if got != core.Disabled && got != core.InvalidRequest {
					t.Errorf("%s: %v", op, got)
				}
			}
			wantTriple(t, c.Call("status", map[string]any{}), core.Disabled)
		})
	}
}

// Python: InvalidConfigs.test_H1_permissions_added_and_removed_between_calls_are_honored.
func TestH1PermissionsAddedAndRemovedBetweenCallsAreHonored(t *testing.T) {
	path := gdWriteTemp(t, gdOneVault(nil, false, false))
	c := core.New(gdEligibleOptions(path))
	scope := gdWorkScope(t, c.Call("status", map[string]any{}))
	if ops := scope["operations"].(map[string]any); len(ops) != 0 {
		t.Fatalf("operations %v", ops)
	}
	writeConfigFile(t, path, gdOneVault([]string{"login.email"}, true, false))
	scope = gdWorkScope(t, c.Call("status", map[string]any{}))
	if got := gdSortedKeys(scope["operations"].(map[string]any)); !gdEqualStrings(got, []string{"discover", "read.login"}) {
		t.Fatalf("operations %v", got)
	}
	if got := gdSortedKeys(scope["read"].(map[string]any)); !gdEqualStrings(got, []string{"login.email"}) {
		t.Fatalf("read %v", got)
	}
	writeConfigFile(t, path, gdOneVault([]string{"login.email", "login.password"}, false, true))
	scope = gdWorkScope(t, c.Call("status", map[string]any{}))
	// titles: the alias listings
	if got := gdSortedKeys(scope["operations"].(map[string]any)); !gdEqualStrings(got, []string{"alias.contact_list", "alias.list", "alias.mailboxes", "read.login"}) {
		t.Fatalf("operations %v", got)
	}
	if got := gdSortedKeys(scope["read"].(map[string]any)); !gdEqualStrings(got, []string{"login.email", "login.password"}) || scope["titles"] != true {
		t.Fatalf("read %v titles %v", got, scope["titles"])
	}
	writeConfigFile(t, path, configDoc(map[string]any{"other": vaultEntry("V-9", "S-9", true, false, []string{"login.password"}, nil)}, "/syn/d1", "user"))
	status := c.Call("status", map[string]any{})
	if got := gdSortedKeys(status["scope"].(map[string]any)); !gdEqualStrings(got, []string{"other"}) {
		t.Fatalf("scope %v", got)
	}
}

// Python: InvalidConfigs.test_H1_no_last_good_fallback_and_no_port_use (the port part).
func TestH1NoLastGoodFallbackAndNoPortUse(t *testing.T) {
	path := gdWriteTemp(t, gdOneVault([]string{"login.password"}, true, false))
	port := &forbiddenPort{t: t}
	c := core.New(gdEligibleOptions(path, func(o *core.Options) { o.Port = port }))
	wantTriple(t, c.Call("status", map[string]any{}), core.OK)
	writeConfigRaw(t, path, []byte("{"))
	for i := 0; i < 3; i++ {
		wantTriple(t, c.Call("status", map[string]any{}), core.Disabled)
	}
	if port.calls != 0 {
		t.Fatal("the port was used")
	}
}

// Python: InvalidConfigs.test_H1_locator_is_fixed_for_the_life_of_the_core. A Go Core has no setter at all (its options are
// private); the test shows that a second file next to the locator is never consulted.
func TestH1LocatorIsFixedForTheLifeOfTheCore(t *testing.T) {
	path := gdWriteTemp(t, gdOneVault([]string{"login.password"}, true, false))
	other := filepath.Join(filepath.Dir(path), "other.json")
	writeConfigFile(t, other, configDoc(map[string]any{"other": vaultEntry("V-9", "S-9", true, false, nil, nil)}, "/syn/d1", "user"))
	c := core.New(gdEligibleOptions(path))
	for i := 0; i < 2; i++ {
		status := c.Call("status", map[string]any{})
		if got := gdSortedKeys(status["scope"].(map[string]any)); !gdEqualStrings(got, []string{"work"}) {
			t.Fatalf("scope %v", got)
		}
	}
}

// ---- H2 ---------------------------------------------------------------------------------------------------------------

func gdEligibilityScope(t *testing.T, modify ...func(*core.Options)) map[string]any {
	t.Helper()
	path := gdWriteTemp(t, gdOneVault([]string{"login.password", "login.email"}, true, false))
	return gdWorkScope(t, core.New(gdEligibleOptions(path, modify...)).Call("status", map[string]any{}))
}

func gdOpEnabled(scope map[string]any, op string) bool {
	return scope["operations"].(map[string]any)[op].(map[string]any)["enabled"].(bool)
}

func gdSelectorEnabled(scope map[string]any, selector string) bool {
	return scope["read"].(map[string]any)[selector].(map[string]any)["enabled"].(bool)
}

func gdAssertAll(t *testing.T, scope map[string]any, enabled bool) {
	t.Helper()
	if gdOpEnabled(scope, "discover") != enabled || gdOpEnabled(scope, "read.login") != enabled ||
		gdSelectorEnabled(scope, "login.password") != enabled || gdSelectorEnabled(scope, "login.email") != enabled {
		t.Fatalf("want all %v: %v", enabled, scope)
	}
}

// Python: Eligibility.test_H2_control_fully_eligible_core_shows_enabled.
func TestH2ControlFullyEligibleCoreShowsEnabled(t *testing.T) {
	scope := gdEligibilityScope(t)
	gdAssertAll(t, scope, true)
	if scope["operations"].(map[string]any)["discover"].(map[string]any)["reason_required"] != false {
		t.Fatal("reason_required")
	}
}

// Python: Eligibility.test_H2_missing_host_identity.
func TestH2MissingHostIdentity(t *testing.T) {
	gdAssertAll(t, gdEligibilityScope(t, func(o *core.Options) { o.Host = nil }), false)
}

// Python: Eligibility.test_H2_host_identity_mismatch.
func TestH2HostIdentityMismatch(t *testing.T) {
	gdAssertAll(t, gdEligibilityScope(t, func(o *core.Options) {
		h := contract.HostIdentity{Product: "host-synthetic", Version: "9-other"}
		o.Host = &h
	}), false)
}

// Python: Eligibility.test_H2_platform_pin_mismatch.
func TestH2PlatformPinMismatch(t *testing.T) {
	k := gdFakeContract(func(k *contract.Contract) { k.PlatformPin = [2]string{"nonexistent-os", "nonexistent-machine"} })
	gdAssertAll(t, gdEligibilityScope(t, func(o *core.Options) { o.Contracts = []*contract.Contract{k} }), false)
}

// Python: Eligibility.test_H2_no_port.
func TestH2NoPort(t *testing.T) {
	gdAssertAll(t, gdEligibilityScope(t, func(o *core.Options) { o.Port = nil }), false)
}

// Python: Eligibility.test_H2_no_contract_at_all.
func TestH2NoContractAtAll(t *testing.T) {
	gdAssertAll(t, gdEligibilityScope(t, func(o *core.Options) { o.Contracts = []*contract.Contract{} }), false)
}

// Python: Eligibility.test_H2_two_eligible_contracts.
func TestH2TwoEligibleContracts(t *testing.T) {
	second := gdFakeContract(func(k *contract.Contract) { k.ID = "fake-second-v0" })
	gdAssertAll(t, gdEligibilityScope(t, func(o *core.Options) { o.Contracts = []*contract.Contract{gdFakeContract(), second} }), false)
}

// Python: Eligibility.test_H2_one_ineligible_plus_one_eligible_is_enabled.
func TestH2OneIneligiblePlusOneEligibleIsEnabled(t *testing.T) {
	other := gdFakeContract(func(k *contract.Contract) { k.ID = "fake-other-v0"; k.PlatformPin = [2]string{"x", "y"} })
	gdAssertAll(t, gdEligibilityScope(t, func(o *core.Options) { o.Contracts = []*contract.Contract{other, gdFakeContract()} }), true)
}

// Python: Eligibility.test_H2_session_type_outside_contract_session_types.
func TestH2SessionTypeOutsideContractSessionTypes(t *testing.T) {
	k := gdFakeContract(func(k *contract.Contract) { k.SessionTypes = gdSet("pat") })
	gdAssertAll(t, gdEligibilityScope(t, func(o *core.Options) { o.Contracts = []*contract.Contract{k} }), false)
}

// Python: Eligibility.test_H2_operation_missing_from_contract_disables_only_that_operation.
func TestH2OperationMissingFromContractDisablesOnlyThatOperation(t *testing.T) {
	k := gdFakeContract(func(k *contract.Contract) { k.Operations = gdSet("discover") })
	scope := gdEligibilityScope(t, func(o *core.Options) { o.Contracts = []*contract.Contract{k} })
	if !gdOpEnabled(scope, "discover") || gdOpEnabled(scope, "read.login") || gdSelectorEnabled(scope, "login.password") {
		t.Fatalf("%v", scope)
	}
}

// Python: Eligibility.test_H2_selector_missing_from_contract_map_disables_only_that_selector.
func TestH2SelectorMissingFromContractMapDisablesOnlyThatSelector(t *testing.T) {
	k := gdFakeContract(func(k *contract.Contract) { k.SelectorMap = map[string]string{"login.password": "password"} })
	scope := gdEligibilityScope(t, func(o *core.Options) { o.Contracts = []*contract.Contract{k} })
	if !gdSelectorEnabled(scope, "login.password") || gdSelectorEnabled(scope, "login.email") || !gdOpEnabled(scope, "read.login") {
		t.Fatalf("%v", scope)
	}
}

// Python: Eligibility.test_H2_status_lists_no_ids_paths_or_secrets.
func TestH2StatusListsNoIdsPathsOrSecrets(t *testing.T) {
	path := gdWriteTemp(t, gdOneVault([]string{"login.password", "login.email"}, true, false))
	receipt := core.New(gdEligibleOptions(path)).Call("status", map[string]any{})
	text, _ := json.Marshal(receipt)
	for _, needle := range []string{"V-1", "S-1", "/syn/", "pass-cli", "fake-pass-cli-offline-v0", "host-synthetic"} {
		if strings.Contains(string(text), needle) {
			t.Errorf("%q in the status receipt", needle)
		}
	}
	if got := gdKeysOf(receipt); !gdEqualStrings(got, gdSortedWith(gdReceiptKeys, "scope")) {
		t.Fatalf("keys %v", got)
	}
}

// Python: Eligibility.test_H2_unavailable_status_when_nothing_is_eligible_is_still_ok_and_never_dispatches.
func TestH2UnavailableStatusWhenNothingIsEligibleIsStillOkAndNeverDispatches(t *testing.T) {
	path := gdWriteTemp(t, gdOneVault([]string{"login.password", "login.email"}, true, false))
	port := &forbiddenPort{t: t}
	c := core.New(gdEligibleOptions(path, func(o *core.Options) { o.Host = nil; o.Port = port }))
	wantTriple(t, c.Call("status", map[string]any{}), core.OK)
	if port.calls != 0 {
		t.Fatal("the port was used")
	}
}

// ---- Immutability -----------------------------------------------------------------------------------------------------

// Python: Immutability.test_core_copies_the_contract_sequence. The Go equivalent of a caller that changes the sequence after
// building the core: append (would make two eligible if aliased) and overwrite the element (Python: clear).
func TestCoreCopiesTheContractSequence(t *testing.T) {
	path := gdWriteTemp(t, gdOneVault([]string{"login.password"}, true, false))
	contracts := []*contract.Contract{gdFakeContract()}
	original := contracts
	c := core.New(gdEligibleOptions(path, func(o *core.Options) { o.Contracts = contracts }))
	discoverEnabled := func() bool {
		r := c.Call("status", map[string]any{})
		if r["outcome"] != "ok" {
			return false
		}
		return gdOpEnabled(r["scope"].(map[string]any)["work"].(map[string]any), "discover")
	}
	if !discoverEnabled() {
		t.Fatal("not bound at the start")
	}
	contracts = append(contracts, gdFakeContract(func(k *contract.Contract) { k.ID = "fake-second-v0" })) // would make two eligible if aliased
	if !discoverEnabled() {
		t.Fatal("an appended contract changed the binding")
	}
	_ = contracts
	original[0] = nil // the caller empties its slice (the array the core was given)
	if !discoverEnabled() {
		t.Fatal("core.New keeps the caller's Contracts slice (Python copies it into a tuple); overwriting its elements changes the binding")
	}
}

// Python: Immutability.test_host_identity_and_platform_pin_are_immutable_values. The frozen dataclass half has no Go
// counterpart (HostIdentity is a value type, copied on assignment); the platform half: the pin a core binds against by
// default is this process's own pair.
func TestHostIdentityAndPlatformPinAreImmutableValues(t *testing.T) {
	host := gdFakeHost
	copied := host
	copied.Version = "x"
	if host.Version != "0-offline" {
		t.Fatal("a HostIdentity is shared")
	}
	machine := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	if pin := qualification.PlatformPin(); pin != [2]string{runtime.GOOS, machine} {
		t.Fatalf("platform pin %v", pin)
	}
	// a core built without a pin binds a contract of this platform
	path := gdWriteTemp(t, gdOneVault([]string{"login.password"}, true, false))
	k := gdFakeContract(func(k *contract.Contract) { k.PlatformPin = qualification.PlatformPin() })
	c := core.New(gdEligibleOptions(path, func(o *core.Options) { o.PlatformPin = nil; o.Contracts = []*contract.Contract{k} }))
	if !gdOpEnabled(gdWorkScope(t, c.Call("status", map[string]any{})), "discover") {
		t.Fatal("the default pin is not this platform's")
	}
}

// Python: Immutability.test_status_receipt_is_a_fresh_plain_structure_each_time.
func TestStatusReceiptIsAFreshPlainStructureEachTime(t *testing.T) {
	path := gdWriteTemp(t, gdOneVault([]string{"login.password"}, true, false))
	c := core.New(gdEligibleOptions(path))
	first := c.Call("status", map[string]any{})
	scope := first["scope"].(map[string]any)
	discover := scope["work"].(map[string]any)["operations"].(map[string]any)["discover"].(map[string]any)
	if discover["enabled"] != true { // eligible harness core
		t.Fatalf("%v", discover)
	}
	discover["enabled"] = "MUTATED"
	scope["evil"] = map[string]any{}
	second := c.Call("status", map[string]any{})
	secondScope := second["scope"].(map[string]any)
	if _, has := secondScope["evil"]; has {
		t.Fatal("a mutation of an earlier receipt shows in the next one")
	}
	if secondScope["work"].(map[string]any)["operations"].(map[string]any)["discover"].(map[string]any)["enabled"] != true {
		t.Fatal("the enabled flag was changed")
	}
	// a plain structure: it survives a JSON round trip unchanged
	encoded, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	again, _ := json.Marshal(decoded)
	if string(again) != string(encoded) {
		t.Fatalf("not plain: %s vs %s", encoded, again)
	}
}
