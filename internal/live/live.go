// Package live is the host boundary of the core: the evidence-bound capability contract of the
// community backend (the fork release v5.6.0-ezop.2), the pin of its binary, and the lazy port that
// builds one runner and one adapter per (executable, session directory) and hands the core's requests
// to the adapter.
//
// The runner and the adapter are not imported here. They arrive through RunnerFactory and
// AdapterFactory, so that this package stays pure and the program binds the real ones.
//
// Port of the Python server's live.py (the community part; the official backend of the Python server
// is a reference adapter that is not ported) and of build_core in the Python server's __init__.py.
package live

import (
	"fmt"
	"os"
	"runtime"
	"sync"

	"github.com/Ezopek/proton-pass-mcp/internal/backendlock"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
)

// CommunityBackend is the one setting value that binds the community contract and port.
const CommunityBackend = "community-proton-cli-v5.6.0-ezop.2"

// WarningText is the one fixed, valueless warning for a setting that was not applied.
const WarningText = "live_backend not applied"

// CommunityPin is the SHA-256 of the raw linux/amd64 release asset `proton-cli_linux_amd64`, from the
// verification record of the fork release. It is the same value as the lock's binary hash for that
// platform (a test checks it); it is not the digest of the archive.
const CommunityPin = "178f848cbefde5721798607d7431f22b7460c16884abe31db9536b8f9dc43746"

// PlatformPin is the binary hash for this process's platform: the constant for Linux, the lock's value
// for another one. A platform with no pin gets an empty one, which no runner accepts.
func PlatformPin() string {
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		return CommunityPin
	}
	pin, err := PinFor(runtime.GOOS + "/" + runtime.GOARCH)
	if err != nil {
		return ""
	}
	return pin
}

// CommunityHost is the host identity `proton --version` reports.
var CommunityHost = contract.HostIdentity{Product: "proton-cli", Version: "5.6.0-ezop.2"}

// PinFor returns the binary hash the lock pins for a platform ("os/arch").
func PinFor(platform string) (string, error) {
	l, err := backendlock.Embedded()
	if err != nil {
		return "", err
	}
	p, ok := l.Platforms[platform]
	if !ok {
		return "", fmt.Errorf("no pin for platform")
	}
	return p.BinarySHA256, nil
}

func set(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

// CommunityContract returns a fresh copy of the capability contract of the community backend.
// There are no error classes, so every failed write start is an unproved write.
func CommunityContract() *contract.Contract {
	return &contract.Contract{
		ID:           "community-proton-cli-v5.6.0-ezop.2-v3",
		SessionTypes: set("user"),
		HostPin:      CommunityHost,
		PlatformPin:  contract.PlatformPin(),
		Operations: set("discover", "read.login", "read.note", "create.login", "create.note", "update.login", "update.note",
			"trash.item", "trash.list", "trash.restore", "fill", "fill.otp", "alias.create", "alias.list", "alias.mailboxes",
			"alias.disable", "alias.enable", "alias.contact_create", "alias.contact_list", "alias.set_mailbox"),
		// gates which login selectors are bound; totp is read through `items get` and `items totp`, never as the seed
		SelectorMap:        map[string]string{"login.username": "username", "login.email": "email", "login.password": "password", "login.totp": "totp"},
		StateMap:           map[string]string{"Active": "active", "Trashed": "trashed"},
		CoveredStates:      set("active"),
		RestrictionsProved: true,
		// the backend's answer with no saved session (the same for every `pass` command, checked on v5.6.0-ezop.2)
		ErrorClasses: []contract.ErrorClass{{ClassID: "not_signed_in", Category: "session", ExitCode: 2, ProvesNoChange: true,
			StderrExact: []byte("Error: You are not signed in.\nTry:   proton account login\n")}},
	}
}

// Adapter turns one core request into one backend call and classifies the answer.
type Adapter interface {
	Execute(contract.PortRequest) contract.PortResult
}

// RunnerFactory builds the runner of one (executable, session directory) with the hash pin. A refusal
// carries no text that the port uses.
type RunnerFactory func(executable, sessionDirectory, pin string) (contract.ProcessRunner, error)

// AdapterFactory builds the adapter over a runner.
type AdapterFactory func(contract.ProcessRunner) Adapter

// Port is the core's execution port: a lazily built, cached-on-success adapter per
// (executable, session directory). A failed construction is not cached and is retried on the next call;
// a failed backend operation is never retried.
type Port struct {
	pin        string
	newRunner  RunnerFactory
	newAdapter AdapterFactory
	mu         sync.Mutex
	adapters   map[[2]string]Adapter
}

// NewPort builds the port.
func NewPort(pin string, rf RunnerFactory, af AdapterFactory) *Port {
	return &Port{pin: pin, newRunner: rf, newAdapter: af, adapters: map[[2]string]Adapter{}}
}

// Execute runs one request.
func (p *Port) Execute(req contract.PortRequest) contract.PortResult {
	key := [2]string{req.Executable, req.SessionDirectory}
	p.mu.Lock()
	a := p.adapters[key]
	p.mu.Unlock()
	if a == nil {
		runner, err := p.newRunner(req.Executable, req.SessionDirectory, p.pin)
		if err != nil || runner == nil {
			return contract.PortResult{Completion: contract.Unclassified, Termination: contract.SpawnFailed, Dispatch: contract.NotStarted}
		}
		built := p.newAdapter(runner)
		p.mu.Lock()
		if a = p.adapters[key]; a == nil { // the first stored wins
			p.adapters[key], a = built, built
		}
		p.mu.Unlock()
	}
	return a.Execute(req)
}

// Binding is what the program supplies: the real runner and adapter constructors.
type Binding struct {
	NewRunner  RunnerFactory
	NewAdapter AdapterFactory
	// Preflight runs the runner's pre-start checks with the hash pin and returns "" or the code of the check that refused.
	Preflight func(executable, sessionDirectory, pin string) string
	// Warn receives WarningText when the setting is not applied; the default writes it to standard error.
	Warn func(string)
}

// Settings are the two settings the core is built from, plus the TOTP validity.
type Settings struct {
	ConfigPath            string
	LiveBackend           string
	MinOTPValiditySeconds int
}

// BuildCore builds the core the operator's settings ask for. It fails closed: an unusable config
// locator means no usable configuration, and an empty LiveBackend means a core with no port and no
// host identity, which answers status and refuses every operation that would spawn. Only exactly
// CommunityBackend binds the contract, the host identity and the port. Any other non-empty value, or
// any error while enabling, falls back to the fail-closed core with one fixed, valueless warning.
func BuildCore(s Settings, b Binding) *core.Core {
	opts := core.Options{ConfigLocator: s.ConfigPath, MinOTPValiditySeconds: s.MinOTPValiditySeconds}
	if s.LiveBackend != "" {
		pin := PlatformPin()
		if s.LiveBackend == CommunityBackend && b.NewRunner != nil && b.NewAdapter != nil && pin != "" { // no pin: an unsupported platform
			host := CommunityHost
			opts.Host = &host
			opts.Port = NewPort(pin, b.NewRunner, b.NewAdapter)
			if b.Preflight != nil {
				opts.Preflight = func(executable, directory string) string { return b.Preflight(executable, directory, pin) }
			}
			opts.Contracts = []*contract.Contract{CommunityContract()}
		} else {
			warn := b.Warn
			if warn == nil {
				warn = func(text string) { fmt.Fprintln(os.Stderr, text) }
			}
			warn(WarningText)
		}
	}
	return core.New(opts)
}
