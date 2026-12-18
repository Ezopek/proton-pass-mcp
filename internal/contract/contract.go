// Package contract is the core's vocabulary: the capability contract, the request and result of the
// execution port, and the process envelope the runner and the adapter exchange. It is plain data and
// imports nothing of the process or network layers. Port of the Python server's contracts.py and of the
// ProcessSpec and ProcessOutcome types of the Python server's pass_cli.py.
package contract

import (
	"runtime"
	"time"
)

// The termination words of a process outcome.
const (
	Exited      = "exited"
	Limit       = "limit"
	Timeout     = "timeout"
	SpawnFailed = "spawn_failed"
)

// Completion words of a port result.
const (
	QualifiedSuccess = "qualified_success"
	Malformed        = "malformed"
	QualifiedError   = "qualified_error"
	Unclassified     = "unclassified"
	Unresolved       = "unresolved"     // a well-formed item of another type
	InvalidValue     = "invalid_value"  // a write value the backend would refuse or misread; nothing was started
	ScopeMismatch    = "scope_mismatch" // the returned item is not the requested one
)

// Dispatch words of a port result.
const (
	Started    = "started"
	NotStarted = "not_started"
)

// Item types and states the contract knows.
var (
	ItemTypes = []string{"note", "login", "alias", "credit_card", "identity", "ssh_key", "wifi", "custom"}
	States    = []string{"active", "trashed"}
)

// HostIdentity names the backend product and the version `--version` must report.
type HostIdentity struct {
	Product string
	Version string
}

// ErrorClass is one qualified error of a backend: matched by exit code and exact stderr.
type ErrorClass struct {
	ClassID        string
	Category       string // "session" | "permission" | "item_not_resolved" | "other"
	ExitCode       int
	StderrExact    []byte
	ProvesNoChange bool
}

// Contract is the evidence-bound capability contract of one backend release.
type Contract struct {
	ID                 string
	SessionTypes       map[string]bool
	HostPin            HostIdentity
	PlatformPin        [2]string // {GOOS-style os, machine}, e.g. {"linux", "x86_64"}
	Operations         map[string]bool
	SelectorMap        map[string]string // core selector id -> upstream field token
	StateMap           map[string]string // upstream state string -> "active" | "trashed"
	CoveredStates      map[string]bool
	RestrictionsProved bool
	ErrorClasses       []ErrorClass
}

// Limits are the fixed resource limits of one call.
type Limits struct {
	RequestBytes        int
	WriteRequestBytes   int
	OpaqueIDBytes       int
	TitleQueryBytes     int
	ReasonBytes         int
	Vaults              int
	ScannedRecords      int
	ResultLimit         int
	MetadataStdoutBytes int
	ValueStdoutBytes    int
	ItemStdoutBytes     int
	StderrBytes         int
	WallClock           time.Duration
	ConcurrentCalls     int
	ConfigBytes         int
	CommandTimeout      time.Duration
	CommandMaxTimeout   time.Duration
	CommandOutputBytes  int
}

// DefaultLimits are the limits of the Python server's contracts.py.
func DefaultLimits() Limits {
	return Limits{
		RequestBytes: 16 * 1024, WriteRequestBytes: 128 * 1024, OpaqueIDBytes: 512, TitleQueryBytes: 256, ReasonBytes: 256,
		Vaults: 8, ScannedRecords: 10_000, ResultLimit: 100, MetadataStdoutBytes: 8 * 1024 * 1024, ValueStdoutBytes: 64 * 1024,
		ItemStdoutBytes: 1024 * 1024, StderrBytes: 64 * 1024, WallClock: 60 * time.Second, ConcurrentCalls: 4,
		ConfigBytes: 1024 * 1024, CommandTimeout: 30 * time.Second, CommandMaxTimeout: 300 * time.Second, CommandOutputBytes: 64 * 1024,
	}
}

// PortRequest is what the core hands the execution port for one backend call.
type PortRequest struct {
	Contract         *Contract
	Role             string // "discovery" | "read" | "note" | "create" | "update" | "trash" | ...
	Executable       string
	SessionDirectory string
	ShareID          string
	ItemID           *string
	SelectorID       *string
	StdoutBudget     int
	StderrBudget     int
	Remaining        time.Duration
	VaultID          *string
	Title            *string           // writes only; never in a log or an error
	Fields           map[string]string // writes only; never in a log or an error
}

// SummaryRecord is one item of a listing.
type SummaryRecord struct {
	ID          string
	ShareID     string
	VaultID     string
	State       string // "active" | "trashed"
	ItemType    string
	Title       string
	Revision    *int
	URLs        []string
	Alias       *string
	AliasStatus *string
}

// PortResult is the adapter's answer to a PortRequest.
type PortResult struct {
	Completion      string
	Termination     string
	Contained       bool
	ConsumedStdout  int
	ConsumedStderr  int
	ErrorClass      *string
	Records         []SummaryRecord
	ListingComplete bool
	Value           any
	Dispatch        string
	ItemID          *string
	// FieldStates is set only for a write that takes more than one backend call (a login with several values): the state
	// of each field the request named, by selector, when the sequence did not complete. Never a value.
	FieldStates map[string]string
}

// The states of a field in PortResult.FieldStates.
const (
	FieldWritten    = "written"
	FieldNotWritten = "not_written"
	FieldUncertain  = "uncertain"
)

// ProcessSpec is one backend process the runner is asked to run: a fixed argv shape, the session
// directory, per-stream limits and one deadline. Stdin carries a create's template and never appears
// in argv or an error.
type ProcessSpec struct {
	Argv             []string
	SessionDirectory string
	StdoutLimit      int
	StderrLimit      int
	Timeout          time.Duration
	Stdin            []byte
}

// ProcessOutcome is what the runner reports back.
type ProcessOutcome struct {
	Termination string // Exited | Limit | Timeout | SpawnFailed
	ExitCode    *int
	Stdout      []byte
	Stderr      []byte
	Contained   bool
	// StdinWritten is true when there was no stdin or the pipe accepted every byte of it.
	StdinWritten bool
}

// ProcessRunner is the port the adapter uses to run a backend process.
type ProcessRunner interface {
	Run(spec ProcessSpec) ProcessOutcome
}

// The values of the alias roles of a PortResult (see the adapter's list of roles).

// Mailbox is one mailbox of the account, in the CLI's order.
type Mailbox struct {
	Email    string
	Default  bool
	Verified bool
}

// Contact is one contact of an alias.
type Contact struct {
	ID           string
	Email        string
	ReverseAlias string
	Blocked      *bool // nil: the row does not say
}

// AliasItem is what a decision about an alias needs from its one `items get`.
type AliasItem struct {
	Type           string
	State          string
	Alias          *string
	AliasStatus    *string
	AliasMailboxes []string
	HasMailboxes   bool // false: the item printed no mailbox list
}

// ContactCreated is the value of a proved `aliases contacts create`.
type ContactCreated struct{ ContactID string }

// AliasCreated is the value of a proved `aliases create`.
type AliasCreated struct{ Address string }

// FillFacts are the facts of the login a fill uses: the snapshot facts, the login texts and a bare has_totp.
type FillFacts struct {
	State    string
	Revision int
	URLs     []string
	Name     string
	Username string
	Email    string
	Password string
	HasTOTP  bool // a stored seed; the seed itself is never copied
}

// PlatformPin is the (system, machine) pair of this process: GOOS and the machine name as the backend
// lock spells it (x86_64, aarch64, i686).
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
