"""Vocabulary, frozen DTOs, limits and the capability contract (core-owned).

Pure data: no host-framework, process or network imports. Everything here is immutable
deeply enough that a caller mutating what it passed in, or what it was handed,
cannot widen access: mappings are copied into read-only proxies, collections
become frozensets/tuples.
"""

from dataclasses import dataclass, field
from types import MappingProxyType

# -- fixed receipt vocabulary (only the subset this slice emits) -------------
OUTCOMES = frozenset({"ok", "denied", "unavailable", "not_found", "found", "ambiguous", "incomplete", "failed", "uncertain_write", "unknown"})
CODES = frozenset({
    "none", "unknown_operation", "invalid_request", "invalid_reason", "scope_denied", "capability_disabled",
    "permission_denied", "session_unavailable", "upstream_unavailable", "schema_mismatch", "field_missing",
    "resource_limit", "coverage_unknown", "upstream_rejected", "commit_unknown",
    # browser login fill: refusals of the fill tool, fixed words only
    "browser_required", "no_matching_login", "no_fields", "origin_changed", "snapshot_changed", "otp_expiring",
    "title_mismatch", "title_not_unique", "form_not_submittable",
    # login.totp: the item is not a login, or has no TOTP seed, so there is no code to read
    "no_totp",
    # create_alias: the chosen mailbox address is contained in another mailbox's address, so the backend might pick the wrong one
    "mailbox_not_unique",
    # run_with_secret: the command ran (code none), could not be started, or ran out of time (its effect is unknown)
    "spawn_failed", "timeout",
})
NEXT_ACTIONS = frozenset({"none", "correct_request", "contact_operator", "inspect_capability", "narrow_scope"})

LOGIN_SELECTORS = frozenset({"login.username", "login.email", "login.password", "login.totp"})  # login.totp: the current code, never the seed
NOTE_SELECTORS = ("note.body",)  # Story 2.1: the builtin note of one selected item
SELECTORS = ("login.username", "login.email", "login.password", "login.totp") + NOTE_SELECTORS
SESSION_TYPES = ("user", "pat", "agent")
STATES = ("active", "trashed")
ITEM_TYPES = ("note", "login", "alias", "credit_card", "identity", "ssh_key", "wifi", "custom")


@dataclass(frozen=True)
class HostIdentity:
    product: str
    version: str


@dataclass(frozen=True)
class ErrorClass:
    class_id: str
    category: str  # "session" | "permission" | "item_not_resolved" | "other"
    exit_code: int
    stderr_exact: bytes
    proves_no_change: bool = False  # writes: a started write that ends in this class provably changed nothing


@dataclass(frozen=True)
class CapabilityContract:
    contract_id: str
    session_types: frozenset
    host_pin: HostIdentity
    platform_pin: tuple
    operations: frozenset
    selector_map: object  # core selector ID -> upstream field token (read-only mapping); it gates which login selectors are bound,
    # while a login read itself uses the selected item's JSON and never passes the token to the CLI (login-collision fix)
    state_map: object  # upstream state string -> "active" | "trashed" (read-only mapping)
    covered_states: frozenset
    restrictions_proved: bool
    error_classes: tuple

    def __post_init__(self):
        put = object.__setattr__
        put(self, "session_types", frozenset(self.session_types))
        put(self, "operations", frozenset(self.operations))
        put(self, "covered_states", frozenset(self.covered_states))
        put(self, "platform_pin", tuple(self.platform_pin))
        put(self, "error_classes", tuple(self.error_classes))
        put(self, "selector_map", MappingProxyType(dict(self.selector_map)))
        put(self, "state_map", MappingProxyType(dict(self.state_map)))


@dataclass(frozen=True)
class Limits:
    request_bytes: int = 16 * 1024
    write_request_bytes: int = 128 * 1024  # a create/update request (title and field values), as JSON
    opaque_id_bytes: int = 512
    title_query_bytes: int = 256
    reason_bytes: int = 256
    vaults: int = 8
    scanned_records: int = 10_000
    result_limit: int = 100
    metadata_stdout_bytes: int = 8 * 1024 * 1024
    value_stdout_bytes: int = 64 * 1024
    item_stdout_bytes: int = 1024 * 1024  # Story 2.1 slice choice: one selected item's JSON (note value stays 64 KiB)
    stderr_bytes: int = 64 * 1024
    wall_clock_s: float = 60.0
    concurrent_calls: int = 4
    config_bytes: int = 1024 * 1024  # slice choice, not in companion section 7
    command_timeout_s: float = 30.0  # run_with_secret: the default wall clock of the command it starts ...
    command_max_timeout_s: float = 300.0  # ... and the most a call may ask for with timeout_s
    command_output_bytes: int = 64 * 1024  # run_with_secret: what is kept of each of stdout and stderr, after masking


# -- configuration snapshot ---------------------------------------------------
@dataclass(frozen=True)
class Session:
    directory: str
    type: str
    executable: str


@dataclass(frozen=True)
class VaultConfig:
    key: str
    vault_id: str
    share_id: str
    search: bool
    titles: bool
    read: tuple
    create: bool = False  # independent standing write settings, default off; neither implies read, search or the other
    update: bool = False
    trash: bool = False  # independent standing permission to move ONE named item to the (recoverable) trash; default off, implies nothing
    fill: bool = False  # independent standing permission to log in on the open browser page with a login whose URLs give its exact origin
    fill_otp: bool = False  # ... and to type its TOTP code too; takes effect only together with `fill`; default off
    fill_formless: bool = False  # ... and to fill and submit a page whose fields sit in no <form>; takes effect only together with `fill`; default off
    fill_www: bool = False  # ... and to use a login saved for the `www.` / bare-host twin of the page origin when none has the origin itself; takes effect only together with `fill`; default off

    def __post_init__(self):
        object.__setattr__(self, "read", tuple(self.read))


@dataclass(frozen=True)
class ConfigSnapshot:
    session: Session
    vaults: object  # read-only mapping of vault key -> VaultConfig

    def __post_init__(self):
        object.__setattr__(self, "vaults", MappingProxyType(dict(self.vaults)))


# -- execution port (core-owned) ---------------------------------------------------
@dataclass(frozen=True)
class PortRequest:
    contract: CapabilityContract
    role: str  # "discovery" | "read" | "note" | "create" | "update" | "trash"
    executable: str
    session_directory: str
    share_id: str
    item_id: object  # str | None
    selector_id: object  # str | None
    stdout_budget: int
    stderr_budget: int
    remaining_s: float
    vault_id: object = None  # str | None; the bound vault id, needed to bind a returned item (role "note")
    # writes (role "create" | "update"): selector_id carries the operation name; the content stays in memory and out of every repr
    title: object = field(default=None, repr=False)
    fields: object = field(default=None, repr=False)


@dataclass(frozen=True)
class SummaryRecord:
    id: str
    share_id: str
    vault_id: str
    state: str  # "active" | "trashed"
    item_type: str
    title: str = field(repr=False)
    revision: object = None  # int | None; set only by the fill listing (the snapshot a later `items get` must match)
    urls: tuple = field(default=(), repr=False)  # a login's URL rules as the CLI prints them; set only by the fill listing
    alias: object = field(default=None, repr=False)  # an alias row's address and status exactly as the CLI printed them (None: not an alias
    alias_status: object = field(default=None, repr=False)  # row, or the field was absent); only list_aliases judges them


@dataclass(frozen=True)
class PortResult:
    # "qualified_success" | "malformed" | "qualified_error" | "unclassified"; the selected-item JSON roles ("note", and "read" since the
    # login-collision fix) additionally:
    # "unresolved" (well-formed item of another type) | "scope_mismatch" (returned item is not the requested one)
    completion: str
    termination: str  # "exited" | "limit" | "timeout" | "spawn_failed"
    contained: bool
    consumed_stdout: int
    consumed_stderr: int
    error_class: object = None  # class_id | None
    records: object = None  # tuple[SummaryRecord, ...] | None
    listing_complete: bool = False
    value: object = field(default=None, repr=False)  # selected value, secret-bearing
    dispatch: str = "started"  # writes: "not_started" only when no write-capable process was spawned
    item_id: object = None  # a create's new item id when the output named one inside the bound share and vault

    def __post_init__(self):
        if self.records is not None:
            object.__setattr__(self, "records", tuple(self.records))
