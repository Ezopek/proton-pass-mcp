"""Story 3.2 host boundary: the evidence-bound capability contract and a lazy port over the pinned official CLI.

Imported only by ``build_core`` and only when the setting ``live_backend`` is exactly ``official-2.6.0``. It is the
only module reachable from ``build_core`` that imports ``runner``; the Core, the contracts and the adapter stay pure.

What the constants are. ``PIN`` is the SHA-256 of the observed official release (equal to the vendor claim recorded in
``qualification.VENDOR_CLAIMS``); the runner still verifies the on-disk file on every run. ``CONTRACT`` maps exactly what the
controller's measurements observed (a private qualification record, not shipped): the states ``Active`` and
``Trashed``, the one field token ``login.password`` -> ``password``, no error classes, ``restrictions_proved`` False and
``covered_states`` empty (nothing is proved covered), so discovery is ``incomplete / coverage_unknown`` (or
``resource_limit``), never ``not_found``. Two observed exceptions, both with ``coverage.complete`` false (the Core refuses conflicting
duplicates, foreign identity and unknown states first): a validated positive exact item id in one vault is observed existence and is
``found``; two or more observed exact-title matches are ``ambiguous`` (hidden items can only add candidates). Absence, a single title
match (a title carries no uniqueness guarantee) and enumeration stay unknown. The session type ``user`` is provisional: the Core never
detects it, it only compares the declared config value. ``status`` reports ``enabled`` for operations whose contract is bound;
that says nothing about the binary or the session being verified.

The port builds one ``OfficialProcessRunner`` (filesystem-session mode, pinned) per ``(executable, session directory)`` of a
request, on first use; at most one runner per key is kept (two concurrent first calls on the same key may each construct one,
the first stored wins; construction only reads the filesystem). A failed construction (for example a session directory that is not 0700) is NOT cached and is
retried on the next call; a failed CLI operation is never retried. Construction is synchronous filesystem work without a
total deadline.
"""

import threading

from .community_cli import PROFILE as COMMUNITY_PROFILE
from .community_cli import CommunityAdapter
from .contracts import CapabilityContract, HostIdentity, PortResult
from .pass_cli import PassCliAdapter
from .runner import OfficialProcessRunner

PIN = "36e5657688297cff66f66eef1db28528013be5387fecad2200a5cd4a904cb781"
KEY_PROVIDER = "fs"
HOST = HostIdentity("Proton Pass CLI", "2.6.0")
CONTRACT = CapabilityContract(
    contract_id="pass-cli-2.6.0-observed-v1",
    session_types=frozenset({"user"}),
    host_pin=HOST,
    platform_pin=("linux", "x86_64"),
    # create.login/create.note: bound so the operator's per-vault `create` flag can take effect (development convenience, not a
    # qualification). The create template follows the public tag 2.6.0 source reading and is not yet checked against the installed binary
    # (see pass_cli._TEMPLATE_KEYS); a success is read only for the bare id it prints. Update is not bound because the CLI documents only
    # `item update --field name=value`, which would put the new value in argv.
    operations=frozenset({"discover", "read.login", "read.note", "create.login", "create.note"}),
    selector_map={"login.password": "password"},
    state_map={"Active": "active", "Trashed": "trashed"},
    covered_states=frozenset(),
    restrictions_proved=False,
    error_classes=(),
)


def new_runner(executable, session_directory, pin, key_provider):
    """The default runner factory; tests inject their own with the same four parameters."""
    return OfficialProcessRunner(executable, session_directory, pin, key_provider=key_provider)


class LivePort:
    """ExecutionPort for the Core: a lazily built, cached-on-success runner behind the product adapter."""

    def __init__(self, runner_factory):
        self._factory = runner_factory
        self._lock = threading.Lock()
        self._adapters = {}

    def execute(self, request):
        key = (request.executable, request.session_directory)
        adapter = self._adapters.get(key)
        if adapter is None:
            try:
                runner = self._factory(request.executable, request.session_directory, PIN, KEY_PROVIDER)
            except Exception:  # noqa: BLE001 - a refusal carries no text and is not cached: the next call tries again
                return PortResult("unclassified", "spawn_failed", False, 0, 0)
            with self._lock:
                adapter = self._adapters.setdefault(key, PassCliAdapter(runner))
        return adapter.execute(request)


def make_port(runner_factory=None):
    return LivePort(runner_factory or new_runner)


# -- the community proton-cli backend (the verified fork release v5.6.0-ezop.1; offline-tested only) -------------------------------
# Enabled only by the setting live_backend = community-proton-cli-v5.6.0-ezop.1. The binary is named by a code constant, not by the
# operator: COMMUNITY_PIN is the SHA-256 of the raw linux/amd64 release asset `proton-cli_linux_amd64`, copied from the line
# `asset.proton-cli_linux_amd64:` of the immutable verification record fork/verification/v5.6.0-ezop.1.md (Ezopek/proton-cli, branch
# `ezop`, landed in commit b231ee225e6ce602b4e73ca5a640941f666a8953, record file SHA-256
# 475d32dc5070610a8a77fcd1d6568b9af4c7a34e15d6165337329a8e66a4fbd3, status verified, tag commit fc2d2f484ae0a76e32683c6531a14b0034eea60b).
# It is NOT the digest of the .tar.gz archive. The runner hashes the configured file on every run and refuses a different one. A new
# release is a new verified record, a new constant and a contract review in a reviewed change; no operator-supplied digest exists.
# There are no error classes, so every failed write start is an unproved write. Unlike the official contract it binds update.login and
# update.note (the community CLI takes the new password and note on stdin as frames), trash.item (`items trash`: recoverable), trash.list
# (`trash list --vault=SHARE`, the trash of one vault) and trash.restore (`trash restore -- SHARE/ITEM`, one item); permanent
# `items delete` and `trash empty` are not bound. `fill` and `fill.otp` (browser login fill) are bound here only: `items list`, `items get`
# and `items totp` of one hand-named SHARE/ITEM; the contract identity stays as the trash operations left it. The five alias operations
# (alias.create, alias.list, alias.mailboxes, alias.disable, alias.enable) are bound here only too: `settings mailboxes list`, `aliases
# create`, `aliases enable|disable -- SHARE/ITEM`, and the listing and `items get` shapes that already exist; permanent deletion of an alias
# and a contact's block, allow and delete have no shape. Three more alias operations (alias.contact_create, alias.contact_list,
# alias.set_mailbox) are bound here only too: `aliases contacts create|list -- SHARE/ITEM [EMAIL]` and `items update --mailbox=ADDRESS --
# SHARE/ITEM`.
#
# Listing coverage (v3), from the SOURCE of the tagged release, not from a run against an account: `items list --vault=SHARE --limit=0`
# answers the vault's whole collection in one answer (kit/page.go) and the listing drops every trashed item before it prints
# (service/pass fetchItems: State != Active is skipped unless the caller asks for the trash, which `items list` does not), so the state
# map is covered for "active" only and a request for "trashed" stays unknown. A row the producer cannot read, a folder it cannot open
# and, since the fork's commit 2c148a9e (service/pass itemsFull), a vault whose keys or items it cannot read, are all counted in the
# envelope's `skipped` (omitted when zero), so an empty answer with no `skipped`, no `has_more`/`limited` and a consistent total IS a
# complete empty listing (community_cli.parse_item_list). What this does not prove: that the built binary behaves as its source reads
# against a live account, and any hidden-item rule outside the listing code. `restrictions_proved` is therefore a claim about the
# listing code read, with that exact reach, and is not the official contract's (which stays unproved).
COMMUNITY_PIN = "def97a2929ed86dc78e768c220b847db723d24ba84b85c43d77daa4f64e83a29"
COMMUNITY_HOST = HostIdentity("proton-cli", "5.6.0-ezop.1")  # `proton --version` prints "proton version 5.6.0-ezop.1"
COMMUNITY_CONTRACT = CapabilityContract(
    contract_id="community-proton-cli-v5.6.0-ezop.1-v3",
    session_types=frozenset({"user"}),
    host_pin=COMMUNITY_HOST,
    platform_pin=("linux", "x86_64"),
    operations=frozenset({"discover", "read.login", "read.note", "create.login", "create.note", "update.login", "update.note",
                          "trash.item", "trash.list", "trash.restore", "fill", "fill.otp", "alias.create", "alias.list",
                          "alias.mailboxes", "alias.disable", "alias.enable", "alias.contact_create",
                          "alias.contact_list", "alias.set_mailbox"}),
    # gates which login selectors are bound; the read itself takes this key of the `items get` JSON
    selector_map={"login.username": "username", "login.email": "email", "login.password": "password",
                  "login.totp": "totp"},  # totp: bound, but read through `items get` + `items totp`, never as the seed
    state_map={"Active": "active", "Trashed": "trashed"},
    covered_states=frozenset({"active"}),
    restrictions_proved=True,
    error_classes=(),
)


def new_community_runner(executable, session_directory, pin):
    """The default runner factory of the community backend; tests inject their own with the same three parameters."""
    return OfficialProcessRunner(executable, session_directory, pin, profile=COMMUNITY_PROFILE)


class CommunityPort:
    """ExecutionPort for the Core over the community adapter; a lazily built, cached-on-success runner per (executable, directory)."""

    def __init__(self, pin, runner_factory):
        self._pin = pin
        self._factory = runner_factory
        self._lock = threading.Lock()
        self._adapters = {}

    def execute(self, request):
        key = (request.executable, request.session_directory)
        adapter = self._adapters.get(key)
        if adapter is None:
            try:
                runner = self._factory(request.executable, request.session_directory, self._pin)
            except Exception:  # noqa: BLE001 - a refusal carries no text and is not cached: the next call tries again
                return PortResult("unclassified", "spawn_failed", False, 0, 0, dispatch="not_started")
            with self._lock:
                adapter = self._adapters.setdefault(key, CommunityAdapter(runner))
        return adapter.execute(request)


def make_community_port(runner_factory=None):
    return CommunityPort(COMMUNITY_PIN, runner_factory or new_community_runner)
