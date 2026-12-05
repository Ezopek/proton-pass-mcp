"""Community proton-cli adapter: argv builders, strict parsers, the frames writer and the runner profile (offline, pure).

This is the second backend behind the Core's execution port. It drives the community `proton pass ...` CLI of the verified fork release
v5.6.0-ezop.1 (Ezopek/proton-cli; the binary is pinned by SHA-256 in ``live.COMMUNITY_PIN``) and nothing else; the official pass-cli
adapter (``pass_cli.py``) is untouched. Everything here follows the SOURCE READING of that release plus a few offline checks of the
released binary (docs/COMMUNITY-BACKEND.md). Nothing here shows what the binary prints or accepts against an account: none was used.

What it does, by role. Every operation first checks that the configured (vault id, share id) pair exists exactly in `vaults list`.
discovery: `items list` of that share. read/note: the selected item's `items get` JSON, identity (share and item) then type, then only the
requested builtin key. create: `items create` with ONLY the title as a single-token flag; the username, the email, the password and the
note body travel ONLY on stdin as secret-frames/1 (a username or email can itself be a secret, so neither has an argv shape any more; they
need the release's extended frame set, and a CLI without it refuses the frame, so the write fails closed). update: the same vault
check, an `items get` of the target (identity and type must fit the operation), then `items update` of one item with the frames of the
fields named (a login: any non-empty subset of username, email, password; a note: its body). A step before the write that fails or does not fit is
a write that never started; once the write process is started, every unproved ending is left to the Core as an uncertain write, and
nothing is ever retried. trash (`items trash -- SHARE/ITEM`) and restore (`trash restore -- SHARE/ITEM`) are the same one-item write after an
`items get` of the target (it must be the requested item, active for a trash and trashed for a restore); trash list is the read
`trash list --vault=SHARE`, parsed with the item listing's strict rules plus "every row is of this share and trashed".
alias: `settings mailboxes list` (the account's mailboxes), `aliases create` (one alias with a prefix, one mailbox and a name), `aliases
enable|disable -- SHARE/ITEM`, `aliases contacts create|list -- SHARE/ITEM [EMAIL]` and `items update --mailbox=ADDRESS -- SHARE/ITEM` (the
alias's one mailbox); the Core runs these as separate steps (the mailbox list before a create, an `items get` of the new or the
named item around it) and decides on what they return, this module only builds the argv and reads the answers strictly.

Frames carry the exact bytes of a password or a note (leading and trailing whitespace, line breaks and NUL included): nothing is trimmed.
What the CLI would refuse (an empty frame, text that is not valid UTF-8, an unknown field, more than 1 MiB) is refused here first, before
any process, and no refusal repeats a value. Empty values: the Core lets a CREATE name an explicitly empty field (the official backend
sends it as an empty template value), and a new item's password, note, username and email are empty by default, so an explicitly empty
create value is the same item as an absent one and is simply not sent; nothing the caller asked for is dropped. An UPDATE has no such
reading (empty means "unchanged" to the CLI, so writing it would be a silent no-op), and the Core already denies it. The TITLE is the one
create value that still travels as an argv token (`--name=`, visible to the same user's `ps`): the producer has no frame for it, and it is
the name search shows; that is a documented exposure of this backend for the title only.

Stderr is never inspected beyond its length and never returned; the CLI has no error classes here, so a failed start is an unproved
write. This module imports no process, network or environment module: the runner (host boundary) asks it, through ``Profile``, which
argv shapes, stdin and environment are admissible.
"""

import json
import re
import time
import unicodedata
from dataclasses import replace

from .contracts import ITEM_TYPES, LOGIN_SELECTORS, NOTE_SELECTORS, PortResult, SummaryRecord
from .pass_cli import ForeignItem, MalformedOutput, ProcessOutcome, ProcessSpec, WrongItemType, _check, _encodable, _is, _load_json

FRAME_HEADER = b"secret-frames/1\n"
MAX_FRAME_BYTES = 1 << 20
FRAME_FIELDS = ("email", "note", "password", "username")  # the frame set of the pinned release (--secret-frames carries all four)
_FRAMES_FLAG = "--secret-frames=-"
_TERMINATIONS = ("exited", "limit", "timeout", "spawn_failed")
_WRITE_ROLES = frozenset({"create", "update", "trash", "restore", "alias_create", "alias_enable", "alias_disable", "contact_create",
                          "mailbox_set"})
_ACTIVE_STATE = 1  # the CLI's numeric item state (see _STATES): 1 Active, 2 Trashed
_TRASHED_STATE = 2
_MUTATION_ACTIONS = {"create": "created", "update": "updated", "trash": "trashed", "restore": "restored", "alias_create": "created",
                     "alias_enable": "enabled", "alias_disable": "disabled", "mailbox_set": "updated"}
# role -> the operations whose step it may be (the request's selector_id); a role asked for by any other operation is refused
_ALIAS_ROLES = {"mailboxes": ("alias.mailboxes", "alias.create", "alias.set_mailbox"),
                "alias_get": ("alias.create", "alias.disable", "alias.enable", "alias.contact_create", "alias.contact_list", "alias.set_mailbox"),
                "alias_create": ("alias.create",), "alias_enable": ("alias.enable",), "alias_disable": ("alias.disable",),
                "contacts": ("alias.contact_list", "alias.contact_create"), "contact_create": ("alias.contact_create",),
                "mailbox_set": ("alias.set_mailbox",)}
_PREFIX = re.compile(r"[a-z0-9._-]{1,40}")  # what an alias prefix may be, whoever chose it
_MAILBOX_BYTES = 320


class WrongState(Exception):
    """A trash/restore target that is not in the state the operation needs (active for a trash, trashed for a restore). Carries no text."""
_REF = re.compile(r"[A-Za-z0-9_=-]{1,128}")  # URL-safe base64 as Proton issues it: no slash, no space, no control character
_VERIFY_STDOUT = 256 * 1024
_NAME_BYTES = 4096
# core selector -> frame name. A create may carry all of them for a login; a note create only its body. An update of a login may carry any
# non-empty subset of the three login ones; an update of a note exactly the body.
_CREATE_FRAMES = {"login.username": "username", "login.email": "email", "login.password": "password", "note.body": "note"}
_UPDATE_SELECTORS = {"update.login": ("login", ("login.username", "login.email", "login.password")),
                     "update.note": ("note", ("note.body",))}


class FrameError(ValueError):
    """A refusal that names the field, never its value."""


# -- frames --------------------------------------------------------------------------------------------
def encode_frames(fields):
    """The exact stdin bytes of ``--secret-frames=-`` for {"password": str, "note": str}; refuses what the CLI would refuse."""
    if type(fields) is not dict or not fields or not all(type(name) is str for name in fields):
        raise FrameError("no field to send")
    out = [FRAME_HEADER]
    for name in sorted(fields):
        value = fields[name]
        if name not in FRAME_FIELDS:
            raise FrameError("a frame is email, note, password or username")
        if type(value) is not str:
            raise FrameError("field %s is not text" % name)
        try:
            payload = value.encode("utf-8", "strict")
        except UnicodeEncodeError:
            raise FrameError("field %s is not valid UTF-8" % name) from None
        if not payload:
            raise FrameError("field %s is empty, which the CLI reads as leave it as it is" % name)
        out.append(b"%s:%d\n%s\n" % (name.encode("ascii"), len(payload), payload))
    data = b"".join(out)
    if len(data) > MAX_FRAME_BYTES:
        raise FrameError("the frames are too long")
    return data


# -- argv: the only shapes this adapter can express ----------------------------------------------------------
def _argv_text(value, limit):
    if type(value) is not str or not value:
        return False
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        return False
    return size <= limit and not any(unicodedata.category(ch) in ("Cc", "Cs", "Zl", "Zp") for ch in value)


def _option(token, name, accept):
    prefix = "--%s=" % name
    return type(token) is str and token.startswith(prefix) and accept(token[len(prefix):])


def _is_ref(value):
    return _REF.fullmatch(value) is not None


def _is_pair(value):
    share, slash, item = value.partition("/")
    return bool(slash) and _is_ref(share) and _is_ref(item)


def _create_shape(rest):
    """rest = the tokens after `pass items create`: --type=, --vault=, --name=, [frames], output. The username and the email are NOT
    argv: they can themselves be secrets, so they travel only as frames (the producer's legacy --username/--email flags have no shape here)."""
    if len(rest) < 4 or not _option(rest[0], "type", lambda v: v in ("login", "note")):
        return False
    if not _option(rest[1], "vault", _is_ref) or not _option(rest[2], "name", lambda v: _argv_text(v, _NAME_BYTES)):
        return False
    tail = list(rest[3:])
    if tail and tail[0] == _FRAMES_FLAG:
        tail.pop(0)
    return tail == ["--output=json"]


def _is_prefix(value):
    return _PREFIX.fullmatch(value) is not None


def _is_mailbox(value):
    """A mailbox address as `settings mailboxes list` printed it: one token, no white space, not an option."""
    return _argv_text(value, _MAILBOX_BYTES) and not value.startswith("-") and not any(ch.isspace() for ch in value)


def _alias_create_shape(rest):
    """rest = the tokens after `pass aliases create`: --vault=, --prefix=, --mailbox= (always one), --name=, output. No suffix, note or
    second mailbox exists to name: the domain is the one Proton offers first."""
    return (len(rest) == 5 and _option(rest[0], "vault", _is_ref) and _option(rest[1], "prefix", _is_prefix)
            and _option(rest[2], "mailbox", _is_mailbox) and _option(rest[3], "name", lambda v: _argv_text(v, _NAME_BYTES))
            and rest[4] == "--output=json")


def _is_contact_email(value):
    """A contact's address: one token as a mailbox is (no white space, not an option) with an ``@`` that is neither its first nor its last."""
    return _is_mailbox(value) and "@" in value[1:-1]


def _alias_contacts_shape(tail):
    """tail = the tokens after `pass aliases contacts`: `list --limit=0 --output=json -- SHARE/ITEM` or `create --output=json -- SHARE/ITEM
    EMAIL`. No --name, and no block, allow or delete verb exists to name."""
    if tail[:1] == ("list",):
        return len(tail) == 5 and tail[1:4] == ("--limit=0", "--output=json", "--") and _is_pair(tail[4])
    return (tail[:1] == ("create",) and len(tail) == 5 and tail[1:3] == ("--output=json", "--") and _is_pair(tail[3])
            and _is_contact_email(tail[4]))


def argv_allowed(argv, executable):
    """True only for this adapter's shapes; every value is one safe single token (a pair after `--`)."""
    if type(argv) is not tuple or len(argv) < 4 or any(type(part) is not str for part in argv) or argv[0] != executable:
        return False
    rest = argv[1:]
    if rest == ("pass", "vaults", "list", "--output=json"):
        return True
    if rest[:2] == ("pass", "trash"):
        # Only the two shapes of #6: the trash of ONE named vault, and ONE hand-named SHARE/ITEM out of it. No --all, --yes or second ref can
        # be expressed; `trash empty` (permanent) and every other trash verb have no shape here at all.
        verb, tail = rest[2], rest[3:]
        if verb == "list":
            return len(tail) == 2 and _option(tail[0], "vault", _is_ref) and tail[1] == "--output=json"
        return verb == "restore" and len(tail) == 3 and tail[0] == "--output=json" and tail[1] == "--" and _is_pair(tail[2])
    if rest[:3] == ("pass", "settings", "mailboxes"):
        return rest[3:] == ("list", "--limit=0", "--output=json")  # the whole list of the account's mailboxes, and no other settings verb
    if rest[:2] == ("pass", "aliases"):
        # `create`, ONE hand-named SHARE/ITEM for enable and disable, and the contacts of one alias (list and create); a contact's block,
        # allow and delete have no shape here
        verb, tail = rest[2], rest[3:]
        if verb == "create":
            return _alias_create_shape(tail)
        if verb == "contacts":
            return _alias_contacts_shape(tail)
        return verb in ("enable", "disable") and len(tail) == 3 and tail[0] == "--output=json" and tail[1] == "--" and _is_pair(tail[2])
    if rest[:2] != ("pass", "items"):
        return False
    verb, tail = rest[2], rest[3:]
    if verb == "list":
        return len(tail) == 3 and _option(tail[0], "vault", _is_ref) and tail[1] == "--limit=0" and tail[2] == "--output=json"
    if verb in ("get", "totp"):  # totp: the current two-factor code of ONE hand-named SHARE/ITEM (the reference form of `get`)
        return len(tail) == 3 and tail[0] == "--output=json" and tail[1] == "--" and _is_pair(tail[2])
    if verb == "update":  # the frames of a login or a note, or (an alias) the ONE mailbox it forwards to; never both
        return (len(tail) == 4 and (tail[0] == _FRAMES_FLAG or _option(tail[0], "mailbox", _is_mailbox)) and tail[1] == "--output=json"
                and tail[2] == "--" and _is_pair(tail[3]))
    if verb == "trash":
        # ONE hand-named SHARE/ITEM and nothing else: no filter, --all, --limit, --yes or second ref can be expressed, so the CLI's
        # selection step has exactly one item to act on and (Action Trashed, Cost OutOfSight) asks no question for a typed reference.
        # `items delete` (permanent, always asks, needs --yes) and `trash empty|restore` have no shape here at all.
        return len(tail) == 3 and tail[0] == "--output=json" and tail[1] == "--" and _is_pair(tail[2])
    return verb == "create" and _create_shape(tail)


def _built(argv, executable):
    if not argv_allowed(argv, executable):
        raise ValueError("not an admissible argv")
    return argv


def build_vaults_argv(executable):
    return _built((executable, "pass", "vaults", "list", "--output=json"), executable)


def build_list_argv(executable, share_id):
    return _built((executable, "pass", "items", "list", "--vault=%s" % share_id, "--limit=0", "--output=json"), executable)


def build_get_argv(executable, share_id, item_id):
    return _built((executable, "pass", "items", "get", "--output=json", "--", "%s/%s" % (share_id, item_id)), executable)


def build_totp_argv(executable, share_id, item_id):
    return _built((executable, "pass", "items", "totp", "--output=json", "--", "%s/%s" % (share_id, item_id)), executable)


def build_trash_argv(executable, share_id, item_id):
    return _built((executable, "pass", "items", "trash", "--output=json", "--", "%s/%s" % (share_id, item_id)), executable)


def build_trash_list_argv(executable, share_id):
    return _built((executable, "pass", "trash", "list", "--vault=%s" % share_id, "--output=json"), executable)


def build_restore_argv(executable, share_id, item_id):
    return _built((executable, "pass", "trash", "restore", "--output=json", "--", "%s/%s" % (share_id, item_id)), executable)


def build_mailboxes_argv(executable):
    return _built((executable, "pass", "settings", "mailboxes", "list", "--limit=0", "--output=json"), executable)


def build_alias_create_argv(executable, share_id, prefix, mailbox, title):
    return _built((executable, "pass", "aliases", "create", "--vault=%s" % share_id, "--prefix=%s" % prefix, "--mailbox=%s" % mailbox,
                   "--name=%s" % title, "--output=json"), executable)


def build_alias_toggle_argv(executable, enabled, share_id, item_id):
    return _built((executable, "pass", "aliases", "enable" if enabled else "disable", "--output=json", "--", "%s/%s" % (share_id, item_id)),
                  executable)


def build_contacts_argv(executable, share_id, item_id):
    return _built((executable, "pass", "aliases", "contacts", "list", "--limit=0", "--output=json", "--", "%s/%s" % (share_id, item_id)),
                  executable)


def build_contact_create_argv(executable, share_id, item_id, email):
    return _built((executable, "pass", "aliases", "contacts", "create", "--output=json", "--", "%s/%s" % (share_id, item_id), email),
                  executable)


def build_mailbox_set_argv(executable, share_id, item_id, mailbox):
    return _built((executable, "pass", "items", "update", "--mailbox=%s" % mailbox, "--output=json", "--", "%s/%s" % (share_id, item_id)),
                  executable)


def build_update_argv(executable, share_id, item_id):
    return _built((executable, "pass", "items", "update", _FRAMES_FLAG, "--output=json", "--", "%s/%s" % (share_id, item_id)),
                  executable)


def build_create_argv(executable, kind, share_id, title, frames=False):
    argv = [executable, "pass", "items", "create", "--type=%s" % kind, "--vault=%s" % share_id, "--name=%s" % title]
    if frames:
        argv.append(_FRAMES_FLAG)
    argv.append("--output=json")
    return _built(tuple(argv), executable)


class Profile:
    """What the runner asks before it spawns: the admissible argv, stdin and environment of this CLI."""

    @staticmethod
    def argv_allowed(argv, executable):
        return argv_allowed(argv, executable)

    @staticmethod
    def stdin_fits(spec, executable):
        data = spec.stdin
        if type(data) is not bytes:
            return False
        if _FRAMES_FLAG in spec.argv:
            return 0 < len(data) <= MAX_FRAME_BYTES
        return data == b""

    @staticmethod
    def environment(session_directory):
        # The CLI keeps its saved session under the user config directory: both variables name the private session directory. Producer
        # source (config.go: present(NAME) = set to anything): PROTON_NO_INPUT never prompts; PROTON_NO_LOG makes app.openLog write no
        # diagnostic file (which would otherwise record the command path, the NAMES of the flags set and error text under the session
        # directory on every run); PROTON_NO_UPDATE_CHECK suppresses its look for a new release (a network request nothing here needs).
        return {"HOME": session_directory, "XDG_CONFIG_HOME": session_directory, "PROTON_NO_INPUT": "1", "PROTON_NO_LOG": "1",
                "PROTON_NO_UPDATE_CHECK": "1", "PROTON_LOG_LEVEL": "error"}


PROFILE = Profile()


# -- parsers ---------------------------------------------------------------------------------------------------------
_ENVELOPE_EXTRA = ("count", "total", "page", "page_size", "has_more", "limited", "skipped")
_VAULT_ENVELOPE = frozenset(("vaults",) + _ENVELOPE_EXTRA)
_VAULT_REQUIRED = ("share_id", "vault_id", "name", "owner", "shared", "members", "hidden")
_VAULT_OPTIONAL = ("description", "address_id", "icon", "color")
_LIST_ENVELOPE = frozenset(("items",) + _ENVELOPE_EXTRA)
_ROW_REQUIRED = ("share_id", "item_id", "revision", "state", "type")
_ROW_OPTIONAL = ("create_time", "modify_time", "last_use_time", "name", "username", "email", "urls", "folder_id", "folder", "shares",
                 "access", "alias", "alias_status", "risk", "reuse_group", "excluded")
_ITEM_OPTIONAL = _ROW_OPTIONAL + ("note", "password", "totp", "holder", "number", "expiry", "cvv", "pin", "ssid", "public_key",
                                  "private_key", "identity", "alias_mailboxes", "alias_display_name", "alias_note", "alias_activity",
                                  "fields", "passkeys", "attachments", "skipped")  # skipped: ui.withSkipped on a record that could not read all
_STATES = {1: "Active", 2: "Trashed"}  # the numeric item state of the CLI's JSON, spelled as the contract's state map spells it
_TYPES = {"login": "login", "note": "note", "alias": "alias", "credit-card": "credit_card", "identity": "identity",
          "ssh-key": "ssh_key", "wifi": "wifi", "custom": "custom"}
_MUTATION_KEYS = frozenset({"action", "count", "dry_run", "kind", "ids", "name", "type", "skipped"})
_ALIAS_CREATED_KEYS = _MUTATION_KEYS | {"alias"}  # only an alias create prints its address, at the top level


def _ref_text(value):
    return _is(value, str) and 0 < len(value) <= 512 and _encodable(value)


def _envelope(stdout, key, allowed):
    doc = _load_json(stdout)
    _check(_is(doc, dict) and key in doc and set(doc) <= allowed and _is(doc[key], list))
    _check(all(_is(doc[name], int) for name in ("count", "total", "page", "page_size", "skipped") if name in doc))
    _check(all(_is(doc[name], bool) for name in ("has_more", "limited") if name in doc))
    _check("count" not in doc or doc["count"] == len(doc[key]))
    return doc


def parse_vault_binding(stdout, request):
    """True when `vaults list` holds exactly one vault with the requested share id and it has the requested vault id."""
    doc = _envelope(stdout, "vaults", _VAULT_ENVELOPE)
    rows = doc["vaults"]
    for row in rows:
        _check(_is(row, dict) and set(_VAULT_REQUIRED) <= set(row) <= set(_VAULT_REQUIRED) | set(_VAULT_OPTIONAL))
        _check(all(_is(row[name], str) for name in ("share_id", "vault_id", "name")))
        _check(all(_is(row[name], bool) for name in ("owner", "shared", "hidden")) and _is(row["members"], int))
        _check(all(_is(row[name], str) for name in _VAULT_OPTIONAL if name in row))
    mine = [row for row in rows if row["share_id"] == request.share_id]
    return len(mine) == 1 and mine[0]["vault_id"] == request.vault_id


def _row(row, request, contract, rich=False):
    _check(_is(row, dict) and set(_ROW_REQUIRED) <= set(row) <= set(_ROW_REQUIRED) | set(_ROW_OPTIONAL))
    _check(_ref_text(row["share_id"]) and _ref_text(row["item_id"]) and _is(row["revision"], int))
    _check(_is(row["state"], int) and row["state"] in _STATES and _STATES[row["state"]] in contract.state_map)
    _check(_is(row["type"], str) and row["type"] in _TYPES and _TYPES[row["type"]] in ITEM_TYPES)
    _check(_is(row.get("name", ""), str) and _encodable(row.get("name", "")))
    extra = {}
    if rich:  # the fill listing: the revision and the URL rules are the snapshot a later `items get` must still match
        urls = row.get("urls") or []
        _check(_is(urls, list) and all(_is(url, str) for url in urls))
        extra = {"revision": row["revision"], "urls": tuple(urls)}
    if row["type"] == "alias":  # the address and the status as printed; text or None, never judged here (search shares this parser)
        extra.update({name: row[name] if _is(row.get(name), str) and _encodable(row[name]) else None for name in ("alias", "alias_status")})
    return SummaryRecord(row["item_id"], row["share_id"], request.vault_id, contract.state_map[_STATES[row["state"]]],
                         _TYPES[row["type"]], row.get("name", ""), **extra)


def parse_item_list(stdout, request, contract, rich=False):
    """(records, complete). One invalid row makes the whole batch malformed. The vault id is the one verified by `vaults list`.

    ``complete`` says the producer's answer was the vault's whole active listing, as far as its own output can show. It is False when
    the producer marks the answer partial (has_more, limited, a non-zero skipped count: a row it could not read or open, or, in the
    pinned release v5.6.0-ezop.1, a whole vault it could not read) or when the envelope's total disagrees with the rows that arrived.
    An answer with no rows and none of those marks is a complete EMPTY listing: the producer's service/pass itemsFull no longer leaves
    an unreadable vault out silently (fork commit 2c148a9e, in the pinned release); it counts it in `skipped`, which is omitted only
    when zero. This is a SOURCE reading of the tagged release plus the fake-CLI tests; no live account was involved."""
    doc = _envelope(stdout, "items", _LIST_ENVELOPE)
    records = tuple(_row(row, request, contract, rich) for row in doc["items"])
    complete = (not doc.get("has_more") and not doc.get("limited") and not doc.get("skipped")
                and doc.get("total", len(records)) == len(records))
    return records, complete


def parse_trash_list(stdout, request, contract):
    """(records, complete) of `trash list --vault=SHARE`: the item listing's strict envelope, row and completeness rules (partial flags
    are never complete; an empty answer without them is a complete empty trash), and in addition every row must be in state Trashed, else the whole answer is malformed. A row
    of another share is NOT judged here: as for the item listing, the Core reports it as a scope failure. The vault id is the one verified
    by `vaults list`."""
    records, complete = parse_item_list(stdout, request, contract)
    _check(all(record.state == "trashed" for record in records))
    return records, complete


def parse_item(stdout, request):
    """The selected item's JSON object: schema (malformed), then identity (ForeignItem). Type is judged by the caller."""
    doc = _load_json(stdout)
    _check(_is(doc, dict) and set(_ROW_REQUIRED) <= set(doc) <= set(_ROW_REQUIRED) | set(_ITEM_OPTIONAL))
    _check(_ref_text(doc["share_id"]) and _ref_text(doc["item_id"]) and _is(doc["type"], str) and _is(doc["state"], int))
    _check(all(_is(doc[name], str) and _encodable(doc[name]) for name in ("password", "note") if name in doc))
    _check(all(doc.get(name) is None or _is(doc[name], list) for name in ("urls", "fields", "passkeys", "attachments", "alias_mailboxes")))
    _check(doc.get("identity") is None or _is(doc["identity"], dict))
    _check(_is(doc.get("skipped", 0), int))
    if (doc["share_id"], doc["item_id"]) != (request.share_id, request.item_id):
        raise ForeignItem("identity")
    return doc


def parse_alias_item(stdout, request, contract):
    """What a decision about an alias needs from its one `items get`, and nothing else: type, state and the alias facts (the address, the
    status, the mailbox addresses). Share and item must be the requested ones (ForeignItem); the type is judged by the caller."""
    doc = parse_item(stdout, request)
    _check(doc["state"] in _STATES and _STATES[doc["state"]] in contract.state_map)
    alias, status, boxes = doc.get("alias"), doc.get("alias_status"), doc.get("alias_mailboxes")
    _check(all(value is None or (_is(value, str) and _encodable(value)) for value in (alias, status)))
    _check(boxes is None or all(_is(box, str) and _encodable(box) for box in boxes))
    return {"type": doc["type"], "state": contract.state_map[_STATES[doc["state"]]], "alias": alias, "alias_status": status,
            "alias_mailboxes": None if boxes is None else tuple(boxes)}


_MAILBOX_ENVELOPE = frozenset(("mailboxes",) + _ENVELOPE_EXTRA)
_MAILBOX_REQUIRED = ("id", "email", "default", "verified")
_MAILBOX_OPTIONAL = ("pending", "aliases")


def parse_mailboxes(stdout):
    """The account's mailboxes of `settings mailboxes list --limit=0` -> tuple of {"email", "default", "verified"} in the CLI's order.
    The id, the pending address and the alias count are checked and dropped. A partial answer (more pages, a limit, skipped rows, a total
    that disagrees with the rows) proves neither which mailbox is the default nor that an address is unique, so it is malformed."""
    doc = _envelope(stdout, "mailboxes", _MAILBOX_ENVELOPE)
    rows = doc["mailboxes"]
    _check(not doc.get("has_more") and not doc.get("limited") and not doc.get("skipped") and doc.get("total", len(rows)) == len(rows))
    for row in rows:
        _check(_is(row, dict) and set(_MAILBOX_REQUIRED) <= set(row) <= set(_MAILBOX_REQUIRED) | set(_MAILBOX_OPTIONAL))
        _check(_is(row["id"], int) and _ref_text(row["email"]))
        _check(_is(row["default"], bool) and _is(row["verified"], bool))
        _check(("pending" not in row or _is(row["pending"], str)) and ("aliases" not in row or _is(row["aliases"], int)))
    return tuple({"email": row["email"], "default": row["default"], "verified": row["verified"]} for row in rows)


_CONTACT_ENVELOPE = frozenset(("contacts",) + _ENVELOPE_EXTRA)
_CONTACT_REQUIRED = ("id", "email", "reverse_alias")
_CONTACT_COUNTS = ("forwarded", "replied", "blocked_in", "created")


def parse_contacts(stdout):
    """The contacts of `aliases contacts list --limit=0` -> tuple of {"id", "email", "reverse_alias", "blocked"} (blocked: a bool, or None when
    the row does not say). The name and the counters are checked and dropped. A partial answer is malformed, as for the mailboxes."""
    doc = _envelope(stdout, "contacts", _CONTACT_ENVELOPE)
    rows = doc["contacts"]
    _check(not doc.get("has_more") and not doc.get("limited") and not doc.get("skipped") and doc.get("total", len(rows)) == len(rows))
    for row in rows:
        _check(_is(row, dict) and set(_CONTACT_REQUIRED) <= set(row) <= set(_CONTACT_REQUIRED) | {"name", "blocked"} | set(_CONTACT_COUNTS))
        _check(_is(row["id"], int) and _ref_text(row["email"]) and _ref_text(row["reverse_alias"]))
        _check(all(_is(row[name], int) for name in _CONTACT_COUNTS if name in row))
        _check(("name" not in row or _is(row["name"], str)) and ("blocked" not in row or _is(row["blocked"], bool)))
    return tuple({"id": str(row["id"]), "email": row["email"], "reverse_alias": row["reverse_alias"], "blocked": row.get("blocked")}
                 for row in rows)


def parse_contact_created(stdout, email):
    """The id of the contact `aliases contacts create` made, or None when its output does not prove it: the producer's own result object
    (action created, count 1, no dry run, kind contact, the one id of the new contact, the requested address as its name)."""
    try:
        doc = _load_json(stdout)
    except MalformedOutput:
        return None
    if not (_is(doc, dict) and {"action", "count", "dry_run", "kind", "ids"} <= set(doc) <= _MUTATION_KEYS and _is(doc["ids"], list)):
        return None
    if (doc["action"] != "created" or doc["count"] != 1 or doc["dry_run"] is not False or doc["kind"] != "contact" or len(doc["ids"]) != 1
            or not _is(doc["ids"][0], str) or not _is_ref(doc["ids"][0]) or doc.get("name", email) != email):
        return None
    return doc["ids"][0]


def parse_fill_item(stdout, request, contract):
    """The login a fill uses, from its one `items get`: the snapshot facts (state, revision, URL rules), the login texts and a bare
    ``has_totp`` (a stored seed, in the login or in a totp custom field as `items totp` itself looks). The seed is never copied."""
    doc = parse_item(stdout, request)
    if doc["type"] != "login":
        raise WrongItemType("type")
    _check(_is(doc["revision"], int) and doc["state"] in _STATES and _STATES[doc["state"]] in contract.state_map)
    urls = doc.get("urls") or []
    _check(all(_is(url, str) for url in urls) and all(_is(doc.get(name, ""), str) and _encodable(doc.get(name, ""))
                                                       for name in ("username", "email", "password")))
    seeds = [doc.get("totp")] + [f.get("value") for f in doc.get("fields") or () if _is(f, dict) and f.get("type") == "totp"]
    return {"state": contract.state_map[_STATES[doc["state"]]], "revision": doc["revision"], "urls": tuple(urls),
            "name": doc.get("name", ""), "username": doc.get("username", ""), "email": doc.get("email", ""), "password": doc.get("password", ""),
            "has_totp": any(_is(seed, str) and seed != "" for seed in seeds)}


_TOTP_KEYS = frozenset({"code", "expires_in_seconds", "skipped"})
_TOTP_CODE = re.compile(r"[0-9]{4,12}")


def parse_totp(stdout):
    """(code, seconds left) of `items totp --output=json` (internal/otp Code: ``code``, ``expires_in_seconds``; the envelope may add
    ``skipped``). Anything else is malformed; the code is digits only."""
    doc = _load_json(stdout)
    _check(_is(doc, dict) and {"code", "expires_in_seconds"} <= set(doc) <= _TOTP_KEYS)
    _check(_is(doc["code"], str) and _TOTP_CODE.fullmatch(doc["code"]) is not None)
    _check(_is(doc["expires_in_seconds"], int) and 0 <= doc["expires_in_seconds"] <= 86400)
    return doc["code"], doc["expires_in_seconds"]


def parse_item_value(stdout, request, kind, key):
    """Only ``key`` of the one selected item of type ``kind`` (an absent key is the CLI's omitted empty string)."""
    doc = parse_item(stdout, request)
    if doc["type"] != kind:
        raise WrongItemType("type")
    value = doc.get(key, "")
    _check(_is(value, str) and _encodable(value))  # a username or email that is not text is malformed, never another field's value
    return value


def parse_mutation(stdout, action, share_id, item_id=None, keys=_MUTATION_KEYS):
    """The result object of a create or update -> ("id", item id) | ("none", None) | ("contradiction", None).

    The producer (kit.Create / kit.Mutate -> ui.Result with --output=json) prints this object only AFTER the service call returned, and
    always with the keys action, count, dry_run and ids. So exit 0 together with this exact object, naming the requested share (and,
    for an update, the requested item), is what proves the write. Anything else is NOT proof and the caller maps both other answers to
    an unproved write: "none" = the output is not that object (another build, an ignored flag, truncation); "contradiction" = it is,
    but disagrees with the request (another action, a count other than one, a dry run, another share or item)."""
    try:
        doc = _load_json(stdout)
    except MalformedOutput:
        return "none", None
    if not (_is(doc, dict) and {"action", "count", "dry_run", "ids"} <= set(doc) <= keys and _is(doc["ids"], list)
            and all(_is(i, str) for i in doc["ids"]) and _is(doc["action"], str) and _is(doc["count"], int)
            and _is(doc["dry_run"], bool)):
        return "none", None
    if doc["action"] != action or doc["count"] != 1 or doc["dry_run"] or len(doc["ids"]) != 1:
        return "contradiction", None
    share, slash, item = doc["ids"][0].partition("/")
    if not slash or share != share_id or not _is_ref(item) or (item_id is not None and item != item_id):
        return "contradiction", None
    return "id", item


def parse_alias_created(stdout, share_id, prefix):
    """The result of `aliases create` -> ("id", item id, address) | ("none", None, None) | ("contradiction", None, None). It must pass
    ``parse_mutation`` for a create (the one new item in the requested share) and, besides, carry the address as ``alias``: text that is
    longer than the prefix this server asked for and starts with it."""
    state, item = parse_mutation(stdout, "created", share_id, keys=_ALIAS_CREATED_KEYS)
    if state != "id":
        return state, None, None
    address = _load_json(stdout).get("alias")  # parse_mutation has just loaded this very text
    if not _is(address, str) or not _ref_text(address):
        return "none", None, None
    if not address.startswith(prefix) or len(address) == len(prefix):
        return "contradiction", None, None
    return "id", item, address


# -- port -----------------------------------------------------------------------------------------------------------
def _failed(termination, contained, stdout_n=0, stderr_n=0):
    return PortResult("unclassified", termination, contained, stdout_n, stderr_n)


class _Stop(Exception):
    """Internal: the operation ends with this PortResult. Carries no output."""

    def __init__(self, result):
        super().__init__("stop")
        self.result = result


class CommunityAdapter:
    """ExecutionPort over an injected ProcessRunner for the community CLI."""

    def __init__(self, runner):
        self._runner = runner

    def execute(self, request):
        result = self._execute(request)
        if getattr(request, "role", None) in _WRITE_ROLES and isinstance(result, PortResult):
            result = replace(result, dispatch="not_started" if result.termination == "spawn_failed" else "started")
        return result

    # -- planning: everything that can be judged before a process exists --------------------------------------------------
    def _plan(self, request):
        exe, share = request.executable, request.share_id
        if not all(type(part) is str and part for part in (exe, share, request.vault_id)):
            raise ValueError("a request names its executable, share and vault")
        if not (type(request.remaining_s) in (int, float) and request.remaining_s > 0):
            raise ValueError("no time")
        role, contract = request.role, request.contract
        if role in ("discovery", "fill_list"):
            if role == "fill_list" and (request.selector_id != "fill" or "fill" not in contract.operations):
                raise ValueError("the bound contract or operation does not allow a fill listing")
            return {"main": build_list_argv(exe, share)}
        if role in ("totp_get", "totp_code"):
            if request.selector_id != "login.totp" or request.selector_id not in contract.selector_map or "read.login" not in contract.operations:
                raise ValueError("the bound contract or selector does not allow a code read")
            return {"main": (build_get_argv if role == "totp_get" else build_totp_argv)(exe, share, request.item_id)}
        if role in ("fill_get", "fill_totp"):
            if request.selector_id != "fill" or "fill" not in contract.operations:
                raise ValueError("the bound contract or operation does not allow a fill")
            build = build_get_argv if role == "fill_get" else build_totp_argv
            return {"main": build(exe, share, request.item_id)}
        if role == "read":
            if (request.selector_id not in LOGIN_SELECTORS or request.selector_id == "login.totp"  # the seed is never a value to read
                    or request.selector_id not in contract.selector_map):
                raise ValueError("the bound contract or selector does not allow a login read")
            return {"main": build_get_argv(exe, share, request.item_id), "kind": "login", "key": contract.selector_map[request.selector_id]}
        if role == "note":
            if "read.note" not in contract.operations or request.selector_id not in NOTE_SELECTORS:
                raise ValueError("the bound contract or selector does not allow a note read")
            return {"main": build_get_argv(exe, share, request.item_id), "kind": "note", "key": "note"}
        if role == "create":
            return self._plan_create(request)
        if role == "update":
            return self._plan_update(request)
        if role == "trash":
            return self._plan_trash(request)
        if role == "restore":
            return self._plan_restore(request)
        if role == "trash_list":
            if request.selector_id != "trash.list" or "trash.list" not in contract.operations:
                raise ValueError("the bound contract or operation does not allow a trash listing")
            return {"main": build_trash_list_argv(exe, share)}
        if role in _ALIAS_ROLES:
            return self._plan_alias(request)
        raise ValueError("unknown role")

    @staticmethod
    def _plan_alias(request):
        """The alias steps: the account's mailboxes, one `items get` of the alias in question, the create and the two toggles. The
        selector is the operation the step belongs to, and the bound contract must carry it."""
        exe, share, role, operation = request.executable, request.share_id, request.role, request.selector_id
        if operation not in _ALIAS_ROLES[role] or operation not in request.contract.operations:
            raise ValueError("the bound contract or operation does not allow this alias step")
        if role == "mailboxes":
            return {"main": build_mailboxes_argv(exe)}
        if role == "alias_create":
            fields = request.fields
            if type(request.title) is not str or type(fields) is not dict or set(fields) != {"prefix", "mailbox"}:
                raise ValueError("an alias create names a title, a prefix and a mailbox")
            return {"main": build_alias_create_argv(exe, share, fields["prefix"], fields["mailbox"], request.title), "prefix": fields["prefix"]}
        if role == "alias_get":
            return {"main": build_get_argv(exe, share, request.item_id)}
        if role == "contacts":
            return {"main": build_contacts_argv(exe, share, request.item_id)}
        if role in ("contact_create", "mailbox_set"):
            name = "email" if role == "contact_create" else "mailbox"
            fields = request.fields
            if type(fields) is not dict or set(fields) != {name}:
                raise ValueError("this alias step names one %s" % name)
            if role == "mailbox_set":
                return {"main": build_mailbox_set_argv(exe, share, request.item_id, fields[name])}
            return {"main": build_contact_create_argv(exe, share, request.item_id, fields[name]), "email": fields[name]}
        return {"main": build_alias_toggle_argv(exe, role == "alias_enable", share, request.item_id)}

    @staticmethod
    def _plan_trash(request):
        if request.selector_id != "trash.item" or "trash.item" not in request.contract.operations or request.fields is not None:
            raise ValueError("the bound contract or operation does not allow this trash")
        return {"main": build_trash_argv(request.executable, request.share_id, request.item_id), "kind": None, "state": _ACTIVE_STATE,
                "preflight": build_get_argv(request.executable, request.share_id, request.item_id)}

    @staticmethod
    def _plan_restore(request):
        if request.selector_id != "trash.restore" or "trash.restore" not in request.contract.operations or request.fields is not None:
            raise ValueError("the bound contract or operation does not allow this restore")
        return {"main": build_restore_argv(request.executable, request.share_id, request.item_id), "kind": None, "state": _TRASHED_STATE,
                "preflight": build_get_argv(request.executable, request.share_id, request.item_id)}

    @staticmethod
    def _plan_create(request):
        kind = {"create.login": "login", "create.note": "note"}.get(request.selector_id)
        fields = request.fields
        if kind is None or request.selector_id not in request.contract.operations or type(fields) is not dict:
            raise ValueError("the bound contract or operation does not allow this create")
        own = {"login": ("login.username", "login.email", "login.password"), "note": ("note.body",)}[kind]
        if not set(fields) <= set(own) or not all(type(v) is str for v in fields.values()):
            raise ValueError("a create takes only the kind's own text fields")
        frames = {}  # password, note, username and email all travel on the private channel; an empty value is "not given"
        for selector, name in _CREATE_FRAMES.items():
            if fields.get(selector):
                frames[name] = fields[selector]
        argv = build_create_argv(request.executable, kind, request.share_id, request.title, bool(frames))
        return {"main": argv, "stdin": encode_frames(frames) if frames else b"", "kind": kind}

    @staticmethod
    def _plan_update(request):
        kind, selectors = _UPDATE_SELECTORS.get(request.selector_id, (None, ()))
        fields = request.fields
        if kind is None or request.selector_id not in request.contract.operations:
            raise ValueError("the bound contract or operation does not allow this update")
        # this backend edits a login's password, username and email (any non-empty subset) or a note's body, nothing else
        if type(fields) is not dict or not fields or not set(fields) <= set(selectors):
            raise ValueError("an update takes only the fields this backend edits")
        stdin = encode_frames({_CREATE_FRAMES[selector]: value for selector, value in fields.items()})
        return {"main": build_update_argv(request.executable, request.share_id, request.item_id), "stdin": stdin, "kind": kind,
                "preflight": build_get_argv(request.executable, request.share_id, request.item_id)}

    # -- running ------------------------------------------------------------------------------------------------------------
    def _run(self, request, argv, stdout_limit, deadline, stdin=b""):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _Stop(_failed("spawn_failed", False))  # the budget is gone before this process: nothing was started
        spec = ProcessSpec(argv, request.session_directory, stdout_limit, request.stderr_budget, remaining, stdin=stdin)
        outcome = self._runner.run(spec)
        if (not isinstance(outcome, ProcessOutcome) or outcome.termination not in _TERMINATIONS
                or type(outcome.stdout) is not bytes or type(outcome.stderr) is not bytes):
            raise ValueError("not a process outcome")  # the caller decides what that means for the step it was running
        return outcome, spec

    @staticmethod
    def _ended(outcome, spec, stdin_needed=False):
        """None when the process exited 0 within its limits; otherwise the PortResult that says how it ended."""
        contained = outcome.contained is True
        out_n, err_n = len(outcome.stdout), len(outcome.stderr)
        if out_n > spec.stdout_limit or err_n > spec.stderr_limit:
            return _failed("limit", contained, out_n, err_n)
        if outcome.termination != "exited":
            return _failed(outcome.termination, contained, out_n, err_n)
        if type(outcome.exit_code) is not int or outcome.exit_code != 0:
            return _failed("exited", contained, out_n, err_n)
        if stdin_needed and outcome.stdin_written is not True:
            return _failed("exited", contained, out_n, err_n)  # exit 0 with part of the frames never handed over proves nothing
        return None

    def _execute(self, request):
        writing = getattr(request, "role", None) in _WRITE_ROLES
        try:
            plan = self._plan(request)
            deadline = time.monotonic() + request.remaining_s
        except Exception:  # noqa: BLE001 - builder, contract or request failure; never carry its text
            return _failed("spawn_failed", False)
        try:
            self._verify_vault(request, deadline, writing)
            if "preflight" in plan:
                self._preflight(request, plan, deadline)
        except _Stop as stop:
            return _failed("spawn_failed", False) if writing else stop.result  # a step before the write is not the write
        except Exception:  # noqa: BLE001 - nothing has been written yet
            return _failed("spawn_failed", False)
        try:
            outcome, spec = self._run(request, plan["main"], request.stdout_budget, deadline, plan.get("stdin", b""))
            early = self._ended(outcome, spec, stdin_needed=bool(plan.get("stdin")))
            if early is not None:
                return early
            return self._parse(request, plan, outcome)
        except _Stop as stop:
            return stop.result
        except Exception:  # noqa: BLE001 - once a write may have started a failure is "lost", never "not started"
            return _failed("timeout" if writing else "spawn_failed", False)

    def _verify_vault(self, request, deadline, writing):
        """The configured (vault id, share id) pair must exist exactly; before any secret is released or anything is written."""
        contained = False
        try:
            outcome, spec = self._run(request, build_vaults_argv(request.executable), min(_VERIFY_STDOUT, request.stdout_budget), deadline)
            contained = outcome.contained is True
            early = self._ended(outcome, spec)
            if early is not None:
                raise _Stop(early)
            bound = parse_vault_binding(outcome.stdout, request)
        except MalformedOutput:
            raise _Stop(_failed("exited", False) if writing else PortResult("malformed", "exited", contained, 0, 0)) from None
        if not bound:
            raise _Stop(PortResult("scope_mismatch", "exited", contained, 0, 0))

    def _preflight(self, request, plan, deadline):
        """An update's, trash's or restore's target must be the requested item (and, for an update, of the kind the operation edits; for a
        trash, an ACTIVE item; for a restore, a TRASHED one), before the write is started."""
        try:
            outcome, spec = self._run(request, plan["preflight"], request.stdout_budget, deadline)
            early = self._ended(outcome, spec)
            if early is not None:
                raise _Stop(early)
            doc = parse_item(outcome.stdout, request)
            if plan["kind"] is not None and doc["type"] != plan["kind"]:
                raise WrongItemType("type")
            if plan.get("state") is not None and doc["state"] != plan["state"]:
                raise WrongState("state")
        except (MalformedOutput, ForeignItem, WrongItemType, WrongState):
            raise _Stop(_failed("spawn_failed", False)) from None

    @staticmethod
    def _parse(request, plan, outcome):
        contained = outcome.contained is True
        out_n, err_n = len(outcome.stdout), len(outcome.stderr)
        role = request.role
        try:
            if role in ("discovery", "fill_list"):
                records, complete = parse_item_list(outcome.stdout, request, request.contract, rich=role == "fill_list")
                return PortResult("qualified_success", "exited", contained, out_n, err_n, None, records, complete)
            if role in ("fill_get", "totp_get"):
                value = parse_fill_item(outcome.stdout, request, request.contract)
                return PortResult("qualified_success", "exited", contained, out_n, err_n, value=value)
            if role in ("fill_totp", "totp_code"):
                return PortResult("qualified_success", "exited", contained, out_n, err_n, value=parse_totp(outcome.stdout))
            if role in ("read", "note"):
                value = parse_item_value(outcome.stdout, request, plan["kind"], plan["key"])
                return PortResult("qualified_success", "exited", contained, out_n, err_n, value=value)
            if role == "trash_list":
                records, complete = parse_trash_list(outcome.stdout, request, request.contract)
                return PortResult("qualified_success", "exited", contained, out_n, err_n, None, records, complete)
            if role == "mailboxes":
                return PortResult("qualified_success", "exited", contained, out_n, err_n, value=parse_mailboxes(outcome.stdout))
            if role == "alias_get":
                return PortResult("qualified_success", "exited", contained, out_n, err_n,
                                  value=parse_alias_item(outcome.stdout, request, request.contract))
            if role == "contacts":
                return PortResult("qualified_success", "exited", contained, out_n, err_n, value=parse_contacts(outcome.stdout))
            if role == "contact_create":
                contact_id = parse_contact_created(outcome.stdout, plan["email"])
                if contact_id is None:  # only the producer's own result object proves the create
                    return _failed("exited", contained, out_n, err_n)
                return PortResult("qualified_success", "exited", contained, out_n, err_n, value={"contact_id": contact_id})
            if role == "alias_create":
                state, new_id, address = parse_alias_created(outcome.stdout, request.share_id, plan["prefix"])
                if state != "id":  # the producer's own result object with an address that fits the prefix proves the create
                    return _failed("exited", contained, out_n, err_n)
                return PortResult("qualified_success", "exited", contained, out_n, err_n, value={"address": address}, item_id=new_id)
            action, item_id = _MUTATION_ACTIONS[role], (None if role == "create" else request.item_id)
            state, new_id = parse_mutation(outcome.stdout, action, request.share_id, item_id)
            if state != "id":  # only the producer's own result object, matching the request, proves the write (see parse_mutation)
                return _failed("exited", contained, out_n, err_n)
            return PortResult("qualified_success", "exited", contained, out_n, err_n, item_id=new_id if role == "create" else None)  # new_id: proved
        except ForeignItem:
            return PortResult("scope_mismatch", "exited", contained, out_n, err_n)
        except WrongItemType:
            return PortResult("unresolved", "exited", contained, out_n, err_n)
        except MalformedOutput:
            return PortResult("malformed", "exited", contained, out_n, err_n)
