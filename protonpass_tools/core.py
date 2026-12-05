"""Host-independent operations/policy core (design sections 4, 5, 7, 9).

Imports no host-framework, process or network module. The core re-reads the operator's
configuration file into an immutable snapshot on every call and again before
every port call, applies one fixed check order, and answers every call with a
sanitized receipt and exactly one log record. It never raises out of
``Core.call``. The only dispatch seam is the injected execution port.
"""

import json
import logging
import os
import platform
import re
import secrets
import stat
import sys
import threading
import time
import unicodedata
from functools import partial
from types import SimpleNamespace

from .contracts import (
    ITEM_TYPES, LOGIN_SELECTORS, SELECTORS, SESSION_TYPES, STATES, ConfigSnapshot, Limits, PortRequest, PortResult,
    Session, SummaryRecord, VaultConfig,
)

LOGGER = logging.getLogger("protonpass_tools")
CONFIG_SCHEMA = "protonpass-tools.config/v1"
DISCOVER_MODES = ("enumerate", "item_id_exact", "title_exact", "title_contains")
PROJECTIONS = ("id_type", "id_type_title")
MAX_QUERY_WORDS = 8  # title_contains: at most this many whitespace-separated words
# discover: WHICH limit a `limit_reached` coverage hit (fixed words, never data). matches_over_limit: more matches than the request's `limit`;
# output_limit: the listing exceeded the stdout/stderr budget; records_limit: the scanned-record ceiling; timeout: the wall clock; busy: the
# instance's concurrency allowance. The same triple (incomplete|unavailable / resource_limit) used to hide the difference.
LIMIT_REASONS = ("matches_over_limit", "output_limit", "records_limit", "timeout", "busy")
# trash.item moves ONE named item to the recoverable trash and trash.restore brings ONE named item back out of it; trash.list is the
# read of one vault's trash (ids, titles and types only). There is deliberately no permanent-deletion operation.
WRITE_OPERATIONS = ("create.login", "create.note", "update.login", "update.note", "trash.item", "trash.restore")
TRASH_LIST = "trash.list"
FILL = "fill"  # browser login fill: called by the host-boundary handler with the page's real origin, never by the model
# Email aliases. A new alias and a new contact need the vault's `create` flag, disable, enable and the change of the mailbox its `update` flag,
# and the three listings its `titles` flag: there is no flag of their own. Nothing here removes an alias or a contact for good, blocks or
# allows a contact, or changes anything of an alias but its status and its one mailbox.
ALIAS_CREATES = ("alias.create", "alias.contact_create")
ALIAS_WRITES = frozenset(ALIAS_CREATES + ("alias.disable", "alias.enable", "alias.set_mailbox"))
ALIAS_OPERATIONS = ("alias.create", "alias.list", "alias.mailboxes", "alias.disable", "alias.enable", "alias.contact_create",
                    "alias.contact_list", "alias.set_mailbox")
OPERATIONS = ("status", "discover", "read.login", "read.note", TRASH_LIST, FILL) + WRITE_OPERATIONS + ALIAS_OPERATIONS
PREFIX_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"  # the characters of a prefix this server makes up ...
PREFIX_LENGTH = 10  # ... and how many
MIN_OTP_VALIDITY_S = 4  # a TOTP code with less than this left when it is handed over is not typed: one wait for the next code, else refused
MIN_OTP_VALIDITY_RANGE_S = (4, 20)  # the values the server setting accepts: above the browser write budget (WRITE_TIMEOUT_S, 3 s), well inside one 30 s period


def check_min_otp_validity(value):
    """The setting as a whole number of seconds inside ``MIN_OTP_VALIDITY_RANGE_S``; anything else raises ``ValueError``."""
    low, high = MIN_OTP_VALIDITY_RANGE_S
    if type(value) is not int or not low <= value <= high:
        raise ValueError("the minimum TOTP validity must be a whole number of seconds from %d to %d" % (low, high))
    return value
OTP_PERIOD_SLACK_S = 0.5  # the wait for the next code ends this long after the backend's `expires` (it rounds up)
OTP_DEADLINE_MARGIN_S = 10  # the wait happens only when this much of the deadline is left after it (two backend reads)
TOTP_SELECTOR = "login.totp"  # the current code of a login, read through `items get` and `items totp`, never the seed
NOTE_SELECTOR = "note.body"  # the one fixed selector of read.note (Story 2.1) and of the note writes
LOGIN_WRITE_SELECTORS = frozenset({"login.username", "login.email", "login.password"})  # the builtin login fields a write may name

# (outcome, code, next_action) triples used by this slice
OK = ("ok", "none", "none")
FOUND = ("found", "none", "none")
NOT_FOUND = ("not_found", "none", "none")
AMBIGUOUS = ("ambiguous", "none", "narrow_scope")
DISABLED = ("unavailable", "capability_disabled", "inspect_capability")
UNKNOWN_OPERATION = ("denied", "unknown_operation", "correct_request")
INVALID_REQUEST = ("denied", "invalid_request", "correct_request")
INVALID_REASON = ("denied", "invalid_reason", "correct_request")
SCOPE_DENIED = ("denied", "scope_denied", "contact_operator")
PERMISSION_DENIED = ("denied", "permission_denied", "contact_operator")
SESSION_UNAVAILABLE = ("unavailable", "session_unavailable", "contact_operator")
UPSTREAM_UNAVAILABLE = ("unavailable", "upstream_unavailable", "contact_operator")
SCHEMA_MISMATCH = ("unavailable", "schema_mismatch", "inspect_capability")
FIELD_MISSING = ("unavailable", "field_missing", "correct_request")
SCOPE_FAILURE = ("unavailable", "scope_denied", "inspect_capability")
RESOURCE_UNAVAILABLE = ("unavailable", "resource_limit", "narrow_scope")
RESOURCE_INCOMPLETE = ("incomplete", "resource_limit", "narrow_scope")
FAILED_REJECTED = ("failed", "upstream_rejected", "correct_request")  # a write the upstream provably rejected: nothing changed
UNCERTAIN_WRITE = ("uncertain_write", "commit_unknown", "contact_operator")  # a started write whose effect is unproved
COVERAGE_UNKNOWN = ("incomplete", "coverage_unknown", "inspect_capability")
# exactly one observed title match under unknown coverage: usable as it is (nothing to correct), uniqueness and absence stay unknown
COVERAGE_ONE_TITLE = ("incomplete", "coverage_unknown", "none")
NO_MATCHING_LOGIN = ("not_found", "no_matching_login", "correct_request")
SNAPSHOT_CHANGED = ("denied", "snapshot_changed", "none")
OTP_EXPIRING = ("unavailable", "otp_expiring", "none")
NO_TOTP = ("unavailable", "no_totp", "correct_request")  # login.totp of an item that is no login or has no TOTP seed
TITLE_MISMATCH = ("denied", "title_mismatch", "correct_request")
FORM_NOT_SUBMITTABLE = ("denied", "form_not_submittable", "none")
TITLE_NOT_UNIQUE = ("denied", "title_not_unique", "contact_operator")
MAILBOX_NOT_UNIQUE = ("denied", "mailbox_not_unique", "contact_operator")

_KEY_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_ID_CONTROL = ("Cc", "Cf", "Zl", "Zp")
_REASON_CONTROL = ("Cc", "Cf", "Cs", "Zl", "Zp")
_VAULT_ENTRY_KEYS = {"vault_id", "share_id", "search", "titles", "read", "create", "update", "trash", "fill", "fill_otp", "fill_formless", "fill_www"}
_PREFIX = re.compile(r"[a-z0-9._-]{1,40}")  # a prefix the model names itself; the generated one is made of PREFIX_ALPHABET only
_ORIGIN_AUTHORITY = re.compile(r"(?P<host>[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:.]+\])(?::(?P<port>[1-9][0-9]{0,4}))?")
_IPV4 = re.compile(r"[0-9]+(?:\.[0-9]+){3}")
_DEFAULT_PORTS = {"http": "80", "https": "443"}


class ConfigError(Exception):
    """The configuration file is unusable. Carries no file content."""


class _Refuse(Exception):
    """A refusal carrying its receipt triple (pre-dispatch, or a call-ending failure)."""

    def __init__(self, triple, limit_reached=False, reason=None):
        super().__init__(triple[1])
        self.triple = triple
        self.limit_reached = limit_reached
        self.reason = reason  # a fixed word naming WHICH limit (discover only; see LIMIT_REASONS)


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# -- configuration ------------------------------------------------------------------------
def _abs_normalized(value):
    return isinstance(value, str) and "\x00" not in value and os.path.isabs(value) and os.path.normpath(value) == value


def _has_control(value, categories=_ID_CONTROL):
    return any(unicodedata.category(ch) in categories for ch in value)


def _opaque_id(value):
    if type(value) is not str or not value or _has_control(value):
        return False
    try:
        return len(value.encode("utf-8")) <= 512
    except UnicodeEncodeError:
        return False


def _unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ConfigError("duplicate key")
        out[key] = value
    return out


def _reject_constant(_name):
    raise ConfigError("non-finite constant")


def _build_session(raw):
    if type(raw) is not dict or set(raw) != {"directory", "type", "executable"}:
        raise ConfigError("session")
    if not _abs_normalized(raw["directory"]) or not _abs_normalized(raw["executable"]):
        raise ConfigError("session path")
    if type(raw["type"]) is not str or raw["type"] not in SESSION_TYPES:
        raise ConfigError("session type")
    return Session(raw["directory"], raw["type"], raw["executable"])


def _build_vault(key, raw):
    if type(raw) is not dict or not {"vault_id", "share_id"} <= set(raw) or set(raw) - _VAULT_ENTRY_KEYS:
        raise ConfigError("vault entry")
    if not _opaque_id(raw["vault_id"]) or not _opaque_id(raw["share_id"]):
        raise ConfigError("vault ids")
    flags = {}
    for name in ("search", "titles", "create", "update", "trash", "fill", "fill_otp", "fill_formless", "fill_www"):
        flags[name] = raw.get(name, False)
        if type(flags[name]) is not bool:
            raise ConfigError("flag")
    read = raw.get("read", [])
    if type(read) is not list or any(type(item) is not str or item not in SELECTORS for item in read):
        raise ConfigError("selector")  # element types are checked before anything hashes them
    if len(set(read)) != len(read):
        raise ConfigError("read")
    return VaultConfig(key, raw["vault_id"], raw["share_id"], flags["search"], flags["titles"], tuple(read),
                       flags["create"], flags["update"], flags["trash"], flags["fill"], flags["fill_otp"], flags["fill_formless"], flags["fill_www"])


def _build_snapshot(doc):
    if type(doc) is not dict or set(doc) != {"schema", "session", "vaults"} or doc["schema"] != CONFIG_SCHEMA:
        raise ConfigError("top level")
    session = _build_session(doc["session"])
    raw_vaults = doc["vaults"]
    if type(raw_vaults) is not dict or not 1 <= len(raw_vaults) <= 64:
        raise ConfigError("vaults")
    vaults = {}
    for key, raw in raw_vaults.items():
        if not _KEY_RE.fullmatch(key):
            raise ConfigError("vault key")
        vaults[key] = _build_vault(key, raw)
    if len({v.vault_id for v in vaults.values()}) != len(vaults) or len({v.share_id for v in vaults.values()}) != len(vaults):
        raise ConfigError("not one-to-one")
    return ConfigSnapshot(session, vaults)


def load_config(locator, max_bytes=Limits.config_bytes):
    """Read and validate the operator file into an immutable snapshot, or raise ConfigError."""
    if not _abs_normalized(locator):
        raise ConfigError("locator")
    try:
        # open first (never blocking), then judge the opened file: no check-then-open race, no FIFO hang
        with os.fdopen(os.open(locator, os.O_RDONLY | os.O_NONBLOCK), "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
                raise ConfigError("file")
            data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ConfigError("file size")
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    except (OSError, ValueError, RecursionError):  # UnicodeDecodeError is a ValueError
        raise ConfigError("unreadable or invalid") from None
    return _build_snapshot(doc)


# -- origins (browser login fill) ----------------------------------------------------------------
def url_origin(value):
    """The canonical origin ``scheme://host[:port]`` of a login URL, or None when the value does not name exactly one.

    Only a plain address with an explicit ``http``/``https`` scheme counts: a URL rule (``never:``, ``regex:``, ``pattern:``, ``starts-with:``,
    ``exact-host:``, ``exact-url:``, ``rule-N:``) and an address without a scheme are skipped. The host is ASCII, lower case, without a
    trailing dot, userinfo, backslash, percent escape or whitespace; the port is canonical and dropped when it is the scheme's default; the
    path, query and fragment are ignored. There is no subdomain, ``www`` or Unicode-host guessing (a non-ASCII host never matches, which is the
    safe direction), and no URL library: a value this parser does not understand is not an origin. ``location.origin`` of the page goes
    through the same function, so both sides are spelled alike; the opaque origin ``null`` is not an origin."""
    if type(value) is not str or not value.isascii() or len(value) > 2048:
        return None
    scheme, sep, rest = value.partition("://")
    scheme = scheme.lower()
    if not sep or scheme not in _DEFAULT_PORTS:
        return None
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0].lower()
    parsed = _ORIGIN_AUTHORITY.fullmatch(authority)
    if parsed is None:
        return None
    port = parsed.group("port")
    if port is not None:
        if int(port) > 65535:
            return None
        if port == _DEFAULT_PORTS[scheme]:
            port = None
    return "%s://%s%s" % (scheme, parsed.group("host"), "" if port is None else ":" + port)


def www_twin(origin):
    """The one other origin ``_fill`` may use when no login has exactly ``origin``: the same scheme and port with ``www.`` taken off the host,
    or put in front of it. ``origin`` is canonical (``url_origin``). Only one ``www`` label, at any level (``www.www.x`` gives ``www.x``); an
    IP host, or one that becomes an IP once ``www.`` is taken off, has none. No public-suffix list, no other prefix (``www2.``, ``m.``)."""
    scheme, _, authority = origin.partition("://")
    host, colon, port = authority.partition(":")
    if host.startswith("["):
        return None
    stripped = host[4:] if host.startswith("www.") else ""
    twin = stripped or "www." + host
    if _IPV4.fullmatch(host) or _IPV4.fullmatch(twin):
        return None
    return "%s://%s%s%s" % (scheme, twin, colon, port)


def _origins(urls):
    return {origin for origin in (url_origin(url) for url in urls) if origin is not None}


# -- request shapes (closed per operation) --------------------------------------------------
def _closed_dict(args, allowed, required):
    if not isinstance(args, dict) or not all(isinstance(k, str) for k in args):
        raise _Refuse(INVALID_REQUEST)
    if not set(args) <= allowed or not required <= set(args):
        raise _Refuse(INVALID_REQUEST)


def _text(value, max_bytes, min_bytes=0):
    """A str that encodes as strict UTF-8 within the byte bounds."""
    if type(value) is not str:
        raise _Refuse(INVALID_REQUEST)
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise _Refuse(INVALID_REQUEST) from None
    if not min_bytes <= size <= max_bytes:
        raise _Refuse(INVALID_REQUEST)
    return value


def _string_list(value, allowed=None, max_items=None):
    if type(value) is not list or not value or (max_items is not None and len(value) > max_items):
        raise _Refuse(INVALID_REQUEST)
    items = [_text(v, 1 << 20) for v in value]
    if len(set(items)) != len(items) or (allowed is not None and not set(items) <= set(allowed)):
        raise _Refuse(INVALID_REQUEST)
    return tuple(items)


def _check_request_size(args, limits, maximum=None):
    try:
        size = len(json.dumps(args, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    except (TypeError, ValueError, RecursionError, UnicodeEncodeError):
        raise _Refuse(INVALID_REQUEST) from None
    if size > (limits.request_bytes if maximum is None else maximum):
        raise _Refuse(INVALID_REQUEST)


def _check_reason(args, limits):
    """Step 3: a present reason is validated, then discarded."""
    if "reason" not in args:
        return
    reason = args["reason"]
    if not reason or len(reason.encode("utf-8")) > limits.reason_bytes or _has_control(reason, _REASON_CONTROL):
        raise _Refuse(INVALID_REASON)


def fold_title(text):
    """Caseless, accent-insensitive, compatibility-folded form of a title or a query word, used only by title_contains: NFKD, combining
    marks dropped, casefold, NFKC (so 'Café', 'CAFE', 'ＢＡＮＫ' and 'Straße'/'STRASSE' meet). A search aid, not an identity."""
    decomposed = unicodedata.normalize("NFKD", text)
    stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    return unicodedata.normalize("NFKC", stripped.casefold())


def new_prefix():
    """A prefix of PREFIX_LENGTH characters of PREFIX_ALPHABET, each drawn separately from the operating system's source of randomness."""
    return "".join(secrets.choice(PREFIX_ALPHABET) for _ in range(PREFIX_LENGTH))


def _parse_status(args, limits):
    if not isinstance(args, dict) or args:
        raise _Refuse(INVALID_REQUEST)
    return SimpleNamespace(names=())


def _parse_discover(args, limits):
    _closed_dict(args, {"mode", "vaults", "states", "type_filter", "projection", "query", "limit", "reason"},
                 {"mode", "vaults", "projection", "limit"})
    _check_request_size(args, limits)
    mode = args["mode"]
    if type(mode) is not str or mode not in DISCOVER_MODES:
        raise _Refuse(INVALID_REQUEST)
    names = _string_list(args["vaults"], max_items=limits.vaults)
    states = ("active",)
    if "states" in args:
        wanted = _string_list(args["states"], allowed=STATES)
        states = tuple(s for s in STATES if s in wanted)
    type_filter = args.get("type_filter")
    if "type_filter" in args and (type(type_filter) is not str or type_filter not in ITEM_TYPES):
        raise _Refuse(INVALID_REQUEST)
    projection = args["projection"]
    if type(projection) is not str or projection not in PROJECTIONS:
        raise _Refuse(INVALID_REQUEST)
    limit = args["limit"]
    if type(limit) is not int or not 1 <= limit <= limits.result_limit:
        raise _Refuse(INVALID_REQUEST)
    query, words = None, ()
    if mode == "enumerate":
        if "query" in args:
            raise _Refuse(INVALID_REQUEST)
    elif "query" not in args:
        raise _Refuse(INVALID_REQUEST)
    elif mode == "item_id_exact":
        query = _text(args["query"], limits.opaque_id_bytes, 1)
        if len(names) != 1 or _has_control(query):
            raise _Refuse(INVALID_REQUEST)
    elif mode == "title_contains":
        query = _text(args["query"], limits.title_query_bytes, 1)
        words = tuple(fold_title(query).split())  # every word must occur in the title, in any order
        if _has_control(query) or not 1 <= len(words) <= MAX_QUERY_WORDS:
            raise _Refuse(INVALID_REQUEST)
    else:
        query = _text(args["query"], limits.title_query_bytes, 1)
    if "reason" in args:
        _text(args["reason"], 1 << 20)
    return SimpleNamespace(names=names, mode=mode, states=states, type_filter=type_filter, projection=projection,
                           query=query, words=words, limit=limit)


def _read_title(args, limits):
    """The entry's exact name (``item_title``): non-empty, bounded like a title query, no control character. The core compares it with
    the item's real title before any value is read (``Core._check_title``)."""
    title = _text(args["item_title"], limits.title_query_bytes, 1)
    if _has_control(title):
        raise _Refuse(INVALID_REQUEST)
    return title


def _parse_read(args, limits, titled=True):
    """read.login. ``titled`` (the model's tool call): ``item_title`` is required. Not titled (run_with_secret and the process-local
    selected read, which no one approves by name): ``item_title`` does not exist."""
    extra = {"item_title"} if titled else set()
    _closed_dict(args, {"vault", "item_id", "field", "reason"} | extra, {"vault", "item_id", "field"} | extra)
    _check_request_size(args, limits)
    vault = _text(args["vault"], 1 << 20)
    item_id = _text(args["item_id"], limits.opaque_id_bytes, 1)
    if _has_control(item_id):
        raise _Refuse(INVALID_REQUEST)
    field = args["field"]
    if type(field) is not str or field not in LOGIN_SELECTORS:
        raise _Refuse(INVALID_REQUEST)
    item_title = _read_title(args, limits) if titled else None
    if "reason" in args:
        _text(args["reason"], 1 << 20)
    return SimpleNamespace(names=(vault,), vault=vault, item_id=item_id, item_title=item_title, field=field)


def _parse_read_note(args, limits, titled=True):
    """read.note takes no field argument: the selector is the fixed core ID ``note.body``. ``titled`` as for ``_parse_read``."""
    extra = {"item_title"} if titled else set()
    _closed_dict(args, {"vault", "item_id", "reason"} | extra, {"vault", "item_id"} | extra)
    _check_request_size(args, limits)
    vault = _text(args["vault"], 1 << 20)
    item_id = _text(args["item_id"], limits.opaque_id_bytes, 1)
    if _has_control(item_id):
        raise _Refuse(INVALID_REQUEST)
    item_title = _read_title(args, limits) if titled else None
    if "reason" in args:
        _text(args["reason"], 1 << 20)
    return SimpleNamespace(names=(vault,), vault=vault, item_id=item_id, item_title=item_title, field=NOTE_SELECTOR)


def _write_fields(value, allowed, limits, nonempty):
    """A write's ``fields``: a mapping of the operation's own qualified selectors to text values (control characters are legal in a
    value; strict UTF-8 is not optional). Returns a plain copy."""
    if type(value) is not dict or (nonempty and not value) or not all(type(k) is str and k in allowed for k in value):
        raise _Refuse(INVALID_REQUEST)
    return {k: _text(v, limits.value_stdout_bytes) for k, v in value.items()}


def _parse_write(operation):
    """create.*: ``vault``, ``title``, ``fields``; update.*: ``vault``, ``item_id``, ``fields`` (non-empty). Both take an optional reason."""
    kind, target = operation.split(".")
    allowed = LOGIN_WRITE_SELECTORS if target == "login" else (NOTE_SELECTOR,)
    creating = kind == "create"
    own = "title" if creating else "item_id"

    def parse(args, limits):
        _closed_dict(args, {"vault", own, "fields", "reason"}, {"vault", own, "fields"})
        _check_request_size(args, limits, limits.write_request_bytes)
        vault = _text(args["vault"], 1 << 20)
        title = item_id = None
        if creating:
            title = _text(args["title"], limits.write_request_bytes, 1)
            if _has_control(title):
                raise _Refuse(INVALID_REQUEST)
        else:
            item_id = _text(args["item_id"], limits.opaque_id_bytes, 1)
            if _has_control(item_id):
                raise _Refuse(INVALID_REQUEST)
        fields = _write_fields(args["fields"], allowed, limits, nonempty=not creating)
        if "reason" in args:
            _text(args["reason"], 1 << 20)
        return SimpleNamespace(names=(vault,), vault=vault, title=title, item_id=item_id, fields=fields)

    return parse


def _parse_trash(args, limits):
    """trash.item: one ``vault`` and one ``item_id`` (and an optional reason). No fields, title, filter or count exists to name."""
    _closed_dict(args, {"vault", "item_id", "reason"}, {"vault", "item_id"})
    _check_request_size(args, limits)
    vault = _text(args["vault"], 1 << 20)
    item_id = _text(args["item_id"], limits.opaque_id_bytes, 1)
    if _has_control(item_id):
        raise _Refuse(INVALID_REQUEST)
    if "reason" in args:
        _text(args["reason"], 1 << 20)
    return SimpleNamespace(names=(vault,), vault=vault, title=None, item_id=item_id, fields=None)


def _parse_trash_list(args, limits):
    """trash.list: one ``vault`` (and an optional reason). No item, state, filter or count exists to name."""
    _closed_dict(args, {"vault", "reason"}, {"vault"})
    _check_request_size(args, limits)
    vault = _text(args["vault"], 1 << 20)
    if "reason" in args:
        _text(args["reason"], 1 << 20)
    return SimpleNamespace(names=(vault,), vault=vault)


def _parse_alias_create(args, limits):
    """alias.create: ``vault`` and ``title`` (the entry's name: the rules of a login's title), optionally ``mailbox`` (an address, compared
    exactly with the account's verified mailboxes later) and ``prefix`` (the part before the ``@``, [a-z0-9._-]{1,40}, else nothing is
    asked of the backend). No domain, note or second mailbox exists to name."""
    _closed_dict(args, {"vault", "title", "mailbox", "prefix", "reason"}, {"vault", "title"})
    _check_request_size(args, limits, limits.write_request_bytes)
    vault = _text(args["vault"], 1 << 20)
    title = _text(args["title"], limits.write_request_bytes, 1)
    mailbox = _text(args["mailbox"], limits.title_query_bytes, 1) if "mailbox" in args else None
    prefix = args.get("prefix")
    if _has_control(title) or (mailbox is not None and _has_control(mailbox)):
        raise _Refuse(INVALID_REQUEST)
    if "prefix" in args and (type(prefix) is not str or _PREFIX.fullmatch(prefix) is None):
        raise _Refuse(INVALID_REQUEST)
    if "reason" in args:
        _text(args["reason"], 1 << 20)
    return SimpleNamespace(names=(vault,), vault=vault, title=title, mailbox=mailbox, prefix=prefix)


def _parse_alias_address(args, limits, key):
    """alias.contact_create (``email``, the correspondent's address: one token without white space, not starting with ``-``, with an ``@``
    inside) and alias.set_mailbox (``mailbox``, compared exactly with the account's verified mailboxes later): the alias's ``vault`` and
    ``item_id`` and that one address (and an optional reason)."""
    _closed_dict(args, {"vault", "item_id", key, "reason"}, {"vault", "item_id", key})
    _check_request_size(args, limits)
    vault = _text(args["vault"], 1 << 20)
    item_id = _text(args["item_id"], limits.opaque_id_bytes, 1)
    address = _text(args[key], limits.title_query_bytes, 1)
    if _has_control(item_id) or _has_control(address):
        raise _Refuse(INVALID_REQUEST)
    if key == "email" and (any(ch.isspace() for ch in address) or address.startswith("-") or "@" not in address[1:-1]):
        raise _Refuse(INVALID_REQUEST)
    if "reason" in args:
        _text(args["reason"], 1 << 20)
    return SimpleNamespace(names=(vault,), vault=vault, item_id=item_id, address=address)


def _parse_fill(args, limits):
    """fill: built by the host-boundary handler, never taken from the model. ``origin`` is the page's real top-level origin in the form
    ``url_origin`` returns; ``username``/``password``/``otp`` say which fields the page has; ``vault`` and ``item_id`` (both optional) are the model's choice
    of candidate, validated like the other tools' ids; ``item_id`` is matched in every vault whose ``fill`` is on. ``item_id`` and ``item_title``
    (the entry's exact name) come together or not at all."""
    _closed_dict(args, {"origin", "vault", "item_id", "item_title", "username", "password", "otp", "formless"}, {"origin", "username", "password", "otp"})
    _check_request_size(args, limits)
    origin = _text(args["origin"], 2048, 1)
    wants = [args[name] for name in ("username", "password", "otp")]
    formless = args.get("formless", False)  # the page's fields sit in no <form>: the vault must allow `fill_formless`
    if url_origin(origin) != origin or not all(type(w) is bool for w in wants) or not any(wants) or type(formless) is not bool:
        raise _Refuse(INVALID_REQUEST)
    vault = _text(args["vault"], 1 << 20) if "vault" in args else None
    item_id = None
    if "item_id" in args:
        item_id = _text(args["item_id"], limits.opaque_id_bytes, 1)
        if _has_control(item_id):
            raise _Refuse(INVALID_REQUEST)
    item_title = None
    if "item_title" in args:
        item_title = _text(args["item_title"], limits.title_query_bytes, 1)
        if _has_control(item_title):
            raise _Refuse(INVALID_REQUEST)
    if (item_id is None) != (item_title is None):
        raise _Refuse(INVALID_REQUEST)
    return SimpleNamespace(names=() if vault is None else (vault,), vault=vault, item_id=item_id, item_title=item_title, origin=origin,
                           want_username=wants[0], want_password=wants[1], want_otp=wants[2],
                           formless=formless)


_PARSERS = {"status": _parse_status, FILL: _parse_fill, "discover": _parse_discover, "read.login": _parse_read,
            "read.note": _parse_read_note, "trash.item": _parse_trash, "trash.restore": _parse_trash, TRASH_LIST: _parse_trash_list,
            "alias.create": _parse_alias_create, "alias.list": _parse_trash_list, "alias.mailboxes": _parse_trash_list,
            "alias.disable": _parse_trash, "alias.enable": _parse_trash, "alias.contact_list": _parse_trash,
            "alias.contact_create": partial(_parse_alias_address, key="email"), "alias.set_mailbox": partial(_parse_alias_address, key="mailbox"),
            **{op: _parse_write(op) for op in WRITE_OPERATIONS if op not in ("trash.item", "trash.restore")}}
_UNTITLED_PARSERS = {"read.login": partial(_parse_read, titled=False), "read.note": partial(_parse_read_note, titled=False)}


# -- receipts ---------------------------------------------------------------------------------
def _receipt(operation, triple, observed_at, **extra):
    outcome, code, next_action = triple
    out = {"schema": "v1", "operation": operation, "outcome": outcome, "code": code,
           "next_action": next_action, "observed_at": observed_at}
    out.update(extra)
    return out


def internal_failure_receipt(operation="unknown"):
    """Fixed receipt for an unexpected internal failure. Never carries exception text."""
    return _receipt(operation if operation in OPERATIONS else "unknown", DISABLED, _now())


def _fail(triple, retain=False, limit_reached=False, reason=None):
    return SimpleNamespace(ok=False, triple=triple, retain=retain, limit_reached=limit_reached, reason=reason)


class Core:
    def __init__(self, *, host_identity, config_locator, port, contracts=(), limits=Limits(), min_otp_validity_s=MIN_OTP_VALIDITY_S):
        self._min_otp_validity_s = check_min_otp_validity(min_otp_validity_s)
        self._host = host_identity
        self._locator = config_locator
        self._port = port
        self._contracts = tuple(contracts)
        self._limits = limits
        self._permits = threading.BoundedSemaphore(limits.concurrent_calls)
        self._slots = {}  # declared session directory -> Lock; entries are never removed or replaced
        self._slots_mutex = threading.Lock()

    # -- public -----------------------------------------------------------------------------
    def call(self, operation, args, *, title_check=True):
        """``title_check=False`` is for the host's own code whose call no one approves by entry name (``run_with_secret``, the
        process-local selected read): a read then takes no ``item_title`` and compares none. It is a keyword and never part of ``args``,
        so no tool argument can switch the check off."""
        observed_at = _now()
        state = {"operation": "unknown", "keys": [], "t0": time.monotonic(), "cov": None}
        try:
            receipt = self._run(operation, args, observed_at, state, title_check)
        except _Refuse as refusal:
            receipt = self._decorate(_receipt(state["operation"], refusal.triple, observed_at), state, observed_at,
                                     refusal.limit_reached, reason=refusal.reason)
        except Exception:  # noqa: BLE001 - never leak exception text; fail closed
            receipt = self._decorate(_receipt(state["operation"], DISABLED, observed_at), state, observed_at, False)
        if state["operation"] in WRITE_OPERATIONS or state["operation"] in ALIAS_WRITES:
            receipt.setdefault("change", "none")  # every refusal before a write process started provably changed nothing
        self._log(state, receipt, observed_at)
        return receipt

    # -- pipeline -----------------------------------------------------------------------------
    def _run(self, operation, args, observed_at, state, title_check):
        if not isinstance(operation, str) or operation not in OPERATIONS:
            raise _Refuse(UNKNOWN_OPERATION)
        state["operation"] = operation
        parse = _PARSERS[operation] if title_check else _UNTITLED_PARSERS.get(operation, _PARSERS[operation])
        request = parse(args, self._limits)  # step 2: shape
        if operation != "status":
            _check_reason(args, self._limits)  # step 3
        snapshot = self._snapshot()  # step 4
        if operation == FILL and not request.names:  # no vault named: every vault whose `fill` setting is on is a candidate source
            request.names = tuple(key for key, vault in snapshot.vaults.items() if vault.fill)
            if not request.names:
                raise _Refuse(SCOPE_DENIED)
        state["keys"] = [name for name in request.names if name in snapshot.vaults]
        if operation == "status":
            return _receipt(operation, OK, observed_at, scope=self._scope(snapshot))
        self._check_scope(operation, request, snapshot)  # step 5
        if operation == "discover":
            state["cov"] = {"vaults": list(request.names), "states": list(request.states),
                            "type_filter": request.type_filter, "contract_id": None}
        contract = self._eligible(operation, request, snapshot)  # step 6
        if operation == "discover":
            return self._discover(request, snapshot, contract, observed_at, state)
        if operation in WRITE_OPERATIONS:
            return self._write(operation, request, snapshot, contract, observed_at)
        if operation in ALIAS_OPERATIONS:
            return self._alias(operation, request, snapshot, contract, observed_at, state)
        if operation == TRASH_LIST:
            return self._trash_list(request, snapshot, contract, observed_at, state)
        if operation == FILL:
            return self._fill(request, snapshot, contract, observed_at, state)
        return self._read(operation, request, snapshot, contract, observed_at, state)

    def _snapshot(self):
        try:
            return load_config(self._locator, self._limits.config_bytes)
        except ConfigError:
            raise _Refuse(DISABLED) from None

    # -- scope and eligibility -----------------------------------------------------------------
    @staticmethod
    def _allows(operation, request, vault):
        if operation == "discover":
            # matching on titles reveals title content whatever the projection shows, so both title modes need the titles permission
            needs_titles = request.projection == "id_type_title" or request.mode in ("title_exact", "title_contains")
            return vault.search and (vault.titles or not needs_titles)
        if operation == TRASH_LIST:  # the listing shows titles, so it needs the vault's titles setting as well as its trash setting
            return vault.trash and vault.titles
        if operation == FILL:  # the vault's own settings; neither search, titles nor any read selector is involved
            return (vault.fill and (vault.fill_otp or not getattr(request, "otp_granted", False))
                    and (vault.fill_formless or not getattr(request, "formless_granted", False)))
        if operation in ALIAS_OPERATIONS:  # the vault's existing flags: create for a new alias or contact, update for the other writes, titles for the listings
            return vault.create if operation in ALIAS_CREATES else vault.update if operation in ALIAS_WRITES else vault.titles
        if operation in WRITE_OPERATIONS:  # the vault's own independent write flag; no read, search or titles permission is involved
            if operation in ("trash.item", "trash.restore"):
                return vault.trash
            return vault.create if operation.startswith("create.") else vault.update
        return request.field in vault.read

    def _check_scope(self, operation, request, snapshot):
        for name in request.names:
            vault = snapshot.vaults.get(name)
            if vault is None or not self._allows(operation, request, vault):
                raise _Refuse(SCOPE_DENIED)

    def _bound_contract(self, snapshot):
        """The one eligible contract, or None when nothing can be dispatched."""
        if self._port is None or self._host is None:
            return None
        pin = (sys.platform, platform.machine())
        eligible = [c for c in self._contracts
                    if snapshot.session.type in c.session_types and c.host_pin == self._host and c.platform_pin == pin]
        return eligible[0] if len(eligible) == 1 else None

    def _eligible(self, operation, request, snapshot):
        contract = self._bound_contract(snapshot)
        if contract is None or operation not in contract.operations:
            raise _Refuse(DISABLED)
        if operation == "read.login" and request.field not in contract.selector_map:
            raise _Refuse(DISABLED)
        return contract

    def _scope(self, snapshot):
        contract = self._bound_contract(snapshot)
        scope = {}
        for key, vault in snapshot.vaults.items():
            reads = contract is not None and "read.login" in contract.operations
            notes = contract is not None and "read.note" in contract.operations
            operations = {}
            if vault.search:
                operations["discover"] = {"enabled": contract is not None and "discover" in contract.operations,
                                          "reason_required": False}
            if any(sel in LOGIN_SELECTORS for sel in vault.read):
                operations["read.login"] = {"enabled": reads, "reason_required": False}
            if NOTE_SELECTOR in vault.read:
                operations["read.note"] = {"enabled": notes, "reason_required": False}
            for flag, names in ((vault.create, ("create.login", "create.note")), (vault.update, ("update.login", "update.note")),
                                (vault.trash, ("trash.item", "trash.restore")), (vault.trash and vault.titles, (TRASH_LIST,)),
                                (vault.fill, (FILL,)), (vault.fill and vault.fill_otp, ("fill.otp",)),
                                (vault.fill and vault.fill_formless, ("fill.formless",)), (vault.fill and vault.fill_www, ("fill.www",)),
                                (vault.create, ALIAS_CREATES), (vault.update, ("alias.disable", "alias.enable", "alias.set_mailbox")),
                                (vault.titles, ("alias.list", "alias.mailboxes", "alias.contact_list"))):
                for name in names:
                    if flag:
                        # `fill.formless` and `fill.www` are settings of `fill`, not a bound backend operation of its own
                        bound_name = FILL if name in ("fill.formless", "fill.www") else name
                        operations[name] = {"enabled": contract is not None and bound_name in contract.operations, "reason_required": False}
            scope[key] = {
                "titles": vault.titles,
                "operations": operations,
                "read": {sel: {"enabled": notes if sel == NOTE_SELECTOR else reads and sel in contract.selector_map}
                         for sel in vault.read},
            }
        return scope

    # -- concurrency (step 7) and pre-port revalidation (step 8) ---------------------------------
    def _acquire(self, directory, deadline):
        """Instance permit (non-blocking), then the slot for the bound directory. Returns a release callable."""
        if not self._permits.acquire(blocking=False):
            raise _Refuse(RESOURCE_UNAVAILABLE, True, "busy")
        try:
            with self._slots_mutex:  # held only for the lookup, never while waiting
                slot = self._slots.setdefault(directory, threading.Lock())
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not slot.acquire(timeout=remaining):
                raise _Refuse(RESOURCE_UNAVAILABLE, True, "busy")
        except BaseException:
            self._permits.release()
            raise

        def release():
            slot.release()
            self._permits.release()

        return release

    def _precheck(self, operation, request, key, pair, bound, contract, deadline):
        """Re-read the configuration and refuse (never retarget) if anything bound has changed."""
        snapshot = self._snapshot()
        vault = snapshot.vaults.get(key)
        if vault is None or (vault.vault_id, vault.share_id) != pair or not self._allows(operation, request, vault):
            raise _Refuse(SCOPE_DENIED)
        session = snapshot.session
        if (session.directory, session.type, session.executable) != bound or self._bound_contract(snapshot) is not contract:
            raise _Refuse(DISABLED)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _Refuse(RESOURCE_UNAVAILABLE, True, "timeout")
        return remaining  # the exact positive allowance that goes into the PortRequest

    # -- selected login read (section 8) -----------------------------------------------------------
    def _read(self, operation, request, snapshot, contract, observed_at, state):
        limits = self._limits
        deadline = state["t0"] + limits.wall_clock_s
        session = snapshot.session
        vault = snapshot.vaults[request.vault]
        pair = (vault.vault_id, vault.share_id)
        note = operation == "read.note"
        bound = (session.directory, session.type, session.executable)
        if request.item_title is not None and not vault.titles:
            raise _Refuse(PERMISSION_DENIED)  # a vault that does not show titles cannot be read by one: nothing is compared
        release = self._acquire(session.directory, deadline)
        try:
            remaining = self._precheck(operation, request, request.vault, pair, bound, contract, deadline)
            if request.item_title is not None:
                self._check_title(request, pair, bound, contract, session, vault, remaining, deadline)
                remaining = self._precheck(operation, request, request.vault, pair, bound, contract, deadline)
            if request.field == TOTP_SELECTOR:
                code = self._totp_code(request, pair, bound, contract, session, vault, deadline)
                return _receipt(operation, OK, observed_at, value=code)
            port_request = PortRequest(contract, "note" if note else "read", session.executable, session.directory,
                                       vault.share_id, request.item_id, request.field,
                                       limits.item_stdout_bytes,  # both reads are the one selected item's JSON (login-collision fix)
                                       limits.stderr_bytes, remaining, vault.vault_id)
            try:
                result = self._port.execute(port_request)
            except Exception:  # noqa: BLE001 - a misbehaving port is an upstream failure, never raw text
                result = None
            late = deadline - time.monotonic() <= 0  # read before anything in the payload is trusted
            if not self._sane(result):
                raise _Refuse(UPSTREAM_UNAVAILABLE)
            # selected value cap in UTF-8 bytes: a note up to 64 KiB, a login up to 64 KiB - 1 (unchanged from the field framing's LF)
            triple = self._read_triple(result, port_request, contract, late,
                                       limits.value_stdout_bytes if note else limits.value_stdout_bytes - 1)
            if triple is OK:
                return _receipt(operation, OK, observed_at, value=result.value)
            raise _Refuse(triple, triple is RESOURCE_UNAVAILABLE)
        finally:
            release()

    def _totp_code(self, request, pair, bound, contract, session, vault, deadline):
        """The current code of ``login.totp`` (``read.login``, so also ``run_with_secret``), never the seed. The item is read first: an item
        that is no login or carries no seed is ``no_totp`` before the code is asked for (``items totp`` alone would fail as a backend
        error). A code with fewer than the minimum validity (``MIN_OTP_VALIDITY_S``, a server setting) left is dropped and, once and only
        if the deadline allows, the next period's code is read; otherwise ``otp_expiring``. Same rule as ``fill``."""
        remaining = self._precheck("read.login", request, request.vault, pair, bound, contract, deadline)
        port_request, result, late = self._fill_step("totp_get", contract, session, vault, request.item_id, self._limits.item_stdout_bytes,
                                                     remaining, deadline, TOTP_SELECTOR)
        if result.completion == "unresolved":
            raise _Refuse(NO_TOTP)  # a well-formed item that is no login
        triple = self._read_triple(result, port_request, contract, late, None)
        if triple is not OK:
            raise _Refuse(triple, triple is RESOURCE_UNAVAILABLE)
        if type(result.value) is not dict or result.value.get("has_totp") is not True:
            raise _Refuse(NO_TOTP)
        for attempt in (0, 1):
            remaining = self._precheck("read.login", request, request.vault, pair, bound, contract, deadline)
            port_request, result, late = self._fill_step("totp_code", contract, session, vault, request.item_id,
                                                         self._limits.value_stdout_bytes, remaining, deadline, TOTP_SELECTOR)
            triple = self._read_triple(result, port_request, contract, late, None)
            if triple is not OK:
                raise _Refuse(triple, triple is RESOURCE_UNAVAILABLE)
            fetched_at = time.monotonic()
            code, expires = result.value if type(result.value) is tuple and len(result.value) == 2 else (None, None)
            if type(code) is not str or type(expires) is not int:
                raise _Refuse(SCHEMA_MISMATCH)
            now = time.monotonic()
            if expires - (now - fetched_at) >= self._min_otp_validity_s:
                return code
            pause = max(fetched_at + expires + OTP_PERIOD_SLACK_S - now, 0)
            if attempt or deadline - now <= pause + OTP_DEADLINE_MARGIN_S:
                raise _Refuse(OTP_EXPIRING)
            time.sleep(pause)

    def _check_title(self, request, pair, bound, contract, session, vault, remaining, deadline):
        """Before any value is read: the named item must be an active item of the vault whose real title equals ``request.item_title``
        exactly and that no other active item of the vault carries. One metadata listing, no secret. A listing that cannot prove its
        coverage proves no uniqueness: ``coverage_unknown`` (the same rule as ``fill``)."""
        limits = self._limits
        port_request = PortRequest(contract, "discovery", session.executable, session.directory, vault.share_id, None, None,
                                   limits.metadata_stdout_bytes, limits.stderr_bytes, remaining, vault.vault_id)
        try:
            result = self._port.execute(port_request)
        except Exception:  # noqa: BLE001 - a misbehaving port is an upstream failure, never raw text
            result = None
        late = deadline - time.monotonic() <= 0  # read before anything in the payload is trusted
        if not self._sane(result):
            raise _Refuse(UPSTREAM_UNAVAILABLE)
        verdict = self._judge(result, port_request, contract, pair, 0, True, ("active",), late)
        if not verdict.ok:
            raise _Refuse(verdict.triple, verdict.limit_reached, verdict.reason)
        if verdict.unknown:
            raise _Refuse(COVERAGE_UNKNOWN)
        self._require_title(verdict.records, request.item_id, request.item_title)

    @staticmethod
    def _require_title(records, item_id, title):
        """The title rule over one vault's records: the item is active and listed (else ``field_missing``, as for a read of an item that
        is not there), its title equals ``title`` exactly, with no normalisation, trimming or case folding (``title_mismatch``) and no other
        active item has the same title (``title_not_unique``)."""
        active = [record for record in records if record.state == "active"]
        chosen = next((record for record in active if record.id == item_id), None)
        if chosen is None:
            raise _Refuse(FIELD_MISSING)
        if chosen.title != title:
            raise _Refuse(TITLE_MISMATCH)
        if any(record.id != item_id and record.title == title for record in active):
            raise _Refuse(TITLE_NOT_UNIQUE)

    @staticmethod
    def _read_triple(result, port_request, contract, late, value_cap):
        """Map one read port result to a receipt triple (design section 8). A value exists only on OK.

        Every read (a note, and since the login-collision fix a login) is the stdout of the one selected item's JSON, drawn from the
        request's item budget; only the selected value is capped (``value_cap`` UTF-8 bytes). ``value_cap`` None (the fill steps, whose
        result is not a str) leaves only the accounting of the process itself.
        """
        termination = result.termination
        value = result.value
        framed = None  # the value's strict UTF-8 byte length; None when absent or not representable
        if isinstance(value, str):
            try:
                framed = len(value.encode("utf-8"))
            except UnicodeEncodeError:
                pass
        value_over = value_cap is not None and framed is not None and framed > value_cap
        over = (result.consumed_stdout > port_request.stdout_budget or result.consumed_stderr > port_request.stderr_budget
                or value_over)
        if termination == "exited" and (over or late):
            termination = "limit" if over else "timeout"  # a payload past the deadline is not accepted
        # qualified only if the accounting fits the framing: the value was extracted from a JSON document that spells it as a
        # string literal, so at least its UTF-8 bytes plus the two quotes were consumed (escapes only lengthen a literal)
        accounted = value_cap is None or (framed is not None and result.consumed_stdout >= framed + 2)
        success = termination == "exited" and result.completion == "qualified_success" and accounted
        if not result.contained and not success:
            return UPSTREAM_UNAVAILABLE  # a lost process stands only for a fully validated read
        if termination in ("limit", "timeout"):
            return RESOURCE_UNAVAILABLE
        if termination != "exited":
            return UPSTREAM_UNAVAILABLE
        if result.completion == "qualified_success":
            return OK if success else SCHEMA_MISMATCH
        if result.completion == "malformed":
            return SCHEMA_MISMATCH
        if result.completion == "unresolved":
            return FIELD_MISSING  # a well-formed item of another type than the read's (Note for a note, Login for a login)
        if result.completion == "scope_mismatch":
            return SCOPE_FAILURE  # the returned item is not the requested one
        if result.completion == "qualified_error":
            category = next((c.category for c in contract.error_classes if c.class_id == result.error_class), "other")
            return {"session": SESSION_UNAVAILABLE, "permission": PERMISSION_DENIED,
                    "item_not_resolved": FIELD_MISSING}.get(category, UPSTREAM_UNAVAILABLE)
        return UPSTREAM_UNAVAILABLE

    # -- browser login fill -------------------------------------------------------------
    def _fill(self, request, snapshot, contract, observed_at, state):
        """Choose the login for ``request.origin`` and hand its secrets to the host-boundary handler, in this one call.

        1. Candidates (metadata only): one active `items list` per vault whose `fill` is on (or the one named); a candidate is a login whose
           URLs give exactly the page's origin (``url_origin``). None: ``no_matching_login``. Several: ``ambiguous`` with the candidates (a
           title only for a vault with `titles`); the model then names one (``item_id`` and the exact ``item_title``). A named item must be among
           the candidates, and before anything else is read its title is checked: its vault must have `titles` (else ``permission_denied``,
           nothing compared), the title must equal the listed one exactly (``title_mismatch``) and no other candidate in a vault with `titles`
           may carry it (``title_not_unique``), so the name the client shows belongs to the login that is filled.
        2. The secret comes from ONE `items get` of the chosen item, used only if it still matches the listing: not trashed, the same
           revision, the page origin still among its URLs; the share, item and type are checked by the adapter, and the configuration (vault
           binding, session, binary, permissions) is re-read before every backend step and once more before anything is returned. Any
           difference is a refusal with no value and no retry.
        3. A page whose fields sit in no `<form>` needs `fill_formless` (``form_not_submittable`` before `items get`). A page with a code field needs `fill_otp` (``permission_denied`` before `items get`) and an item with a seed, and every field the page
           has needs a value in the item (``field_missing``, after `items get`): nothing is returned for a form that could not be filled in
           full. The TOTP code is `items totp`, which reads the item itself and carries no revision, so a second `items get` follows it and
           must match the same snapshot; a code with fewer than the minimum validity (``MIN_OTP_VALIDITY_S``, a server setting) left at that point is dropped and, at most once and only if the deadline allows, the next period's code is read and checked the same way; otherwise ``otp_expiring``. The seed is in the
           raw `items get` answer inside this process, as the password is; it is never copied into a receipt, a log line or an argument.

        The returned receipt holds ``credentials`` (secret, for the caller's process only). Each listing counts
        as the last of its call for the uncontained-process rule (the real runner never reports containment): it is one fully validated
        process, as for a read, and a refused earlier vault ends the call anyway."""
        limits = self._limits
        deadline = state["t0"] + limits.wall_clock_s
        session = snapshot.session
        bound = (session.directory, session.type, session.executable)
        release = self._acquire(session.directory, deadline)
        try:
            listed = []
            for key in request.names:
                vault = snapshot.vaults[key]
                pair = (vault.vault_id, vault.share_id)
                remaining = self._precheck(FILL, request, key, pair, bound, contract, deadline)
                port_request, result, late = self._fill_step("fill_list", contract, session, vault, None, limits.metadata_stdout_bytes,
                                                             remaining, deadline)
                verdict = self._judge(result, port_request, contract, pair, 0, True, ("active",), late)
                if not verdict.ok:
                    raise _Refuse(verdict.triple, verdict.limit_reached, verdict.reason)
                if verdict.unknown:
                    raise _Refuse(COVERAGE_UNKNOWN)  # a partial listing proves neither absence nor uniqueness: no selection from it
                listed += [(key, vault, record, _origins(record.urls)) for record in verdict.records
                           if record.item_type == "login" and record.state == "active"]
            # Tier 1: exact origin, every vault. Only if it is empty, tier 2: the www / bare-host twin, in vaults with `fill_www` only.
            # The tiers never mix, and every later step (title checks, the re-check of the snapshot) stays within the tier in use.
            twin = www_twin(request.origin)
            candidates = [match for match in listed if request.origin in match[3]]
            request.selected_origin = request.origin
            if not candidates and twin is not None:
                candidates = [match for match in listed if match[1].fill_www and twin in match[3]]
                request.selected_origin = twin
                if not candidates and any(twin in match[3] for match in listed):  # a twin exists only in vaults without `fill_www`
                    return _receipt(FILL, NO_MATCHING_LOGIN, observed_at, near_origin=twin)
            extra = {} if request.selected_origin == request.origin else {"matched_origin": request.selected_origin}
            matches = [match for match in candidates if request.item_id in (None, match[2].id)]
            if not matches:
                raise _Refuse(NO_MATCHING_LOGIN)
            if len(matches) > 1:
                matches.sort(key=lambda match: (match[0], match[2].id))
                listing = [dict({"vault": key, "item_id": record.id}, **({"title": record.title} if vault.titles else {}))
                           for key, vault, record, _ in matches[:limits.result_limit]]
                return _receipt(FILL, AMBIGUOUS, observed_at, candidates=listing, **extra)
            key, vault, record, _ = matches[0]
            if request.item_title is not None:
                if not vault.titles:
                    raise _Refuse(PERMISSION_DENIED)  # a vault that does not show titles cannot be chosen by one: nothing is compared
                if record.title != request.item_title:  # exact: no normalisation, trimming or case folding
                    raise _Refuse(TITLE_MISMATCH)
                if any(other is not matches[0] and other[1].titles and other[2].title == record.title for other in candidates):
                    raise _Refuse(TITLE_NOT_UNIQUE)  # candidates of a vault without `titles` are not counted: their titles stay unknown
            pair = (vault.vault_id, vault.share_id)
            use_otp = request.want_otp and vault.fill_otp and "fill.otp" in contract.operations
            if request.want_otp and not use_otp:
                raise _Refuse(PERMISSION_DENIED)  # a code field this vault may not type: refused before any secret is read, nothing is typed
            if request.formless and not vault.fill_formless:
                raise _Refuse(FORM_NOT_SUBMITTABLE)  # a page without a <form> in a vault that may not fill one: before any secret is read, nothing is typed
            request.otp_granted = use_otp  # from here every re-read of the configuration must still grant `fill_otp`
            request.formless_granted = request.formless  # ... and `fill_formless`
            step = (record, request, key, pair, bound, contract, session, vault, deadline)
            item = self._fill_item(*step)
            credentials = {}
            if request.want_username and (item["username"] or item["email"]):
                credentials["username"] = item["username"] or item["email"]
            if request.want_password and item["password"]:
                credentials["password"] = item["password"]
            if (request.want_username and "username" not in credentials or request.want_password and "password" not in credentials
                    or use_otp and not item["has_totp"]):
                raise _Refuse(FIELD_MISSING)  # the page has a field this item has no value for: nothing is typed, no form is half filled
            for attempt in (0, 1) if use_otp else ():
                remaining = self._precheck(FILL, request, key, pair, bound, contract, deadline)
                port_request, result, late = self._fill_step("fill_totp", contract, session, vault, record.id, limits.value_stdout_bytes,
                                                             remaining, deadline)
                triple = self._read_triple(result, port_request, contract, late, None)
                if triple is not OK:
                    raise _Refuse(triple, triple is RESOURCE_UNAVAILABLE)
                fetched_at = time.monotonic()
                code, expires = result.value if type(result.value) is tuple and len(result.value) == 2 else (None, None)
                if type(code) is not str or type(expires) is not int:
                    raise _Refuse(SCHEMA_MISMATCH)
                self._fill_item(*step)  # the same snapshot again after the code was read
                now = time.monotonic()
                if expires - (now - fetched_at) >= self._min_otp_validity_s:
                    credentials["otp"] = code
                    break
                # too short to type: the code is dropped; wait once for the next period (the backend's `expires`, not a fixed
                # period) when the deadline covers the sleep and two more backend reads, else refuse
                pause = max(fetched_at + expires + OTP_PERIOD_SLACK_S - now, 0)
                if attempt or deadline - now <= pause + OTP_DEADLINE_MARGIN_S:
                    raise _Refuse(OTP_EXPIRING)
                time.sleep(pause)
            self._precheck(FILL, request, key, pair, bound, contract, deadline)  # nothing bound changed while the secrets were read
            return _receipt(FILL, OK, observed_at, credentials=credentials, vault=key, item_id=record.id, **extra)
        finally:
            release()

    def _fill_step(self, role, contract, session, vault, item_id, stdout_budget, remaining, deadline, selector=FILL):
        port_request = PortRequest(contract, role, session.executable, session.directory, vault.share_id, item_id, selector, stdout_budget,
                                   self._limits.stderr_bytes, remaining, vault.vault_id)
        try:
            result = self._port.execute(port_request)
        except Exception:  # noqa: BLE001 - a misbehaving port is an upstream failure, never raw text
            result = None
        late = deadline - time.monotonic() <= 0  # read before anything in the payload is trusted
        if not self._sane(result):
            raise _Refuse(UPSTREAM_UNAVAILABLE)
        return port_request, result, late

    def _fill_item(self, record, request, key, pair, bound, contract, session, vault, deadline):
        """One `items get` of the chosen item, accepted only while it still is the listed one (see ``_fill``)."""
        remaining = self._precheck(FILL, request, key, pair, bound, contract, deadline)
        port_request, result, late = self._fill_step("fill_get", contract, session, vault, record.id, self._limits.item_stdout_bytes,
                                                     remaining, deadline)
        triple = self._read_triple(result, port_request, contract, late, None)
        if triple is not OK:
            raise _Refuse(triple, triple is RESOURCE_UNAVAILABLE)
        item = result.value
        if (type(item) is not dict or item.get("state") != "active" or item.get("revision") != record.revision
                or request.selected_origin not in _origins(item.get("urls", ()))
                or (request.item_title is not None and item.get("name") != record.title)):  # a rename that kept the revision
            raise _Refuse(SNAPSHOT_CHANGED)
        return item

    # -- create / update (design section 2, write outcomes) -----------------------------------------
    def _write(self, operation, request, snapshot, contract, observed_at):
        """One write-capable spawn per call, never retried and never read back. The content (title, field values) reaches the BACKEND
        only through the in-memory port request; how a backend then hands it to its CLI is the backend's, not the Core's. Official
        backend: the whole template, title included, on stdin. Community backend: the field values (password, note body, username,
        email) on stdin as secret frames, but the TITLE as one command-line argument (``--name=``), visible to other processes of the
        same user. The Core never logs or returns content; the receipt carries the outcome, ``change`` and, for a create, the new item
        id when the upstream output named one inside the bound share. No update variant exists in the official adapter, so an update that reaches that
        port ends as ``upstream_unavailable`` with nothing started. ``trash.item`` is the same one-write path for ONE named item
        (role ``trash``): it moves the item to the recoverable trash and carries no content at all."""
        limits = self._limits
        deadline = time.monotonic() + limits.wall_clock_s
        session = snapshot.session
        vault = snapshot.vaults[request.vault]
        pair = (vault.vault_id, vault.share_id)
        creating = operation.startswith("create.")
        role = "create" if creating else {"trash.item": "trash", "trash.restore": "restore"}.get(operation, "update")
        release = self._acquire(session.directory, deadline)
        try:
            remaining = self._precheck(operation, request, request.vault, pair,
                                       (session.directory, session.type, session.executable), contract, deadline)
            port_request = PortRequest(contract, role, session.executable, session.directory,
                                       vault.share_id, request.item_id, operation, limits.item_stdout_bytes, limits.stderr_bytes,
                                       remaining, vault.vault_id, request.title, request.fields)
            result, triple, change = self._dispatch_write(port_request, contract)
            extra = {"change": change}
            if triple is OK and creating and _opaque_id(result.item_id):
                # the id is what the CLI printed (syntax-checked); the vault is the one the create was REQUESTED for. The CLI proved
                # neither the share nor the vault of that id, so the binding is labelled as the request's, not as provider-proved.
                extra.update(item_id=result.item_id, vault=request.vault, binding="requested")
            return _receipt(operation, triple, observed_at, **extra)
        finally:
            release()

    def _dispatch_write(self, port_request, contract):
        """The one write-capable port call: (result, triple, change). From here the port has been called. Only a valid result that says
        dispatch == "not_started" proves nothing changed; an exception, a non-result or an unknown dispatch may follow a write that was
        already started, so each is unproved (the result is then None)."""
        try:
            result = self._port.execute(port_request)
        except Exception:  # noqa: BLE001 - a port that raised may have started the write: unproved, never "no change"
            return None, UNCERTAIN_WRITE, "unknown"
        try:
            if not self._sane(result) or result.dispatch not in ("started", "not_started"):
                return None, UNCERTAIN_WRITE, "unknown"  # not a write result: unproved
            triple, change = self._write_triple(result, port_request, contract)
        except Exception:  # noqa: BLE001 - a bug after dispatch must not claim "nothing changed"
            return None, UNCERTAIN_WRITE, "unknown"
        return result, triple, change

    @staticmethod
    def _write_triple(result, port_request, contract):
        """(triple, change). An outcome is proved only by the write process itself exiting within its limits."""
        if result.dispatch == "not_started":
            return UPSTREAM_UNAVAILABLE, "none"
        over = (result.consumed_stdout > port_request.stdout_budget or result.consumed_stderr > port_request.stderr_budget)
        if result.termination == "exited" and not over:
            if result.completion == "qualified_success":
                return OK, "made"
            if result.completion == "qualified_error":
                known = next((c for c in contract.error_classes if c.class_id == result.error_class), None)
                if known is not None and known.proves_no_change:
                    return {"permission": PERMISSION_DENIED, "session": SESSION_UNAVAILABLE}.get(known.category, FAILED_REJECTED), "none"
        return UNCERTAIN_WRITE, "unknown"

    # -- email aliases ------------------------------------------------------------------------------
    def _alias(self, operation, request, snapshot, contract, observed_at, state):
        """The eight alias operations. Every one runs its steps under one concurrency slot and one deadline, the configuration is re-read
        before each step (``_precheck``), and no write is ever retried. ``alias.create``: the account's mailboxes, the choice of one, the
        create, then an `items get` of the new item that must show what was asked for. ``alias.disable`` / ``alias.enable``: an `items get`
        of the item (it must be an active alias), then the write unless the alias is already in the state asked for. ``alias.list``: the
        vault's active aliases. ``alias.mailboxes``: the account's mailboxes. ``alias.contact_create``: an `items get` of the item (an active
        alias), the create, then the alias's contacts, which must show the new one (the create does not print the reverse address).
        ``alias.contact_list``: an `items get` of the item, then its contacts. ``alias.set_mailbox``: an `items get`, the mailboxes, the
        choice of one, the update unless the alias already forwards to exactly that one, then an `items get` that must show it."""
        limits = self._limits
        deadline = state["t0"] + limits.wall_clock_s
        session = snapshot.session
        vault = snapshot.vaults[request.vault]
        steps = SimpleNamespace(operation=operation, request=request, contract=contract, session=session, vault=vault, deadline=deadline,
                                pair=(vault.vault_id, vault.share_id), bound=(session.directory, session.type, session.executable))
        release = self._acquire(session.directory, deadline)
        try:
            if operation == "alias.create":
                return self._alias_create(steps, observed_at)
            if operation == "alias.contact_create":
                return self._alias_contact_create(steps, observed_at)
            if operation == "alias.contact_list":
                return self._alias_contact_list(steps, observed_at)
            if operation == "alias.set_mailbox":
                return self._alias_set_mailbox(steps, observed_at)
            if operation in ALIAS_WRITES:
                return self._alias_toggle(steps, observed_at)
            if operation == "alias.list":
                return self._alias_list(steps, observed_at)
            return _receipt(operation, OK, observed_at, vault=request.vault, mailboxes=[
                {"email": box["email"], "default": box["default"], "verified": box["verified"]}
                for box in self._alias_read(steps, "mailboxes", None, self._limits.metadata_stdout_bytes)])
        finally:
            release()

    def _alias_request(self, steps, role, item_id, stdout_budget, title=None, fields=None):
        remaining = self._precheck(steps.operation, steps.request, steps.request.vault, steps.pair, steps.bound, steps.contract,
                                   steps.deadline)
        session = steps.session
        return PortRequest(steps.contract, role, session.executable, session.directory, steps.vault.share_id, item_id, steps.operation,
                           stdout_budget, self._limits.stderr_bytes, remaining, steps.vault.vault_id, title, fields)

    def _alias_read(self, steps, role, item_id, stdout_budget):
        """One read step (the mailboxes, one item): its parsed value, or a refusal that changed nothing."""
        port_request = self._alias_request(steps, role, item_id, stdout_budget)
        try:
            result = self._port.execute(port_request)
        except Exception:  # noqa: BLE001 - a misbehaving port is an upstream failure, never raw text
            result = None
        late = steps.deadline - time.monotonic() <= 0  # read before anything in the payload is trusted
        if not self._sane(result):
            raise _Refuse(UPSTREAM_UNAVAILABLE)
        triple = self._read_triple(result, port_request, steps.contract, late, None)
        if triple is not OK:
            raise _Refuse(triple)
        return result.value

    def _alias_create(self, steps, observed_at):
        request = steps.request
        boxes = self._alias_read(steps, "mailboxes", None, self._limits.metadata_stdout_bytes)
        mailbox = self._choose_mailbox(boxes, request.mailbox)
        prefix = request.prefix if request.prefix is not None else new_prefix()
        port_request = self._alias_request(steps, "alias_create", None, self._limits.item_stdout_bytes, request.title,
                                           {"prefix": prefix, "mailbox": mailbox})
        result, triple, change = self._dispatch_write(port_request, steps.contract)
        if triple is not OK:
            return _receipt(steps.operation, triple, observed_at, change=change)
        item_id, address = result.item_id, result.value.get("address") if type(result.value) is dict else None
        known = {"item_id": item_id, "vault": request.vault} if _opaque_id(item_id) else {}
        try:
            # the new item as the backend now holds it must be the alias that was asked for (the write itself is not repeated)
            item = self._alias_read(steps, "alias_get", item_id, self._limits.item_stdout_bytes)
            if type(address) is str and known and self._created_as_asked(item, address, mailbox):
                return _receipt(steps.operation, OK, observed_at, change="made", address=address, mailbox=mailbox, enabled=True, **known)
        except Exception:  # noqa: BLE001 - the write was started: any later failure leaves it unproved, never "nothing changed"
            pass
        return _receipt(steps.operation, UNCERTAIN_WRITE, observed_at, change="unknown", **known)

    def _alias_toggle(self, steps, observed_at):
        request, enable = steps.request, steps.operation == "alias.enable"
        item = self._alias_read(steps, "alias_get", request.item_id, self._limits.item_stdout_bytes)
        self._require_alias(item)
        known = {"item_id": request.item_id, "vault": request.vault, "enabled": enable}
        if item["alias_status"] == ("enabled" if enable else "disabled"):
            return _receipt(steps.operation, OK, observed_at, **known)  # already so: nothing is written (``call`` says change none), safe to call again
        port_request = self._alias_request(steps, "alias_enable" if enable else "alias_disable", request.item_id, self._limits.item_stdout_bytes)
        _, triple, change = self._dispatch_write(port_request, steps.contract)
        return _receipt(steps.operation, triple, observed_at, change=change, **(known if triple is OK else {}))

    def _alias_contact_create(self, steps, observed_at):
        request = steps.request
        self._require_alias(self._alias_read(steps, "alias_get", request.item_id, self._limits.item_stdout_bytes))
        port_request = self._alias_request(steps, "contact_create", request.item_id, self._limits.item_stdout_bytes, None,
                                           {"email": request.address})
        result, triple, change = self._dispatch_write(port_request, steps.contract)
        known = {"item_id": request.item_id, "vault": request.vault}
        if triple is not OK:
            return _receipt(steps.operation, triple, observed_at, change=change)
        try:
            # the reverse address is read only from the contacts the backend now holds: the one with the id the create printed and the address
            # asked for (the write itself is not repeated, and no match or two matches prove nothing)
            contact_id = result.value.get("contact_id") if type(result.value) is dict else None
            found = [row for row in self._alias_read(steps, "contacts", request.item_id, self._limits.metadata_stdout_bytes)
                     if row["id"] == contact_id]
            if len(found) == 1 and found[0]["email"].casefold() == request.address.casefold():
                return _receipt(steps.operation, OK, observed_at, change="made", email=found[0]["email"],
                                reverse_address=found[0]["reverse_alias"], **known)
        except Exception:  # noqa: BLE001 - the write was started: any later failure leaves it unproved, never "nothing changed"
            pass
        return _receipt(steps.operation, UNCERTAIN_WRITE, observed_at, change="unknown", **known)

    def _alias_contact_list(self, steps, observed_at):
        request = steps.request
        self._require_alias(self._alias_read(steps, "alias_get", request.item_id, self._limits.item_stdout_bytes))
        contacts = [dict({"email": row["email"], "reverse_address": row["reverse_alias"]},
                         **({"blocked": row["blocked"]} if type(row["blocked"]) is bool else {}))
                    for row in self._alias_read(steps, "contacts", request.item_id, self._limits.metadata_stdout_bytes)]
        return _receipt(steps.operation, OK, observed_at, vault=request.vault, item_id=request.item_id, contacts=contacts)

    def _alias_set_mailbox(self, steps, observed_at):
        request = steps.request
        item = self._alias_read(steps, "alias_get", request.item_id, self._limits.item_stdout_bytes)
        self._require_alias(item)
        boxes = self._alias_read(steps, "mailboxes", None, self._limits.metadata_stdout_bytes)
        mailbox = self._choose_mailbox(boxes, request.address)
        known = {"item_id": request.item_id, "vault": request.vault}
        if item["alias_mailboxes"] == (mailbox,):
            return _receipt(steps.operation, OK, observed_at, mailbox=mailbox, **known)  # already so: nothing is written (``call`` says change none)
        port_request = self._alias_request(steps, "mailbox_set", request.item_id, self._limits.item_stdout_bytes, None, {"mailbox": mailbox})
        _, triple, change = self._dispatch_write(port_request, steps.contract)
        if triple is not OK:
            return _receipt(steps.operation, triple, observed_at, change=change)
        try:
            after = self._alias_read(steps, "alias_get", request.item_id, self._limits.item_stdout_bytes)  # the write itself is not repeated
            if after.get("type") == "alias" and after.get("alias_mailboxes") == (mailbox,):
                return _receipt(steps.operation, OK, observed_at, change="made", mailbox=mailbox, **known)
        except Exception:  # noqa: BLE001 - the write was started: any later failure leaves it unproved, never "nothing changed"
            pass
        return _receipt(steps.operation, UNCERTAIN_WRITE, observed_at, change="unknown", **known)

    def _alias_list(self, steps, observed_at):
        """The aliases of ONE vault (active ones: the backend's listing leaves the trash out), as ``search`` finds them: ``complete`` is the
        listing's own, and the answer is cut at the result limit and then says so. A row that is not an alias is not part of the answer."""
        request, limits = steps.request, self._limits
        port_request = self._alias_request(steps, "discovery", None, limits.metadata_stdout_bytes)
        try:
            result = self._port.execute(port_request)
        except Exception:  # noqa: BLE001 - a misbehaving port is an upstream failure, never raw text
            result = None
        late = steps.deadline - time.monotonic() <= 0
        if not self._sane(result):
            raise _Refuse(UPSTREAM_UNAVAILABLE)
        verdict = self._judge(result, port_request, steps.contract, steps.pair, 0, True, ("active",), late)
        if not verdict.ok:
            raise _Refuse(verdict.triple)
        rows = sorted((record for record in verdict.records if record.item_type == "alias"), key=lambda record: record.id)
        if not all(self._alias_row_fits(record) for record in rows):
            raise _Refuse(SCHEMA_MISMATCH)  # no address, a status that is neither enabled nor disabled, or a row of the trash
        cut = len(rows) > limits.result_limit
        complete = not verdict.unknown and not cut
        triple = OK if complete else RESOURCE_INCOMPLETE if cut else COVERAGE_UNKNOWN
        items = [{"id": record.id, "title": record.title, "address": record.alias, "enabled": record.alias_status == "enabled",
                  "state": record.state} for record in rows[:limits.result_limit]]
        return _receipt(steps.operation, triple, observed_at, vault=request.vault, items=items, complete=complete)

    @staticmethod
    def _alias_row_fits(record):
        return (type(record.alias) is str and record.alias != "" and record.alias_status in ("enabled", "disabled")
                and record.state == "active")

    @staticmethod
    def _require_alias(item):
        """The item a toggle is about must be an ACTIVE alias (anything else, a login or an alias in the trash, is refused before the write,
        as for a trash) and its status must be one of the two the backend has."""
        if type(item) is not dict:
            raise _Refuse(SCHEMA_MISMATCH)
        if item.get("type") != "alias" or item.get("state") != "active":
            raise _Refuse(FIELD_MISSING)
        if item.get("alias_status") not in ("enabled", "disabled"):
            raise _Refuse(SCHEMA_MISMATCH)

    @staticmethod
    def _choose_mailbox(boxes, wanted):
        """The one address the alias is to forward to, from the account's mailboxes (each {"email", "default", "verified"}), or a refusal
        before anything is written. ``wanted`` must be byte for byte the address of a verified mailbox; with none given it is the one
        mailbox marked default, which must be verified (the backend's own default is only "the first it offers"). The backend then picks a
        mailbox by "equal to or containing" the text it is given, so an address that another mailbox's address contains is refused:
        ``mailbox_not_unique``. Every listed mailbox counts for that, verified or not."""
        matches = [box for box in boxes if (box["default"] if wanted is None else box["email"] == wanted)]
        if not matches or (wanted is None and len(matches) > 1) or not all(box["verified"] for box in matches):
            raise _Refuse(INVALID_REQUEST)
        email = matches[0]["email"]
        if sum(1 for box in boxes if email in box["email"]) != 1:
            raise _Refuse(MAILBOX_NOT_UNIQUE)
        return email

    @staticmethod
    def _created_as_asked(item, address, mailbox):
        """The control read after a create: an alias, at the address the create printed, forwarding to exactly the one mailbox chosen, and
        enabled."""
        return (type(item) is dict and item.get("type") == "alias" and item.get("alias") == address
                and item.get("alias_mailboxes") == (mailbox,) and item.get("alias_status") == "enabled")

    # -- trash listing ----------------------------------------------------------------------------
    def _trash_list(self, request, snapshot, contract, observed_at, state):
        """The trash of ONE configured vault: id, type and title of each trashed item, nothing else. A read (no ``change``), one process.

        Completeness is the listing's own: the adapter's flag is false for a partial answer (has_more, limited, skipped, a total that
        differs), exactly as for the item listing; an empty answer with none of those marks is complete: an empty trash. The
        answer is cut at the discovery result limit and then says so; every refusal discards the rows."""
        limits = self._limits
        deadline = state["t0"] + limits.wall_clock_s
        session = snapshot.session
        vault = snapshot.vaults[request.vault]
        pair = (vault.vault_id, vault.share_id)
        release = self._acquire(session.directory, deadline)
        try:
            remaining = self._precheck(TRASH_LIST, request, request.vault, pair,
                                       (session.directory, session.type, session.executable), contract, deadline)
            port_request = PortRequest(contract, "trash_list", session.executable, session.directory, vault.share_id, None, TRASH_LIST,
                                       limits.metadata_stdout_bytes, limits.stderr_bytes, remaining, vault.vault_id)
            try:
                result = self._port.execute(port_request)
            except Exception:  # noqa: BLE001 - a misbehaving port is an upstream failure, never raw text
                result = None
            late = deadline - time.monotonic() <= 0  # read before anything in the payload is trusted
            if not self._sane(result):
                raise _Refuse(UPSTREAM_UNAVAILABLE)
            verdict = self._judge(result, port_request, contract, pair, 0, True, ("trashed",), late)
            if not verdict.ok:
                raise _Refuse(verdict.triple, verdict.limit_reached, verdict.reason)
            if any(record.state != "trashed" for record in verdict.records):
                raise _Refuse(SCHEMA_MISMATCH)  # a row that is not in the trash is not an answer to this question
            rows = sorted(verdict.records, key=lambda record: record.id)
            cut = len(rows) > limits.result_limit
            complete = bool(result.listing_complete) and not cut
            triple = OK if complete else RESOURCE_INCOMPLETE if cut else COVERAGE_UNKNOWN
            items = [{"id": record.id, "type": record.item_type, "title": record.title} for record in rows[:limits.result_limit]]
            return _receipt(TRASH_LIST, triple, observed_at, vault=request.vault, items=items, complete=complete)
        finally:
            release()

    # -- discovery (section 7) -------------------------------------------------------------------
    def _discover(self, request, snapshot, contract, observed_at, state):
        deadline = state["t0"] + self._limits.wall_clock_s
        release = self._acquire(snapshot.session.directory, deadline)
        try:
            return self._list_vaults(request, snapshot, contract, observed_at, state, deadline)
        finally:
            release()

    def _list_vaults(self, request, snapshot, contract, observed_at, state, deadline):
        limits = self._limits
        session = snapshot.session
        bound = (session.directory, session.type, session.executable)
        retained, unknown = [], False
        scanned, out_left, err_left = 0, limits.metadata_stdout_bytes, limits.stderr_bytes
        failure = None
        for index, key in enumerate(request.names):
            vault = snapshot.vaults[key]
            pair = (vault.vault_id, vault.share_id)
            remaining = self._precheck("discover", request, key, pair, bound, contract, deadline)
            if out_left <= 0:
                failure = _fail(RESOURCE_INCOMPLETE, retain=True, limit_reached=True, reason="output_limit")
                break
            port_request = PortRequest(contract, "discovery", session.executable, session.directory, vault.share_id,
                                       None, None, out_left, err_left, remaining, vault.vault_id)  # the bound id: a backend may verify it
            state["cov"]["contract_id"] = contract.contract_id  # a dispatch is now attempted
            try:
                result = self._port.execute(port_request)
            except Exception:  # noqa: BLE001 - a misbehaving port is an upstream failure, never raw text
                result = None
            late = deadline - time.monotonic() <= 0  # read before anything in the payload is trusted
            if not self._sane(result):
                failure = _fail(UPSTREAM_UNAVAILABLE)
                break
            verdict = self._judge(result, port_request, contract, pair, scanned, index == len(request.names) - 1,
                                  request.states, late)
            if not verdict.ok:
                failure = verdict
                break
            out_left -= result.consumed_stdout
            err_left -= result.consumed_stderr
            scanned += verdict.scanned
            unknown = unknown or verdict.unknown
            retained.append((key, vault, verdict.records))
        return self._conclude(request, retained, unknown, failure, observed_at, state)

    @staticmethod
    def _sane(result):
        """The port contract itself: a PortResult with exact-typed, non-negative byte counts and a real bool."""
        return (isinstance(result, PortResult) and type(result.contained) is bool
                and all(type(n) is int and n >= 0 for n in (result.consumed_stdout, result.consumed_stderr)))

    def _judge(self, result, port_request, contract, pair, scanned, is_last, states, late=False):
        """Classify one discovery port result (design section 7, per-vault classification)."""
        termination = result.termination
        if termination == "exited" and (result.consumed_stdout > port_request.stdout_budget
                                        or result.consumed_stderr > port_request.stderr_budget):
            termination = "limit"
        elif termination == "exited" and late:
            termination = "timeout"  # a payload past the deadline is never accepted; earlier vaults stay retained
        if termination in ("limit", "timeout"):
            verdict = _fail(RESOURCE_INCOMPLETE, retain=True, limit_reached=True,
                            reason="output_limit" if termination == "limit" else "timeout")
        elif termination != "exited":
            verdict = _fail(UPSTREAM_UNAVAILABLE)
        elif result.completion == "qualified_success":
            verdict = self._validate_batch(result, contract, pair, scanned, states)
        elif result.completion == "malformed":
            verdict = _fail(SCHEMA_MISMATCH)
        elif result.completion == "qualified_error":
            category = next((c.category for c in contract.error_classes if c.class_id == result.error_class), "other")
            verdict = _fail({"session": SESSION_UNAVAILABLE, "permission": PERMISSION_DENIED}.get(category, UPSTREAM_UNAVAILABLE))
        else:
            verdict = _fail(UPSTREAM_UNAVAILABLE)
        if not result.contained and not (verdict.ok and is_last):
            return _fail(UPSTREAM_UNAVAILABLE)  # a lost process stands only as the last, fully validated vault
        return verdict

    def _validate_batch(self, result, contract, pair, scanned, states):
        records = result.records
        if not isinstance(records, tuple) or not all(isinstance(r, SummaryRecord) for r in records):
            return _fail(SCHEMA_MISMATCH)
        if any((r.vault_id, r.share_id) != (pair[0], pair[1]) for r in records):
            return _fail(SCOPE_FAILURE)
        unique = {}
        for record in records:
            if unique.setdefault(record.id, record) != record:
                return _fail(SCHEMA_MISMATCH)  # conflicting duplicate
        if scanned + len(records) > self._limits.scanned_records:
            return _fail(RESOURCE_INCOMPLETE, retain=True, limit_reached=True, reason="records_limit")
        unknown = (not result.listing_complete or not contract.restrictions_proved
                   or any(s not in contract.covered_states for s in states))
        return SimpleNamespace(ok=True, records=tuple(unique.values()), unknown=unknown, scanned=len(records))

    def _conclude(self, request, retained, unknown, failure, observed_at, state):
        if failure is not None and not failure.retain:
            raise _Refuse(failure.triple, failure.limit_reached, failure.reason)  # discard everything
        if request.mode in ("title_exact", "title_contains") and any(
                not record.title and record.state in request.states
                and (request.type_filter is None or record.item_type == request.type_filter)
                for _, _, records in retained for record in records):
            # A listed item with NO title (the community producer omits an empty name, and also leaves it empty when it could not read
            # the metadata) is an item this title query cannot judge: it might be the one asked for. The answer is then never complete,
            # so never `not_found`; what was seen is still returned. A record whose KNOWN type the request's type filter excludes cannot
            # be the answer whatever its title is, so it does not count (the item type is always known: the adapter refuses a row without one).
            unknown = True
        matches = self._match(retained, request)
        limit_reached = failure is not None or len(matches) > request.limit
        matches = matches[:request.limit]
        if limit_reached:
            triple, complete = RESOURCE_INCOMPLETE, False
        elif unknown:
            # A validated positive exact ITEM ID in the one requested vault is observed existence, whatever is known about
            # coverage: conflicting duplicates, foreign identity and unknown states were refused earlier. Absence, title
            # and enumeration results stay unknown, and coverage is never reported complete here.
            if request.mode == "item_id_exact" and len(matches) == 1:
                triple = FOUND
            elif request.mode == "title_exact" and len(matches) >= 2:
                triple = AMBIGUOUS  # two observed distinct identities are ambiguity whatever else is unknown (hidden items only add)
            elif request.mode == "title_exact" and len(matches) == 1:
                triple = COVERAGE_ONE_TITLE  # observed and usable, but a title carries no uniqueness guarantee: still incomplete
            else:
                triple = COVERAGE_UNKNOWN
            complete = False
        else:
            complete = True
            # a list-valued request (enumerate, title_contains) is `found` for any number of matches; only an exact request that names
            # one identity can be ambiguous
            listing = request.mode in ("enumerate", "title_contains")
            triple = NOT_FOUND if not matches else (FOUND if listing or len(matches) == 1 else AMBIGUOUS)
        # which limit: a listing limit that cut the acquisition (it stopped the scan, whatever the matches), else too many matches
        reason = (failure.reason if failure is not None else "matches_over_limit") if limit_reached else None
        return self._decorate(_receipt("discover", triple, observed_at), state, observed_at, limit_reached,
                              matches=matches, complete=complete, reason=reason)

    @staticmethod
    def _match(retained, request):
        rows = []
        for key, vault, records in retained:
            for record in records:
                if record.state not in request.states:
                    continue
                if request.type_filter is not None and record.item_type != request.type_filter:
                    continue
                if request.mode == "item_id_exact" and record.id != request.query:
                    continue
                if request.mode == "title_exact" and record.title != request.query:
                    continue
                if request.mode == "title_contains":  # the title only: never an email, url, note or any other field
                    folded = fold_title(record.title)
                    if not all(word in folded for word in request.words):
                        continue
                dto = {"vault": key, "id": record.id, "type": record.item_type}
                if request.projection == "id_type_title":
                    dto["title"] = record.title
                rows.append(((vault.vault_id, vault.share_id, record.id), dto))
        rows.sort(key=lambda row: row[0])
        return [dto for _, dto in rows]

    def _decorate(self, receipt, state, observed_at, limit_reached, matches=None, complete=False, reason=None):
        """Discover receipts that passed shape and scope always carry matches and coverage. ``limit_reason`` (one of LIMIT_REASONS) is added
        only when a limit was reached and its cause is known."""
        cov = state["cov"]
        if cov is None or "matches" in receipt:
            return receipt
        dispatched = cov["contract_id"] is not None
        receipt["matches"] = [] if matches is None else matches
        receipt["coverage"] = {
            "vaults": cov["vaults"], "states": cov["states"], "type_filter": cov["type_filter"],
            "visibility_contract": cov["contract_id"], "started_at": observed_at,
            "ended_at": _now() if dispatched else observed_at, "complete": complete, "limit_reached": limit_reached,
        }
        if limit_reached and reason in LIMIT_REASONS:
            receipt["coverage"]["limit_reason"] = reason
        return receipt

    # -- log ----------------------------------------------------------------------------------------
    def _log(self, state, receipt, observed_at):
        LOGGER.info(json.dumps({
            "operation": state["operation"], "vault_keys": state["keys"],
            "outcome": receipt["outcome"], "code": receipt["code"], "timestamp": observed_at,
        }, sort_keys=True))
