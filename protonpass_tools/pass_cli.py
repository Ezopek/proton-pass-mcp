"""Product pass-cli adapter: argv builders, strict parsers and the process-envelope mapping.

Implements the core-owned execution port using only the request's bound
capability contract. The only process boundary is an injected ``ProcessRunner``
(``run(ProcessSpec) -> ProcessOutcome``); this module imports no process or
network module and ships no runner. Stderr is inspected for error-class
matching only and is never returned.
"""

import json
from dataclasses import dataclass, field, replace

from .contracts import ITEM_TYPES, NOTE_SELECTORS, PortResult, SummaryRecord

_TERMINATIONS = ("exited", "limit", "timeout", "spawn_failed")
_ITEM_KEYS = frozenset({"id", "share_id", "vault_id", "state", "flags", "create_time", "modify_time",
                        "folder_id", "title", "item_type"})
_ITEM_REQUIRED = _ITEM_KEYS - {"folder_id"}


class MalformedOutput(Exception):
    """The CLI output did not match the strict expected shape. Carries no output."""


@dataclass(frozen=True)
class ProcessSpec:
    argv: tuple
    session_directory: str
    stdout_limit: int
    stderr_limit: int
    timeout_s: float
    stdin: bytes = field(default=b"", repr=False, kw_only=True)  # a create's template; never in argv, a repr or an exception


@dataclass(frozen=True)
class ProcessOutcome:
    termination: str  # "exited" | "limit" | "timeout" | "spawn_failed"
    exit_code: object  # int | None
    stdout: bytes = field(repr=False)
    stderr: bytes = field(repr=False)
    contained: bool
    # True when there was no stdin or the pipe ACCEPTED every byte of it. False: part of the template never reached the pipe (the child
    # closed it or never read, the call ended first, or a write failed). It never means the child CONSUMED what the pipe accepted.
    stdin_written: bool = True


# -- argv: the only two command shapes this adapter can express ------------------------
def build_discovery_argv(executable, share_id):
    return (executable, "item", "list", "--share-id=%s" % share_id, "--output=json")


def build_read_argv(executable, share_id, item_id, field_token):
    """The CLI's field-mode view. NOT used by any adapter role since the login-collision fix (see parse_item_login): kept as a
    builder only so its refusal rules stay tested; the adapter cannot reach it."""
    if not isinstance(field_token, str) or not field_token:
        raise ValueError("a read needs a non-empty field token")
    # single-token --name=value options: an id starting with a dash can never become another option
    return (executable, "item", "view", "--share-id=%s" % share_id, "--item-id=%s" % item_id,
            "--field=%s" % field_token)


def build_note_argv(executable, share_id, item_id):
    """The selected item's JSON (no --field): the only item view this adapter builds, for note reads (Story 2.1) and login reads
    (login-collision fix). It names exactly one share and one item; there is no listing, export or custom-field lookup."""
    if not all(type(part) is str and part for part in (executable, share_id, item_id)):
        raise ValueError("a note read needs a non-empty executable, share id and item id")
    return (executable, "item", "view", "--share-id=%s" % share_id, "--item-id=%s" % item_id, "--output=json")


_CREATE_KINDS = ("login", "note")
_WRITE_ROLES = frozenset({"create", "update"})  # the update role has no builder: its refusal is reported as not started
# Core selector id -> key of the create template. The template shape is the parent's reading of the PUBLIC TAG 2.6.0 source
# (f90e106; equivalence to the installed 8bcac4c is unproved): LoginTemplate = title, username, email, password, totp_uri, urls,
# extra_fields; NoteTemplate = title, note, extra_fields. The neutral values sent for what the model did not give ("" and []) have NOT
# been shown to be accepted by the installed binary's deserializer: its own `--get-template` output needs an authenticated session and
# was not obtained. This table and build_create_template are the one place to correct.
_TEMPLATE_KEYS = {
    "login": {"login.username": "username", "login.email": "email", "login.password": "password"},
    "note": {"note.body": "note"},
}


def build_create_argv(executable, kind, share_id):
    """`item create <login|note> --share-id=S --from-template=-`: the content is read from stdin, so no title or field value can be in
    argv. No `--output` option is sent: the source reading gives create none (it prints a bare id), and an unknown flag would fail the
    command. There is deliberately no update builder: the CLI documents only `item update --field name=value`."""
    if kind not in _CREATE_KINDS or not all(type(part) is str and part for part in (executable, share_id)):
        raise ValueError("a create needs a known kind, an executable and a share id")
    return (executable, "item", "create", kind, "--share-id=%s" % share_id, "--from-template=-")


def build_create_template(kind, title, fields):
    """The stdin template (UTF-8 JSON) for a create. Unspecified text fields are empty strings; `urls` and `extra_fields` are empty lists
    (the plugin never creates a custom field, a URL or a TOTP)."""
    mapping = _TEMPLATE_KEYS.get(kind)
    if mapping is None or not isinstance(fields, dict) or not _is_text(title):
        raise ValueError("a create template needs a known kind, a text title and a mapping of fields")
    doc = {"title": title}
    if kind == "login":
        doc.update({"username": "", "email": "", "password": "", "totp_uri": "", "urls": [], "extra_fields": []})
    else:
        doc.update({"note": "", "extra_fields": []})
    for selector, value in fields.items():
        if selector not in mapping or not _is_text(value):
            raise ValueError("a create template takes only the kind's own selectors with text values")
        doc[mapping[selector]] = value
    return json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _is_text(value):
    if type(value) is not str:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


# -- parsers ----------------------------------------------------------------------------
def _unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise MalformedOutput("duplicate key")
        out[key] = value
    return out


def _reject_constant(_name):
    raise MalformedOutput("non-finite constant")


def _opaque_id(value):
    if type(value) is not str or not value:
        return False
    try:
        return len(value.encode("utf-8")) <= 512
    except UnicodeEncodeError:
        return False


def _record(row, contract):
    if type(row) is not dict or not _ITEM_REQUIRED <= set(row) <= _ITEM_KEYS:
        raise MalformedOutput("record keys")
    for name in ("id", "share_id", "vault_id"):
        if not _opaque_id(row[name]):
            raise MalformedOutput("record id")
    for name in ("title", "create_time", "modify_time", "folder_id"):
        if name in row and type(row[name]) is not str:
            raise MalformedOutput("record string")
    if type(row["flags"]) is not list:  # flags are never interpreted or emitted
        raise MalformedOutput("record flags")
    if type(row["state"]) is not str or row["state"] not in contract.state_map:
        raise MalformedOutput("record state")
    if type(row["item_type"]) is not str or row["item_type"] not in ITEM_TYPES:
        raise MalformedOutput("record type")
    return SummaryRecord(row["id"], row["share_id"], row["vault_id"], contract.state_map[row["state"]],
                         row["item_type"], row["title"])


def parse_item_list(stdout, contract):
    """Strictly parse a metadata listing. One invalid row makes the whole batch malformed."""
    if type(stdout) is not bytes:
        raise MalformedOutput("not bytes")
    try:
        doc = json.loads(stdout.decode("utf-8"), object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
    except (ValueError, RecursionError):  # includes UnicodeDecodeError
        raise MalformedOutput("not one JSON document") from None
    # Accepted envelopes: the legacy {"items": [...]} and the one observed from the pinned official CLI, the same plus
    # "folders" that is exactly an empty list. A nonempty or malformed folders value stays unsupported (fail closed).
    if type(doc) is not dict or set(doc) not in ({"items"}, {"items", "folders"}) or type(doc["items"]) is not list:
        raise MalformedOutput("top level")
    if "folders" in doc and (type(doc["folders"]) is not list or doc["folders"]):
        raise MalformedOutput("folders")
    return tuple(_record(row, contract) for row in doc["items"])


def parse_selected_field(stdout):
    """Remove exactly the one trailing LF delimiter; keep every other byte of the value."""
    if type(stdout) is not bytes or not stdout.endswith(b"\n"):
        raise MalformedOutput("selected value delimiter")
    try:
        return stdout[:-1].decode("utf-8")
    except UnicodeDecodeError:
        raise MalformedOutput("selected value encoding") from None


class WrongItemType(MalformedOutput):
    """A well-formed item of a type other than Note was returned for a note read."""


class ForeignItem(MalformedOutput):
    """The returned item is not the requested one (id, share or vault differs)."""


_BAD = object()
_VARIANTS = frozenset({"Note", "Login", "Alias", "CreditCard", "Identity", "SshKey", "Wifi", "Custom"})
_EXTRA_FIELD_KINDS = {"Text": str, "Totp": str, "Hidden": str, "Timestamp": int}  # ItemExtraFieldContent
_DETAILS_TOP_KEYS = {"item", "attachments"}
_DETAILS_ITEM_REQUIRED = ("id", "share_id", "vault_id", "content", "state", "flags", "create_time", "modify_time")
_DETAILS_ITEM_OPTIONAL = ("folder_id", "alias_email")  # serialized only when present
_DETAILS_DATA_KEYS = ("title", "note", "item_uuid", "content", "extra_fields", "platform_specific", "custom_icon")


def _reject_float(_text):
    raise MalformedOutput("float")  # the official item JSON has no floating-point value anywhere


def _load_json(stdout):
    """One strict JSON document from the item's stdout. No parser exception or payload escapes (nothing is chained)."""
    # println! of the pretty JSON: an object, ending with exactly one LF directly after the closing brace
    doc = _BAD
    if type(stdout) is bytes and stdout.startswith(b"{") and stdout.endswith(b"}\n"):
        try:
            doc = json.loads(stdout.decode("utf-8"), object_pairs_hook=_unique_pairs, parse_constant=_reject_constant,
                             parse_float=_reject_float)
        except (ValueError, RecursionError):  # includes UnicodeDecodeError and the integer digit limit
            doc = _BAD
    if doc is _BAD:
        raise MalformedOutput("not one JSON document")
    return doc


def _check(condition):
    if not condition:
        raise MalformedOutput("schema")


def _keys(mapping, required, optional=()):
    _check(type(mapping) is dict and set(required) <= set(mapping) <= set(required) | set(optional))
    return mapping


def _is(value, kind):
    return type(value) is kind


def _encodable(text):
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _validate_item(doc, contract):
    """Exact schema of ItemDetails as far as this adapter relies on it; returns (item, ItemData)."""
    _keys(doc, _DETAILS_TOP_KEYS)
    _check(_is(doc["attachments"], list) and all(_is(a, dict) for a in doc["attachments"]))
    item = _keys(doc["item"], _DETAILS_ITEM_REQUIRED, _DETAILS_ITEM_OPTIONAL)
    _check(all(_opaque_id(item[name]) for name in ("id", "share_id", "vault_id")))
    _check(_is(item["state"], str) and item["state"] in contract.state_map)
    _check(_is(item["flags"], list) and all(_is(item[name], str) for name in ("create_time", "modify_time")))
    _check(all(_is(item[name], str) for name in _DETAILS_ITEM_OPTIONAL if name in item))
    data = _keys(item["content"], _DETAILS_DATA_KEYS)
    _check(all(_is(data[name], str) for name in ("title", "note", "item_uuid")))
    _check(_is(data["extra_fields"], list))
    _check(data["platform_specific"] is None or _is(data["platform_specific"], dict))
    _check(data["custom_icon"] is None or _is(data["custom_icon"], list))
    for field in data["extra_fields"]:
        _keys(field, ("name", "content"))
        _check(_is(field["name"], str) and _is(field["content"], dict) and len(field["content"]) == 1)
        (kind, value), = field["content"].items()
        _check(kind in _EXTRA_FIELD_KINDS and _is(value, _EXTRA_FIELD_KINDS[kind]))
    _check(_is(data["content"], dict) and len(data["content"]) == 1 and next(iter(data["content"])) in _VARIANTS)
    _check(data["content"].get("Note") is None)  # NoteItem is a unit struct (null); part of the schema, judged before identity
    return item, data


def _selected_item(stdout, request, contract):
    """Schema (malformed) then identity (ForeignItem) of the one selected item's JSON; returns (ItemData, its content variant)."""
    item, data = _validate_item(_load_json(stdout), contract)
    if (item["id"], item["share_id"], item["vault_id"]) != (request.item_id, request.share_id, request.vault_id):
        raise ForeignItem("identity")
    return data, data["content"]


def parse_item_note(stdout, request, contract):
    """The builtin note of the one selected item's JSON. Only the note string is returned.

    Verdict order: schema (malformed), identity (ForeignItem), type (WrongItemType), extraction. Every failure is
    a payload-free exception with no chained context.
    """
    data, variant = _selected_item(stdout, request, contract)
    if "Note" not in variant:
        raise WrongItemType("type")
    _check(_encodable(data["note"]))  # strict UTF-8 text
    return data["note"]


# Core selector id -> key of the `Login` payload in the selected item's JSON (key names observed on one authorized synthetic login
# under the official CLI 2.6.0: email, username, password, urls, totp_uri, passkeys, autofill_urls; a single sample, so only the
# requested key is relied on and anything absent or mistyped fails closed).
_LOGIN_KEYS = {"login.password": "password", "login.username": "username", "login.email": "email"}


def login_key(selector_id):
    """The Login payload key for a core login selector id, or None."""
    return _LOGIN_KEYS.get(selector_id) if isinstance(selector_id, str) else None


def parse_item_login(stdout, request, contract):
    """One builtin Login key of the one selected item's JSON. Only that string is returned.

    The CLI's own field mode (``--field``) is not used for logins: the official source resolves custom fields before the builtin ones
    (first case-insensitive name match) and other item types also expose a ``password``. Verdict order is the note's: schema (malformed),
    identity (ForeignItem), type ``Login`` (WrongItemType), extraction of exactly the requested key, which must be a string (an
    empty string is a value and never triggers a fallback); custom fields are never consulted. Every failure is a payload-free
    exception with no chained context.
    """
    key = login_key(request.selector_id)
    _check(key is not None)
    _data, variant = _selected_item(stdout, request, contract)
    if "Login" not in variant:
        raise WrongItemType("type")
    payload = variant["Login"]
    _check(_is(payload, dict) and key in payload and _is(payload[key], str) and _encodable(payload[key]))
    return payload[key]


_ID_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~+/=:-")  # the runner's identifier alphabet


def parse_created_id(stdout):
    """The new item's id from a create's output, or None.

    Per the public tag 2.6.0 source (equivalence to the installed binary unproved) a successful create prints the BARE created item id
    followed by a newline and nothing else; it names no share, vault or type. So the output is accepted as an id only when it is exactly
    one run of 1 to 512 identifier-alphabet bytes plus exactly one LF. Nothing is parsed as JSON and nothing else is read or kept: an
    id is a syntactically valid report by the CLI, NOT proof that the item is in the bound share (the caller binds it to the requested
    vault; a read or an exact-id discovery in that vault confirms it). Anything else simply means "no id": the exit status alone proves
    the create."""
    if type(stdout) is not bytes or not stdout.endswith(b"\n"):
        return None
    body = stdout[:-1]
    if not 1 <= len(body) <= 512 or not all(byte in _ID_BYTES for byte in body):
        return None
    return body.decode("ascii")


# -- port ---------------------------------------------------------------------------------
def _failed(termination, contained, stdout_n=0, stderr_n=0):
    return PortResult("unclassified", termination, contained, stdout_n, stderr_n)


class PassCliAdapter:
    """ExecutionPort over an injected ProcessRunner."""

    def __init__(self, runner):
        self._runner = runner

    def execute(self, request):
        result = self._execute(request)
        if getattr(request, "role", None) in _WRITE_ROLES and isinstance(result, PortResult):
            # a write is "not started" only when no process was spawned (a refusal, a builder failure or a spawn failure)
            started = result.termination != "spawn_failed"
            result = replace(result, dispatch="started" if started else "not_started")
        return result

    def _execute(self, request):
        stdin = b""
        try:
            if request.role == "discovery":
                argv = build_discovery_argv(request.executable, request.share_id)
            elif request.role == "read":
                # A login read uses the selected item's JSON, never --field (see parse_item_login). The contract still gates the
                # selector: it must map to a non-empty token and be one of the core's login selectors.
                token = request.contract.selector_map[request.selector_id]
                if not isinstance(token, str) or not token or login_key(request.selector_id) is None:
                    raise ValueError("the bound contract or selector does not allow a login read")
                argv = build_note_argv(request.executable, request.share_id, request.item_id)
            elif request.role == "note":
                if "read.note" not in request.contract.operations or request.selector_id not in NOTE_SELECTORS:
                    raise ValueError("the bound contract or selector does not allow a note read")
                argv = build_note_argv(request.executable, request.share_id, request.item_id)
            elif request.role == "create":
                kind = {"create.login": "login", "create.note": "note"}.get(request.selector_id)
                if kind is None or request.selector_id not in request.contract.operations:
                    raise ValueError("the bound contract or operation does not allow this create")
                argv = build_create_argv(request.executable, kind, request.share_id)
                stdin = build_create_template(kind, request.title, request.fields)
            else:  # this includes the update role: there is no update command this adapter can build (see build_create_argv)
                raise ValueError("unknown role")
            spec = ProcessSpec(argv, request.session_directory, request.stdout_budget, request.stderr_budget,
                               request.remaining_s, stdin=stdin)
            outcome = self._runner.run(spec)
        except Exception:  # noqa: BLE001 - builder, contract or runner failure; never carry its text
            return _failed("spawn_failed", False)
        if (not isinstance(outcome, ProcessOutcome) or outcome.termination not in _TERMINATIONS
                or type(outcome.stdout) is not bytes or type(outcome.stderr) is not bytes):
            return _failed("spawn_failed", False)
        contained = outcome.contained is True
        out_n, err_n = len(outcome.stdout), len(outcome.stderr)
        if out_n > spec.stdout_limit or err_n > spec.stderr_limit:
            return _failed("limit", contained, out_n, err_n)
        if outcome.termination != "exited":
            return _failed(outcome.termination, contained, out_n, err_n)
        if outcome.exit_code == 0 and type(outcome.exit_code) is int:
            if request.role == "create" and outcome.stdin_written is not True:
                # exit 0 with part of the template never handed to the child proves nothing about what it created: an unproved write
                return _failed("exited", contained, out_n, err_n)
            return self._parse(request, outcome, contained, out_n, err_n)
        if type(outcome.exit_code) is int:
            for known in request.contract.error_classes:
                if known.exit_code == outcome.exit_code and known.stderr_exact == outcome.stderr:
                    return PortResult("qualified_error", "exited", contained, out_n, err_n, known.class_id)
        return _failed("exited", contained, out_n, err_n)

    @staticmethod
    def _parse(request, outcome, contained, out_n, err_n):
        try:
            if request.role == "discovery":
                records = parse_item_list(outcome.stdout, request.contract)
                return PortResult("qualified_success", "exited", contained, out_n, err_n, None, records, True)
            if request.role == "create":
                # exit 0 within the limits proves the create; the output is only read for the bare id it prints
                return PortResult("qualified_success", "exited", contained, out_n, err_n, item_id=parse_created_id(outcome.stdout))
            if request.role == "note":
                value = parse_item_note(outcome.stdout, request, request.contract)
            else:
                value = parse_item_login(outcome.stdout, request, request.contract)
            return PortResult("qualified_success", "exited", contained, out_n, err_n, value=value)
        except ForeignItem:
            return PortResult("scope_mismatch", "exited", contained, out_n, err_n)
        except WrongItemType:
            return PortResult("unresolved", "exited", contained, out_n, err_n)
        except MalformedOutput:
            return PortResult("malformed", "exited", contained, out_n, err_n)
