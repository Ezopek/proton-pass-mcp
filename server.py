"""Stdio MCP server for Proton Pass: JSON-RPC 2.0 over stdin/stdout, standard library only (no SDK, no network).

Run it with the system Python in isolated mode:
``/usr/bin/python3 -B -I /path/to/server.py [--config FILE] [--audit-log FILE] [--cdp-endpoint HOST:PORT] [--browser-user-data-dir DIR] [--min-otp-validity SECONDS]``.

One JSON message per line in each direction. The server answers ``initialize``, ``ping``, ``tools/list`` and ``tools/call``; a message
without an ``id`` is a notification and gets no reply. Nothing but JSON-RPC messages is written to stdout.

The operator's configuration file (the core's schema, see ``examples/config.example.json``) is read by the core on every call and is
never written by this program. Every ``tools/call`` appends one line to the audit log (tool, vault, item id, outcome, code, time): fixed
words and opaque ids, never a value. A call whose audit line cannot be written is answered ``unavailable / audit_unavailable``.
"""

import argparse
import json
import os
import re
import stat
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # isolated mode (-I) leaves the script's directory off sys.path

from protonpass_tools import COMMUNITY_BACKEND_VALUE, build_core  # noqa: E402
from protonpass_tools.browser_fill import fill_login  # noqa: E402
from protonpass_tools.cdp import DEFAULT_ENDPOINT, default_user_data_dir, make_open_page, parse_endpoint  # noqa: E402
from protonpass_tools.child import run_child  # noqa: E402
from protonpass_tools.contracts import ITEM_TYPES, LOGIN_SELECTORS, SELECTORS, STATES, Limits  # noqa: E402
from protonpass_tools.core import (  # noqa: E402
    DISCOVER_MODES, LOGIN_WRITE_SELECTORS, MIN_OTP_VALIDITY_RANGE_S, MIN_OTP_VALIDITY_S, NOTE_SELECTOR, PROJECTIONS, TRASH_LIST,
    check_min_otp_validity, internal_failure_receipt,
)
from protonpass_tools.secret_run import ENV_NAME, run_with_secret  # noqa: E402

SERVER_NAME = "proton-pass-mcp"
SERVER_VERSION = "0.1.0"
PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")  # newest first; an unknown client version gets the newest
INSTRUCTIONS = ("Proton Pass access scope. Results carry fixed codes and opaque ids, never secret values, except read_login and "
                "read_note, which return the value you ask for. run_with_secret returns the output of your command with the exact "
                "value masked. The create, update and trash tools change the vault; the values you give them are tool arguments "
                "that you can see, and the result never repeats them.")
DEFAULT_CONFIG = "~/.config/proton-pass-mcp/config.json"
DEFAULT_AUDIT_LOG = "~/.local/state/proton-pass-mcp/audit.jsonl"
MAX_LINE = 1024 * 1024  # bytes of one incoming message

PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS = -32700, -32600, -32601, -32602


class RpcError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _status(server, arguments):
    """The scope only: vaults, which permissions are on, backend readiness as the core reports it. Returns (receipt, vault, item_id)."""
    return server.core.call("status", arguments), None, None


def _login(server, arguments):
    """Fill the login form of the one open tab with this origin. The audit names the chosen vault and item (opaque ids) on success only."""
    result = fill_login(server.core, arguments, server.open_page)
    matched = result.get("matched_origin")
    return (result, result.get("vault"), result.get("item_id"), {"matched_origin": matched}) if matched else (result, result.get("vault"), result.get("item_id"))


_VAULT_KEY = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")  # the shape the configuration gives a vault key
_OPAQUE_ID = re.compile(r"[A-Za-z0-9_=+/.~-]{1,512}")  # what a Proton item id looks like; anything else is not written to the audit log
_ANSWERS = frozenset({"ok", "found", "not_found", "ambiguous"})  # search outcomes that answer the question (the rest is a refusal or a failure)
_ARGV0 = re.compile(r"[^\x00-\x1f\x7f]{1,256}")  # the program the model asked for, as the audit line shows it


def _logged_vaults(value):
    """The client-chosen vault key(s) of a call, for the audit line: only text shaped like a key, never anything else."""
    keys = [value] if isinstance(value, str) else value if isinstance(value, list) else []
    keys = [key for key in keys if isinstance(key, str) and _VAULT_KEY.fullmatch(key)]
    return ",".join(keys) or None


def _logged_item_id(value):
    return value if isinstance(value, str) and _OPAQUE_ID.fullmatch(value) else None


def _logged_field(value):
    """The selector of a call, for the audit line: only one of the known selectors (a name, never a value), else None."""
    return value if isinstance(value, str) and value in SELECTORS else None


def _read_login(server, arguments):
    receipt, vault, item_id = _through_core("read.login")(server, arguments)
    return receipt, vault, item_id, {"field": _logged_field(arguments.get("field"))}


def _through_core(operation):
    """A tool that is one core operation: the core checks the configuration (re-read on every call), the shape and the permissions."""
    def run(server, arguments):
        receipt = server.core.call(operation, arguments)
        return receipt, _logged_vaults(arguments.get("vault", arguments.get("vaults"))), _logged_item_id(arguments.get("item_id"))
    return run


def _create(operation):
    """A create: the audit line names the new item's id (from the receipt, when the core could name it), never the title or a value."""
    def run(server, arguments):
        receipt = server.core.call(operation, arguments)
        return receipt, _logged_vaults(arguments.get("vault")), _logged_item_id(receipt.get("item_id"))
    return run


def _search(server, arguments):
    """``mode`` is optional: no ``query`` lists, a ``query`` is a words-in-the-title match."""
    if "mode" not in arguments:
        arguments = dict(arguments, mode="title_contains" if "query" in arguments else "enumerate")
    return _through_core("discover")(server, arguments)


def _logged_argv0(command):
    first = command[0] if isinstance(command, list) and command else None
    return first if isinstance(first, str) and _ARGV0.fullmatch(first) else None


def _run_with_secret(server, arguments):
    """The model's command with one secret field on its stdin (or in one variable). The audit line adds argv[0], never a value."""
    receipt = run_with_secret(server.core, arguments, server.spawn)
    return (receipt, _logged_vaults(arguments.get("vault")), _logged_item_id(arguments.get("item_id")),
            {"argv0": _logged_argv0(arguments.get("command")), "field": _logged_field(arguments.get("field"))})


_VALUE_WARNING = ("This returns the secret value to you, into the conversation. Use it only when the value itself is needed (for "
                  "example to show it to the user, who asked for it); to use a secret in a process, use run_with_secret instead, which "
                  "keeps the value out of the conversation. ")
_LIMITS = Limits()
_READ_PROPERTIES = {"vault": {"type": "string", "description": "the vault key from status, not an id"},
                    "item_id": {"type": "string", "description": "the item id from search"}}
_TITLED_READ_PROPERTIES = dict(_READ_PROPERTIES, item_title={
    "type": "string", "description": "the item's title, copied exactly from a search result for this item_id (a search with "
                                     "projection id_type_title, which needs the vault's titles permission)"})
_TITLE_RULE = (" item_title must be the item's exact title (every character, copied from a search result, not retyped); it is compared "
               "with the real title before the value is read, and a different title is refused with title_mismatch, a title another "
               "item of the vault also has with title_not_unique. The vault must have the titles permission.")
_REASON = {"type": "string", "description": "optional: why you are doing this"}
_WRITE_NOTE = ("The values in fields are tool arguments, which you see; they go to the backend on its standard input and are never "
               "repeated in the result or the audit log. ")
_TITLE_NOTE = ("The title is the name of the entry, not a secret: with the community backend it is passed to it as a command-line "
               "argument, which other processes of the same user can see. ")
_RECEIPT_NOTE = ("The result is a receipt: outcome, code and change (made, none or unknown), and for a create the new item id when "
                 "known. The outcome uncertain_write (code commit_unknown, change unknown) means the item may or may not have "
                 "changed: look at it with search before you try again. Nothing is retried. ")


def _fields(selectors, minimum):
    properties = {name: {"type": "string"} for name in sorted(selectors)}
    return {"type": "object", "properties": properties, "minProperties": minimum, "additionalProperties": False}


_TRASH_PROPERTIES = dict(_READ_PROPERTIES, reason=_REASON)
_ALIAS_ITEM_PROPERTIES = {"vault": _READ_PROPERTIES["vault"], "item_id": {"type": "string", "description": "the alias's item id, from list_aliases"},
                          "reason": _REASON}
_MAIL_NOTE = ("The trash does not stop an alias: an alias in the trash keeps forwarding mail. Only disabling it stops the mail. ")
_CONTACT_NOTE = ("The addresses in the result are the correspondent's and the alias's reverse address, which are personal data: use them "
                 "only for what the user asked. ")
_ADDRESS_NOTE = ("The result shows the alias address and your mailbox's address; they are personal data, so use them only for what the "
                 "user asked. ")

# name -> description, input schema, runner(server, arguments) -> (receipt, vault, item_id[, more audit fields]), optional ``answers``: the
# outcomes that are no error (default: ok only).
TOOLS = {
    "status": {
        "description": "Show which vaults this server can use and which permissions are on for each, and whether the backend is "
                       "ready. Takes no arguments and never returns a secret value.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True},
        "run": _status,
    },
    "login": {
        "description": "Sign in to a website: fills and submits the login form of an already open browser tab with the saved "
                       "credential for exactly this origin. The credential is never returned to you; the result is only a fixed code "
                       "(for example ok, ambiguous, ambiguous_tab, browser_required, no_matching_login, origin_changed) and, for "
                       "ambiguous, the candidate item ids and titles. Open the site's login page in a tab first, then call this with "
                       "its origin, written exactly as scheme://host[:port] with no path (for example https://www.example.com). "
                       "When several saved logins match, call again with item_id and item_title set to one candidate's item id and "
                       "title, copied exactly. A candidate listed without a title key cannot be chosen: tell the user. The tab must "
                       "be the only open tab with that origin: close any other. When you have finished the work, close the tab you opened: "
                       "left-over tabs with the same origin make the next call fail with ambiguous_tab. Never type a password or a "
                       "code yourself. When a page asks for a sign-in, call login instead of asking the user for the password. "
                       "ok means the form was filled and submitted, not that the user is signed in: check the resulting page and call "
                       "login again when the site shows a next step (for example username, then password, then code). "
                       "no_matching_login can mean that the saved URL's origin differs from the sign-in page's origin; the tools cannot "
                       "set URLs, so the user has to add the exact origin to the item in Proton Pass. When no_matching_login carries "
                       "near_origin, a login is saved for that www / bare-host twin of the page's origin but the vault does not allow it: tell "
                       "the user to add the page's origin to that item or to turn on fill_www for the vault. When a result carries "
                       "matched_origin, the login was saved for that twin origin and was used because no login has the page's origin.",
        "inputSchema": {"type": "object",
                        "properties": {"origin": {"type": "string", "description": "scheme://host[:port] of the open login page"},
                                       "item_id": {"type": "string", "description": "one candidate item id from an ambiguous result"},
                                       "item_title": {"type": "string", "description": "that candidate's title, copied exactly; "
                                                      "required with item_id"}},
                        "required": ["origin"], "additionalProperties": False},
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True},
        "run": _login,
    },
    "search": {
        "description": "Find items in the vaults this server can use. Returns only metadata: id and type of each match, and the title "
                       "only for a vault whose titles permission is on; never a secret value. Say where to look with vaults (keys from "
                       "status). Without query it lists; with query it matches the words in the title (mode title_contains), or set "
                       "mode to item_id_exact or title_exact. The result carries coverage: when coverage.complete is false the list "
                       "may be missing items, so an empty matches list does not mean there is no such item. Use the id with "
                       "read_login, read_note or run_with_secret.",
        "inputSchema": {"type": "object",
                        "properties": {"vaults": {"type": "array", "items": {"type": "string"}, "minItems": 1,
                                                  "description": "vault keys, as status shows them"},
                                       "query": {"type": "string", "description": "title words, an exact title or an item id, by mode"},
                                       "mode": {"type": "string", "enum": list(DISCOVER_MODES),
                                                "description": "default: enumerate without query, title_contains with query"},
                                       "type_filter": {"type": "string", "enum": list(ITEM_TYPES)},
                                       "states": {"type": "array", "items": {"type": "string", "enum": list(STATES)}, "minItems": 1,
                                                  "description": "default: active only"},
                                       "projection": {"type": "string", "enum": list(PROJECTIONS),
                                                      "description": "id_type_title needs the vault's titles permission"},
                                       "limit": {"type": "integer", "minimum": 1}},
                        "required": ["vaults", "projection", "limit"], "additionalProperties": False},
        "annotations": {"readOnlyHint": True},
        "run": _search,
        "answers": _ANSWERS,
    },
    "run_with_secret": {
        "description": "Run a command with one secret field of a saved item, without the value ever reaching you. command is the argv "
                       "array (no shell: the first element is the program, the rest its arguments; use [\"sh\", \"-c\", ...] yourself "
                       "if you need one). The value goes to the command's stdin by default, exactly its bytes with no newline added, "
                       "followed by end of input; a program that wants a file can read /dev/stdin. With env set to a variable name "
                       "(capital letters, digits, underscore) the value is in that one environment variable instead and stdin is empty. "
                       "The rest of the environment is inherited; cwd (a directory) and timeout_s are optional (default "
                       "%d s, at most %d s). field is login.username, login.email, login.password, login.totp or note.body, and the "
                       "vault's read list must hold it. login.totp is the current one-time code of the login (never its seed), "
                       "read when the call starts and valid for about 4 s or more (the server's minimum TOTP validity setting, "
                       "--min-otp-validity; it waits once for the next code, else the code is otp_expiring and nothing runs); an item "
                       "with no TOTP seed is no_totp and nothing runs. A script that needs the password and the code makes two calls: "
                       "first the password (keep the session handle the service gives), then the code, which the script must send "
                       "at once. A vault whose read list holds both login.password and login.totp no longer protects its logins with "
                       "the second factor against you. Short values: a code of 6 digits also masks the same 6 digits inside a longer "
                       "number in the output. The result has outcome, code, exit_code, stdout, stderr, masked_count and truncated: every "
                       "exact occurrence of the value in the output is replaced by [masked] (masked_count counts them) and then "
                       "each stream is cut to %d bytes (truncated). Masking hides only the exact value: a command must never print, "
                       "transform or store a secret (no echo, no base64, no log, no file), or the value reaches you or stays on disk. "
                       "Never let the value reach a command line (argv), for example through sh -c '... $VAR ...' in env mode: other "
                       "local processes can read argv and masking does not cover it; prefer stdin. "
                       "On timeout the whole process group is killed and the result is outcome unknown, code timeout: what the "
                       "command did is not known and it is not run again. Nothing is retried." %
                       (_LIMITS.command_timeout_s, _LIMITS.command_max_timeout_s, _LIMITS.command_output_bytes),
        "inputSchema": {"type": "object",
                        "properties": dict(_READ_PROPERTIES, field={"type": "string", "enum": sorted(SELECTORS)},
                                           command={"type": "array", "items": {"type": "string"}, "minItems": 1,
                                                    "description": "program and arguments; the value is never part of it"},
                                           env={"type": "string", "pattern": ENV_NAME.pattern,
                                                "description": "deliver the value in this variable instead of on stdin"},
                                           cwd={"type": "string", "description": "directory to run in (default: the server's own)"},
                                           timeout_s={"type": "number", "exclusiveMinimum": 0,
                                                      "maximum": _LIMITS.command_max_timeout_s}),
                        "required": ["vault", "item_id", "field", "command"], "additionalProperties": False},
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True},
        "run": _run_with_secret,
    },
    "read_login": {
        "description": _VALUE_WARNING + "Reads one field of a saved login: username, email, password or totp (login.totp is the current "
                       "one-time code, never the seed; it needs about 4 s of validity, the server's minimum TOTP validity setting, "
                       "else it waits once for the next code or answers otp_expiring; an item with no TOTP seed is no_totp). "
                       "Needs the matching read permission on the vault (see status). A vault that lets you read both the password "
                       "and the code no longer protects that login with its second factor against you." + _TITLE_RULE,
        "inputSchema": {"type": "object",
                        "properties": dict(_TITLED_READ_PROPERTIES, field={"type": "string", "enum": sorted(LOGIN_SELECTORS)}),
                        "required": ["vault", "item_id", "item_title", "field"], "additionalProperties": False},
        "annotations": {"readOnlyHint": True},
        "run": _read_login,
    },
    "read_note": {
        "description": _VALUE_WARNING + "Reads the body of a saved note. Needs the note.body read permission on the vault (see status)." + _TITLE_RULE,
        "inputSchema": {"type": "object", "properties": _TITLED_READ_PROPERTIES, "required": ["vault", "item_id", "item_title"],
                        "additionalProperties": False},
        "annotations": {"readOnlyHint": True},
        "run": _through_core("read.note"),
    },
    "create_login": {
        "description": "Create a new login in a vault. title is the entry's name; fields holds any of login.username, login.email and "
                       "login.password (a title alone is allowed). " + _TITLE_NOTE + _WRITE_NOTE + _RECEIPT_NOTE +
                       "Needs the vault's create permission (see status). It does not search for an existing entry, so it can make a "
                       "duplicate. Never replaces or deletes anything.",
        "inputSchema": {"type": "object",
                        "properties": {"vault": _READ_PROPERTIES["vault"], "title": {"type": "string", "minLength": 1},
                                       "fields": _fields(LOGIN_WRITE_SELECTORS, 0), "reason": _REASON},
                        "required": ["vault", "title", "fields"], "additionalProperties": False},
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
        "run": _create("create.login"),
    },
    "create_note": {
        "description": "Create a new note in a vault. title is the entry's name; fields may hold note.body, the text of the note. " +
                       _TITLE_NOTE + _WRITE_NOTE + _RECEIPT_NOTE + "Needs the vault's create permission (see status). It does not search "
                       "for an existing entry, so it can make a duplicate. Never replaces or deletes anything.",
        "inputSchema": {"type": "object",
                        "properties": {"vault": _READ_PROPERTIES["vault"], "title": {"type": "string", "minLength": 1},
                                       "fields": _fields((NOTE_SELECTOR,), 0), "reason": _REASON},
                        "required": ["vault", "title", "fields"], "additionalProperties": False},
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
        "run": _create("create.note"),
    },
    "update_login": {
        "description": "Change fields of a saved login. fields names the ones to set (login.username, login.email, login.password) and "
                       "must not be empty: the backend is asked to change only those, and every other field keeps its value. The title "
                       "cannot be changed. " + _WRITE_NOTE + _RECEIPT_NOTE + "Needs the vault's update permission (see status). The old "
                       "value of a field you set is overwritten and not kept.",
        "inputSchema": {"type": "object",
                        "properties": dict(_TRASH_PROPERTIES, fields=_fields(LOGIN_WRITE_SELECTORS, 1)),
                        "required": ["vault", "item_id", "fields"], "additionalProperties": False},
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True},
        "run": _through_core("update.login"),
    },
    "update_note": {
        "description": "Change the body of a saved note: fields must hold note.body, the new text, which replaces the old one. The "
                       "title cannot be changed. " + _WRITE_NOTE + _RECEIPT_NOTE + "Needs the vault's update permission (see status). "
                       "The old text is overwritten and not kept.",
        "inputSchema": {"type": "object",
                        "properties": dict(_TRASH_PROPERTIES, fields=_fields((NOTE_SELECTOR,), 1)),
                        "required": ["vault", "item_id", "fields"], "additionalProperties": False},
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True},
        "run": _through_core("update.note"),
    },
    "trash_item": {
        "description": "Move one saved item to the vault's trash. The trash is recoverable: trash_restore brings the item back with "
                       "everything in it, and trash_list shows what is in it. Nothing is deleted for good and this server cannot empty "
                       "the trash. Acts on exactly the one item you name. " + _MAIL_NOTE + "To stop the mail of an email alias, use "
                       "disable_alias, not this. " + _RECEIPT_NOTE + "Needs the vault's trash permission (see status).",
        "inputSchema": {"type": "object", "properties": _TRASH_PROPERTIES, "required": ["vault", "item_id"],
                        "additionalProperties": False},
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
        "run": _through_core("trash.item"),
    },
    "trash_list": {
        "description": "List the items in one vault's trash: id, type and title of each, never a field value. Use an id with "
                       "trash_restore. When complete is false the list may be missing items. Needs the vault's trash and titles "
                       "permissions (see status).",
        "inputSchema": {"type": "object", "properties": {"vault": _READ_PROPERTIES["vault"], "reason": _REASON},
                        "required": ["vault"], "additionalProperties": False},
        "annotations": {"readOnlyHint": True},
        "run": _through_core(TRASH_LIST),
    },
    "trash_restore": {
        "description": "Bring one item back out of the vault's trash, with everything in it. Take the id from trash_list. Acts on "
                       "exactly the one item you name. " + _RECEIPT_NOTE + "Needs the vault's trash permission (see status).",
        "inputSchema": {"type": "object", "properties": _TRASH_PROPERTIES, "required": ["vault", "item_id"],
                        "additionalProperties": False},
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
        "run": _through_core("trash.restore"),
    },
}


TOOLS.update({
    "create_alias": {
        "description": "Create a new email alias in a vault: an address that forwards mail to one of the user's own mailboxes, so a "
                       "website gets the alias and not the real address. title is the entry's name, for example the website the alias is "
                       "for. The address is a prefix plus the domain Proton offers: leave prefix out and the server makes up a random one "
                       "(10 characters of a to z and 0 to 9); if you give one it must be 1 to 40 characters of a to z, 0 to 9, dot, "
                       "underscore and hyphen, and it must not tell who the user is. mailbox is optional: the exact address of one of the "
                       "user's verified mailboxes, as list_mailboxes shows it; without it the account's default mailbox is used. A "
                       "mailbox that is not listed or not verified is refused before anything is created, and so is one whose address is "
                       "part of another mailbox's address (mailbox_not_unique). The new alias is enabled. " + _TITLE_NOTE + _ADDRESS_NOTE +
                       _RECEIPT_NOTE + "The result carries item_id, address, mailbox and enabled. If it is uncertain_write, call "
                       "list_aliases before you try again: a second create makes a second alias, and Proton limits how many there can "
                       "be. This server cannot delete an alias for good. Needs the vault's create permission (see status).",
        "inputSchema": {"type": "object",
                        "properties": {"vault": _READ_PROPERTIES["vault"], "title": {"type": "string", "minLength": 1},
                                       "mailbox": {"type": "string", "minLength": 1, "description": "optional: a verified mailbox "
                                                   "address from list_mailboxes, written exactly"},
                                       "prefix": {"type": "string", "pattern": "^[a-z0-9._-]{1,40}$", "description": "optional: the part "
                                                  "before the @; default: random"},
                                       "reason": _REASON},
                        "required": ["vault", "title"], "additionalProperties": False},
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
        "run": _create("alias.create"),
    },
    "list_aliases": {
        "description": "List the email aliases of one vault: id, title, address and whether it is enabled, for each. Aliases in the trash are "
                       "not listed (trash_list shows them without the address); an alias in the trash keeps forwarding mail. When "
                       "complete is false the list may be missing items. " + _ADDRESS_NOTE + "Needs the vault's titles permission (see "
                       "status).",
        "inputSchema": {"type": "object", "properties": {"vault": _READ_PROPERTIES["vault"], "reason": _REASON},
                        "required": ["vault"], "additionalProperties": False},
        "annotations": {"readOnlyHint": True},
        "run": _through_core("alias.list"),
    },
    "list_mailboxes": {
        "description": "List the mailboxes an email alias can forward to: address, whether it is the default and whether it is verified. "
                       "The mailboxes belong to the account, not to the vault; vault says which vault's permission applies. " +
                       _ADDRESS_NOTE + "Needs the vault's titles permission (see status).",
        "inputSchema": {"type": "object", "properties": {"vault": _READ_PROPERTIES["vault"], "reason": _REASON},
                        "required": ["vault"], "additionalProperties": False},
        "annotations": {"readOnlyHint": True},
        "run": _through_core("alias.mailboxes"),
    },
    "disable_alias": {
        "description": "Stop an email alias: mail sent to it is no longer forwarded. This is the only way to stop its mail; " + _MAIL_NOTE +
                       "enable_alias turns it on again. The item must be an alias that is not in the trash (restore it first with "
                       "trash_restore); anything else is refused before anything changes. An alias that is already disabled is left as it "
                       "is and the result says change none, so calling again is safe. " + _RECEIPT_NOTE + "Needs the vault's update "
                       "permission (see status).",
        "inputSchema": {"type": "object", "properties": _ALIAS_ITEM_PROPERTIES, "required": ["vault", "item_id"],
                        "additionalProperties": False},
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True},
        "run": _through_core("alias.disable"),
    },
    "enable_alias": {
        "description": "Turn an email alias on again after disable_alias: mail sent to it is forwarded again. The item must be an alias "
                       "that is not in the trash; anything else is refused before anything changes. An alias that is already enabled is "
                       "left as it is and the result says change none, so calling again is safe. " + _RECEIPT_NOTE + "Needs the vault's "
                       "update permission (see status).",
        "inputSchema": {"type": "object", "properties": _ALIAS_ITEM_PROPERTIES, "required": ["vault", "item_id"],
                        "additionalProperties": False},
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True},
        "run": _through_core("alias.enable"),
    },
    "create_alias_contact": {
        "description": "Make an address that writes to one person as the alias, so a reply does not show the user's real address: mail "
                       "sent to the returned reverse_address reaches email as though the alias had written it. email is that person's "
                       "address, one word with an @ in it. The item must be an alias that is not in the trash; anything else is refused "
                       "before anything changes. The reverse address is read back from the alias's contacts after the create; if that "
                       "read does not show the new contact the result is uncertain_write: call list_alias_contacts before you try "
                       "again, and do not create the contact a second time. This needs a paid Proton plan; on a free plan the create "
                       "fails and the result is uncertain_write. " + _CONTACT_NOTE + _RECEIPT_NOTE + "The result carries item_id, email "
                       "and reverse_address. This server cannot block, allow or delete a contact. Needs the vault's create permission "
                       "(see status).",
        "inputSchema": {"type": "object",
                        "properties": dict(_ALIAS_ITEM_PROPERTIES, email={"type": "string", "minLength": 3, "description": "the "
                                           "correspondent's email address, written exactly"}),
                        "required": ["vault", "item_id", "email"], "additionalProperties": False},
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False},
        "run": _through_core("alias.contact_create"),
    },
    "list_alias_contacts": {
        "description": "List the contacts of one email alias: for each, the person's email, the reverse_address to write to in order to "
                       "reach them as the alias and, when the backend says it, whether the contact is blocked. The item must be an alias "
                       "that is not in the trash. Contacts need a paid Proton plan. " + _CONTACT_NOTE + "Needs the vault's titles "
                       "permission (see status).",
        "inputSchema": {"type": "object", "properties": _ALIAS_ITEM_PROPERTIES, "required": ["vault", "item_id"],
                        "additionalProperties": False},
        "annotations": {"readOnlyHint": True},
        "run": _through_core("alias.contact_list"),
    },
    "set_alias_mailbox": {
        "description": "Change where an email alias forwards its mail: afterwards it forwards to exactly the one mailbox you name, and to no "
                       "other. mailbox is the exact address of one of the user's verified mailboxes, as list_mailboxes shows it; one that "
                       "is not listed or not verified is refused before anything changes, and so is one whose address is part of "
                       "another mailbox's address (mailbox_not_unique). The item must be an alias that is not in the trash. An alias "
                       "that already forwards to exactly that mailbox is left as it is and the result says change none, so calling again "
                       "is safe. The result is read back with the alias's own record; if that does not show the mailbox it is "
                       "uncertain_write. " + _ADDRESS_NOTE + _RECEIPT_NOTE + "Needs the vault's update permission (see status).",
        "inputSchema": {"type": "object",
                        "properties": dict(_ALIAS_ITEM_PROPERTIES, mailbox={"type": "string", "minLength": 1, "description": "a verified "
                                           "mailbox address from list_mailboxes, written exactly"}),
                        "required": ["vault", "item_id", "mailbox"], "additionalProperties": False},
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True},
        "run": _through_core("alias.set_mailbox"),
    },
})


def append_audit(path, record):
    """Append one JSON line to the audit log, creating it 0600 (and its directory 0700) when missing. Raises OSError."""
    line = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode) or os.write(fd, line) != len(line):
            raise OSError("audit log")
    finally:
        os.close(fd)


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _audit_failure_receipt(tool, receipt):
    """The answer when the audit line could not be written: no result is returned, except what a write must still tell the caller, who
    otherwise cannot know that it already happened: its ``change`` and, for a create, the new item id (an opaque id, no value)."""
    out = {"schema": "v1", "operation": tool, "outcome": "unavailable", "code": "audit_unavailable",
           "next_action": "contact_operator", "observed_at": _now()}
    if "change" in receipt:
        out.update({key: receipt[key] for key in ("change", "item_id", "vault", "binding") if key in receipt})
    return out


def _reject_constant(_name):
    raise ValueError("non-finite constant")


class Server:
    def __init__(self, core, audit_path, open_page=None, spawn=None):
        self.core = core
        self.open_page = make_open_page() if open_page is None else open_page
        self.spawn = run_child if spawn is None else spawn  # the process boundary of run_with_secret
        self._audit_path = audit_path

    def _audit(self, tool, vault, item_id, outcome, code, more=None):
        try:
            append_audit(self._audit_path, dict(more or {}, tool=tool, vault=vault, item_id=item_id, outcome=outcome, code=code,
                                                time=_now()))
        except Exception:  # noqa: BLE001 - the caller fails closed; no error text is carried
            return False
        return True

    def _initialize(self, params):
        version = params.get("protocolVersion") if isinstance(params, dict) else None
        return {"protocolVersion": version if version in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "instructions": INSTRUCTIONS}

    def _tools_list(self):
        return {"tools": [{"name": name, "description": tool["description"], "inputSchema": tool["inputSchema"],
                           "annotations": tool["annotations"]} for name, tool in TOOLS.items()]}

    def _tools_call(self, params):
        name = params.get("name") if isinstance(params, dict) else None
        arguments = params.get("arguments") if isinstance(params, dict) else None
        tool = TOOLS.get(name) if isinstance(name, str) else None
        if tool is None or not (arguments is None or isinstance(arguments, dict)):
            # an unknown name is never echoed or logged (the client chose it); a known tool with bad arguments is logged by name
            self._audit("unknown" if tool is None else name, None, None, "denied", "unknown_operation" if tool is None else "invalid_request")
            raise RpcError(INVALID_PARAMS, "unknown tool" if tool is None else "invalid arguments")
        try:
            receipt, vault, item_id, *more = tool["run"](self, {} if arguments is None else arguments)
        except Exception:  # noqa: BLE001 - never carry exception text
            receipt, vault, item_id, more = internal_failure_receipt(name), None, None, []
        if not self._audit(name, vault, item_id, receipt["outcome"], receipt["code"], *more):
            receipt = _audit_failure_receipt(name, receipt)
        return {"content": [{"type": "text", "text": json.dumps(receipt, sort_keys=True)}], "isError": receipt["outcome"] not in tool.get("answers", ("ok",))}

    def handle(self, line):
        """One incoming message (bytes) -> the reply as a dict, or None when none is due."""
        try:
            message = json.loads(line.decode("utf-8"), parse_constant=_reject_constant)
        except (ValueError, RecursionError):  # UnicodeDecodeError is a ValueError
            return _error(None, PARSE_ERROR, "parse error")
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _error(None, INVALID_REQUEST, "invalid request")
        method = message.get("method")
        if "id" not in message:  # a notification, or a stray response: never answered, never executed
            return None
        request_id = message["id"]
        if type(request_id) not in (str, int) or not isinstance(method, str):
            return _error(None, INVALID_REQUEST, "invalid request")
        params = message.get("params")
        try:
            if method == "initialize":
                result = self._initialize(params)
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = self._tools_list()
            elif method == "tools/call":
                result = self._tools_call(params)
            else:
                raise RpcError(METHOD_NOT_FOUND, "method not found")
        except RpcError as error:
            return _error(request_id, error.code, error.message)
        return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id, code, message):
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _send(stdout, reply):
    stdout.write(json.dumps(reply, separators=(",", ":")).encode("ascii") + b"\n")
    stdout.flush()


def serve(stdin, stdout, config_path, audit_path, open_page=None, min_otp_validity_s=MIN_OTP_VALIDITY_S):
    """Serve JSON-RPC lines from the binary stream ``stdin`` to ``stdout`` until end of input. ``open_page``: see ``cdp.make_open_page``."""
    server = Server(build_core(config_path, COMMUNITY_BACKEND_VALUE, min_otp_validity_s), audit_path, open_page)
    while True:
        line = stdin.readline(MAX_LINE + 1)
        if not line:
            return
        if len(line) > MAX_LINE and not line.endswith(b"\n"):
            while True:  # drop the rest of the oversized message
                rest = stdin.readline(MAX_LINE)
                if not rest or rest.endswith(b"\n"):
                    break
            reply = _error(None, INVALID_REQUEST, "message too large")
        elif not line.strip():
            continue
        else:
            reply = server.handle(line)
        if reply is not None:
            _send(stdout, reply)


def _endpoint(text):
    try:
        parse_endpoint(text)
    except ValueError:
        raise argparse.ArgumentTypeError("expected host:port") from None
    return text


def _min_otp_validity(text):
    try:
        return check_min_otp_validity(int(text) if re.fullmatch(r"[0-9]+", text) else text)
    except ValueError as error:
        raise argparse.ArgumentTypeError("%r is not accepted: %s" % (text, error)) from None


def main(argv=None, stdin=None, stdout=None):
    parser = argparse.ArgumentParser(prog="server.py", description="Stdio MCP server for Proton Pass.")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="operator configuration file (default: %(default)s)")
    parser.add_argument("--audit-log", default=DEFAULT_AUDIT_LOG, help="audit log file (default: %(default)s)")
    parser.add_argument("--cdp-endpoint", type=_endpoint,
                        help="DevTools endpoint of the browser, host:port; turns off the DevToolsActivePort lookup "
                             "(default: the DevToolsActivePort file of the Chrome Stable profile directory, then %s)" % DEFAULT_ENDPOINT)
    parser.add_argument("--browser-user-data-dir", metavar="DIR",
                        help="user-data directory whose DevToolsActivePort file names the browser (Edge, Brave, Beta, Chromium; "
                             "default: Chrome Stable)")
    parser.add_argument("--min-otp-validity", type=_min_otp_validity, default=MIN_OTP_VALIDITY_S, metavar="SECONDS",
                        help="seconds a TOTP code must still be valid when login types it, a whole number from %d to %d (default: %%(default)s)"
                             % MIN_OTP_VALIDITY_RANGE_S)
    opts = parser.parse_args(argv)
    if opts.cdp_endpoint and opts.browser_user_data_dir:
        parser.error("--browser-user-data-dir cannot be combined with --cdp-endpoint")
    if opts.cdp_endpoint:
        open_page = make_open_page(opts.cdp_endpoint)
    else:
        data_dir = os.path.abspath(os.path.expanduser(opts.browser_user_data_dir)) if opts.browser_user_data_dir else default_user_data_dir()
        open_page = make_open_page(user_data_dir=data_dir)
    config_path = os.path.abspath(os.path.expanduser(opts.config))
    audit_path = os.path.abspath(os.path.expanduser(opts.audit_log))
    try:
        serve(sys.stdin.buffer if stdin is None else stdin, sys.stdout.buffer if stdout is None else stdout, config_path, audit_path,
              open_page, opts.min_otp_validity)
    except BrokenPipeError:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
