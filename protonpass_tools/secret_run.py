"""``run_with_secret``: the decision code of the tool that runs the model's command with one secret field, without the value reaching the model.

Pure: no process, environment or file access. The process boundary is the ``spawn`` callable the caller passes in (``child.run_child`` in
the server, a fake in the offline tests); this module decides what may be asked, what is delivered, what comes back and under which code.

Order of a call (each step ends the call with a refusal that carries no value):

1. ``parse_request``: the shape of the arguments (non-empty argv, the ``env`` variable name, the ``read`` selector, the time limit). Nothing
   has been read from the vault yet.
2. The core's own selected read (``read.login`` or ``read.note``): it checks the vault's ``read`` list for the field before the backend is
   asked for anything, fetches the item and picks the field.
3. ``spawn``: the command runs as argv without a shell, the value on its stdin (the exact bytes, then end of input) or in the one named
   environment variable. Everything it prints goes through a ``Capture``.
4. ``Capture``: every exact occurrence of the value becomes ``[masked]`` first, only then is the text cut to the output limit, so a value that
   straddles the limit, or two reads of the pipe, cannot get past the mask. Masking hides only the exact value: a command that prints it
   transformed (reversed, encoded) is not caught.
"""

import json
import math
import re
import time

from .contracts import SELECTORS, Limits
from .core import FIELD_MISSING, INVALID_REQUEST, OK, UPSTREAM_UNAVAILABLE

OPERATION = "run_with_secret"
MASK = b"[masked]"
ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")
_KEYS = frozenset({"vault", "item_id", "field", "command", "env", "cwd", "timeout_s"})
_REQUIRED = frozenset({"vault", "item_id", "field", "command"})
NOTE_FIELD = "note.body"
TIMEOUT = ("unknown", "timeout", "contact_operator")  # the command was started and not seen to finish: its effect is unknown, never retried
NOT_FOUND = ("not_found", "none", "correct_request")  # the core could not resolve the item (or it has no such field): nothing to deliver
SPAWN_FAILED = ("failed", "spawn_failed", "correct_request")  # nothing was started (no such program, unusable directory)


def _plain(value):
    """A str the operating system accepts as one argument or path: no NUL."""
    return type(value) is str and "\x00" not in value


def _timeout(value, limits):
    try:
        return type(value) in (int, float) and math.isfinite(value) and 0 < value <= limits.command_max_timeout_s
    except OverflowError:  # an int too large for a float is not a usable time limit
        return False


def _size_ok(arguments, limits):
    try:
        return len(json.dumps(arguments, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) <= limits.request_bytes
    except (TypeError, ValueError, RecursionError, UnicodeEncodeError):
        return False


def parse_request(arguments, limits=Limits()):
    """The checked request (a namespace-like dict), or None when the arguments are not acceptable. Reads nothing from any vault."""
    if type(arguments) is not dict or not _REQUIRED <= set(arguments) <= _KEYS or not _size_ok(arguments, limits):
        return None
    vault, item_id, field, command = (arguments[name] for name in ("vault", "item_id", "field", "command"))
    if not (_plain(vault) and _plain(item_id) and _plain(field) and field in SELECTORS):
        return None
    if type(command) is not list or not command or not all(_plain(part) for part in command) or not command[0]:
        return None  # a non-empty argv whose first word names a program
    env = arguments.get("env")
    if "env" in arguments and not (_plain(env) and ENV_NAME.fullmatch(env)):
        return None
    cwd = arguments.get("cwd")
    if "cwd" in arguments and not (_plain(cwd) and cwd):
        return None
    timeout_s = arguments.get("timeout_s", limits.command_timeout_s)
    if not _timeout(timeout_s, limits):
        return None
    return {"vault": vault, "item_id": item_id, "field": field, "command": tuple(command), "env": env, "cwd": cwd,
            "timeout_s": float(timeout_s)}


class Capture:
    """What one output stream of the command leaves: the text with every exact occurrence of the secret replaced by ``[masked]``, cut to
    ``limit`` bytes after the replacement. ``feed`` takes the raw chunks as they come off the pipe; ``finish`` ends the stream."""

    def __init__(self, secret, limit):
        self._secret = secret  # bytes; empty means there is nothing to hide
        self._limit = limit
        self._held = b""  # the last len(secret) - 1 raw bytes: the start of a value whose rest has not arrived yet
        self._kept = bytearray()
        self.count = 0
        self.truncated = False

    def feed(self, chunk):
        if not self._secret:
            self._keep(chunk)
            return
        data = self._held + chunk
        out = bytearray()
        pos = 0
        while True:
            at = data.find(self._secret, pos)
            if at < 0:
                break
            out += data[pos:at] + MASK
            self.count += 1
            pos = at + len(self._secret)
        cut = max(pos, len(data) - len(self._secret) + 1)
        out += data[pos:cut]
        self._held = data[cut:]
        self._keep(bytes(out))

    def finish(self):
        held, self._held = self._held, b""
        self._keep(held)

    def _keep(self, data):
        room = max(self._limit - len(self._kept), 0)
        if len(data) > room:
            self.truncated = True
        self._kept += data[:room]

    def text(self):
        return bytes(self._kept).decode("utf-8", "replace")


def _receipt(triple, **extra):
    outcome, code, next_action = triple
    out = {"schema": "v1", "operation": OPERATION, "outcome": outcome, "code": code, "next_action": next_action,
           "observed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    out.update(extra)
    return out


def _read_operation(field):
    return ("read.note", {}) if field == NOTE_FIELD else ("read.login", {"field": field})  # login.totp: the core returns the current code


def conclude(termination, exit_code, out, err):
    """The receipt for a command that was (or was not) run: ``termination`` is what the process boundary reports (``exited``,
    ``spawn_failed``, anything else counts as ``timeout``); ``out`` and ``err`` are the finished captures."""
    if termination == "exited":
        triple = OK
    elif termination == "spawn_failed":
        triple, exit_code = SPAWN_FAILED, None
    else:
        triple, exit_code = TIMEOUT, None
    return _receipt(triple, exit_code=exit_code, stdout=out.text(), stderr=err.text(), masked_count=out.count + err.count,
                    truncated=out.truncated or err.truncated)


def run_with_secret(core, arguments, spawn, limits=Limits()):
    """One call of the tool: the receipt for the model. ``core``: a ``Core``; ``spawn(argv, stdin=, env=, cwd=, timeout_s=, sinks=)``:
    the process boundary, which feeds each output chunk to the two sinks and returns ``(termination, exit_code)``. It starts the command at
    most once and never retries."""
    request = parse_request(arguments, limits)
    if request is None:
        return _receipt(INVALID_REQUEST)
    operation, extra = _read_operation(request["field"])
    read = core.call(operation, dict({"vault": request["vault"], "item_id": request["item_id"]}, **extra), title_check=False)
    value = read.get("value")
    if read.get("outcome") != "ok":
        refusal = (read["outcome"], read["code"], read["next_action"])  # the core's own refusal, without anything else it carries
        return _receipt(NOT_FOUND if refusal == FIELD_MISSING else refusal)
    if type(value) is not str:
        return _receipt(UPSTREAM_UNAVAILABLE)
    try:
        secret = value.encode("utf-8")
    except UnicodeEncodeError:
        return _receipt(UPSTREAM_UNAVAILABLE)
    if request["env"] is not None and "\x00" in value:
        return _receipt(INVALID_REQUEST)  # an environment variable cannot hold NUL: the value goes on stdin instead
    out, err = Capture(secret, limits.command_output_bytes), Capture(secret, limits.command_output_bytes)
    delivery = {"stdin": secret, "env": None} if request["env"] is None else {"stdin": None, "env": {request["env"]: value}}
    termination, exit_code = spawn(request["command"], cwd=request["cwd"], timeout_s=request["timeout_s"], sinks=(out, err), **delivery)
    out.finish()
    err.finish()
    return conclude(termination, exit_code, out, err)
