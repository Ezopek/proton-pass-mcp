"""Stdio MCP server for Proton Pass: JSON-RPC 2.0 over stdin/stdout, standard library only (no SDK, no network).

Run it with the system Python in isolated mode:
``/usr/bin/python3 -B -I /path/to/server.py [--config FILE] [--audit-log FILE] [--cdp-endpoint HOST:PORT]``.

One JSON message per line in each direction. The server answers ``initialize``, ``ping``, ``tools/list`` and ``tools/call``; a message
without an ``id`` is a notification and gets no reply. Nothing but JSON-RPC messages is written to stdout.

The operator's configuration file (the core's schema, see ``examples/config.example.json``) is read by the core on every call and is
never written by this program. Every ``tools/call`` appends one line to the audit log (tool, vault, item id, outcome, code, time): fixed
words and opaque ids, never a value. A call whose audit line cannot be written is answered ``unavailable / audit_unavailable``.
"""

import argparse
import json
import os
import stat
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # isolated mode (-I) leaves the script's directory off sys.path

from protonpass_tools import COMMUNITY_BACKEND_VALUE, build_core  # noqa: E402
from protonpass_tools.browser_fill import fill_login  # noqa: E402
from protonpass_tools.cdp import DEFAULT_ENDPOINT, make_open_page, parse_endpoint  # noqa: E402
from protonpass_tools.core import internal_failure_receipt  # noqa: E402

SERVER_NAME = "proton-pass-mcp"
SERVER_VERSION = "0.1.0"
PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")  # newest first; an unknown client version gets the newest
INSTRUCTIONS = "Proton Pass access scope. Results carry fixed codes and opaque ids, never secret values."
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
    return result, result.get("vault"), result.get("item_id")


# name -> description, input schema, runner(server, arguments) -> (receipt, vault, item_id). Later tools are added here.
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
                       "code yourself.",
        "inputSchema": {"type": "object",
                        "properties": {"origin": {"type": "string", "description": "scheme://host[:port] of the open login page"},
                                       "item_id": {"type": "string", "description": "one candidate item id from an ambiguous result"},
                                       "item_title": {"type": "string", "description": "that candidate's title, copied exactly; "
                                                      "required with item_id"}},
                        "required": ["origin"], "additionalProperties": False},
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True},
        "run": _login,
    },
}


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


def _audit_failure_receipt(tool):
    return {"schema": "v1", "operation": tool, "outcome": "unavailable", "code": "audit_unavailable",
            "next_action": "contact_operator", "observed_at": _now()}


def _reject_constant(_name):
    raise ValueError("non-finite constant")


class Server:
    def __init__(self, core, audit_path, open_page=None):
        self.core = core
        self.open_page = make_open_page() if open_page is None else open_page
        self._audit_path = audit_path

    def _audit(self, tool, vault, item_id, outcome, code):
        try:
            append_audit(self._audit_path, {"tool": tool, "vault": vault, "item_id": item_id, "outcome": outcome, "code": code,
                                            "time": _now()})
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
            receipt, vault, item_id = tool["run"](self, {} if arguments is None else arguments)
        except Exception:  # noqa: BLE001 - never carry exception text
            receipt, vault, item_id = internal_failure_receipt(name), None, None
        if not self._audit(name, vault, item_id, receipt["outcome"], receipt["code"]):
            receipt = _audit_failure_receipt(name)
        return {"content": [{"type": "text", "text": json.dumps(receipt, sort_keys=True)}], "isError": receipt["outcome"] != "ok"}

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


def serve(stdin, stdout, config_path, audit_path, open_page=None):
    """Serve JSON-RPC lines from the binary stream ``stdin`` to ``stdout`` until end of input. ``open_page``: see ``cdp.make_open_page``."""
    server = Server(build_core(config_path, COMMUNITY_BACKEND_VALUE), audit_path, open_page)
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


def main(argv=None, stdin=None, stdout=None):
    parser = argparse.ArgumentParser(prog="server.py", description="Stdio MCP server for Proton Pass.")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="operator configuration file (default: %(default)s)")
    parser.add_argument("--audit-log", default=DEFAULT_AUDIT_LOG, help="audit log file (default: %(default)s)")
    parser.add_argument("--cdp-endpoint", default=DEFAULT_ENDPOINT, type=_endpoint,
                        help="DevTools endpoint of the browser, host:port (default: %(default)s)")
    opts = parser.parse_args(argv)
    config_path = os.path.abspath(os.path.expanduser(opts.config))
    audit_path = os.path.abspath(os.path.expanduser(opts.audit_log))
    try:
        serve(sys.stdin.buffer if stdin is None else stdin, sys.stdout.buffer if stdout is None else stdout, config_path, audit_path,
              make_open_page(opts.cdp_endpoint))
    except BrokenPipeError:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
