"""The real sessions of A7: one server process per session over pipes (a client session starts exactly that). Operator-run only.

The server is the Python ``server.py`` unless a command is given (``--server-command``, e.g. the Go binary): the command is the start of the
argv, and the session adds ``--config``, ``--audit-log`` and ``--cdp-endpoint`` exactly as for ``server.py``."""

import json
import os
import subprocess
import threading
import urllib.request

from . import HOST

PYTHON = "/usr/bin/python3"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "server.py")
REPLY_TIMEOUT_S = 90


def python_command(python=PYTHON, server=SERVER):
    """The argv start that runs the Python server."""
    return [python, "-B", "-I", server]


class ServerSession:
    """``<command> --config C --audit-log A --cdp-endpoint E`` as a child process (the command defaults to the Python server).
    Environment: nothing but PATH and a private HOME."""

    def __init__(self, config, audit_log, cdp_endpoint, home, python=PYTHON, server=SERVER, command=None):
        argv = list(command or python_command(python, server)) + ["--config", config, "--audit-log", audit_log, "--cdp-endpoint", cdp_endpoint]
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=home,
                                     env={"PATH": "/usr/bin", "HOME": home})
        self.next_id = 0

    def _send(self, message):
        self.proc.stdin.write(json.dumps(message).encode() + b"\n")
        self.proc.stdin.flush()

    def _reply(self):
        timer = threading.Timer(REPLY_TIMEOUT_S, self.proc.kill)
        timer.start()
        try:
            line = self.proc.stdout.readline()
        finally:
            timer.cancel()
        if not line:
            raise ConnectionError("the server ended without an answer")
        return json.loads(line)

    def _request(self, method, params):
        self.next_id += 1
        self._send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        return self._reply()

    def initialize(self):
        self._request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def call(self, tool, arguments):
        reply = self._request("tools/call", {"name": tool, "arguments": arguments})
        return json.loads(reply["result"]["content"][0]["text"])

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            self.proc.kill()


def site_get(path, port):
    with urllib.request.urlopen("http://%s:%d%s" % (HOST, port, path), timeout=10) as answer:  # noqa: S310 - fixed loopback URL
        return json.loads(answer.read().decode())


def site_reset(port):
    request = urllib.request.Request("http://%s:%d/__reset" % (HOST, port), data=b"", method="POST")
    with urllib.request.urlopen(request, timeout=10):  # noqa: S310
        pass


def run_probe(argv, cwd, log_dir, mcp, timeout=None):
    """A5: run the client once in ``cwd``; its stream, errors, exit status and the MCP configuration go to the new directory ``log_dir``.
    Returns the exit status (124 when the time was up). The client's environment is this process's own: it needs its own sign-in."""
    os.makedirs(log_dir, mode=0o700)
    with open(os.path.join(log_dir, "mcp.json"), "w", encoding="utf-8") as handle:
        json.dump(mcp, handle)
    with open(os.path.join(log_dir, "stream.jsonl"), "wb") as out, open(os.path.join(log_dir, "stderr.txt"), "wb") as err:
        try:
            status = subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=out, stderr=err, timeout=timeout, check=False).returncode
        except subprocess.TimeoutExpired:
            status = 124
    with open(os.path.join(log_dir, "exit.txt"), "w", encoding="utf-8") as handle:
        handle.write("exit=%d\n" % status)
    return status
