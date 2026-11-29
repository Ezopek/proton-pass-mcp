"""The documented install command as a real process: the system Python in isolated mode runs server.py over pipes.

Synthetic data only; no backend binary is started (``status`` reports the scope and never spawns it).
"""

import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER = os.path.join(ROOT, "server.py")
EXAMPLE = os.path.join(ROOT, "examples", "config.example.json")
PYTHON = "/usr/bin/python3"

SCRIPT = b"".join(json.dumps(m).encode() + b"\n" for m in (
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "status", "arguments": {}}},
))


class ServerProcess(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="server-process-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.audit = os.path.join(self.tmp, "state", "audit.jsonl")

    def run_server(self, *options):
        proc = subprocess.run([PYTHON, "-B", "-I", SERVER, *options], input=SCRIPT, capture_output=True, timeout=60, cwd=self.tmp,
                              env={"PATH": "/usr/bin", "HOME": self.tmp}, check=False)
        self.assertEqual((proc.returncode, proc.stderr), (0, b""))
        return [json.loads(line) for line in proc.stdout.splitlines()]  # stdout holds nothing but JSON-RPC lines

    def test_the_install_command_serves_the_session_from_another_directory(self):
        replies = self.run_server("--config", EXAMPLE, "--audit-log", self.audit)
        self.assertEqual([r["id"] for r in replies], [1, 2, 3])
        self.assertEqual(replies[0]["result"]["serverInfo"]["name"], "proton-pass-mcp")
        self.assertEqual([t["name"] for t in replies[1]["result"]["tools"]], [
            "status", "login", "search", "run_with_secret", "read_login", "read_note", "create_login", "create_note",
            "update_login", "update_note", "trash_item", "trash_list", "trash_restore", "create_alias", "list_aliases", "list_mailboxes",
            "disable_alias", "enable_alias", "create_alias_contact", "list_alias_contacts", "set_alias_mailbox"])
        receipt = json.loads(replies[2]["result"]["content"][0]["text"])
        self.assertEqual((receipt["outcome"], list(receipt["scope"])), ("ok", ["example-vault"]))
        with open(self.audit, encoding="utf-8") as handle:
            lines = [json.loads(line) for line in handle]
        self.assertEqual([(l["tool"], l["code"]) for l in lines], [("status", "none")])
        self.assertEqual(stat.S_IMODE(os.stat(self.audit).st_mode), 0o600)

    def test_default_paths_come_from_the_home_directory(self):
        replies = self.run_server()  # no configuration file under HOME: the fixed fail-closed code
        receipt = json.loads(replies[2]["result"]["content"][0]["text"])
        self.assertEqual((receipt["outcome"], receipt["code"]), ("unavailable", "capability_disabled"))
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, ".local", "state", "proton-pass-mcp", "audit.jsonl")))


if __name__ == "__main__":
    unittest.main()
