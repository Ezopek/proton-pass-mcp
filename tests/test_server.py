"""The stdio MCP server (server.py): protocol, `status`, configuration re-read, fail-closed codes and the audit log.

The scripted client runs in process over byte streams; synthetic data only. The documented isolated-mode command is exercised
as a real process in process_tests/test_server_process.py.
"""

import ast
import io
import json
import os
import platform
import stat
import sys
import unittest
from unittest import mock

import server
from protonpass_tools.core import load_config
from tests.support import HarnessCase, make_config
from tests.test_static_imports import FORBIDDEN_ROOTS, imports_of

REPO = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND_BOUND = sys.platform == "linux" and platform.machine() == "x86_64"  # the fork contract's platform pin
SESSION = {"directory": "/syn/session", "type": "user", "executable": "/syn/bin/proton-cli"}


def vaults(**flags):
    entry = {"vault_id": "V-1", "share_id": "S-1", "search": True, "titles": False, "read": []}
    entry.update(flags)
    return {"example-vault": entry}


def read_file(path, mode="r"):
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as handle:
        return handle.read()


class ServerCase(HarnessCase):
    def setUp(self):
        super().setUp()
        self.audit_path = os.path.join(self.tmp, "state", "audit.jsonl")

    def exchange(self, *messages, config=None, audit=None):
        """Send each message (a dict, or raw bytes) on its own line; return the reply lines as parsed JSON."""
        stdin = io.BytesIO(b"".join(m if isinstance(m, bytes) else json.dumps(m).encode() + b"\n" for m in messages))
        stdout = io.BytesIO()
        server.serve(stdin, stdout, self.config_path if config is None else config, self.audit_path if audit is None else audit)
        return [json.loads(line) for line in stdout.getvalue().splitlines()]

    def call(self, name="status", arguments=None, **kwargs):
        params = {"name": name}
        if arguments is not None:
            params["arguments"] = arguments
        return self.exchange({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": params}, **kwargs)[0]

    def receipt(self, reply):
        self.assertFalse("error" in reply, reply)
        return json.loads(reply["result"]["content"][0]["text"])

    def audit_lines(self):
        return [json.loads(line) for line in read_file(self.audit_path).splitlines()]


class Protocol(ServerCase):
    def test_initialize_list_and_call_over_the_scripted_client(self):
        self.write_config(make_config(vaults(), SESSION))
        replies = self.exchange(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": "x3", "method": "tools/call", "params": {"name": "status", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 4, "method": "ping"},
        )
        self.assertEqual([r["id"] for r in replies], [1, 2, "x3", 4])  # the notification got no reply
        self.assertTrue(all(r["jsonrpc"] == "2.0" for r in replies))
        init = replies[0]["result"]
        self.assertEqual(init["protocolVersion"], "2025-03-26")
        self.assertEqual(init["serverInfo"]["name"], "proton-pass-mcp")
        self.assertIn("tools", init["capabilities"])
        tools = replies[1]["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], [
            "status", "login", "search", "run_with_secret", "read_login", "read_note", "create_login", "create_note",
            "update_login", "update_note", "trash_item", "trash_list", "trash_restore", "create_alias", "list_aliases", "list_mailboxes",
            "disable_alias", "enable_alias", "create_alias_contact", "list_alias_contacts", "set_alias_mailbox"])
        self.assertEqual(tools[0]["inputSchema"]["type"], "object")
        self.assertFalse(replies[2]["result"]["isError"])
        self.assertEqual(self.receipt(replies[2])["outcome"], "ok")
        self.assertEqual(replies[3]["result"], {})

    def test_unknown_client_version_gets_the_newest_supported_one(self):
        reply = self.exchange({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}})[0]
        self.assertEqual(reply["result"]["protocolVersion"], server.PROTOCOL_VERSIONS[0])

    def test_json_rpc_errors(self):
        replies = self.exchange(
            b"{not json\n",
            b"\xff\xfe\n",
            b"[1, 2]\n",
            {"jsonrpc": "1.0", "id": 1, "method": "ping"},
            {"jsonrpc": "2.0", "id": None, "method": "ping"},
            {"jsonrpc": "2.0", "id": 5, "method": "no/such"},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "nope"}},
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "status", "arguments": "x"}},
            b"\n",  # an empty line is skipped
            {"jsonrpc": "2.0", "id": 9, "method": "ping"},
        )
        self.assertEqual([r["error"]["code"] for r in replies[:-1]], [-32700, -32700, -32600, -32600, -32600, -32601, -32602, -32602])
        self.assertEqual([r["id"] for r in replies[:5]], [None] * 5)
        self.assertEqual([r["id"] for r in replies[5:]], [5, 6, 8, 9])
        self.assertEqual(replies[-1]["result"], {})

    def test_a_notification_is_never_executed(self):
        self.write_config(make_config(vaults(), SESSION))
        replies = self.exchange({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "status"}})
        self.assertEqual(replies, [])
        self.assertFalse(os.path.exists(self.audit_path))

    def test_an_oversized_message_is_refused_and_the_next_one_is_served(self):
        with mock.patch.object(server, "MAX_LINE", 64):
            replies = self.exchange(b"x" * 500 + b"\n", {"jsonrpc": "2.0", "id": 1, "method": "ping"})
        self.assertEqual(replies[0]["error"]["code"], -32600)
        self.assertEqual(replies[1]["result"], {})

    def test_only_json_rpc_reaches_stdout_and_it_is_ascii(self):
        self.write_config(make_config(vaults(), SESSION))
        stdin = io.BytesIO(json.dumps({"jsonrpc": "2.0", "id": "\u017c\u00f3\u0142w", "method": "ping"}).encode() + b"\n")
        stdout = io.BytesIO()
        server.serve(stdin, stdout, self.config_path, self.audit_path)
        raw = stdout.getvalue()
        raw.decode("ascii")
        self.assertEqual(len(raw.splitlines()), 1)


class Status(ServerCase):
    def test_status_reports_the_scope_and_no_value(self):
        cfg = make_config({"example-vault": {"vault_id": "V-1", "share_id": "S-1", "search": True, "titles": True,
                                             "read": ["login.password"], "fill": True}}, SESSION)
        self.write_config(cfg)
        receipt = self.receipt(self.call())
        self.assertEqual((receipt["outcome"], receipt["code"]), ("ok", "none"))
        scope = receipt["scope"]["example-vault"]
        self.assertTrue(scope["titles"])
        self.assertEqual(set(scope["operations"]), {"discover", "read.login", "fill", "alias.list", "alias.mailboxes", "alias.contact_list"})
        self.assertEqual(scope["operations"]["fill"]["enabled"], BACKEND_BOUND)
        self.assertEqual(scope["read"], {"login.password": {"enabled": BACKEND_BOUND}})
        self.assertNotIn("V-1", json.dumps(receipt))  # ids from the file are not part of the scope
        self.assertNotIn("S-1", json.dumps(receipt))

    def test_fill_and_fill_otp_are_off_unless_the_file_turns_them_on(self):
        self.write_config(make_config(vaults(), SESSION))
        ops = self.receipt(self.call())["scope"]["example-vault"]["operations"]
        self.assertNotIn("fill", ops)
        self.assertNotIn("fill.otp", ops)
        self.write_config(make_config(vaults(fill=True), SESSION))
        ops = self.receipt(self.call())["scope"]["example-vault"]["operations"]
        self.assertIn("fill", ops)
        self.assertNotIn("fill.otp", ops)  # fill_otp is its own switch
        self.write_config(make_config(vaults(fill=True, fill_otp=True), SESSION))
        self.assertIn("fill.otp", self.receipt(self.call())["scope"]["example-vault"]["operations"])

    def test_status_takes_no_arguments(self):
        self.write_config(make_config(vaults(), SESSION))
        reply = self.call(arguments={"vault": "example-vault"})
        receipt = self.receipt(reply)
        self.assertTrue(reply["result"]["isError"])
        self.assertEqual((receipt["outcome"], receipt["code"]), ("denied", "invalid_request"))

    def test_a_change_to_the_file_takes_effect_on_the_next_call(self):
        self.write_config(make_config(vaults(), SESSION))
        stdin_lines = [{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "status"}}]
        before = self.exchange(*stdin_lines)[0]
        self.write_config(make_config({"other-vault": dict(vaults()["example-vault"], vault_id="V-2", share_id="S-2")}, SESSION))
        after = self.exchange(*stdin_lines)[0]
        self.assertEqual(set(self.receipt(before)["scope"]), {"example-vault"})
        self.assertEqual(set(self.receipt(after)["scope"]), {"other-vault"})

    def test_the_file_changes_between_two_calls_of_one_running_server(self):
        self.write_config(make_config(vaults(), SESSION))
        server_obj = server.Server(server.build_core(self.config_path, server.COMMUNITY_BACKEND_VALUE), self.audit_path)
        request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "status"}}).encode()
        first = json.loads(server_obj.handle(request)["result"]["content"][0]["text"])
        self.write_config(make_config(vaults(fill=True), SESSION))
        second = json.loads(server_obj.handle(request)["result"]["content"][0]["text"])
        self.assertNotIn("fill", first["scope"]["example-vault"]["operations"])
        self.assertIn("fill", second["scope"]["example-vault"]["operations"])

    def test_the_example_configuration_is_valid_and_synthetic(self):
        path = os.path.join(REPO, "examples", "config.example.json")
        snapshot = load_config(path)
        self.assertEqual(list(snapshot.vaults), ["example-vault"])
        self.assertFalse(snapshot.vaults["example-vault"].fill)  # the example turns neither fill switch on
        self.assertFalse(snapshot.vaults["example-vault"].fill_otp)
        receipt = self.receipt(self.call(config=path))
        self.assertEqual(receipt["outcome"], "ok")
        self.assertNotIn("fill", receipt["scope"]["example-vault"]["operations"])


class FailClosed(ServerCase):
    def assertFixedCode(self, reply):
        receipt = self.receipt(reply)
        self.assertTrue(reply["result"]["isError"])
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]),
                         ("unavailable", "capability_disabled", "inspect_capability"))
        self.assertNotIn("scope", receipt)

    def test_a_missing_file_fails_closed(self):
        self.assertFixedCode(self.call())

    def test_invalid_files_fail_closed_with_the_same_code(self):
        for raw in ("not json", "{}", '{"schema": "protonpass-tools.config/v1"}', json.dumps(make_config({}, SESSION)),
                    json.dumps(dict(make_config(vaults(), SESSION), extra=1)),
                    json.dumps(make_config(vaults(fill="yes"), SESSION))):
            with self.subTest(raw=raw[:40]):
                self.write_config(raw=raw)
                self.assertFixedCode(self.call())

    def test_a_relative_config_path_fails_closed(self):
        self.write_config(make_config(vaults(), SESSION))
        self.assertFixedCode(self.call(config="config.json"))

    def test_the_server_recovers_when_the_file_becomes_valid(self):
        self.assertFixedCode(self.call())
        self.write_config(make_config(vaults(), SESSION))
        self.assertEqual(self.receipt(self.call())["outcome"], "ok")


class ConfigIsReadOnly(ServerCase):
    def test_calls_leave_the_configuration_untouched(self):
        self.write_config(make_config(vaults(fill=True), SESSION))
        before = (read_file(self.config_path, "rb"), os.stat(self.config_path), sorted(os.listdir(self.tmp)))
        self.call()
        self.call(arguments={"x": 1})
        self.call("nope")
        after = (read_file(self.config_path, "rb"), os.stat(self.config_path), sorted(os.listdir(self.tmp)))
        self.assertEqual(before[0], after[0])
        self.assertEqual((before[1].st_mtime_ns, before[1].st_ino, before[1].st_mode), (after[1].st_mtime_ns, after[1].st_ino, after[1].st_mode))
        self.assertEqual(before[2] + ["state"], after[2])  # only the audit directory appeared

    def test_a_read_only_configuration_works(self):
        self.write_config(make_config(vaults(), SESSION))
        os.chmod(self.config_path, 0o400)
        self.assertEqual(self.receipt(self.call())["outcome"], "ok")

    def test_the_server_has_no_builtin_open_and_one_write_open(self):
        tree = ast.parse(read_file(os.path.join(REPO, "server.py")))
        self.assertNotIn("open", {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)})
        opens = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "open"]
        self.assertEqual(len(opens), 1)  # os.open in append_audit, the audit log's only writer


class AuditLog(ServerCase):
    def test_one_line_per_tool_call_and_none_for_other_methods(self):
        self.write_config(make_config(vaults(), SESSION))
        self.exchange(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "status"}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "status", "arguments": {"a": 1}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "secret-tool-name"}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "status", "arguments": []}},
        )
        lines = self.audit_lines()
        self.assertEqual(len(lines), 4)
        self.assertEqual([(l["tool"], l["outcome"], l["code"]) for l in lines], [
            ("status", "ok", "none"), ("status", "denied", "invalid_request"),
            ("unknown", "denied", "unknown_operation"), ("status", "denied", "invalid_request")])
        for line in lines:
            self.assertEqual(set(line), {"tool", "vault", "item_id", "outcome", "code", "time"})
            self.assertIsNone(line["vault"])
            self.assertIsNone(line["item_id"])
            self.assertRegex(line["time"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertNotIn("secret-tool-name", read_file(self.audit_path))  # client-chosen text is not logged

    def test_fail_closed_calls_are_logged_too(self):
        self.call()  # no configuration file
        self.assertEqual([(l["tool"], l["outcome"], l["code"]) for l in self.audit_lines()],
                         [("status", "unavailable", "capability_disabled")])

    def test_the_log_is_private_and_appended_to(self):
        self.write_config(make_config(vaults(), SESSION))
        self.call()
        self.call()
        self.assertEqual(stat.S_IMODE(os.stat(self.audit_path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(self.audit_path)).st_mode), 0o700)
        self.assertEqual(len(self.audit_lines()), 2)

    def test_no_value_reaches_the_log(self):
        cfg = make_config({"example-vault": {"vault_id": "VAULT-ID-SENTINEL", "share_id": "SHARE-ID-SENTINEL", "search": True,
                                             "titles": True, "read": ["login.password"]}}, SESSION)
        self.write_config(cfg)
        self.call()
        text = read_file(self.audit_path)
        for sentinel in ("VAULT-ID-SENTINEL", "SHARE-ID-SENTINEL", "/syn/", "login.password"):
            self.assertNotIn(sentinel, text)

    def test_a_call_whose_line_cannot_be_written_fails_closed(self):
        self.write_config(make_config(vaults(), SESSION))
        blocker = os.path.join(self.tmp, "blocker")
        with open(blocker, "w"):
            pass
        reply = self.call(audit=os.path.join(blocker, "audit.jsonl"))  # the parent is a file
        receipt = self.receipt(reply)
        self.assertTrue(reply["result"]["isError"])
        self.assertEqual((receipt["outcome"], receipt["code"]), ("unavailable", "audit_unavailable"))
        self.assertNotIn("scope", receipt)

    def test_the_log_is_not_followed_through_a_symlink(self):
        self.write_config(make_config(vaults(), SESSION))
        os.makedirs(os.path.dirname(self.audit_path))
        target = os.path.join(self.tmp, "elsewhere")
        with open(target, "w"):
            pass
        os.symlink(target, self.audit_path)
        self.assertEqual(self.receipt(self.call())["code"], "audit_unavailable")
        self.assertEqual(os.path.getsize(target), 0)


class DefaultPaths(ServerCase):
    def test_default_configuration_and_log_paths(self):
        config_dir = os.path.join(self.tmp, ".config", "proton-pass-mcp")
        os.makedirs(config_dir)
        with open(os.path.join(config_dir, "config.json"), "w", encoding="utf-8") as handle:
            json.dump(make_config(vaults(), SESSION), handle)
        stdin = io.BytesIO(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "status"}}).encode() + b"\n")
        stdout = io.BytesIO()
        with mock.patch.dict(os.environ, {"HOME": self.tmp}):
            self.assertEqual(server.main([], stdin, stdout), 0)
        self.assertEqual(json.loads(json.loads(stdout.getvalue())["result"]["content"][0]["text"])["outcome"], "ok")
        log = os.path.join(self.tmp, ".local", "state", "proton-pass-mcp", "audit.jsonl")
        self.assertEqual(stat.S_IMODE(os.stat(log).st_mode), 0o600)

    def test_options_override_the_defaults(self):
        self.write_config(make_config(vaults(), SESSION))
        stdin = io.BytesIO(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "status"}}).encode() + b"\n")
        server.main(["--config", self.config_path, "--audit-log", self.audit_path], stdin, io.BytesIO())
        self.assertEqual(len(self.audit_lines()), 1)


class Imports(unittest.TestCase):
    def test_server_imports_only_the_standard_library_and_the_package(self):
        _, imports = imports_of(os.path.join(REPO, "server.py"))
        for module, level in imports:
            root = module.split(".")[0]
            self.assertEqual(level, 0)
            self.assertTrue(root in sys.stdlib_module_names or root == "protonpass_tools", module)
            self.assertNotIn(root, FORBIDDEN_ROOTS, module)


if __name__ == "__main__":
    unittest.main()
