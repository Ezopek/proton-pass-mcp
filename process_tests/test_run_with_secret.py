"""`run_with_secret` at process level: the real server, core and adapter over the synthetic community stand-in executable, and the real
process boundary (protonpass_tools/child.py) starting a synthetic command (process_tests/fixtures/fake_child.py).

Synthetic data only; no account, no network, no session. What is shown here is what the offline suite cannot show: that the value reaches a real
child as exactly its bytes on stdin or in one variable, that no started process (the backend's stand-in and the command) has it in its argv, that
the masking holds on real pipes (a value split over two reads of the pipe, over the output limit, in stderr), and that a timeout (or the end of
the command) kills the whole process group, a grandchild included.

Nothing here imports ``tests.*`` (that package installs a process guard).
"""

import hashlib
import json
import os
import stat
import sys
import time
import unittest

import server
from process_tests.test_community import CommunityProcessCase, item, scripted
from protonpass_tools.contracts import Limits

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHILD = os.path.join(ROOT, "process_tests", "fixtures", "fake_child.py")
VALUE = "  pass\x00word\t\n-SYNTHETIC-4f2a"  # whitespace, a NUL and a newline in it: only the exact bytes are right
PLAIN = "plain-SYNTHETIC-9c3d"  # fits an environment variable
NOTE = "\n  body of a note\r\nżółć \U0001F510\n"
LIMITS = Limits()


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class RunProcessCase(CommunityProcessCase):
    def setUp(self):
        super().setUp()
        self.audit_path = os.path.join(self.base, "state", "audit.jsonl")
        self.record = os.path.join(self.base, "child-record.jsonl")
        self.server = server.Server(self.core(), self.audit_path, open_page=lambda origin: None)  # the real run_child
        self.password(VALUE)
        self.replies = []

    def password(self, value, note=None):
        self.state({"vaults": scripted({"vaults": [{"share_id": "S-1", "vault_id": "V-1", "name": "Synthetic", "owner": True,
                                                    "shared": False, "members": 1, "hidden": False}], "count": 1}),
                    "get": scripted(item("login", "L-1", password=value)) if note is None else scripted(item("note", "N-1", note=note))})

    def run_tool(self, *command, **overrides):
        arguments = {"vault": "work", "item_id": "L-1", "field": "login.password", "command": list(command)}
        arguments.update(overrides)
        line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "run_with_secret", "arguments": arguments}}).encode()
        reply = self.server.handle(line)
        self.replies.append(reply)
        return json.loads(reply["result"]["content"][0]["text"]), reply["result"]["isError"]

    def fake(self, source, action, *args):
        return [sys.executable, "-B", "-I", CHILD, self.record, source, action] + [str(a) for a in args]

    def child_records(self, event="start"):
        if not os.path.exists(self.record):
            return []
        with open(self.record, encoding="utf-8") as handle:
            return [r for r in (json.loads(line) for line in handle) if r["event"] == event]

    def tearDown(self):
        try:  # the value is in no result, no audit line and no argv of any started process, the backend's or the command's
            secrets = [VALUE, PLAIN, NOTE]
            texts = [json.dumps(json.loads(reply["result"]["content"][0]["text"])) for reply in self.replies]
            if os.path.exists(self.audit_path):
                with open(self.audit_path, encoding="utf-8") as handle:
                    texts.append(handle.read())
            for argv in [r["argv"] for r in self.records()] + [r["argv"] for r in self.child_records()]:
                texts.append(" ".join(argv))
            for text in texts:
                for secret in secrets:
                    self.assertNotIn(secret.strip(), text)
                    self.assertNotIn(json.dumps(secret)[1:-1], text)
        finally:
            super().tearDown()


class Delivery(RunProcessCase):
    def test_stdin_gets_exactly_the_bytes_of_the_field_then_end_of_input(self):
        receipt, error = self.run_tool(*self.fake("stdin", "echo"))
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["exit_code"], error), ("ok", "none", 0, False))
        started = self.child_records()
        self.assertEqual(len(started), 1)  # the child read to end of input, so stdin was closed after the last byte
        self.assertEqual((started[0]["len"], started[0]["sha256"]), (len(VALUE.encode()), sha(VALUE)))  # no newline added
        self.assertEqual((receipt["stdout"], receipt["stderr"], receipt["masked_count"], receipt["truncated"]), ("[masked]", "", 1, False))

    def test_the_body_of_a_note_is_delivered_the_same_way(self):
        self.password(None, note=NOTE)
        receipt, _ = self.run_tool(*self.fake("stdin", "echo"), item_id="N-1", field="note.body")
        self.assertEqual((receipt["outcome"], receipt["stdout"]), ("ok", "[masked]"))
        self.assertEqual(self.child_records()[0]["sha256"], sha(NOTE))

    def test_with_env_the_named_variable_holds_the_value_and_stdin_is_empty(self):
        self.password(PLAIN)
        receipt, _ = self.run_tool(*self.fake("env:RWS_TOKEN", "echo"), env="RWS_TOKEN")
        self.assertEqual((receipt["outcome"], receipt["stdout"], receipt["masked_count"]), ("ok", "[masked]", 1))
        started = self.child_records()[0]
        self.assertEqual((started["sha256"], started["len"], started["stdin_len"], started["env_names"]), (sha(PLAIN), len(PLAIN), 0, ["RWS_TOKEN"]))

    def test_the_rest_of_the_environment_is_inherited(self):
        self.password(PLAIN)
        os.environ["RWS_INHERITED"] = "1"
        self.addCleanup(os.environ.pop, "RWS_INHERITED", None)
        self.run_tool(*self.fake("env:RWS_TOKEN", "echo"), env="RWS_TOKEN")
        self.assertEqual(self.child_records()[0]["env_names"], ["RWS_INHERITED", "RWS_TOKEN"])

    def test_a_refusal_before_the_read_starts_nothing_and_asks_the_backend_for_nothing(self):
        for overrides in ({"env": "lower"}, {"command": []}):
            receipt, error = self.run_tool(*self.fake("stdin", "echo"), **overrides)
            self.assertEqual((receipt["code"], error), ("invalid_request", True))
        self.assertEqual((self.child_records(), self.records()), ([], []))

    def test_a_missing_read_selector_is_denied_before_the_backend_is_asked_for_anything_with_a_read_only_file(self):
        with open(self.config, encoding="utf-8") as handle:
            doc = json.load(handle)
        doc["vaults"]["work"]["read"] = ["note.body"]
        with open(self.config, "w", encoding="utf-8") as handle:
            json.dump(doc, handle)
        os.chmod(self.config, 0o400)
        receipt, error = self.run_tool(*self.fake("stdin", "echo"))
        self.assertEqual((receipt["code"], error, self.child_records(), self.records()), ("scope_denied", True, [], []))
        self.assertEqual(stat.S_IMODE(os.stat(self.config).st_mode), 0o400)

    def test_the_server_leaves_the_configuration_file_as_it_found_it(self):
        with open(self.config, "rb") as handle:
            before = (handle.read(), os.stat(self.config))
        for overrides in ({}, {"env": "RWS_X"}, {"command": []}, {"vault": "nowhere"}):
            self.run_tool(*self.fake("stdin", "echo"), **overrides)
        with open(self.config, "rb") as handle:
            after = (handle.read(), os.stat(self.config))
        self.assertEqual(before[0], after[0])
        self.assertEqual([getattr(before[1], k) for k in ("st_mtime_ns", "st_ino", "st_mode")],
                         [getattr(after[1], k) for k in ("st_mtime_ns", "st_ino", "st_mode")])

    def test_the_child_has_its_own_session_and_only_the_three_standard_descriptors(self):
        self.run_tool(*self.fake("stdin", "echo"))
        started = self.child_records()[0]
        self.assertEqual((started["pid"], started["pgid"], started["sid"]), (started["pid"], started["pid"], started["pid"]))
        self.assertNotEqual(started["pgid"], os.getpgrp())
        self.assertTrue(set(started["fds"]) <= {0, 1, 2, 3}, started["fds"])  # 3 is the directory listing's own

    def test_a_command_that_never_reads_a_large_stdin_does_not_block_the_server(self):
        self.password("v" * (LIMITS.value_stdout_bytes - 1))
        start = time.monotonic()
        receipt, _ = self.run_tool(*self.fake("none", "ignore"))
        self.assertEqual((receipt["outcome"], receipt["exit_code"]), ("ok", 0))
        self.assertLess(time.monotonic() - start, 10)


class Output(RunProcessCase):
    def test_the_value_split_over_two_writes_of_the_pipe_is_masked_in_stdout_and_stderr(self):
        for cut in (1, 7, len(VALUE.encode()) - 1):
            with self.subTest(cut=cut):
                receipt, _ = self.run_tool(*self.fake("stdin", "split", cut))
                self.assertEqual((receipt["stdout"], receipt["masked_count"]), ("[masked]", 1))
        receipt, _ = self.run_tool(*self.fake("stdin", "echo_err"))
        self.assertEqual((receipt["stdout"], receipt["stderr"], receipt["masked_count"]), ("", "[masked]", 1))

    def test_a_value_across_the_output_limit_is_masked_before_the_cut(self):
        limit = LIMITS.command_output_bytes
        for size in (limit - 4, limit - 8, limit - 20, limit):
            with self.subTest(size=size):
                receipt, _ = self.run_tool(*self.fake("stdin", "pad", size))
                self.assertEqual((receipt["outcome"], receipt["truncated"], receipt["masked_count"]), ("ok", True, 1))
                self.assertEqual(receipt["stdout"], ("." * size + "[masked]" + "T" * size)[:limit])
                self.assertNotIn(VALUE.strip()[:6], receipt["stdout"])

    def test_output_far_over_the_limit_is_drained_and_kept_to_the_limit(self):
        receipt, _ = self.run_tool(*self.fake("stdin", "flood", 4 * 1024 * 1024), timeout_s=60)
        self.assertEqual((receipt["outcome"], receipt["truncated"], receipt["masked_count"], len(receipt["stdout"])),
                         ("ok", True, 1, LIMITS.command_output_bytes))

    def test_the_exit_code_of_the_command_is_reported_as_it_is(self):
        receipt, error = self.run_tool(*self.fake("stdin", "exit", 3))
        self.assertEqual((receipt["outcome"], receipt["exit_code"], error), ("ok", 3, False))

    def test_a_program_that_does_not_exist_and_a_directory_that_does_not_exist_are_not_started(self):
        for arguments in (("/nonexistent/program",), self.fake("stdin", "echo")):
            receipt, error = self.run_tool(*arguments, **({} if arguments[0].startswith("/nonexistent") else {"cwd": "/nonexistent"}))
            self.assertEqual((receipt["outcome"], receipt["code"], receipt["exit_code"], error), ("failed", "spawn_failed", None, True))
        self.assertEqual(self.child_records(), [])

    def test_a_value_that_cannot_be_in_a_variable_is_not_started_with_env(self):
        receipt, _ = self.run_tool(*self.fake("env:RWS_TOKEN", "echo"), env="RWS_TOKEN")  # VALUE has a NUL byte
        self.assertEqual((receipt["code"], self.child_records()), ("invalid_request", []))


class Containment(RunProcessCase):
    def gone(self, pid):
        """The process is not running: no such pid, or a zombie nobody has reaped yet (the sandbox's init reaps late)."""
        for _ in range(100):
            try:
                with open("/proc/%d/stat" % pid, encoding="ascii") as handle:
                    state = handle.read().rsplit(")", 1)[1].split()[0]
            except OSError:
                return True
            if state in ("Z", "X"):
                return True
            time.sleep(0.05)
        return False

    def test_a_timeout_kills_the_whole_group_a_grandchild_included_and_starts_the_command_once(self):
        start = time.monotonic()
        receipt, error = self.run_tool(*self.fake("stdin", "hang"), timeout_s=1.5)
        self.assertLess(time.monotonic() - start, 20)
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["exit_code"], error), ("unknown", "timeout", None, True))
        self.assertEqual(len(self.child_records()), 1)
        grandchild = self.child_records("grandchild")
        self.assertEqual(len(grandchild), 1)
        self.assertTrue(self.gone(self.child_records()[0]["pid"]))
        self.assertTrue(self.gone(grandchild[0]["pid"]), "the grandchild outlived the timeout")
        self.assertEqual(len(self.child_records()), 1)  # nothing was started again
        with open(self.audit_path, encoding="utf-8") as handle:
            self.assertEqual([(json.loads(l)["outcome"], json.loads(l)["code"]) for l in handle], [("unknown", "timeout")])

    def test_a_process_left_behind_by_a_command_that_has_exited_does_not_outlive_the_call(self):
        receipt, _ = self.run_tool(*self.fake("stdin", "background"))
        self.assertEqual((receipt["outcome"], receipt["exit_code"]), ("ok", 0))
        self.assertTrue(self.gone(self.child_records("grandchild")[0]["pid"]), "a background process kept running with the value")


if __name__ == "__main__":
    unittest.main()
