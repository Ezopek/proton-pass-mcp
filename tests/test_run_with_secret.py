"""The tool `run_with_secret` through the real server, core and adapter over the fake community CLI, with a fake child.

Synthetic data only; HARNESS: no account, no network, no process (the guards forbid it). The command is a scripted fake that is handed what a
real child would be handed (argv, stdin bytes or one variable, directory, time limit) and that feeds the output sinks; the real process boundary
(`protonpass_tools/child.py`) is shown in process_tests/test_run_with_secret.py. What is decided here is what is asked, what is delivered, what
is masked and cut, and under which code the call ends.
"""

import json
import math
import os
import unittest

import server
from protonpass_tools.contracts import Limits
from protonpass_tools.secret_run import Capture, parse_request, run_with_secret
from tests.support import triple
from tests.test_server_tools import NOTE, PW, ToolsCase, read_bytes

LIMITS = Limits()
GOOD = {"vault": "work", "item_id": "L-1", "field": "login.password", "command": ["tool", "--flag"]}


class FakeChild:
    """The process boundary: records every start; replays ``out``/``err`` chunks into the sinks; ``echo`` prints the stdin it was given."""

    def __init__(self, out=(), err=(), termination="exited", exit_code=0, echo=False):
        self.out, self.err, self.termination, self.exit_code, self.echo = out, err, termination, exit_code, echo
        self.starts = []

    def __call__(self, argv, *, stdin, env, cwd, timeout_s, sinks):
        self.starts.append({"argv": argv, "stdin": stdin, "env": env, "cwd": cwd, "timeout_s": timeout_s})
        for chunk in self.out + ((stdin,) if self.echo and stdin else ()):
            sinks[0].feed(chunk)
        for chunk in self.err:
            sinks[1].feed(chunk)
        return self.termination, self.exit_code


class RunCase(ToolsCase):
    def setUp(self):
        super().setUp()
        self.child = FakeChild()
        self.server.spawn = self.child

    def run_tool(self, **overrides):
        arguments = dict(GOOD)
        arguments.update(overrides)
        return self.tool("run_with_secret", arguments)

    def audit_without_time(self):
        return [{k: v for k, v in line.items() if k != "time"} for line in self.audit()]

    def tearDown(self):
        try:
            for start in self.child.starts:  # the value is in no argv of any started process, the backend's included (ToolsCase)
                for part in start["argv"]:
                    self.assertNotIn(PW, part)
                    self.assertNotIn(NOTE, part)
        finally:
            super().tearDown()


class Listing(RunCase):
    def test_the_tool_is_listed_between_search_and_the_reads_with_a_closed_schema(self):
        tool = {t["name"]: t for t in self.server._tools_list()["tools"]}["run_with_secret"]
        schema = tool["inputSchema"]
        self.assertEqual(set(schema["properties"]), {"vault", "item_id", "field", "command", "env", "cwd", "timeout_s"})
        self.assertEqual(schema["required"], ["vault", "item_id", "field", "command"])
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(schema["properties"]["field"]["enum"], ["login.email", "login.password", "login.totp", "login.username", "note.body"])
        self.assertEqual(schema["properties"]["command"]["minItems"], 1)
        self.assertEqual(schema["properties"]["env"]["pattern"], "[A-Z_][A-Z0-9_]*")
        self.assertEqual(schema["properties"]["timeout_s"]["maximum"], LIMITS.command_max_timeout_s)

    def test_the_description_says_what_masking_does_not_do_and_where_the_value_goes(self):
        text = {t["name"]: t["description"] for t in self.server._tools_list()["tools"]}["run_with_secret"]
        for phrase in ("Masking hides only the exact value", "must never print, transform or store a secret", "stdin by default",
                       "/dev/stdin", "no newline", "[masked]", "timeout", "not run again", "no shell"):
            self.assertIn(phrase, text)
        self.assertIn("%d s" % LIMITS.command_timeout_s, text)
        self.assertIn("%d s" % LIMITS.command_max_timeout_s, text)
        self.assertIn(str(LIMITS.command_output_bytes), text)

    def test_the_server_starts_commands_through_the_real_process_boundary_by_default(self):
        from protonpass_tools.child import run_child
        self.assertIs(server.Server(self.core, self.audit_path).spawn, run_child)

    def test_the_tools_of_before_are_unchanged(self):
        tools = {t["name"]: t for t in self.server._tools_list()["tools"]}
        self.assertEqual(tools["read_note"]["inputSchema"]["required"], ["vault", "item_id", "item_title"])  # the title rule of the two reads
        self.assertEqual(tools["read_login"]["inputSchema"]["required"], ["vault", "item_id", "item_title", "field"])
        self.assertEqual(self.tool("status", {})[0]["outcome"], "ok")
        self.configure(work={"read": ["login.password", "note.body"], "titles": True})
        receipt, error = self.tool("read_login", {"vault": "work", "item_id": "L-1", "item_title": "Synthetic login", "field": "login.password"})
        self.assertEqual((receipt["value"], error), (PW, False))
        self.assertEqual(self.audit()[-1].keys(), {"tool", "vault", "item_id", "outcome", "code", "time", "field"})  # no argv0 on another tool


class Refusals(RunCase):
    """Everything wrong with the arguments is refused as invalid_request before any secret is read: the backend is not asked, nothing starts."""

    def refused(self, **overrides):
        del self.cli.calls[:], self.child.starts[:]
        receipt, error = self.run_tool(**overrides)
        self.assertEqual((triple(receipt), error), (("denied", "invalid_request", "correct_request"), True), overrides)
        self.assertEqual((self.cli.calls, self.child.starts), ([], []), overrides)

    def test_an_empty_command_and_a_command_that_is_not_a_list_of_text_are_refused(self):
        for command in ([], [""], [""] + ["x"], "ls", ["ls", 1], ["ls", None], [["ls"]], None, {"a": "b"}, ["ls\x00"], ["ls", "a\x00b"]):
            with self.subTest(command=command):
                self.refused(command=command)

    def test_the_variable_name_must_be_capitals_digits_and_underscore_and_not_start_with_a_digit(self):
        for env in ("", "path", "Path", "1A", "A-B", "A B", "A.B", "a", "ÄB", 5, None, ["A"], "A\n", "A\x00", "$A", "A=1"):
            with self.subTest(env=env):
                self.refused(env=env)

    def test_a_good_variable_name_is_accepted_whatever_its_shape(self):
        for env in ("A", "_", "A1", "_9Z", "SOME_SECRET_9", "Z" * 200):
            with self.subTest(env=env):
                receipt, error = self.run_tool(env=env)
                self.assertEqual((receipt["outcome"], error), ("ok", False))
                self.assertEqual(self.child.starts[-1]["env"], {env: PW})

    def test_the_directory_is_a_non_empty_path_without_nul_absolute_or_not(self):
        for cwd in ("", 5, ["/"], "\x00/x", "a\x00", None):
            with self.subTest(cwd=cwd):
                self.refused(cwd=cwd)
        for cwd in ("/", ".", "relative/dir", "~"):
            with self.subTest(cwd=cwd):
                self.assertEqual(self.run_tool(cwd=cwd)[0]["outcome"], "ok")
                self.assertEqual(self.child.starts[-1]["cwd"], cwd)
        self.run_tool()
        self.assertIsNone(self.child.starts[-1]["cwd"])  # none given: the server's own directory

    def test_the_time_limit_is_a_number_above_zero_up_to_the_maximum(self):
        for timeout_s in (0, -1, -0.001, "5", None, True, False, [5], LIMITS.command_max_timeout_s + 0.001, 10 ** 9, 10 ** 400):
            with self.subTest(timeout_s=timeout_s):
                self.refused(timeout_s=timeout_s)
        for timeout_s in (0.001, 1, 2.5, LIMITS.command_max_timeout_s):
            with self.subTest(timeout_s=timeout_s):
                self.assertEqual(self.run_tool(timeout_s=timeout_s)[0]["outcome"], "ok")
                self.assertEqual(self.child.starts[-1]["timeout_s"], float(timeout_s))

    def test_the_default_time_limit_is_the_one_of_the_limits(self):
        self.run_tool()
        self.assertEqual(self.child.starts[-1]["timeout_s"], LIMITS.command_timeout_s)

    def test_not_a_finite_number_is_not_a_time_limit(self):
        for value in (math.nan, math.inf, -math.inf):
            self.assertIsNone(parse_request(dict(GOOD, timeout_s=value)))

    def test_an_argument_that_is_missing_unknown_or_of_the_wrong_kind_is_refused(self):
        for name in ("vault", "item_id", "field", "command"):
            arguments = dict(GOOD)
            del arguments[name]
            with self.subTest(missing=name):
                self.assertEqual(self.tool("run_with_secret", arguments)[0]["code"], "invalid_request")
        for overrides in ({"extra": 1}, {"field": "login.otp"}, {"field": "note"}, {"field": 5}, {"vault": 5}, {"vault": ["work"]},
                          {"item_id": 5}, {"item_id": ""}, {"item_id": "L\n1"}, {"vault": "w\x00"}, {"item_id": "L\x00"}):
            with self.subTest(overrides=overrides):
                receipt, error = self.run_tool(**overrides)
                self.assertEqual((receipt["code"], error, self.child.starts), ("invalid_request", True, []))
        self.assertEqual(self.cli.calls, [])
        self.assertEqual(self.tool("run_with_secret", {})[0]["code"], "invalid_request")

    def test_a_request_just_within_the_size_limit_is_accepted_and_one_byte_more_is_not(self):
        base = dict(GOOD, command=["x"])
        room = LIMITS.request_bytes - len(json.dumps(base, ensure_ascii=False, separators=(",", ":")).encode())
        self.assertEqual(self.run_tool(command=["x" * (room + 1)])[0]["outcome"], "ok")
        self.refused(command=["x" * (room + 2)])

    def test_text_that_cannot_be_written_as_utf8_is_refused(self):
        for command in (["x\ud800"], ["x", "\udfff"]):  # a lone surrogate arrives from a JSON escape
            self.assertIsNone(parse_request(dict(GOOD, command=command)))
        self.assertEqual(self.tool("run_with_secret", dict(GOOD, command=["x\ud800"]))[0]["code"], "invalid_request")
        self.assertEqual(self.child.starts, [])

    def test_the_decision_function_takes_only_a_dict(self):
        for arguments in (None, [], "x", 5, [("vault", "work")]):
            self.assertIsNone(parse_request(arguments))
        request = parse_request(dict(GOOD, env="TOKEN", cwd="/tmp", timeout_s=3))
        self.assertEqual(request, {"vault": "work", "item_id": "L-1", "field": "login.password", "command": ("tool", "--flag"),
                                   "env": "TOKEN", "cwd": "/tmp", "timeout_s": 3.0})

    def test_a_vault_without_the_read_selector_is_denied_before_the_backend_is_asked_for_anything(self):
        self.configure(work={"read": ["login.username"]})
        receipt, error = self.run_tool()
        self.assertEqual((triple(receipt), error), (("denied", "scope_denied", "contact_operator"), True))
        self.configure(work={"read": ["login.password"]})
        receipt, error = self.run_tool(item_id="N-1", field="note.body")
        self.assertEqual((triple(receipt), error), (("denied", "scope_denied", "contact_operator"), True))
        self.assertEqual((self.cli.calls, self.child.starts), ([], []))

    def test_an_unknown_vault_and_a_vault_with_no_reads_are_denied_too(self):
        for vault in ("nowhere", "home"):
            with self.subTest(vault=vault):
                receipt, error = self.run_tool(vault=vault)
                self.assertEqual((receipt["code"], error, self.cli.calls, self.child.starts), ("scope_denied", True, [], []))

    def test_a_refusal_has_only_the_fixed_words_and_names_this_tool(self):
        self.configure(work={"read": []})
        receipt, _ = self.run_tool()
        self.assertEqual(set(receipt), {"schema", "operation", "outcome", "code", "next_action", "observed_at"})
        self.assertEqual((receipt["operation"], receipt["schema"]), ("run_with_secret", "v1"))

    def test_an_item_that_cannot_be_resolved_is_not_found_and_starts_nothing(self):
        for overrides in ({"field": "note.body"}, {"item_id": "N-1"}):
            with self.subTest(overrides=overrides):
                receipt, error = self.run_tool(**overrides)
                self.assertEqual((triple(receipt), error), (("not_found", "none", "correct_request"), True))
                self.assertEqual((set(receipt), self.child.starts), ({"schema", "operation", "outcome", "code", "next_action",
                                                                      "observed_at"}, []))


    def test_an_item_that_is_not_there_is_not_run_against(self):
        receipt, error = self.run_tool(item_id="NO-SUCH")
        self.assertEqual((receipt["outcome"] == "ok", error, self.child.starts), (False, True, []))
        self.assertNotIn("stdout", receipt)


class Delivery(RunCase):
    def test_the_value_goes_to_stdin_as_its_exact_bytes_by_default_and_nowhere_else(self):
        receipt, error = self.run_tool()
        self.assertEqual((receipt["outcome"], receipt["code"], error), ("ok", "none", False))
        self.assertEqual(len(self.child.starts), 1)
        start = self.child.starts[0]
        self.assertEqual((start["stdin"], start["env"], start["argv"]), (PW.encode(), None, ("tool", "--flag")))

    def test_the_bytes_are_those_of_the_field_whatever_they_are(self):
        tricky = "  lead\x00and trail\t\nż\U0001F510 "
        self.cli.items[("S-1", "L-1")]["password"] = tricky
        self.run_tool()
        self.assertEqual(self.child.starts[-1]["stdin"], tricky.encode("utf-8"))

    def test_every_field_of_a_login_and_the_body_of_a_note_can_be_delivered(self):
        self.configure(work={"read": ["login.password", "login.username", "login.email", "note.body"]})
        for field, item_id, expected in (("login.username", "L-1", "user@example.invalid"), ("login.email", "L-1", "mail@example.invalid"),
                                         ("note.body", "N-1", NOTE)):
            with self.subTest(field=field):
                receipt, _ = self.run_tool(field=field, item_id=item_id)
                self.assertEqual(receipt["outcome"], "ok")
                self.assertEqual(self.child.starts[-1]["stdin"], expected.encode())

    def test_with_env_the_value_is_in_that_one_variable_and_stdin_is_not_used(self):
        receipt, _ = self.run_tool(env="API_TOKEN", cwd="/work", timeout_s=7)
        self.assertEqual(receipt["outcome"], "ok")
        self.assertEqual(self.child.starts, [{"argv": ("tool", "--flag"), "stdin": None, "env": {"API_TOKEN": PW}, "cwd": "/work",
                                              "timeout_s": 7.0}])

    def test_a_value_with_a_nul_byte_cannot_be_put_in_a_variable_and_is_not_started(self):
        self.cli.items[("S-1", "L-1")]["password"] = "ab\x00cd"
        receipt, error = self.run_tool(env="API_TOKEN")
        self.assertEqual((triple(receipt), error), (("denied", "invalid_request", "correct_request"), True))
        self.assertEqual(self.child.starts, [])
        self.assertEqual(self.run_tool()[0]["outcome"], "ok")  # on stdin it is just bytes
        self.assertEqual(self.child.starts[-1]["stdin"], b"ab\x00cd")

    def test_the_command_is_handed_over_as_the_argv_it_was(self):
        self.run_tool(command=["a b", "", "--x=$HOME", "*"])
        self.assertEqual(self.child.starts[-1]["argv"], ("a b", "", "--x=$HOME", "*"))

    def test_an_empty_value_is_delivered_as_no_bytes_and_nothing_is_masked(self):
        self.cli.items[("S-1", "L-1")]["password"] = ""
        self.child.out = (b"some output",)
        receipt, _ = self.run_tool()
        self.assertEqual((receipt["outcome"], self.child.starts[-1]["stdin"], receipt["stdout"], receipt["masked_count"]),
                         ("ok", b"", "some output", 0))


class Results(RunCase):
    def test_a_command_that_ran_is_ok_with_its_exit_code_whatever_it_is(self):
        for code in (0, 1, 3, 127, -9):
            with self.subTest(code=code):
                self.child.exit_code = code
                receipt, error = self.run_tool()
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"], receipt["exit_code"], error),
                                 ("ok", "none", "none", code, False))

    def test_the_result_has_exactly_these_fields_and_never_the_value(self):
        self.child.out, self.child.err = (b"out",), (b"err",)
        receipt, _ = self.run_tool()
        self.assertEqual(set(receipt), {"schema", "operation", "outcome", "code", "next_action", "observed_at", "exit_code", "stdout",
                                        "stderr", "masked_count", "truncated"})
        self.assertEqual((receipt["operation"], receipt["stdout"], receipt["stderr"], receipt["masked_count"], receipt["truncated"]),
                         ("run_with_secret", "out", "err", 0, False))
        self.assertNotIn("value", receipt)

    def test_the_value_on_stdout_and_on_stderr_is_masked_and_counted(self):
        pw = PW.encode()
        self.child.out = (b"before " + pw + b" and " + pw + b" after",)
        self.child.err = (pw,)
        receipt, _ = self.run_tool()
        self.assertEqual((receipt["stdout"], receipt["stderr"], receipt["masked_count"]),
                         ("before [masked] and [masked] after", "[masked]", 3))
        self.assertNotIn(PW, json.dumps(receipt))

    def test_a_value_split_over_two_reads_is_masked(self):
        pw = PW.encode()
        for cut in range(1, len(pw)):
            with self.subTest(cut=cut):
                self.child.out, self.child.err = (b"x" + pw[:cut], pw[cut:] + b"y"), (pw[:cut], pw[cut:] + b"mid")
                receipt, _ = self.run_tool()
                self.assertEqual((receipt["stdout"], receipt["stderr"], receipt["masked_count"]), ("x[masked]y", "[masked]mid", 2))

    def test_a_value_split_across_many_single_byte_reads_is_masked(self):
        pw = PW.encode()
        self.child.out = tuple(bytes([b]) for b in b"<" + pw + b">")
        receipt, _ = self.run_tool()
        self.assertEqual((receipt["stdout"], receipt["masked_count"]), ("<[masked]>", 1))

    def test_a_value_that_straddles_the_output_limit_is_masked_before_the_cut(self):
        pw = PW.encode()
        limit = LIMITS.command_output_bytes
        for start in (limit - len(pw) - 1, limit - len(pw) // 2, limit - 1, limit, limit - 8):
            with self.subTest(start=start):
                self.child.out = (b"." * start + pw + b"T" * limit,)
                self.child.err = ()
                receipt, _ = self.run_tool()
                self.assertTrue(receipt["truncated"])
                self.assertNotIn(PW[:8], receipt["stdout"])
                self.assertEqual(receipt["stdout"], (b"." * start + b"[masked]" + b"T" * limit)[:limit].decode())
                self.assertEqual(receipt["masked_count"], 1)
                self.assertEqual(len(receipt["stdout"]), limit)

    def test_the_output_is_cut_after_the_mask_so_a_masked_value_shortens_it(self):
        pw = PW.encode()
        self.child.out = (b"a" * (LIMITS.command_output_bytes - 8) + pw,)
        receipt, _ = self.run_tool()
        self.assertEqual((receipt["truncated"], receipt["masked_count"], len(receipt["stdout"])), (False, 1, LIMITS.command_output_bytes))
        self.assertTrue(receipt["stdout"].endswith("[masked]"))

    def test_each_stream_is_cut_on_its_own_and_a_value_after_the_cut_is_still_counted(self):
        pw = PW.encode()
        limit = LIMITS.command_output_bytes
        self.child.out = (b"o" * limit + b"more" + pw,)
        self.child.err = (b"e" * 10,)
        receipt, _ = self.run_tool()
        self.assertEqual((receipt["stdout"], receipt["stderr"], receipt["truncated"], receipt["masked_count"]),
                         ("o" * limit, "e" * 10, True, 1))

    def test_output_that_is_not_text_is_kept_as_replacement_characters_not_dropped(self):
        self.child.out = (b"ok \xff\xfe end",)
        receipt, _ = self.run_tool()
        self.assertEqual(receipt["stdout"], "ok �� end")

    def test_a_timeout_is_unknown_never_a_result_of_the_command_and_it_started_once(self):
        self.child.termination, self.child.exit_code = "timeout", None
        self.child.out = (b"partial " + PW.encode()[:5],)
        receipt, error = self.run_tool()
        self.assertEqual((triple(receipt), receipt["exit_code"], error), (("unknown", "timeout", "contact_operator"), None, True))
        self.assertEqual(len(self.child.starts), 1)
        self.assertEqual(receipt["stdout"], "partial " + PW[:5])  # what was seen is shown, masked where it was the whole value
        self.child.out = (PW.encode(),)
        self.assertEqual(self.run_tool()[0]["stdout"], "[masked]")

    def test_a_timeout_with_an_exit_code_from_the_boundary_still_has_none(self):
        self.child.termination, self.child.exit_code = "timeout", 0
        receipt, _ = self.run_tool()
        self.assertEqual((receipt["code"], receipt["exit_code"]), ("timeout", None))

    def test_a_command_that_could_not_be_started_is_failed_with_no_output(self):
        self.child.termination, self.child.exit_code = "spawn_failed", 0
        receipt, error = self.run_tool()
        self.assertEqual((triple(receipt), receipt["exit_code"], receipt["stdout"], receipt["stderr"], error),
                         (("failed", "spawn_failed", "correct_request"), None, "", "", True))
        self.assertEqual(len(self.child.starts), 1)

    def test_any_other_report_of_the_boundary_is_taken_as_unknown(self):
        self.child.termination, self.child.exit_code = "gone", 0
        receipt, _ = self.run_tool()
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["exit_code"]), ("unknown", "timeout", None))

    def test_a_boundary_that_raises_ends_as_an_internal_failure_without_text_and_is_audited(self):
        def broken(*args, **kwargs):
            raise RuntimeError(PW)
        self.server.spawn = broken
        receipt, error = self.run_tool()
        self.assertEqual((receipt["outcome"], receipt["code"], error), ("unavailable", "capability_disabled", True))
        self.assertNotIn(PW, json.dumps(receipt))
        self.assertEqual(len(self.audit()), 1)

    def test_a_core_that_returns_no_usable_text_value_is_an_upstream_failure_and_starts_nothing(self):
        class Odd:
            def __init__(self, value):
                self.value = value

            def call(self, operation, arguments, **kwargs):
                return {"outcome": "ok", "code": "none", "next_action": "none", "value": self.value}
        for value in (5, None, b"bytes", "\ud800"):
            with self.subTest(value=value):
                receipt = run_with_secret(Odd(value), GOOD, self.child)
                self.assertEqual(triple(receipt), ("unavailable", "upstream_unavailable", "contact_operator"))
        self.assertEqual(self.child.starts, [])

    def test_the_limits_it_is_given_are_the_ones_applied(self):
        tight = Limits(command_output_bytes=10, command_max_timeout_s=5.0, command_timeout_s=2.0, request_bytes=200)
        self.child.out = (b"0123456789ABC",)
        receipt = run_with_secret(self.core, GOOD, self.child, tight)
        self.assertEqual((receipt["stdout"], receipt["truncated"], self.child.starts[-1]["timeout_s"]), ("0123456789", True, 2.0))
        for arguments in (dict(GOOD, timeout_s=5.5), dict(GOOD, command=["x" * 300])):
            self.assertEqual(run_with_secret(self.core, arguments, self.child, tight)["code"], "invalid_request")
        self.assertEqual(len(self.child.starts), 1)


class Audit(RunCase):
    def test_one_line_per_call_with_tool_vault_item_program_and_outcome_and_no_value(self):
        self.child.out = (PW.encode(),)
        self.run_tool(command=["/usr/bin/curl", "--fail", "-d", "@-", "https://example.invalid"])
        self.assertEqual(self.audit_without_time(), [{"tool": "run_with_secret", "vault": "work", "item_id": "L-1", "argv0": "/usr/bin/curl",
                                                      "field": "login.password", "outcome": "ok", "code": "none"}])
        text = read_bytes(self.audit_path).decode()
        for secret in (PW, "--fail", "example.invalid", "@-"):
            self.assertNotIn(secret, text)

    def test_the_field_is_logged_by_name_only_when_it_is_a_known_selector(self):
        self.run_tool(field="login.totp")  # refused by the vault's read list, still named in the line
        self.run_tool(field=["login.password"])
        self.run_tool(field="PW=" + PW)
        self.assertEqual([line["field"] for line in self.audit()], ["login.totp", None, None])
        self.assertNotIn(PW, read_bytes(self.audit_path).decode())

    def test_a_refusal_and_a_timeout_are_audited_with_their_codes(self):
        self.run_tool(command=[])
        self.configure(work={"read": []})
        self.run_tool()
        self.configure()
        self.child.termination = "timeout"
        self.run_tool(command=["sleep", "99"])
        self.assertEqual([(l["outcome"], l["code"], l["argv0"]) for l in self.audit()],
                         [("denied", "invalid_request", None), ("denied", "scope_denied", "tool"), ("unknown", "timeout", "sleep")])

    def test_an_odd_program_name_is_not_written_down(self):
        for first in ("a\nb", "x" * 257, "\x1b[31m"):
            self.run_tool(command=[first, "y"])
        self.run_tool(command=["x" * 256])
        self.assertEqual([l["argv0"] for l in self.audit()], [None, None, None, "x" * 256])

    def test_the_vault_and_the_item_in_the_line_are_only_text_shaped_like_keys_and_ids(self):
        self.run_tool(vault="WORK key", item_id="a b")
        line = self.audit()[0]
        self.assertEqual((line["vault"], line["item_id"], line["code"]), (None, None, "scope_denied"))

    def test_the_audit_line_that_cannot_be_written_withholds_the_result(self):
        self.server._audit_path = os.path.join(self.tmp, "adir")
        os.makedirs(self.server._audit_path)  # a directory where the file should be
        receipt, error = self.run_tool()
        self.assertEqual((receipt["outcome"], receipt["code"], error), ("unavailable", "audit_unavailable", True))
        self.assertNotIn("stdout", receipt)


class ConfigFile(RunCase):
    def test_the_server_never_writes_its_configuration_file(self):
        before = (read_bytes(self.config_path), os.stat(self.config_path))
        listing = sorted(os.listdir(os.path.dirname(self.config_path)))
        self.child.out = (b"output",)
        for overrides in ({}, {"env": "TOKEN"}, {"command": []}, {"vault": "nowhere"}, {"field": "note.body", "item_id": "N-1"}):
            self.run_tool(**overrides)
        after = (read_bytes(self.config_path), os.stat(self.config_path))
        self.assertEqual(before[0], after[0])
        self.assertEqual([getattr(before[1], k) for k in ("st_mtime_ns", "st_ino", "st_mode", "st_size")],
                         [getattr(after[1], k) for k in ("st_mtime_ns", "st_ino", "st_mode", "st_size")])
        self.assertEqual(sorted(os.listdir(os.path.dirname(self.config_path))), listing + ["state"])  # only the audit directory appeared

    def test_the_read_list_is_read_from_the_file_on_every_call(self):
        self.assertEqual(self.run_tool()[0]["outcome"], "ok")
        self.configure(work={"read": []})
        self.assertEqual(self.run_tool()[0]["code"], "scope_denied")
        self.configure()
        self.assertEqual(self.run_tool()[0]["outcome"], "ok")
        self.assertEqual(len(self.child.starts), 2)


class Masking(unittest.TestCase):
    """The masking and the cut on their own, for any secret."""

    def capture(self, secret, chunks, limit=1000):
        cap = Capture(secret, limit)
        for chunk in chunks:
            cap.feed(chunk)
        cap.finish()
        return cap

    def test_every_exact_occurrence_is_replaced_and_the_rest_is_kept(self):
        cap = self.capture(b"abc", [b"xabcxabcabcx"])
        self.assertEqual((cap.text(), cap.count, cap.truncated), ("x[masked]x[masked][masked]x", 3, False))

    def test_a_value_is_found_wherever_the_reads_fall(self):
        data = b"..abc..abc.abcabc.."
        for size in range(1, len(data) + 1):
            with self.subTest(size=size):
                cap = self.capture(b"abc", [data[i:i + size] for i in range(0, len(data), size)])
                self.assertEqual((cap.text(), cap.count), ("..[masked]..[masked].[masked][masked]..", 4))

    def test_matches_do_not_overlap_and_the_first_one_wins(self):
        for chunks in ([b"aaa"], [b"a", b"a", b"a"], [b"aa", b"a"]):
            with self.subTest(chunks=chunks):
                cap = self.capture(b"aa", chunks)
                self.assertEqual((cap.text(), cap.count), ("[masked]a", 1))
        self.assertEqual(self.capture(b"aa", [b"aaaa"]).text(), "[masked][masked]")
        self.assertEqual(self.capture(b"aba", [b"ababa"]).text(), "[masked]ba")

    def test_the_start_of_a_value_that_never_completes_is_output_at_the_end(self):
        cap = self.capture(b"abcdef", [b"xxabcde"])
        self.assertEqual((cap.text(), cap.count), ("xxabcde", 0))
        self.assertEqual(self.capture(b"abcdef", [b"xxab", b"cd"]).text(), "xxabcd")

    def test_ending_a_stream_twice_gives_the_held_bytes_once(self):
        cap = Capture(b"abcdef", 100)
        cap.feed(b"xxabc")
        cap.finish()
        cap.finish()
        self.assertEqual(cap.text(), "xxabc")

    def test_a_one_byte_value_is_replaced_everywhere(self):
        self.assertEqual(self.capture(b"a", [b"banana"]).text(), "b[masked]n[masked]n[masked]")

    def test_a_value_that_is_empty_hides_nothing_and_does_not_loop(self):
        cap = self.capture(b"", [b"some ", b"text"])
        self.assertEqual((cap.text(), cap.count, cap.truncated), ("some text", 0, False))

    def test_the_cut_comes_after_the_mask(self):
        cap = self.capture(b"0123456789", [b"ab0123456789cd"], limit=7)
        self.assertEqual((cap.text(), cap.count, cap.truncated), ("ab[mask", 1, True))
        cap = self.capture(b"0123456789", [b"ab0123456789cd"], limit=12)
        self.assertEqual((cap.text(), cap.truncated), ("ab[masked]cd"[:12], False))
        cap = self.capture(b"0123456789", [b"ab0123456789cd"], limit=11)
        self.assertEqual((cap.text(), cap.truncated), ("ab[masked]c", True))

    def test_the_limit_is_exact(self):
        self.assertEqual((self.capture(b"s", [b"abcd"], limit=4).text(), self.capture(b"s", [b"abcd"], limit=4).truncated), ("abcd", False))
        self.assertEqual((self.capture(b"s", [b"abcd"], limit=3).text(), self.capture(b"s", [b"abcd"], limit=3).truncated), ("abc", True))
        self.assertEqual((self.capture(b"s", [b"abcd"], limit=0).text(), self.capture(b"s", [b"abcd"], limit=0).truncated), ("", True))
        self.assertEqual((self.capture(b"", [b"abcd"], limit=3).text(), self.capture(b"", [b"abcd"], limit=3).truncated), ("abc", True))
        self.assertFalse(self.capture(b"s", [], limit=0).truncated)

    def test_what_is_over_the_limit_is_still_read_and_still_counted_but_never_kept(self):
        cap = self.capture(b"abc", [b"x" * 10, b"abc", b"y", b"abc"], limit=5)
        self.assertEqual((cap.text(), cap.count, cap.truncated), ("xxxxx", 2, True))

    def test_a_held_start_that_would_be_cut_is_not_shown_beyond_the_limit(self):
        cap = self.capture(b"abcdef", [b"xx", b"abcde"], limit=3)
        self.assertEqual((cap.text(), cap.truncated), ("xxa", True))


class MaskingVectors(unittest.TestCase):
    """The vectors that the Go implementation reads too (tests/support/capture-vectors.json): the same masking, cut and decoding."""

    def test_every_vector_gives_the_recorded_text_count_and_cut(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "support", "capture-vectors.json")
        with open(path, encoding="utf-8") as handle:
            vectors = json.load(handle)
        self.assertGreater(len(vectors), 50)
        for vector in vectors:
            with self.subTest(vector=vector["name"]):
                cap = Capture(bytes.fromhex(vector["secret_hex"]), vector["limit"])
                for chunk in vector["chunks_hex"]:
                    cap.feed(bytes.fromhex(chunk))
                cap.finish()
                self.assertEqual((cap.text(), cap.count, cap.truncated), (vector["text"], vector["count"], vector["truncated"]))


if __name__ == "__main__":
    unittest.main()
