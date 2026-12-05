"""The procedure's text against the code table and the commands, and the publication rule over the files of the tooling. Synthetic data only."""

import ast
import json
import os
import re
import shlex
import unittest

from acceptance.expect import EXPECT
from tests.support import guards

ROOT = guards.REPO_ROOT
DOC = os.path.join(ROOT, "docs", "ACCEPTANCE.md")
EXAMPLE = os.path.join(ROOT, "examples", "config.acceptance.example.json")


class Procedure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(DOC, encoding="utf-8") as handle:
            cls.text = handle.read()
        cls.sections = {m.group(1): m.group(0) for m in re.finditer(r"^### ([TARBC]\d+(?:-TOTP)?)\b.*?(?=^#{2,3} |\Z)", cls.text, re.M | re.S)}
        cls.a7 = re.search(r"^## 4\. A7.*?(?=^## )", cls.text, re.M | re.S).group(0)  # up to the next section, not to the end of the file

    def test_the_procedure_has_a_section_for_every_step_asked_for_and_none_for_the_logout(self):
        self.assertEqual(sorted(self.sections), ["A2", "A3", "A3-TOTP", "A4", "A5", "A6", "B1", "B2", "C1", "C2", "C4", "C5", "R1", "T1", "T10", "T11", "T12", "T13", "T14", "T2", "T3", "T4", "T5", "T7", "T8", "T9"])
        self.assertIn("## 4. A7 - two parallel logins", self.text)
        self.assertIn("## 5. Stage 2:", self.text)
        self.assertIn("## 6. Stage 3:", self.text)
        self.assertIn("## 7. Stage 4:", self.text)
        self.assertIn("## 8. After the run", self.text)
        self.assertNotIn("B3", self.sections)  # B3 is the offline and process tests: the procedure points to them and scans for it in B1
        self.assertNotIn("C3", self.sections)  # C3 is the offline suite: the procedure names its files
        self.assertNotIn("A7", self.sections)  # A7 is section 4 and is not repeated in stage 2
        self.assertNotIn("A1", self.sections)  # A1 is the gate

    def test_every_step_says_what_to_run_what_to_look_at_and_what_passes_once_for_each_of_its_parts(self):
        for step, text in list(self.sections.items()) + [("A7", self.a7)]:
            counts = [len(re.findall(r"^\*\*%s\b" % part, text, re.M)) for part in ("Run", "Look at", "Pass")]
            self.assertGreater(counts[0], 0, step)
            self.assertEqual(counts, [counts[0]] * 3, step)

    def test_the_paths_in_the_commands_are_absolute(self):
        for line in (l for l in self.text.splitlines() if not l.startswith("|")):  # the table rows name placeholders
            for flag in ("--config", "--work-dir", "--audit-log", "--session-dir", "--executable", "--settings", "--cwd", "--client"):
                for value in re.findall(flag + r" (\S+)", line):
                    self.assertTrue(value.startswith(("/", "$")), line)
        self.assertNotIn("> test-config.json", self.text)

    def test_the_steps_that_need_the_operator_are_marked(self):
        for step in ("T2", "T3", "T4", "T5", "T7", "T8", "T10", "T11", "T14"):
            self.assertIn("**Operator", self.sections[step], step)

    def test_every_stage_2_step_says_what_the_operator_does_or_that_nobody_is_needed(self):
        for step in ("A2", "A3", "A4", "A5", "A6", "R1"):
            self.assertIn("**Operator", self.sections[step], step)
        for step in ("A2", "A4"):
            self.assertIn("**Operator:** none", self.sections[step], step)
        for step in ("A3", "A5", "A6", "R1"):  # the ones that run the host's client or need the person at its prompt
            self.assertRegex(self.sections[step], r"\*\*Operator[^*]*\*\*:? (?!none)", step)

    def test_every_stage_3_step_says_what_the_operator_does_or_that_nobody_is_needed_and_the_control_read_is_the_operators(self):
        for step in ("B1", "B2"):
            self.assertIn("**Operator", self.sections[step], step)
            self.assertIn("**Operator:** none", self.sections[step], step)
            self.assertIn("pass items get", self.sections[step], step)  # the control read outside the server runs the backend's program
        self.assertIn("process_tests/test_server_management.py", self.text[self.text.index("**B3**"):self.text.index("### 6.1")])
        self.assertIn("tests/test_server_management.py", self.text[self.text.index("**B3**"):self.text.index("### 6.1")])

    def test_every_code_the_table_expects_appears_in_the_section_of_its_step(self):
        for key, pairs in EXPECT.items():
            text = self.a7 if key == "A7" else self.sections[key.split("-")[0]]
            for outcome, code in pairs:
                self.assertIn("`%s` / `%s`" % (outcome, code), text, key)

    def test_the_commands_the_text_names_exist(self):
        import acceptance.cli as cli

        names = set(re.findall(r"^\| `([a-z-]+)", self.text, re.M))
        parser_commands = set(cli._build()._subparsers._group_actions[0].choices)
        self.assertEqual(names, parser_commands)

    def test_t1_gives_each_runner_its_own_label_and_the_form_is_reopened_between_fills(self):
        self.assertIn("--label offline", self.sections["T1"])
        self.assertIn("--label process", self.sections["T1"])
        for step in ("T3", "T5", "T10"):
            self.assertIn("reopen", self.sections[step], step)
        self.assertIn("`/plain/home`", self.text)

    def test_the_text_names_the_synthetic_vaults_and_no_other(self):
        self.assertIn("acceptance-vault", self.text)
        self.assertIn("examples/config.acceptance.example.json", self.text)
        names = set(re.findall(r"`(acceptance-[a-z-]+)`", self.text)) | set(re.findall(r"\b(acceptance-[a-z-]+)\b", self.text))
        self.assertEqual({n for n in names if n.endswith("vault")}, {"acceptance-vault", "acceptance-other-vault"})

    def test_the_stage_2_steps_name_what_they_judge_by_and_the_limits_that_remain(self):
        self.assertIn("matches_over_limit", self.sections["A2"])
        self.assertIn("cannot be provoked live", self.sections["A2"])
        for word in ("--echo", "--hold", "--seen", "ps -e -ww -o args=", "/proc/PID/environ", "masked_count"):
            self.assertIn(word, self.sections["A3"], word)
        # each ps sample is judged by the words of the child's own arguments, which the calling process (JSON in its argument) does not show
        self.assertIn('--seen "check_secret.py --echo --hold" /path/to/test-state/ps-stdin.txt', self.sections["A3"])
        self.assertIn('--seen "check_secret.py --env CHECK_VALUE" /path/to/test-state/ps-env.txt', self.sections["A3"])
        self.assertNotIn("ps -e -o", self.text)
        self.assertIn("collect_arrivals", self.sections["A6"])
        self.assertIn("collect_with_key", self.sections["A6"])
        self.assertIn("**no**", self.sections["R1"])
        self.assertIn("audit log", self.sections["A5"])

    def test_every_option_of_every_command_the_text_shows_is_one_the_command_has(self):
        import acceptance.cli as cli

        commands = cli._build()._subparsers._group_actions[0].choices
        seen = set()
        for command, line in re.findall(r"python3 -B -I acceptance ([a-z-]+)((?: .*?)?(?:\\\n.*?)*)$", self.text, re.M):
            options = set(re.findall(r"(--[a-z0-9-]+)", re.sub(r'"[^"]*"', "", line)))  # not the words inside a quoted value
            known = {o for a in commands[command]._actions for o in a.option_strings}
            self.assertLessEqual(options, known, command)
            seen.add(command)
        self.assertGreaterEqual(seen, {"config", "scan", "audit", "probe", "call", "items", "parallel"})

    def test_every_manage_and_control_command_the_text_shows_parses_and_names_files_the_steps_write(self):
        import acceptance.cli as cli

        parser = cli._build()
        manage = re.findall(r"^\$MANAGE (b1|b2|cleanup|c1|c2)((?: --tag \$TAG)?)\s*> (/path/to/test-state/[a-z0-9-]+\.json)$", self.text, re.M)
        self.assertEqual([m[0] for m in manage], ["b1", "cleanup", "b2", "c1", "c2"])
        for scenario, tag, _ in manage:
            args = parser.parse_args(["manage", scenario, "--config", "/c", "--work-dir", "/w", "--audit-log", "/a"] + (["--tag", "t"] if tag else []))
            self.assertEqual(args.scenario, scenario)
        for name in re.findall(r"/path/to/test-state/([bc][12](?:-cleanup)?\.json)", self.text):
            self.assertIn("> /path/to/test-state/" + name, self.text)  # a file a scan reads is one a step wrote
        controls = re.findall(r"acceptance control (--type .*)$", self.text, re.M)
        self.assertEqual(len(controls), 3)
        for line in controls:
            words = shlex.split(line)
            args = parser.parse_args(["control"] + words)
            self.assertIsNotNone(cli.control.parse_expectations(args.expect), line)

    def test_the_result_files_are_written_where_the_scans_look(self):
        calls = [line for line in self.text.splitlines() if line.startswith("$CALL ")]
        self.assertEqual(len(calls), 18)
        for line in calls:
            self.assertRegex(line, r"> /path/to/test-state/[a-z0-9-]+\.json$")
        for name in re.findall(r"(?:ps|a[2-4])-[a-z0-9-]+\.(?:json|txt)", self.text):  # every file a scan names is one a step wrote
            self.assertIn("/path/to/test-state/" + name, self.text)

    def test_a_seen_that_proves_this_session_did_something_is_checked_on_this_sessions_own_transcript(self):
        for step, word in (("A3", "run_with_secret"), ("A6", "/collect"), ("R1", "read_login")):
            self.assertIn("--seen %s SESSION_TRANSCRIPT" % word, self.sections[step], step)
            self.assertNotRegex(self.sections[step], r"--seen \S+ TRANSCRIPT_DIR", step)  # the directory holds the earlier steps' transcripts
        self.assertIn("SESSION_TRANSCRIPT", self.text[self.text.index("### 5.1"):self.text.index("### A2")])

    def test_a5_needs_the_script_to_have_succeeded_and_a6_does_not_count_a_prompt_answered_no_as_a_refusal(self):
        self.assertIn('--seen "used key [masked]"', self.sections["A5"])
        self.assertIn("ERROR 401", self.sections["A5"])
        self.assertIn("a person did", self.sections["A6"])
        self.assertIn("**not** a\npass", self.sections["A6"])

    def test_every_call_the_text_shows_is_valid_json_for_a_tool_ask_accepts_and_the_server_would_not_refuse_by_shape(self):
        import server
        from acceptance.cli import VALUE_FREE_TOOLS
        from protonpass_tools.secret_run import parse_request

        calls = re.findall(r"^\$CALL (\w+) '(.*)' >", self.text, re.M)
        self.assertGreaterEqual(len(calls), 10)
        for tool, raw in calls:
            self.assertIn(tool, VALUE_FREE_TOOLS)
            arguments = json.loads(raw.replace("'$CHECK'", "/syn/check_secret.py"))
            schema = server.TOOLS[tool]["inputSchema"]
            self.assertLessEqual(set(arguments), set(schema["properties"]), raw)
            self.assertLessEqual(set(schema["required"]), set(arguments), raw)
            if tool == "run_with_secret":
                self.assertIsNotNone(parse_request(arguments), raw)


class Publication(unittest.TestCase):
    """The publication rule of the repository over the files of the tooling (the gate has no ``git`` to run the sweep with)."""

    WORDS = ("ezop" + "nas", "paper" + "clip", "lau" + "ra", "her" + "mes", "out" + "line", "wi" + "ki", "dd" + "ns", "/m" + "nt/", "/ho" + "me/",
             "192" + r"\.168" + r"\.", "cla" + "ude(?! in Chrome)", "co" + "pilot", "x" + "review", "EZ" + "O-[0-9]")

    def test_no_internal_name_in_the_tooling_its_tests_its_procedure_or_its_example(self):
        pattern = re.compile("|".join(self.WORDS), re.I)
        files = [DOC, EXAMPLE]
        for base, _, names in os.walk(os.path.join(ROOT, "acceptance")):
            files += [os.path.join(base, n) for n in names if not n.endswith(".pyc")]  # the scripts and fixtures too, whatever their type
        files += [os.path.join(ROOT, "tests", n) for n in os.listdir(os.path.join(ROOT, "tests")) if n.startswith("test_acceptance_")]
        # process_tests/ is not in the sandbox of this suite; its own file of the procedure sweeps itself

        self.assertGreater(len(files), 14)
        self.assertIn(os.path.join(ROOT, "acceptance", "fixtures", "weather.sh"), files)
        for path in files:
            with open(path, encoding="utf-8") as handle:
                for number, line in enumerate(handle, 1):
                    self.assertIsNone(pattern.search(line), "%s:%d" % (os.path.relpath(path, ROOT), number))

    def test_the_pure_modules_import_no_socket_process_or_http_module(self):
        forbidden = {"socket", "subprocess", "http", "urllib.request", "threading", "ssl", "select"}  # urllib.parse is pure
        for name in ("__init__", "totp", "site", "scan", "expect", "cli", "audit", "probe", "manage", "control"):
            with open(os.path.join(ROOT, "acceptance", name + ".py"), encoding="utf-8") as handle:
                tree = ast.parse(handle.read())
            top_level = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]  # the live imports sit inside functions
            modules = {a.name for n in top_level if isinstance(n, ast.Import) for a in n.names}
            modules |= {n.module or "" for n in top_level if isinstance(n, ast.ImportFrom) and n.level == 0}
            self.assertEqual({m for m in modules if m in forbidden or m.split(".")[0] in forbidden - {"urllib.request"}}
                             | (modules & {"urllib.request"}), set(), name)
