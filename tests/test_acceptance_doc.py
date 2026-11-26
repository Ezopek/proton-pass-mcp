"""The procedure's text against the code table and the commands, and the publication rule over the files of the tooling. Synthetic data only."""

import ast
import os
import re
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
        cls.sections = {m.group(1): m.group(0) for m in re.finditer(r"^### (T\d+)\b.*?(?=^#{2,3} |\Z)", cls.text, re.M | re.S)}

    def test_the_procedure_has_a_section_for_every_step_asked_for_and_none_for_the_logout(self):
        self.assertEqual(sorted(self.sections), ["T1", "T10", "T11", "T2", "T3", "T4", "T5", "T7", "T8", "T9"])
        self.assertIn("## 4. A7 - two parallel logins", self.text)

    def test_every_step_says_what_to_run_what_to_look_at_and_what_passes_once_for_each_of_its_parts(self):
        a7 = self.text[self.text.index("## 4. A7"):]
        for step, text in list(self.sections.items()) + [("A7", a7)]:
            counts = [len(re.findall(r"^\*\*%s\b" % part, text, re.M)) for part in ("Run", "Look at", "Pass")]
            self.assertGreater(counts[0], 0, step)
            self.assertEqual(counts, [counts[0]] * 3, step)

    def test_the_paths_in_the_commands_are_absolute(self):
        for line in (l for l in self.text.splitlines() if not l.startswith("|")):  # the table rows name placeholders
            for flag in ("--config", "--work-dir", "--audit-log", "--session-dir", "--executable"):
                for value in re.findall(flag + r" (\S+)", line):
                    self.assertTrue(value.startswith(("/", "$")), line)
        self.assertNotIn("> test-config.json", self.text)

    def test_the_steps_that_need_the_operator_are_marked(self):
        for step in ("T2", "T3", "T4", "T5", "T7", "T8", "T10", "T11"):
            self.assertIn("**Operator", self.sections[step], step)

    def test_every_code_the_table_expects_appears_in_the_section_of_its_step(self):
        for key, pairs in EXPECT.items():
            text = self.text[self.text.index("## 4. A7"):] if key == "A7" else self.sections[key.split("-")[0]]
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

    def test_the_text_names_the_synthetic_vault_and_no_other(self):
        self.assertIn("acceptance-vault", self.text)
        self.assertIn("examples/config.acceptance.example.json", self.text)


class Publication(unittest.TestCase):
    """The publication rule of the repository over the files of the tooling (the gate has no ``git`` to run the sweep with)."""

    WORDS = ("ezop" + "nas", "paper" + "clip", "lau" + "ra", "her" + "mes", "out" + "line", "wi" + "ki", "dd" + "ns", "/m" + "nt/", "/ho" + "me/",
             "192" + r"\.168" + r"\.", "cla" + "ude", "co" + "pilot", "x" + "review", "EZ" + "O-[0-9]")

    def test_no_internal_name_in_the_tooling_its_tests_its_procedure_or_its_example(self):
        pattern = re.compile("|".join(self.WORDS), re.I)
        files = [DOC, EXAMPLE]
        for base, _, names in os.walk(os.path.join(ROOT, "acceptance")):
            files += [os.path.join(base, n) for n in names if n.endswith(".py")]
        files += [os.path.join(ROOT, "tests", n) for n in os.listdir(os.path.join(ROOT, "tests")) if n.startswith("test_acceptance_")]
        self.assertGreater(len(files), 10)
        for path in files:
            with open(path, encoding="utf-8") as handle:
                for number, line in enumerate(handle, 1):
                    self.assertIsNone(pattern.search(line), "%s:%d" % (os.path.relpath(path, ROOT), number))

    def test_the_pure_modules_import_no_socket_process_or_http_module(self):
        forbidden = {"socket", "subprocess", "http", "urllib.request", "threading", "ssl", "select"}  # urllib.parse is pure
        for name in ("__init__", "totp", "site", "scan", "expect", "cli"):
            with open(os.path.join(ROOT, "acceptance", name + ".py"), encoding="utf-8") as handle:
                tree = ast.parse(handle.read())
            top_level = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]  # the live imports sit inside functions
            modules = {a.name for n in top_level if isinstance(n, ast.Import) for a in n.names}
            modules |= {n.module or "" for n in top_level if isinstance(n, ast.ImportFrom) and n.level == 0}
            self.assertEqual({m for m in modules if m in forbidden or m.split(".")[0] in forbidden - {"urllib.request"}}
                             | (modules & {"urllib.request"}), set(), name)
