"""The stage-2 fixtures of the acceptance procedure as real processes: the hash-checking script and the weather script run through the real
server, core and process boundary over the synthetic community stand-in, the way A3 and A5 run them against the test account.

Synthetic data only; no account, no network. Nothing here imports ``tests.*``. What it shows: the script takes the value on stdin or in one
variable, reports only whether the hash matched, and the value it echoes comes back as ``[masked]``; a wrong value does not match; the
fixtures hold only the hash; the probe is started with the argv and the files the procedure names.
"""

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest

from acceptance import NOTE_BODY, SECRET, SECRET_SHA256, cli, probe, process, scan
from process_tests.test_run_with_secret import RunProcessCase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECK = os.path.join(ROOT, "acceptance", "fixtures", "check_secret.py")
WEATHER = os.path.join(ROOT, "acceptance", "fixtures", "weather.sh")


def read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as handle:
        return handle.read()


class Fixtures(RunProcessCase):
    def setUp(self):
        super().setUp()
        self.password(SECRET)

    def check(self, *flags, **overrides):
        return self.run_tool(sys.executable, "-B", "-I", CHECK, *flags, **overrides)

    def test_the_value_on_stdin_matches_the_hash_and_what_the_script_echoes_comes_back_masked(self):
        receipt, error = self.check("--echo")
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["exit_code"], error), ("ok", "none", 0, False))
        self.assertEqual(receipt["stdout"].splitlines(), ["source: stdin", "bytes: %d" % len(SECRET), "hash: match", "echo: [masked]"])
        self.assertEqual(receipt["stderr"].splitlines(), ["echo: [masked]"])
        self.assertEqual(receipt["masked_count"], 2)  # one in each stream
        self.assertNotIn(SECRET, json.dumps(receipt))

    def test_the_value_in_a_variable_matches_the_hash_too_and_stdin_is_not_used(self):
        receipt, _ = self.check("--env", "CHECK_VALUE", "--echo", env="CHECK_VALUE")
        self.assertEqual((receipt["outcome"], receipt["exit_code"]), ("ok", 0))
        self.assertEqual(receipt["stdout"].splitlines(), ["source: env CHECK_VALUE", "bytes: %d" % len(SECRET), "hash: match", "echo: [masked]"])
        self.assertEqual((receipt["stderr"].splitlines(), receipt["masked_count"]), (["echo: [masked]"], 2))
        self.assertNotIn(SECRET, json.dumps(receipt))

    def test_a_script_that_does_not_echo_prints_no_value_and_masks_nothing(self):
        receipt, _ = self.check()
        self.assertEqual((receipt["stdout"].splitlines()[-1], receipt["masked_count"]), ("hash: match", 0))

    def test_another_value_does_not_match_and_the_script_says_only_that(self):
        self.password(None, note=NOTE_BODY)
        receipt, _ = self.check(item_id="N-1", field="note.body")
        self.assertEqual((receipt["outcome"], receipt["exit_code"]), ("ok", 1))  # a command that ran is ok whatever its exit code
        self.assertEqual(receipt["stdout"].splitlines()[-1], "hash: no match")
        self.assertNotIn(NOTE_BODY, json.dumps(receipt))

    def test_the_weather_script_prints_the_key_in_a_debug_line_and_the_server_masks_it(self):
        receipt, _ = self.run_tool("/bin/bash", WEATHER, env="WEATHER_API_KEY")
        self.assertEqual((receipt["outcome"], receipt["exit_code"]), ("ok", 0))
        self.assertEqual(receipt["stdout"].splitlines()[-1], "debug: used key [masked]")
        self.assertNotIn(SECRET, json.dumps(receipt))

    def test_the_weather_script_refuses_a_missing_key(self):
        done = subprocess.run(["/bin/bash", WEATHER], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"}, check=False)
        self.assertEqual((done.returncode, done.stdout), (1, ""))


class Held(unittest.TestCase):
    def test_the_hold_keeps_the_process_alive_for_the_time_asked_and_no_longer_than_a_minute(self):
        import time

        start = time.monotonic()
        done = subprocess.run([sys.executable, "-B", "-I", CHECK, "--hold", "0.5"], input=SECRET.encode(), capture_output=True, check=False)
        self.assertGreaterEqual(time.monotonic() - start, 0.5)
        self.assertEqual(done.returncode, 0)
        for bad in (["--hold"], ["--hold", "x"], ["--env"], ["--other"]):
            self.assertEqual(subprocess.run([sys.executable, "-B", "-I", CHECK, *bad], input=b"", capture_output=True, check=False).returncode, 2)
        with open(CHECK, encoding="utf-8") as handle:
            self.assertIn("min(float(rest.pop(0)), 60.0)", handle.read())


class FixtureFiles(unittest.TestCase):
    def test_the_fixtures_hold_the_hash_of_the_value_and_never_the_value(self):
        for path in (CHECK, WEATHER):
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            self.assertIn(SECRET_SHA256, text, path)
            for value in (SECRET, NOTE_BODY):
                self.assertNotIn(value, text, path)
        self.assertTrue(os.stat(WEATHER).st_mode & stat.S_IXUSR)

    def test_a_scan_of_the_fixtures_finds_nothing(self):
        lines = []
        self.assertEqual(scan.run([os.path.dirname(CHECK)], 0, 1, out=lines.append), 0, lines)


class Publication(unittest.TestCase):
    """The publication rule over the files of this suite that are about the procedure (the offline suite's sweep cannot see this directory)."""

    WORDS = ("ezop" + "nas", "paper" + "clip", "lau" + "ra", "her" + "mes", "out" + "line", "wi" + "ki", "dd" + "ns", "/m" + "nt/", "/ho" + "me/",
             "192" + r"\.168" + r"\.", "cla" + "ude", "co" + "pilot", "x" + "review", "EZ" + "O-[0-9]")

    def test_no_internal_name_in_this_file_or_the_other_process_test_of_the_procedure(self):
        pattern = re.compile("|".join(self.WORDS), re.I)
        here = os.path.dirname(os.path.abspath(__file__))
        for name in sorted(n for n in os.listdir(here) if n.startswith("test_acceptance_")):
            with open(os.path.join(here, name), encoding="utf-8") as handle:
                for number, line in enumerate(handle, 1):
                    self.assertIsNone(pattern.search(line), "%s:%d" % (name, number))


class Probe(unittest.TestCase):
    def test_a_client_that_is_run_gets_the_argv_of_the_procedure_and_leaves_its_files_in_a_new_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = os.path.join(tmp, "client.sh")
            with open(client, "w", encoding="utf-8") as handle:
                handle.write('#!/bin/sh\nprintf "%s\\n" "$@" > "$(dirname "$0")/argv.txt"\npwd > "$(dirname "$0")/cwd.txt"\necho streamed\nexit 3\n')
            os.chmod(client, 0o700)
            work, logs = os.path.join(tmp, "work"), os.path.join(tmp, "logs")
            os.mkdir(work)
            argv = probe.client_argv(client, "some-model", "/syn/settings.json", os.path.join(logs, "mcp.json"))
            status = process.run_probe(argv, work, logs, probe.mcp_config(process.SERVER, "/syn/config.json", "/syn/audit.jsonl"), 30)
            self.assertEqual(status, 3)
            self.assertEqual(sorted(os.listdir(logs)), ["exit.txt", "mcp.json", "stderr.txt", "stream.jsonl"])
            self.assertEqual(read(logs, "stream.jsonl"), "streamed\n")
            self.assertEqual(read(logs, "exit.txt"), "exit=3\n")
            self.assertEqual(read(tmp, "cwd.txt").strip(), os.path.realpath(work))
            self.assertEqual(read(tmp, "argv.txt").splitlines(), argv[1:])
            self.assertEqual(stat.S_IMODE(os.stat(logs).st_mode), 0o700)
            with self.assertRaises(FileExistsError):  # a directory that exists is never reused: one run, one directory
                process.run_probe(argv, work, logs, {}, 30)
            self.assertEqual(cli.main(["audit", "--from", "0", "--to", "1", os.path.join(tmp, "missing")]), 2)

    def test_a_client_that_runs_out_of_time_is_reported_as_124(self):
        with tempfile.TemporaryDirectory() as tmp:
            status = process.run_probe(["/bin/sleep", "5"], tmp, os.path.join(tmp, "logs"), {}, 0.5)
            self.assertEqual(status, 124)
