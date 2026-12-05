"""The decision code of the weekly backend check (scripts/backend_watch.py) and the shape of its workflow: synthetic inputs, no network."""

import hashlib
import io
import json
import os
import re
import tempfile
import unittest

from protonpass_tools import COMMUNITY_BACKEND_VALUE, live
from scripts import backend_watch as watch
from tests.support import guards

TAG, BASE, SHA = "v5.6.0-ezop.1", "v5.6.0", "a" * 64
PIN = (TAG, BASE, SHA)
NOTES = "https://example.test/releases/tag/v5.7.0"
CONFIG = '{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck","scan_mode":"binary"}}\n'
CLEAN = CONFIG + '{"progress":{"message":"Scanning your binary for known vulnerabilities..."}}\n{"osv":{"id":"GO-2026-0001","aliases":["CVE-2026-0001"]}}\n'
FINDING = (CLEAN + '{"osv":{"id":"GO-2026-0042","aliases":["CVE-2026-0042","GHSA-aaaa-bbbb-cccc"]}}\n'
           '{"finding":{"osv":"GO-2026-0042","trace":[{"module":"stdlib","package":"net/http"}]}}\n'
           '{"finding":{"osv":"GO-2026-0042","trace":[{"module":"stdlib","package":"net/url"}]}}\n'
           '{"finding":{"osv":"GO-2026-0007","trace":[{"module":"example.test/x"}]}}\n')
WORKFLOW = os.path.join(guards.REPO_ROOT, ".github", "workflows", "backend-watch.yml")


class RunCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def write(self, name, text, mode="w"):
        with open(self.path(name), mode) as handle:
            handle.write(text)
        return self.path(name)

    def decide(self, latest, govulncheck_text, issue_open, run_url="https://example.test/runs/1"):
        out, err = io.StringIO(), io.StringIO()
        args = ["decide", "--latest-tag", latest, "--latest-url", NOTES, "--govulncheck", self.write("g.json", govulncheck_text),
                "--issue-open", "true" if issue_open else "false", "--body-file", self.path("body.md")]
        if run_url:
            args += ["--run-url", run_url]
        code = watch.run(args, out, err, PIN)
        return code, out.getvalue(), err.getvalue()

    def body(self):
        with open(self.path("body.md"), encoding="utf-8") as handle:
            return handle.read()


class DecidePaths(RunCase):
    def test_clean_and_base_equal_to_latest_creates_nothing(self):
        self.assertEqual(self.decide("v5.6.0", CLEAN, False), (0, "none\n", ""))
        self.assertFalse(os.path.exists(self.path("body.md")))

    def test_clean_and_base_equal_to_latest_closes_an_open_issue(self):
        self.assertEqual(self.decide("v5.6.0", CLEAN, True), (0, "close\n", ""))
        self.assertFalse(os.path.exists(self.path("body.md")))

    def test_a_latest_release_older_than_the_base_is_not_newer(self):
        self.assertEqual(self.decide("v5.5.9", CLEAN, True)[1], "close\n")
        self.assertEqual(self.decide("v4.9.9", CLEAN, False)[1], "none\n")

    def test_newer_means_a_higher_version_not_a_different_string(self):
        self.assertEqual(self.decide("v5.6.1", CLEAN, False)[1], "create\n")
        self.assertEqual(self.decide("v5.10.0", CLEAN, False)[1], "create\n")  # 10 > 1, which a string comparison gets wrong
        self.assertEqual(self.decide("v6.0.0", CLEAN, False)[1], "create\n")
        self.assertEqual(self.decide("5.6.0", CLEAN, False)[1], "none\n")  # the same version without the v

    def test_an_older_base_creates_the_issue_with_both_versions_and_the_notes_link(self):
        code, out, err = self.decide("v5.7.0", CLEAN, False)
        self.assertEqual((code, out, err), (0, "create\n", ""))
        text = self.body()
        for expected in ("`v5.6.0-ezop.1`", "Ezopek/proton-cli", "`v5.6.0`", "roman-16/proton-cli", "`v5.7.0`", "newer than the base",
                         "(%s)" % NOTES, "`govulncheck -mode=binary`): none", "COMMUNITY-BACKEND.md", "https://example.test/runs/1"):
            self.assertIn(expected, text)

    def test_an_older_base_updates_the_open_issue(self):
        self.assertEqual(self.decide("v5.7.0", CLEAN, True)[1], "update\n")
        self.assertIn("`v5.7.0`", self.body())

    def test_a_canned_finding_with_a_current_base_creates_the_issue_with_ids_and_aliases(self):
        self.assertEqual(self.decide("v5.6.0", FINDING, False)[1], "create\n")
        text = self.body()
        self.assertIn("not newer than the base", text)
        self.assertIn("`GO-2026-0042` (CVE-2026-0042, GHSA-aaaa-bbbb-cccc)", text)
        self.assertIn("`GO-2026-0007` (https://pkg.go.dev/vuln/GO-2026-0007)", text)  # no alias known: the ID alone
        self.assertEqual(text.count("`GO-2026-0042`"), 1)  # two traces, one entry
        self.assertNotIn("GO-2026-0001", text)  # an OSV the scan only loaded is not a finding
        self.assertLess(text.index("GO-2026-0007"), text.index("GO-2026-0042"))

    def test_a_canned_finding_updates_the_open_issue_and_both_findings_together_with_a_newer_release(self):
        self.assertEqual(self.decide("v5.6.0", FINDING, True)[1], "update\n")
        self.assertEqual(self.decide("v5.7.0", FINDING, True)[1], "update\n")
        text = self.body()
        self.assertIn("newer than the base", text)
        self.assertIn("GO-2026-0042", text)

    def test_the_run_link_is_optional(self):
        self.decide("v5.7.0", CLEAN, False, run_url="")
        self.assertNotIn("Checked by", self.body())


class UnusableInputs(RunCase):
    def assert_fails(self, latest, text, issue_open=True):
        code, out, err = self.decide(latest, text, issue_open)
        self.assertEqual((code, out), (1, ""), err)
        self.assertTrue(err.startswith("backend_watch: "))
        self.assertFalse(os.path.exists(self.path("body.md")))
        return err

    def test_output_of_a_scan_that_did_not_run_is_not_a_clean_scan(self):
        self.assertIn("did not run", self.assert_fails("v5.6.0", ""))
        self.assertIn("did not run", self.assert_fails("v5.6.0", '{"progress":{"message":"x"}}\n'))

    def test_output_that_is_not_json_or_has_a_broken_finding_fails(self):
        self.assertIn("not JSON", self.assert_fails("v5.6.0", CONFIG + "Scanning...\n"))
        self.assertIn("without an osv id", self.assert_fails("v5.6.0", CONFIG + '{"finding":{}}\n'))
        self.assertIn("without an osv id", self.assert_fails("v5.6.0", CONFIG + '{"finding":{"osv":""}}\n'))
        self.assertIn("not an object", self.assert_fails("v5.6.0", CONFIG + "[1]\n"))

    def test_a_latest_tag_that_is_not_a_version_fails(self):
        for latest in ("", "latest", "v5.6", "v5.6.0-rc1", "v5.6.0-ezop.1"):
            self.assertIn("vX.Y.Z", self.assert_fails(latest, CLEAN))

    def test_a_missing_govulncheck_file_fails(self):
        out, err = io.StringIO(), io.StringIO()
        args = ["decide", "--latest-tag", "v5.7.0", "--latest-url", NOTES, "--govulncheck", self.path("missing.json"),
                "--issue-open", "false", "--body-file", self.path("body.md")]
        self.assertEqual(watch.run(args, out, err, PIN), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("cannot read", err.getvalue())

    def test_a_usage_error_exits_with_2(self):
        with self.assertRaises(SystemExit) as raised:
            watch.run(["decide", "--latest-tag", "v5.7.0"], io.StringIO(), io.StringIO(), PIN)
        self.assertEqual(raised.exception.code, 2)


class PinAndVerify(RunCase):
    def test_the_pin_is_read_from_what_the_code_records(self):
        self.assertEqual(watch.recorded_pin(), ("v" + live.COMMUNITY_HOST.version, "v5.6.0", live.COMMUNITY_PIN))
        self.assertEqual(COMMUNITY_BACKEND_VALUE, watch.BACKEND_PREFIX + watch.recorded_pin()[0])
        out = io.StringIO()
        self.assertEqual(watch.run(["pin"], out, io.StringIO()), 0)
        self.assertEqual(out.getvalue(), "tag=%s\nbase=%s\nsha256=%s\nfork=Ezopek/proton-cli\nupstream=roman-16/proton-cli\n" % watch.recorded_pin())

    def test_pins_that_disagree_or_are_malformed_are_refused(self):
        self.assertEqual(watch.pin_of("community-proton-cli-v5.6.0-ezop.1", "5.6.0-ezop.1", SHA), PIN)
        for value, version, sha in (("official-2.6.0", "2.6.0", SHA),
                                    ("community-proton-cli-v5.6.0", "5.6.0", SHA),
                                    ("community-proton-cli-v5.6.0-ezop.1", "5.6.0-ezop.2", SHA),
                                    ("community-proton-cli-v5.6.0-ezop.1", "5.6.0-ezop.1", "A" * 64),
                                    ("community-proton-cli-v5.6.0-ezop.1", "5.6.0-ezop.1", "abc")):
            with self.assertRaises(watch.Unusable):
                watch.pin_of(value, version, sha)

    def test_verify_accepts_the_pinned_file_and_refuses_any_other(self):
        data = b"synthetic binary"
        good = self.write("good", data.decode(), "w")
        sha = hashlib.sha256(data).hexdigest()
        self.assertEqual(watch.run(["verify", good], io.StringIO(), io.StringIO(), (TAG, BASE, sha)), 0)
        self.write("bad", "other", "w")
        err = io.StringIO()
        self.assertEqual(watch.run(["verify", self.path("bad")], io.StringIO(), err, (TAG, BASE, sha)), 1)
        self.assertIn("not scanned", err.getvalue())
        err = io.StringIO()
        self.assertEqual(watch.run(["verify", self.path("missing")], io.StringIO(), err, (TAG, BASE, sha)), 1)
        self.assertIn("cannot read", err.getvalue())


class WorkflowShape(unittest.TestCase):
    def setUp(self):
        with open(WORKFLOW, encoding="utf-8") as handle:
            self.text = handle.read()

    def test_triggers_are_a_schedule_and_a_manual_run_only(self):
        triggers = self.text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertEqual(sorted(re.findall(r"^  (\w+):", triggers, re.M)), ["schedule", "workflow_dispatch"])

    def test_permissions_are_contents_read_and_issues_write_and_the_token_is_the_default_one(self):
        block = self.text.split("\npermissions:\n", 1)[1].split("\nconcurrency:", 1)[0]
        self.assertEqual([line.strip() for line in block.strip().splitlines()], ["contents: read", "issues: write"])
        self.assertNotIn("secrets.", self.text)
        self.assertIn("GH_TOKEN: ${{ github.token }}", self.text)

    def test_actions_are_pinned_by_commit_and_the_runner_is_hosted(self):
        uses = re.findall(r"uses: (\S+)(.*)", self.text)
        self.assertTrue(uses)
        for ref, rest in uses:
            self.assertRegex(ref, r"@[0-9a-f]{40}$")
            self.assertRegex(rest, r"# v\d")
        self.assertIn("runs-on: ubuntu-24.04", self.text)
        self.assertNotIn("self-hosted", self.text)

    def test_it_changes_nothing_in_the_repository(self):
        for forbidden in ("git push", "git commit", "gh pr ", "gh release create", "git checkout -b"):
            self.assertNotIn(forbidden, self.text)


if __name__ == "__main__":
    unittest.main()
