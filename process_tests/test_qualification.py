"""Executable/version facts, vendor-claim comparison, candidate proposals and the honest descriptor.

All executables are copies of the synthetic sentinel. The vendor claim is controller-supplied and unverified; nothing
here qualifies the official CLI.
"""

import ast
import dataclasses
import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from protonpass_tools import qualification as q
from protonpass_tools import runner as runner_module
from protonpass_tools.runner import RunnerConfigError

from process_tests.test_runner import ROOT, SpawnSpy, Workspace, private_dir, wait_for_pid, wait_reaped

VENDOR_SHA = "36e5657688297cff66f66eef1db28528013be5387fecad2200a5cd4a904cb781"
PIN_X86 = ("linux", "x86_64")
REAL_VERSION = b"Proton Pass CLI 2.6.0 (8bcac4c)\n"  # the exact output observed from the real binary
SENTINEL_VERSION = b"Proton Pass CLI 1.2.3 (abcdef0)\n"  # what the synthetic executable prints for --version


def synthetic_claim(sha, version="1.2.3", system="linux", machine="x86_64"):
    return q.ReleaseClaim("synthetic", version, system, machine, "https://example.invalid/sentinel", sha,
                          "synthetic test claim", False)


class VendorClaimTests(unittest.TestCase):
    def test_exactly_the_controller_supplied_claim_and_it_is_unverified(self):
        self.assertEqual(len(q.VENDOR_CLAIMS), 1)
        claim = q.VENDOR_CLAIMS[0]
        self.assertEqual((claim.channel, claim.version, claim.system, claim.machine),
                         ("stable", "2.6.0", "linux", "x86_64"))
        self.assertEqual(claim.url, "https://proton.me/download/pass-cli/2.6.0/pass-cli-linux-x86_64")
        self.assertEqual(claim.sha256, VENDOR_SHA)
        self.assertEqual(claim.source, "controller-supplied versions.json, not executed")
        self.assertIs(claim.verified, False)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            claim.verified = True


class VersionParsingTests(unittest.TestCase):
    def test_the_real_observed_output_parses(self):
        self.assertEqual(q.parse_version_output(REAL_VERSION), ("2.6.0", "8bcac4c"))

    def test_boundaries_of_the_accepted_grammar(self):
        self.assertEqual(q.parse_version_output(b"Proton Pass CLI 0.0.0 (0123456)\n"), ("0.0.0", "0123456"))
        self.assertEqual(q.parse_version_output(b"Proton Pass CLI 1234.5678.9012 (" + b"a1" * 20 + b")\n"),
                         ("1234.5678.9012", "a1" * 20))
        self.assertEqual(q.parse_version_output(SENTINEL_VERSION), ("1.2.3", "abcdef0"))

    def test_near_names_are_unknown(self):
        for raw in (b"Proton Pass CLl 2.6.0 (8bcac4c)\n", b"proton pass cli 2.6.0 (8bcac4c)\n",
                    b"Proton  Pass CLI 2.6.0 (8bcac4c)\n", b"Proton Pass CLI2.6.0 (8bcac4c)\n",
                    b"Proton Pass CLI  2.6.0 (8bcac4c)\n", b" Proton Pass CLI 2.6.0 (8bcac4c)\n",
                    b"Proton Pass 2.6.0 (8bcac4c)\n", b"Proton Pass CLI v2.6.0 (8bcac4c)\n",
                    b"pass-cli 2.6.0\n", b"sentinel 1.2.3\n", b"a 1.2.3\n"):
            with self.subTest(raw=raw):
                self.assertIsNone(q.parse_version_output(raw))

    def test_malformed_output_is_unknown(self):
        digits = "٢"  # an Arabic-Indic digit is not an ASCII digit
        cases = [
            b"", b"\n", b"Proton Pass CLI 2.6.0 (8bcac4c)", b"Proton Pass CLI 2.6.0 (8bcac4c)\r\n",
            b"Proton Pass CLI 2.6.0\n", b"Proton Pass CLI 2.6.0 ()\n", b"Proton Pass CLI 2.6.0 (8bcac4)\n",
            b"Proton Pass CLI 2.6.0 (" + b"a" * 41 + b")\n", b"Proton Pass CLI 2.6.0 (8BCAC4C)\n",
            b"Proton Pass CLI 2.6.0 (8bcac4g)\n", b"Proton Pass CLI 2.6.0 8bcac4c\n",
            b"Proton Pass CLI 2.6.0 (8bcac4c\n", b"Proton Pass CLI 2.6.0 8bcac4c)\n",
            b"Proton Pass CLI 2.6.0 (8bcac4c) extra\n", b"Proton Pass CLI 2.6.0 (8bcac4c)\n\n",
            REAL_VERSION + REAL_VERSION, b"Proton Pass CLI 2.6 (8bcac4c)\n", b"Proton Pass CLI 2.6.0.1 (8bcac4c)\n",
            b"Proton Pass CLI 2.6.0-beta (8bcac4c)\n", b"Proton Pass CLI 12345.6.0 (8bcac4c)\n",
            b"Proton Pass CLI 2.6.\xff0 (8bcac4c)\n", ("Proton Pass CLI %s.6.0 (8bcac4c)\n" % digits).encode("utf-8"),
            ("Proton Pass CLI 2.6.0 (8bcac4c)\n").replace("2", "２").encode("utf-8"),
            b"Proton Pass CLI 2.6.0 (" + b"a" * 300 + b")\n", REAL_VERSION.decode("ascii"), None, 5,
            bytearray(REAL_VERSION),
        ]
        for raw in cases:
            with self.subTest(raw=raw):
                self.assertIsNone(q.parse_version_output(raw))


class InspectAndProbeTests(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace(self)
        self.facts = q.inspect_executable(self.ws.exe)

    def spy_popen(self):
        spy = SpawnSpy()
        return spy, mock.patch.object(subprocess, "Popen", spy)

    def test_inspect_observes_size_and_hash_without_executing(self):
        self.ws.scenario(record="ran.json")
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("must not execute")):
            facts = q.inspect_executable(self.ws.exe)
        self.assertEqual(facts, q.ExecutableFacts(self.ws.exe, os.path.getsize(self.ws.exe), self.ws.sha))
        self.assertFalse(self.ws.exists("ran.json"))

    def test_inspect_errors_carry_no_raw_exception_in_their_chain(self):
        missing = os.path.join(self.ws.base, "missing-" + "SECRET-SENTINEL-7f3a")
        with self.assertRaises(RunnerConfigError) as cm:
            q.inspect_executable(missing)
        exc = cm.exception
        self.assertEqual(exc.args, (exc.code,))
        self.assertIsNone(exc.__cause__)
        self.assertIsNone(exc.__context__)

    def test_inspect_refuses_unusable_paths(self):
        link = os.path.join(self.ws.base, "link")
        os.symlink(self.ws.exe, link)
        for path in ("sentinel", link, os.path.join(self.ws.bin, "missing"), self.ws.bin, None):
            with self.subTest(path=path):
                with self.assertRaises(RunnerConfigError):
                    q.inspect_executable(path)

    def test_probe_runs_the_pinned_binary_in_the_callers_directory_and_leaves_it_untouched(self):
        marker = os.path.join(self.ws.session, "marker.txt")
        with open(marker, "w", encoding="utf-8") as fh:
            fh.write("keep me")
        os.chmod(marker, 0o640)
        dir_mode = stat.S_IMODE(os.lstat(self.ws.session).st_mode)
        marker_mode = stat.S_IMODE(os.lstat(marker).st_mode)
        spy, patch = self.spy_popen()
        with patch:
            self.assertEqual(q.probe_version(self.facts, self.ws.session), SENTINEL_VERSION)
        self.assertEqual(spy.calls, 1)
        self.assertEqual(sorted(os.listdir(self.ws.session)), ["marker.txt"])  # nothing created, nothing removed
        with open(marker, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "keep me")
        self.assertEqual(stat.S_IMODE(os.lstat(self.ws.session).st_mode), dir_mode)
        self.assertEqual(dir_mode, 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(marker).st_mode), marker_mode)

    def test_probe_with_an_insecure_or_unusable_directory_is_none_and_changes_nothing(self):
        base = self.ws.base
        loose = os.path.join(base, "loose")
        os.mkdir(loose)
        os.chmod(loose, 0o770)
        sticky = os.path.join(base, "sticky")
        os.mkdir(sticky)
        os.chmod(sticky, 0o1700)
        link = os.path.join(base, "link")
        os.symlink(self.ws.session, link)
        plain = os.path.join(base, "plain-file")
        with open(plain, "w") as fh:
            fh.write("x")
        os.chmod(plain, 0o700)
        missing = os.path.join(base, "missing")
        cases = {"mode 0770": loose, "sticky": sticky, "symlink": link, "relative": "session", "file": plain,
                 "missing": missing, "none": None, "bytes": self.ws.session.encode()}
        self.ws.scenario(record="ran.json")
        spy, patch = self.spy_popen()
        with patch:
            for name, directory in cases.items():
                with self.subTest(case=name):
                    self.assertIsNone(q.probe_version(self.facts, directory))
        self.assertEqual(spy.calls, 0)
        self.assertFalse(self.ws.exists("ran.json"))
        self.assertEqual(stat.S_IMODE(os.lstat(loose).st_mode), 0o770)  # never chmod-ed
        self.assertEqual(stat.S_IMODE(os.lstat(sticky).st_mode), 0o1700)
        self.assertFalse(os.path.lexists(missing))  # never created
        self.assertEqual(stat.S_IMODE(os.lstat(self.ws.session).st_mode), 0o700)

    def test_probe_ignores_a_hostile_tmpdir_and_never_asks_tempfile_for_anything(self):
        hostile = private_dir(os.path.join(self.ws.base, "hostile-tmp"))
        with mock.patch.dict(os.environ, {"TMPDIR": hostile, "TEMP": hostile, "TMP": hostile}), \
                mock.patch.object(tempfile, "mkdtemp", side_effect=AssertionError("must not be used")), \
                mock.patch.object(tempfile, "mkstemp", side_effect=AssertionError("must not be used")):
            self.assertEqual(q.probe_version(self.facts, self.ws.session), SENTINEL_VERSION)
        self.assertEqual(os.listdir(hostile), [])
        with mock.patch.dict(os.environ, {"TMPDIR": os.path.join(self.ws.base, "does-not-exist")}):
            self.assertEqual(q.probe_version(self.facts, self.ws.session), SENTINEL_VERSION)

    def test_probe_returns_stdout_only_for_exit_zero(self):
        original = runner_module.OfficialProcessRunner.probe_version

        def quick(runner, timeout_s=1.5):  # a hang is bounded by the 10 s default; shorten it for the test
            return original(runner, timeout_s)

        for name, scenario in (("exit 4", {"exit": 4, "version_stdout": SENTINEL_VERSION}),
                               ("flood", {"flood": {"stream": "out", "bytes": 10000}}),
                               ("hang", {"sleep": 30})):
            with self.subTest(case=name):
                self.ws.scenario(**scenario)
                with mock.patch.object(runner_module.OfficialProcessRunner, "probe_version", quick):
                    self.assertIsNone(q.probe_version(self.facts, self.ws.session))
        self.ws.scenario(version_stdout=SENTINEL_VERSION)
        self.assertEqual(q.probe_version(self.facts, self.ws.session), SENTINEL_VERSION)

    def test_probe_with_a_wrong_hash_pin_executes_nothing(self):
        facts = q.ExecutableFacts(self.ws.exe, 1, "0" * 64)
        self.ws.scenario(record="ran.json")
        spy, patch = self.spy_popen()
        with patch:
            self.assertIsNone(q.probe_version(facts, self.ws.session))
        self.assertEqual(spy.calls, 0)
        self.assertFalse(self.ws.exists("ran.json"))

    def test_probe_with_a_late_spawn_is_bounded_and_cleans_up_the_late_process(self):
        self.ws.scenario(sleep=30)
        original = runner_module.OfficialProcessRunner.probe_version

        def quick(runner, timeout_s=0.5):
            return original(runner, timeout_s)

        spy = SpawnSpy(delay=0.5 + runner_module.CALLER_GRACE_S + 3.0)
        with mock.patch.object(subprocess, "Popen", spy), \
                mock.patch.object(runner_module.OfficialProcessRunner, "probe_version", quick):
            started = time.monotonic()
            self.assertIsNone(q.probe_version(self.facts, self.ws.session))
            self.assertLess(time.monotonic() - started, 0.5 + runner_module.CALLER_GRACE_S + 1.0)
            pid = wait_for_pid(spy)
            self.assertIsNotNone(pid)
            self.assertTrue(wait_reaped(pid))

    def test_qualification_never_creates_chmods_or_deletes_anything(self):
        with open(os.path.join(ROOT, "protonpass_tools", "qualification.py"), "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                names.add(node.id)
            elif isinstance(node, ast.Attribute):
                names.add(node.attr)
            elif isinstance(node, ast.Import):
                names |= {part for alias in node.names for part in alias.name.split(".")}
                names |= {alias.asname for alias in node.names if alias.asname}
            elif isinstance(node, ast.ImportFrom):
                names |= set((node.module or "").split("."))
                names |= {alias.name for alias in node.names}
        for banned in ("tempfile", "shutil", "rmtree", "chmod", "mkdtemp", "unlink", "remove", "rmdir"):
            self.assertNotIn(banned, names)


class EvaluateTests(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace(self)
        self.facts = q.inspect_executable(self.ws.exe)

    def test_match_means_consistent_with_an_unverified_claim_only(self):
        claim = synthetic_claim(self.ws.sha)
        result = q.evaluate(self.facts, SENTINEL_VERSION, PIN_X86, (claim,))
        self.assertEqual((result.status, result.reasons, result.claim, result.live_capability),
                         ("matches_vendor_claim", (), claim, False))
        self.assertIs(result.claim.verified, False)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            result.live_capability = True

    def test_mismatches_are_incompatible_and_unrecognized_input_is_unknown(self):
        claim = synthetic_claim(self.ws.sha)
        cases = {
            "other version": (b"Proton Pass CLI 9.9.9 (abcdef0)\n", PIN_X86, (claim,), "incompatible",
                              ("version_not_claimed",)),
            "other hash": (SENTINEL_VERSION, PIN_X86, (synthetic_claim("0" * 64),), "incompatible",
                           ("sha256_differs_from_claim",)),
            "unparsable": (b"Proton Pass CLI one\n", PIN_X86, (claim,), "unknown", ("version_output_not_recognized",)),
            "old shape": (b"sentinel 1.2.3\n", PIN_X86, (claim,), "unknown", ("version_output_not_recognized",)),
            "none output": (None, PIN_X86, (claim,), "unknown", ("version_output_not_recognized",)),
            "no claim for platform": (SENTINEL_VERSION, ("linux", "aarch64"), (claim,), "unknown",
                                      ("no_claim_for_platform",)),
            "no claims": (SENTINEL_VERSION, PIN_X86, (), "unknown", ("no_claim_for_platform",)),
        }
        for name, (output, pin, claims, status, reasons) in cases.items():
            with self.subTest(case=name):
                result = q.evaluate(self.facts, output, pin, claims)
                self.assertEqual((result.status, result.reasons, result.claim, result.live_capability),
                                 (status, reasons, None, False))

    def test_default_claims_against_the_synthetic_binary_never_match(self):
        result = q.evaluate(self.facts, REAL_VERSION, PIN_X86)
        self.assertEqual((result.status, result.reasons), ("incompatible", ("sha256_differs_from_claim",)))
        self.assertEqual(q.evaluate(self.facts, b"Proton Pass CLI 2.7.0 (8bcac4c)\n", PIN_X86).status, "incompatible")

    def test_the_real_string_with_another_digest_is_incompatible(self):
        facts = q.ExecutableFacts("/synthetic/pass-cli", 1, "1" * 64)
        result = q.evaluate(facts, REAL_VERSION, PIN_X86)
        self.assertEqual((result.status, result.reasons, result.claim, result.live_capability),
                         ("incompatible", ("sha256_differs_from_claim",), None, False))

    def test_a_wrong_version_is_incompatible_even_with_the_claimed_digest(self):
        facts = q.ExecutableFacts("/synthetic/pass-cli", 1, VENDOR_SHA)
        result = q.evaluate(facts, b"Proton Pass CLI 2.5.1 (8bcac4c)\n", PIN_X86)
        self.assertEqual((result.status, result.reasons), ("incompatible", ("version_not_claimed",)))
        self.assertEqual(q.evaluate(facts, b"Proton Pass CLI 2.6.1 (8bcac4c)\n", PIN_X86).status, "incompatible")

    def test_the_vendor_claim_matches_only_its_own_digest_version_and_platform(self):
        facts = q.ExecutableFacts("/synthetic/pass-cli", 1, VENDOR_SHA)  # a pure comparison: nothing is read or run
        result = q.evaluate(facts, REAL_VERSION, PIN_X86, q.VENDOR_CLAIMS)
        self.assertEqual((result.status, result.reasons, result.claim, result.live_capability),
                         ("matches_vendor_claim", (), q.VENDOR_CLAIMS[0], False))
        self.assertEqual(q.evaluate(facts, REAL_VERSION, PIN_X86).status, "matches_vendor_claim")
        self.assertEqual(q.evaluate(facts, REAL_VERSION, ("linux", "aarch64")).status, "unknown")
        # consistency with an unverified claim is not live qualification
        doc = q.describe(facts, result)
        self.assertEqual(doc["official_executable"],
                         {"observed": True, "sha256": VENDOR_SHA, "vendor_claim_match": True, "version_verified": False})
        self.assertEqual(doc["operation_contract"]["status"], "unqualified")
        self.assertIsNone(doc["operation_contract"]["contract"])
        self.assertEqual(doc["operation_contract"]["operations"], [])
        self.assertIs(doc["operation_contract"]["restrictions_proved"], False)

    def test_malformed_real_looking_strings_never_match(self):
        facts = q.ExecutableFacts("/synthetic/pass-cli", 1, VENDOR_SHA)
        for raw in (b"Proton Pass CLI 2.6.0 (8bcac4c)", b"Proton Pass CLI 2.6.0 (8bcac4c)\r\n",
                    b"Proton Pass CLI 2.6.0\n", b"proton pass cli 2.6.0 (8bcac4c)\n"):
            with self.subTest(raw=raw):
                result = q.evaluate(facts, raw, PIN_X86)
                self.assertEqual((result.status, result.reasons), ("unknown", ("version_output_not_recognized",)))

    def test_default_platform_pin_comes_from_this_process(self):
        with mock.patch.object(q.platform, "machine", return_value="x86_64"), mock.patch.object(q.sys, "platform", "linux"):
            self.assertEqual(q.evaluate(self.facts, REAL_VERSION).status, "incompatible")
        with mock.patch.object(q.platform, "machine", return_value="riscv64"):
            self.assertEqual(q.evaluate(self.facts, REAL_VERSION).status, "unknown")


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace(self)
        self.home = private_dir(os.path.join(self.ws.base, "home"))

    def bin_dir(self):
        local = os.path.join(self.home, ".local")
        os.makedirs(os.path.join(local, "bin"), exist_ok=True)
        return os.path.join(local, "bin")

    def test_lstat_only_states_over_exactly_two_fixed_paths(self):
        expected_paths = (os.path.join(self.home, ".local", "bin", "pass-cli"), "/usr/local/bin/pass-cli")
        proposals = q.propose_candidates(self.home)
        self.assertEqual(tuple(p.path for p in proposals), expected_paths)
        self.assertEqual(proposals[0].state, "absent")
        self.assertIn(proposals[1].state, {"absent", "regular_file", "symlink", "other"})
        target = os.path.join(self.bin_dir(), "pass-cli")
        for name, make, state in (
                ("regular", lambda: open(target, "w").close(), "regular_file"),
                ("dangling symlink", lambda: os.symlink(os.path.join(self.home, "nowhere"), target), "symlink"),
                ("directory", lambda: os.mkdir(target), "other")):
            with self.subTest(case=name):
                if os.path.lexists(target):
                    if os.path.isdir(target) and not os.path.islink(target):
                        os.rmdir(target)
                    else:
                        os.unlink(target)
                make()
                proposal = q.propose_candidates(self.home)[0]
                self.assertEqual((proposal.path, proposal.state, proposal.executed), (target, state, False))

    def test_a_path_component_that_is_a_file_makes_the_candidate_absent(self):
        with open(os.path.join(self.home, ".local"), "w") as fh:  # ".local" is a file: lstat gives ENOTDIR
            fh.write("x")
        self.assertEqual(q.propose_candidates(self.home)[0].state, "absent")

    def test_never_hashes_executes_or_names_another_program(self):
        target = os.path.join(self.bin_dir(), "pass-cli")
        shutil.copyfile(self.ws.exe, target)
        os.chmod(target, 0o700)
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("exec")), \
                mock.patch.object(q, "hash_and_stat", side_effect=AssertionError("hash")), \
                mock.patch.object(runner_module, "hash_and_stat", side_effect=AssertionError("hash")), \
                mock.patch.dict(os.environ, {"PATH": os.path.join(self.ws.base, "nowhere")}):
            proposals = q.propose_candidates(self.home)
        self.assertEqual(proposals[0].state, "regular_file")
        self.assertTrue(all(p.executed is False and "proton-cli" not in p.path for p in proposals))
        self.assertEqual(len(proposals), 2)

    def test_home_must_be_an_absolute_normalized_string(self):
        for bad in ("", "relative", self.home + "/", self.home + "/../home", "/a\x00b", None, b"/home", "//x"):
            with self.subTest(home=bad):
                with self.assertRaises(ValueError):
                    q.propose_candidates(bad)


class DescriptorTests(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace(self)

    def assertHonestContract(self, doc):
        contract = doc["operation_contract"]
        self.assertEqual(contract["status"], "unqualified")
        self.assertIsNone(contract["contract"])
        self.assertEqual(contract["operations"], [])
        self.assertIs(contract["restrictions_proved"], False)
        self.assertEqual(contract["error_classes"], [])
        self.assertEqual(sorted(contract["unqualified"]),
                         sorted(["service", "session", "selector", "share_confinement", "list_visibility", "host",
                                 "error_classes", "containment"]))
        runner_part = doc["synthetic_process_runner"]
        self.assertEqual(runner_part, {"implemented": True, "contained": False, "process_group_only": True,
                                       "proven_with_synthetic_executables_only": True})

    def test_default_descriptor(self):
        doc = q.describe()
        self.assertHonestContract(doc)
        self.assertEqual(doc["official_executable"],
                         {"observed": False, "sha256": None, "vendor_claim_match": False, "version_verified": False})
        self.assertEqual(set(doc), {"synthetic_process_runner", "official_executable", "operation_contract"})
        json.dumps(doc)  # plain data

    def test_a_match_computed_for_another_digest_is_not_attributed_to_these_facts(self):
        matched = q.evaluate(q.ExecutableFacts("/synthetic/a", 1, "a" * 64), SENTINEL_VERSION, PIN_X86,
                             (synthetic_claim("a" * 64),))
        self.assertEqual(matched.status, "matches_vendor_claim")
        other = q.ExecutableFacts("/synthetic/b", 1, "b" * 64)
        doc = q.describe(other, matched)  # the compatibility belongs to a different executable
        self.assertIs(doc["official_executable"]["vendor_claim_match"], False)
        self.assertEqual(doc["official_executable"]["sha256"], "b" * 64)
        same = q.describe(q.ExecutableFacts("/synthetic/a", 1, "a" * 64), matched)
        self.assertIs(same["official_executable"]["vendor_claim_match"], True)

    def test_a_vendor_claim_match_never_makes_the_contract_or_version_qualified(self):
        facts = q.inspect_executable(self.ws.exe)
        compat = q.evaluate(facts, SENTINEL_VERSION, PIN_X86, (synthetic_claim(self.ws.sha),))
        self.assertEqual(compat.status, "matches_vendor_claim")
        self.assertIs(compat.live_capability, False)
        doc = q.describe(facts, compat)
        self.assertHonestContract(doc)
        self.assertEqual(doc["official_executable"],
                         {"observed": True, "sha256": self.ws.sha, "vendor_claim_match": True, "version_verified": False})
        unknown = q.describe(facts, q.evaluate(facts, b"???", PIN_X86, (synthetic_claim(self.ws.sha),)))
        self.assertIs(unknown["official_executable"]["vendor_claim_match"], False)
        self.assertHonestContract(unknown)

    def test_a_match_without_facts_is_not_reported_as_observed(self):
        compat = q.Compatibility("matches_vendor_claim", (), q.VENDOR_CLAIMS[0])
        doc = q.describe(None, compat)
        self.assertEqual(doc["official_executable"],
                         {"observed": False, "sha256": None, "vendor_claim_match": False, "version_verified": False})
        self.assertHonestContract(doc)

    def test_descriptor_is_a_fresh_plain_dict_each_time(self):
        first = q.describe()
        first["operation_contract"]["operations"].append("read.login")
        self.assertEqual(q.describe()["operation_contract"]["operations"], [])


if __name__ == "__main__":
    unittest.main()
