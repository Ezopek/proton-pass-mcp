"""Process-runner tests, part 2: construction, spawning and the filesystem-session adapter path.

Moved verbatim (complete classes, unchanged method bodies) out of process_tests/test_runner.py so that every test module
stays within the review size limit (98304 raw bytes per file; the original module was 98903). Shared fixtures, helpers and the ``RunnerCase`` base stay in ``test_runner``; they are
referenced through the module ``shared`` or imported by name (non-test helpers only, so no concrete TestCase is imported
and collected twice). Test identities changed only by the module: ``process_tests.test_runner.<Class>.<method>`` became
``process_tests.test_runner_spawn.<Class>.<method>`` for the three classes below.

Nothing here executes the official CLI or touches an account; every executable is a copy of
process_tests/fixtures/sentinel.py. These are synthetic proofs of the host process boundary, not of the official binary.
"""

import json
import math
import os
import shutil
import stat
import subprocess
import threading
import time
import traceback
import unittest
from types import SimpleNamespace
from unittest import mock

from process_tests import test_runner as shared
from process_tests.test_runner import (
    LISTING_ROW, SECRET, SENTINEL, is_dead, load_note_fixtures, make_spec, note_item, parts, pid_state, private_dir,
    synthetic_contract, view_argv,
)
from protonpass_tools import runner as runner_module
from protonpass_tools.contracts import PortRequest, SummaryRecord
from protonpass_tools.pass_cli import PassCliAdapter, ProcessSpec
from protonpass_tools.runner import (
    OfficialProcessRunner, RunnerConfigError, check_executable_file, check_private_directory, sha256_file,
)


# -- construction and path rules ------------------------------------------------------------------------
class ConstructionTests(shared.RunnerCase):
    def test_valid_runner_and_constant_repr(self):
        self.assertEqual(repr(self.runner), "OfficialProcessRunner()")
        self.assertNotIn(self.ws.base, repr(self.runner))

    def assertConfigError(self, call):
        with self.assertRaises(RunnerConfigError) as cm:
            call()
        code = cm.exception.code
        self.assertRegex(code, r"^[a-z_]+$")
        self.assertEqual(str(cm.exception), code)
        self.assertNotIn(self.ws.base, str(cm.exception) + repr(cm.exception))
        return code

    def test_invalid_session_directories_are_rejected_not_repaired(self):
        base = self.ws.base
        link = os.path.join(base, "link")
        os.symlink(self.ws.session, link)
        loose = os.path.join(base, "loose")
        os.mkdir(loose)
        os.chmod(loose, 0o770)
        readable = os.path.join(base, "readable")
        os.mkdir(readable)
        os.chmod(readable, 0o750)
        notdir = os.path.join(base, "file")
        with open(notdir, "w") as fh:
            fh.write("x")
        os.chmod(notdir, 0o700)
        sticky = os.path.join(base, "sticky")
        os.mkdir(sticky)
        os.chmod(sticky, 0o1700)  # exactly 0700 is required: no sticky/setgid/setuid bit either
        cases = {
            "sticky bit": sticky,
            "symlink": link, "mode 0770": loose, "mode 0750": readable, "relative": "session",
            "dotdot": self.ws.session + "/../session", "trailing slash": self.ws.session + "/", "file": notdir,
            "missing": os.path.join(base, "missing"), "empty": "", "none": None, "bytes": self.ws.session.encode(),
            "nul": self.ws.session + "\x00", "double slash": "/" + self.ws.session,
        }
        for name, path in cases.items():
            with self.subTest(case=name):
                self.assertConfigError(lambda: OfficialProcessRunner(self.ws.exe, path, self.ws.sha))
        self.assertEqual(stat.S_IMODE(os.lstat(loose).st_mode), 0o770)  # never chmod-ed
        self.assertEqual(stat.S_IMODE(os.lstat(readable).st_mode), 0o750)

    def test_session_directory_ancestor_writability_rules(self):
        outer = private_dir(os.path.join(self.ws.base, "outer"))
        inner = private_dir(os.path.join(outer, "inner"))
        check_private_directory(inner)
        # group- or other-writable without the sticky bit: always rejected. A group that happens to equal the caller's
        # effective group is NOT proof of a private group (other members could swap the path after the hash check).
        for mode in (0o720, 0o770, 0o702, 0o707, 0o777):
            with self.subTest(mode=oct(mode)):
                os.chmod(outer, mode)
                self.assertEqual(self.assertConfigError(lambda: check_private_directory(inner)), "ancestor_writable")
        os.chmod(outer, 0o1777)  # sticky world-writable (/tmp-like): accepted
        check_private_directory(inner)
        os.chmod(outer, 0o755)  # not writable by anyone else: accepted
        check_private_directory(inner)
        os.chmod(outer, 0o700)

    def test_config_errors_carry_no_chained_path_in_tracebacks(self):
        missing = os.path.join(self.ws.base, "missing-" + SECRET)
        for call in (lambda: check_private_directory(missing), lambda: sha256_file(missing),
                     lambda: check_executable_file(missing)):
            with self.assertRaises(RunnerConfigError) as cm:
                call()
            text = "".join(traceback.format_exception(cm.exception))
            self.assertNotIn(SECRET, text)
            self.assertNotIn(self.ws.base, text)

    def test_a_foreign_owner_of_the_session_directory_is_refused(self):
        with mock.patch.object(runner_module.os, "geteuid", return_value=os.geteuid() + 1):  # the directory looks foreign-owned
            self.assertEqual(self.assertConfigError(lambda: check_private_directory(self.ws.session)),
                             "session_directory_unusable")

    def test_a_foreign_owner_of_the_executable_is_refused(self):
        euid = os.geteuid()
        real = os.lstat(self.ws.exe)
        foreign = SimpleNamespace(st_mode=real.st_mode, st_uid=euid + 1, st_gid=real.st_gid)  # neither the euid nor root
        self.assertEqual(self.assertConfigError(lambda: runner_module._check_executable_stat(foreign)),
                         "executable_unusable")
        runner_module._check_executable_stat(SimpleNamespace(st_mode=real.st_mode, st_uid=0, st_gid=real.st_gid))  # root is fine

    def assertCodeOnly(self, exc):
        """The exception object itself carries a code and nothing else: no cause, no context, no raw OSError."""
        self.assertIs(type(exc), RunnerConfigError)
        self.assertEqual(exc.args, (exc.code,))
        self.assertIsNone(exc.__cause__)
        self.assertIsNone(exc.__context__)

    def test_public_config_errors_have_no_raw_exception_in_their_chain(self):
        missing = os.path.join(self.ws.base, "missing-" + SECRET)
        calls = {
            "check_private_directory": lambda: check_private_directory(missing),
            "check_executable_file": lambda: check_executable_file(missing),
            "sha256_file": lambda: sha256_file(missing),
            "hash_and_stat": lambda: runner_module.hash_and_stat(missing),
            "hash_and_stat on a directory": lambda: runner_module.hash_and_stat(self.ws.bin),
            "unreal path": lambda: check_private_directory(self.ws.session + "/../session"),
            "constructor with a missing executable":
                lambda: OfficialProcessRunner(missing, self.ws.session, self.ws.sha),
            "constructor with a missing session":
                lambda: OfficialProcessRunner(self.ws.exe, missing, self.ws.sha),
        }
        for name, call in calls.items():
            with self.subTest(case=name):
                with self.assertRaises(RunnerConfigError) as cm:
                    call()
                self.assertCodeOnly(cm.exception)
        with mock.patch.object(os, "pidfd_open", side_effect=OSError(SECRET)):
            with self.assertRaises(RunnerConfigError) as cm:
                OfficialProcessRunner(self.ws.exe, self.ws.session, self.ws.sha)
        self.assertCodeOnly(cm.exception)

    def test_runtime_failure_of_pidfd_open_makes_the_platform_unsupported(self):
        with mock.patch.object(os, "pidfd_open", side_effect=OSError(SECRET)):
            code = self.assertConfigError(lambda: OfficialProcessRunner(self.ws.exe, self.ws.session, self.ws.sha))
        self.assertEqual(code, "unsupported_platform")
        self.assertNotIn(SECRET, code)

    def test_a_processspec_subclass_is_refused(self):
        class Sub(ProcessSpec):
            pass

        spec = make_spec(self.ws)
        sub = Sub(spec.argv, spec.session_directory, spec.stdout_limit, spec.stderr_limit, spec.timeout_s)
        self.assertRefused(self.runner.run(sub))
        self.assertEqual(self.runner.run(spec).termination, "exited")

    def test_invalid_executables_are_rejected(self):
        base = self.ws.base
        link = os.path.join(base, "exe-link")
        os.symlink(self.ws.exe, link)
        writable = os.path.join(self.ws.bin, "writable")
        shutil.copyfile(SENTINEL, writable)
        os.chmod(writable, 0o702)
        own_group = os.path.join(self.ws.bin, "own-group")
        shutil.copyfile(SENTINEL, own_group)
        os.chmod(own_group, 0o770)
        plain = os.path.join(self.ws.bin, "plain")
        shutil.copyfile(SENTINEL, plain)
        os.chmod(plain, 0o600)
        setuid = os.path.join(self.ws.bin, "setuid")
        shutil.copyfile(SENTINEL, setuid)
        os.chmod(setuid, 0o4700)  # a setuid binary is never run
        cases = {
            "setuid": setuid, "relative": "sentinel", "symlink": link, "other writable": writable, "not executable": plain,
            "missing": os.path.join(self.ws.bin, "missing"), "directory": self.ws.bin, "none": None,
            "unnormalized": self.ws.bin + "/./sentinel", "dotdot": self.ws.bin + "/../bin/sentinel",
        }
        for name, path in cases.items():
            with self.subTest(case=name):
                self.assertConfigError(lambda: OfficialProcessRunner(path, self.ws.session, self.ws.sha))
        for mode in (0o720, 0o770, 0o702, 0o707, 0o777):
            with self.subTest(bin_mode=oct(mode)):
                os.chmod(self.ws.bin, mode)
                self.assertEqual(self.assertConfigError(lambda: check_executable_file(self.ws.exe)), "ancestor_writable")
        os.chmod(self.ws.bin, 0o700)
        check_executable_file(self.ws.exe)
        # a group-writable executable is rejected even when the group equals the caller's effective group
        self.assertEqual(self.assertConfigError(lambda: check_executable_file(own_group)), "executable_mode")
        os.chmod(own_group, 0o750)
        check_executable_file(own_group)  # group-readable/executable but not writable: accepted

    def test_invalid_pins_and_max_timeouts_are_rejected(self):
        for pin in ("", "A" * 64, "a" * 63, "a" * 65, None, b"a" * 64, "g" * 64):
            with self.subTest(pin=pin):
                self.assertConfigError(lambda: OfficialProcessRunner(self.ws.exe, self.ws.session, pin))
        for bad in (0, -1, math.nan, math.inf, True, "1", None, 10 ** 400, 3601.0):
            with self.subTest(max_timeout=bad):
                self.assertConfigError(
                    lambda: OfficialProcessRunner(self.ws.exe, self.ws.session, self.ws.sha, max_timeout_s=bad))

    def test_key_provider_is_keyword_only_and_accepts_only_none_or_the_exact_string_fs(self):
        class FsString(str):
            pass

        for good in (None, "fs"):
            with self.subTest(good=good):
                self.assertEqual(repr(OfficialProcessRunner(self.ws.exe, self.ws.session, self.ws.sha,
                                                            key_provider=good)), "OfficialProcessRunner()")
        bad_values = {"upper": "FS", "padded": "fs ", "empty": "", "env": "env", "keyring": "keyring", "nul": "fs\x00",
                      "secret": SECRET, "true": True, "false": False, "zero": 0, "one": 1, "bytes": b"fs",
                      "list": ["fs"], "object": object(), "str subclass": FsString("fs"), "float": 1.5}
        for name, bad in bad_values.items():
            with self.subTest(case=name):
                with self.assertRaises(RunnerConfigError) as cm:
                    OfficialProcessRunner(self.ws.exe, self.ws.session, self.ws.sha, key_provider=bad)
                exc = cm.exception
                self.assertEqual(exc.code, "key_provider_invalid")
                self.assertEqual(str(exc), "key_provider_invalid")
                self.assertIsNone(exc.__cause__)
                self.assertIsNone(exc.__context__)
                self.assertNotIn(SECRET, str(exc) + repr(exc))
        with self.assertRaises(TypeError):  # keyword-only: never reachable positionally
            OfficialProcessRunner(self.ws.exe, self.ws.session, self.ws.sha, 300.0, "fs")

    def test_key_provider_is_checked_before_any_filesystem_work_hashing_or_spawn(self):
        def forbidden(*args, **kwargs):
            raise AssertionError("reached after an invalid key_provider")

        with mock.patch.object(subprocess, "Popen", forbidden), \
                mock.patch.object(runner_module, "check_executable_file", forbidden), \
                mock.patch.object(runner_module, "check_private_directory", forbidden), \
                mock.patch.object(runner_module, "hash_and_stat", forbidden):
            # the invalid key_provider also wins over an invalid pin and an invalid maximum timeout
            code = self.assertConfigError(lambda: OfficialProcessRunner(
                self.ws.exe, self.ws.session, "not-a-pin", max_timeout_s=-1, key_provider="env"))
        self.assertEqual(code, "key_provider_invalid")
        self.assertEqual(self.assertConfigError(lambda: OfficialProcessRunner(
            self.ws.exe, self.ws.session, "not-a-pin", key_provider=None)), "pin_invalid")  # the old order is unchanged

    def test_sha256_file_streams_and_never_follows_symlinks(self):
        self.assertEqual(sha256_file(self.ws.exe), self.ws.sha)
        link = os.path.join(self.ws.bin, "to-exe")
        os.symlink(self.ws.exe, link)
        self.assertConfigError(lambda: sha256_file(link))


# -- the process boundary -----------------------------------------------------------------------------------
class RunTests(shared.RunnerCase):
    def test_success_returns_exact_bytes_and_is_never_contained(self):
        payload = b"\x00\xff value \r\n\n\xc3\xa9"
        self.ws.scenario(stdout=payload, stderr=b"warn\n", exit=0)
        outcome = self.run_spec()
        self.assertEqual(parts(outcome), ("exited", 0, payload, b"warn\n", False))
        self.assertNotIn("value", repr(outcome))  # output is not in repr

    def test_nonzero_and_signal_exits_are_exited_with_that_code(self):
        self.ws.scenario(exit=3, stderr=b"E\n")
        self.assertEqual(parts(self.run_spec()), ("exited", 3, b"", b"E\n", False))
        self.ws.scenario(signal=9)
        outcome = self.run_spec()
        self.assertEqual((outcome.termination, outcome.exit_code, outcome.contained), ("exited", -9, False))

    def test_default_scenario_echoes_the_item_id(self):
        outcome = self.run_spec(argv=view_argv(self.ws.exe, item="a/b+c=d:e~f._-"))
        self.assertEqual(parts(outcome), ("exited", 0, b"VAL:a/b+c=d:e~f._-\n", b"", False))
        outcome = self.run_spec(argv=view_argv(self.ws.exe, item="-dash", share="-S"))
        self.assertEqual(outcome.stdout, b"VAL:-dash\n")
        outcome = self.run_spec(argv=view_argv(self.ws.exe, item="x" * 512, tail="--output=json"))
        self.assertEqual(outcome.stdout, b"VAL:" + b"x" * 512 + b"\n")

    def test_overflow_is_limit_and_never_exited(self):
        cases = {
            "stdout": (dict(stream="out", bytes=70000), dict(stdout_limit=1000)),
            "stderr": (dict(stream="err", bytes=70000), dict(stderr_limit=1000)),
            "both": (dict(stream="both", bytes=70000), dict(stdout_limit=1000, stderr_limit=1000)),
            "large": (dict(stream="out", bytes=3 << 20), dict(stdout_limit=1 << 20)),
        }
        for name, (flood, limits) in cases.items():
            with self.subTest(case=name):
                self.ws.scenario(flood=flood, record="rec.json")
                started = time.monotonic()
                outcome = self.run_spec(**limits)
                self.assertLess(time.monotonic() - started, 8.0)
                self.assertEqual((outcome.termination, outcome.exit_code, outcome.contained), ("limit", None, False))
                self.assertLessEqual(len(outcome.stdout), limits.get("stdout_limit", 1 << 20) + 1)
                self.assertLessEqual(len(outcome.stderr), limits.get("stderr_limit", 1 << 16) + 1)
                self.assertTrue(is_dead(self.ws.read_json("rec.json")["pid"]))

    def test_exact_limit_boundary(self):
        for stream, key in (("stdout", "stdout_limit"), ("stderr", "stderr_limit")):
            for size, expected in ((99, "exited"), (100, "exited"), (101, "limit")):
                with self.subTest(stream=stream, size=size):
                    self.ws.scenario(**{stream: b"y" * size})
                    outcome = self.run_spec(**{key: 100})
                    self.assertEqual(outcome.termination, expected)
                    if expected == "exited":
                        self.assertEqual(len(getattr(outcome, stream)), size)
        self.ws.scenario()
        self.assertEqual(self.run_spec(stdout_limit=0, stderr_limit=0).termination, "exited")
        self.ws.scenario(stdout=b"z")
        self.assertEqual(self.run_spec(stdout_limit=0).termination, "limit")

    def test_hang_times_out_within_the_deadline_plus_bounded_reap(self):
        self.ws.scenario(sleep=30, record="rec.json",
                         children=[{"kind": "closed", "pidfile": "child.json"}])
        started = time.monotonic()
        outcome = self.run_spec(timeout_s=1.5)
        elapsed = time.monotonic() - started
        self.assertEqual((outcome.termination, outcome.exit_code, outcome.contained), ("timeout", None, False))
        self.assertLess(elapsed, 1.5 + 2.5)
        self.assertTrue(is_dead(self.ws.read_json("rec.json")["pid"]))
        self.assertTrue(is_dead(self.ws.read_json("child.json")["pid"]))  # same group: killed with the leader

    def test_pipe_holder_gets_a_short_finite_drain_grace_then_timeout(self):
        self.ws.scenario(stdout=b"partial", children=[{"kind": "hold", "pidfile": "child.json"}])
        started = time.monotonic()
        outcome = self.run_spec(timeout_s=20.0)
        elapsed = time.monotonic() - started
        self.assertEqual((outcome.termination, outcome.exit_code, outcome.contained), ("timeout", None, False))
        self.assertLess(elapsed, 6.0)
        self.assertTrue(is_dead(self.ws.read_json("child.json")["pid"]))

    def test_descendant_that_closed_its_pipes_is_killed_after_a_normal_exit(self):
        self.ws.scenario(stdout=b"ok\n", children=[{"kind": "closed", "pidfile": "child.json"}])
        outcome = self.run_spec()
        self.assertEqual(parts(outcome), ("exited", 0, b"ok\n", b"", False))
        child = self.ws.read_json("child.json")
        self.assertTrue(is_dead(child["pid"]))

    def test_setsid_escapee_survives_and_containment_stays_false(self):
        self.ws.scenario(record="rec.json", stdout=b"ok\n",
                         children=[{"kind": "setsid", "pidfile": "child.json", "lifetime": 60}])
        outcome = self.run_spec()
        child = self.ws.read_json("child.json")
        self.addCleanup(self._kill, child["pid"])
        self.assertEqual(parts(outcome), ("exited", 0, b"ok\n", b"", False))  # residual: documented, not contained
        self.assertEqual(child["sid"], child["pid"])
        self.assertNotEqual(child["pgid"], self.ws.read_json("rec.json")["pgid"])
        self.assertNotIn(pid_state(child["pid"]), (None, "Z"))

    @staticmethod
    def _kill(pid):
        try:
            os.kill(pid, 9)
        except OSError:
            pass

    def test_exception_during_supervision_still_kills_and_reaps_the_group(self):
        self.ws.scenario(sleep=30)
        seen = []
        real_popen = subprocess.Popen

        def spy(*args, **kwargs):
            proc = real_popen(*args, **kwargs)
            seen.append(proc.pid)
            return proc

        with mock.patch.object(subprocess, "Popen", spy), mock.patch.object(
                runner_module.selectors, "DefaultSelector", side_effect=RuntimeError(SECRET)):
            outcome = self.run_spec()
        # the process did start, so it is reported as lost ("timeout"), never as "spawn_failed" (nothing ran)
        self.assertEqual(parts(outcome), ("timeout", None, b"", b"", False))
        self.assertEqual(len(seen), 1)
        self.assertIsNone(pid_state(seen[0]))  # killed and reaped, not left as a zombie

    def test_child_environment_is_exactly_three_keys_with_a_hostile_parent_environment(self):
        ambient = {"PROTON_PASS_KEY_PROVIDER": "env", "PROTON_PASS_ENCRYPTION_KEY": SECRET, "PASS_LOG_LEVEL": "trace",
                   "HTTP_PROXY": "http://127.0.0.1:1", "SSH_AUTH_SOCK": "/nonexistent", "XDG_RUNTIME_DIR": "/nonexistent",
                   "XDG_CONFIG_HOME": "/nonexistent", "PROTON_PASS_SESSION_DIR": "/nonexistent", "HOME": "/nonexistent",
                   "LD_PRELOAD": "/nonexistent", "PATH": "/nonexistent"}
        self.ws.scenario(record="rec.json")
        with mock.patch.dict(os.environ, ambient):
            outcome = self.run_spec()
        self.assertEqual(outcome.termination, "exited")
        record = self.ws.read_json("rec.json")
        sd = self.ws.session
        self.assertEqual(record["env"], {"PROTON_PASS_SESSION_DIR": sd, "PASS_LOG_LEVEL": "off", "HOME": sd})
        self.assertEqual(record["argv"][1:], list(view_argv(self.ws.exe))[1:])
        self.assertEqual(record["cwd"], "/")
        self.assertEqual(record["stdin"], "")  # stdin is closed (/dev/null): immediate EOF
        self.assertEqual(record["fds"], [])  # nothing inherited beyond 0, 1, 2
        self.assertEqual((record["pgid"], record["sid"]), (record["pid"], record["pid"]))  # own session and group
        self.assertNotEqual(record["pgid"], os.getpgrp())

    HOSTILE_AMBIENT = {"PROTON_PASS_KEY_PROVIDER": "env", "PROTON_PASS_ENCRYPTION_KEY": SECRET,
                       "PASS_LOG_LEVEL": "trace", "RUST_LOG": "trace", "PROTON_PASS_NO_UPDATE_CHECK": "0",
                       "PROTON_PASS_DISABLE_TELEMETRY": "0", "HTTP_PROXY": "http://127.0.0.1:1",
                       "HTTPS_PROXY": "http://127.0.0.1:1", "SSH_AUTH_SOCK": "/nonexistent",
                       "XDG_RUNTIME_DIR": "/nonexistent", "XDG_CONFIG_HOME": "/nonexistent",
                       "PROTON_PASS_SESSION_DIR": "/nonexistent", "HOME": "/nonexistent",
                       "LD_PRELOAD": "/nonexistent", "PATH": "/nonexistent"}

    def fs_runner(self, **kw):
        return OfficialProcessRunner(self.ws.exe, self.ws.session, self.ws.sha, key_provider="fs", **kw)

    def test_explicit_none_key_provider_keeps_the_three_key_environment(self):
        runner = OfficialProcessRunner(self.ws.exe, self.ws.session, self.ws.sha, key_provider=None)
        self.ws.scenario(record="rec.json")
        with mock.patch.dict(os.environ, self.HOSTILE_AMBIENT):
            outcome = runner.run(make_spec(self.ws))
        self.assertEqual(outcome.termination, "exited")
        sd = self.ws.session
        self.assertEqual(self.ws.read_json("rec.json")["env"],
                         {"PROTON_PASS_SESSION_DIR": sd, "PASS_LOG_LEVEL": "off", "HOME": sd})

    def test_filesystem_session_mode_child_environment_is_exactly_seven_fixed_keys(self):
        self.ws.scenario(record="rec.json")
        with mock.patch.dict(os.environ, self.HOSTILE_AMBIENT):
            outcome = self.fs_runner().run(make_spec(self.ws))
        self.assertEqual(outcome.termination, "exited")
        record = self.ws.read_json("rec.json")
        sd = self.ws.session
        self.assertEqual(record["env"], {
            "PROTON_PASS_SESSION_DIR": sd, "PASS_LOG_LEVEL": "off", "HOME": sd, "PROTON_PASS_KEY_PROVIDER": "fs",
            "PROTON_PASS_NO_UPDATE_CHECK": "1", "PROTON_PASS_DISABLE_TELEMETRY": "1", "RUST_LOG": "off"})
        self.assertNotIn(SECRET, json.dumps(record["env"]))
        self.assertEqual(record["argv"][1:], list(view_argv(self.ws.exe))[1:])  # argv is unchanged and carries no mode
        self.assertEqual((record["cwd"], record["stdin"], record["fds"]), ("/", "", []))
        self.assertEqual((record["pgid"], record["sid"]), (record["pid"], record["pid"]))

    def test_filesystem_session_mode_keeps_the_process_semantics(self):
        runner = self.fs_runner()
        payload = b"\x00\xff value \r\n\n\xc3\xa9"
        with self.subTest(case="success"):
            self.ws.scenario(stdout=payload, stderr=b"warn\n", exit=0)
            self.assertEqual(parts(runner.run(make_spec(self.ws))), ("exited", 0, payload, b"warn\n", False))
        with self.subTest(case="non-zero exit"):
            self.ws.scenario(exit=3, stderr=b"E\n")
            self.assertEqual(parts(runner.run(make_spec(self.ws))), ("exited", 3, b"", b"E\n", False))
        with self.subTest(case="output limit"):
            self.ws.scenario(flood=dict(stream="out", bytes=70000), record="rec.json")
            outcome = runner.run(make_spec(self.ws, stdout_limit=1000))
            self.assertEqual((outcome.termination, outcome.exit_code, outcome.contained), ("limit", None, False))
            self.assertTrue(is_dead(self.ws.read_json("rec.json")["pid"]))
        with self.subTest(case="timeout kills the group"):  # the same bound as the default-mode hang test
            self.ws.scenario(sleep=30, record="rec.json", children=[{"kind": "closed", "pidfile": "child.json"}])
            started = time.monotonic()
            outcome = runner.run(make_spec(self.ws, timeout_s=1.5))
            self.assertEqual((outcome.termination, outcome.exit_code, outcome.contained), ("timeout", None, False))
            self.assertLess(time.monotonic() - started, 1.5 + 2.5)
            self.assertTrue(is_dead(self.ws.read_json("rec.json")["pid"]))
            self.assertTrue(is_dead(self.ws.read_json("child.json")["pid"]))
        with self.subTest(case="argv allow-list"):
            self.assertRefused(runner.run(make_spec(self.ws, argv=(self.ws.exe, "auth", "login"))))
        with self.subTest(case="session binding"):
            self.assertRefused(runner.run(make_spec(self.ws, session=self.ws.base)))

    def test_filesystem_session_mode_probe_version(self):
        self.ws.scenario(version_stdout=b"Proton Pass CLI 1.2.3 (abcdef0)\n", record="rec.json")
        outcome = self.fs_runner().probe_version()
        self.assertEqual(parts(outcome), ("exited", 0, b"Proton Pass CLI 1.2.3 (abcdef0)\n", b"", False))
        record = self.ws.read_json("rec.json")
        self.assertEqual(record["argv"], [self.ws.exe, "--version"])
        self.assertEqual(record["env"]["PROTON_PASS_KEY_PROVIDER"], "fs")
        self.assertEqual(len(record["env"]), 7)

    def test_neither_the_spec_nor_the_mode_flag_can_choose_environment_names_or_values(self):
        with self.assertRaises(TypeError):
            ProcessSpec(view_argv(self.ws.exe), self.ws.session, 1000, 1000, 5.0, {"PROTON_PASS_KEY_PROVIDER": "env"})
        with self.assertRaises(TypeError):
            ProcessSpec(view_argv(self.ws.exe), self.ws.session, 1000, 1000, 5.0, env={"X": SECRET})
        self.ws.scenario(record="rec.json")
        self.assertEqual(self.runner.run(make_spec(self.ws)).termination, "exited")  # the default runner stays legacy
        self.assertEqual(len(self.ws.read_json("rec.json")["env"]), 3)
        # the mode is a private flag (not a mapping): even a hostile value rebinding it can only switch between the two
        # fixed environments, never add a name or a value (an in-process holder of the object is inside the trust boundary)
        runner = self.fs_runner()
        runner._fs_session = {"PROTON_PASS_ENCRYPTION_KEY": SECRET}
        self.assertEqual(runner.run(make_spec(self.ws)).termination, "exited")
        env = self.ws.read_json("rec.json")["env"]
        self.assertEqual(sorted(env), sorted(["PROTON_PASS_SESSION_DIR", "PASS_LOG_LEVEL", "HOME", "PROTON_PASS_KEY_PROVIDER",
                                              "PROTON_PASS_NO_UPDATE_CHECK", "PROTON_PASS_DISABLE_TELEMETRY", "RUST_LOG"]))
        self.assertNotIn(SECRET, json.dumps(env))

    def test_child_has_no_network_real_home_or_keyctl(self):
        self.ws.scenario(record="rec.json", probe=["udp", "dns", "home", "keyctl"],
                         real_home=os.environ["PPT_REAL_HOME"])
        self.assertEqual(self.run_spec().termination, "exited")
        probes = self.ws.read_json("rec.json")["probes"]
        self.assertEqual((probes["udp"], probes["dns"], probes["home"]), ("denied", "denied", "absent"))
        self.assertTrue(probes["keyctl"]["eperm"])

    def test_concurrent_calls_on_one_runner_never_mix_values(self):
        results = {}

        def work(i):
            results[i] = self.run_spec(argv=view_argv(self.ws.exe, item="I-%d" % i))

        for _round in range(2):
            results.clear()
            threads = [threading.Thread(target=work, args=(i,)) for i in range(12)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(60)
            for i in range(12):
                self.assertEqual(parts(results[i]), ("exited", 0, b"VAL:I-%d\n" % i, b"", False))

    def test_wrong_timeout_budget_is_enforced_per_runner_maximum(self):
        short = OfficialProcessRunner(self.ws.exe, self.ws.session, self.ws.sha, max_timeout_s=2.0)
        self.assertRefused(short.run(make_spec(self.ws, timeout_s=3.0)))
        self.assertEqual(short.run(make_spec(self.ws, timeout_s=2.0)).termination, "exited")

    def test_probe_version_runs_only_the_version_argv_with_small_limits(self):
        self.ws.scenario(version_stdout=b"Proton Pass CLI 1.2.3 (abcdef0)\n", record="rec.json")
        outcome = self.runner.probe_version()
        self.assertEqual(parts(outcome), ("exited", 0, b"Proton Pass CLI 1.2.3 (abcdef0)\n", b"", False))
        self.assertEqual(self.ws.read_json("rec.json")["argv"], [self.ws.exe, "--version"])
        self.ws.scenario(version_stdout=b"v" * 4097)
        self.assertEqual(self.runner.probe_version().termination, "limit")
        for bad in (0, -1, math.nan, True, None, "1", 301):
            with self.subTest(timeout=bad):
                self.assertRefused(self.runner.probe_version(bad))

    def test_no_sentinel_in_repr_exception_text_or_logs(self):
        self.ws.scenario(stdout=SECRET.encode(), stderr=SECRET.encode(), exit=1)
        outcome = self.run_spec()
        self.assertNotIn(SECRET, repr(outcome) + repr(self.runner) + str(self.runner))
        self.assertEqual(outcome.stdout, SECRET.encode())  # carried only in the byte fields
        with mock.patch.object(runner_module.selectors, "DefaultSelector", side_effect=RuntimeError(SECRET)):
            refused = self.run_spec()
        self.assertNotIn(SECRET, repr(refused))
        self.assertEqual(self.log_handler.records, [])


class FilesystemSessionModeAdapterTests(shared.RunnerCase):
    """The same adapter paths as above with the explicit ``key_provider="fs"`` opt-in (synthetic executable only)."""

    def setUp(self):
        super().setUp()
        self.runner = OfficialProcessRunner(self.ws.exe, self.ws.session, self.ws.sha, key_provider="fs")
        self.adapter = PassCliAdapter(self.runner)
        self.contract = synthetic_contract()
        self.fixtures = load_note_fixtures()

    def request(self, role):
        stdout_budget = {"discovery": 8 << 20, "read": 1 << 20, "note": 1 << 20}[role]  # CHANGED: a read is a JSON document
        return PortRequest(self.contract, role, self.ws.exe, self.ws.session, "S-1",
                           None if role == "discovery" else "I-1",
                           "login.password" if role == "read" else "note.body" if role == "note" else None,
                           stdout_budget, 64 * 1024, 10.0, "V-1" if role in ("read", "note") else None)

    def test_selected_value_discovery_with_empty_folders_and_note_succeed(self):
        login_doc = self.fixtures.render(self.fixtures.item_details(
            note_item(item_type="login", values={"password": "  pw\r\n"}), "S-1", "V-1"))
        self.ws.scenario(stdout=login_doc, record="rec.json")
        result = self.adapter.execute(self.request("read"))
        self.assertEqual((result.completion, result.termination, result.contained, result.value),
                         ("qualified_success", "exited", False, "  pw\r\n"))
        self.assertEqual(self.ws.read_json("rec.json")["env"]["PROTON_PASS_KEY_PROVIDER"], "fs")
        self.ws.scenario(stdout=json.dumps({"items": [LISTING_ROW], "folders": []}).encode("utf-8"))
        result = self.adapter.execute(self.request("discovery"))
        self.assertEqual((result.completion, result.listing_complete), ("qualified_success", True))
        self.assertEqual(result.records, (SummaryRecord("I-1", "S-1", "V-1", "active", "login", "Héllo ✓"),))
        doc = self.fixtures.render(self.fixtures.item_details(note_item(note="héllo\r\nline2"), "S-1", "V-1"))
        self.ws.scenario(stdout=doc)
        result = self.adapter.execute(self.request("note"))
        self.assertEqual((result.completion, result.value), ("qualified_success", "héllo\r\nline2"))

    def test_nonempty_folders_and_bad_output_stay_malformed_in_this_mode(self):
        for name, stdout in (("nonempty folders", json.dumps({"items": [], "folders": [{"id": "F-1"}]}).encode()),
                             ("garbage", b"not json")):
            with self.subTest(case=name):
                self.ws.scenario(stdout=stdout)
                result = self.adapter.execute(self.request("discovery"))
                self.assertEqual((result.completion, result.records), ("malformed", None))


if __name__ == "__main__":
    unittest.main()
