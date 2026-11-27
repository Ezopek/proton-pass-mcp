"""Process-runner tests: real processes, synthetic executable, bwrap sandbox only (see process_tests/__init__.py).

Nothing here executes the official CLI or touches an account; every executable is a copy of
process_tests/fixtures/sentinel.py. These are synthetic proofs of the host process boundary, not of the official binary.
"""

import ast
import base64
import errno
import hashlib
import importlib.util
import json
import logging
import math
import os
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

import process_tests as gate_module
from protonpass_tools import runner as runner_module
from protonpass_tools.contracts import CapabilityContract, ErrorClass, HostIdentity, Limits, PortRequest, SummaryRecord
from protonpass_tools.core import Core
from protonpass_tools.pass_cli import PassCliAdapter, ProcessOutcome, ProcessSpec
from protonpass_tools.runner import MAX_STREAM_LIMIT, OfficialProcessRunner, RunnerConfigError, sha256_file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SENTINEL = os.path.join(ROOT, "process_tests", "fixtures", "sentinel.py")
SECRET = "SECRET-SENTINEL-7f3a"
REFUSED = ("spawn_failed", None, b"", b"", False)


# -- helpers (also used by test_qualification) ----------------------------------------------------------
def b64(data):
    return base64.b64encode(data).decode("ascii")


def parts(outcome):
    return (outcome.termination, outcome.exit_code, outcome.stdout, outcome.stderr, outcome.contained)


def load_note_fixtures():
    """tests/support/note_fixtures.py by file path: importing the ``tests`` package would install the process guard."""
    path = os.path.join(ROOT, "tests", "support", "note_fixtures.py")
    spec = importlib.util.spec_from_file_location("_ppt_note_fixtures", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def private_dir(path):
    os.mkdir(path)
    os.chmod(path, 0o700)
    return path


class Workspace:
    """A private base directory with a 0700 session directory and a 0700 copy of the sentinel as the pinned executable."""

    def __init__(self, case):
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="ppt-ws-"))
        case.addCleanup(shutil.rmtree, self.base, True)
        self.session = private_dir(os.path.join(self.base, "session"))
        self.bin = private_dir(os.path.join(self.base, "bin"))
        self.exe = os.path.join(self.bin, "sentinel")
        shutil.copyfile(SENTINEL, self.exe)
        os.chmod(self.exe, 0o700)
        self.sha = sha256_file(self.exe)

    def scenario(self, **doc):
        doc = dict(doc)
        for key in ("stdout", "stderr", "version_stdout"):
            if key in doc:
                doc[key] = b64(doc[key])
        path = os.path.join(self.session, "scenario.json")
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        os.replace(path + ".tmp", path)

    def no_scenario(self):
        try:
            os.unlink(os.path.join(self.session, "scenario.json"))
        except FileNotFoundError:
            pass

    def read_json(self, name):
        with open(os.path.join(self.session, name), "r", encoding="utf-8") as fh:
            return json.load(fh)

    def exists(self, name):
        return os.path.exists(os.path.join(self.session, name))


def list_argv(exe, share="S-1"):
    return (exe, "item", "list", "--share-id=" + share, "--output=json")


def view_argv(exe, share="S-1", item="I-1", tail="--field=password"):
    return (exe, "item", "view", "--share-id=" + share, "--item-id=" + item, tail)


def create_argv(exe, kind="login", share="S-1"):
    return (exe, "item", "create", kind, "--share-id=" + share, "--from-template=-")


def make_spec(ws, argv=None, stdout_limit=1 << 20, stderr_limit=1 << 16, timeout_s=10.0, session=None, stdin=b""):
    return ProcessSpec(view_argv(ws.exe) if argv is None else argv, ws.session if session is None else session,
                       stdout_limit, stderr_limit, timeout_s, stdin=stdin)


def pid_state(pid):
    try:
        with open("/proc/%d/stat" % pid, "r", encoding="ascii") as fh:
            return fh.read().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError):
        return None


def is_dead(pid, seconds=3.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if pid_state(pid) in (None, "Z"):
            return True
        time.sleep(0.02)
    return pid_state(pid) in (None, "Z")


REAL_POPEN = subprocess.Popen  # captured before any test patches it


class SpawnSpy:
    """Replacement for subprocess.Popen that counts calls, optionally sleeps first, then really spawns."""

    def __init__(self, delay=0.0):
        self.delay = delay
        self.calls = 0
        self.pids = []

    def __call__(self, *args, **kwargs):
        self.calls += 1
        if self.delay:
            time.sleep(self.delay)
        proc = REAL_POPEN(*args, **kwargs)
        self.pids.append(proc.pid)
        return proc


def wait_reaped(pid, seconds=6.0):
    """True once /proc/<pid> is gone (killed AND reaped, not a zombie)."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if pid_state(pid) is None and not os.path.exists("/proc/%d" % pid):
            return True
        time.sleep(0.02)
    return pid_state(pid) is None and not os.path.exists("/proc/%d" % pid)


def wait_for_pid(spy, seconds=8.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end and not spy.pids:
        time.sleep(0.02)
    return spy.pids[0] if spy.pids else None


def synthetic_contract(**overrides):
    """A clearly synthetic, test-only contract. It is not an upstream fact and is never shipped."""
    fields = dict(
        contract_id="process-test-synthetic-v0",
        session_types=frozenset({"user"}),
        host_pin=HostIdentity("process-test-synthetic", "0"),
        platform_pin=(sys.platform, platform.machine()),
        operations=frozenset({"discover", "read.login", "read.note"}),
        selector_map={"login.username": "username", "login.email": "email", "login.password": "password"},
        state_map={"Active": "active", "Trashed": "trashed"},
        covered_states=frozenset({"active", "trashed"}),
        restrictions_proved=True,
        error_classes=(),
    )
    fields.update(overrides)
    return CapabilityContract(**fields)


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)


class RunnerCase(unittest.TestCase):
    def setUp(self):
        self.ws = Workspace(self)
        self.runner = OfficialProcessRunner(self.ws.exe, self.ws.session, self.ws.sha)
        self.log_handler = _ListHandler()
        root = logging.getLogger()
        old_level = root.level
        root.addHandler(self.log_handler)
        root.setLevel(logging.DEBUG)
        self.addCleanup(root.setLevel, old_level)
        self.addCleanup(root.removeHandler, self.log_handler)

    def tearDown(self):
        # Core's own one-record-per-call logger is allowed; the runner and everything else must stay silent.
        stray = [r for r in self.log_handler.records if r.name != "protonpass_tools"]
        self.assertEqual(stray, [])

    def run_spec(self, **kw):
        return self.runner.run(make_spec(self.ws, **kw))

    def assertRefused(self, outcome):
        self.assertEqual(parts(outcome), REFUSED)


class RefusalTests(RunnerCase):
    def setUp(self):
        super().setUp()
        self.ws.scenario(record="ran.json", stdout=b"never\n")

    def assertNothingRan(self, outcome):
        self.assertRefused(outcome)
        self.assertFalse(self.ws.exists("ran.json"))

    def test_foreign_executable_and_session_directory(self):
        other = os.path.join(self.ws.bin, "other")
        shutil.copyfile(SENTINEL, other)
        os.chmod(other, 0o700)
        self.assertNothingRan(self.run_spec(argv=view_argv(other)))
        elsewhere = private_dir(os.path.join(self.ws.base, "elsewhere"))
        self.assertNothingRan(self.run_spec(session=elsewhere))
        self.assertNothingRan(self.run_spec(session=self.ws.session + "/"))
        self.assertNothingRan(self.runner.run("not a spec"))
        self.assertNothingRan(self.runner.run(None))

    def test_invalid_argv_shapes_and_alphabet(self):
        exe = self.ws.exe
        good = view_argv(exe)
        listing = list_argv(exe)
        cases = {
            "extra arg": good + ("--x",),
            "command substitution": view_argv(exe, share="$(id)"),
            "backtick": view_argv(exe, item="`id`"),
            "newline": view_argv(exe, share="S\n1"),
            "nul": view_argv(exe, item="I\x001"),
            "semicolon": view_argv(exe, item="a;b"),
            "space": view_argv(exe, item="a b"),
            "unicode": view_argv(exe, item="é"),
            "trailing newline": view_argv(exe, item="I\n"),
            "too long id": view_argv(exe, item="x" * 513),
            "empty id": view_argv(exe, item=""),
            "empty share": view_argv(exe, share=""),
            "field slash": view_argv(exe, tail="--field=a/b"),
            "field long": view_argv(exe, tail="--field=" + "f" * 65),
            "field empty": view_argv(exe, tail="--field="),
            "output text": view_argv(exe, tail="--output=text"),
            "show secrets": view_argv(exe, tail="--show-secrets"),
            "non str": (exe, "item", "list", "--share-id=S", b"--output=json"),
            "non str exe": (exe.encode(),) + listing[1:],
            "list not tuple": list(good),
            "empty": (),
            "login": (exe, "login"),
            "version via run": (exe, "--version"),
            "bare exe": (exe,),
            "split option": (exe, "item", "list", "--share-id", "S-1", "--output=json"),
            "edit": (exe, "item", "edit", "--share-id=S-1", "--output=json"),
            "swapped": (exe, "item", "view", "--item-id=I-1", "--share-id=S-1", "--field=password"),
            "list with field": (exe, "item", "list", "--share-id=S-1", "--field=password"),
            "missing last": good[:-1],
            "uppercase option": (exe, "item", "list", "--SHARE-ID=S-1", "--output=json"),
        }
        for name, argv in cases.items():
            with self.subTest(case=name):
                self.assertNothingRan(self.run_spec(argv=argv))
        self.assertEqual(self.run_spec(argv=listing).termination, "exited")  # the allowed shapes do run
        self.assertEqual(self.run_spec(argv=view_argv(exe, tail="--output=json")).termination, "exited")

    def test_invalid_limits_and_timeouts(self):
        for bad in (-1, MAX_STREAM_LIMIT + 1, True, 1.0, "1", None, math.nan):
            with self.subTest(stdout_limit=bad):
                self.assertNothingRan(self.run_spec(stdout_limit=bad))
            with self.subTest(stderr_limit=bad):
                self.assertNothingRan(self.run_spec(stderr_limit=bad))
        for bad in (0, 0.0, -1, math.nan, math.inf, -math.inf, True, "1", None, 300.5, 10 ** 6):
            with self.subTest(timeout=bad):
                self.assertNothingRan(self.run_spec(timeout_s=bad))
        self.assertEqual(self.run_spec(stdout_limit=MAX_STREAM_LIMIT, stderr_limit=0, timeout_s=300).termination,
                         "exited")

    def test_hash_mismatch_vanished_and_changed_binary(self):
        wrong = OfficialProcessRunner(self.ws.exe, self.ws.session, hashlib.sha256(b"other").hexdigest())
        self.assertNothingRan(wrong.run(make_spec(self.ws)))
        self.assertEqual(self.run_spec().termination, "exited")  # the right pin runs (and fills the digest cache)
        os.unlink(os.path.join(self.ws.session, "ran.json"))
        size = os.path.getsize(self.ws.exe)
        with open(self.ws.exe, "r+b") as fh:  # same size, different content: the cache must not hide it
            data = bytearray(fh.read())
            data[-1] ^= 0x01
            fh.seek(0)
            fh.write(bytes(data))
        self.assertEqual(os.path.getsize(self.ws.exe), size)
        self.assertNothingRan(self.run_spec())
        os.unlink(self.ws.exe)
        self.assertNothingRan(self.run_spec())

    def test_session_directory_that_became_insecure_or_a_symlink(self):
        os.chmod(self.ws.session, 0o770)
        self.assertNothingRan(self.run_spec())
        self.assertEqual(stat.S_IMODE(os.lstat(self.ws.session).st_mode), 0o770)  # never chmod-ed by the runner
        os.chmod(self.ws.session, 0o700)
        moved = self.ws.session + ".moved"
        os.rename(self.ws.session, moved)
        os.symlink(moved, self.ws.session)
        self.assertNothingRan(self.run_spec())
        os.unlink(self.ws.session)
        os.rename(moved, self.ws.session)
        self.assertEqual(self.run_spec().termination, "exited")

    def test_swap_between_lstat_and_open_is_refused_by_the_post_hash_recheck(self):
        real = os.lstat(self.ws.exe)

        def fake_stat(**changes):
            fields = dict(st_mode=real.st_mode, st_uid=real.st_uid, st_gid=real.st_gid, st_dev=real.st_dev,
                          st_ino=real.st_ino, st_size=real.st_size, st_mtime_ns=real.st_mtime_ns,
                          st_ctime_ns=real.st_ctime_ns)
            fields.update(changes)
            return SimpleNamespace(**fields)

        for name, changes in (("other inode", {"st_ino": real.st_ino + 1}),
                              ("setuid appeared", {"st_mode": real.st_mode | stat.S_ISUID}),
                              ("later ctime", {"st_ctime_ns": real.st_ctime_ns + 1})):
            with self.subTest(case=name):
                fresh = OfficialProcessRunner(self.ws.exe, self.ws.session, self.ws.sha)  # empty digest cache
                with mock.patch.object(runner_module, "hash_and_stat",
                                       return_value=(self.ws.sha, fake_stat(**changes))):
                    self.assertNothingRan(fresh.run(make_spec(self.ws)))


# -- finite caller time bound (R3) ------------------------------------------------------------------------------
class SlowSha:
    """A hashlib.sha256 stand-in whose update() sleeps (cooperative slowness); delegates to the real digest."""

    real = hashlib.sha256
    pause = 0.05

    def __init__(self):
        self._h = SlowSha.real()

    def update(self, data):
        time.sleep(SlowSha.pause)
        self._h.update(data)

    def hexdigest(self):
        return self._h.hexdigest()


class FiniteTimeBoundTests(RunnerCase):
    def bound(self, timeout_s):
        return timeout_s + runner_module.CALLER_GRACE_S + 1.0

    def test_caller_grace_is_the_reap_bound_plus_half_a_second(self):
        self.assertEqual(runner_module.CALLER_GRACE_S, runner_module.REAP_S + 0.5)

    def test_hash_and_stat_checks_the_deadline_between_chunks_and_fails_closed(self):
        past = time.monotonic() - 1.0
        with self.assertRaises(RunnerConfigError) as cm:
            runner_module.hash_and_stat(self.ws.exe, past)
        self.assertEqual(cm.exception.code, "deadline")
        digest, _st = runner_module.hash_and_stat(self.ws.exe, time.monotonic() + 60.0)
        self.assertEqual(digest, self.ws.sha)
        self.assertEqual(runner_module.hash_and_stat(self.ws.exe)[0], self.ws.sha)  # no deadline: unchanged behavior

    def test_slow_cooperative_hashing_is_cut_at_the_deadline_and_nothing_spawns(self):
        spy = SpawnSpy()
        with mock.patch.object(runner_module, "_HASH_CHUNK", 64), \
                mock.patch.object(runner_module.hashlib, "sha256", SlowSha), \
                mock.patch.object(subprocess, "Popen", spy):
            started = time.monotonic()
            outcome = self.run_spec(timeout_s=1.0)
            elapsed = time.monotonic() - started
        self.assertEqual(parts(outcome), ("timeout", None, b"", b"", False))
        self.assertLess(elapsed, self.bound(1.0))
        self.assertEqual(spy.calls, 0)

    def test_non_cooperative_blocked_verification_is_bounded_and_never_spawns_afterwards(self):
        original = runner_module.hash_and_stat
        entered, gate = threading.Event(), threading.Event()
        self.addCleanup(gate.set)

        def blocked(*args, **kwargs):
            entered.set()
            gate.wait(60.0)
            return original(args[0])  # once released, verification completes normally and without a deadline

        spy = SpawnSpy()
        with mock.patch.object(runner_module, "hash_and_stat", blocked), mock.patch.object(subprocess, "Popen", spy):
            started = time.monotonic()
            outcome = self.run_spec(timeout_s=0.5)
            elapsed = time.monotonic() - started
            self.assertTrue(entered.is_set())
            self.assertEqual(parts(outcome), ("timeout", None, b"", b"", False))
            self.assertLess(elapsed, self.bound(0.5))
            gate.set()  # the lingering worker now returns: it must neither spawn nor leak
            time.sleep(1.0)
            self.assertEqual(spy.calls, 0)

    def test_slow_popen_returns_timeout_in_bound_and_the_late_process_is_killed_and_reaped(self):
        self.ws.scenario(sleep=30)
        timeout = 0.5
        spy = SpawnSpy(delay=timeout + runner_module.CALLER_GRACE_S + 3.0)
        with mock.patch.object(subprocess, "Popen", spy):
            started = time.monotonic()
            outcome = self.run_spec(timeout_s=timeout)
            elapsed = time.monotonic() - started
            self.assertEqual(parts(outcome), ("timeout", None, b"", b"", False))  # never spawn_failed: a spawn is coming
            self.assertLess(elapsed, self.bound(timeout))
            pid = wait_for_pid(spy)
            self.assertIsNotNone(pid)
            self.assertTrue(wait_reaped(pid))
        self.assertEqual(spy.calls, 1)

    def test_probe_version_has_the_same_bound_and_cleans_up_a_late_process(self):
        self.ws.scenario(sleep=30)
        timeout = 0.5
        spy = SpawnSpy(delay=timeout + runner_module.CALLER_GRACE_S + 3.0)
        with mock.patch.object(subprocess, "Popen", spy):
            started = time.monotonic()
            outcome = self.runner.probe_version(timeout)
            elapsed = time.monotonic() - started
            self.assertEqual(parts(outcome), ("timeout", None, b"", b"", False))
            self.assertLess(elapsed, self.bound(timeout))
            pid = wait_for_pid(spy)
            self.assertIsNotNone(pid)
            self.assertTrue(wait_reaped(pid))

    def test_probe_version_with_slow_hashing_never_spawns(self):
        spy = SpawnSpy()
        with mock.patch.object(runner_module, "_HASH_CHUNK", 64), \
                mock.patch.object(runner_module.hashlib, "sha256", SlowSha), \
                mock.patch.object(subprocess, "Popen", spy):
            started = time.monotonic()
            outcome = self.runner.probe_version(1.0)
            elapsed = time.monotonic() - started
        self.assertEqual(parts(outcome), ("timeout", None, b"", b"", False))
        self.assertLess(elapsed, self.bound(1.0))
        self.assertEqual(spy.calls, 0)

    def test_positive_control_slow_but_in_budget_hashing_still_succeeds(self):
        with mock.patch.object(runner_module, "_HASH_CHUNK", 512), \
                mock.patch.object(runner_module.hashlib, "sha256", SlowSha), \
                mock.patch.object(SlowSha, "pause", 0.002):
            outcome = self.run_spec(argv=view_argv(self.ws.exe, item="I-9"), timeout_s=20.0)
        self.assertEqual(parts(outcome), ("exited", 0, b"VAL:I-9\n", b"", False))

    def test_positive_control_slow_but_in_budget_spawn_still_succeeds(self):
        spy = SpawnSpy(delay=0.5)
        with mock.patch.object(subprocess, "Popen", spy):
            outcome = self.run_spec(argv=view_argv(self.ws.exe, item="I-8"), timeout_s=20.0)
        self.assertEqual(parts(outcome), ("exited", 0, b"VAL:I-8\n", b"", False))
        self.assertEqual(spy.calls, 1)

    def test_the_slot_is_released_last_after_the_outcome_is_published_and_the_worker_has_finished(self):
        released = []
        captured = []
        real = threading.BoundedSemaphore(2)

        class Slots:
            def acquire(self, blocking=True, timeout=None):
                return real.acquire(blocking, timeout)

            def release(self):
                call = captured[0]
                released.append((call.outcome is not None, call.done.is_set()))
                real.release()

        original = runner_module.OfficialProcessRunner._sequence

        def spying(runner, call, *args):
            captured.append(call)
            return original(runner, call, *args)

        with mock.patch.object(runner_module, "_WORKER_SLOTS", Slots(), create=True), \
                mock.patch.object(runner_module.OfficialProcessRunner, "_sequence", spying):
            self.assertEqual(self.run_spec().termination, "exited")
            # run() returned: the worker thread is gone, not merely about to exit
            self.assertEqual([t.name for t in threading.enumerate() if t.name.endswith("(_work)")], [])
        self.assertEqual(released, [(True, True)])  # outcome stored and done set BEFORE the capacity came back

    def test_an_unreaped_leader_keeps_its_slot_until_a_nonblocking_reap_confirms_it(self):
        real_killpg = os.killpg
        spy = SpawnSpy()
        slots = threading.BoundedSemaphore(1)
        self.ws.scenario(sleep=30)
        with mock.patch.object(runner_module, "_WORKER_SLOTS", slots, create=True), \
                mock.patch.object(runner_module, "REAP_S", 0.2), mock.patch.object(subprocess, "Popen", spy):
            with mock.patch.object(runner_module.os, "killpg"):  # the leader survives SIGKILL (stuck): wait() times out
                outcome = self.run_spec(timeout_s=0.5)
            self.assertEqual(parts(outcome), ("timeout", None, b"", b"", False))
            self.assertEqual(len(spy.pids), 1)
            leader = spy.pids[0]
            self.assertEqual(pid_state(leader), "S")  # genuinely alive and not reaped
            started = time.monotonic()
            self.assertRefused(self.run_spec(timeout_s=0.5))  # the slot is still held by the unreaped leader
            self.assertLess(time.monotonic() - started, 1.0)  # a nonblocking reconcile, nothing waits on the leader
            self.assertEqual(spy.calls, 1)
            real_killpg(leader, signal.SIGKILL)  # now the leader really dies
            self.ws.no_scenario()
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                if pid_state(leader) in (None, "Z"):
                    break
                time.sleep(0.02)
            result = self.run_spec(timeout_s=5.0)  # admission polls (reaps) the dead leader and frees its slot
            self.assertEqual(result.termination, "exited")
        self.assertIsNone(pid_state(leader))  # reaped by the reconcile, not left a zombie

    def test_a_child_forked_but_not_yet_published_is_a_visible_limit_that_ends_when_popen_returns(self):
        """Opaque Popen: between fork and return there is no published pid, so the caller cannot signal the child."""
        gate = threading.Event()
        forked = []
        slots = threading.BoundedSemaphore(1)

        def paused_popen(*args, **kwargs):
            proc = REAL_POPEN(*args, **kwargs)
            forked.append(proc.pid)
            gate.wait(30.0)  # the constructor "has not returned yet"
            return proc

        def cleanup():  # never leaks a child, even when an assertion below fails
            try:
                for pid in forked:
                    os.killpg(pid, signal.SIGKILL)
            except OSError:
                pass
            gate.set()

        self.addCleanup(cleanup)
        self.ws.scenario(sleep=30)
        with mock.patch.object(subprocess, "Popen", paused_popen), \
                mock.patch.object(runner_module, "_WORKER_SLOTS", slots, create=True):
            started = time.monotonic()
            outcome = self.run_spec(timeout_s=0.5)
            self.assertEqual(parts(outcome), ("timeout", None, b"", b"", False))  # an unknown outcome, not spawn_failed
            self.assertLess(time.monotonic() - started, self.bound(0.5))  # the caller stays bounded
            self.assertEqual(len(forked), 1)
            self.assertIn(pid_state(forked[0]), ("S", "R"))  # the limit: the unpublished child is alive, caller cannot reach it
            self.assertRefused(self.run_spec(timeout_s=0.5))  # and the stuck worker keeps its capacity slot
            gate.set()  # the constructor returns: the late child is published, killed and reaped by the worker
            self.assertTrue(wait_reaped(forked[0]))
            deadline = time.monotonic() + 8.0
            self.ws.no_scenario()
            while time.monotonic() < deadline:
                if self.run_spec(timeout_s=5.0).termination == "exited":
                    break  # capacity came back once the worker had finished
                time.sleep(0.05)
            else:
                self.fail("capacity was never released")

    def test_the_admission_pool_is_shared_by_every_runner_instance(self):
        self.assertEqual(runner_module.MAX_ACTIVE_WORKERS, 16)
        other_ws = Workspace(self)
        other = OfficialProcessRunner(other_ws.exe, other_ws.session, other_ws.sha)  # a second, independent instance
        entered = threading.Semaphore(0)
        gate = threading.Event()
        self.addCleanup(gate.set)
        original = runner_module.hash_and_stat

        def blocked(*args, **kwargs):
            entered.release()
            gate.wait(60.0)
            return original(args[0])

        spy = SpawnSpy()
        with mock.patch.object(runner_module, "hash_and_stat", blocked), mock.patch.object(subprocess, "Popen", spy), \
                mock.patch.object(runner_module, "_WORKER_SLOTS", threading.BoundedSemaphore(1), create=True):
            first = threading.Thread(target=lambda: self.run_spec(timeout_s=0.2), daemon=True)
            first.start()
            self.assertTrue(entered.acquire(timeout=5.0))  # the only slot is held by a stuck worker of self.runner
            first.join(self.bound(0.2) + 2.0)
            self.assertRefused(other.run(make_spec(other_ws, timeout_s=0.2)))  # the other instance shares the pool
            gate.set()
            time.sleep(0.5)
        self.assertEqual(spy.calls, 0)

    def test_caller_kills_a_published_process_when_the_worker_hangs_after_spawn(self):
        gate = threading.Event()
        self.addCleanup(gate.set)

        class BlockingSelector:  # supervision itself hangs, non-cooperatively, after the process was published
            def register(self, *args, **kwargs):
                pass

            def unregister(self, *args, **kwargs):
                pass

            def select(self, timeout=None):
                gate.wait(60.0)
                return []

            def close(self):
                pass

        self.ws.scenario(sleep=30)
        spy = SpawnSpy()
        with mock.patch.object(subprocess, "Popen", spy), \
                mock.patch.object(runner_module.selectors, "DefaultSelector", BlockingSelector):
            started = time.monotonic()
            outcome = self.run_spec(timeout_s=0.5)
            elapsed = time.monotonic() - started
            self.assertEqual(parts(outcome), ("timeout", None, b"", b"", False))
            self.assertLess(elapsed, self.bound(0.5))
            self.assertEqual(len(spy.pids), 1)
            self.assertTrue(is_dead(spy.pids[0]))  # killed by the CALLER while the worker is still blocked
            gate.set()
            self.assertTrue(wait_reaped(spy.pids[0]))  # the released worker then reaps it

    def _delayed_supervise(self, wait_for):
        """Wrap the supervisor so the worker is held at the boundary between the final guard and Popen."""
        original = runner_module.OfficialProcessRunner._supervise

        def delayed(runner, call, argv, stdout_limit, stderr_limit, deadline):
            end = time.monotonic() + 8.0
            while not wait_for(call, deadline) and time.monotonic() < end:
                time.sleep(0.01)
            return original(runner, call, argv, stdout_limit, stderr_limit, deadline)

        return mock.patch.object(runner_module.OfficialProcessRunner, "_supervise", delayed)

    def test_a_worker_paused_before_popen_never_spawns_once_the_caller_abandoned(self):
        spy = SpawnSpy()
        with self._delayed_supervise(lambda call, deadline: call.abandoned), mock.patch.object(subprocess, "Popen", spy):
            started = time.monotonic()
            outcome = self.run_spec(timeout_s=0.5)
            elapsed = time.monotonic() - started
            self.assertEqual(parts(outcome), ("timeout", None, b"", b"", False))
            self.assertLess(elapsed, self.bound(0.5))
            time.sleep(1.0)  # the released worker reaches the supervisor boundary and must refuse
        self.assertEqual(spy.calls, 0)

    def test_a_worker_paused_before_popen_never_spawns_once_the_deadline_passed(self):
        spy = SpawnSpy()
        with self._delayed_supervise(lambda call, deadline: time.monotonic() >= deadline), \
                mock.patch.object(subprocess, "Popen", spy):
            outcome = self.run_spec(timeout_s=0.5)  # the worker proceeds just after the deadline, before the caller gives up
        self.assertEqual(parts(outcome), ("timeout", None, b"", b"", False))
        self.assertEqual(spy.calls, 0)

    def test_stuck_workers_keep_their_admission_slot_and_later_calls_fail_closed(self):
        entered = threading.Semaphore(0)
        gate = threading.Event()
        self.addCleanup(gate.set)
        original = runner_module.hash_and_stat

        def blocked(*args, **kwargs):
            entered.release()
            gate.wait(60.0)
            return original(args[0])

        slots = 3
        spy = SpawnSpy()
        results = []
        with mock.patch.object(runner_module, "hash_and_stat", blocked), mock.patch.object(subprocess, "Popen", spy), \
                mock.patch.object(runner_module, "_WORKER_SLOTS", threading.BoundedSemaphore(slots), create=True):
            callers = [threading.Thread(target=lambda: results.append(self.run_spec(timeout_s=0.2)), daemon=True)
                       for _ in range(slots)]
            for caller in callers:
                caller.start()
            for _ in range(slots):
                self.assertTrue(entered.acquire(timeout=5.0))  # every slot is held by a stuck worker
            for caller in callers:
                caller.join(self.bound(0.2) + 2.0)
            self.assertEqual([parts(r) for r in results], [("timeout", None, b"", b"", False)] * slots)
            started = time.monotonic()
            refused = self.run_spec(timeout_s=0.2)  # the abandoned workers still occupy all slots
            self.assertLess(time.monotonic() - started, 1.0)
            self.assertRefused(refused)
            self.assertFalse(entered.acquire(timeout=0.3))  # no fourth worker was started
            gate.set()  # the stuck workers return, notice they were abandoned and release their slots
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                if self.run_spec(timeout_s=5.0).termination == "exited":
                    break
                time.sleep(0.05)
            else:
                self.fail("capacity was never released")
        self.assertEqual(spy.calls, 1)

    def test_hash_and_stat_refuses_a_fifo_and_a_directory_without_blocking(self):
        fifo = os.path.join(self.ws.base, "fifo")
        os.mkfifo(fifo)
        for name, path in (("fifo", fifo), ("directory", self.ws.bin)):
            with self.subTest(case=name):
                box = {}

                def call():
                    try:
                        runner_module.hash_and_stat(path)
                    except RunnerConfigError as exc:
                        box["code"] = exc.code

                worker = threading.Thread(target=call, daemon=True)
                worker.start()
                worker.join(5.0)
                self.assertFalse(worker.is_alive(), "hash_and_stat blocked")
                self.assertEqual(box.get("code"), "executable_unusable")

    def test_failure_to_start_the_worker_is_spawn_failed_because_nothing_ran(self):
        spy = SpawnSpy()
        slots = threading.BoundedSemaphore(1)
        with mock.patch.object(runner_module, "_WORKER_SLOTS", slots, create=True), \
                mock.patch.object(subprocess, "Popen", spy):
            with mock.patch.object(runner_module.threading.Thread, "start", side_effect=RuntimeError(SECRET)):
                outcome = self.run_spec()
            self.assertRefused(outcome)
            self.assertNotIn(SECRET, repr(outcome))
            self.assertEqual(spy.calls, 0)
            # the admission slot taken for the failed start was given back: the single slot is usable again
            self.assertEqual(self.run_spec(argv=view_argv(self.ws.exe, item="I-3")).stdout, b"VAL:I-3\n")
        self.assertEqual(spy.calls, 1)


# -- post-spawn protection (R4) -------------------------------------------------------------------------------------
class PostSpawnFailureTests(RunnerCase):
    def patches(self):
        return {
            "allocation": mock.patch.object(runner_module, "bytearray", side_effect=MemoryError(SECRET), create=True),
            "pidfd_open": mock.patch.object(os, "pidfd_open", side_effect=OSError(SECRET)),
            "set_blocking": mock.patch.object(os, "set_blocking", side_effect=OSError(SECRET)),
            "selector": mock.patch.object(runner_module.selectors, "DefaultSelector", side_effect=RuntimeError(SECRET)),
        }

    def test_failures_right_after_popen_are_timeouts_and_the_process_is_killed_and_reaped(self):
        for name in self.patches():
            with self.subTest(failure=name):
                self.ws.scenario(sleep=30)
                spy = SpawnSpy()
                with mock.patch.object(subprocess, "Popen", spy), self.patches()[name]:
                    started = time.monotonic()
                    outcome = self.run_spec(timeout_s=10.0)
                    elapsed = time.monotonic() - started
                self.assertEqual(parts(outcome), ("timeout", None, b"", b"", False))
                self.assertLess(elapsed, 5.0)
                self.assertNotIn(SECRET, repr(outcome))
                self.assertEqual(len(spy.pids), 1)
                self.assertTrue(wait_reaped(spy.pids[0], 3.0))

    def test_failures_right_after_popen_on_the_version_probe_are_timeouts_too(self):
        for name in self.patches():
            with self.subTest(failure=name):
                self.ws.scenario(sleep=30)
                spy = SpawnSpy()
                with mock.patch.object(subprocess, "Popen", spy), self.patches()[name]:
                    outcome = self.runner.probe_version(10.0)
                self.assertEqual(parts(outcome), ("timeout", None, b"", b"", False))
                self.assertEqual(len(spy.pids), 1)
                self.assertTrue(wait_reaped(spy.pids[0], 3.0))

    def test_an_exception_escaping_the_supervisor_is_timeout_after_spawn_and_spawn_failed_before(self):
        self.ws.scenario(sleep=30)
        spy = SpawnSpy()
        original = runner_module.OfficialProcessRunner._kill_and_reap

        def raising(call, proc, pidfd, selector):  # the cleanup itself raises after the group was killed and reaped
            original(call, proc, pidfd, selector)
            raise RuntimeError(SECRET)

        with mock.patch.object(subprocess, "Popen", spy), \
                mock.patch.object(runner_module.OfficialProcessRunner, "_kill_and_reap", staticmethod(raising)):
            outcome = self.run_spec(timeout_s=0.5)
        self.assertEqual(parts(outcome), ("timeout", None, b"", b"", False))  # a process ran: never spawn_failed
        self.assertNotIn(SECRET, repr(outcome))
        self.assertEqual(len(spy.pids), 1)
        self.assertTrue(wait_reaped(spy.pids[0], 3.0))
        with mock.patch.object(runner_module.OfficialProcessRunner, "_verify_executable",
                               side_effect=RuntimeError(SECRET)):  # an unexpected failure before any spawn
            self.assertRefused(self.run_spec())

    def test_a_popen_that_itself_fails_is_spawn_failed_because_nothing_started(self):
        with mock.patch.object(subprocess, "Popen", side_effect=OSError(SECRET)):
            outcome = self.run_spec()
        self.assertRefused(outcome)
        self.assertNotIn(SECRET, repr(outcome))

    def test_the_kill_and_reap_block_starts_in_the_same_try_as_popen(self):
        _, tree = _tree("protonpass_tools/runner.py")
        found = 0
        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue
            first = node.body[0] if node.body else None
            if (isinstance(first, ast.Assign) and isinstance(first.value, ast.Call)
                    and isinstance(first.value.func, ast.Attribute) and first.value.func.attr == "Popen"):
                found += 1
                self.assertTrue(node.finalbody)
        self.assertEqual(found, 1)


# -- create: the content travels on stdin only ----------------------------------------------------------------------
class StdinTests(RunnerCase):
    """`item create <login|note> --share-id=S --from-template=-` is the one shape that may carry stdin; every other shape
    keeps /dev/null. The payload is never in argv, env, a repr or an exception, and a child that ignores or closes stdin cannot hang the
    runner or the deadline."""

    PAYLOAD = b'{"title": "T-SENTINEL", "password": "PW-STDIN-SENTINEL"}'

    def create(self, payload=None, **kw):
        exe = self.ws.exe
        return self.run_spec(argv=create_argv(exe, kw.pop("kind", "login")), stdin=self.PAYLOAD if payload is None else payload, **kw)

    def test_the_whole_payload_reaches_the_child_and_nothing_else_changes(self):
        import hashlib as _h
        for payload in (self.PAYLOAD, b"x" * 1000, b"y" * (700 * 1024), "zażółć".encode("utf-8")):
            with self.subTest(size=len(payload)):
                self.ws.scenario(record="rec.json", stdin_mode="all", stdout=b"{}\n")
                outcome = self.create(payload)
                self.assertEqual((outcome.termination, outcome.exit_code), ("exited", 0))
                record = self.ws.read_json("rec.json")
                self.assertEqual((record["stdin_len"], record["stdin_sha256"]), (len(payload), _h.sha256(payload).hexdigest()))
                self.assertEqual(record["argv"][1:], list(create_argv(self.ws.exe))[1:])
                self.assertNotIn("PW-STDIN", " ".join(record["argv"]) + json.dumps(record["env"]))
                sd = self.ws.session
                self.assertEqual(record["env"], {"PROTON_PASS_SESSION_DIR": sd, "PASS_LOG_LEVEL": "off", "HOME": sd})

    def test_both_kinds_are_allowed_and_nothing_else_may_carry_stdin(self):
        exe = self.ws.exe
        self.ws.scenario(record="ran.json", stdin_mode="all", stdout=b"{}\n")
        for kind in ("login", "note"):
            self.assertEqual(self.create(kind=kind).termination, "exited")
        for name, argv in {"list": list_argv(exe), "field view": view_argv(exe), "json view": view_argv(exe, tail="--output=json")}.items():
            with self.subTest(shape=name):
                self.ws.scenario(record="ran.json", stdout=b"never\n")
                if self.ws.exists("ran.json"):
                    os.unlink(os.path.join(self.ws.session, "ran.json"))
                self.assertRefused(self.run_spec(argv=argv, stdin=self.PAYLOAD))
                self.assertFalse(self.ws.exists("ran.json"))

    def test_a_create_without_a_payload_and_malformed_creates_are_refused_and_run_nothing(self):
        exe = self.ws.exe
        self.ws.scenario(record="ran.json", stdout=b"never\n")
        bad_argv = {
            "alias kind": create_argv(exe, "alias"), "other flag": (exe, "item", "create", "login", "--share-id=S-1", "--from-template=file.json"),
            "an output flag the source does not give create": create_argv(exe) + ("--output=json",),
            "old json form": (exe, "item", "create", "login", "--share-id=S-1", "--from-template=-", "--output=json"),
            "missing template flag": (exe, "item", "create", "login", "--share-id=S-1"),
            "split option": (exe, "item", "create", "login", "--share-id", "S-1", "--from-template=-"),
            "bad share": create_argv(exe, "login", "S 1"), "title flag": (exe, "item", "create", "login", "--share-id=S-1", "--title=x"),
            "extra token": create_argv(exe) + ("--x",), "update": (exe, "item", "update", "--share-id=S-1", "--item-id=I-1", "--field=a=b"),
        }
        for name, argv in bad_argv.items():
            with self.subTest(shape=name):
                self.assertRefused(self.run_spec(argv=argv, stdin=self.PAYLOAD))
        for name, stdin in {"empty": b"", "str": "text", "bytearray": bytearray(b"x"), "none": None, "list": [b"x"],
                            "oversize": b"z" * ((1 << 20) + 1)}.items():
            with self.subTest(stdin=name):
                self.assertRefused(self.run_spec(argv=create_argv(exe), stdin=stdin))
        self.assertFalse(self.ws.exists("ran.json"))

    def test_the_payload_never_appears_in_a_repr_or_in_the_outcome(self):
        spec = make_spec(self.ws, argv=create_argv(self.ws.exe), stdin=self.PAYLOAD)
        self.assertNotIn("PW-STDIN", repr(spec) + str(spec))
        self.ws.scenario(stdin_mode="all", stdout=b"{}\n")
        outcome = self.runner.run(spec)
        self.assertNotIn("PW-STDIN", repr(outcome) + repr(self.runner))
        for record in self.log_handler.records:
            self.assertNotIn("PW-STDIN", record.getMessage())

    def test_a_child_that_ignores_or_closes_stdin_does_not_hang_the_runner(self):
        big = b"q" * (1 << 20)  # the largest accepted template: far beyond the pipe buffer
        for mode in ("close", None):
            with self.subTest(mode=mode):
                self.ws.scenario(stdout=b"{}\n", **({"stdin_mode": mode} if mode else {}))
                started = time.monotonic()
                outcome = self.create(big)
                self.assertEqual((outcome.termination, outcome.exit_code), ("exited", 0))
                self.assertLess(time.monotonic() - started, 5.0)

    def test_the_deadline_still_binds_while_the_child_does_not_read_its_stdin(self):
        self.ws.scenario(sleep=30)
        started = time.monotonic()
        outcome = self.create(b"q" * (1 << 20), timeout_s=1.0)
        self.assertEqual(outcome.termination, "timeout")
        self.assertLess(time.monotonic() - started, 4.0)

    def test_the_outcome_says_whether_the_pipe_accepted_the_whole_template_and_never_that_the_child_consumed_it(self):
        big = b"q" * (512 * 1024)  # far beyond the 64 KiB pipe buffer, so an unread tail cannot be silently buffered
        self.ws.scenario(stdin_mode="all", stdout=b"N-1\n")
        consumed = self.create(big)  # the normal consuming positive control
        self.assertEqual((consumed.termination, consumed.exit_code, consumed.stdin_written), ("exited", 0, True))
        for mode in ("close", None):  # the child closes stdin unread, or never reads it: it exits 0 with the tail unsent
            with self.subTest(mode=mode):
                self.ws.scenario(stdout=b"N-1\n", **({"stdin_mode": mode} if mode else {}))
                short = self.create(big)
                self.assertEqual((short.termination, short.exit_code), ("exited", 0))  # the exit status alone cannot tell
                self.assertIs(short.stdin_written, False)
        # honest limit: a template that FITS the pipe buffer is accepted whole even if the child never reads it, so True is a necessary
        # condition for a proved create, not proof of consumption
        self.ws.scenario(stdout=b"N-1\n")
        small = self.create(b'{"title": "t"}')
        self.assertEqual((small.exit_code, small.stdin_written), (0, True))
        # shapes without stdin have nothing left unwritten
        self.ws.scenario(stdout=b"{}\n")
        self.assertIs(self.run_spec(argv=list_argv(self.ws.exe)).stdin_written, True)

    def test_a_timeout_or_limit_with_an_unsent_tail_reports_it_too(self):
        self.ws.scenario(sleep=30)
        slow = self.create(b"q" * (512 * 1024), timeout_s=1.0)
        self.assertEqual((slow.termination, slow.stdin_written), ("timeout", False))
        self.ws.scenario(stdin_mode="close", flood={"stream": "out", "bytes": 4096})
        flooded = self.create(b"q" * (512 * 1024), stdout_limit=1024)
        self.assertEqual((flooded.termination, flooded.stdin_written), ("limit", False))

    def test_the_feed_is_complete_only_when_every_byte_was_accepted(self):
        feed = runner_module._Feed(b"0123456789")
        with mock.patch.object(runner_module.os, "write", side_effect=[4, 6]):
            self.assertTrue(feed.step(99))
            self.assertFalse(feed.complete)
            self.assertFalse(feed.step(99))  # done: nothing more to write
        self.assertTrue(feed.complete)
        broken = runner_module._Feed(b"0123456789")
        with mock.patch.object(runner_module.os, "write", side_effect=[4, BrokenPipeError()]):
            self.assertTrue(broken.step(99))
            self.assertFalse(broken.step(99))  # the child closed its end after a PARTIAL write
        self.assertFalse(broken.complete)
        failed = runner_module._Feed(b"0123456789")
        with mock.patch.object(runner_module.os, "write", side_effect=OSError(SECRET)):
            self.assertFalse(failed.step(99))
        self.assertFalse(failed.complete)
        self.assertNotIn(SECRET, repr(failed))
        retry = runner_module._Feed(b"0123456789")
        with mock.patch.object(runner_module.os, "write", side_effect=[BlockingIOError(), 10]):
            self.assertTrue(retry.step(99))  # a full pipe is not an error and not progress
            self.assertFalse(retry.complete)
            self.assertFalse(retry.step(99))
        self.assertTrue(retry.complete)

    def test_output_limits_still_bind_with_a_payload(self):
        self.ws.scenario(stdin_mode="all", flood={"stream": "out", "bytes": 4096})
        self.assertEqual(self.create(stdout_limit=1024).termination, "limit")


# -- real adapter through the runner ----------------------------------------------------------------------------
LISTING_ROW = {"id": "I-1", "share_id": "S-1", "vault_id": "V-1", "state": "Active", "flags": [],
               "create_time": "2026-01-01T00:00:00", "modify_time": "2026-01-02T00:00:00",
               "title": "Héllo ✓", "item_type": "login"}


def note_item(**kw):
    values = dict(id="I-1", title="Title", note="note body", state="Active", item_type="note", values={},
                  extras={"totp": "TOTP-SECRET", "custom": "CUSTOM"}, extra_fields=[], attachments=[])
    values.update(kw)
    return SimpleNamespace(**values)


def login_item(password, **kw):
    """A synthetic login for the official-shaped item JSON (login-collision fix: a login read is the selected item's JSON)."""
    return note_item(item_type="login", values={"username": "user", "email": "e@x.invalid", "password": password}, **kw)


def login_doc(fixtures, password, item=None):
    return fixtures.render(fixtures.item_details(item or login_item(password), "S-1", "V-1"))


class AdapterThroughRunnerTests(RunnerCase):
    def setUp(self):
        super().setUp()
        self.fixtures = load_note_fixtures()
        self.contract = synthetic_contract()
        self.adapter = PassCliAdapter(self.runner)

    def request(self, role, item_id="I-1", selector=None, contract=None):
        stdout_budget = {"discovery": 8 << 20, "read": 1 << 20, "note": 1 << 20}[role]  # CHANGED: a read is a JSON document
        return PortRequest(contract or self.contract, role, self.ws.exe, self.ws.session, "S-1",
                           None if role == "discovery" else item_id,
                           selector if selector else ("login.password" if role == "read" else
                                                      "note.body" if role == "note" else None),
                           stdout_budget, 64 * 1024, 10.0, "V-1" if role in ("read", "note") else None)

    def note_doc(self, item=None, share="S-1", vault="V-1"):
        return self.fixtures.render(self.fixtures.item_details(item or note_item(), share, vault))

    # -- success ----------------------------------------------------------------------------------------
    def test_login_values_equal_the_fixtures_byte_for_byte(self):
        for value in ("pw", "  lead and trail  ", "a\r", "in\nner\n", "é✓ \U0001f511", ""):
            with self.subTest(value=value):
                self.ws.scenario(stdout=login_doc(self.fixtures, value))  # CHANGED: the selected item's JSON, not the bare field
                result = self.adapter.execute(self.request("read"))
                self.assertEqual((result.completion, result.termination, result.contained, result.value),
                                 ("qualified_success", "exited", False, value))

    def test_a_password_named_custom_field_and_another_item_type_never_yield_a_login_value(self):
        decoy = [{"name": "password", "content": {"Text": "DECOY"}}]
        self.ws.scenario(stdout=login_doc(self.fixtures, "REAL", login_item("REAL", extra_fields=decoy)))
        result = self.adapter.execute(self.request("read"))
        self.assertEqual((result.completion, result.value), ("qualified_success", "REAL"))
        self.ws.scenario(stdout=login_doc(self.fixtures, "", login_item("", extra_fields=decoy)))
        result = self.adapter.execute(self.request("read"))
        self.assertEqual((result.completion, result.value), ("qualified_success", ""))  # empty stays empty
        self.ws.scenario(stdout=login_doc(self.fixtures, "WIFI", note_item(item_type="wifi", values={"password": "WIFI"}, extra_fields=decoy)))
        result = self.adapter.execute(self.request("read"))
        self.assertEqual((result.completion, result.value), ("unresolved", None))
        self.ws.scenario(stdout=login_doc(self.fixtures, "X", login_item("X", id="I-OTHER")))
        result = self.adapter.execute(self.request("read"))
        self.assertEqual((result.completion, result.value), ("scope_mismatch", None))

    def test_discovery_records_equal_the_fixture(self):
        other = dict(LISTING_ROW, id="I-2", state="Trashed", item_type="note", title="")
        self.ws.scenario(stdout=json.dumps({"items": [LISTING_ROW, other]}).encode("utf-8"))
        result = self.adapter.execute(self.request("discovery"))
        self.assertEqual((result.completion, result.termination, result.listing_complete),
                         ("qualified_success", "exited", True))
        self.assertEqual(result.records, (SummaryRecord("I-1", "S-1", "V-1", "active", "login", "Héllo ✓"),
                                          SummaryRecord("I-2", "S-1", "V-1", "trashed", "note", "")))

    def test_notes_unicode_empty_and_custom_field_collision(self):
        collision = [{"name": "note", "content": {"Text": "DECOY"}}]
        for name, item, expected in (
                ("plain", note_item(), "note body"),
                ("unicode", note_item(note="héllo ✓ \U0001f511\nline2\r\n"), "héllo ✓ \U0001f511\nline2\r\n"),
                ("empty", note_item(note=""), ""),
                ("collision", note_item(note="REAL", extra_fields=collision), "REAL")):
            with self.subTest(case=name):
                self.ws.scenario(stdout=self.note_doc(item))
                result = self.adapter.execute(self.request("note"))
                self.assertEqual((result.completion, result.value), ("qualified_success", expected))

    def test_item_cap_of_one_mebibyte_is_exact(self):
        base = len(self.note_doc(note_item(note="")))
        self.ws.scenario(stdout=self.note_doc(note_item(note="a" * ((1 << 20) - base))))
        result = self.adapter.execute(self.request("note"))
        self.assertEqual((result.completion, result.termination, result.consumed_stdout),
                         ("qualified_success", "exited", 1 << 20))
        self.assertEqual(len(result.value), (1 << 20) - base)
        self.ws.scenario(stdout=self.note_doc(note_item(note="a" * ((1 << 20) - base + 1))))
        result = self.adapter.execute(self.request("note"))
        self.assertEqual((result.completion, result.termination, result.value), ("unclassified", "limit", None))

    # -- the adapter's existing verdicts on bad data ---------------------------------------------------------
    def test_wrong_type_and_foreign_item_use_the_existing_verdicts(self):
        self.ws.scenario(stdout=self.note_doc(note_item(item_type="login", note="n")))
        self.assertEqual(self.adapter.execute(self.request("note")).completion, "unresolved")
        self.ws.scenario(stdout=self.note_doc(note_item(item_type="custom", note="REAL",
                                                         extras={"custom": "DECOY", "totp": ""})))
        result = self.adapter.execute(self.request("note"))
        self.assertEqual((result.completion, result.value), ("unresolved", None))
        for share, vault, item_id in (("S-OTHER", "V-1", "I-1"), ("S-1", "V-OTHER", "I-1"), ("S-1", "V-1", "I-OTHER")):
            with self.subTest(share=share, vault=vault, item=item_id):
                self.ws.scenario(stdout=self.note_doc(note_item(id=item_id), share, vault))
                result = self.adapter.execute(self.request("note"))
                self.assertEqual((result.completion, result.value), ("scope_mismatch", None))

    def test_malformed_note_documents_are_malformed_never_a_value(self):
        good = json.loads(self.note_doc().decode("utf-8"))
        unknown_variant = json.loads(self.note_doc().decode("utf-8"))
        unknown_variant["item"]["content"]["content"] = {"Mystery": None}
        wrong_type = json.loads(self.note_doc().decode("utf-8"))
        wrong_type["item"]["content"]["note"] = 5
        extra_key = dict(good, surprise=1)
        pretty = lambda doc: json.dumps(doc, indent=2).encode("utf-8") + b"\n"  # noqa: E731
        cases = {
            "truncated": b'{"item": ', "empty": b"", "non-object": b"[]\n", "string": b'"x"\n',
            "no trailing newline": pretty(good)[:-1], "two documents": pretty(good) + pretty(good),
            "unknown variant": pretty(unknown_variant), "wrong type": pretty(wrong_type), "extra key": pretty(extra_key),
            "nan": b'{"item": NaN}\n', "float": b'{"item": 1.5}\n', "invalid utf8": b'{"item": "\xff"}\n',
            "duplicate keys": b'{"item": {}, "item": {}}\n',
        }
        for name, stdout in cases.items():
            with self.subTest(case=name):
                self.ws.scenario(stdout=stdout)
                result = self.adapter.execute(self.request("note"))
                self.assertEqual((result.completion, result.termination, result.value), ("malformed", "exited", None))

    def test_malformed_listings_and_selected_values(self):
        row = dict(LISTING_ROW)
        cases = {
            "truncated": b'{"items": [', "non-object": b"[]", "folders key nonempty": b'{"items": [], "folders": [{"id": "F-1"}]}',
            "unknown state": json.dumps({"items": [dict(row, state="Weird")]}).encode(),
            "unknown type": json.dumps({"items": [dict(row, item_type="weird")]}).encode(),
            "extra key": json.dumps({"items": [dict(row, extra=1)]}).encode(),
            "wrong type": json.dumps({"items": [dict(row, title=5)]}).encode(),
            "duplicate keys": b'{"items": [], "items": []}', "invalid utf8": b'{"items": ["\xff"]}',
        }
        for name, stdout in cases.items():
            with self.subTest(case=name):
                self.ws.scenario(stdout=stdout)
                result = self.adapter.execute(self.request("discovery"))
                self.assertEqual((result.completion, result.records), ("malformed", None))
        for name, stdout in (("no delimiter", b"value"), ("invalid utf8", b"\xff\n"), ("empty", b"")):
            with self.subTest(case=name):
                self.ws.scenario(stdout=stdout)
                self.assertEqual(self.adapter.execute(self.request("read")).completion, "malformed")

    def test_exit_codes_and_failures_map_through_the_adapter(self):
        contract = synthetic_contract(error_classes=(ErrorClass("synthetic_locked", "session", 1, b"SYN_LOCKED\n"),))
        self.ws.scenario(exit=1, stderr=b"SYN_LOCKED\n")
        result = self.adapter.execute(self.request("read", contract=contract))
        self.assertEqual((result.completion, result.error_class), ("qualified_error", "synthetic_locked"))
        self.ws.scenario(exit=1, stderr=b"SYN_LOCKED\nextra")
        self.assertEqual(self.adapter.execute(self.request("read", contract=contract)).completion, "unclassified")
        self.ws.scenario(exit=2, stderr=b"SYN_LOCKED\n")
        self.assertEqual(self.adapter.execute(self.request("read", contract=contract)).completion, "unclassified")
        self.ws.scenario(sleep=30)
        request = self.request("read")
        request = PortRequest(request.contract, "read", request.executable, request.session_directory,
                              request.share_id, request.item_id, request.selector_id, 1024, 1024, 0.5)
        result = self.adapter.execute(request)
        self.assertEqual((result.completion, result.termination), ("unclassified", "timeout"))
        self.ws.scenario(stdout=b"x" * 5000)
        request = PortRequest(request.contract, "read", request.executable, request.session_directory,
                              request.share_id, request.item_id, request.selector_id, 1024, 1024, 5.0)
        result = self.adapter.execute(request)
        self.assertEqual((result.completion, result.termination, result.value), ("unclassified", "limit", None))
        foreign = PortRequest(self.contract, "read", "/not/the/pinned/exe", self.ws.session, "S-1", "I-1",
                              "login.password", 1024, 1024, 5.0)
        self.assertEqual(self.adapter.execute(foreign).termination, "spawn_failed")


class CoreEndToEndTests(RunnerCase):
    """The real Core -> PassCliAdapter -> OfficialProcessRunner -> synthetic executable, with a synthetic test-only contract."""

    def test_core_reads_through_the_real_runner(self):
        fixtures = load_note_fixtures()
        contract = synthetic_contract()
        config_path = os.path.join(self.ws.base, "config.json")
        config = {
            "schema": "protonpass-tools.config/v1",
            "session": {"directory": self.ws.session, "type": "user", "executable": self.ws.exe},
            "vaults": {"work": {"vault_id": "V-1", "share_id": "S-1", "search": True, "titles": False,
                                "read": ["login.password", "note.body"]}},
        }
        with open(config_path, "w", encoding="utf-8") as fh:
            json.dump(config, fh)
        core = Core(host_identity=contract.host_pin, config_locator=config_path, port=PassCliAdapter(self.runner),
                    contracts=(contract,))

        self.ws.scenario(stdout=login_doc(fixtures, "pa ss\r\n"))  # CHANGED: the selected item's JSON
        receipt = core.call("read.login", {"vault": "work", "item_id": "I-1", "field": "login.password"}, title_check=False)
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["value"]), ("ok", "none", "pa ss\r\n"))

        self.ws.scenario(stdout=json.dumps({"items": [LISTING_ROW]}).encode("utf-8"))
        receipt = core.call("discover", {"mode": "enumerate", "vaults": ["work"], "projection": "id_type", "limit": 10})
        self.assertEqual((receipt["outcome"], receipt["code"]), ("found", "none"))
        self.assertEqual(receipt["matches"], [{"vault": "work", "id": "I-1", "type": "login"}])
        self.assertTrue(receipt["coverage"]["complete"])

        self.ws.scenario(stdout=fixtures.render(fixtures.item_details(note_item(note="the note"), "S-1", "V-1")))
        receipt = core.call("read.note", {"vault": "work", "item_id": "I-1"}, title_check=False)
        self.assertEqual((receipt["outcome"], receipt["value"]), ("ok", "the note"))

        self.ws.scenario(exit=1, stderr=b"UNKNOWN\n")
        receipt = core.call("read.login", {"vault": "work", "item_id": "I-1", "field": "login.password"}, title_check=False)
        self.assertEqual((receipt["outcome"], receipt["code"]), ("unavailable", "upstream_unavailable"))
        self.assertNotIn("UNKNOWN", json.dumps(receipt))


class CreateEndToEndTests(RunnerCase):
    """The real Core -> PassCliAdapter -> OfficialProcessRunner -> synthetic executable for a create: the content reaches the child on
    stdin and nowhere else, and the receipt names the outcome and the new item without echoing it."""

    def test_a_create_through_the_real_runner(self):
        fixtures = load_note_fixtures()
        contract = synthetic_contract(operations=frozenset({"discover", "read.login", "read.note", "create.login", "create.note"}))
        config_path = os.path.join(self.ws.base, "config.json")
        config = {"schema": "protonpass-tools.config/v1",
                  "session": {"directory": self.ws.session, "type": "user", "executable": self.ws.exe},
                  "vaults": {"work": {"vault_id": "V-1", "share_id": "S-1", "search": False, "titles": False, "read": [], "create": True}}}
        with open(config_path, "w", encoding="utf-8") as fh:
            json.dump(config, fh)
        core = Core(host_identity=contract.host_pin, config_locator=config_path, port=PassCliAdapter(self.runner), contracts=(contract,))
        self.ws.scenario(record="rec.json", stdin_mode="all", stdout=b"N-NEW\n")  # the source says a success prints the bare id
        receipt = core.call("create.login", {"vault": "work", "title": "TITLE-E2E-SENT", "fields": {"login.password": "PW-E2E-SENT"}})
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], receipt["item_id"]), ("ok", "none", "made", "N-NEW"))
        self.assertEqual((receipt["vault"], receipt["binding"]), ("work", "requested"))
        text = json.dumps(receipt)
        self.assertNotIn("PW-E2E-SENT", text)
        self.assertNotIn("TITLE-E2E-SENT", text)
        record = self.ws.read_json("rec.json")
        self.assertEqual(record["argv"][1:], list(create_argv(self.ws.exe))[1:])
        sent = json.dumps({"title": "TITLE-E2E-SENT", "username": "", "email": "", "password": "PW-E2E-SENT", "totp_uri": "", "urls": [],
                           "extra_fields": []}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.assertEqual((record["stdin_len"], record["stdin_sha256"]), (len(sent), hashlib.sha256(sent).hexdigest()))
        self.assertNotIn("PW-E2E-SENT", json.dumps(record["argv"]) + json.dumps(record["env"]))
        # a child that exits non-zero after reading the template is an unproved write, never a retry
        self.ws.scenario(stdin_mode="all", exit=3, stderr=b"BOOM\n")
        receipt = core.call("create.login", {"vault": "work", "title": "T", "fields": {}})
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), ("uncertain_write", "commit_unknown", "unknown"))
        self.assertNotIn("BOOM", json.dumps(receipt))

    def test_short_stdin_is_never_reported_as_made_through_the_real_runner_adapter_and_core(self):
        # review fix: a child that closes stdin with input remaining, then prints an id and exits 0, must not become `made`
        contract = synthetic_contract(operations=frozenset({"discover", "create.login", "create.note"}))
        config_path = os.path.join(self.ws.base, "config.json")
        config = {"schema": "protonpass-tools.config/v1",
                  "session": {"directory": self.ws.session, "type": "user", "executable": self.ws.exe},
                  "vaults": {"work": {"vault_id": "V-1", "share_id": "S-1", "search": False, "titles": False, "read": [], "create": True}}}
        with open(config_path, "w", encoding="utf-8") as fh:
            json.dump(config, fh)
        core = Core(host_identity=contract.host_pin, config_locator=config_path, port=PassCliAdapter(self.runner), contracts=(contract,))
        big = {"login.username": "U" * 60000, "login.password": "P-LONG-SENTINEL-" + "p" * 60000}  # about 120 KB: beyond the pipe buffer
        call = {"vault": "work", "title": "TITLE-SHORT-SENT", "fields": big}
        # positive control: a consuming child
        self.ws.scenario(stdin_mode="all", stdout=b"N-OK\n", record="rec.json")
        control = core.call("create.login", call)
        self.assertEqual((control["outcome"], control["change"], control["item_id"]), ("ok", "made", "N-OK"))
        sent = self.ws.read_json("rec.json")["stdin_len"]
        self.assertGreater(sent, 100000)
        # a child that closes stdin unread and still exits 0 with an id
        for mode in ("close", None):
            with self.subTest(mode=mode):
                spy = SpawnSpy()
                self.ws.scenario(stdout=b"N-SHORT\n", **({"stdin_mode": mode} if mode else {}))
                with mock.patch.object(subprocess, "Popen", spy):
                    receipt = core.call("create.login", call)
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"], receipt["change"]),
                                 ("uncertain_write", "commit_unknown", "contact_operator", "unknown"))
                for absent in ("item_id", "vault", "binding"):
                    self.assertNotIn(absent, receipt)
                self.assertEqual(spy.calls, 1)  # one write process: no retry, no readback
                text = json.dumps(receipt)
                for secret in ("TITLE-SHORT-SENT", "P-LONG-SENTINEL", "N-SHORT"):
                    self.assertNotIn(secret, text)
        # a timeout with an unsent tail is uncertain too
        self.ws.scenario(sleep=30)
        fast = Core(host_identity=contract.host_pin, config_locator=config_path, port=PassCliAdapter(self.runner), contracts=(contract,),
                    limits=Limits(wall_clock_s=1.5))
        receipt = fast.call("create.login", call)
        self.assertEqual((receipt["outcome"], receipt["change"]), ("uncertain_write", "unknown"))
        for record in self.log_handler.records:
            for secret in ("TITLE-SHORT-SENT", "P-LONG-SENTINEL"):
                self.assertNotIn(secret, record.getMessage())


# -- gate and static checks ----------------------------------------------------------------------------------------
class SandboxGateTests(unittest.TestCase):
    def import_gate(self, env, root=ROOT):
        code = "import sys; sys.path.insert(0, sys.argv[1]); import process_tests"
        return subprocess.run([sys.executable, "-B", "-I", "-c", code, root], env=env, cwd="/", capture_output=True,
                              shell=False, timeout=60, check=False)

    def scratch_layout(self, siblings=("protonpass_tools", "tests")):
        """A writable copy of the guard module with sibling source directories: the guard derives them from its location."""
        root = os.path.realpath(tempfile.mkdtemp(prefix="ppt-gate-"))
        self.addCleanup(shutil.rmtree, root, True)
        package = os.path.join(root, "process_tests")
        os.mkdir(package)
        shutil.copyfile(os.path.join(ROOT, "process_tests", "__init__.py"), os.path.join(package, "__init__.py"))
        for name in siblings:
            os.mkdir(os.path.join(root, name))
        return root, [os.path.join(root, name) for name in ("process_tests",) + tuple(siblings)]

    @staticmethod
    def readonly_everywhere():
        """statvfs that reports a read-only mount but still fails for a missing path, like the real call."""
        def statvfs(path):
            os.stat(path)
            return SimpleNamespace(f_flag=os.ST_RDONLY)

        return mock.patch.object(gate_module.os, "statvfs", statvfs)

    def test_native_import_is_refused_when_home_has_content_even_with_marker_and_absent_real_home(self):
        visible = os.path.join("/home", "ppt-gate-visible")  # must sit under the sandbox's /home to make it non-empty
        os.mkdir(visible)
        self.addCleanup(os.rmdir, visible)
        proc = self.import_gate(dict(os.environ))  # marker, no routes, keyctl denied and PPT_REAL_HOME absent all hold
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(b"must run inside", proc.stderr)

    def test_native_import_is_refused_when_the_source_directories_are_writable(self):
        root, _dirs = self.scratch_layout()
        proc = self.import_gate(dict(os.environ), root)  # same environment, but the copy sits on a writable mount
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(b"must run inside", proc.stderr)

    def test_native_import_is_refused_when_a_source_directory_is_missing(self):
        root, _dirs = self.scratch_layout(siblings=())
        proc = self.import_gate(dict(os.environ), root)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(b"must run inside", proc.stderr)

    def test_gate_paired_controls_reach_each_new_predicate(self):
        _root, dirs = self.scratch_layout()
        empty_home = tempfile.mkdtemp(prefix="ppt-home-")
        self.addCleanup(shutil.rmtree, empty_home, True)
        with self.readonly_everywhere():
            gate_module._gate(source_dirs=dirs, home=empty_home)  # control: everything observable is fine -> accepted
            with open(os.path.join(empty_home, "leftover"), "w") as fh:
                fh.write("x")
            with self.assertRaises(RuntimeError):  # only /home differs
                gate_module._gate(source_dirs=dirs, home=empty_home)
            with self.assertRaises(RuntimeError):  # /home cannot be listed
                gate_module._gate(source_dirs=dirs, home=os.path.join(empty_home, "missing"))
            os.unlink(os.path.join(empty_home, "leftover"))
            with self.assertRaises(RuntimeError):  # only one source directory is missing
                gate_module._gate(source_dirs=dirs + [os.path.join(dirs[0], "no-such-sibling")], home=empty_home)
            gate_module._gate(source_dirs=dirs, home=empty_home)  # control again: accepted
        with self.assertRaises(RuntimeError):  # the real statvfs: the scratch copy is writable
            gate_module._gate(source_dirs=dirs, home=empty_home)

    def real_home_env(self, path):
        env = dict(os.environ)
        env["PPT_REAL_HOME"] = path
        return env

    def test_native_import_is_refused_when_the_real_home_is_a_dangling_symlink(self):
        base = os.path.realpath(tempfile.mkdtemp(prefix="ppt-gate-"))
        self.addCleanup(shutil.rmtree, base, True)
        dangling = os.path.join(base, "home-link")
        os.symlink(os.path.join(base, "nowhere"), dangling)  # os.path.exists() is False for it, but the entry is present
        proc = self.import_gate(self.real_home_env(dangling))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(b"must run inside", proc.stderr)

    def test_native_import_is_refused_when_the_real_home_is_a_valid_symlink(self):
        base = os.path.realpath(tempfile.mkdtemp(prefix="ppt-gate-"))
        self.addCleanup(shutil.rmtree, base, True)
        link = os.path.join(base, "home-link")
        os.symlink("/usr", link)
        proc = self.import_gate(self.real_home_env(link))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(b"must run inside", proc.stderr)

    def test_native_import_is_refused_when_the_presence_of_the_real_home_cannot_be_established(self):
        base = os.path.realpath(tempfile.mkdtemp(prefix="ppt-gate-"))
        self.addCleanup(shutil.rmtree, base, True)
        locked = os.path.join(base, "locked")
        os.mkdir(locked)
        self.addCleanup(os.chmod, locked, 0o700)  # runs before the rmtree above
        os.chmod(locked, 0o000)  # lstat of locked/home fails with EACCES: unknown, not absent
        proc = self.import_gate(self.real_home_env(os.path.join(locked, "home")))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(b"must run inside", proc.stderr)

    def test_native_import_accepts_a_confirmed_absent_real_home_in_a_readable_parent(self):
        base = os.path.realpath(tempfile.mkdtemp(prefix="ppt-gate-"))
        self.addCleanup(shutil.rmtree, base, True)
        self.assertEqual(self.import_gate(self.real_home_env(os.path.join(base, "no-such-home"))).returncode, 0)

    def test_gate_paired_controls_for_the_real_home_facts(self):
        base = os.path.realpath(tempfile.mkdtemp(prefix="ppt-gate-"))
        self.addCleanup(shutil.rmtree, base, True)
        dangling = os.path.join(base, "dangling")
        os.symlink(os.path.join(base, "nowhere"), dangling)
        locked = os.path.join(base, "locked")
        os.mkdir(locked)
        self.addCleanup(os.chmod, locked, 0o700)
        os.chmod(locked, 0o000)
        with mock.patch.dict(os.environ, {"PPT_REAL_HOME": os.path.join(base, "absent")}):
            gate_module._gate()  # control: a confirmed absence with the real mounts is accepted
        for name, path in (("dangling symlink", dangling), ("unreadable parent", os.path.join(locked, "home")),
                           ("present directory", base)):
            with self.subTest(case=name), mock.patch.dict(os.environ, {"PPT_REAL_HOME": path}):
                with self.assertRaises(RuntimeError):
                    gate_module._gate()

    def test_gate_refuses_a_required_source_path_that_is_not_a_directory(self):
        real_dirs = list(gate_module._SOURCE_DIRS)
        gate_module._gate(source_dirs=real_dirs)  # control: the real read-only directories are accepted
        read_only_file = "/usr/bin/python3"  # a regular file on the launcher's read-only /usr: RO, but not a directory
        self.assertTrue(os.statvfs(read_only_file).f_flag & os.ST_RDONLY)
        for position in range(len(real_dirs)):
            with self.subTest(position=position):
                mixed = list(real_dirs)
                mixed[position] = read_only_file
                with self.assertRaises(RuntimeError):
                    gate_module._gate(source_dirs=mixed)
        with self.assertRaises(RuntimeError):
            gate_module._gate(source_dirs=real_dirs + [os.path.join(real_dirs[0], "__init__.py")])  # a file inside

    def test_gate_refuses_when_the_mount_state_cannot_be_read(self):
        _root, dirs = self.scratch_layout()
        empty_home = tempfile.mkdtemp(prefix="ppt-home-")
        self.addCleanup(shutil.rmtree, empty_home, True)
        with mock.patch.object(gate_module.os, "statvfs", side_effect=OSError(errno.EIO, "I/O error")):
            with self.assertRaises(RuntimeError):
                gate_module._gate(source_dirs=dirs, home=empty_home)

    def test_package_refuses_to_import_without_the_sandbox_mark_or_with_a_visible_home(self):
        proc = self.import_gate({})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(b"must run inside", proc.stderr)
        visible = dict(os.environ, PPT_REAL_HOME="/usr")
        self.assertNotEqual(self.import_gate(visible).returncode, 0)
        wrong_mark = dict(os.environ, PPT_PROCESS_SANDBOX="other")
        self.assertNotEqual(self.import_gate(wrong_mark).returncode, 0)
        relative = dict(os.environ, PPT_REAL_HOME="relative/home")
        self.assertNotEqual(self.import_gate(relative).returncode, 0)

    def test_package_imports_inside_the_sandbox(self):
        self.assertEqual(self.import_gate(dict(os.environ)).returncode, 0)

    def test_this_process_is_inside_the_sandbox(self):
        self.assertEqual(os.environ["PPT_PROCESS_SANDBOX"], "bwrap-v1")
        self.assertFalse(os.path.exists(os.environ["PPT_REAL_HOME"]))


def _tree(relative):
    with open(os.path.join(ROOT, relative), "r", encoding="utf-8") as fh:
        source = fh.read()
    return source, ast.parse(source)


def _import_tokens(tree):
    tokens = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                tokens.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            tokens.append("." * node.level + (node.module or ""))
            tokens.extend(alias.name for alias in node.names)
    return tokens


class StaticTests(unittest.TestCase):
    NEW_MODULES = ("protonpass_tools/runner.py", "protonpass_tools/qualification.py")
    UNTOUCHED = ("protonpass_tools/core.py", "protonpass_tools/contracts.py", "protonpass_tools/pass_cli.py",
                 "protonpass_tools/__init__.py")

    def test_new_modules_have_no_shell_eval_or_shellish_calls(self):
        for relative in self.NEW_MODULES:
            _, tree = _tree(relative)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func = node.func
                    name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
                    self.assertNotIn(name, {"eval", "exec", "system", "popen", "execv", "execve", "fork", "spawn",
                                            "posix_spawn", "chmod", "fchmod", "getenv", "putenv"}, relative)
                    for kw in node.keywords:
                        self.assertNotEqual(kw.arg, "preexec_fn", relative)
                        if kw.arg == "shell":
                            self.assertIs(kw.value.value if isinstance(kw.value, ast.Constant) else None, False, relative)
                if isinstance(node, ast.Attribute):
                    self.assertNotEqual(node.attr, "environ", relative)  # nothing reads the ambient environment

    def test_new_modules_import_nothing_networked_or_ambient(self):
        banned = {"socket", "ssl", "urllib", "http", "ctypes", "pty", "shlex", "logging", "keyring", "requests",
                  "asyncio", "multiprocessing", "shutil", "webbrowser", "ftplib", "smtplib", "telnetlib", "xmlrpc",
                  "importlib", "pickle"}
        for relative in self.NEW_MODULES:
            _, tree = _tree(relative)
            for token in _import_tokens(tree):
                self.assertNotIn(token.split(".")[0], banned, relative)
                self.assertNotEqual(token, "environ", relative)  # `from os import environ` reads the ambient environment
                self.assertNotIn("tests", token.split("."), relative)

    def test_qualification_builds_no_contract_and_never_names_proton_cli(self):
        source, tree = _tree("protonpass_tools/qualification.py")
        self.assertNotIn("proton-cli", source)
        self.assertNotIn("restrictions_proved=True", source)
        self.assertNotIn("contracts", [t.lstrip(".") for t in _import_tokens(tree)])
        for relative in self.NEW_MODULES:
            _, new_tree = _tree(relative)
            names = {n.id for n in ast.walk(new_tree) if isinstance(n, ast.Name)}
            names |= {n.attr for n in ast.walk(new_tree) if isinstance(n, ast.Attribute)}
            names |= set(_import_tokens(new_tree))
            self.assertNotIn("CapabilityContract", names, relative)
            self.assertNotIn("ErrorClass", names, relative)
        runner_source, _ = _tree("protonpass_tools/runner.py")
        for text in ("restrictions_proved=True", "shell=True", "import logging"):
            self.assertNotIn(text, runner_source)

    def test_core_contracts_adapter_and_package_do_not_import_the_new_modules(self):
        for relative in self.UNTOUCHED:
            _, tree = _tree(relative)
            for token in _import_tokens(tree):
                self.assertFalse({"runner", "qualification"} & set(token.split(".")), relative)

    def test_process_tests_never_import_the_tests_package(self):
        found = 0
        for root, dirs, files in os.walk(os.path.join(ROOT, "process_tests")):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            for name in files:
                if not name.endswith(".py"):
                    continue
                found += 1
                with open(os.path.join(root, name), "r", encoding="utf-8") as fh:
                    tree = ast.parse(fh.read())
                for token in _import_tokens(tree):
                    self.assertNotEqual(token.split(".")[0], "tests", name)
        self.assertGreaterEqual(found, 4)

    def test_the_runner_spawns_with_the_fixed_policy(self):
        source, tree = _tree("protonpass_tools/runner.py")
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and n.func.attr == "Popen"]
        self.assertEqual(len(calls), 1)
        keywords = {kw.arg: kw.value for kw in calls[0].keywords}
        self.assertEqual(set(keywords), {"shell", "stdin", "stdout", "stderr", "bufsize", "env", "cwd", "close_fds",
                                         "start_new_session"})
        for name, value in (("shell", False), ("bufsize", 0), ("close_fds", True), ("start_new_session", True),
                            ("cwd", "/")):
            self.assertEqual(keywords[name].value, value, name)
        self.assertTrue(re.search(r'"PASS_LOG_LEVEL": "off"', source))

    def test_the_only_optional_environment_is_the_fixed_filesystem_session_constant(self):
        source, tree = _tree("protonpass_tools/runner.py")
        self.assertEqual(runner_module._FS_SESSION_ENV, (
            ("PROTON_PASS_KEY_PROVIDER", "fs"), ("PROTON_PASS_NO_UPDATE_CHECK", "1"),
            ("PROTON_PASS_DISABLE_TELEMETRY", "1"), ("RUST_LOG", "off")))
        for banned in ("ENCRYPTION_KEY", "PASSWORD", "ACCESS_TOKEN", "PROXY", "proxy"):
            self.assertNotIn(banned, source, banned)  # the runner source names no key, token, password or proxy variable
        # one Popen whose ``env`` is a plain name; the name is assigned once, from a three-key literal, and its only
        # update takes exactly the module constant (the choice between them is the constructor's flag)
        popen = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and n.func.attr == "Popen"]
        self.assertEqual(len(popen), 1)
        env_kws = [kw.value for kw in popen[0].keywords if kw.arg == "env"]
        self.assertEqual(len(env_kws), 1)
        self.assertIsInstance(env_kws[0], ast.Name)
        env_name = env_kws[0].id
        assigns = [n for n in ast.walk(tree) if isinstance(n, ast.Assign) and len(n.targets) == 1
                   and isinstance(n.targets[0], ast.Name) and n.targets[0].id == env_name]
        # Community profile addition: the name is assigned in exactly two places - the unchanged three-key literal of the official
        # runner and, in the profile branch, ``dict(self._profile.environment(session))`` (the profile's own fixed answer).
        self.assertEqual(len(assigns), 2)
        literal = [a for a in assigns if isinstance(a.value, ast.Dict)]
        profile = [a for a in assigns if not isinstance(a.value, ast.Dict)]
        self.assertEqual((len(literal), len(profile)), (1, 1))
        self.assertEqual([k.value for k in literal[0].value.keys], ["PROTON_PASS_SESSION_DIR", "PASS_LOG_LEVEL", "HOME"])
        call = profile[0].value
        self.assertTrue(isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == "dict" and len(call.args) == 1)
        inner = call.args[0]
        self.assertTrue(isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute) and inner.func.attr == "environment")
        assigns = literal
        updates = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                   and n.func.attr == "update" and isinstance(n.func.value, ast.Name) and n.func.value.id == env_name]
        self.assertEqual(len(updates), 1)
        self.assertEqual([a.id for a in updates[0].args if isinstance(a, ast.Name)], ["_FS_SESSION_ENV"])
        self.assertEqual(len(updates[0].args) + len(updates[0].keywords), 1)


if __name__ == "__main__":
    unittest.main()
