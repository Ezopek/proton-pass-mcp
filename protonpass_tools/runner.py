"""Bounded host process boundary for the adapter's ``ProcessRunner`` port (Story 3.1 slice A).

``OfficialProcessRunner.run(ProcessSpec) -> ProcessOutcome`` starts exactly one fixed, hash-pinned executable with
one of the adapter's four argv shapes, a scrubbed environment, closed stdin (except the create shape, whose template is
written to the child's stdin in bounded non-blocking chunks and never appears in argv, a repr or an exception),
separately capped output and a single monotonic deadline, in an owned process group. Once the child's pid is known (``Popen`` returned) the group is
SIGKILLed before it is reaped, on every exit path of the worker; see the limits below for what that does not cover.

This module performs no login, unlock, renewal, keyring, daemon or installer work, never looks anything up on PATH,
never logs and never carries process output or paths in exceptions or ``repr``. ``contained`` is always False:
only the owned process group is killed, so a descendant that calls ``setsid`` escapes (documented residual).
It is Linux only and needs ``os.pidfd_open``.

Environment: by default the child gets exactly three variables (session directory, log level off, ``HOME`` = the session
directory). The constructor keyword ``key_provider`` is ``None`` (default, unchanged) or exactly the string ``"fs"``, which
adds only four fixed vendor constants (``_FS_SESSION_ENV``: the filesystem key provider, the update-check and telemetry
switches and a log filter) for a fresh, task-private session; anything else is refused before any spawn with the code
``key_provider_invalid``. It is not a general environment API, selects no other key provider and passes nothing from a
caller or the ambient environment. These vendor switches are requested settings: the module does not claim that they alone
prove the absence of telemetry or network access in another runtime.

Finite time bound, by API boundary. (A) ``OfficialProcessRunner.run(ProcessSpec)`` and
``OfficialProcessRunner.probe_version(timeout_s)``, called on an already constructed instance, execute the whole
sequence (directory check, executable verification, spawn, supervision, kill, reap, close) in ONE daemon worker thread
per call while the caller waits for at most ``timeout_s + CALLER_GRACE_S`` for an outcome (plus a final join of the
finished worker, itself bounded by ``REAP_S``). That bound is the contract of these two instance methods only.
(B) Synchronous preparation is outside it. The constructor ``OfficialProcessRunner(...)`` and the public checks
(``check_private_directory``, ``check_executable_file``, ``sha256_file`` and ``hash_and_stat``) run in the caller's
thread and have no total deadline; the optional deadline of ``hash_and_stat`` is only checked between chunks, so it is
cooperative, not a hard bound (inside (A) the hard bound is the caller wait). The standalone helpers of
``qualification.py`` are preparation too: ``qualification.probe_version`` constructs a runner before it calls the
bounded instance method, and ``inspect_executable`` and ``propose_candidates`` do synchronous filesystem work. A stalled
filesystem call in any of them is not cut off by this module. A trusted controller that needs a total deadline for
preparation must run it under its own outer supervised boundary (for example a separate process that can be killed; a
thread timeout cannot cancel a stalled syscall); this module does not enforce one. In the rest of this docstring "its
bound", "the caller's bound" and "the bound" mean the bounded caller wait of (A).
The bound is for the caller. If the worker is stuck in an uninterruptible syscall it
lingers until that syscall returns; it then does not spawn (the supervisor re-checks the abandoned flag and the
deadline immediately before ``Popen``). That check narrows the window but cannot make check-and-fork atomic against OS
preemption, so a process may still start after the caller returned.

What is and is not cleaned up, precisely. (1) A child whose ``Popen`` has returned is published, so it is killed and
reaped by the worker even when the caller already gave up; the caller may also signal a published, still unreaped group
(a harmless duplicate SIGKILL before the reap; the invariant is that nothing is signalled after the group has been
withdrawn or reaped, because the pgid could be reused). (2) ``Popen`` is opaque: between the fork and its return there
is no published pid, so the caller cannot signal that child, and if the constructor stays stuck no cleanup completes.
The caller still returns within its bound and the stuck worker keeps its capacity slot; the child is cleaned only after
``Popen`` returns. (3) A caller that gave up receives ``timeout`` (never ``spawn_failed``): an unknown outcome, because
a spawn may exist or may still happen. There is no automatic retry. This is bounded execution with truthful unknowns,
not an absolute "no orphan" guarantee; that would need an OS boundary (cgroup, pid namespace) that is not built here.

Worker admission (a mechanical resource bound, not a grant): every call needs a slot of a process-wide semaphore
(``MAX_ACTIVE_WORKERS``, shared by all runner instances). The slot is given back as the worker's very last act, after
its outcome is stored and ``done`` is set, and a caller that got an outcome waits (at most ``REAP_S``) for that worker
to finish, so a returned call has normally released its slot (if that join times out the worker simply still holds
it). A leader that survived SIGKILL for more than ``REAP_S`` keeps its slot: it
moves into a list of at most ``MAX_ACTIVE_WORKERS`` entries and each admission polls those leaders without blocking
(``Popen.poll``, which reaps) and frees the slot of any that have died. There is no watcher thread and no blocking wait,
and the admission polling sends no signal at all; a stuck leader simply keeps its capacity until a later admission sees
it gone. When all slots are
taken a new call is refused as ``spawn_failed`` (nothing ran) instead of starting another thread.

Error payloads: the public checks (``check_private_directory``, ``check_executable_file``, ``hash_and_stat``,
``sha256_file``) and the constructor raise a ``RunnerConfigError`` that carries only a fixed code: no cause, no context,
no raw ``OSError``. Traceback frame locals are not covered by that promise.

Documented residuals (same-UID and operational, none promotes a live capability): the executable is hashed and then
executed by path, so a same-UID swap in that window is not prevented; ownership of ancestor directories is not
checked; the child gets no rlimits (core dumps, process count) and no parent-death signal; a leader that survives
SIGKILL for more than ``REAP_S`` (uninterruptible state) is reported as ``timeout``, its slot stays held (see above) and
the kernel owns the process until it is reaped by a later admission or the interpreter exits; if the
interpreter itself exits while a call is in flight, the daemon worker is torn down without kill or reap and the child
(its own session) is left running; the cached digest is keyed on file metadata, so a metadata-preserving edit is not
detected. Any
group-writable or other-writable executable or ancestor (sticky directories excepted) is refused, even when the group
equals the caller's effective group: nothing proves such a group is private.
"""

import functools
import hashlib
import hmac
import math
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import threading
import time

from .pass_cli import ProcessOutcome, ProcessSpec

MAX_STREAM_LIMIT = 32 * 1024 * 1024
MAX_TIMEOUT_CEILING_S = 3600.0  # upper bound for any runner's max_timeout_s (keeps select() arguments sane)
DRAIN_GRACE_S = 1.0  # how long pipes may stay open after the leader has exited
REAP_S = 1.0  # bound on the final wait() after SIGKILL
CALLER_GRACE_S = REAP_S + 0.5  # how long past the deadline the caller waits for its worker
MAX_ACTIVE_WORKERS = 16  # running plus abandoned workers, across every runner instance in this process
_READ_CHUNK = 65536
_WRITE_CHUNK = 65536
MAX_STDIN_BYTES = 1024 * 1024  # a create template; any other shape has no stdin
_HASH_CHUNK = 1024 * 1024

_ID = re.compile(r"[A-Za-z0-9._~+/=:-]{1,512}")
_FIELD = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_PIN = re.compile(r"[0-9a-f]{64}")

_WORKER_SLOTS = threading.BoundedSemaphore(MAX_ACTIVE_WORKERS)  # held from admission until the worker has exited
_UNREAPED = []  # (Popen, slots) of leaders that outlived SIGKILL + REAP_S; each entry keeps exactly one slot
_UNREAPED_LOCK = threading.Lock()
_REFUSED = ProcessOutcome("spawn_failed", None, b"", b"", False)
_TIMEOUT = ProcessOutcome("timeout", None, b"", b"", False)
# The one optional child environment: the vendor filesystem key-provider session mode, selected only by the constructor
# opt-in ``key_provider="fs"``. Fixed constants; nothing from a caller or from the ambient environment is copied in.
_FS_SESSION_ENV = (("PROTON_PASS_KEY_PROVIDER", "fs"), ("PROTON_PASS_NO_UPDATE_CHECK", "1"),
                   ("PROTON_PASS_DISABLE_TELEMETRY", "1"), ("RUST_LOG", "off"))


class RunnerConfigError(Exception):
    """A configuration or refusal reason. Carries only a fixed code string, never a path or output."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _fail(code):
    raise RunnerConfigError(code) from None


def _code_only(function):
    """Public checks re-raise their error OUTSIDE any handler, so no raw OSError stays in ``__context__``.

    ``_fail`` is called from inside ``except OSError`` blocks; Python then attaches that OSError (its ``filename`` is
    the path) as the new exception's context. Re-raising after the handler has ended leaves a bare code-only error.
    (Frame locals of a traceback are not covered by this promise.)
    """
    @functools.wraps(function)
    def wrapper(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except RunnerConfigError as exc:
            code = exc.code
        raise RunnerConfigError(code) from None

    return wrapper


class _Call:
    """Per-call state shared by the caller and its single worker: a lock, ``abandoned``, ``proc``, ``outcome``."""

    __slots__ = ("lock", "abandoned", "proc", "outcome", "done", "spawned", "unreaped", "stdin")

    def __init__(self, stdin=b""):
        self.stdin = stdin  # a create's template, held only for the life of this call (never logged, stored or returned)
        self.lock = threading.Lock()
        self.abandoned = False
        self.spawned = False  # set once Popen returned: from then on a failure is "lost" (timeout), never spawn_failed
        self.proc = None
        self.unreaped = None  # the leader, when it survived SIGKILL past REAP_S: it keeps this call's slot
        self.outcome = None
        self.done = threading.Event()


def _reconcile_unreaped():
    """Nonblocking: reap leaders that have died since and give their slots back. Never waits, never signals."""
    with _UNREAPED_LOCK:
        alive = []
        for proc, slots in _UNREAPED:
            if proc.poll() is None:
                alive.append((proc, slots))
            else:
                slots.release()
        _UNREAPED[:] = alive


# -- filesystem checks ------------------------------------------------------------------------
def _writable_by_others(st):
    """Any group- or other-writable bit.

    A group equal to the caller's effective group is deliberately NOT treated as private: nothing here proves who else
    is a member, and a member could replace the path between the hash check and the exec. The operator fixes the
    layout (``chmod g-w``) instead of the runner guessing; the runner itself never changes a mode.
    """
    return bool(st.st_mode & 0o022)


def _check_path_syntax(path):
    if type(path) is not str or not path or "\x00" in path or not path.startswith("/"):
        _fail("path_unusable")
    if os.path.normpath(path) != path:
        _fail("path_not_normalized")
    try:
        if os.path.realpath(path) != path:
            _fail("path_not_real")
        parent = path
        while True:
            parent = os.path.dirname(parent)
            st = os.lstat(parent)
            if not stat.S_ISDIR(st.st_mode):
                _fail("path_unusable")
            if _writable_by_others(st) and not st.st_mode & stat.S_ISVTX:
                _fail("ancestor_writable")
            if parent == "/":
                break
    except (OSError, ValueError):
        _fail("path_unusable")


@_code_only
def check_private_directory(path):
    """The session directory: normalized, real, a non-symlink directory owned by the euid, mode 0700. Never chmod-ed."""
    _check_path_syntax(path)
    try:
        st = os.lstat(path)
    except (OSError, ValueError):
        _fail("session_directory_unusable")
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
        _fail("session_directory_unusable")
    if stat.S_IMODE(st.st_mode) != 0o700:  # exactly rwx for the owner: no group/other bits, no setuid/setgid/sticky
        _fail("session_directory_mode")


@_code_only
def check_executable_file(path):
    """A regular, non-symlink, owner-executable file owned by the euid or root and not group/other writable."""
    _check_path_syntax(path)
    try:
        st = os.lstat(path)
    except (OSError, ValueError):
        _fail("executable_unusable")
    _check_executable_stat(st)
    return st


def _check_executable_stat(st):
    if not stat.S_ISREG(st.st_mode) or st.st_uid not in (os.geteuid(), 0):
        _fail("executable_unusable")
    if _writable_by_others(st) or st.st_mode & (stat.S_ISUID | stat.S_ISGID) or not st.st_mode & stat.S_IXUSR:
        _fail("executable_mode")  # group- or other-writable and setuid/setgid binaries are never run


@_code_only
def hash_and_stat(path, deadline=None):
    """Stream the SHA-256 of a file opened with O_NOFOLLOW; returns (hexdigest, fstat result).

    With a monotonic ``deadline`` the check happens between chunks and fails closed (``RunnerConfigError("deadline")``).
    """
    _check_path_syntax(path)
    fd = None
    try:
        # O_NONBLOCK: a path swapped to a FIFO between the lstat and this open must not hang the caller
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            _fail("executable_unusable")
        digest = hashlib.sha256()
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                _fail("deadline")
            chunk = os.read(fd, _HASH_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
        return digest.hexdigest(), st
    except (OSError, ValueError):
        _fail("executable_unreadable")
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def sha256_file(path):
    return hash_and_stat(path)[0]


# -- argument validation ------------------------------------------------------------------------
def _is_limit(value):
    return type(value) is int and 0 <= value <= MAX_STREAM_LIMIT


def _is_timeout(value, maximum):
    try:
        return type(value) in (int, float) and math.isfinite(value) and 0 < value <= maximum
    except OverflowError:  # an int too large for a float is simply not a usable timeout
        return False


def _allowed_argv(argv, executable):
    """True only for the adapter's three command shapes with every value one safe --name=value token."""
    if type(argv) is not tuple or not argv or any(type(part) is not str for part in argv) or argv[0] != executable:
        return False
    rest = argv[1:]

    def option(token, name, pattern):
        prefix = "--%s=" % name
        return token.startswith(prefix) and pattern.fullmatch(token[len(prefix):]) is not None

    if len(rest) == 4 and rest[0] == "item" and rest[1] == "list":
        return option(rest[2], "share-id", _ID) and rest[3] == "--output=json"
    if len(rest) == 5 and rest[0] == "item" and rest[1] == "view":
        return (option(rest[2], "share-id", _ID) and option(rest[3], "item-id", _ID)
                and (rest[4] == "--output=json" or option(rest[4], "field", _FIELD)))
    if _is_create(argv, executable):
        return option(rest[3], "share-id", _ID)
    return False


def _stdin_fits(spec, executable):
    """stdin is exactly bytes: non-empty and bounded for the create shape, empty (so /dev/null) for every other shape."""
    data = spec.stdin
    if type(data) is not bytes:
        return False
    if _is_create(spec.argv, executable):
        return 0 < len(data) <= MAX_STDIN_BYTES
    return data == b""


class _Feed:
    """The not-yet-written rest of a create's template. Held only by the one supervising call; never logged or stored."""

    __slots__ = ("view", "complete")

    def __init__(self, data):
        self.view = memoryview(data)
        self.complete = False  # True only once the pipe has ACCEPTED every byte (not that the child consumed them)

    def step(self, fd):
        """Write one chunk without blocking. True while more remains; False when done or when the child stopped reading.

        False does not say which: ``complete`` does. A write error (the child closed its end, possibly after a partial write) leaves
        ``complete`` False, and a template that never finished is never reported as written."""
        try:
            written = os.write(fd, self.view[:_WRITE_CHUNK])
        except BlockingIOError:
            return True
        except OSError:  # the child closed or lost its end (for example it exited without reading): nothing more can be sent
            return False
        self.view = self.view[written:]
        if len(self.view) > 0:
            return True
        self.complete = True
        return False


def _is_create(argv, executable):
    """The one shape that carries stdin: `item create <login|note> --share-id=S --from-template=-` (no output option: it prints a bare id)."""
    if type(argv) is not tuple or len(argv) != 6 or any(type(part) is not str for part in argv) or argv[0] != executable:
        return False
    return argv[1:3] == ("item", "create") and argv[3] in ("login", "note") and argv[5] == "--from-template=-"


# -- the runner -----------------------------------------------------------------------------------
class OfficialProcessRunner:
    """Runs one pinned executable for the adapter. Holds no per-call state; safe for concurrent calls."""

    def __init__(self, executable, session_directory, executable_sha256, *, max_timeout_s=300.0, key_provider=None, profile=None):
        if not sys.platform.startswith("linux") or not hasattr(os, "pidfd_open"):
            _fail("unsupported_platform")
        try:  # the attribute can exist while the syscall is refused (old kernel, seccomp): fail before any spawn
            os.close(os.pidfd_open(os.getpid()))
            pidfd_ok = True
        except OSError:
            pidfd_ok = False
        if not pidfd_ok:  # raised outside the handler: no raw OSError in the context chain
            _fail("unsupported_platform")
        if key_provider is not None and not (type(key_provider) is str and key_provider == "fs"):
            _fail("key_provider_invalid")  # only None (legacy) or exactly "fs"; checked before any filesystem work or spawn
        if profile is not None and not all(callable(getattr(profile, name, None)) for name in ("argv_allowed", "stdin_fits", "environment")):
            _fail("profile_invalid")  # a profile is an object answering exactly these three questions, nothing else
        check_executable_file(executable)
        check_private_directory(session_directory)
        if type(executable_sha256) is not str or not _PIN.fullmatch(executable_sha256):
            _fail("pin_invalid")
        if not _is_timeout(max_timeout_s, MAX_TIMEOUT_CEILING_S):
            _fail("max_timeout_invalid")
        self._fs_session = key_provider is not None  # a flag only: it can enable the fixed constants, never choose values
        self._profile = profile  # None: the official pass-cli shapes and environment (unchanged); else the community CLI's, see run()
        self._executable = executable
        self._session = session_directory
        self._pin = executable_sha256
        self._max_timeout = float(max_timeout_s)
        self._digest_cache = None  # (stat key, digest); replaced as one tuple, never mutated

    def __repr__(self):
        return "OfficialProcessRunner()"

    # -- public ---------------------------------------------------------------------------------
    def run(self, spec):
        try:
            allowed, fits = (_allowed_argv, _stdin_fits) if self._profile is None else (
                self._profile.argv_allowed, self._profile.stdin_fits)
            if (type(spec) is not ProcessSpec or spec.session_directory != self._session
                    or allowed(spec.argv, self._executable) is not True
                    or not _is_limit(spec.stdout_limit) or not _is_limit(spec.stderr_limit)
                    or not _is_timeout(spec.timeout_s, self._max_timeout)
                    or type(spec.stdin) is not bytes or len(spec.stdin) > MAX_STDIN_BYTES or fits(spec, self._executable) is not True):
                return _REFUSED
            return self._bounded(spec.argv, spec.stdout_limit, spec.stderr_limit, spec.timeout_s, spec.stdin)
        except Exception:  # noqa: BLE001 - never carry text
            return _REFUSED

    def probe_version(self, timeout_s=10.0):
        """Run ``(executable, "--version")`` with 4 KiB output limits. A separate method, never reachable via run()."""
        try:
            if not _is_timeout(timeout_s, self._max_timeout):
                return _REFUSED
            return self._bounded((self._executable, "--version"), 4096, 4096, timeout_s)
        except Exception:  # noqa: BLE001
            return _REFUSED

    # -- internals ------------------------------------------------------------------------------
    def _bounded(self, argv, stdout_limit, stderr_limit, timeout_s, stdin=b""):
        """Run the whole sequence in one daemon worker; the caller never waits past deadline + CALLER_GRACE_S."""
        start = time.monotonic()
        deadline = start + timeout_s
        call = _Call(stdin)
        _reconcile_unreaped()  # nonblocking: a leader that has died since is reaped and its slot comes back
        slots = _WORKER_SLOTS
        if not slots.acquire(blocking=False):  # running, abandoned or unreaped work fills the capacity: fail closed
            return _REFUSED
        try:
            worker = threading.Thread(target=self._work,
                                      args=(call, argv, stdout_limit, stderr_limit, deadline, slots), daemon=True)
            worker.start()
        except Exception:  # noqa: BLE001 - the thread never ran: nothing was started
            slots.release()
            return _REFUSED
        call.done.wait(max(0.0, deadline + CALLER_GRACE_S - time.monotonic()))
        with call.lock:
            outcome = call.outcome
            if outcome is None:
                call.abandoned = True
                proc = call.proc
                if proc is not None:  # published and not yet killed by the worker: unreaped, so the pgid is ours
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        pass
        if outcome is not None:
            worker.join(REAP_S)  # the worker's last act is giving back (or handing over) its slot: wait for it
            return outcome
        return _TIMEOUT  # a late spawn may exist (the worker cleans it up), so never spawn_failed

    def _work(self, call, argv, stdout_limit, stderr_limit, deadline, slots):
        outcome = _REFUSED
        try:
            outcome = self._sequence(call, argv, stdout_limit, stderr_limit, deadline)
        except Exception:  # noqa: BLE001
            outcome = _TIMEOUT if call.spawned else _REFUSED  # an unexpected failure after execution is never spawn_failed
        finally:
            try:
                with call.lock:
                    call.outcome = outcome
                call.done.set()
            finally:
                # The very last act. Capacity comes back only now that everything is finished - and not at all while
                # the leader is still unreaped: the slot then moves into the bounded unreaped list instead.
                if call.unreaped is None:
                    slots.release()
                else:
                    with _UNREAPED_LOCK:
                        _UNREAPED.append((call.unreaped, slots))

    def _sequence(self, call, argv, stdout_limit, stderr_limit, deadline):
        try:
            check_private_directory(self._session)
            self._verify_executable(deadline)
        except RunnerConfigError as exc:
            return _TIMEOUT if exc.code == "deadline" else _REFUSED  # verification used the budget: nothing started
        return self._supervise(call, argv, stdout_limit, stderr_limit, deadline)

    def _verify_executable(self, deadline=None):
        st = check_executable_file(self._executable)
        key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        cached = self._digest_cache
        if cached is not None and cached[0] == key:
            digest = cached[1]
        else:
            digest, fst = hash_and_stat(self._executable, deadline)
            _check_executable_stat(fst)
            if (fst.st_dev, fst.st_ino, fst.st_size, fst.st_mtime_ns, fst.st_ctime_ns) != key:
                _fail("executable_changed")
            self._digest_cache = (key, digest)
        if not hmac.compare_digest(digest, self._pin):
            _fail("executable_hash_mismatch")

    def _supervise(self, call, argv, stdout_limit, stderr_limit, deadline):
        session = self._session
        stdin = call.stdin
        if self._profile is None:
            env = {"PROTON_PASS_SESSION_DIR": session, "PASS_LOG_LEVEL": "off", "HOME": session}
            if self._fs_session:
                env.update(_FS_SESSION_ENV)
        else:  # the community CLI: only what its profile names, built from the session directory and fixed constants
            env = dict(self._profile.environment(session))
        with call.lock:  # the last refusal point: never start after the caller gave up or the budget is gone
            if call.abandoned or time.monotonic() >= deadline:
                return _TIMEOUT
        # Guarantee: this narrows the window but cannot close it (the OS may preempt this thread between the check
        # and the fork). A spawn that still lands is published at once and killed and reaped below.
        proc = None
        out = err = None
        verdict = None
        pidfd = None
        selector = None
        feed = None
        try:
            proc = subprocess.Popen(argv, shell=False, stdin=subprocess.PIPE if stdin else subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, bufsize=0, env=env, cwd="/", close_fds=True,
                                    start_new_session=True)
            with call.lock:  # publish at once: a caller that gives up can then kill the group
                call.proc = proc
                call.spawned = True
                abandoned = call.abandoned
            if abandoned:  # a late spawn that Popen did return is published here: this worker kills and reaps it below
                verdict = "timeout"
            else:
                out, err = bytearray(), bytearray()
                pidfd = os.pidfd_open(proc.pid)
                selector = selectors.DefaultSelector()
                for pipe, buf, limit in ((proc.stdout, out, stdout_limit), (proc.stderr, err, stderr_limit)):
                    os.set_blocking(pipe.fileno(), False)
                    selector.register(pipe.fileno(), selectors.EVENT_READ, (buf, limit))
                selector.register(pidfd, selectors.EVENT_READ, None)
                if proc.stdin is not None:  # a create's template: written in chunks beside the reads, so neither side can deadlock
                    os.set_blocking(proc.stdin.fileno(), False)
                    feed = _Feed(stdin)
                    selector.register(proc.stdin.fileno(), selectors.EVENT_WRITE, feed)
                open_pipes = 2
                exit_time = None
                while verdict is None and (open_pipes or exit_time is None):
                    now = time.monotonic()
                    end = deadline if exit_time is None else min(deadline, exit_time + DRAIN_GRACE_S)
                    if now >= end:
                        verdict = "timeout"
                        break
                    for key, _mask in selector.select(end - now):
                        if key.data is None:  # the leader exited (not reaped yet)
                            exit_time = time.monotonic()
                            selector.unregister(pidfd)
                            continue
                        if isinstance(key.data, _Feed):
                            if not key.data.step(key.fd):  # all written, or the child closed its end: stdin is done either way
                                selector.unregister(key.fd)
                                try:
                                    proc.stdin.close()
                                except Exception:  # noqa: BLE001
                                    pass
                            continue
                        buf, limit = key.data
                        try:
                            chunk = os.read(key.fd, min(_READ_CHUNK, limit + 1 - len(buf)))
                        except BlockingIOError:
                            continue
                        if not chunk:
                            selector.unregister(key.fd)
                            open_pipes -= 1
                            continue
                        buf += chunk
                        if len(buf) > limit:
                            verdict = "limit"
                            break
        except Exception:  # noqa: BLE001 - once the process exists a failure is "lost" (timeout), never "spawn_failed"
            verdict = "timeout"
        finally:
            if proc is not None:
                self._kill_and_reap(call, proc, pidfd, selector)
        if proc is None:  # Popen itself failed: nothing was started
            return _REFUSED
        stdout = bytes(out) if out is not None else b""
        stderr = bytes(err) if err is not None else b""
        code = proc.returncode
        written = not stdin or (feed is not None and feed.complete)  # no stdin to send, or the pipe took all of it
        if verdict is None and code is not None:
            return ProcessOutcome("exited", code, stdout, stderr, False, written)
        return ProcessOutcome(verdict or "timeout", None, stdout, stderr, False, written)

    @staticmethod
    def _kill_and_reap(call, proc, pidfd, selector):
        # SIGKILL the owned group BEFORE reaping: an unreaped leader still reserves the pgid. The caller may already
        # have sent one for a published, still unreaped group (a harmless duplicate); the invariant is that nothing is
        # signalled after the handle is withdrawn here (under the same lock) or after the reap, so a recycled pgid is
        # never hit.
        with call.lock:
            call.proc = None
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            proc.wait(timeout=REAP_S)
        except Exception:  # noqa: BLE001
            pass
        if proc.returncode is None:  # still alive or unreaped: it keeps this call's slot (see _work), no more waiting
            call.unreaped = proc
        for close in (proc.stdout.close, proc.stderr.close, proc.stdin.close if proc.stdin is not None else None,
                      selector.close if selector is not None else None,
                      (lambda: os.close(pidfd)) if pidfd is not None else None):
            if close is None:
                continue
            try:
                close()
            except Exception:  # noqa: BLE001
                pass
