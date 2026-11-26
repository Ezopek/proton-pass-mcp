"""Process-runner tests. These start real (synthetic) processes, so they refuse to import unless the observable
properties of the bwrap sandbox built by scripts/test_runner.py hold: the sandbox marker, only the loopback
interface and no routes, the keyctl family denied by seccomp, an empty /home with the real home CONFIRMED absent
(lstat says "no such file"; a present entry such as a dangling symlink, or an unknown fact such as EACCES, refuses),
and the three source paths (this package and its siblings protonpass_tools and tests) being directories on read-only
mounts; a missing path or any I/O failure refuses. Never import
``tests.*`` from here: that package installs the process-denying audit hook.

What this guard is: a check of facts it can observe, to stop an accidental run outside the launcher's sandbox (for
example a plain ``unittest discover`` on the host). What it is not: the marker does not prove the launcher's identity
and a hostile same-UID Python environment can forge every observation. The OS boundary itself is the launcher's bwrap.
"""

import ctypes
import errno
import os
import platform
import stat

_KEYRING_SYSCALLS = {"x86_64": (248, 249, 250), "aarch64": (217, 218, 219)}  # add_key, request_key, keyctl
_PACKAGE = os.path.dirname(os.path.abspath(__file__))
_SOURCE_DIRS = (_PACKAGE, os.path.join(os.path.dirname(_PACKAGE), "protonpass_tools"),
                os.path.join(os.path.dirname(_PACKAGE), "tests"))


def _refuse():
    raise RuntimeError("process_tests must run inside the sandbox of scripts/test_runner.py")


def _confirmed_absent(path):
    """True only when lstat answers "no such file". A present entry (a dangling symlink included) or an unknown
    fact (EACCES, ELOOP, ...) is not an absence: ``os.path.exists`` would fold all of those into False."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def _readonly_directory(path):
    """A required source path must be a directory (followed through symlinks) on a read-only mount."""
    return stat.S_ISDIR(os.stat(path).st_mode) and bool(os.statvfs(path).f_flag & os.ST_RDONLY)


def _gate(source_dirs=_SOURCE_DIRS, home="/home"):
    if os.environ.get("PPT_PROCESS_SANDBOX") != "bwrap-v1":
        _refuse()
    real_home = os.environ.get("PPT_REAL_HOME", "")
    if not real_home.startswith("/") or not _confirmed_absent(real_home):
        _refuse()
    try:
        with open("/proc/net/dev", encoding="ascii") as fh:
            interfaces = [line.split(":")[0].strip() for line in fh.read().splitlines()[2:]]
        with open("/proc/net/route", encoding="ascii") as fh:
            routes = fh.read().splitlines()[1:]
    except OSError:
        _refuse()
    if [name for name in interfaces if name != "lo"] or routes:
        _refuse()
    # An absent PPT_REAL_HOME proves nothing by itself (the caller supplies it): observe /home and the source mounts.
    # A missing directory or any I/O failure is a refusal, never a pass.
    try:
        home_entries = os.listdir(home)
        writable = [d for d in source_dirs if not _readonly_directory(d)]
    except OSError:
        _refuse()
    if home_entries or writable:
        _refuse()
    numbers = _KEYRING_SYSCALLS.get(platform.machine())
    if numbers is None:
        _refuse()
    libc = ctypes.CDLL(None, use_errno=True)
    for number in numbers:  # NULL-argument calls: only the seccomp filter answers EPERM
        if libc.syscall(number, 0, 0, 0, 0, 0) != -1 or ctypes.get_errno() != errno.EPERM:
            _refuse()


_gate()
