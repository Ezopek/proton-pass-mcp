"""Offline harness guards (design section 12).

Installs a ``sys.addaudithook`` that refuses network, process and real-home
file events before any contact happens, and moves HOME/XDG to a synthetic
temporary directory while scrubbing account/provider environment variables.

This is a Python-level audit boundary. It observes audit events only; it does
not replace or monkeypatch ``socket.socket``. An OS network namespace is a
separate control (see ``scripts/test_offline.py``).
"""

import os
import re
import sys
import tempfile

try:  # the passwd database is not user configuration; absent in a bare sandbox
    import pwd
except ImportError:  # pragma: no cover
    pwd = None

REPO_ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))


class GuardError(BaseException):
    """Raised by the audit hook when a forbidden operation is attempted.

    A BaseException on purpose: product code that catches ``Exception`` must not
    be able to swallow a violation and let a test pass falsely. Every violation
    is also recorded in ``VIOLATIONS`` so harness teardown can assert none.
    """


VIOLATIONS = []


def drain_violations():
    """Return and clear recorded violations (guard regression tests only)."""
    seen = list(VIOLATIONS)
    del VIOLATIONS[:]
    return seen


_DENIED_EXACT = frozenset(
    {
        # network: every socket creation, any family/type, so no socket exists
        "socket.__new__",
        "socket.bind",
        "socket.connect",
        "socket.sendto",
        "socket.sendmsg",
        "socket.getaddrinfo",
        "socket.gethostbyname",
        "socket.gethostbyaddr",
        "socket.getnameinfo",
        "http.client.connect",
        "urllib.Request",
        "webbrowser.open",
        # processes
        "subprocess.Popen",
        "os.system",
        "os.exec",
        "os.posix_spawn",
        "os.spawn",
        "os.fork",
        "os.forkpty",
    }
)
_DENIED_PREFIXES = ("ctypes.",)

_SECRET_ENV = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|SESSION|COOKIE)", re.I)
_SCRUB_PREFIXES = (
    "PROTON_", "PASS_", "ANTHROPIC", "OPENAI", "OPENROUTER", "GITHUB", "GH_",
    "AWS_", "AZURE_", "GOOGLE_", "GEMINI", "CODEX", "SSH_", "GPG_",
    "DBUS_", "XDG_SESSION", "KEYRING", "GNOME_KEYRING", "SECRET_",
)

_state = {"installed": False, "real_homes": (), "allowed_roots": (), "synthetic_home": None, "tmp": None}


def _real_homes():
    homes = set()
    env_home = os.environ.get("HOME")
    if env_home:
        homes.add(os.path.realpath(env_home))
    if pwd is not None:
        try:
            homes.add(os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir))
        except KeyError:
            pass
    return tuple(sorted(h for h in homes if h and h != "/"))


def _under(path, root):
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _open_target(args):
    target = args[0] if args else None
    if isinstance(target, int):  # file descriptor, no path to judge
        return None
    try:
        return os.path.realpath(os.fsdecode(target))
    except (TypeError, ValueError):
        return None


def check_event(event, args, real_homes=None, allowed_roots=None):
    """Return a refusal reason for a forbidden audit event, else None.

    Pure function so positive and negative controls can test the policy.
    """
    if event in _DENIED_EXACT or event.startswith(_DENIED_PREFIXES):
        return "denied event %s" % event
    if event == "open":
        homes = _state["real_homes"] if real_homes is None else real_homes
        roots = _state["allowed_roots"] if allowed_roots is None else allowed_roots
        path = _open_target(args)
        if path is not None and any(_under(path, h) for h in homes):
            if not any(_under(path, r) for r in roots):
                return "open under the real home directory"
    return None


def _hook(event, args):
    reason = check_event(event, args)
    if reason is not None:
        VIOLATIONS.append(reason)
        raise GuardError(reason)


def install():
    """Install the audit hook once and point the environment at synthetic dirs."""
    if _state["installed"]:
        return _state
    homes = _real_homes()
    tmp = tempfile.mkdtemp(prefix="pptools-offline-")
    for name in list(os.environ):
        if name.startswith(_SCRUB_PREFIXES) or _SECRET_ENV.search(name):
            del os.environ[name]
    synth = os.path.join(tmp, "home")
    for sub in ("", ".config", ".local/share", ".cache"):
        os.makedirs(os.path.join(synth, sub), exist_ok=True)
    os.environ["HOME"] = synth
    os.environ["XDG_CONFIG_HOME"] = os.path.join(synth, ".config")
    os.environ["XDG_DATA_HOME"] = os.path.join(synth, ".local", "share")
    os.environ["XDG_CACHE_HOME"] = os.path.join(synth, ".cache")
    _state.update(
        real_homes=homes,
        allowed_roots=(REPO_ROOT, os.path.realpath(tmp), os.path.realpath(tempfile.gettempdir())),
        synthetic_home=synth,
        tmp=tmp,
        installed=True,
    )
    sys.addaudithook(_hook)
    return _state


def real_home():
    """First recorded real home path (never read), for guard regression tests."""
    return _state["real_homes"][0] if _state["real_homes"] else None
