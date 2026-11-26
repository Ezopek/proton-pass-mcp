"""Executable and version facts plus an honest capability descriptor (Story 3.1 slice A).

Nothing here qualifies the official CLI: no ``CapabilityContract`` is built, no operation is supported, no
restriction is proved and no error class is recorded. The vendor claim is controller-supplied and unverified.
The only code path that executes anything is ``probe_version`` (the runner's ``--version`` method, pinned by hash);
all other functions only stat, hash or compare.

Time bounds: see the ``runner.py`` module docstring, parts (A) and (B). Only the instance method ``OfficialProcessRunner.probe_version(timeout_s)``
has a bounded caller wait. The functions here do not: ``probe_version(facts, session_directory)`` constructs a runner
(synchronous filesystem checks) before it calls that method, and ``inspect_executable`` and ``propose_candidates`` do
synchronous filesystem work in the caller's thread; ``parse_version_output``, ``evaluate`` and ``describe`` do no I/O.
No function here promises an end-to-end deadline. They are advisory, controller-owned preparation helpers, not an
admitted bounded live-agent operation (no operation contract exists and no tool exposes them); a trusted controller
that needs a total preparation deadline runs them under its own outer supervised boundary.
"""

import os
import platform
import re
import stat
import sys
from dataclasses import dataclass

from .runner import OfficialProcessRunner, check_executable_file, hash_and_stat

# The exact shape observed from the real binary: ``Proton Pass CLI 2.6.0 (8bcac4c)\n``. Anything else is "unknown".
_VERSION_LINE = re.compile(r"Proton Pass CLI ([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}) \(([0-9a-f]{7,40})\)\n")
_MAX_VERSION_OUTPUT = 256
UNQUALIFIED_CLASSES = ("service", "session", "selector", "share_confinement", "list_visibility", "host",
                       "error_classes", "containment")


@dataclass(frozen=True)
class ReleaseClaim:
    channel: str
    version: str
    system: str
    machine: str
    url: str
    sha256: str
    source: str
    verified: bool = False


VENDOR_CLAIMS = (
    ReleaseClaim(
        channel="stable", version="2.6.0", system="linux", machine="x86_64",
        url="https://proton.me/download/pass-cli/2.6.0/pass-cli-linux-x86_64",
        sha256="36e5657688297cff66f66eef1db28528013be5387fecad2200a5cd4a904cb781",
        source="controller-supplied versions.json, not executed", verified=False),
)


@dataclass(frozen=True)
class ExecutableFacts:
    path: str
    size: int
    sha256: str


@dataclass(frozen=True)
class Compatibility:
    status: str  # "matches_vendor_claim" | "incompatible" | "unknown"
    reasons: tuple
    claim: object  # ReleaseClaim | None
    live_capability: bool = False


@dataclass(frozen=True)
class CandidateProposal:
    path: str
    state: str  # "absent" | "regular_file" | "symlink" | "other"
    executed: bool = False


def inspect_executable(path):
    """Observe one named executable: size and SHA-256. Nothing is executed. Raises RunnerConfigError.

    Synchronous stat and hash in the caller's thread with no deadline (preparation, see the module docstring).
    """
    check_executable_file(path)
    digest, st = hash_and_stat(path)
    return ExecutableFacts(path, st.st_size, digest)


def parse_version_output(raw):
    """``(version, commit)`` for exactly ``Proton Pass CLI <d.d.d> (<7-40 lowercase hex>)\\n`` (ASCII, <= 256 bytes)."""
    if type(raw) is not bytes or len(raw) > _MAX_VERSION_OUTPUT:
        return None
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    match = _VERSION_LINE.fullmatch(text)
    return None if match is None else (match.group(1), match.group(2))


def probe_version(facts, session_directory):
    """Run the executable with ``--version`` inside the caller's private session directory.

    The caller supplies ``session_directory`` (absolute, normalized, real, owned by the euid, mode exactly 0700); this
    module never creates, changes or deletes anything. The hash pin is only the digest ``inspect_executable`` just read
    from the same path: it detects a swap in between, it does NOT prove the file is a vendor release. The caller must
    compare ``facts.sha256`` with the vendor manifest BEFORE calling this (it executes the file). Returns stdout bytes
    only for exit code 0; every other outcome (refused directory or executable, hash drift, non-zero exit, limit,
    timeout) is None.

    Time bound: no end-to-end deadline. Only the final instance-method call on the runner built here has a bounded
    caller wait; the construction before it is synchronous preparation (see the module docstring). The "None on every
    other outcome" rule above covers the failures this helper can observe; if a preparation filesystem call stalls, the
    helper blocks until that call returns and cannot report it as None.
    """
    try:
        runner = OfficialProcessRunner(facts.path, session_directory, facts.sha256)
        outcome = runner.probe_version()
        if outcome.termination == "exited" and type(outcome.exit_code) is int and outcome.exit_code == 0:
            return outcome.stdout
        return None
    except Exception:  # noqa: BLE001 - no text is carried
        return None


def evaluate(facts, version_output, platform_pin=None, claims=VENDOR_CLAIMS):
    """Compare observed facts with vendor claims. A match is consistency with an unverified claim, nothing more."""
    system, machine = platform_pin if platform_pin is not None else (sys.platform, platform.machine())
    relevant = tuple(c for c in claims if c.system == system and c.machine == machine)
    if not relevant:
        return Compatibility("unknown", ("no_claim_for_platform",), None)
    parsed = parse_version_output(version_output)
    if parsed is None:
        return Compatibility("unknown", ("version_output_not_recognized",), None)
    same_version = tuple(c for c in relevant if c.version == parsed[0])
    if not same_version:
        return Compatibility("incompatible", ("version_not_claimed",), None)
    for claim in same_version:
        if claim.sha256 == facts.sha256:
            return Compatibility("matches_vendor_claim", (), claim)
    return Compatibility("incompatible", ("sha256_differs_from_claim",), None)


def propose_candidates(home):
    """lstat-only look at two fixed locations. Never hashes, executes or reads PATH.

    Only the final path component is ``lstat``-ed: a symlinked intermediate directory is followed, so a proposal is
    metadata to be checked by ``inspect_executable``, never a trusted location.
    """
    if (type(home) is not str or not home.startswith("/") or home.startswith("//") or "\x00" in home
            or os.path.normpath(home) != home):
        raise ValueError("home_unusable")
    out = []
    for path in (os.path.join(home, ".local", "bin", "pass-cli"), "/usr/local/bin/pass-cli"):
        try:
            mode = os.lstat(path).st_mode
        except (FileNotFoundError, NotADirectoryError):
            state = "absent"
        except (OSError, ValueError):
            state = "other"
        else:
            if stat.S_ISLNK(mode):
                state = "symlink"
            elif stat.S_ISREG(mode):
                state = "regular_file"
            else:
                state = "other"
        out.append(CandidateProposal(path, state, False))
    return tuple(out)


def describe(facts=None, compatibility=None):
    """A plain dict that keeps three different statements apart."""
    return {
        "synthetic_process_runner": {
            "implemented": True,
            "contained": False,
            "process_group_only": True,
            "proven_with_synthetic_executables_only": True,  # says nothing about any observation of the official binary
        },
        "official_executable": {
            "observed": facts is not None,
            "sha256": None if facts is None else facts.sha256,
            "vendor_claim_match": (facts is not None and compatibility is not None
                                   and compatibility.status == "matches_vendor_claim"
                                   and compatibility.claim is not None and compatibility.claim.sha256 == facts.sha256),
            "version_verified": False,
        },
        "operation_contract": {
            "status": "unqualified",
            "contract": None,
            "operations": [],
            "restrictions_proved": False,
            "error_classes": [],
            "unqualified": list(UNQUALIFIED_CLASSES),
        },
    }
