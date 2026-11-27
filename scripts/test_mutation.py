"""Advisory mutation run on the stage's decision code (docs/MUTATION-TESTING.md). Stdlib only; the tool lives in its own virtualenv.

What it does, in order:
  1. makes the virtualenv (default ``.venv-mutation``) when it is missing and installs ``scripts/mutation-requirements.txt`` into it with
     ``pip install --require-hashes`` (the only step that needs the network);
  2. copies the sources and the tests into a fresh scratch directory, so the repository tree is never touched;
  3. runs ``mutmut`` there in ``forkserver`` mode inside the same kind of bwrap sandbox as ``scripts/test_offline.py`` (no network, read-only
     system, synthetic empty home). Every process that runs test code imports the ``tests`` package, which installs the audit hook of
     ``tests/support/guards.py``; ``tests/conftest.py`` fails every test of a pytest process that does not have it. The hook is not changed
     and nothing here switches it off;
  4. prints, per module, how many mutants were killed, timed out, survived or were not covered, and lists the survivors.

The run is advisory: surviving mutants never change the exit code (0). 70 = harness failure (no sandbox, no tool, the tests of the
unmutated tree failed, or no mutant ran).

Usage: /usr/bin/python3 -B -I scripts/test_mutation.py [--venv DIR] [--max-children N] [--summary FILE] [--keep DIR]
"""

import argparse
import collections
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
PYTHON = "/usr/bin/python3"
BWRAP = "/usr/bin/bwrap"
REQUIREMENTS = os.path.join(REPO, "scripts", "mutation-requirements.txt")

# The decision code of stages 1 to 3: (module, class or None, functions). mutmut mutates whole files; only these functions are run and counted.
# secret_run: the arguments of run_with_secret (non-empty argv, the variable name, the time limit), the masking before the cut (``Capture``) and
# the mapping of how the command ended to the result code. community_cli: the argv check of the trash verbs (one hand-named SHARE/ITEM, no filter,
# no bulk option, no permanent delete) with the two builders that go through it; the write and trash permission checks are ``Core._allows``. The process plumbing of child.py stays out of the run: process groups and time limits give mostly mutants that end by timeout.
SCOPE = (
    ("protonpass_tools.browser_fill", None, ("_result", "_parse", "_gate", "_inspect", "_write", "_clean", "fill_login", "_fill_login", "_fill_page")),
    ("protonpass_tools.core", None, ("url_origin", "_origins", "_read_title", "_parse_read", "_parse_read_note")),
    ("protonpass_tools.core", "Core", ("call", "_run", "_fill", "_fill_item", "_allows", "_check_scope", "_precheck", "_read", "_check_title",
                                       "_require_title")),
    ("protonpass_tools.cdp", None, ("_open",)),
    ("protonpass_tools.secret_run", None, ("_plain", "_timeout", "_size_ok", "parse_request", "conclude", "run_with_secret", "_read_operation")),
    ("protonpass_tools.community_cli", None, ("argv_allowed", "_option", "_is_ref", "_is_pair", "_built", "build_trash_argv", "build_restore_argv")),
    ("protonpass_tools.secret_run", "Capture", ("__init__", "feed", "finish", "_keep", "text")),
)
COPIED = ("protonpass_tools", "tests", "examples", "acceptance", "docs", "server.py", "setup.cfg")  # what scripts/test_offline.py binds, and the config
SANDBOX_ENV = {"PATH": "/usr/bin", "HOME": "/nonexistent-home", "TMPDIR": "/scratch", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
STATUS = {1: "killed", 0: "survived", -24: "timeout", 33: "uncovered", 5: "uncovered"}  # mutmut's exit codes for one mutant


def mangled(cls, name):
    return "xǁ%sǁ%s" % (cls, name) if cls else "x_" + name


def patterns():
    return ["%s.%s__mutmut_*" % (module, mangled(cls, name)) for module, cls, names in SCOPE for name in names]


def run(argv, **kwargs):
    try:
        return subprocess.run(argv, shell=False, check=False, **kwargs).returncode
    except (OSError, subprocess.TimeoutExpired) as exc:
        sys.stderr.write("launcher: %s\n" % type(exc).__name__)
        return 70


def ensure_venv(venv):
    if os.path.exists(os.path.join(venv, "bin", "python")):
        return True
    if run([PYTHON, "-m", "venv", venv]) != 0:
        return False
    return run([os.path.join(venv, "bin", "python"), "-m", "pip", "install", "--require-hashes", "--no-deps", "--quiet",
                "-r", REQUIREMENTS]) == 0


def bwrap(work, venv):
    argv = [BWRAP, "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr"]
    for link in ("/lib", "/lib64", "/bin", "/sbin"):
        if os.path.islink(link):
            argv += ["--symlink", os.readlink(link), link]
        elif os.path.isdir(link):
            argv += ["--ro-bind", link, link]
    argv += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/home", "--tmpfs", "/run", "--tmpfs", "/scratch",
             "--bind", work, "/work", "--ro-bind", venv, "/venv", "--chdir", "/work", "--clearenv"]
    for key, value in sorted(SANDBOX_ENV.items()):
        argv += ["--setenv", key, value]
    return argv


def prepare(work):
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc")
    for part in COPIED:
        source = os.path.join(REPO, part)
        if os.path.isdir(source):
            shutil.copytree(source, os.path.join(work, part), ignore=ignore)
        else:
            shutil.copy(source, os.path.join(work, part))


def collect(work):
    """{module: Counter(status)} over the mutants of SCOPE, read from mutmut's per-file result files."""
    wanted = {(module, mangled(cls, name)) for module, cls, names in SCOPE for name in names}
    counts = collections.OrderedDict((module, collections.Counter()) for module, _, _ in SCOPE)
    survivors = []
    for path in sorted(glob.glob(os.path.join(work, "mutants", "protonpass_tools", "*.meta"))):
        with open(path, encoding="utf-8") as fh:
            codes = json.load(fh)["exit_code_by_key"]
        for key, code in codes.items():
            module, _, rest = key.rpartition(".")
            match = re.fullmatch(r"(.+)__mutmut_(\d+)", rest)
            if match is None or (module, match.group(1)) not in wanted or code is None:
                continue
            status = STATUS.get(code, "other")
            counts[module][status] += 1
            if status == "survived":
                survivors.append(key)
    return counts, survivors


def report(counts, survivors, version):
    lines = ["mutmut %s, forkserver mode, scope: the decision code of stages 1 and 2" % version, "",
             "| module | mutants | killed | timeout | survived | uncovered | other |", "|---|---|---|---|---|---|---|"]
    total = collections.Counter()
    for module, counter in counts.items():
        total += counter
        lines.append("| %s | %d | %d | %d | %d | %d | %d |" % (module, sum(counter.values()), counter["killed"], counter["timeout"],
                                                              counter["survived"], counter["uncovered"], counter["other"]))
    lines.append("| total | %d | %d | %d | %d | %d | %d |" % (sum(total.values()), total["killed"], total["timeout"], total["survived"],
                                                              total["uncovered"], total["other"]))
    lines += ["", "Survivors (%d): the name of a mutant, to be shown with `mutmut show NAME` in the kept scratch directory (--keep)" % len(survivors)]
    lines += ["- " + name for name in survivors]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--venv", default=os.path.join(REPO, ".venv-mutation"))
    parser.add_argument("--max-children", type=int, default=min(4, os.cpu_count() or 1))
    parser.add_argument("--summary", help="append the report to this file (the job summary of a workflow)")
    parser.add_argument("--keep", help="run in this new, empty directory and keep it (to look at survivors)")
    parser.add_argument("--timeout", type=int, default=3000, metavar="SECONDS")
    opts = parser.parse_args()
    venv = os.path.realpath(opts.venv)
    if not os.path.exists(BWRAP) or not ensure_venv(venv):
        sys.stderr.write("launcher: no bwrap or no virtualenv with the pinned tool\n")
        return 70
    os.nice(10)  # the machine is shared
    scratch = opts.keep or tempfile.mkdtemp(prefix="pptools-mutation-")
    work = os.path.join(scratch, "work")
    os.makedirs(work)
    try:
        prepare(work)
        log = os.path.join(scratch, "mutmut.log")
        with open(log, "wb") as fh:
            code = run(bwrap(work, venv) + ["/venv/bin/python", "-B", "-m", "mutmut", "run", "--max-children", str(opts.max_children)]
                       + patterns(), stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT, timeout=opts.timeout)
        counts, survivors = collect(work)
        if code != 0 or not any(counts.values()):  # the tool could not run: show why, by running the unmutated tests in the same sandbox
            run(bwrap(work, venv) + ["--chdir", "/work/mutants", "/venv/bin/python", "-B", "-m", "pytest", "-x", "-q", "--tb=short", "-p", "no:cacheprovider",
                                     "--ignore=tests/test_static_imports.py", "tests/"], stdin=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        version = subprocess.run([os.path.join(venv, "bin", "python"), "-c", "import importlib.metadata as m; print(m.version('mutmut'))"],
                                 capture_output=True, text=True, check=False).stdout.strip()
        text = report(counts, survivors, version)
        sys.stdout.write(text)
        if opts.summary:
            with open(opts.summary, "a", encoding="utf-8") as fh:
                fh.write(text)
        if code != 0 or not sum(sum(c.values()) for c in counts.values()):
            return 70  # the tool did not run, or the tests of the unmutated tree failed, or no mutant ran: not a result
        return 0
    finally:
        if not opts.keep:
            shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
