"""Advisory mutation run on the stage's decision code (docs/MUTATION-TESTING.md). Stdlib only; the tool lives in its own virtualenv.

What it does, in order:
  1. makes the virtualenv (default ``.venv-mutation``) when it is missing and installs ``scripts/mutation-requirements.txt`` into it with
     ``pip install --require-hashes`` (the only step that needs the network);
  2. copies the sources and the tests into a fresh scratch directory, so the repository tree is never touched;
  3. runs ``mutmut`` there in ``forkserver`` mode inside the same kind of bwrap sandbox as ``scripts/test_offline.py`` (no network, read-only
     system, synthetic empty home). Every process that runs test code imports the ``tests`` package, which installs the audit hook of
     ``tests/support/guards.py``; ``tests/conftest.py`` fails every test of a pytest process that does not have it. The hook is not changed
     and nothing here switches it off;
  4. prints, per module (per part of it, see SCOPE), how many mutants were killed, timed out, survived or were not covered, and lists the survivors.

The run is advisory: surviving mutants never change the exit code (0). 70 = harness failure (no sandbox, no tool, the tests of the
unmutated tree failed, or no mutant ran).

Usage: /usr/bin/python3 -B -I scripts/test_mutation.py [--venv DIR] [--max-children N] [--summary FILE] [--keep DIR] [--part NAME | --list-parts] [--timeout SECONDS]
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

# The decision code of stages 1 to 4: (part, module, class or None, functions). mutmut mutates whole files; only these functions are run and counted.
# A part is what one CI job runs (``--part``, the matrix of .github/workflows/mutation.yml); the parts of core.py split its 1142 mutants into three
# jobs of about the same size, the other parts are one module each. Every part must be in that matrix: a part that is not listed there is not run in CI.
# secret_run: the arguments of run_with_secret (non-empty argv, the variable name, the time limit), the masking before the cut (``Capture``) and
# the mapping of how the command ended to the result code. community_cli: the argv check of the trash verbs (one hand-named SHARE/ITEM, no filter,
# no bulk option, no permanent delete) with the two builders that go through it; the write and trash permission checks are ``Core._allows``.
# core-alias: the decisions of the eight alias tools (the arguments and the prefix check, the made-up prefix, the choice of the mailbox and the refusal of an
# address another mailbox contains, the control read after a create, the check of the item a toggle acts on, the address of a contact, the control read that
# must show a new contact, the change of a mailbox and the read that must show it) and their steps. community_alias: the strict
# readers of the alias answers, the three alias builders with the shape checks they go through, and the alias step planner of the adapter (the new branches
# of ``argv_allowed`` are in the community_cli part). The process plumbing of child.py stays out of the run: process groups and time limits give mostly mutants that end by timeout.
SCOPE = (
    ("browser_fill", "protonpass_tools.browser_fill", None, ("_result", "_parse", "_gate", "_inspect", "_write", "_clean", "fill_login", "_fill_login", "_fill_page")),
    ("core-checks", "protonpass_tools.core", None, ("url_origin", "_origins", "_read_title", "_parse_read", "_parse_read_note")),
    ("core-checks", "protonpass_tools.core", "Core", ("_allows", "_check_scope", "_precheck", "_check_title", "_require_title")),
    ("core-fill", "protonpass_tools.core", "Core", ("_fill", "_fill_item")),
    ("core-run", "protonpass_tools.core", "Core", ("call", "_run", "_read")),
    ("cdp", "protonpass_tools.cdp", None, ("_open",)),
    ("secret_run", "protonpass_tools.secret_run", None, ("_plain", "_timeout", "_size_ok", "parse_request", "conclude", "run_with_secret", "_read_operation")),
    ("community_cli", "protonpass_tools.community_cli", None, ("argv_allowed", "_option", "_is_ref", "_is_pair", "_built", "build_trash_argv", "build_restore_argv")),
    ("secret_run", "protonpass_tools.secret_run", "Capture", ("__init__", "feed", "finish", "_keep", "text")),
    ("core-alias", "protonpass_tools.core", None, ("_parse_alias_create", "_parse_alias_address", "new_prefix")),
    ("core-alias", "protonpass_tools.core", "Core", ("_alias", "_alias_request", "_alias_read", "_alias_create", "_alias_toggle", "_alias_list", "_alias_row_fits",
                                                      "_alias_contact_create", "_alias_contact_list", "_alias_set_mailbox", "_require_alias", "_choose_mailbox", "_created_as_asked", "_dispatch_write")),
    ("community_alias", "protonpass_tools.community_cli", None, ("_is_prefix", "_is_mailbox", "_alias_create_shape", "build_mailboxes_argv", "build_alias_create_argv",
                                                                 "build_alias_toggle_argv", "_is_contact_email", "_alias_contacts_shape", "build_contacts_argv", "build_contact_create_argv",
                                                                 "build_mailbox_set_argv", "parse_mailboxes", "parse_alias_item", "parse_alias_created",
                                                                 "parse_contacts", "parse_contact_created", "parse_mutation",
                                                                 "_row")),
    ("community_alias", "protonpass_tools.community_cli", "CommunityAdapter", ("_plan_alias",)),
)
COPIED = ("protonpass_tools", "tests", "examples", "acceptance", "docs", "server.py", "setup.cfg",
          os.path.join("testdata", "fold_title_vectors.json"))  # what scripts/test_offline.py binds, and the config
SANDBOX_ENV = {"PATH": "/usr/bin", "HOME": "/nonexistent-home", "TMPDIR": "/scratch", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
STATUS = {1: "killed", 0: "survived", -24: "timeout", 33: "uncovered", 5: "uncovered"}  # mutmut's exit codes for one mutant


def mangled(cls, name):
    return "xǁ%sǁ%s" % (cls, name) if cls else "x_" + name


def chosen(only):
    """The rows of SCOPE of one part (all of them when ``only`` is None); an unknown part is an error, not an empty run."""
    rows = tuple(row for row in SCOPE if only is None or row[0] == only)
    if not rows:
        raise SystemExit("launcher: no part %s in SCOPE" % only)
    return rows


def patterns(rows):
    return ["%s.%s__mutmut_*" % (module, mangled(cls, name)) for _, module, cls, names in rows for name in names]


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
            os.makedirs(os.path.dirname(os.path.join(work, part)), exist_ok=True)
            shutil.copy(source, os.path.join(work, part))


def collect(work, rows):
    """{part: Counter(status)} over the mutants of ``rows``, read from mutmut's per-file result files."""
    wanted = {(module, mangled(cls, name)): part for part, module, cls, names in rows for name in names}
    counts = collections.OrderedDict((part, collections.Counter()) for part, _, _, _ in rows)
    survivors = []
    for path in sorted(glob.glob(os.path.join(work, "mutants", "protonpass_tools", "*.meta"))):
        with open(path, encoding="utf-8") as fh:
            codes = json.load(fh)["exit_code_by_key"]
        for key, code in codes.items():
            module, _, rest = key.rpartition(".")
            match = re.fullmatch(r"(.+)__mutmut_(\d+)", rest)
            part = wanted.get((module, match.group(1))) if match else None
            if part is None or code is None:
                continue
            status = STATUS.get(code, "other")
            counts[part][status] += 1
            if status == "survived":
                survivors.append(key)
    return counts, survivors


def label(part):
    """The module of a part for the report, with the name of the part when it is not the module's own name."""
    module = next(module for name, module, _, _ in SCOPE if name == part)
    return module if module.rpartition(".")[2] == part else "%s (%s)" % (module, part)


def report(counts, survivors, version):
    lines = ["mutmut %s, forkserver mode, scope: the decision code of stages 1 to 4" % version, "",
             "| module | mutants | killed | timeout | survived | uncovered | other |", "|---|---|---|---|---|---|---|"]
    total = collections.Counter()
    for part, counter in counts.items():
        total += counter
        lines.append("| %s | %d | %d | %d | %d | %d | %d |" % (label(part), sum(counter.values()), counter["killed"], counter["timeout"],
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
    parser.add_argument("--part", metavar="NAME", help="run only this part of SCOPE (a CI job per part), e.g. core-fill")
    parser.add_argument("--list-parts", action="store_true", help="print the parts of SCOPE as a JSON list (the matrix of the CI jobs) and stop")
    opts = parser.parse_args()
    if opts.list_parts:
        print(json.dumps(list(dict.fromkeys(row[0] for row in SCOPE))))
        return 0
    rows = chosen(opts.part)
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
                       + patterns(rows), stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT, timeout=opts.timeout)
        counts, survivors = collect(work, rows)
        if code != 0 or not any(counts.values()):  # the tool could not run: show why, by running the unmutated tests in the same sandbox
            run(bwrap(work, venv) + ["--chdir", "/work/mutants", "/venv/bin/python", "-B", "-m", "pytest", "-x", "-q", "--tb=short", "-p", "no:cacheprovider",
                                     "--ignore=tests/test_static_imports.py", "--ignore=tests/test_backend_watch.py", "tests/"], stdin=subprocess.DEVNULL, stderr=subprocess.STDOUT)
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
