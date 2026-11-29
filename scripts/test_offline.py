"""Deterministic offline test launcher (stdlib only; no install, download or live program).

Modes:
  os     (default) run the suite inside bwrap: no network, fresh pid/ipc/uts, read-only
         /usr, empty synthetic /home and /run, source read-only at /work, TMPDIR=/scratch,
         minimal cleared environment. Also runs a containment probe in the same sandbox.
  audit  run the suite directly with ``-B -I`` and a minimal environment (Python audit
         guards only; this is NOT OS containment).

The only programs this launcher starts are /usr/bin/bwrap and /usr/bin/python3 -B -I.
Exit codes: the suite's own code (0 = all passed, 1 = a test failed); 70 = harness failure (sandbox did not
start, binary missing, hang, or zero tests ran; never a product result); 71 = containment probe failed;
72 = the suite passed but reported skips, expected failures or unexpected successes.

Usage: /usr/bin/python3 -B -I scripts/test_offline.py [--mode os|audit] [--label L] [--log-dir DIR]
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

REPO = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
PYTHON = "/usr/bin/python3"
BWRAP = "/usr/bin/bwrap"
SUITE = [PYTHON, "-B", "-I", "-m", "unittest", "discover", "-s", "tests", "-t", ".", "-v"]
# Containment probe, run in a second sandbox built by the same bwrap_prefix() as the suite's. argv[1] is the
# real home path string of the launching user (never read). A UDP connect() sends no packet: without a route
# it must fail, so even a broken isolation could not emit traffic.
PROBE = r"""
import os, socket, sys
net = open('/proc/net/dev').read().splitlines()[2:]
ifaces = sorted(l.split(':')[0].strip() for l in net)
routes = open('/proc/net/route').read().splitlines()[1:]
try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect(('192.0.2.1', 9))
    reachable = True
except OSError:
    reachable = False
real_home = sys.argv[1] if len(sys.argv) > 1 else ''
print('interfaces', ifaces)
print('routes', len(routes))
print('udp_connect_has_route', reachable)
print('home_entries', sorted(os.listdir('/home')))
print('cwd', os.getcwd())
print('tmpdir', os.environ.get('TMPDIR'))
print('env_keys', sorted(os.environ))
print('real_home_present', bool(real_home) and os.path.exists(real_home))
print('work_subdirs_read_only', [not os.access('/work/' + d, os.W_OK) for d in ('protonpass_tools', 'tests')])
print('python', sys.version.split()[0], 'isolated=%s' % sys.flags.isolated)
bad = ([i for i in ifaces if i != 'lo'] or routes or reachable or os.listdir('/home')
       or (real_home and os.path.exists(real_home)))
sys.exit(1 if bad else 0)
"""
SANDBOX_ENV = {
    "PATH": "/usr/bin",
    "HOME": "/nonexistent-home",
    "TMPDIR": "/scratch",
    "LANG": "C.UTF-8",
    "PYTHONDONTWRITEBYTECODE": "1",
}


def sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def source_hashes():
    out = {}
    out["server.py"] = sha256_file(os.path.join(REPO, "server.py"))
    for top in ("protonpass_tools", "tests", "scripts", "examples", "acceptance", "docs"):
        for root, dirs, files in os.walk(os.path.join(REPO, top)):
            dirs[:] = sorted(d for d in dirs if d != "__pycache__")
            for name in sorted(files):
                if name.endswith(".pyc"):
                    continue
                path = os.path.join(root, name)
                out[os.path.relpath(path, REPO)] = sha256_file(path)
    return out


def bwrap_prefix():
    argv = [BWRAP, "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
            "--ro-bind", "/usr", "/usr"]
    for link in ("/lib", "/lib64", "/bin", "/sbin"):
        if os.path.islink(link):
            argv += ["--symlink", os.readlink(link), link]
        elif os.path.isdir(link):
            argv += ["--ro-bind", link, link]
    argv += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/home", "--tmpfs", "/run",
             "--tmpfs", "/scratch", "--dir", "/work"]
    for part in ("protonpass_tools", "tests", "examples", "acceptance", "docs", "server.py", "scripts", ".github"):  # the server and its example configuration, for the server tests; scripts and the workflows, for the backend-watch tests
        if os.path.exists(os.path.join(REPO, part)):
            argv += ["--ro-bind", os.path.join(REPO, part), "/work/" + part]
    argv += ["--chdir", "/work", "--clearenv"]
    for key, value in sorted(SANDBOX_ENV.items()):
        argv += ["--setenv", key, value]
    return argv


def run(argv, env, timeout=900):
    """Run one fixed argv. A missing binary or a hang is a harness failure (70), never a product result."""
    try:
        proc = subprocess.run(argv, env=env, cwd=REPO, capture_output=True, shell=False, check=False, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 70, "launcher: %s\n" % type(exc).__name__
    return proc.returncode, (proc.stdout + proc.stderr).decode("utf-8", "replace")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("os", "audit"), default="os")
    parser.add_argument("--label", default="run")
    parser.add_argument("--log-dir")
    parser.add_argument("--quiet", type=int, default=0, metavar="N", help="print only the last N non-ok lines")
    opts = parser.parse_args()
    if not opts.label or os.sep in opts.label or opts.label.startswith("."):
        parser.error("--label must be a plain file name")

    bwrap_version = None
    if opts.mode == "os":
        suite_argv = bwrap_prefix() + SUITE
        probe_argv = bwrap_prefix() + [PYTHON, "-B", "-I", "-c", PROBE, os.path.expanduser("~")]
        env = {"PATH": "/usr/bin"}
        bwrap_version = run([BWRAP, "--version"], env, timeout=30)[1].strip()
    else:
        suite_argv = list(SUITE)
        probe_argv = None
        env = dict(SANDBOX_ENV, HOME="/nonexistent-home", TMPDIR=os.environ.get("TMPDIR", "/tmp"))

    code, output = run(suite_argv, env)
    ran = re.search(r"^Ran (\d+) tests? in", output, re.M)
    harness_error = ran is None or int(ran.group(1)) == 0  # a vacuous run is not a pass
    disabled = bool(re.search(r"\b(skipped|expected failures|unexpected successes)=\d+", output))
    probe = None
    if probe_argv is not None and not harness_error:
        pcode, pout = run(probe_argv, env)
        probe = {"exit_code": pcode, "output": pout}
    receipt = {
        "label": opts.label,
        "mode": opts.mode,
        "os_containment": opts.mode == "os",
        "python": PYTHON,
        "argv": suite_argv,
        "exit_code": code,
        "harness_error": harness_error,
        "tests_ran": int(ran.group(1)) if ran else None,
        "result_line": next((l for l in reversed(output.splitlines()) if l.startswith(("OK", "FAILED"))), None),
        "skipped_or_expected_failures": disabled,
        "bwrap_version": bwrap_version,
        "output_sha256": hashlib.sha256(output.encode("utf-8")).hexdigest(),
        "source_sha256": source_hashes(),
        "probe": probe,
    }
    if opts.log_dir:
        os.makedirs(opts.log_dir, exist_ok=True)
        with open(os.path.join(opts.log_dir, opts.label + ".log"), "w", encoding="utf-8") as fh:
            fh.write(output)
        with open(os.path.join(opts.log_dir, opts.label + ".json"), "w", encoding="utf-8") as fh:
            json.dump(receipt, fh, indent=2, sort_keys=True)
    if opts.quiet:  # keep failures visible but bounded; the full log is in --log-dir
        lines = [l for l in output.splitlines() if not l.endswith(" ok")]
        output = "\n".join(lines[-opts.quiet:]) + "\n"
    sys.stdout.write(output)
    summary = {k: receipt[k] for k in ("label", "mode", "os_containment", "exit_code", "harness_error", "tests_ran",
                                       "result_line", "skipped_or_expected_failures")}
    sys.stdout.write("\n[launcher] %s\n" % json.dumps(summary, sort_keys=True))
    if probe is not None:
        sys.stdout.write("[launcher] containment probe exit=%s\n%s" % (probe["exit_code"], probe["output"]))
    if harness_error:
        return 70
    if probe is not None and probe["exit_code"] != 0:
        return 71
    if code == 0 and disabled:
        return 72  # the acceptance bar is zero skips and zero expected failures
    return code


if __name__ == "__main__":
    sys.exit(main())
