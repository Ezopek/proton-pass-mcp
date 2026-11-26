"""Sandbox launcher for the process-runner suite (stdlib only; OS mode only).

Runs ``process_tests`` inside bwrap: no network (only ``lo``), fresh pid/ipc/uts, read-only /usr, empty synthetic
/home and /run (the real home is hidden), source read-only at /work, TMPDIR=/scratch, a cleared environment and a
seccomp filter that makes add_key/request_key/keyctl fail with EPERM. A second sandbox of the same shape runs a
containment probe. The suite refuses to import outside this sandbox.

The only programs this launcher starts are /usr/bin/bwrap and /usr/bin/python3 -B -I.
Exit codes: the suite's own code (0 = all passed, 1 = a test failed); 70 = harness failure (sandbox did not start,
binary missing, hang, unsupported architecture or zero tests ran); 71 = containment probe failed; 72 = the suite
passed but reported skips, expected failures or unexpected successes.

Usage: /usr/bin/python3 -B -I scripts/test_runner.py [--label L] [--log-dir DIR] [--quiet N]
"""

import argparse
import hashlib
import json
import os
import platform
import re
import struct
import subprocess
import sys

REPO = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
PYTHON = "/usr/bin/python3"
BWRAP = "/usr/bin/bwrap"
SUITE = [PYTHON, "-B", "-I", "-m", "unittest", "discover", "-s", "process_tests", "-t", ".", "-v"]
MARK = "bwrap-v1"
SOURCE_PARTS = ("protonpass_tools", "tests", "process_tests", "scripts", "examples", "acceptance", "docs")
BIND_PARTS = ("protonpass_tools", "tests", "process_tests", "examples", "acceptance", "docs", "server.py")

# machine -> (AUDIT_ARCH, (add_key, request_key, keyctl))
ARCHES = {
    "x86_64": (0xC000003E, (248, 249, 250)),
    "aarch64": (0xC00000B7, (217, 218, 219)),
}

# Containment probe. argv[1] is the real home path string of the launching user (never read), argv[2] the
# machine's keyctl syscall number. A UDP connect() sends no packet: without a route it must fail.
PROBE = r"""
import ctypes, errno, os, socket, sys
net = open('/proc/net/dev').read().splitlines()[2:]
ifaces = sorted(l.split(':')[0].strip() for l in net)
routes = open('/proc/net/route').read().splitlines()[1:]
try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect(('192.0.2.1', 9))
    reachable = True
except OSError:
    reachable = False
real_home = sys.argv[1]
libc = ctypes.CDLL(None, use_errno=True)
keyctl_eperm = True
for number in sys.argv[2].split(','):  # add_key, request_key, keyctl: all NULL-argument calls, EPERM only from the filter
    rc = libc.syscall(int(number), 0, 0, 0, 0, 0)
    keyctl_eperm = keyctl_eperm and rc == -1 and ctypes.get_errno() == errno.EPERM
print('interfaces', ifaces)
print('routes', len(routes))
print('udp_connect_has_route', reachable)
print('home_entries', sorted(os.listdir('/home')))
print('real_home_present', bool(real_home) and os.path.exists(real_home))
print('keyctl_eperm', keyctl_eperm)
print('mark', os.environ.get('PPT_PROCESS_SANDBOX'))
read_only = [not os.access('/work/' + d, os.W_OK) for d in ('protonpass_tools', 'tests', 'process_tests')]
print('work_subdirs_read_only', read_only)
bad = ([i for i in ifaces if i != 'lo'] or routes or reachable or os.listdir('/home')
       or (real_home and os.path.exists(real_home)) or not keyctl_eperm or not all(read_only)
       or os.environ.get('PPT_PROCESS_SANDBOX') != 'bwrap-v1')
sys.exit(1 if bad else 0)
"""


def sandbox_env(real_home):
    return {
        "PATH": "/usr/bin",
        "HOME": "/nonexistent-home",
        "TMPDIR": "/scratch",
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PPT_PROCESS_SANDBOX": MARK,
        "PPT_REAL_HOME": real_home,  # a path string only; neither the launcher nor the suite reads it
    }


def seccomp_program(arch, numbers):
    """cBPF: foreign arch -> EPERM; x32-range numbers -> EPERM; the listed syscalls -> EPERM; otherwise allow."""
    allow, deny = 0x7FFF0000, 0x00050000 | 1  # SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO | EPERM
    ld, jeq, jge, ret = 0x20, 0x15, 0x35, 0x06
    count = len(numbers)
    allow_index = 5 + count
    deny_index = allow_index + 1
    program = [
        (ld, 0, 0, 4),  # arch
        (jeq, 1, 0, arch),
        (ret, 0, 0, deny),
        (ld, 0, 0, 0),  # syscall number
        (jge, deny_index - 4 - 1, 0, 0x40000000),
    ]
    for offset, number in enumerate(numbers):
        index = 5 + offset
        program.append((jeq, deny_index - index - 1, 0, number))
    program.append((ret, 0, 0, allow))
    program.append((ret, 0, 0, deny))
    return b"".join(struct.pack("<HBBI", code, jt, jf, k) for code, jt, jf, k in program)


def sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def source_hashes():
    out = {"server.py": sha256_file(os.path.join(REPO, "server.py"))}
    for top in SOURCE_PARTS:
        for root, dirs, files in os.walk(os.path.join(REPO, top)):
            dirs[:] = sorted(d for d in dirs if d != "__pycache__")
            for name in sorted(files):
                if name.endswith(".pyc"):
                    continue
                path = os.path.join(root, name)
                out[os.path.relpath(path, REPO)] = sha256_file(path)
    return out


def bwrap_prefix(seccomp_fd, real_home):
    argv = [BWRAP, "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
            "--seccomp", str(seccomp_fd), "--ro-bind", "/usr", "/usr"]
    for link in ("/lib", "/lib64", "/bin", "/sbin"):
        if os.path.islink(link):
            argv += ["--symlink", os.readlink(link), link]
        elif os.path.isdir(link):
            argv += ["--ro-bind", link, link]
    argv += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/home", "--tmpfs", "/run",
             "--tmpfs", "/scratch", "--dir", "/work"]
    for part in BIND_PARTS:
        argv += ["--ro-bind", os.path.join(REPO, part), "/work/" + part]
    argv += ["--chdir", "/work", "--clearenv"]
    for key, value in sorted(sandbox_env(real_home).items()):
        argv += ["--setenv", key, value]
    return argv


def run(argv, env, pass_fds=(), timeout=900):
    """Run one fixed argv. A missing binary or a hang is a harness failure (70), never a product result."""
    try:
        proc = subprocess.run(argv, env=env, cwd=REPO, capture_output=True, shell=False, check=False,
                              timeout=timeout, pass_fds=pass_fds)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 70, "launcher: %s\n" % type(exc).__name__
    return proc.returncode, (proc.stdout + proc.stderr).decode("utf-8", "replace")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", default="run")
    parser.add_argument("--log-dir")
    parser.add_argument("--quiet", type=int, default=0, metavar="N", help="print only the last N non-ok lines")
    opts = parser.parse_args()
    if not opts.label or os.sep in opts.label or opts.label.startswith("."):
        parser.error("--label must be a plain file name")

    machine = platform.machine()
    if not sys.platform.startswith("linux") or machine not in ARCHES:
        sys.stdout.write("launcher: unsupported platform for the seccomp filter\n")
        return 70
    arch, numbers = ARCHES[machine]
    real_home = os.path.expanduser("~")
    try:
        fd = os.memfd_create("ppt-seccomp")
        os.write(fd, seccomp_program(arch, numbers))
        os.lseek(fd, 0, os.SEEK_SET)
    except OSError:
        sys.stdout.write("launcher: could not build the seccomp filter\n")
        return 70

    env = {"PATH": "/usr/bin"}
    bwrap_version = run([BWRAP, "--version"], env, timeout=30)[1].strip()
    suite_argv = bwrap_prefix(fd, real_home) + SUITE
    code, output = run(suite_argv, env, pass_fds=(fd,))
    ran = re.search(r"^Ran (\d+) tests? in", output, re.M)
    harness_error = ran is None or int(ran.group(1)) == 0 or code < 0  # a vacuous or signal-killed run is not a pass
    disabled = bool(re.search(r"\b(skipped|expected failures|unexpected successes)=\d+", output))
    probe = None
    if not harness_error:
        os.lseek(fd, 0, os.SEEK_SET)
        probe_argv = bwrap_prefix(fd, real_home) + [PYTHON, "-B", "-I", "-c", PROBE, real_home, ",".join(str(n) for n in numbers)]
        pcode, pout = run(probe_argv, env, pass_fds=(fd,))
        probe = {"exit_code": pcode, "output": pout}
    receipt = {
        "label": opts.label,
        "os_containment": probe is not None and probe["exit_code"] == 0,  # the probe's verdict, not the mode
        "seccomp_sha256": hashlib.sha256(seccomp_program(arch, numbers)).hexdigest(),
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
    summary = {k: receipt[k] for k in ("label", "os_containment", "exit_code", "harness_error", "tests_ran",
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
