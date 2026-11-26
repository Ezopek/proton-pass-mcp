#!/usr/bin/python3 -I
"""Synthetic stand-in executable for the process-runner tests. It is not the official CLI and knows nothing of it.

Reads ``$PROTON_PASS_SESSION_DIR/scenario.json`` (if present) and acts, in this order: record facts, probe the
sandbox, spawn background children, sleep, write stdout/stderr bytes, flood, exit. All byte payloads are base64.
Without a scenario it prints ``VAL:<item-id>\\n`` after a tiny delay (used by the concurrency test), and
``Proton Pass CLI 1.2.3 (abcdef0)\\n`` for ``--version``.
"""

import base64
import json
import os
import signal
import socket
import sys
import time


def session_dir():
    return os.environ.get("PROTON_PASS_SESSION_DIR", "")


def load_scenario():
    path = os.path.join(session_dir(), "scenario.json")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return None


def b64(value):
    return base64.b64decode(value) if value else b""


def probe_keyctl():
    import ctypes
    import errno
    import platform
    number = {"x86_64": 250, "aarch64": 219}[platform.machine()]
    libc = ctypes.CDLL(None, use_errno=True)
    rc = libc.syscall(number, 0, -3, 0, 0, 0)
    return {"rc": rc, "errno": ctypes.get_errno() if rc == -1 else 0, "eperm": rc == -1 and ctypes.get_errno() == errno.EPERM}


def probe(kinds, scenario):
    out = {}
    if "udp" in kinds:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect(("192.0.2.1", 9))
            out["udp"] = "routed"
        except OSError:
            out["udp"] = "denied"
    if "dns" in kinds:
        try:
            socket.getaddrinfo("example.invalid", 80)
            out["dns"] = "resolved"
        except OSError:
            out["dns"] = "denied"
    if "home" in kinds:
        out["home"] = "present" if os.path.exists(scenario.get("real_home", "/nonexistent-real-home")) else "absent"
    if "keyctl" in kinds:
        out["keyctl"] = probe_keyctl()
    return out


def open_fds():
    found = []
    for fd in range(3, 64):
        try:
            os.fstat(fd)
            found.append(fd)
        except OSError:
            pass
    return found


def write_record(name, scenario, extra=None):
    try:
        stdin_data = os.read(0, 16)
    except OSError:
        stdin_data = b"error"
    with open("/proc/self/environ", "rb") as fh:  # the exec-time environment, before Python may add locale variables
        raw_env = fh.read()
    record = {
        "argv": sys.argv,
        "env": dict(item.decode("utf-8").split("=", 1) for item in raw_env.split(b"\0") if item),
        "pid": os.getpid(),
        "pgid": os.getpgrp(),
        "sid": os.getsid(0),
        "cwd": os.getcwd(),
        "stdin": stdin_data.hex(),
        "fds": open_fds(),
        "probes": probe(scenario.get("probe", []), scenario),
    }
    record.update(extra or {})
    tmp = os.path.join(session_dir(), name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(record, fh)
    os.replace(tmp, os.path.join(session_dir(), name))


def spawn_child(spec):
    """kind: hold (same group, keeps the inherited pipes) | closed (same group, pipes closed) | setsid (escapee)."""
    pid = os.fork()
    if pid:
        return pid
    try:
        kind = spec["kind"]
        if kind in ("closed", "setsid"):
            null = os.open("/dev/null", os.O_RDWR)
            for fd in (0, 1, 2):
                os.dup2(null, fd)
        if kind == "setsid":
            os.setsid()
        path = os.path.join(session_dir(), spec["pidfile"])
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"pid": os.getpid(), "pgid": os.getpgrp(), "sid": os.getsid(0)}))
        os.replace(path + ".tmp", path)
        time.sleep(spec.get("lifetime", 120))
    finally:
        os._exit(0)


def wait_for(paths, seconds=5.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end and not all(os.path.exists(p) for p in paths):
        time.sleep(0.01)


def write_all(fd, data):
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def flood(stream, size):
    fd = 1 if stream == "out" else 2
    chunk = b"x" * 65536
    left = size
    while left > 0:
        n = min(left, len(chunk))
        write_all(fd, chunk[:n])
        left -= n


def main():
    scenario = load_scenario()
    if scenario is None and sys.argv[1:] == ["--version"]:
        write_all(1, b"Proton Pass CLI 1.2.3 (abcdef0)\n")
        return 0
    if scenario is None:
        item = next((a[len("--item-id="):] for a in sys.argv if a.startswith("--item-id=")), "")
        time.sleep(0.05)
        write_all(1, ("VAL:%s\n" % item).encode("utf-8"))
        return 0
    if sys.argv[1:] == ["--version"] and "version_stdout" in scenario:
        scenario = dict(scenario, stdout=scenario["version_stdout"])
    stdin_mode = scenario.get("stdin_mode")  # "all": read stdin to EOF and record its length and sha256; "close": close it unread
    stdin_info = {}
    if stdin_mode == "all":
        import hashlib
        data = b""
        while True:
            chunk = os.read(0, 65536)
            if not chunk:
                break
            data += chunk
        stdin_info = {"stdin_len": len(data), "stdin_sha256": hashlib.sha256(data).hexdigest()}
    elif stdin_mode == "close":
        os.close(0)
    if scenario.get("record"):
        write_record(scenario["record"], scenario, stdin_info)
    children = scenario.get("children", [])
    for spec in children:
        spawn_child(spec)
    wait_for([os.path.join(session_dir(), spec["pidfile"]) for spec in children])
    if scenario.get("sleep"):
        time.sleep(scenario["sleep"])
    write_all(1, b64(scenario.get("stdout")))
    write_all(2, b64(scenario.get("stderr")))
    spec = scenario.get("flood")
    if spec:
        for stream in ("out", "err") if spec["stream"] == "both" else (spec["stream"],):
            flood(stream, spec["bytes"])
    if scenario.get("signal"):
        os.kill(os.getpid(), scenario["signal"])
        time.sleep(5)
    return scenario.get("exit", 0)


if __name__ == "__main__":
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    code = main()
    sys.exit(code)
