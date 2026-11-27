#!/usr/bin/python3 -I
"""Synthetic command for the run_with_secret process tests. It is not any real program and knows nothing of the server.

``fake_child.py RECORD SOURCE ACTION [ARG]``: SOURCE is ``stdin`` (read it to end of input) or ``env:NAME`` (take the variable; stdin is
read to its end as well, so a closed or empty stdin is seen). It first appends one JSON line to the file RECORD: its argv, ids, open
descriptors, the byte length and the SHA-256 of what it received. A hash is the only trace of the value that goes to a file, so the tests can
show what was delivered without the value being written anywhere. Then ACTION:

- ``echo`` / ``echo_err``: print what it received (to stdout / stderr), exactly: a command that misbehaves on purpose;
- ``split N``: print it in two writes with a pause between, the cut after N bytes;
- ``pad N``: print N dots, the value, N letters T;
- ``flood N``: print N bytes of dots and then the value;
- ``exit N``: exit with code N;
- ``ignore``: exit at once (stdin may be left unread, but it was read before: SOURCE ``none`` skips the read);
- ``hang``: start a grandchild that sleeps (its pid goes to RECORD) and sleep itself;
- ``background``: start a grandchild that sleeps, then exit 0.
"""

import hashlib
import json
import os
import subprocess
import sys
import time

GRANDCHILD = "import os, sys, time\nopen(sys.argv[1], 'a').write(__import__('json').dumps({'event': 'grandchild', 'pid': os.getpid()}) + '\\n')\ntime.sleep(600)\n"


def append(path, record):
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")


def main():
    record, source, action = sys.argv[1:4]
    stdin = b"" if source == "none" else sys.stdin.buffer.read()
    data = os.environ.get(source[4:], "").encode("utf-8") if source.startswith("env:") else stdin
    append(record, {"event": "start", "argv": sys.argv, "pid": os.getpid(), "pgid": os.getpgrp(), "sid": os.getsid(0),
                    "fds": sorted(int(n) for n in os.listdir("/proc/self/fd")), "len": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(), "stdin_len": len(stdin),
                    "env_names": sorted(n for n in os.environ if n.startswith("RWS_"))})
    out, err = sys.stdout.buffer, sys.stderr.buffer
    if action == "echo":
        out.write(data)
    elif action == "echo_err":
        err.write(data)
    elif action == "split":
        cut = int(sys.argv[4])
        out.write(data[:cut])
        out.flush()
        time.sleep(0.3)
        out.write(data[cut:])
    elif action == "pad":
        size = int(sys.argv[4])
        out.write(b"." * size + data + b"T" * size)
    elif action == "flood":
        size = int(sys.argv[4])
        for _ in range(size // 65536):
            out.write(b"." * 65536)
        out.write(data)
    elif action == "exit":
        out.flush()
        return int(sys.argv[4])
    elif action in ("hang", "background"):
        subprocess.Popen([sys.executable, "-B", "-I", "-c", GRANDCHILD, record], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):  # the grandchild has said who it is before anything goes on
            if '"grandchild"' in open(record, encoding="utf-8").read():
                break
            time.sleep(0.05)
        if action == "hang":
            time.sleep(600)
    out.flush()
    err.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
