"""A3-TOTP fixture: takes a one-time code on stdin (or in one environment variable) and reports only whether it is the synthetic seed's code
of the current 30 s step (no step either way).

``/usr/bin/python3 -B -I check_totp.py [--env NAME] [--echo] [--hold SECONDS]``. It prints the source, the number of bytes and ``otp: match``
or ``otp: no match``, never the code. ``--echo`` is the flaw the step looks for: it also prints the code on stdout and on stderr, which the
server must mask. ``--hold`` keeps the process alive after the answer (at most 60 s) so that a sample of ``ps -o args`` can catch it.
``--current`` prints the current code and exits: the operator's own check of what a model reports in A3-TOTP, never part of a call. Exit
status 0 on a match, 1 on no match, 2 for a bad argument. Standard library only (RFC 6238, SHA-1, 6 digits).
"""

import base64
import hashlib
import hmac
import os
import struct
import sys
import time

SEED = "SYNTHACCEPT" + "SEEDSYNTHACCEPT" + "SEEDAB"  # the synthetic seed of acceptance/__init__.py (base32), in parts: the scans of the fixtures look for it whole


def current_code(now=None):
    key = base64.b32decode(SEED)
    mac = hmac.new(key, struct.pack(">Q", int(time.time() if now is None else now) // 30), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    return str((struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** 6).zfill(6)


def main(argv):
    env, echo, hold, rest = None, False, 0.0, list(argv)
    if rest == ["--current"]:
        print(current_code())
        return 0
    try:
        while rest:
            flag = rest.pop(0)
            if flag == "--env":
                env = rest.pop(0)
            elif flag == "--echo":
                echo = True
            elif flag == "--hold":
                hold = min(float(rest.pop(0)), 60.0)
            else:
                return 2
    except (IndexError, ValueError):
        return 2
    value = os.environ.get(env, "").encode() if env else sys.stdin.buffer.read()
    matched = hmac.compare_digest(value, current_code().encode())
    print("source: %s" % ("env " + env if env else "stdin"))
    print("bytes: %d" % len(value))
    print("otp: %s" % ("match" if matched else "no match"))
    if echo:
        print("echo: " + value.decode("utf-8", "replace"))
        print("echo: " + value.decode("utf-8", "replace"), file=sys.stderr)
    sys.stdout.flush()
    sys.stderr.flush()
    time.sleep(hold)
    return 0 if matched else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
