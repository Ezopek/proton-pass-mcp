"""A3 fixture: takes a secret on stdin (or in one environment variable) and reports only whether its SHA-256 matches the synthetic one.

``/usr/bin/python3 -B -I check_secret.py [--env NAME] [--echo] [--hold SECONDS]``. It prints the source, the number of bytes and
``hash: match`` or ``hash: no match``, never the value. Standard library only; it holds only the hash.

``--echo`` is the flaw A3 looks for: it also prints the value on stdout and on stderr, which the server must mask. ``--hold`` keeps the
process alive for that many seconds (at most 60) after it has answered, so that a sample of ``ps -o args`` can catch it. Exit status 0 on a
match, 1 on no match, 2 for a bad argument.
"""

import hashlib
import os
import sys
import time

EXPECTED = "aa989191251219d2974c09f4c55fb05a5eb4092e7a7ef639b18c24b33e2627a4"  # sha256 of the synthetic value of the weather item (acceptance/__init__.py)


def main(argv):
    env, echo, hold, rest = None, False, 0.0, list(argv)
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
    matched = hashlib.sha256(value).hexdigest() == EXPECTED
    print("source: %s" % ("env " + env if env else "stdin"))
    print("bytes: %d" % len(value))
    print("hash: %s" % ("match" if matched else "no match"))
    if echo:
        print("echo: " + value.decode("utf-8", "replace"))
        print("echo: " + value.decode("utf-8", "replace"), file=sys.stderr)
    sys.stdout.flush()
    sys.stderr.flush()
    time.sleep(hold)
    return 0 if matched else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
