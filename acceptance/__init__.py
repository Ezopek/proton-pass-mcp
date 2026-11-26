"""Acceptance tooling for the browser login tool: a synthetic login site on loopback and the scripted parts of the procedure.

Operator-run (see docs/ACCEPTANCE.md): the commands that open a socket or start a process (``serve``, ``parallel``, the site reads) are
never run by the offline suite; only the pure parts (``totp``, ``site``, ``scan``, ``profile``, ``parallel``) are tested offline.

Everything here is synthetic. The credentials below belong to no account and no real site.
"""

HOST = "127.0.0.1"
PORT = 18731  # origin A: http://127.0.0.1:18731
OTHER_PORT = 18732  # origin B: the same host on another port, so a different origin
CODE_PORT = 18733  # origin C: the origin of the item that carries the one-time code
PORTS = (PORT, OTHER_PORT, CODE_PORT)
USERNAME = "acceptance.user@example.invalid"
PASSWORD = "SYNTH-ACCEPT-PW-6e1d84b3a0"
SEED = "SYNTHACCEPTSEEDSYNTHACCEPTSEEDAB"  # base32 (20 bytes); the TOTP seed of the synthetic item (SHA-1, 30 s, 6 digits)
VAULT = "acceptance-vault"  # the neutral name of the synthetic vault in the test configuration


def origin(port):
    return "http://%s:%d" % (HOST, port)
