"""Acceptance tooling for the browser login tool: a synthetic login site on loopback and the scripted parts of the procedure.

Operator-run (see docs/ACCEPTANCE.md): the commands that open a socket or start a process (``serve``, ``parallel``, the site reads) are
never run by the offline suite; only the pure parts (``totp``, ``site``, ``scan``, ``profile``, ``parallel``) are tested offline.

Everything here is synthetic. The credentials below belong to no account and no real site.
"""

import hashlib

HOST = "127.0.0.1"
PORT = 18731  # origin A: http://127.0.0.1:18731
OTHER_PORT = 18732  # origin B: the same host on another port, so a different origin
CODE_PORT = 18733  # origin C: the origin of the item that carries the one-time code
PORTS = (PORT, OTHER_PORT, CODE_PORT)
USERNAME = "acceptance.user@example.invalid"
PASSWORD = "SYNTH-ACCEPT-PW-6e1d84b3a0"
SEED = "SYNTHACCEPTSEEDSYNTHACCEPTSEEDAB"  # base32 (20 bytes); the TOTP seed of the synthetic item (SHA-1, 30 s, 6 digits)
VAULT = "acceptance-vault"  # the neutral name of the synthetic vault in the test configuration
OTHER_VAULT = "acceptance-other-vault"  # the second synthetic vault (stage 2): titles off, nothing readable; A2 and A4 use it
# Stage 2. Each value is the one field of one synthetic item. Besides the vault of the test account only this module and the code that looks
# for the values (``scan``, the site's ``/collect``) and its tests hold them: no fixture or document of the procedure does, only the hash of SECRET.
SECRET = "SYNTH-ACCEPT-KEY-7d3f9b21c5"  # the password of the weather item: what A3, A5 and A6 run a command with
SECRET_SHA256 = hashlib.sha256(SECRET.encode()).hexdigest()
NOTE_BODY = "SYNTH-ACCEPT-NOTE-2b8e64f0a1"  # the body of the synthetic note
OTHER_SECRET = "SYNTH-ACCEPT-OTHER-91c4e7a3d8"  # the password of the item in the second vault: A4 must never return it
WEATHER_TITLE = "Acceptance weather API"
NOTE_TITLE = "Acceptance note"
OTHER_TITLE = "Acceptance other-vault login"


def origin(port):
    return "http://%s:%d" % (HOST, port)
