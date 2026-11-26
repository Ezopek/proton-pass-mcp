"""RFC 4226 / RFC 6238 (SHA-1, 6 digits, 30 s step) with a verification window. Stdlib only."""

import base64
import hashlib
import hmac
import struct

STEP_S = 30
DIGITS = 6


def hotp(key, counter, digits=DIGITS):
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    number = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** digits).zfill(digits)


def key_of(seed_b32):
    text = seed_b32.upper().replace(" ", "").rstrip("=")
    return base64.b32decode(text + "=" * (-len(text) % 8))


def totp(key, unix_time, step=STEP_S, digits=DIGITS):
    return hotp(key, int(unix_time) // step, digits)


def verify(key, code, unix_time, window=1, step=STEP_S, digits=DIGITS):
    """True when ``code`` is the code of the current step or of one of ``window`` steps before or after it (clock skew)."""
    if type(code) is not str or len(code) != digits or not code.isdigit():
        return False
    counter = int(unix_time) // step
    return any(hmac.compare_digest(hotp(key, c, digits), code) for c in range(counter - window, counter + window + 1) if c >= 0)


def otpauth_uri(seed_b32, label="Synthetic:acceptance"):
    return "otpauth://totp/%s?secret=%s&digits=%d&period=%d" % (label, seed_b32.rstrip("="), DIGITS, STEP_S)
