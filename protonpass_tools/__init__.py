"""Host-free entry points of the Proton Pass core.

``build_core(config_path, live_backend)`` builds the ``Core`` the operator's configuration asks for, and ``read_selected`` is the
process-local selected read for an already-authorized consumer. No transport, tool schema, host registration or skill lives here, and
this module has no CLI access and no process or network code. By default ``build_core`` returns a core with no port, no host identity and no
capability contract, so it answers ``status`` and fails closed for every spawning operation. Only ``live_backend`` with the exact value
``official-2.6.0`` or ``community-proton-cli-v5.6.0-ezop.1`` (the verified fork release, pinned by a code constant in ``live``) imports the
host-boundary module ``live`` (lazily, in that one branch) and binds that backend's contract and port; ``status`` then reports operations
as enabled when their contract is bound, which does not mean the binary or the session was verified.
"""

import logging

from .core import MIN_OTP_VALIDITY_S, Core

LIVE_BACKEND_VALUE = "official-2.6.0"
COMMUNITY_BACKEND_VALUE = "community-proton-cli-v5.6.0-ezop.1"  # the verified fork release of the community CLI (binary pinned in live.py)
WARNING_TEXT = "live_backend not applied"
NOTE_FIELD = "note.body"
LOGGER = logging.getLogger("protonpass_tools")


def build_core(config_path, live_backend, min_otp_validity_s=MIN_OTP_VALIDITY_S):
    """Build the Core from the two settings it reads: the operator config locator (``config_path``) and ``live_backend``.

    Shared by every consumer and ``read_selected``. Fail closed: a missing or non-string locator means no usable config, and an
    absent, empty or non-string ``live_backend`` means disabled without a log record. Only exactly ``official-2.6.0`` or exactly
    ``community-proton-cli-v5.6.0-ezop.1`` (its binary is pinned by a code constant; no other setting is read) imports the
    host-boundary module ``live`` (lazily, in that one branch) and binds that backend's contract, host identity and port. Any other
    string, or any error while enabling, falls back to the fail-closed core with one fixed, valueless WARNING record.
    """
    locator = config_path if isinstance(config_path, str) else None
    core = Core(host_identity=None, config_locator=locator, port=None, min_otp_validity_s=min_otp_validity_s)
    if isinstance(live_backend, str) and live_backend:
        try:
            if live_backend not in (LIVE_BACKEND_VALUE, COMMUNITY_BACKEND_VALUE):
                raise ValueError("not an enabling value")
            from .live import COMMUNITY_CONTRACT, COMMUNITY_HOST, CONTRACT, HOST, make_community_port, make_port

            if live_backend == LIVE_BACKEND_VALUE:
                core = Core(host_identity=HOST, config_locator=locator, port=make_port(), contracts=(CONTRACT,),
                            min_otp_validity_s=min_otp_validity_s)
            else:
                core = Core(host_identity=COMMUNITY_HOST, config_locator=locator, port=make_community_port(),
                            contracts=(COMMUNITY_CONTRACT,), min_otp_validity_s=min_otp_validity_s)
        except Exception:  # noqa: BLE001 - never carry the value or the error text
            LOGGER.warning(WARNING_TEXT)
    return core


class SelectedReadError(Exception):
    """A process-local selected read that did not return a value. Carries only the receipt's fixed ``outcome`` and ``code``
    (never a value, an id, a vault key or upstream text); ``str()`` is the same two words."""

    def __init__(self, outcome, code):
        super().__init__("%s: %s" % (outcome, code))
        self.outcome = outcome
        self.code = code


def read_selected(core, vault, item_id, field):
    """Process-local selected read for an already-authorized consumer process: one field of one item, through the same Core call as
    ``protonpass_read_login`` / ``protonpass_read_note`` (same config re-read, per-vault ``read`` selector list, exact vault/item/
    type binding, pinned binary and contract). ``field`` is login.username, login.email, login.password or note.body.

    Returns the exact value as ``str`` (whitespace kept) to the calling code, and prints and logs nothing. Any refusal or failure
    raises ``SelectedReadError`` (fixed outcome and code only). ``core`` comes from ``build_core(config_path, live_backend)``.
    """
    if field == NOTE_FIELD:
        operation, args = "read.note", {"vault": vault, "item_id": item_id}
    else:
        operation, args = "read.login", {"vault": vault, "item_id": item_id, "field": field}
    try:
        receipt = core.call(operation, args, title_check=False)
        outcome, code, value = receipt["outcome"], receipt["code"], receipt.get("value")
    except Exception:  # noqa: BLE001 - never carry exception text
        raise SelectedReadError("unavailable", "internal_failure") from None
    if outcome == "ok" and type(value) is str:
        return value
    raise SelectedReadError(outcome if type(outcome) is str else "unavailable", code if type(code) is str else "internal_failure")
