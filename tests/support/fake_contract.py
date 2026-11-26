"""Fake capability contract and synthetic host identity (harness only, design section 6).

The tokens and stderr lines here are fake. Nothing in this module is an upstream
fact about the official pass-cli; the product ships no capability contract.
"""

import platform
import sys

from protonpass_tools.contracts import CapabilityContract, ErrorClass, HostIdentity

HOST = HostIdentity("host-synthetic", "0-offline")
CONTRACT_ID = "fake-pass-cli-offline-v0"

# class id -> (category, fixed fake stderr line)
ERROR_LINES = {
    "session_locked": ("session", b"FAKE_SESSION_LOCKED\n"),
    "session_expired": ("session", b"FAKE_SESSION_EXPIRED\n"),
    "permission_denied": ("permission", b"FAKE_PERMISSION_DENIED\n"),
    "item_not_in_share": ("item_not_resolved", b"FAKE_ITEM_NOT_IN_SHARE\n"),
    "field_missing": ("item_not_resolved", b"FAKE_FIELD_MISSING\n"),
}
OTHER_CLASS = ("fake_other_failure", "other", 1, b"FAKE_OTHER_FAILURE\n")


def platform_pin():
    return (sys.platform, platform.machine())


def error_classes(with_other=False):
    out = [ErrorClass(cid, cat, 1, line) for cid, (cat, line) in ERROR_LINES.items()]
    if with_other:
        out.append(ErrorClass(*OTHER_CLASS))
    return tuple(out)


def make_contract(**overrides):
    """The fake contract of design section 6; keyword overrides build variants."""
    fields = dict(
        contract_id=CONTRACT_ID,
        session_types=frozenset({"user", "pat", "agent"}),
        host_pin=HOST,
        platform_pin=platform_pin(),
        operations=frozenset({"discover", "read.login"}),
        selector_map={
            "login.username": "username",
            "login.email": "email",
            "login.password": "password",
        },
        state_map={"Active": "active", "Trashed": "trashed"},
        covered_states=frozenset({"active", "trashed"}),
        restrictions_proved=True,
        error_classes=error_classes(with_other=True),
    )
    fields.update(overrides)
    return CapabilityContract(**fields)
