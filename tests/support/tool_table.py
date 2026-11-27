"""HARNESS ONLY: name -> handler table over a ``Core``, so tests can drive the core with JSON in and JSON out.

Each entry is ``{"handler": callable}``; the handler takes the argument mapping, never raises and returns a JSON string
(a fixed internal-failure receipt if the core raised). No schema, registration or host object is involved.
"""

import json

from protonpass_tools.core import internal_failure_receipt

OPERATIONS = {
    "protonpass_status": "status",
    "protonpass_discover": "discover",
    "protonpass_read_login": "read.login",
    "protonpass_read_note": "read.note",
    "protonpass_create_login": "create.login",
    "protonpass_create_note": "create.note",
    "protonpass_update_login": "update.login",
    "protonpass_update_note": "update.note",
    "protonpass_trash_item": "trash.item",
    "protonpass_trash_list": "trash.list",
    "protonpass_trash_restore": "trash.restore",
}


def _handler(core, operation):
    # The harness consumer reads a value for a process, as run_with_secret does: no entry title (the titled tool is tested in test_server_tools)
    options = {"title_check": False} if operation.startswith("read.") else {}

    def handler(args, **kwargs):
        try:
            return json.dumps(core.call(operation, args, **options), sort_keys=True)
        except Exception:  # noqa: BLE001 - never carry exception text
            return json.dumps(internal_failure_receipt(operation), sort_keys=True)

    return handler


class RegisteredTools:
    """``.tools`` maps each tool name to ``{"handler": callable}`` over ``core``."""

    def __init__(self, core):
        self.tools = {name: {"handler": _handler(core, operation)} for name, operation in OPERATIONS.items()}


def build_tools(settings):
    """``RegisteredTools`` over ``build_core(settings["config_path"], settings["live_backend"])``; absent keys mean ``None``."""
    import protonpass_tools

    return RegisteredTools(protonpass_tools.build_core(settings.get("config_path"), settings.get("live_backend")))
