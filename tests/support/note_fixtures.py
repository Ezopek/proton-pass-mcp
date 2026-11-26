"""Synthetic official-shaped item JSON for Story 2.1 (harness only).

Built from the pinned official source shapes
(``ItemDetails { item, attachments }`` serialized with ``serde_json::to_string_pretty`` plus one LF; plain
serde defaults: externally tagged PascalCase enums, the unit struct ``NoteItem`` as ``null``). This is source
inspection plus synthetic fixtures; it is not the output of the official binary and proves nothing about it.
"""

import copy
import json

VARIANTS = {
    "note": "Note", "login": "Login", "alias": "Alias", "credit_card": "CreditCard", "identity": "Identity",
    "ssh_key": "SshKey", "wifi": "Wifi", "custom": "Custom",
}


def variant_payload(item):
    """The per-type ``ItemData.content`` value for a FakeItem (inner fields are not interpreted by the parser)."""
    name = VARIANTS[item.item_type]
    if item.item_type == "note":
        return {name: None}
    if item.item_type == "login":
        return {name: {"email": item.values.get("email"), "username": item.values.get("username"),
                       "password": item.values.get("password"), "urls": [], "totp_uri": item.extras["totp"],
                       "passkeys": [], "autofill_urls": []}}
    if item.item_type == "custom":
        return {name: {"sections": [{"section_name": "Section", "section_fields": [
            {"name": "note", "content": {"Text": item.extras["custom"]}}]}]}}
    return {name: {"payload": item.extras["custom"], "secret": item.values.get("password")}}


def item_details(item, share_id, vault_id):
    """The ``ItemDetails`` document (a plain dict, one key order) for a FakeItem."""
    doc = {
        "item": {
            "id": item.id, "share_id": share_id, "vault_id": vault_id,
            "content": {
                "title": item.title, "note": item.note, "item_uuid": "UUID-" + item.id,
                "content": variant_payload(item), "extra_fields": copy.deepcopy(item.extra_fields),
                "platform_specific": None, "custom_icon": None,
            },
            "state": item.state, "flags": [],
            "create_time": "2026-01-01T00:00:00", "modify_time": "2026-01-02T00:00:00",
        },
        "attachments": copy.deepcopy(item.attachments),
    }
    return doc


def render(doc):
    """What ``println!("{}", to_string_pretty(..))`` prints: 2-space pretty JSON, raw UTF-8, one trailing LF."""
    return json.dumps(doc, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
