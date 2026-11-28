"""The operator's control read of B1 and B2: the backend's own ``items get`` JSON, outside the server, compared with the synthetic values.

The text arrives on standard input and is never written anywhere. The output holds the names of what was compared and ``match`` or
``no match``, never a value.
"""

import json

from . import (MANAGED_NOTE, MANAGED_NOTE_UPDATED, MANAGED_PASSWORD, MANAGED_PASSWORD_UPDATED, MANAGED_USERNAME, OTHER_SECRET, USERNAME)

VALUES = {"managed-username": MANAGED_USERNAME, "managed-password": MANAGED_PASSWORD, "managed-password-updated": MANAGED_PASSWORD_UPDATED,
          "managed-note": MANAGED_NOTE, "managed-note-updated": MANAGED_NOTE_UPDATED, "other-secret": OTHER_SECRET, "username": USERNAME}
FIELDS = ("username", "email", "password", "note")  # the keys of ``items get`` that hold a value
STATES = {1: "active", 2: "trashed"}


def parse_expectations(texts):
    """``["password=managed-password-updated", ...]`` -> ``[(field, name)]``; None when one is not a known field and a known name."""
    pairs = []
    for text in texts:
        field, equals, name = text.partition("=")
        if not equals or field not in FIELDS or name not in VALUES:
            return None
        pairs.append((field, name))
    return pairs


def check(text, kind, state, title, expectations, out=print):
    """0 when the item is of ``kind`` and ``state`` (``active`` or ``trashed``), has ``title`` (when given) and every ``(field, name)`` holds
    the value of ``name``; 1 when something differs; 2 when ``text`` is not one item's JSON."""
    try:
        doc = json.loads(text)
    except ValueError:
        doc = None
    if not isinstance(doc, dict) or not isinstance(doc.get("type"), str):
        out("NOT AN ITEM")
        return 2
    results = [("type", doc.get("type") == kind), ("state", STATES.get(doc.get("state")) == state)]
    if title is not None:
        results.append(("title", doc.get("name") == title))
    for field, name in expectations:
        results.append(("%s = %s" % (field, name), doc.get(field) == VALUES[name]))
    for what, same in results:
        out("%s: %s" % (what, "match" if same else "no match"))
    return 0 if all(same for _, same in results) else 1
