"""B1 and B2 (stage 3): the management tools through a real server, in one scripted run each. Pure: the sessions are given (``cli``).

The run takes the field values from ``acceptance/__init__.py``, so no command line, result or transcript holds one, and the item title
it reads with comes from a ``search`` result, not from a constant. It compares each value it reads with the constant inside this process and
prints receipts with the value removed and a yes or no in its place. It stops at the first step that does not pass and never retries.
``call`` refuses the read tools because their result is the value; this module may call them because it never prints what they return.
"""

import json

from . import (MANAGED_LOGIN_TITLE, MANAGED_NOTE, MANAGED_NOTE_TITLE, MANAGED_NOTE_UPDATED, MANAGED_PASSWORD, MANAGED_PASSWORD_UPDATED,
               MANAGED_USERNAME, OTHER_VAULT, SECRET, VAULT, WEATHER_TITLE)

REFUSED = ("denied", "scope_denied")


def titles(tag):
    """The titles of the login and the note of the run ``tag``: a rerun gets titles no earlier item has."""
    return "%s %s" % (MANAGED_LOGIN_TITLE, tag), "%s %s" % (MANAGED_NOTE_TITLE, tag)


class Run:
    """The steps of one run, as records with receipts' words and yes/no answers only."""

    def __init__(self, open_session):
        self.open_session = open_session
        self.steps = []
        self.ok = True
        self.ids = {}
        self.login_state = None

    def step(self, name, receipt, passed, **extra):
        record = {"step": name, "outcome": receipt.get("outcome"), "code": receipt.get("code")}
        if "change" in receipt:
            record["change"] = receipt["change"]
        record.update(extra)
        record["pass"] = bool(passed)
        self.steps.append(record)
        self.ok = self.ok and bool(passed)
        return bool(passed)

    def verdict(self, **extra):
        return dict({"passed": self.ok and bool(self.steps)}, **extra, steps=self.steps)


def _is(receipt, outcome="ok", code="none", change=None):
    return (receipt.get("outcome"), receipt.get("code")) == (outcome, code) and (change is None or receipt.get("change") == change)


def _search(session, vault, title):
    return session.call("search", {"vaults": [vault], "projection": "id_type_title", "limit": 100, "query": title, "mode": "title_exact"})


def _complete(receipt):
    return isinstance(receipt.get("coverage"), dict) and receipt["coverage"].get("complete") is True


def _single(receipt, title, kind, item_id=None):
    """The one match of a title search: ``(its id, its title as the search gave it)``, or None when the answer is anything else."""
    matches = receipt.get("matches")
    if not (_is(receipt, "found") and _complete(receipt) and isinstance(matches, list) and len(matches) == 1):
        return None
    match = matches[0]
    if match.get("title") != title or match.get("type") != kind or (item_id is not None and match.get("id") != item_id):
        return None
    return match.get("id"), match.get("title")


def _read(session, tool, arguments, expected):
    """One read: its receipt without the value, and whether the value is the constant ``expected``."""
    receipt = session.call(tool, arguments)
    value = receipt.pop("value", None)
    return receipt, _is(receipt) and value == expected


def _search_step(run, session, name, title, kind, item_id=None):
    receipt = _search(session, VAULT, title)
    found = _single(receipt, title, kind, item_id)
    run.step(name, receipt, found is not None, one_match=found is not None)
    return found


def _read_step(run, session, name, tool, vault, found, expected, field=None):
    arguments = {"vault": vault, "item_id": found[0], "item_title": found[1]}
    if field:
        arguments["field"] = field
    receipt, same = _read(session, tool, arguments, expected)
    return run.step(name, receipt, same, value_is_expected=same)


def _write_step(run, session, name, tool, arguments, change="made"):
    receipt = session.call(tool, arguments)
    done = _is(receipt, change=change)
    run.step(name, receipt, done and (not tool.startswith("create") or isinstance(receipt.get("item_id"), str)))
    return receipt if run.steps[-1]["pass"] else None


def run_b1(open_session, tag):
    """B1: search, a selected read of the stage-2 login, create, update, trash, trash_list, restore and a control read from a second
    server process. Returns the verdict as a dict."""
    run = Run(open_session)
    login_title, note_title = titles(tag)
    session = open_session()
    try:
        _b1_through_restore(run, session, login_title, note_title)
    finally:
        session.close()
    if run.ok:
        control = open_session()
        try:
            _b1_control(run, control, login_title, note_title)
        finally:
            control.close()
    return run.verdict(tag=tag, login_title=login_title, note_title=note_title, login_id=run.ids.get("login"), note_id=run.ids.get("note"),
                       left={"login": run.login_state, "note": "active" if run.ids.get("note") else None})


def _b1_through_restore(run, session, login_title, note_title):
    found = _search_step(run, session, "search-stage-2-login", WEATHER_TITLE, "login")
    if not (found and _read_step(run, session, "read-stage-2-login", "read_login", VAULT, found, SECRET, "login.password")):
        return
    created = _write_step(run, session, "create-login", "create_login", {
        "vault": VAULT, "title": login_title, "fields": {"login.username": MANAGED_USERNAME, "login.password": MANAGED_PASSWORD}})
    if not created:
        return
    run.ids["login"], run.login_state = created["item_id"], "active"
    created = _write_step(run, session, "create-note", "create_note", {"vault": VAULT, "title": note_title,
                                                                        "fields": {"note.body": MANAGED_NOTE}})
    if not created:
        return
    run.ids["note"] = created["item_id"]
    login = _search_step(run, session, "search-created-login", login_title, "login", run.ids["login"])
    note = _search_step(run, session, "search-created-note", note_title, "note", run.ids["note"])
    if not (login and note):
        return
    if not (_write_step(run, session, "update-login-password", "update_login", {
            "vault": VAULT, "item_id": run.ids["login"], "fields": {"login.password": MANAGED_PASSWORD_UPDATED}})
            and _write_step(run, session, "update-note-body", "update_note", {
                "vault": VAULT, "item_id": run.ids["note"], "fields": {"note.body": MANAGED_NOTE_UPDATED}})):
        return
    if not (_read_step(run, session, "read-login-username-kept", "read_login", VAULT, login, MANAGED_USERNAME, "login.username")
            and _read_step(run, session, "read-login-password-changed", "read_login", VAULT, login, MANAGED_PASSWORD_UPDATED, "login.password")
            and _read_step(run, session, "read-note-body-changed", "read_note", VAULT, note, MANAGED_NOTE_UPDATED)):
        return
    trashed = _write_step(run, session, "trash-login", "trash_item", {"vault": VAULT, "item_id": run.ids["login"]})
    run.login_state = "trashed" if trashed else "unknown"
    if not trashed:
        return
    receipt = _search(session, VAULT, login_title)
    run.step("search-trashed-login", receipt, _is(receipt, "not_found") and _complete(receipt) and receipt.get("matches") == [])
    listed = session.call("trash_list", {"vault": VAULT})
    entries = [entry for entry in listed.get("items", []) if isinstance(entry, dict) and entry.get("id") == run.ids["login"]]
    run.step("trash-list-shows-login", listed, _is(listed) and listed.get("complete") is True and len(entries) == 1
             and entries[0].get("type") == "login" and entries[0].get("title") == login_title, listed_once=len(entries) == 1)
    restored = _write_step(run, session, "restore-login", "trash_restore", {"vault": VAULT, "item_id": run.ids["login"]})
    run.login_state = "active" if restored else "unknown"
    if not restored:
        return
    listed = session.call("trash_list", {"vault": VAULT})
    run.step("trash-list-without-login", listed, _is(listed) and listed.get("complete") is True
             and all(entry.get("id") != run.ids["login"] for entry in listed.get("items", [])))


def _b1_control(run, session, login_title, note_title):
    """The control read, from a server process that made none of the writes: the restored login with the changed password and the kept
    username, and the note with its changed body."""
    login = _search_step(run, session, "control-search-login", login_title, "login", run.ids["login"])
    note = _search_step(run, session, "control-search-note", note_title, "note", run.ids["note"])
    if login and note:
        (_read_step(run, session, "control-read-login-username", "read_login", VAULT, login, MANAGED_USERNAME, "login.username")
         and _read_step(run, session, "control-read-login-password", "read_login", VAULT, login, MANAGED_PASSWORD_UPDATED, "login.password")
         and _read_step(run, session, "control-read-note-body", "read_note", VAULT, note, MANAGED_NOTE_UPDATED))


def _listing(session, vault):
    receipt = session.call("search", {"vaults": [vault], "projection": "id_type", "limit": 100})
    matches = receipt.get("matches")
    if not (_is(receipt, "found") and _complete(receipt) and isinstance(matches, list)):
        return receipt, None
    return receipt, sorted((match.get("id"), match.get("type")) for match in matches)


def run_b2(open_session):
    """B2: each of the seven tools aimed at the second vault, which has no ``create``, ``update`` or ``trash``: refused, and the listing
    of that vault is the same before and after. Returns the verdict as a dict."""
    run = Run(open_session)
    session = open_session()
    try:
        receipt, before = _listing(session, OTHER_VAULT)
        run.step("listing-before", receipt, bool(before), items=len(before or ()))
        if before:
            item_id = before[0][0]
            for name, tool, arguments in _b2_calls(item_id):
                answer = session.call(tool, arguments)
                if not run.step(name, answer, (answer.get("outcome"), answer.get("code")) == REFUSED
                                and answer.get("change", "none") == "none" and "item_id" not in answer):
                    break  # a call that was not refused may have changed the vault: nothing more is aimed at it
            else:
                receipt, after = _listing(session, OTHER_VAULT)
                run.step("listing-after", receipt, after == before, same_as_before=after == before)
    finally:
        session.close()
    return run.verdict()


def _b2_calls(item_id):
    title = MANAGED_LOGIN_TITLE + " refused"
    return [("create-login", "create_login", {"vault": OTHER_VAULT, "title": title, "fields": {"login.password": MANAGED_PASSWORD}}),
            ("create-note", "create_note", {"vault": OTHER_VAULT, "title": MANAGED_NOTE_TITLE + " refused", "fields": {"note.body": MANAGED_NOTE}}),
            ("update-login", "update_login", {"vault": OTHER_VAULT, "item_id": item_id, "fields": {"login.password": MANAGED_PASSWORD_UPDATED}}),
            ("update-note", "update_note", {"vault": OTHER_VAULT, "item_id": item_id, "fields": {"note.body": MANAGED_NOTE_UPDATED}}),
            ("trash-item", "trash_item", {"vault": OTHER_VAULT, "item_id": item_id}),
            ("trash-list", "trash_list", {"vault": OTHER_VAULT}),
            ("trash-restore", "trash_restore", {"vault": OTHER_VAULT, "item_id": item_id})]


def run_cleanup(open_session, tag):
    """After B1 and the operator's control read: move the two items of the run to the trash (recoverable; nothing is deleted for good)."""
    run = Run(open_session)
    session = open_session()
    try:
        for kind, title in zip(("login", "note"), titles(tag)):
            receipt = _search(session, VAULT, title)
            found = _single(receipt, title, kind)
            if not run.step("search-" + kind, receipt, found is not None, one_match=found is not None):
                break
            if _write_step(run, session, "trash-" + kind, "trash_item", {"vault": VAULT, "item_id": found[0]}) is None:
                break
            again = _search(session, VAULT, title)
            run.step("search-%s-gone" % kind, again, _is(again, "not_found") and _complete(again) and again.get("matches") == [])
    finally:
        session.close()
    return run.verdict(tag=tag)


def render(verdict):
    return json.dumps(verdict, indent=2)
