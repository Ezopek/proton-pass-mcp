"""B1 and B2 (stage 3) and C1 and C2 (stage 4): the management and alias tools through a real server, in one scripted run each. Pure: the
sessions (and, for C1, the audit text) are given (``cli``).

The run takes the field values from ``acceptance/__init__.py``, so no command line, result or transcript holds one, and the item title
it reads with comes from a ``search`` result, not from a constant. It compares each value it reads with the constant inside this process and
prints receipts with the value removed and a yes or no in its place. It stops at the first step that does not pass and never retries.
``call`` refuses the read tools because their result is the value; this module may call them because it never prints what they return.
"""

import json
import re

from . import (ALIAS_CORRESPONDENT, ALIAS_TITLE, MANAGED_LOGIN_TITLE, MANAGED_NOTE, MANAGED_NOTE_TITLE, MANAGED_NOTE_UPDATED, MANAGED_PASSWORD,
               MANAGED_PASSWORD_UPDATED, MANAGED_USERNAME, OTHER_VAULT, SECRET, UNLISTED_MAILBOX, VAULT, WEATHER_TITLE)

REFUSED = ("denied", "scope_denied")
NOT_LISTED = ("denied", "invalid_request")  # a mailbox that is none of the account's: refused before anything is written
ADDRESS = re.compile(r"[a-z0-9]{10}\.[^@\s]+@[^@\s]+")  # the server's random prefix, then what Proton adds, then the domain Proton offers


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
        self.calls, self.alias_state, self.mailbox = 0, None, None  # C1: the calls made, the alias's state, the default mailbox's address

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


def alias_title(tag):
    """The title of the alias of the run ``tag``."""
    return "%s %s" % (ALIAS_TITLE, tag)


def _listed(receipt, item_id):
    """The one row of a ``list_aliases`` answer with the id ``item_id``, or None (no such row, two, or an answer that is not complete)."""
    items = receipt.get("items")
    rows = [row for row in items if isinstance(row, dict) and row.get("id") == item_id] if isinstance(items, list) else []
    return rows[0] if _is(receipt) and receipt.get("complete") is True and len(rows) == 1 else None


def _counted(run, session, tool, arguments):
    run.calls += 1
    return session.call(tool, arguments)


def _list_step(run, session, name, expected, count=None):
    """One ``list_aliases``: the alias of the run is in it once, with its title and address, and in the state ``expected``; with ``count`` the
    vault holds that many aliases (nothing but the run's own was created); without it the count is the one the run starts from."""
    receipt = _counted(run, session, "list_aliases", {"vault": VAULT})
    row = _listed(receipt, expected.get("id"))
    held = len(receipt["items"]) if isinstance(receipt.get("items"), list) else None
    same = row is not None and all(row.get(key) == value for key, value in expected.items()) and row.get("enabled") in (True, False)
    run.step(name, receipt, same and (count is None or held == count), aliases=held, listed_once=row is not None,
             as_expected=same)
    return held if run.steps[-1]["pass"] else None


def _toggle_step(run, session, name, tool, item_id, enabled):
    receipt = _counted(run, session, tool, {"vault": VAULT, "item_id": item_id})
    done = _is(receipt, change="made") and receipt.get("item_id") == item_id and receipt.get("enabled") is enabled
    run.step(name, receipt, done)
    run.alias_state = ("enabled" if enabled else "disabled") if done else "unknown"
    return done


def run_c1(open_session, tag, audit_text):
    """C1: list_mailboxes, the count of aliases, create_alias with neither mailbox nor prefix, the listing, disable, the listing, enable, the
    listing, set_alias_mailbox with the default mailbox, and a control listing from a second server process; then the audit lines the run
    added. At most one alias is created and nothing is retried. ``audit_text`` returns the audit log's whole text ("" when there is none yet).
    Returns the verdict as a dict; it holds the alias's address (C4 needs it) and never the mailbox's."""
    run = Run(open_session)
    title, before = alias_title(tag), audit_text()
    session = open_session()
    try:
        _c1_through_set_mailbox(run, session, title)
    finally:
        session.close()
    if run.ok:
        control = open_session()
        try:
            _list_step(run, control, "control-list-aliases", {"id": run.ids["alias"], "title": title, "address": run.ids["address"], "enabled": True},
                       run.ids["count"])
        finally:
            control.close()
    _c1_audit(run, before, audit_text(), title)
    return run.verdict(tag=tag, title=title, alias_id=run.ids.get("alias"), address=run.ids.get("address"),
                       left={"alias": run.ids.get("alias"), "state": run.alias_state})


def _c1_through_set_mailbox(run, session, title):
    receipt = _counted(run, session, "list_mailboxes", {"vault": VAULT})
    boxes = receipt.get("mailboxes")
    defaults = [box for box in boxes if isinstance(box, dict) and box.get("default") is True] if isinstance(boxes, list) else []
    ok = _is(receipt) and len(defaults) == 1 and defaults[0].get("verified") is True and isinstance(defaults[0].get("email"), str)
    if not run.step("list-mailboxes", receipt, ok, mailboxes=len(boxes) if isinstance(boxes, list) else None, one_verified_default=ok):
        return
    mailbox = run.mailbox = defaults[0]["email"]
    count = None
    receipt = _counted(run, session, "list_aliases", {"vault": VAULT})
    items = receipt.get("items")
    if run.step("list-aliases-before", receipt, _is(receipt) and receipt.get("complete") is True and isinstance(items, list),
                aliases=len(items) if isinstance(items, list) else None):
        count = len(items)
    if count is None:
        return
    receipt = _counted(run, session, "create_alias", {"vault": VAULT, "title": title})
    address = receipt.get("address")
    shaped = isinstance(address, str) and ADDRESS.fullmatch(address) is not None
    created = (_is(receipt, change="made") and isinstance(receipt.get("item_id"), str) and receipt.get("enabled") is True and shaped
               and receipt.get("mailbox") == mailbox)
    run.step("create-alias", receipt, created, address_shape=shaped, mailbox_is_default=receipt.get("mailbox") == mailbox)
    if isinstance(receipt.get("item_id"), str):
        run.ids["alias"], run.alias_state = receipt["item_id"], "enabled" if created else "unknown"
    if not created:
        return
    run.ids.update(address=address, count=count + 1)
    expected = {"id": run.ids["alias"], "title": title, "address": address}
    if _list_step(run, session, "list-aliases-after-create", dict(expected, enabled=True), count + 1) is None:
        return
    if not (_toggle_step(run, session, "disable-alias", "disable_alias", run.ids["alias"], False)
            and _list_step(run, session, "list-aliases-after-disable", dict(expected, enabled=False), count + 1) is not None
            and _toggle_step(run, session, "enable-alias", "enable_alias", run.ids["alias"], True)
            and _list_step(run, session, "list-aliases-after-enable", dict(expected, enabled=True), count + 1) is not None):
        return
    receipt = _counted(run, session, "set_alias_mailbox", {"vault": VAULT, "item_id": run.ids["alias"], "mailbox": mailbox})
    run.step("set-alias-mailbox-default", receipt, _is(receipt, change="none") and receipt.get("mailbox") == mailbox,
             mailbox_is_default=receipt.get("mailbox") == mailbox)


def _c1_audit(run, before, after, title):
    """The audit lines the run added: one per call, each ``ok`` for the vault of the run, and none holding the title, the alias's address, the
    mailbox or any ``@``."""
    added = after[len(before):] if after.startswith(before) else None
    lines = added.splitlines() if added is not None else []
    records = []
    for line in lines:
        try:
            records.append(json.loads(line))
        except ValueError:
            records.append(None)
    clean = added is not None and "@" not in added and not any(text in added for text in (title, run.ids.get("address"), run.mailbox) if text)
    ok = (clean and len(lines) == run.calls
          and all(isinstance(r, dict) and (r.get("vault"), r.get("outcome"), r.get("code")) == (VAULT, "ok", "none") for r in records))
    run.step("audit-lines", {}, ok, lines=len(lines), calls=run.calls, no_address_title_or_mailbox=clean)


def _c2_calls(item_id):
    title = alias_title("refused")
    return [("create-alias", "create_alias", {"vault": OTHER_VAULT, "title": title}),
            ("list-aliases", "list_aliases", {"vault": OTHER_VAULT}),
            ("list-mailboxes", "list_mailboxes", {"vault": OTHER_VAULT}),
            ("disable-alias", "disable_alias", {"vault": OTHER_VAULT, "item_id": item_id}),
            ("enable-alias", "enable_alias", {"vault": OTHER_VAULT, "item_id": item_id}),
            ("create-alias-contact", "create_alias_contact", {"vault": OTHER_VAULT, "item_id": item_id, "email": ALIAS_CORRESPONDENT}),
            ("list-alias-contacts", "list_alias_contacts", {"vault": OTHER_VAULT, "item_id": item_id}),
            ("set-alias-mailbox", "set_alias_mailbox", {"vault": OTHER_VAULT, "item_id": item_id, "mailbox": UNLISTED_MAILBOX})]


def _aliases(session, vault):
    receipt = session.call("list_aliases", {"vault": vault})
    items = receipt.get("items")
    ok = _is(receipt) and receipt.get("complete") is True and isinstance(items, list)
    return receipt, sorted((row.get("id"), row.get("enabled")) for row in items) if ok else None


def run_c2(open_session):
    """C2: each of the eight alias tools aimed at the second vault, which has no ``create``, ``update`` or ``titles``: refused, and the listing
    of that vault is the same before and after; then ``create_alias`` with a mailbox that is none of the account's, on the first vault: refused
    before anything is written, and its alias list is the same before and after. Returns the verdict as a dict."""
    run = Run(open_session)
    session = open_session()
    try:
        receipt, before = _listing(session, OTHER_VAULT)
        run.step("listing-before", receipt, bool(before), items=len(before or ()))
        if before and _c2_refused(run, session, before[0][0]):
            receipt, after = _listing(session, OTHER_VAULT)
            run.step("listing-after", receipt, after == before, same_as_before=after == before)
            _c2_unlisted(run, session)
    finally:
        session.close()
    return run.verdict()


def _c2_refused(run, session, item_id):
    for name, tool, arguments in _c2_calls(item_id):
        answer = session.call(tool, arguments)
        if not run.step(name, answer, (answer.get("outcome"), answer.get("code")) == REFUSED
                        and answer.get("change", "none") == "none" and "item_id" not in answer):
            return False  # a call that was not refused may have changed the vault: nothing more is aimed at it
    return True


def _c2_unlisted(run, session):
    receipt, before = _aliases(session, VAULT)
    if not run.step("aliases-before", receipt, before is not None, aliases=len(before or ())):
        return
    answer = session.call("create_alias", {"vault": VAULT, "title": alias_title("refused"), "mailbox": UNLISTED_MAILBOX})
    if not run.step("create-alias-unlisted-mailbox", answer, (answer.get("outcome"), answer.get("code")) == NOT_LISTED
                    and answer.get("change", "none") == "none" and "item_id" not in answer):
        return
    receipt, after = _aliases(session, VAULT)
    run.step("aliases-after", receipt, after == before, same_as_before=after == before)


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
