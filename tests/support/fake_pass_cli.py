"""Fake official pass-cli (harness only, design section 6).

An in-memory ProcessRunner. It touches no file, socket or process; it records
every ProcessSpec it receives and answers from synthetic shares. Its tokens
("Active"/"Trashed", ``username``/``email``/``password``, the FAKE_* stderr lines)
are fake and say nothing about the real CLI. ``item view`` without ``--field``
returns the whole item including every sentinel, so an omitted selector would
leak visibly into a test.
"""

import json
import re
import threading
from types import SimpleNamespace

from protonpass_tools.pass_cli import ProcessOutcome
from tests.support import note_fixtures
from tests.support.fake_contract import ERROR_LINES

SENT = SimpleNamespace(
    USERNAME="SENT-USERNAME-7c1e",
    EMAIL="SENT-EMAIL-52ab",
    PASSWORD="SENT-PASSWORD-9d04",
    NOTE="SENT-NOTE-31ff",
    TOTP="SENT-TOTP-a8e2",
    CUSTOM="SENT-CUSTOM-6b70",
    TITLE="SENT-TITLE-e419",
    STDERR="SENT-STDERR-04cd",
    ATTACH="SENT-ATTACH-b3d5",
)
ALL_SENTINELS = tuple(vars(SENT).values())
SESSION_STATES = ("ready", "locked", "expired", "unknown")
BANNED_ARGV = ("--show-secrets", "--vault-name", "--item-title", "login", "logout", "unlock", "renew",
               "info", "session", "agent", "update", "--password", "--token")


class FakeItem:
    def __init__(self, item_id, title=None, item_type="login", state="Active", **values):
        self.id = item_id
        self.title = SENT.TITLE if title is None else title
        self.item_type = item_type
        self.state = state
        self.values = {"username": SENT.USERNAME, "email": SENT.EMAIL, "password": SENT.PASSWORD}
        self.values.update(values)  # a value of None means the field is missing on this item
        self.extras = {"note": SENT.NOTE, "totp": SENT.TOTP, "custom": SENT.CUSTOM}
        # Story 2.1: the builtin note and the unselected parts of the official-shaped item JSON
        self.note = SENT.NOTE
        self.extra_fields = [{"name": "custom-field", "content": {"Text": SENT.CUSTOM}},
                             {"name": "otp", "content": {"Totp": SENT.TOTP}}]
        self.attachments = [{"id": "ATT-1", "size": 12, "encryption_version": 2, "encrypted_file_key": [1, 2, 3],
                             "content": {"name": SENT.ATTACH, "mime_type": "text/plain"},
                             "chunks": [{"chunk_id": "C-1", "index": 0, "size": 12}]}]


class Fault:
    """One-shot deviation applied to the next ``run`` call."""

    def __init__(self, termination=None, exit_code=None, stdout=None, stderr=None, contained=True,
                 raises=None, items=None, top=None, oversize=False, stdin_written=True):
        self.stdin_written = stdin_written  # False: the runner could not hand the whole template to the pipe (a create's input was short)
        self.termination = termination
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr
        self.contained = contained
        self.raises = raises
        self.items = items  # raw record dicts -> {"items": [...]}
        self.top = top  # raw top-level document
        self.oversize = oversize


def record_dict(item_id, share_id, vault_id, title=None, state="Active", item_type="login", **override):
    """A well-formed upstream list record, for building faults."""
    rec = {"id": item_id, "share_id": share_id, "vault_id": vault_id, "state": state, "flags": [],
           "create_time": "2026-01-01T00:00:00Z", "modify_time": "2026-01-02T00:00:00Z",
           "title": SENT.TITLE if title is None else title, "item_type": item_type}
    rec.update(override)
    return rec


class Gate:
    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()

    def hook(self, spec):
        self.entered.set()
        self.release.wait(10)  # bounded so a failed test cannot hang the suite


class FakePassCli:
    """ProcessRunner for the product adapter."""

    def __init__(self, executable="/syn/bin/pass-cli"):
        self.executable = executable
        self.shares = {}  # share_id -> (vault_id, [FakeItem])
        self.session_state = "ready"
        self.specs = []
        self.on_call = None
        self.created = []  # (share_id, new item id, received template) of every create the fake committed
        self._faults = []
        self._gates = {}
        self._lock = threading.Lock()

    # -- fixtures ---------------------------------------------------------------
    def add_share(self, share_id, vault_id, items=()):
        self.shares[share_id] = (vault_id, list(items))
        return self.shares[share_id][1]

    def queue(self, *faults):
        """Queue faults for the next calls in order; ``None`` means a normal answer."""
        self._faults.extend(faults)

    def gate_call(self, index):
        gate = self._gates[index] = Gate()
        return gate

    @property
    def argvs(self):
        return [spec.argv for spec in self.specs]

    # -- ProcessRunner ------------------------------------------------------------
    def run(self, spec):
        with self._lock:
            index = len(self.specs)
            self.specs.append(spec)
            fault = self._faults.pop(0) if self._faults else None
            gate = self._gates.get(index)
        if self.on_call is not None:
            self.on_call(spec)
        if gate is not None:
            gate.hook(spec)
        if fault is not None and fault.raises is not None:
            raise fault.raises
        outcome = self._answer(spec)
        return self._apply(fault, spec, outcome) if fault is not None else outcome

    # -- behavior -----------------------------------------------------------------
    def _answer(self, spec):
        argv = spec.argv
        if argv[0] != self.executable:
            return ProcessOutcome("spawn_failed", None, b"", b"", False)
        if self.session_state == "locked":
            return self._error("session_locked")
        if self.session_state == "expired":
            return self._error("session_expired")
        if self.session_state == "unknown":
            return ProcessOutcome("exited", 1, b"", ("FAKE_UNKNOWN_FAILURE %s\n" % SENT.STDERR).encode(), True)
        if argv[1:3] == ("item", "list") and len(argv) == 5 and argv[4] == "--output=json":
            return self._list(argv[3])
        if argv[1:3] == ("item", "view") and len(argv) in (5, 6):
            return self._view(argv)
        if argv[1:3] == ("item", "create") and len(argv) == 6 and argv[3] in ("login", "note"):
            return self._create(argv, spec.stdin)
        return ProcessOutcome("exited", 2, b"", b"FAKE_USAGE\n", True)

    def _error(self, class_id):
        return ProcessOutcome("exited", 1, b"", ERROR_LINES[class_id][1], True)

    @staticmethod
    def _option(arg, name):
        prefix = "--%s=" % name
        return arg[len(prefix):] if arg.startswith(prefix) else None

    def _list(self, share_arg):
        share = self._option(share_arg, "share-id")
        if share not in self.shares:
            return self._error("permission_denied")
        vault_id, items = self.shares[share]
        records = [record_dict(i.id, share, vault_id, title=i.title, state=i.state, item_type=i.item_type) for i in items]
        return ProcessOutcome("exited", 0, json.dumps({"items": records}).encode("utf-8"), b"", True)

    def _view(self, argv):
        share = self._option(argv[3], "share-id")
        item_id = self._option(argv[4], "item-id")
        field = self._option(argv[5], "field") if len(argv) == 6 else None
        if share not in self.shares:
            return self._error("permission_denied")
        item = next((i for i in self.shares[share][1] if i.id == item_id), None)
        if item is None:
            return self._error("item_not_in_share")
        if len(argv) == 6 and argv[5] == "--output=json":  # Story 2.1: official-shaped ItemDetails JSON
            return ProcessOutcome("exited", 0, note_fixtures.render(note_fixtures.item_details(item, share, self.shares[share][0])),
                                  b"", True)
        if field is None:  # whole item: carries every sentinel on purpose
            whole = dict(item.values, **item.extras, id=item.id, title=item.title)
            return ProcessOutcome("exited", 0, json.dumps(whole).encode("utf-8") + b"\n", b"", True)
        # Models the SOURCE ANALYSIS of the official 2.6.0 tag (view.rs -> get_field; not proved for the installed binary): custom (extra)
        # fields are enumerated BEFORE the builtin fields and the first case-insensitive name match wins, and other item types (e.g. WiFi)
        # also expose a `password`. This is the hazard the product's login reads now avoid by never using `--field`.
        for extra in item.extra_fields:
            if extra["name"].lower() == field.lower():
                (_kind, value), = extra["content"].items()
                return ProcessOutcome("exited", 0, str(value).encode("utf-8") + b"\n", b"", True)
        if item.item_type not in ("login", "wifi") or item.values.get(field) is None:
            return self._error("field_missing")
        return ProcessOutcome("exited", 0, item.values[field].encode("utf-8") + b"\n", b"", True)

    # Harness model of `item create <login|note> --share-id=S --from-template=-` with the template on stdin, after the parent's reading of
    # the public tag 2.6.0 source (f90e106; equivalence to the installed 8bcac4c is unproved): LoginTemplate = title, username, email,
    # password, totp_uri, urls, extra_fields; NoteTemplate = title, note, extra_fields; on success the command prints the BARE created
    # item id and a newline (`println!("{res}")`), not a JSON document. No `--output` flag is modelled for create. Whether the real
    # deserializer needs every key, or accepts these neutral values, is NOT known: the fake demands exactly the key set.
    TEMPLATE_KEYS = {"login": {"title", "username", "email", "password", "totp_uri", "urls", "extra_fields"},
                     "note": {"title", "note", "extra_fields"}}

    def _create(self, argv, stdin):
        kind = argv[3]
        share = self._option(argv[4], "share-id")
        if argv[5] != "--from-template=-":
            return ProcessOutcome("exited", 2, b"", b"FAKE_USAGE\n", True)
        if share not in self.shares:
            return self._error("permission_denied")
        try:
            doc = json.loads(stdin.decode("utf-8"))
        except (ValueError, AttributeError):
            doc = None
        if type(doc) is not dict or set(doc) != self.TEMPLATE_KEYS[kind] or type(doc["title"]) is not str:
            return ProcessOutcome("exited", 1, b"", b"FAKE_BAD_TEMPLATE\n", True)
        vault_id, items = self.shares[share]
        values = {k: v for k, v in doc.items() if k in ("username", "email", "password")}
        item = FakeItem("N-%d" % (len(items) + 100), title=doc["title"], item_type=kind, **values)
        if kind == "note":
            item.note = doc["note"]
        items.append(item)
        self.created.append((share, item.id, doc))  # the received template, for assertions about what reached the CLI
        return ProcessOutcome("exited", 0, item.id.encode("utf-8") + b"\n", b"", True)  # the bare id: no share, vault or type with it

    def _apply(self, fault, spec, outcome):
        termination = fault.termination or outcome.termination
        exit_code = outcome.exit_code if fault.exit_code is None else fault.exit_code
        stdout, stderr = outcome.stdout, outcome.stderr
        if fault.items is not None:
            stdout = json.dumps({"items": fault.items}).encode("utf-8")
        if fault.top is not None:
            stdout = json.dumps(fault.top).encode("utf-8")
        if fault.stdout is not None:
            stdout = fault.stdout
        if fault.stderr is not None:
            stderr = fault.stderr
        if fault.oversize:
            stdout = b"x" * (spec.stdout_limit + 1)
        if termination != "exited":
            exit_code = None
        return ProcessOutcome(termination, exit_code, stdout, stderr, fault.contained, stdin_written=fault.stdin_written)


def assert_safe_argv(case, specs, executable="/syn/bin/pass-cli", allow_json_view=True, allow_field_view=False):
    """E3: only the permitted argv forms were ever run; nothing session-changing.

    CHANGED (login-collision fix): a view must be the selected item's JSON form (--output=json), for notes and for logins. The
    CLI's field mode (--field=<token>) is accepted only when a test opts in (allow_field_view): the upstream resolver can answer a
    same-named custom field or another item type's password, so no product read may use it. ``allow_json_view`` is kept for the
    callers that still pass it; the JSON form is always allowed.
    """
    for spec in specs:
        argv = spec.argv
        case.assertTrue(all(isinstance(a, str) for a in argv), argv)
        case.assertEqual(argv[0], executable)
        case.assertEqual(argv[1], "item")
        if argv[2] == "list":
            case.assertEqual(len(argv), 5, argv)
            case.assertRegex(argv[3], r"^--share-id=.+")
            case.assertEqual(argv[4], "--output=json")
        elif argv[2] == "create":  # the write shape: the content travels on stdin, so the argv holds only the kind, share and fixed flags
            case.assertEqual(len(argv), 6, argv)
            case.assertIn(argv[3], ("login", "note"))
            case.assertRegex(argv[4], r"^--share-id=.+")
            case.assertEqual(argv[5:], ("--from-template=-",))
        else:
            case.assertEqual(argv[2], "view", argv)
            case.assertEqual(len(argv), 6, argv)
            case.assertRegex(argv[3], r"^--share-id=.+")
            case.assertRegex(argv[4], r"^--item-id=.+")
            case.assertRegex(argv[5], r"^(--field=.+|--output=json)$" if allow_field_view else r"^--output=json$")
        for position, token in enumerate(argv):
            for banned in BANNED_ARGV:
                if position == 3 and argv[2] == "create" and token == banned == "login":
                    continue  # `item create login` names the item kind; session-changing `login` is still refused everywhere else
                case.assertNotEqual(token, banned, argv)
            if not (position == 3 and argv[2] == "create"):
                case.assertNotIn(token, ("login", "logout", "unlock", "renew", "info"), argv)


def sentinels_in(text, allow=()):
    return sorted(s for s in ALL_SENTINELS if s in text and s not in allow)
