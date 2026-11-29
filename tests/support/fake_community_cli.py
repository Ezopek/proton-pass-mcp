"""HARNESS ONLY: a fake community proton-cli (`proton pass ...`) as a ProcessRunner, for the community adapter tests.

It follows the SOURCE READING of the verified fork release proton-cli v5.6.0-ezop.1 (tag commit fc2d2f484ae0a76e32683c6531a14b0034eea60b):
the JSON envelopes of `vaults list` and `items list`, the
FullItem object of `items get`, the result object of create/update, the frame reader of `--secret-frames=-` and the refusal of a
password for an item that has none. It is not the real binary: nothing here shows what the binary prints or accepts against an account.

An update changes exactly the frames it was sent; every other stored field is kept, which models the reviewed service code (the Go
preservation tests were run by the parent, not here). This fake therefore proves what the ADAPTER sends and accepts, not that a real
update preserves unknown data.
"""

import json

from protonpass_tools.pass_cli import ProcessOutcome

HEADER = b"secret-frames/1\n"
MAX_BYTES = 1 << 20


FRAME_NAMES = (b"email", b"note", b"password", b"username")  # the extended producer (private-transport change)
LEGACY_FRAME_NAMES = (b"note", b"password")  # a CLI before the extension: any other name is refused


def read_frames(data, names=FRAME_NAMES):
    """An independent reader of secret-frames/1 (the format in kit/secretframes.go). -> dict name -> str, or None if refused."""
    if len(data) > MAX_BYTES or not data.startswith(HEADER):
        return None
    rest, out = data[len(HEADER):], {}
    while rest:
        end = rest.find(b"\n")
        if end < 0:
            return None
        name, colon, digits = rest[:end].partition(b":")
        if not colon or name not in names or name.decode() in out:
            return None
        if not digits or len(digits) > 7 or digits.startswith(b"0") or not all(48 <= c <= 57 for c in digits):
            return None
        size, rest = int(digits), rest[end + 1:]
        if size > len(rest) - 1 or rest[size:size + 1] != b"\n":
            return None
        try:
            out[name.decode()] = rest[:size].decode("utf-8", "strict")
        except UnicodeDecodeError:
            return None
        rest = rest[size + 1:]
    return out or None


def _dump(obj):
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def seed_login(share="S-1", item="L-1", **overrides):
    doc = {
        "share_id": share, "item_id": item, "revision": 3, "state": 1, "type": "login", "create_time": 1, "modify_time": 2,
        "name": "Synthetic login", "username": "user@example.invalid", "email": "mail@example.invalid",
        "urls": ["https://one.example.invalid", "https://two.example.invalid"], "note": "login note\n  kept\n",
        "password": "old-password", "totp": "otpauth://totp/Synthetic:me?secret=JBSWY3DPEHPK3PXP&issuer=Synthetic&digits=8",
        "identity": None, "alias_mailboxes": None,
        "fields": [{"name": "password", "value": "custom-colliding-password", "type": "hidden"},
                   {"name": "password", "value": "second-colliding", "type": "text"},
                   {"name": "note", "value": "custom note field", "type": "text"},
                   {"name": "totp", "value": "otpauth://totp/Extra?secret=KRSXG5CTMVRXEZLU", "type": "totp"}],
        "passkeys": [{"key_id": "pk-1", "domain": "example.invalid", "username": "pk-user"}],
        "attachments": [{"id": "att-1", "name": "file.txt"}],
    }
    doc.update(overrides)
    return doc


def seed_note(share="S-1", item="N-1", **overrides):
    doc = {"share_id": share, "item_id": item, "revision": 1, "state": 1, "type": "note", "name": "Synthetic note",
           "note": " note body\n", "urls": None, "identity": None, "alias_mailboxes": None, "fields": None, "passkeys": None,
           "attachments": None}
    doc.update(overrides)
    return doc


def seed_alias(share="S-1", item="A-1", address="seed1.word123@alias.example.invalid", status="enabled", mailboxes=("me@example.invalid",),
               **overrides):
    """An alias item as `items get` shows it (the alias fields are the producer's: alias, alias_status, alias_mailboxes)."""
    doc = {"share_id": share, "item_id": item, "revision": 1, "state": 1, "type": "alias", "name": "Synthetic alias", "urls": None,
           "identity": None, "fields": None, "passkeys": None, "attachments": None, "alias": address, "alias_status": status,
           "alias_mailboxes": list(mailboxes)}
    doc.update(overrides)
    return doc


LIST_KEYS = ("share_id", "item_id", "revision", "state", "type", "create_time", "modify_time", "name", "username", "email", "urls", "alias",
             "alias_status")
REVERSE_SUFFIX = "@reverse.example.invalid"  # what Proton makes of a contact's reverse address: a made-up local part and this
ALIAS_SUFFIX = ".word123@alias.example.invalid"  # the part Proton adds after a prefix (a synthetic domain)


class FakeCommunityCli:
    """Records every call as (argv, stdin). Faults: ``faults[verb] = ProcessOutcome`` answers that verb once instead of acting."""

    def __init__(self, exe):
        self.exe = exe
        self.vaults = []
        self.items = {}
        self.calls = []
        self.session_directories = []  # the session directory of every process spec, in the order of the calls
        self.faults = {}
        self.created = 0
        self.trash_list_extra = {}  # the same for `trash list`
        self.list_extra = {}  # keys merged into the `items list` envelope (skipped, has_more, limited, total ...) to model producer states
        self.permanent_deletes = []  # (share, item) of any `items delete` or `trash empty` that reached the fake: the adapter must never send one
        # Models service/pass itemsFull as READ in the pinned release (fork commit 2c148a9e): a vault whose share keys or item pages cannot
        # be fetched is left out of the rows AND counted, so `items list --vault=SHARE` and `trash list --vault=SHARE` answer no rows
        # with exit 0 and `skipped` = the number of such vaults. No account was used; this reproduces the source, not an observation.
        self.unreadable_shares = set()
        # False models a CLI BEFORE the extended frame set: frames may carry only note and password
        self.frames_carry_identity = True
        self.totp_answer = {"code": "246810", "expires_in_seconds": 20}  # `items totp`: the Code object (internal/otp), set per test
        self.on_call = None  # callable(verb) run before each answer: a test changes the world between two steps of one tool call
        self.mailboxes = []  # `settings mailboxes list` rows: {"id", "email", "default", "verified", "aliases"}; add_mailbox fills it
        self.mailbox_extra = {}  # keys merged into the `settings mailboxes list` envelope (has_more, skipped, total ...)
        self.contacts = {}  # (share, item) -> the `aliases contacts list` rows of that alias
        self.contacts_paid = True  # False models a free plan: `aliases contacts create` is refused
        self.contacts_hidden = False  # True: a create answers as made but the contact never shows in the list (the control read finds nothing)
        self.contacts_extra = {}  # keys merged into the `aliases contacts list` envelope (has_more, skipped, total ...)
        self.alias_options_mailboxes = None  # the mailboxes `aliases create` picks from (the backend's own list); None: the same as `mailboxes`

    # -- fixtures -------------------------------------------------------------
    def add_vault(self, share, vault, name="Synthetic vault"):
        self.vaults.append({"share_id": share, "vault_id": vault, "name": name, "owner": True, "shared": False, "members": 1,
                            "hidden": False})

    def add_mailbox(self, email, default=False, verified=True, **extra):
        self.mailboxes.append(dict({"id": len(self.mailboxes) + 1, "email": email, "default": default, "verified": verified, "aliases": 0},
                                   **extra))

    def add_item(self, doc):
        self.items[(doc["share_id"], doc["item_id"])] = doc
        return doc

    @property
    def verbs(self):
        return [self.verb(argv) for argv, _ in self.calls]

    @staticmethod
    def verb(argv):
        if argv[2:4] == ("vaults", "list"):
            return "vaults"
        if argv[2:4] == ("settings", "mailboxes"):
            return "mailboxes"
        if argv[2:3] == ("aliases",) and len(argv) > 3:
            if argv[3] == "contacts" and len(argv) > 4:
                return "aliases-contacts-%s" % argv[4]
            return "aliases-%s" % argv[3]  # aliases-create, aliases-enable, aliases-disable
        if argv[2:3] == ("trash",) and len(argv) > 3:
            return "trash-%s" % argv[3]  # trash-list, trash-restore (trash-empty is recorded so a test can prove it was never asked for)
        return argv[3] if argv[2:3] == ("items",) else "?"

    def writes(self):
        return [call for call in self.calls if self.verb(call[0]) in (
            "create", "update", "trash", "trash-restore", "delete", "trash-empty", "aliases-create", "aliases-enable", "aliases-disable",
            "aliases-contacts-create")]

    # -- ProcessRunner ------------------------------------------------------------
    def run(self, spec):
        argv = spec.argv
        self.calls.append((argv, spec.stdin))
        self.session_directories.append(spec.session_directory)
        verb = self.verb(argv)
        if self.on_call is not None:
            self.on_call(verb)
        fault = self.faults.pop(verb, None)
        if fault is not None:
            return fault
        if argv[0] != self.exe or argv[1] != "pass":
            return self._fail(2, b"usage")
        if verb == "vaults":
            return self._ok({"vaults": list(self.vaults), "count": len(self.vaults)})
        if verb == "list":
            return self._list(argv)
        if verb == "get":
            return self._get(argv)
        if verb == "totp":
            return self._totp(argv)
        if verb == "create":
            return self._create(argv, spec.stdin)
        if verb == "update":
            return self._update(argv, spec.stdin)
        if verb == "mailboxes":
            return self._ok(dict({"mailboxes": list(self.mailboxes), "count": len(self.mailboxes)}, **self.mailbox_extra))
        if verb == "aliases-create":
            return self._alias_create(argv)
        if verb in ("aliases-enable", "aliases-disable"):
            return self._alias_toggle(argv, verb == "aliases-enable")
        if verb == "aliases-contacts-list":
            return self._contacts_list(argv)
        if verb == "aliases-contacts-create":
            return self._contacts_create(argv)
        if verb == "trash":
            return self._trash(argv)
        if verb == "trash-list":
            return self._trash_list(argv)
        if verb == "trash-restore":
            return self._trash_restore(argv)
        if verb == "trash-empty":  # permanent removal of the whole trash: recorded like `items delete`
            self.permanent_deletes.append(("*", "*"))
            return self._fail(2, b"usage")
        if verb == "delete":  # permanent removal: recorded so a test can prove it was never asked for
            self.permanent_deletes.append(self._pair(argv))
            return self._fail(2, b"usage")
        return self._fail(2, b"usage")

    @staticmethod
    def _ok(obj, stdin_written=True):
        # contained=True like the official fake: the real runner always reports False, which the Core only tolerates for a fully
        # validated success (test_community.RealRunnerContainment pins that consequence)
        return ProcessOutcome("exited", 0, _dump(obj), b"", True, stdin_written)

    @staticmethod
    def _fail(code, err=b"error"):
        return ProcessOutcome("exited", code, b"", err, True)

    def _option(self, argv, name):
        prefix = "--%s=" % name
        return next((a[len(prefix):] for a in argv if a.startswith(prefix)), None)

    def _unreadable(self, known):
        count = sum(1 for v in known if v["share_id"] in self.unreadable_shares)
        return {"skipped": count} if count else {}

    def _list(self, argv):
        wanted = self._option(argv, "vault")
        known = [v for v in self.vaults if wanted in (v["share_id"], v["name"])]
        rows = [{k: doc[k] for k in LIST_KEYS if k in doc} for (share, _), doc in sorted(self.items.items())
                if any(v["share_id"] == share for v in known) and doc["state"] == 1 and share not in self.unreadable_shares]
        envelope = {"items": rows, "count": len(rows), "total": len(rows)}
        envelope.update(self._unreadable(known))
        envelope.update(self.list_extra)
        return self._ok(envelope)

    def _trash_list(self, argv):
        """`trash list --vault=SHARE --output=json` as modelled from Ezopek/proton-cli#25 (not observed): the same envelope and row shape as
        `items list`, but the rows are the vault's items in state Trashed. A vault is named by share id or name."""
        wanted = self._option(argv, "vault")
        known = [v for v in self.vaults if wanted in (v["share_id"], v["name"])]
        if wanted is None or not known or "--all" in argv:
            return self._fail(1, b"refused")
        rows = [{k: doc[k] for k in LIST_KEYS if k in doc} for (share, _), doc in sorted(self.items.items())
                if any(v["share_id"] == share for v in known) and doc["state"] == 2 and share not in self.unreadable_shares]
        envelope = {"items": rows, "count": len(rows), "total": len(rows)}
        envelope.update(self._unreadable(known))
        envelope.update(self.trash_list_extra)
        return self._ok(envelope)

    def _trash_restore(self, argv):
        """`trash restore -- SHARE/ITEM`: moves one Trashed item back to Active (recoverable counterpart of `items trash`). Exactly the ref
        named is touched; `--all` and `--yes` are refused. The result object is the producer's (action restored, count, dry_run, kind, ids)."""
        pair = self._pair(argv)
        doc = self.items.get(pair)
        if doc is None or doc["state"] != 2 or "--yes" in argv or "--all" in argv:
            return self._fail(1, b"refused")
        doc["state"] = 1
        doc["revision"] += 1
        return self._ok({"action": "restored", "count": 1, "dry_run": False, "ids": ["%s/%s" % pair], "kind": "item"})

    def _pair(self, argv):
        pair = argv[argv.index("--") + 1] if "--" in argv else ""
        share, _, item = pair.partition("/")
        return share, item

    def _get(self, argv):
        doc = self.items.get(self._pair(argv))
        if doc is None:
            return self._fail(1, b"not found")
        return self._ok(self._shown(doc))

    def _totp(self, argv):
        """`items totp --output=json -- SHARE/ITEM` (itemsTOTPCmd): reads the item itself, takes the seed of the login or of a totp custom
        field, prints the Code object {code, expires_in_seconds}; an item without a seed is an error."""
        doc = self.items.get(self._pair(argv))
        seeds = [doc.get("totp")] + [f.get("value") for f in doc.get("fields") or () if f.get("type") == "totp"] if doc else []
        if not any(seeds):
            return self._fail(1, b"no two-factor secret")
        return self._ok(dict(self.totp_answer))

    @staticmethod
    def _shown(doc):
        shown = {k: v for k, v in doc.items() if not k.startswith("_")}
        for key in ("password", "note", "totp"):  # omitempty
            if shown.get(key) == "":
                del shown[key]
        return shown

    def _frames(self, argv, stdin):
        if "--secret-frames=-" not in argv:
            return {} if stdin == b"" else None
        return read_frames(stdin, FRAME_NAMES if self.frames_carry_identity else LEGACY_FRAME_NAMES)

    def _collision(self, argv, frames):
        """A value that two routes both carry is refused, as the producer's checkFrames does for the username and the email."""
        return any(name in frames and self._option(argv, name) not in (None, "") for name in ("username", "email"))

    def _create(self, argv, stdin):
        frames = self._frames(argv, stdin)
        kind, share = self._option(argv, "type"), self._option(argv, "vault")
        if frames is None or kind not in ("login", "note") or not any(v["share_id"] == share for v in self.vaults):
            return self._fail(1, b"refused")
        if kind == "note" and "password" in frames:
            return self._fail(1, b"A note item has no password, so --secret-frames cannot set one.")
        if kind == "note" and ("username" in frames or "email" in frames) or self._collision(argv, frames):
            return self._fail(1, b"refused")
        self.created += 1
        item = "C-%d" % self.created
        doc = {"share_id": share, "item_id": item, "revision": 1, "state": 1, "type": kind, "name": self._option(argv, "name"),
               "urls": [] if kind == "login" else None, "identity": None, "alias_mailboxes": None, "fields": [], "passkeys": [],
               "attachments": [], "note": frames.get("note", ""), "password": frames.get("password", "")}
        for flag in ("username", "email"):
            value = frames.get(flag, self._option(argv, flag))  # a frame, or the legacy flag when no frame carries it
            if value is not None:
                doc[flag] = value
        self.add_item(doc)
        return self._ok({"action": "created", "count": 1, "dry_run": False, "ids": ["%s/%s" % (share, item)], "kind": "item",
                         "name": doc["name"], "type": kind})

    def _alias_create(self, argv):
        """`aliases create --vault --prefix --mailbox --name`, as the source of the pinned release reads: the mailbox is the FIRST of the
        backend's own list that equals the text or contains it (no check for another that contains it too), the suffix is Proton's, the
        result object carries the address as ``alias``. Anything outside that shape (a suffix, a note, a second mailbox) is refused."""
        share, prefix, mailbox, name = (self._option(argv, key) for key in ("vault", "prefix", "mailbox", "name"))
        offered = self.mailboxes if self.alias_options_mailboxes is None else self.alias_options_mailboxes
        picked = next((box for box in offered if box["email"] == mailbox or mailbox in box["email"]), None) if mailbox else None
        known = {"--vault=%s" % share, "--prefix=%s" % prefix, "--mailbox=%s" % mailbox, "--name=%s" % name, "--output=json"}
        if (not prefix or not any(v["share_id"] == share for v in self.vaults) or picked is None or not known >= set(argv[4:])
                or len(argv) != 9):
            return self._fail(1, b"refused")
        self.created += 1
        item = "A-%d" % self.created
        address = prefix + ALIAS_SUFFIX
        self.add_item(seed_alias(share, item, address, "enabled", (picked["email"],), name=name))
        return self._ok({"action": "created", "alias": address, "count": 1, "dry_run": False, "ids": ["%s/%s" % (share, item)],
                         "kind": "alias", "name": name})

    def _contacts_list(self, argv):
        """`aliases contacts list --limit=0 --output=json -- SHARE/ITEM`: the rows are the producer's AliasContact JSON (id, email,
        reverse_alias, blocked, the counters, created); an item that is not an alias is refused, as `aliasOf` refuses it."""
        pair = self._pair(argv)
        doc = self.items.get(pair)
        if doc is None or doc["type"] != "alias" or "--limit=0" not in argv:
            return self._fail(1, b"not an alias")
        rows = list(self.contacts.get(pair, []))
        return self._ok(dict({"contacts": rows, "count": len(rows), "total": len(rows)}, **self.contacts_extra))

    def _contacts_create(self, argv):
        """`aliases contacts create --output=json -- SHARE/ITEM EMAIL`: the producer prints only the new contact's id (never the reverse
        address, which goes to stderr) and the address asked for as the name."""
        pair = self._pair(argv)
        doc = self.items.get(pair)
        email = argv[argv.index("--") + 2] if "--" in argv and len(argv) > argv.index("--") + 2 else None
        if doc is None or doc["type"] != "alias" or email is None or not self.contacts_paid:
            return self._fail(1, b"not an alias or not a paid plan")
        rows = self.contacts.setdefault(pair, [])
        number = sum(len(r) for r in self.contacts.values()) + 1
        if not self.contacts_hidden:
            rows.append({"id": number, "email": email, "reverse_alias": "rev%d%s" % (number, REVERSE_SUFFIX), "blocked": False,
                         "forwarded": 0, "replied": 0, "blocked_in": 0, "created": 1700000000})
        return self._ok({"action": "created", "count": 1, "dry_run": False, "ids": [str(number)], "kind": "contact", "name": email})

    def _mailbox_set(self, argv):
        """`items update --mailbox=ADDRESS --output=json -- SHARE/ITEM` on an alias: the mailbox is the FIRST of the backend's own list that
        equals the text or contains it, and it replaces the alias's mailboxes; anything but an alias is refused."""
        pair = self._pair(argv)
        doc = self.items.get(pair)
        wanted = self._option(argv, "mailbox")
        offered = self.mailboxes if self.alias_options_mailboxes is None else self.alias_options_mailboxes
        picked = next((box for box in offered if box["email"] == wanted or wanted in box["email"]), None)
        if doc is None or doc["type"] != "alias" or picked is None or len(argv) != 8:
            return self._fail(1, b"refused")
        doc["alias_mailboxes"] = [picked["email"]]
        doc["revision"] += 1
        return self._ok({"action": "updated", "count": 1, "dry_run": False, "ids": ["%s/%s" % pair], "kind": "item"})

    def _alias_toggle(self, argv, enable):
        """`aliases enable|disable REF`: an item that is not an alias is refused (as the producer does), the status is the only change."""
        pair = self._pair(argv)
        doc = self.items.get(pair)
        if doc is None or doc["type"] != "alias":
            return self._fail(1, b"not an alias")
        doc["alias_status"] = "enabled" if enable else "disabled"
        doc["revision"] += 1
        return self._ok({"action": "enabled" if enable else "disabled", "count": 1, "dry_run": False, "ids": ["%s/%s" % pair],
                         "kind": "alias", "name": doc["name"]})

    def _trash(self, argv):
        """`items trash -- SHARE/ITEM` (kit.Mutate with ui.Trashed): moves one item to the trash, which is recoverable. Exactly the
        refs named are touched; nothing else changes. The result object is the producer's (action trashed, count, dry_run, kind, ids)."""
        pair = self._pair(argv)
        doc = self.items.get(pair)
        if doc is None or "--yes" in argv or "--all" in argv:
            return self._fail(1, b"refused")
        doc["state"] = 2
        doc["revision"] += 1
        return self._ok({"action": "trashed", "count": 1, "dry_run": False, "ids": ["%s/%s" % pair], "kind": "item"})

    def _update(self, argv, stdin):
        if any(arg.startswith("--mailbox=") for arg in argv):
            return self._mailbox_set(argv)
        frames = self._frames(argv, stdin)
        pair = self._pair(argv)
        doc = self.items.get(pair)
        if frames is None or doc is None or not frames:
            return self._fail(1, b"refused")
        if any(name in frames and doc["type"] != "login" for name in ("password", "username", "email")):
            return self._fail(1, b"A %s item has no such field to change, so nothing was written." % doc["type"].encode())
        if self._collision(argv, frames):
            return self._fail(1, b"refused")
        for name, value in frames.items():
            doc[name] = value
        doc["revision"] += 1
        return self._ok({"action": "updated", "count": 1, "dry_run": False, "ids": ["%s/%s" % pair], "kind": "item",
                         "name": ""})
