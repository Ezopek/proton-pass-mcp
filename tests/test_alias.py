"""The first five alias tools `create_alias`, `list_aliases`, `list_mailboxes`, `disable_alias` and `enable_alias` (the contacts and the mailbox change are in test_alias_contacts.py): the real server, the real core
and the real adapter over the fake community CLI, plus the argv shapes and the strict parsers on their own.

Synthetic data only; HARNESS: no account, no network, no process. The fake CLI models the backend's own mailbox choice (the first mailbox
whose address equals or contains the text it is given), so a refusal that keeps the backend from choosing wrongly is shown against it.
"""

import dataclasses
import json
import os
import platform
import re
import sys
import unittest
from unittest import mock

from protonpass_tools import community_cli as cc
from protonpass_tools import core
from protonpass_tools import live
from protonpass_tools.contracts import PortRequest, PortResult
from protonpass_tools.pass_cli import ProcessOutcome
from tests.support import EXE
from tests.support.fake_community_cli import ALIAS_SUFFIX, REVERSE_SUFFIX, seed_alias, seed_login
from tests.test_server_tools import SESSION, ToolsCase, vault

MAILBOX = "me@example.invalid"
OTHER = "other@example.invalid"
TITLE = "Synthetic shop 7c1d"
PREFIX = "shop.zxcv-9"
CONTACT = "friend@example.invalid"
FLAGS = {"create": True, "update": True, "titles": True, "read": []}
ALL_TOOLS = ("create_alias", "list_aliases", "list_mailboxes", "disable_alias", "enable_alias")
SENTINELS = (MAILBOX, OTHER, TITLE, PREFIX, ALIAS_SUFFIX, CONTACT, REVERSE_SUFFIX, "@")  # none of them is ever written to the audit log
PAIR = "S-1/A-1"
OPERATION = {"create_alias": "alias.create", "list_aliases": "alias.list", "list_mailboxes": "alias.mailboxes", "disable_alias": "alias.disable",
             "enable_alias": "alias.enable", "create_alias_contact": "alias.contact_create",
             "list_alias_contacts": "alias.contact_list", "set_alias_mailbox": "alias.set_mailbox"}
UTC = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")


def reply(obj, code=0):
    return ProcessOutcome("exited", code, (json.dumps(obj, indent=2) + "\n").encode(), b"", True, True)


def failed():
    return ProcessOutcome("exited", 1, b"", b"error", True, True)


class AliasCase(ToolsCase):
    """`work` may create, update and list titles; it has one verified default mailbox. `home` has the titles flag only."""

    def setUp(self):
        super().setUp()
        self.cli.add_mailbox(MAILBOX, default=True)
        self.configure(work=dict(FLAGS))

    def steps(self):
        return [self.cli.verb(argv) for argv, _ in self.cli.calls if self.cli.verb(argv) != "vaults"]

    def call_of(self, verb):
        return next(argv for argv, _ in self.cli.calls if self.cli.verb(argv) == verb)

    def aliases(self, *rows):
        for item, address, status in rows:
            self.cli.add_item(seed_alias("S-1", item, address, status, name=item))

    def create(self, **arguments):
        return self.tool("create_alias", dict({"vault": "work", "title": TITLE}, **arguments))

    def tool(self, name, arguments):
        receipt, error = super().tool(name, arguments)
        if name in OPERATION:  # every receipt names its operation and says when it was made, whatever the outcome
            self.assertEqual(receipt["operation"], OPERATION[name])
            self.assertRegex(receipt["observed_at"], UTC)
        return receipt, error

    def serve_with(self, port):
        """The server over a core whose port is ``port`` (the real adapter is not involved)."""
        contract = dataclasses.replace(live.COMMUNITY_CONTRACT, platform_pin=(sys.platform, platform.machine()))
        self.server.core = core.Core(host_identity=live.COMMUNITY_HOST, config_locator=self.config_path, port=port, contracts=(contract,))

    def tearDown(self):
        try:
            self.assertEqual(set(self.cli.session_directories) - {SESSION["directory"]}, set())  # every process ran in the configured session
            if os.path.exists(self.audit_path):
                with open(self.audit_path, encoding="utf-8") as handle:
                    text = handle.read()
                for sentinel in SENTINELS:
                    self.assertNotIn(sentinel, text, "an address, a prefix, a mailbox or a title is in the audit log")
        finally:
            super().tearDown()


# ------------------------------------------------------------------------------------------------------------------------------
class ArgvShapes(unittest.TestCase):
    def test_the_three_new_shapes_are_accepted_by_the_check_the_builders_and_the_profile(self):
        for argv in (cc.build_mailboxes_argv(EXE), cc.build_alias_create_argv(EXE, "S-1", "a", MAILBOX, "T"),
                     cc.build_alias_toggle_argv(EXE, True, "S-1", "A-1"), cc.build_alias_toggle_argv(EXE, False, "S-1", "A-1")):
            with self.subTest(argv=argv):
                self.assertTrue(cc.argv_allowed(argv, EXE))
                self.assertTrue(cc.PROFILE.argv_allowed(argv, EXE))
        self.assertEqual(cc.build_mailboxes_argv(EXE), (EXE, "pass", "settings", "mailboxes", "list", "--limit=0", "--output=json"))
        self.assertEqual(cc.build_alias_create_argv(EXE, "S-1", PREFIX, MAILBOX, TITLE), (
            EXE, "pass", "aliases", "create", "--vault=S-1", "--prefix=" + PREFIX, "--mailbox=" + MAILBOX, "--name=" + TITLE,
            "--output=json"))
        self.assertEqual(cc.build_alias_toggle_argv(EXE, False, "S-1", "A-1"), (EXE, "pass", "aliases", "disable", "--output=json", "--", PAIR))
        self.assertEqual(cc.build_alias_toggle_argv(EXE, True, "S-1", "A-1")[3], "enable")

    def test_every_other_form_is_refused(self):
        create = list(cc.build_alias_create_argv(EXE, "S-1", PREFIX, MAILBOX, TITLE))
        bad = [
            (EXE, "pass", "settings", "mailboxes", "list", "--output=json"), (EXE, "pass", "settings", "mailboxes", "list", "--limit=5", "--output=json"),
            (EXE, "pass", "settings", "mailboxes", "list", "--limit", "0", "--output=json"), (EXE, "pass", "settings", "mailboxes", "list", "--limit=0"),
            (EXE, "pass", "settings", "mailboxes", "list", "--limit=0", "--output=json", "--all"),
            (EXE, "pass", "settings", "mailboxes", "delete", MAILBOX), (EXE, "pass", "settings", "mailboxes", "create", MAILBOX),
            (EXE, "pass", "settings", "mailboxes", "verify", MAILBOX), (EXE, "pass", "settings", "mailboxes"),
            (EXE, "pass", "settings", "domains", "list", "--output=json"), (EXE, "pass", "settings", "mailboxes", "list", "--limit=0", "--output=json", "x"),
            (EXE, "pass", "aliases", "list", "--output=json"), (EXE, "pass", "aliases", "contacts", "list", "--output=json", "--", PAIR),
            (EXE, "pass", "aliases", "delete", "--output=json", "--", PAIR), (EXE, "pass", "aliases"),
            (EXE, "pass", "aliases", "disable", "--output=json", "--", PAIR, "S-1/A-2"), (EXE, "pass", "aliases", "disable", "--output=json", "--", "A-1"),
            (EXE, "pass", "aliases", "disable", "--output=json", PAIR), (EXE, "pass", "aliases", "disable", "--", PAIR),
            (EXE, "pass", "aliases", "disable", "--output=json", "--", "--all"), (EXE, "pass", "aliases", "disable", "--yes", "--output=json", "--", PAIR),
            (EXE, "pass", "aliases", "enable", "--output=json", "--", "S-1/A/1"), (EXE, "pass", "aliases", "enable", "--output=json", "--", "S 1/A-1"),
            (EXE, "pass", "aliases", "toggle", "--output=json", "--", PAIR),
            ("/other",) + tuple(create[1:]), tuple(create) + ("--suffix=.x@y",), tuple(create) + ("--note=n",), tuple(create[:-1]),
            tuple(create[:-1]) + ("--mailbox=" + OTHER, "--output=json"), tuple(create[:4] + [create[5], create[4]] + create[6:]),
            tuple(create[:4] + ["--vault", "S-1"] + create[5:]), tuple(create[:5] + ["--prefix", PREFIX] + create[6:]),
            tuple(create[:6] + ["--mailbox", MAILBOX] + create[7:]), tuple(create[:7] + ["--name", TITLE] + create[8:]),
            tuple(create[:-1]) + ("--output", "json"), tuple(create[:4] + ["--vault=S 1"] + create[5:]), tuple(create[:4] + ["--vault="] + create[5:]),
            tuple(create[:4] + ["--vault=S-1/x"] + create[5:]), tuple(create[:5] + ["--prefix="] + create[6:]),
            tuple(create[:5] + ["--prefix=" + "a" * 41] + create[6:]), tuple(create[:5] + ["--prefix=A"] + create[6:]),
            tuple(create[:5] + ["--prefix=a b"] + create[6:]), tuple(create[:5] + ["--prefix=a@b"] + create[6:]),
            tuple(create[:5] + ["--prefix=a\n"] + create[6:]), tuple(create[:6] + ["--mailbox="] + create[7:]),
            tuple(create[:6] + ["--mailbox=-me@example.invalid"] + create[7:]), tuple(create[:6] + ["--mailbox=me @example.invalid"] + create[7:]),
            tuple(create[:6] + ["--mailbox=me@example.invalid\n"] + create[7:]), tuple(create[:6] + ["--mailbox=me@example.invalid\t"] + create[7:]),
            tuple(create[:6] + ["--mailbox=" + "a" * 321] + create[7:]), tuple(create[:7] + ["--name="] + create[8:]),
            tuple(create[:7] + ["--name=line\nbreak"] + create[8:]), tuple(create[:7] + ["--name=" + "t" * 4097] + create[8:]),
        ]
        for argv in bad:
            with self.subTest(argv=argv):
                self.assertFalse(cc.argv_allowed(tuple(argv), EXE))
                self.assertFalse(cc.PROFILE.argv_allowed(tuple(argv), EXE))
        self.assertFalse(cc.argv_allowed(list(create), EXE))  # a tuple only

    def test_the_prefix_is_accepted_at_its_bounds_and_the_title_may_be_long_and_spaced(self):
        for prefix in ("a", "0", "a" * 40, "a.b_c-d", "-", ".", "_x"):
            with self.subTest(prefix=prefix):
                self.assertTrue(cc.argv_allowed(cc.build_alias_create_argv(EXE, "S-1", prefix, MAILBOX, "T"), EXE))
        self.assertTrue(cc.argv_allowed(cc.build_alias_create_argv(EXE, "S-1", "a", MAILBOX, "A title  with spaces " + "t" * 4000), EXE))
        self.assertTrue(cc.argv_allowed(cc.build_alias_create_argv(EXE, "S-1", "a", "a" * 320, "T"), EXE))

    def test_a_builder_refuses_what_the_check_refuses(self):
        for args in (("S 1", "a", MAILBOX, "T"), ("S-1", "A", MAILBOX, "T"), ("S-1", "", MAILBOX, "T"), ("S-1", "a", "-x", "T"),
                     ("S-1", "a", "a b", "T"), ("S-1", "a", MAILBOX, ""), ("S-1", "a", MAILBOX, "x\ny")):
            with self.subTest(args=args), self.assertRaises(ValueError):
                cc.build_alias_create_argv(EXE, *args)
        for share, item in (("S-1", ""), ("", "A-1"), ("S-1", "A/1"), ("S-1", "A 1"), ("S-1", "A\n1")):
            with self.subTest(item=item), self.assertRaises(ValueError):
                cc.build_alias_toggle_argv(EXE, True, share, item)

    def test_no_stdin_is_allowed_for_any_of_them(self):
        from protonpass_tools.pass_cli import ProcessSpec

        for argv in (cc.build_mailboxes_argv(EXE), cc.build_alias_create_argv(EXE, "S-1", "a", MAILBOX, "T"),
                     cc.build_alias_toggle_argv(EXE, True, "S-1", "A-1")):
            self.assertTrue(cc.PROFILE.stdin_fits(ProcessSpec(argv, "/syn/d1", 1 << 20, 1 << 16, 10.0, stdin=b""), EXE))
            self.assertFalse(cc.PROFILE.stdin_fits(ProcessSpec(argv, "/syn/d1", 1 << 20, 1 << 16, 10.0, stdin=b"x"), EXE))


# ------------------------------------------------------------------------------------------------------------------------------
class Parsers(unittest.TestCase):
    MAILBOXES = {"mailboxes": [{"id": 1, "email": MAILBOX, "default": True, "verified": True, "aliases": 3},
                               {"id": 2, "email": OTHER, "pending": "new@example.invalid", "default": False, "verified": False, "aliases": 0}],
                 "count": 2}

    @staticmethod
    def text(obj):
        return (json.dumps(obj, indent=2) + "\n").encode()

    def test_the_mailbox_list_keeps_the_address_the_default_and_the_verified_flag_only(self):
        self.assertEqual(cc.parse_mailboxes(self.text(self.MAILBOXES)), (
            {"email": MAILBOX, "default": True, "verified": True}, {"email": OTHER, "default": False, "verified": False}))
        self.assertEqual(cc.parse_mailboxes(self.text({"mailboxes": [], "count": 0})), ())
        self.assertEqual(len(cc.parse_mailboxes(self.text(dict(self.MAILBOXES, total=2)))), 2)

    def test_a_mailbox_row_needs_only_its_four_fields(self):
        bare = {"id": 1, "email": MAILBOX, "default": False, "verified": True}
        self.assertEqual(cc.parse_mailboxes(self.text({"mailboxes": [bare], "count": 1})), ({"email": MAILBOX, "default": False, "verified": True},))
        for extra in ({"pending": ""}, {"aliases": 0}, {"pending": "", "aliases": 0}):
            self.assertEqual(len(cc.parse_mailboxes(self.text({"mailboxes": [dict(bare, **extra)], "count": 1}))), 1)

    def test_a_partial_or_odd_mailbox_list_is_malformed(self):
        row = self.MAILBOXES["mailboxes"][0]
        bad = [dict(self.MAILBOXES, has_more=True), dict(self.MAILBOXES, limited=True), dict(self.MAILBOXES, skipped=1),
               dict(self.MAILBOXES, total=3), dict(self.MAILBOXES, count=1), dict(self.MAILBOXES, extra=1), {"count": 0},
               {"mailboxes": {}, "count": 0}, {"mailboxes": [dict(row, id="1")], "count": 1}, {"mailboxes": [dict(row, id=True)], "count": 1},
               {"mailboxes": [dict(row, email="")], "count": 1}, {"mailboxes": [dict(row, email=7)], "count": 1},
               {"mailboxes": [dict(row, default="yes")], "count": 1}, {"mailboxes": [dict(row, verified=1)], "count": 1},
               {"mailboxes": [dict(row, pending=5)], "count": 1}, {"mailboxes": [dict(row, aliases="2")], "count": 1},
               {"mailboxes": [dict(row, other=1)], "count": 1}, {"mailboxes": [{k: v for k, v in row.items() if k != "verified"}], "count": 1},
               {"mailboxes": [{k: v for k, v in row.items() if k != "default"}], "count": 1},
               {"mailboxes": [{k: v for k, v in row.items() if k != "email"}], "count": 1}, {"mailboxes": ["x"], "count": 1}]
        for doc in bad:
            with self.subTest(doc=doc), self.assertRaises(cc.MalformedOutput):
                cc.parse_mailboxes(self.text(doc))
        for raw in (b"", b"[]\n", b"{}", b'{"mailboxes": [], "count": 0}'):  # not one object ending in one line feed
            with self.subTest(raw=raw), self.assertRaises(cc.MalformedOutput):
                cc.parse_mailboxes(raw)

    CREATED = {"action": "created", "alias": "pre" + ALIAS_SUFFIX, "count": 1, "dry_run": False, "ids": ["S-1/A-9"], "kind": "alias", "name": "n"}

    def test_a_create_result_gives_the_item_and_the_address_only_when_it_fits_the_prefix(self):
        self.assertEqual(cc.parse_alias_created(self.text(self.CREATED), "S-1", "pre"), ("id", "A-9", "pre" + ALIAS_SUFFIX))
        self.assertEqual(cc.parse_alias_created(self.text(self.CREATED), "S-1", "pre" + ALIAS_SUFFIX[:-1]), ("id", "A-9", "pre" + ALIAS_SUFFIX))
        contradictions = [dict(self.CREATED, alias="other" + ALIAS_SUFFIX), dict(self.CREATED, alias="pre"), dict(self.CREATED, action="updated"),
                          dict(self.CREATED, count=2), dict(self.CREATED, dry_run=True), dict(self.CREATED, ids=["S-1/A-9", "S-1/A-8"]),
                          dict(self.CREATED, ids=["S-2/A-9"]), dict(self.CREATED, ids=["A-9"]), dict(self.CREATED, ids=["S-1/a b"])]
        for doc in contradictions:
            with self.subTest(doc=doc):
                self.assertEqual(cc.parse_alias_created(self.text(doc), "S-1", "pre"), ("contradiction", None, None))
        nothing = [{k: v for k, v in self.CREATED.items() if k != "alias"}, dict(self.CREATED, alias=5), dict(self.CREATED, alias=None),
                   dict(self.CREATED, alias=""), dict(self.CREATED, extra=1), {"ok": True}]
        for doc in nothing:
            with self.subTest(doc=doc):
                self.assertEqual(cc.parse_alias_created(self.text(doc), "S-1", "pre"), ("none", None, None))
        self.assertEqual(cc.parse_alias_created(b"not json", "S-1", "pre"), ("none", None, None))

    def test_a_write_result_may_be_the_bare_object_or_carry_every_key_it_can(self):
        bare = {"action": "trashed", "count": 1, "dry_run": False, "ids": ["S-1/A-1"]}
        self.assertEqual(cc.parse_mutation(self.text(bare), "trashed", "S-1", "A-1"), ("id", "A-1"))
        full = dict(bare, kind="item", name="n", type="login", skipped=0)
        self.assertEqual(cc.parse_mutation(self.text(full), "trashed", "S-1", "A-1"), ("id", "A-1"))
        self.assertEqual(cc.parse_mutation(self.text(dict(full, alias="x")), "trashed", "S-1", "A-1"), ("none", None))

    def test_the_alias_key_is_no_part_of_any_other_create(self):
        self.assertEqual(cc.parse_mutation(self.text(self.CREATED), "created", "S-1"), ("none", None))  # items create has no alias key

    def test_an_item_is_read_for_its_alias_facts_and_nothing_else(self):
        from protonpass_tools.live import COMMUNITY_CONTRACT

        doc = seed_alias("S-1", "A-1", "x" + ALIAS_SUFFIX, "disabled", (MAILBOX,))
        doc["note"] = "SYNTHETIC-NOTE"
        request = mock.Mock(share_id="S-1", item_id="A-1")
        item = cc.parse_alias_item(self.text(doc), request, COMMUNITY_CONTRACT)
        self.assertEqual(item, {"type": "alias", "state": "active", "alias": "x" + ALIAS_SUFFIX, "alias_status": "disabled",
                                "alias_mailboxes": (MAILBOX,)})
        self.assertEqual(cc.parse_alias_item(self.text(dict(doc, state=2)), request, COMMUNITY_CONTRACT)["state"], "trashed")
        login = cc.parse_alias_item(self.text(seed_login("S-1", "A-1")), request, COMMUNITY_CONTRACT)
        self.assertEqual((login["type"], login["alias"], login["alias_status"], login["alias_mailboxes"]), ("login", None, None, None))
        with self.assertRaises(cc.ForeignItem):
            cc.parse_alias_item(self.text(dict(doc, item_id="A-2")), request, COMMUNITY_CONTRACT)
        for bad in (dict(doc, state=3), dict(doc, alias=5), dict(doc, alias_status=1), dict(doc, alias_mailboxes=[1]),
                    dict(doc, alias_mailboxes="x"), dict(doc, alias_mailboxes=[MAILBOX, None])):
            with self.subTest(bad=bad), self.assertRaises(cc.MalformedOutput):
                cc.parse_alias_item(self.text(bad), request, COMMUNITY_CONTRACT)

    def test_a_listing_row_is_read_strictly(self):
        from protonpass_tools.live import COMMUNITY_CONTRACT

        request = mock.Mock(vault_id="V-1")
        row = {"share_id": "S-1", "item_id": "L-1", "revision": 1, "state": 1, "type": "login"}
        every = dict(row, create_time=1, modify_time=2, last_use_time=3, name="n", username="u", email="e", urls=[], folder_id="f", folder="f",
                     shares=1, access="a", alias="x", alias_status="enabled", risk="r", reuse_group="g", excluded=False)
        self.assertEqual(len(cc.parse_item_list(self.text({"items": [every], "count": 1}), request, COMMUNITY_CONTRACT)[0]), 1)
        for bad in (dict(row, share_id=""), dict(row, item_id=""), dict(row, revision="1"), dict(row, name=5), dict(row, name="\ud800"), dict(row, extra=1),
                    dict(row, state=3), dict(row, type="other")):
            with self.subTest(bad=bad), self.assertRaises(cc.MalformedOutput):
                cc.parse_item_list(self.text({"items": [bad], "count": 1}), request, COMMUNITY_CONTRACT)

    def test_a_listing_row_keeps_the_alias_and_its_status_for_an_alias_only_and_never_judges_them(self):
        from protonpass_tools.live import COMMUNITY_CONTRACT

        request = mock.Mock(vault_id="V-1")
        rows = [{"share_id": "S-1", "item_id": "A-1", "revision": 1, "state": 1, "type": "alias", "name": "n", "alias": "x" + ALIAS_SUFFIX,
                 "alias_status": "enabled"},
                {"share_id": "S-1", "item_id": "A-2", "revision": 1, "state": 1, "type": "alias", "alias": 5, "alias_status": "paused"},
                {"share_id": "S-1", "item_id": "A-3", "revision": 1, "state": 1, "type": "alias"},
                {"share_id": "S-1", "item_id": "L-1", "revision": 1, "state": 1, "type": "login", "alias": "x", "alias_status": "enabled"}]
        records, complete = cc.parse_item_list(self.text({"items": rows, "count": 4}), request, COMMUNITY_CONTRACT)
        self.assertTrue(complete)
        self.assertEqual([(r.id, r.alias, r.alias_status) for r in records], [
            ("A-1", "x" + ALIAS_SUFFIX, "enabled"), ("A-2", None, "paused"), ("A-3", None, None), ("L-1", None, None)])
        self.assertNotIn("x" + ALIAS_SUFFIX, repr(records))


# ------------------------------------------------------------------------------------------------------------------------------
class Decisions(unittest.TestCase):
    """The pure decisions of the core, on their own."""

    BOXES = ({"email": MAILBOX, "default": True, "verified": True}, {"email": OTHER, "default": False, "verified": True},
             {"email": "off@example.invalid", "default": False, "verified": False})

    def refusal(self, call, *args):
        with self.assertRaises(core._Refuse) as caught:
            call(*args)
        return caught.exception.triple

    def test_the_default_mailbox_is_used_when_none_is_named(self):
        self.assertEqual(core.Core._choose_mailbox(self.BOXES, None), MAILBOX)

    def test_a_named_mailbox_must_be_listed_exactly_and_verified(self):
        self.assertEqual(core.Core._choose_mailbox(self.BOXES, OTHER), OTHER)
        for wanted in (OTHER.upper(), "other", "@example.invalid", OTHER + " ", " " + OTHER, "off@example.invalid", "nobody@example.invalid"):
            with self.subTest(wanted=wanted):
                self.assertEqual(self.refusal(core.Core._choose_mailbox, self.BOXES, wanted), core.INVALID_REQUEST)

    def test_no_default_two_defaults_or_an_unverified_default_are_refused(self):
        first, second, third = self.BOXES
        for boxes in ((dict(first, default=False), second), (first, dict(second, default=True)), (dict(first, verified=False), second), ()):
            with self.subTest(boxes=boxes):
                self.assertEqual(self.refusal(core.Core._choose_mailbox, boxes, None), core.INVALID_REQUEST)
        self.assertEqual(self.refusal(core.Core._choose_mailbox, (dict(first, default=False), dict(second, default=True, verified=False)), None),
                         core.INVALID_REQUEST)

    def test_an_address_that_another_mailbox_contains_is_not_unique_whoever_is_verified(self):
        for others in ({"email": "x" + MAILBOX, "default": False, "verified": True}, {"email": MAILBOX + ".invalid2", "default": False, "verified": False},
                       {"email": MAILBOX, "default": False, "verified": True}):
            boxes = (self.BOXES[0], others)
            for wanted in (None, MAILBOX):
                with self.subTest(others=others, wanted=wanted):
                    self.assertEqual(self.refusal(core.Core._choose_mailbox, boxes, wanted), core.MAILBOX_NOT_UNIQUE)
        self.assertEqual(core.MAILBOX_NOT_UNIQUE, ("denied", "mailbox_not_unique", "contact_operator"))
        # the case matters: a mailbox that differs in case from the chosen one does not contain it
        self.assertEqual(core.Core._choose_mailbox((self.BOXES[0], dict(self.BOXES[1], email=MAILBOX.upper())), None), MAILBOX)

    def test_a_created_alias_must_be_the_one_asked_for_in_all_four_things(self):
        item = {"type": "alias", "state": "active", "alias": "a@x", "alias_status": "enabled", "alias_mailboxes": (MAILBOX,)}
        self.assertTrue(core.Core._created_as_asked(item, "a@x", MAILBOX))
        for change in ({"type": "login"}, {"alias": "b@x"}, {"alias": None}, {"alias_status": "disabled"}, {"alias_status": None},
                       {"alias_mailboxes": (MAILBOX, OTHER)}, {"alias_mailboxes": (OTHER,)}, {"alias_mailboxes": ()}, {"alias_mailboxes": None},
                       {"alias_mailboxes": [MAILBOX]}):
            with self.subTest(change=change):
                self.assertFalse(core.Core._created_as_asked(dict(item, **change), "a@x", MAILBOX))
        self.assertFalse(core.Core._created_as_asked(None, "a@x", MAILBOX))
        self.assertFalse(core.Core._created_as_asked([], "a@x", MAILBOX))

    def test_a_toggle_needs_an_active_alias_with_a_status(self):
        good = {"type": "alias", "state": "active", "alias_status": "enabled"}
        core.Core._require_alias(good)
        core.Core._require_alias(dict(good, alias_status="disabled"))
        for change in ({"type": "login"}, {"type": None}, {"state": "trashed"}, {"state": None}):
            with self.subTest(change=change):
                self.assertEqual(self.refusal(core.Core._require_alias, dict(good, **change)), core.FIELD_MISSING)
        for change in ({"alias_status": "paused"}, {"alias_status": None}, {"alias_status": ""}):
            with self.subTest(change=change):
                self.assertEqual(self.refusal(core.Core._require_alias, dict(good, **change)), core.SCHEMA_MISMATCH)
        self.assertEqual(self.refusal(core.Core._require_alias, None), core.SCHEMA_MISMATCH)
        self.assertEqual(self.refusal(core.Core._require_alias, [good]), core.SCHEMA_MISMATCH)

    def test_the_prefix_is_ten_characters_of_the_alphabet_each_drawn_from_the_secrets_module(self):
        self.assertEqual((core.PREFIX_LENGTH, core.PREFIX_ALPHABET), (10, "abcdefghijklmnopqrstuvwxyz0123456789"))
        with mock.patch("protonpass_tools.core.secrets.choice", side_effect=lambda alphabet: alphabet[len(alphabet) - 1]) as drawn:
            self.assertEqual(core.new_prefix(), "9" * 10)
        self.assertEqual([c.args for c in drawn.call_args_list], [(core.PREFIX_ALPHABET,)] * 10)
        for _ in range(200):
            self.assertRegex(core.new_prefix(), r"^[a-z0-9]{10}$")
        self.assertGreater(len({core.new_prefix() for _ in range(20)}), 1)


# ------------------------------------------------------------------------------------------------------------------------------
class Listing(AliasCase):
    def test_the_five_tools_have_the_arguments_of_their_core_parsers(self):
        tools = {t["name"]: t for t in self.server._tools_list()["tools"]}
        expected = {"create_alias": ({"vault", "title", "mailbox", "prefix", "reason"}, ["vault", "title"]),
                    "list_aliases": ({"vault", "reason"}, ["vault"]), "list_mailboxes": ({"vault", "reason"}, ["vault"]),
                    "disable_alias": ({"vault", "item_id", "reason"}, ["vault", "item_id"]),
                    "enable_alias": ({"vault", "item_id", "reason"}, ["vault", "item_id"])}
        for name, (properties, required) in expected.items():
            with self.subTest(tool=name):
                schema = tools[name]["inputSchema"]
                self.assertEqual((set(schema["properties"]), schema["required"], schema["additionalProperties"]), (properties, required, False))
        self.assertEqual(tools["create_alias"]["inputSchema"]["properties"]["prefix"]["pattern"], "^[a-z0-9._-]{1,40}$")
        for name in ("list_aliases", "list_mailboxes"):
            self.assertTrue(tools[name]["annotations"]["readOnlyHint"])
        for name in ("create_alias", "disable_alias", "enable_alias"):
            self.assertFalse(tools[name]["annotations"]["readOnlyHint"])

    def test_disable_alias_and_trash_item_say_that_the_trash_does_not_stop_the_mail(self):
        tools = {t["name"]: t["description"] for t in self.server._tools_list()["tools"]}
        for name in ("disable_alias", "trash_item"):
            self.assertIn("in the trash keeps forwarding mail", tools[name])
            self.assertIn("Only disabling it stops the mail", tools[name])
        self.assertIn("disable_alias", tools["trash_item"])
        self.assertIn("The trash is recoverable", tools["trash_item"])  # what trash_item does is as it was

    def test_the_create_description_says_what_a_model_needs_to_know(self):
        text = {t["name"]: t["description"] for t in self.server._tools_list()["tools"]}["create_alias"]
        for words in ("random", "10 characters", "1 to 40", "mailbox_not_unique", "list_aliases before you try again", "create permission"):
            self.assertIn(words, text)

    def test_there_is_no_new_key_in_the_configuration(self):
        self.assertEqual(core._VAULT_ENTRY_KEYS, {"vault_id", "share_id", "search", "titles", "read", "create", "update", "trash", "fill", "fill_otp", "fill_formless", "fill_www"})
        self.configure(work=dict(FLAGS, aliases=True))  # an `aliases` key is unknown: the whole file is refused
        self.assertEqual(self.tool("status", {})[0]["code"], "capability_disabled")


class CreateAlias(AliasCase):
    def test_a_create_without_options_uses_a_random_prefix_and_the_default_mailbox(self):
        receipt, error = self.create()
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], error), ("ok", "none", "made", False))
        self.assertEqual(set(receipt), {"schema", "operation", "outcome", "code", "next_action", "observed_at", "change", "item_id", "vault",
                                        "address", "mailbox", "enabled"})
        self.assertEqual((receipt["operation"], receipt["vault"], receipt["item_id"], receipt["mailbox"], receipt["enabled"]),
                         ("alias.create", "work", "A-1", MAILBOX, True))
        prefix = self.call_of("aliases-create")[5][len("--prefix="):]
        self.assertRegex(prefix, r"^[a-z0-9]{10}$")
        self.assertEqual(receipt["address"], prefix + ALIAS_SUFFIX)
        self.assertEqual(self.cli.items[("S-1", "A-1")]["alias_mailboxes"], [MAILBOX])
        self.assertEqual(self.steps(), ["mailboxes", "aliases-create", "get"])
        self.assertEqual([stdin for argv, stdin in self.cli.calls], [b""] * len(self.cli.calls))

    def test_the_argv_of_the_create_has_exactly_the_five_options_with_the_default_mailbox_named(self):
        self.create()
        argv = self.call_of("aliases-create")
        self.assertEqual(argv[:4], (EXE, "pass", "aliases", "create"))
        self.assertEqual([a.split("=")[0] for a in argv[4:]], ["--vault", "--prefix", "--mailbox", "--name", "--output"])
        self.assertEqual((argv[4], argv[6], argv[7], argv[8]), ("--vault=S-1", "--mailbox=" + MAILBOX, "--name=" + TITLE, "--output=json"))
        self.assertEqual(self.call_of("mailboxes"), cc.build_mailboxes_argv(EXE))
        self.assertEqual(self.call_of("get"), cc.build_get_argv(EXE, "S-1", "A-1"))

    def test_a_named_mailbox_is_used_when_it_is_verified_and_listed_exactly(self):
        self.cli.add_mailbox(OTHER)
        receipt, _ = self.create(mailbox=OTHER)
        self.assertEqual((receipt["outcome"], receipt["mailbox"]), ("ok", OTHER))
        self.assertIn("--mailbox=" + OTHER, self.call_of("aliases-create"))
        self.assertEqual(self.cli.items[("S-1", "A-1")]["alias_mailboxes"], [OTHER])

    def test_the_prefix_comes_from_the_secrets_module_and_is_the_one_in_argv_and_in_the_address(self):
        with mock.patch("protonpass_tools.core.secrets.choice", side_effect=lambda alphabet: alphabet[3]) as drawn:
            receipt, _ = self.create()
        self.assertEqual(drawn.call_count, 10)
        self.assertEqual(receipt["address"], "dddddddddd" + ALIAS_SUFFIX)
        self.assertIn("--prefix=dddddddddd", self.call_of("aliases-create"))

    def test_a_prefix_the_model_names_is_used_at_the_bounds_of_its_pattern(self):
        for prefix in ("a", "0", "a" * 40, PREFIX, "-", ".", "_", "a.b_c-d"):
            with self.subTest(prefix=prefix):
                self.cli.calls.clear()
                receipt, _ = self.create(prefix=prefix)
                self.assertEqual((receipt["outcome"], receipt["address"]), ("ok", prefix + ALIAS_SUFFIX))
                self.assertIn("--prefix=" + prefix, self.call_of("aliases-create"))

    def test_a_prefix_outside_the_pattern_is_refused_before_the_backend_is_asked(self):
        for prefix in ("", "a" * 41, "A", "aB", "a b", "a@b", "a\n", "a\nb", " a", "a ", "é", "a/b", "a=b", "а", "--prefix=x", 5, None, ["a"], True):
            with self.subTest(prefix=prefix):
                receipt, error = self.create(prefix=prefix)
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"], receipt["change"], error),
                                 ("denied", "invalid_request", "correct_request", "none", True))
        self.assertEqual((self.cli.calls, self.cli.writes()), ([], []))

    def test_other_arguments_are_refused_before_the_backend_is_asked(self):
        for arguments in ({"suffix": ".x@y"}, {"domain": "d"}, {"note": "n"}, {"mailboxes": [MAILBOX]}, {"mailbox": ""}, {"mailbox": 5},
                          {"mailbox": MAILBOX + "\n"}, {"title": ""}, {"title": 5}, {"title": "a\nb"}, {"title": "a\x00b"}, {"item_id": "x"},
                          {"fields": {}}):
            with self.subTest(arguments=arguments):
                receipt, error = self.create(**arguments)
                self.assertEqual((receipt["code"], error), ("invalid_request", True))
        self.assertEqual(self.tool("create_alias", {"vault": "work"})[0]["code"], "invalid_request")
        self.assertEqual(self.tool("create_alias", {"title": TITLE})[0]["code"], "invalid_request")
        for reason in ("", "a\nb", 5, "r" * 300):  # a reason is checked, then discarded
            self.assertEqual(self.create(reason=reason)[0]["code"], "invalid_reason" if isinstance(reason, str) else "invalid_request")
        self.assertEqual(self.tool("create_alias", {"vault": "nowhere", "title": TITLE})[0]["code"], "scope_denied")
        self.assertEqual((self.cli.calls, self.cli.writes()), ([], []))

    def test_a_reason_is_accepted_and_never_sent(self):
        receipt, _ = self.create(reason="the user asked")
        self.assertEqual(receipt["outcome"], "ok")
        self.assertNotIn("the user asked", " ".join(" ".join(argv) for argv, _ in self.cli.calls))

    def test_a_mailbox_that_is_not_listed_exactly_or_not_verified_is_refused_before_anything_is_written(self):
        self.cli.add_mailbox(OTHER, verified=False)
        for wanted in ("nobody@example.invalid", MAILBOX.upper(), "me", "@example.invalid", MAILBOX + " ", OTHER):
            with self.subTest(wanted=wanted):
                self.cli.calls.clear()
                receipt, error = self.create(mailbox=wanted)
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"], receipt["change"], error),
                                 ("denied", "invalid_request", "correct_request", "none", True))
                self.assertEqual(self.steps(), ["mailboxes"])
        self.assertEqual(self.cli.writes(), [])

    def test_no_default_mailbox_or_an_unverified_one_is_refused_and_the_model_may_name_one(self):
        self.cli.mailboxes[0]["verified"] = False
        receipt, _ = self.create()
        self.assertEqual((receipt["code"], receipt["change"], self.steps()), ("invalid_request", "none", ["mailboxes"]))
        self.cli.mailboxes[0].update(default=False, verified=True)
        receipt, _ = self.create()
        self.assertEqual(receipt["code"], "invalid_request")
        receipt, _ = self.create(mailbox=MAILBOX)  # naming it is the way out
        self.assertEqual(receipt["outcome"], "ok")
        self.assertEqual(self.cli.writes().__len__(), 1)

    def test_a_mailbox_whose_address_another_contains_is_refused_because_the_backend_would_pick_the_other(self):
        self.cli.add_mailbox("x" + MAILBOX)  # `settings mailboxes list` has the account's mailboxes; the backend picks from its own list in this order
        self.cli.alias_options_mailboxes = [self.cli.mailboxes[1], self.cli.mailboxes[0]]
        for arguments in ({}, {"mailbox": MAILBOX}):
            with self.subTest(arguments=arguments):
                self.cli.calls.clear()
                receipt, error = self.create(**arguments)
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"], receipt["change"], error),
                                 ("denied", "mailbox_not_unique", "contact_operator", "none", True))
                self.assertEqual(self.steps(), ["mailboxes"])
        self.assertEqual((self.cli.writes(), [d for d in self.cli.items.values() if d["type"] == "alias"]), ([], []))
        receipt, _ = self.create(mailbox="x" + MAILBOX)  # the longer one is contained in no other
        self.assertEqual((receipt["outcome"], receipt["mailbox"], self.cli.items[("S-1", "A-1")]["alias_mailboxes"]), ("ok", "x" + MAILBOX, ["x" + MAILBOX]))

    def test_an_incomplete_or_odd_mailbox_list_proves_nothing_and_stops_the_create(self):
        for extra in ({"has_more": True}, {"skipped": 1}, {"total": 5}, {"limited": True}, {"other": 1}):
            with self.subTest(extra=extra):
                self.cli.mailbox_extra = extra
                self.cli.calls.clear()
                receipt, error = self.create()
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], error), ("unavailable", "schema_mismatch", "none", True))
                self.assertEqual(self.steps(), ["mailboxes"])
        for fault in (failed(), ProcessOutcome("timeout", None, b"", b"", True), ProcessOutcome("exited", 0, b"[]\n", b"", True)):
            self.cli.mailbox_extra = {}
            self.cli.faults["mailboxes"] = fault
            receipt, _ = self.create()
            self.assertEqual((receipt["outcome"], receipt["change"]), ("unavailable", "none"))
        self.assertEqual(self.cli.writes(), [])

    def mutate_the_new_alias(self, **change):
        def hook(verb):
            if verb == "get":
                self.cli.items[("S-1", "A-1")].update(change)
        self.cli.on_call = hook

    def test_a_control_read_that_does_not_show_what_was_asked_is_an_uncertain_write_with_the_id_and_no_second_create(self):
        for change in ({"alias_mailboxes": [OTHER]}, {"alias_mailboxes": [MAILBOX, OTHER]}, {"alias_mailboxes": []}, {"alias_mailboxes": None},
                       {"alias_status": "disabled"}, {"alias": "other" + ALIAS_SUFFIX}, {"type": "login", "alias": None}):
            with self.subTest(change=change):
                self.cli.items.clear()
                self.cli.created = 0
                self.cli.calls.clear()
                self.mutate_the_new_alias(**change)
                receipt, error = self.create()
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"], receipt["change"], error),
                                 ("uncertain_write", "commit_unknown", "contact_operator", "unknown", True))
                self.assertEqual((receipt["item_id"], receipt["vault"]), ("A-1", "work"))
                self.assertNotIn("address", receipt)
                self.assertEqual(len(self.cli.writes()), 1)  # nothing is retried
                self.assertEqual(self.steps(), ["mailboxes", "aliases-create", "get"])

    def test_a_control_read_that_fails_or_is_odd_is_an_uncertain_write_with_the_id(self):
        for fault in (failed(), ProcessOutcome("timeout", None, b"", b"", True), ProcessOutcome("exited", 0, b"{}\n", b"", True),
                      reply(seed_alias("S-1", "A-7", "x" + ALIAS_SUFFIX))):  # another item than the one asked for
            with self.subTest(fault=fault):
                self.cli.items.clear()
                self.cli.created = 0
                self.cli.calls.clear()
                self.cli.faults["get"] = fault
                receipt, _ = self.create()
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], receipt["item_id"]), ("uncertain_write", "commit_unknown", "unknown", "A-1"))
                self.assertEqual(len(self.cli.writes()), 1)

    def test_a_configuration_that_changes_after_the_write_leaves_the_write_unproved_and_names_the_item(self):
        def hook(verb):
            if verb == "aliases-create":
                self.configure(work=dict(FLAGS, create=False))
        self.cli.on_call = hook
        receipt, _ = self.create()
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], receipt["item_id"]), ("uncertain_write", "commit_unknown", "unknown", "A-1"))
        self.assertEqual(self.steps(), ["mailboxes", "aliases-create"])

    def test_a_configuration_that_changes_before_the_write_stops_it(self):
        def hook(verb):
            if verb == "mailboxes":
                self.configure(work=dict(FLAGS, create=False))
        self.cli.on_call = hook
        receipt, _ = self.create()
        self.assertEqual((receipt["code"], receipt["change"], self.cli.writes()), ("scope_denied", "none", []))

    def test_a_failed_create_is_an_uncertain_write_and_is_never_repeated(self):
        for fault in (failed(), ProcessOutcome("timeout", None, b"", b"", True), ProcessOutcome("limit", None, b"", b"", True),
                      ProcessOutcome("exited", 0, b"", b"", True), ProcessOutcome("exited", 0, b"not json\n", b"", True)):
            with self.subTest(fault=fault):
                self.cli.calls.clear()
                self.cli.faults["aliases-create"] = fault
                receipt, error = self.create()
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"], receipt["change"], error),
                                 ("uncertain_write", "commit_unknown", "contact_operator", "unknown", True))
                self.assertNotIn("item_id", receipt)
                self.assertEqual(self.steps(), ["mailboxes", "aliases-create"])  # no control read, no second create
        self.assertEqual(self.cli.items.get(("S-1", "A-1")), None)

    def test_a_create_result_that_does_not_fit_the_request_is_an_uncertain_write(self):
        self.cli.add_item(seed_alias("S-1", "A-5", "fixed" + ALIAS_SUFFIX))
        good = {"action": "created", "alias": "fixed" + ALIAS_SUFFIX, "count": 1, "dry_run": False, "ids": ["S-1/A-5"], "kind": "alias"}
        bad = [dict(good, alias="other" + ALIAS_SUFFIX), dict(good, alias="fixed"), dict(good, alias=None), {k: v for k, v in good.items() if k != "alias"},
               dict(good, action="updated"), dict(good, count=2), dict(good, dry_run=True), dict(good, ids=["S-2/A-5"]), dict(good, ids=[]),
               dict(good, ids=["S-1/A-5", "S-1/A-6"]), dict(good, extra=1)]
        for doc in bad:
            with self.subTest(doc=doc):
                self.cli.calls.clear()
                self.cli.faults["aliases-create"] = reply(doc)
                receipt, _ = self.create(prefix="fixed")
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), ("uncertain_write", "commit_unknown", "unknown"))
                self.assertEqual(self.steps(), ["mailboxes", "aliases-create"])
        self.cli.faults["aliases-create"] = reply(good)
        receipt, _ = self.create(prefix="fixed")  # the one that fits is proved by the control read
        self.assertEqual((receipt["outcome"], receipt["item_id"], receipt["address"]), ("ok", "A-5", "fixed" + ALIAS_SUFFIX))

    def test_a_port_that_raises_after_the_write_started_is_an_uncertain_write(self):
        class Raising:
            def __init__(self, inner):
                self.inner, self.attempts = inner, 0

            def run(self, spec):
                if self.inner.verb(spec.argv) == "aliases-create":
                    self.attempts += 1
                    raise RuntimeError("boom")
                return self.inner.run(spec)

        runner = Raising(self.cli)
        self.server.core = self.new_core(runner=runner)
        receipt, _ = self.create()
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), ("uncertain_write", "commit_unknown", "unknown"))
        self.assertEqual(runner.attempts, 1)

    def test_an_alias_in_a_vault_without_the_create_flag_is_refused_before_the_backend(self):
        self.configure(work=dict(FLAGS, create=False))
        receipt, error = self.create()
        self.assertEqual((receipt["code"], receipt["change"], error, self.cli.calls), ("scope_denied", "none", True, []))

    def test_the_audit_line_names_the_vault_and_the_new_id_and_no_address_prefix_mailbox_or_title(self):
        self.create(prefix=PREFIX)
        (line,) = self.audit()
        self.assertEqual(line["tool"], "create_alias")
        self.assertEqual({k: line[k] for k in ("tool", "vault", "item_id", "outcome", "code")},
                         {"tool": "create_alias", "vault": "work", "item_id": "A-1", "outcome": "ok", "code": "none"})
        self.assertEqual(set(line), {"tool", "vault", "item_id", "outcome", "code", "time"})

    def test_the_audit_line_of_an_uncertain_create_has_the_id_only_when_it_is_known(self):
        self.mutate_the_new_alias(alias_status="disabled")
        self.create()
        self.cli.on_call = None
        self.cli.faults["aliases-create"] = failed()
        self.create()
        first, second = self.audit()
        self.assertEqual((first["item_id"], first["outcome"], first["code"]), ("A-1", "uncertain_write", "commit_unknown"))
        self.assertEqual((second["item_id"], second["outcome"], second["code"]), (None, "uncertain_write", "commit_unknown"))
        self.assertEqual(set(first), {"tool", "vault", "item_id", "outcome", "code", "time"})


class Toggle(AliasCase):
    def setUp(self):
        super().setUp()
        self.aliases(("A-1", "one" + ALIAS_SUFFIX, "enabled"), ("A-2", "two" + ALIAS_SUFFIX, "disabled"))

    def toggle(self, tool, item="A-1", **arguments):
        return self.tool(tool, dict({"vault": "work", "item_id": item}, **arguments))

    def test_a_disable_and_an_enable_change_the_one_alias_and_say_so(self):
        receipt, error = self.toggle("disable_alias")
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], error), ("ok", "none", "made", False))
        self.assertEqual(set(receipt), {"schema", "operation", "outcome", "code", "next_action", "observed_at", "change", "item_id", "vault", "enabled"})
        self.assertEqual((receipt["operation"], receipt["item_id"], receipt["vault"], receipt["enabled"]), ("alias.disable", "A-1", "work", False))
        self.assertEqual((self.cli.items[("S-1", "A-1")]["alias_status"], self.cli.items[("S-1", "A-2")]["alias_status"]), ("disabled", "disabled"))
        self.assertEqual(self.steps(), ["get", "aliases-disable"])
        self.assertEqual(self.call_of("aliases-disable"), cc.build_alias_toggle_argv(EXE, False, "S-1", "A-1"))
        receipt, _ = self.toggle("enable_alias", "A-2")
        self.assertEqual((receipt["outcome"], receipt["change"], receipt["enabled"], receipt["operation"]), ("ok", "made", True, "alias.enable"))
        self.assertEqual((self.cli.items[("S-1", "A-1")]["alias_status"], self.cli.items[("S-1", "A-2")]["alias_status"]), ("disabled", "enabled"))
        self.assertEqual(self.call_of("aliases-enable"), cc.build_alias_toggle_argv(EXE, True, "S-1", "A-2"))

    def test_an_alias_that_is_already_so_is_left_alone_and_the_call_is_ok_with_no_change(self):
        for tool, item, enabled in (("disable_alias", "A-2", False), ("enable_alias", "A-1", True)):
            with self.subTest(tool=tool):
                self.cli.calls.clear()
                receipt, error = self.toggle(tool, item)
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], receipt["enabled"], receipt["item_id"], error),
                                 ("ok", "none", "none", enabled, item, False))
                self.assertEqual((self.steps(), self.cli.writes()), (["get"], []))

    def test_something_that_is_not_an_alias_or_is_in_the_trash_is_refused_before_the_write(self):
        self.cli.add_item(seed_alias("S-1", "A-3", "three" + ALIAS_SUFFIX, state=2))
        for tool in ("disable_alias", "enable_alias"):
            for item in ("L-1", "N-1", "A-3"):
                with self.subTest(tool=tool, item=item):
                    self.cli.calls.clear()
                    receipt, error = self.toggle(tool, item)
                    self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"], receipt["change"], error),
                                     ("unavailable", "field_missing", "correct_request", "none", True))
                    self.assertNotIn("enabled", receipt)
                    self.assertEqual((self.steps(), self.cli.writes()), (["get"], []))
        self.assertEqual(self.cli.items[("S-1", "A-3")]["alias_status"], "enabled")

    def test_a_status_that_is_neither_enabled_nor_disabled_is_a_schema_mismatch(self):
        for status in ("paused", "", None):
            with self.subTest(status=status):
                self.cli.items[("S-1", "A-1")]["alias_status"] = status
                receipt, _ = self.toggle("disable_alias")
                self.assertEqual((receipt["code"], receipt["change"], self.cli.writes()), ("schema_mismatch", "none", []))
        del self.cli.items[("S-1", "A-1")]["alias_status"]
        self.assertEqual(self.toggle("enable_alias")[0]["code"], "schema_mismatch")

    def test_an_item_that_cannot_be_read_is_refused_before_the_write(self):
        for item in ("A-9", "bad id", "", "A/1"):
            with self.subTest(item=item):
                self.cli.calls.clear()
                receipt, _ = self.toggle("disable_alias", item)
                self.assertEqual(receipt["change"], "none")
                self.assertEqual(self.cli.writes(), [])
        self.assertEqual(self.toggle("disable_alias", "A-9")[0]["code"], "upstream_unavailable")

    def test_a_write_result_that_does_not_fit_is_an_uncertain_write_and_a_second_call_is_safe(self):
        good = {"action": "disabled", "count": 1, "dry_run": False, "ids": [PAIR], "kind": "alias", "name": "n"}
        for doc in (dict(good, action="enabled"), dict(good, count=0), dict(good, dry_run=True), dict(good, ids=["S-1/A-2"]),
                    dict(good, ids=[PAIR, "S-1/A-2"]), dict(good, ids=["S-2/A-1"]), {"ok": True}, dict(good, extra=1)):
            with self.subTest(doc=doc):
                self.cli.calls.clear()
                self.cli.faults["aliases-disable"] = reply(doc)
                receipt, error = self.toggle("disable_alias")
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], error), ("uncertain_write", "commit_unknown", "unknown", True))
                self.assertNotIn("enabled", receipt)
                self.assertEqual(self.steps(), ["get", "aliases-disable"])
        for fault in (failed(), ProcessOutcome("timeout", None, b"", b"", True)):
            self.cli.faults["aliases-disable"] = fault
            self.assertEqual(self.toggle("disable_alias")[0]["outcome"], "uncertain_write")
        self.cli.items[("S-1", "A-1")]["alias_status"] = "disabled"  # the write did go through after all
        receipt, _ = self.toggle("disable_alias")
        self.assertEqual((receipt["outcome"], receipt["change"]), ("ok", "none"))

    def test_the_other_arguments_are_refused_before_the_backend_is_asked(self):
        for arguments in ({"fields": {}}, {"title": "t"}, {"item_id": ""}, {"item_id": 5}, {"item_id": "a\nb"}):
            with self.subTest(arguments=arguments):
                receipt, _ = self.tool("disable_alias", dict({"vault": "work", "item_id": "A-1"}, **arguments))
                self.assertEqual(receipt["code"], "invalid_request")
        self.assertEqual(self.tool("disable_alias", {"vault": "work", "item_id": "A-1", "reason": ""})[0]["code"], "invalid_reason")
        self.assertEqual(self.tool("enable_alias", {"vault": "work"})[0]["code"], "invalid_request")
        self.assertEqual(self.tool("enable_alias", {"item_id": "A-1"})[0]["code"], "invalid_request")
        self.assertEqual(self.cli.calls, [])

    def test_a_configuration_that_loses_the_flag_between_the_read_and_the_write_stops_the_write(self):
        def hook(verb):
            if verb == "get":
                self.configure(work=dict(FLAGS, update=False))
        self.cli.on_call = hook
        receipt, _ = self.toggle("disable_alias")
        self.assertEqual((receipt["code"], receipt["change"], self.cli.writes()), ("scope_denied", "none", []))

    def test_the_audit_line_names_the_item_and_nothing_of_the_alias(self):
        self.toggle("disable_alias")
        self.toggle("enable_alias", "L-1")
        first, second = self.audit()
        self.assertEqual(({k: first[k] for k in ("tool", "vault", "item_id", "outcome", "code")}, set(first)),
                         ({"tool": "disable_alias", "vault": "work", "item_id": "A-1", "outcome": "ok", "code": "none"},
                          {"tool", "vault", "item_id", "outcome", "code", "time"}))
        self.assertEqual((second["tool"], second["item_id"], second["outcome"], second["code"]), ("enable_alias", "L-1", "unavailable", "field_missing"))


class Listings(AliasCase):
    def setUp(self):
        super().setUp()
        self.aliases(("A-2", "two" + ALIAS_SUFFIX, "disabled"), ("A-1", "one" + ALIAS_SUFFIX, "enabled"))
        self.cli.add_item(seed_alias("S-1", "A-3", "gone" + ALIAS_SUFFIX, state=2))
        self.cli.add_item(seed_alias("S-2", "A-4", "home" + ALIAS_SUFFIX))

    def test_the_alias_listing_has_id_title_address_enabled_and_state_for_the_active_aliases_of_the_vault(self):
        receipt, error = self.tool("list_aliases", {"vault": "work"})
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["complete"], error), ("ok", "none", True, False))
        self.assertEqual(set(receipt), {"schema", "operation", "outcome", "code", "next_action", "observed_at", "vault", "items", "complete"})
        self.assertEqual(receipt["vault"], "work")
        self.assertEqual(receipt["items"], [
            {"id": "A-1", "title": "A-1", "address": "one" + ALIAS_SUFFIX, "enabled": True, "state": "active"},
            {"id": "A-2", "title": "A-2", "address": "two" + ALIAS_SUFFIX, "enabled": False, "state": "active"}])
        self.assertEqual(self.steps(), ["list"])
        self.assertEqual(self.call_of("list"), cc.build_list_argv(EXE, "S-1"))
        text = json.dumps(receipt)
        for other in ("L-1", "N-1", "A-3", "A-4", "gone", "home", "password", "S-1"):
            self.assertNotIn(other, text)

    def test_a_partial_listing_is_incomplete_never_complete(self):
        for extra in ({"has_more": True}, {"limited": True}, {"skipped": 1}, {"total": 99}):
            with self.subTest(extra=extra):
                self.cli.list_extra = extra
                receipt, error = self.tool("list_aliases", {"vault": "work"})
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["complete"], error), ("incomplete", "coverage_unknown", False, True))
                self.assertEqual(len(receipt["items"]), 2)

    def test_the_answer_is_cut_at_the_result_limit_and_says_so(self):
        for number in range(core.Limits().result_limit):
            self.cli.add_item(seed_alias("S-1", "B-%03d" % number, "b%d" % number + ALIAS_SUFFIX))
        receipt, error = self.tool("list_aliases", {"vault": "work"})
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"], receipt["complete"], error),
                         ("incomplete", "resource_limit", "narrow_scope", False, True))
        self.assertEqual(len(receipt["items"]), core.Limits().result_limit)
        self.assertEqual([item["id"] for item in receipt["items"]][:2], ["A-1", "A-2"])

    def test_a_row_without_an_address_or_with_a_status_of_another_word_is_a_schema_mismatch(self):
        for change in ({"alias": None}, {"alias": ""}, {"alias": 5}, {"alias_status": "paused"}, {"alias_status": None}, {"alias_status": 1}):
            with self.subTest(change=change):
                self.cli.items[("S-1", "A-1")].update(change)
                receipt, _ = self.tool("list_aliases", {"vault": "work"})
                self.assertEqual((receipt["outcome"], receipt["code"], "items" in receipt), ("unavailable", "schema_mismatch", False))
        del self.cli.items[("S-1", "A-1")]["alias"]
        self.assertEqual(self.tool("list_aliases", {"vault": "work"})[0]["code"], "schema_mismatch")

    def test_a_row_of_the_trash_in_the_answer_is_no_answer(self):
        row = {"share_id": "S-1", "item_id": "A-8", "revision": 1, "state": 2, "type": "alias", "name": "n", "alias": "t" + ALIAS_SUFFIX,
               "alias_status": "enabled"}
        self.cli.faults["list"] = reply({"items": [row], "count": 1, "total": 1})
        receipt, _ = self.tool("list_aliases", {"vault": "work"})
        self.assertEqual((receipt["code"], "items" in receipt), ("schema_mismatch", False))

    def test_a_failing_listing_is_not_an_empty_list(self):
        for fault, outcome in ((failed(), "unavailable"), (ProcessOutcome("timeout", None, b"", b"", True), "incomplete")):
            self.cli.faults["list"] = fault
            receipt, error = self.tool("list_aliases", {"vault": "work"})
            self.assertEqual((receipt["outcome"], error, receipt["items"] if "items" in receipt else None, receipt.get("complete")),
                             (outcome, True, None, None))

    def test_a_vault_with_no_alias_has_a_complete_empty_list(self):
        for key in [k for k, d in self.cli.items.items() if d["type"] == "alias"]:
            del self.cli.items[key]
        receipt, _ = self.tool("list_aliases", {"vault": "work"})
        self.assertEqual((receipt["outcome"], receipt["items"], receipt["complete"]), ("ok", [], True))

    def test_the_mailbox_listing_has_the_address_the_default_and_the_verified_flag_only(self):
        self.cli.add_mailbox(OTHER, verified=False, pending="new@example.invalid")
        receipt, error = self.tool("list_mailboxes", {"vault": "work"})
        self.assertEqual((receipt["outcome"], receipt["code"], error), ("ok", "none", False))
        self.assertEqual(set(receipt), {"schema", "operation", "outcome", "code", "next_action", "observed_at", "vault", "mailboxes"})
        self.assertEqual(receipt["mailboxes"], [{"email": MAILBOX, "default": True, "verified": True},
                                                {"email": OTHER, "default": False, "verified": False}])
        self.assertEqual((receipt["operation"], receipt["vault"], self.steps()), ("alias.mailboxes", "work", ["mailboxes"]))
        for gone in ("new@example.invalid", '"id"', "pending", "aliases"):
            self.assertNotIn(gone, json.dumps(receipt))

    def test_a_partial_mailbox_list_or_a_failing_one_is_no_answer(self):
        self.cli.mailbox_extra = {"has_more": True}
        receipt, error = self.tool("list_mailboxes", {"vault": "work"})
        self.assertEqual((receipt["code"], error, "mailboxes" in receipt), ("schema_mismatch", True, False))
        self.cli.mailbox_extra = {}
        self.cli.faults["mailboxes"] = failed()
        self.assertEqual(self.tool("list_mailboxes", {"vault": "work"})[0]["code"], "upstream_unavailable")

    def test_search_still_shows_an_alias_by_id_type_and_title_without_its_address(self):
        receipt, _ = self.search(vaults=["home"], projection="id_type_title", type_filter="alias")
        self.assertEqual(receipt["matches"], [{"vault": "home", "id": "A-4", "type": "alias", "title": "Synthetic alias"}])
        self.assertNotIn(ALIAS_SUFFIX, json.dumps(receipt))

    def test_the_listings_take_a_vault_and_a_reason_only(self):
        for tool in ("list_aliases", "list_mailboxes"):
            for arguments in ({}, {"vault": 5}, {"vault": "work", "limit": 5}, {"vault": "work", "item_id": "A-1"}):
                with self.subTest(tool=tool, arguments=arguments):
                    self.assertEqual(self.tool(tool, arguments)[0]["code"], "invalid_request")
            self.assertEqual(self.tool(tool, {"vault": "work", "reason": ""})[0]["code"], "invalid_reason")
            self.assertEqual(self.tool(tool, {"vault": "work", "reason": "the user asked"})[0]["outcome"], "ok")

    def test_the_audit_lines_of_the_listings_have_no_item_and_no_address(self):
        self.tool("list_aliases", {"vault": "work"})
        self.tool("list_mailboxes", {"vault": "work"})
        lines = self.audit()
        self.assertEqual([(l["tool"], l["vault"], l["item_id"], l["outcome"], l["code"]) for l in lines],
                         [("list_aliases", "work", None, "ok", "none"), ("list_mailboxes", "work", None, "ok", "none")])
        for line in lines:
            self.assertEqual(set(line), {"tool", "vault", "item_id", "outcome", "code", "time"})


class Permissions(AliasCase):
    """The tools use the vault's existing flags: create for a new alias, update for the toggles, titles for the listings."""

    ARGUMENTS = {"create_alias": {"title": TITLE}, "list_aliases": {}, "list_mailboxes": {}, "disable_alias": {"item_id": "A-1"},
                 "enable_alias": {"item_id": "A-1"}}
    NEEDS = {"create": ("create_alias",), "update": ("disable_alias", "enable_alias"), "titles": ("list_aliases", "list_mailboxes")}

    def setUp(self):
        super().setUp()
        self.aliases(("A-1", "one" + ALIAS_SUFFIX, "enabled"))

    def test_each_flag_enables_its_own_tools_and_nothing_else(self):
        for flag, enabled in self.NEEDS.items():
            self.configure(work={"read": [], flag: True})
            for name, arguments in self.ARGUMENTS.items():
                with self.subTest(flag=flag, tool=name):
                    self.cli.calls.clear()
                    receipt, _ = self.tool(name, dict(arguments, vault="work"))
                    if name in enabled:
                        self.assertNotEqual(receipt["code"], "scope_denied")
                        self.assertEqual(receipt["outcome"], "ok")
                    else:
                        self.assertEqual((receipt["outcome"], receipt["code"], self.cli.calls), ("denied", "scope_denied", []))

    def test_no_flag_means_every_tool_is_refused_before_the_backend_and_the_other_flags_do_not_help(self):
        for flags in ({}, {"trash": True, "search": True}, {"fill": True, "fill_otp": True}, {"read": ["login.password", "note.body"]}):
            self.configure(work=dict({"read": [], "search": False}, **flags))
            for name, arguments in self.ARGUMENTS.items():
                with self.subTest(flags=flags, tool=name):
                    receipt, error = self.tool(name, dict(arguments, vault="work"))
                    self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"], error), ("denied", "scope_denied", "contact_operator", True))
                    self.assertEqual(receipt.get("change", "none"), "none")
        self.assertEqual(self.cli.calls, [])

    def test_an_unknown_vault_is_refused_and_so_is_a_vault_that_has_only_the_other_flags(self):
        for name, arguments in self.ARGUMENTS.items():
            with self.subTest(tool=name):
                self.assertEqual(self.tool(name, dict(arguments, vault="nowhere"))[0]["code"], "scope_denied")
        for name in ("create_alias", "disable_alias", "enable_alias"):  # `home` has the titles flag only
            with self.subTest(tool=name, vault="home"):
                self.assertEqual(self.tool(name, dict(self.ARGUMENTS[name], vault="home"))[0]["code"], "scope_denied")
        self.assertEqual(self.cli.calls + self.cli.writes(), [])

    def test_the_permissions_are_read_from_the_file_on_every_call(self):
        self.assertEqual(self.tool("list_mailboxes", {"vault": "work"})[0]["outcome"], "ok")
        self.configure(work={"read": [], "titles": False})
        self.assertEqual(self.tool("list_mailboxes", {"vault": "work"})[0]["code"], "scope_denied")
        self.configure(work=dict(FLAGS))
        self.assertEqual(self.tool("list_mailboxes", {"vault": "work"})[0]["outcome"], "ok")

    def test_status_shows_each_alias_operation_under_its_own_flag(self):
        self.configure(work={"read": [], "create": True})
        self.assertEqual(sorted(op for op in self.tool("status", {})[0]["scope"]["work"]["operations"] if op.startswith("alias")), ["alias.contact_create", "alias.create"])
        self.configure(work={"read": [], "update": True})
        self.assertEqual(sorted(op for op in self.tool("status", {})[0]["scope"]["work"]["operations"] if op.startswith("alias")),
                         ["alias.disable", "alias.enable", "alias.set_mailbox"])
        self.configure(work={"read": [], "titles": True})
        scope = self.tool("status", {})[0]["scope"]["work"]["operations"]
        self.assertEqual(sorted(op for op in scope if op.startswith("alias")), ["alias.contact_list", "alias.list", "alias.mailboxes"])
        self.assertTrue(all(scope[op]["enabled"] for op in ("alias.list", "alias.mailboxes", "alias.contact_list")))  # the community contract binds them


class Everything(AliasCase):
    def test_the_whole_path_and_its_audit(self):
        steps = [self.tool("list_mailboxes", {"vault": "work"}), self.create(prefix=PREFIX, reason="because"),
                 self.tool("list_aliases", {"vault": "work"}), self.tool("disable_alias", {"vault": "work", "item_id": "A-1"}),
                 self.tool("list_aliases", {"vault": "work"}), self.tool("enable_alias", {"vault": "work", "item_id": "A-1"}),
                 self.tool("list_aliases", {"vault": "work"})]
        self.assertEqual([r["outcome"] for r, _ in steps], ["ok"] * 7)
        self.assertEqual([[i["enabled"] for i in r["items"]] for r, _ in (steps[2], steps[4], steps[6])], [[True], [False], [True]])
        self.assertEqual(steps[2][0]["items"][0]["address"], steps[1][0]["address"])
        lines = self.audit()
        self.assertEqual([(l["tool"], l["item_id"]) for l in lines], [("list_mailboxes", None), ("create_alias", "A-1"), ("list_aliases", None),
                                                                     ("disable_alias", "A-1"), ("list_aliases", None), ("enable_alias", "A-1"),
                                                                     ("list_aliases", None)])
        self.assertEqual(self.cli.permanent_deletes, [])


class Boundaries(AliasCase):
    def test_a_title_is_checked_against_the_size_of_a_write_request(self):
        receipt, _ = self.create(title="T")  # one character is a title
        self.assertEqual(receipt["outcome"], "ok")
        self.cli.calls.clear()
        receipt, _ = self.create(title="t" * 20000)  # more than a read request may be, less than a write request: the backend takes no such name
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], self.steps()), ("unavailable", "upstream_unavailable", "none", ["mailboxes"]))
        self.cli.calls.clear()
        receipt, _ = self.create(title="t" * (128 * 1024 + 1))
        self.assertEqual((receipt["code"], self.cli.calls), ("invalid_request", []))
        receipt, _ = self.create(title="t" * 100000, vault="v" * 100000)  # each of them fits, together they are more than a write request may be
        self.assertEqual((receipt["code"], self.cli.calls), ("invalid_request", []))

    def test_a_mailbox_of_one_character_is_looked_up_and_not_found(self):
        receipt, _ = self.create(mailbox="x")
        self.assertEqual((receipt["code"], receipt["change"], self.steps()), ("invalid_request", "none", ["mailboxes"]))

    def test_exactly_the_result_limit_of_aliases_is_a_complete_listing(self):
        for number in range(core.Limits().result_limit):
            self.cli.add_item(seed_alias("S-1", "B-%03d" % number, "b%d" % number + ALIAS_SUFFIX))
        receipt, _ = self.tool("list_aliases", {"vault": "work"})
        self.assertEqual((receipt["outcome"], receipt["complete"], len(receipt["items"])), ("ok", True, core.Limits().result_limit))

    def test_every_alias_call_takes_the_concurrency_slot_of_the_configured_session(self):
        self.aliases(("A-1", "one" + ALIAS_SUFFIX, "enabled"))
        with mock.patch.object(core.Core, "_acquire", autospec=True, side_effect=core.Core._acquire) as acquire:
            for name, arguments in (("create_alias", {"title": TITLE}), ("list_aliases", {}), ("list_mailboxes", {}), ("disable_alias", {"item_id": "A-1"}),
                                    ("enable_alias", {"item_id": "A-1"})):
                self.tool(name, dict(arguments, vault="work"))
        self.assertEqual([call.args[1] for call in acquire.call_args_list], [SESSION["directory"]] * 5)


class OutOfTime(AliasCase):
    """The wall clock runs out while a step runs: its answer is not accepted and nothing further is started."""

    def at(self, verb, now):
        clock = [0.0]
        self.cli.on_call = lambda v: clock.__setitem__(0, now) if v == verb else None
        return mock.patch("time.monotonic", side_effect=lambda: clock[0])

    def setUp(self):
        super().setUp()
        self.aliases(("Z-1", "one" + ALIAS_SUFFIX, "enabled"))

    def test_a_mailbox_list_that_comes_too_late_is_a_resource_limit_and_nothing_is_created(self):
        for now in (60.0, 1e9):
            with self.subTest(now=now), self.at("mailboxes", now):
                self.cli.calls.clear()
                receipt, error = self.create()
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], error, self.steps()),
                                 ("unavailable", "resource_limit", "none", True, ["mailboxes"]))
            with self.subTest(now=now, tool="list_mailboxes"), self.at("mailboxes", now):
                receipt, _ = self.tool("list_mailboxes", {"vault": "work"})
                self.assertEqual((receipt["code"], "mailboxes" in receipt), ("resource_limit", False))
        with self.at("mailboxes", 59.5):  # half a second is left: in time
            self.assertEqual(self.tool("list_mailboxes", {"vault": "work"})[0]["outcome"], "ok")

    def test_an_item_that_is_read_too_late_is_not_switched(self):
        for now in (60.0, 1e9):
            with self.subTest(now=now), self.at("get", now):
                receipt, _ = self.tool("disable_alias", {"vault": "work", "item_id": "Z-1"})
                self.assertEqual((receipt["code"], receipt["change"], self.cli.writes()), ("resource_limit", "none", []))
        with self.at("get", 59.5):
            self.assertEqual(self.tool("disable_alias", {"vault": "work", "item_id": "Z-1"})[0]["outcome"], "ok")

    def test_a_listing_that_comes_too_late_is_incomplete_never_a_list(self):
        for now in (60.0, 1e9):
            with self.subTest(now=now), self.at("list", now):
                receipt, error = self.tool("list_aliases", {"vault": "work"})
                self.assertEqual((receipt["outcome"], receipt["code"], error, "items" in receipt), ("incomplete", "resource_limit", True, False))
        with self.at("list", 59.5):
            self.assertEqual(self.tool("list_aliases", {"vault": "work"})[0]["outcome"], "ok")

    def test_a_control_read_that_comes_too_late_leaves_the_create_unproved(self):
        with self.at("get", 1e9):
            receipt, _ = self.create()
        self.assertEqual((receipt["outcome"], receipt["change"], receipt["item_id"]), ("uncertain_write", "unknown", "A-1"))


class ThePortBehindTheCore(AliasCase):
    """What the core makes of a port that is not the community adapter: the same refusals, and nothing claimed that was not proved."""

    class Scripted:
        def __init__(self, *answers):
            self.answers, self.requests = list(answers), []

        def execute(self, request):
            self.requests.append(request)
            answer = self.answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer

    BOXES = PortResult("qualified_success", "exited", True, 10, 0, value=({"email": MAILBOX, "default": True, "verified": True},))
    ITEM = {"type": "alias", "state": "active", "alias": "x" + ALIAS_SUFFIX, "alias_status": "enabled", "alias_mailboxes": (MAILBOX,)}
    ITEM_READ = PortResult("qualified_success", "exited", True, 10, 0, value=ITEM)
    CALLS = (("create_alias", {"title": TITLE}), ("list_aliases", {}), ("list_mailboxes", {}), ("disable_alias", {"item_id": "A-1"}),
             ("enable_alias", {"item_id": "A-1"}))

    def test_a_read_step_whose_port_raises_or_answers_with_no_result_is_upstream_unavailable_and_changes_nothing(self):
        for answer in (RuntimeError("boom"), object(), None):
            for name, arguments in self.CALLS:
                with self.subTest(answer=repr(answer), tool=name):
                    port = self.Scripted(answer)
                    self.serve_with(port)
                    receipt, error = self.tool(name, dict(arguments, vault="work"))
                    self.assertEqual((receipt["outcome"], receipt["code"], receipt.get("change", "none"), error, len(port.requests)),
                                     ("unavailable", "upstream_unavailable", "none", True, 1))

    def test_a_read_step_that_ends_in_an_error_the_contract_does_not_know_is_upstream_unavailable(self):
        for name, arguments in self.CALLS:
            with self.subTest(tool=name):
                self.serve_with(self.Scripted(PortResult("qualified_error", "exited", True, 0, 0, "some_class")))
                receipt, _ = self.tool(name, dict(arguments, vault="work"))
                self.assertEqual((receipt["code"], receipt.get("change", "none")), ("upstream_unavailable", "none"))

    def test_a_write_that_gets_no_result_back_is_an_uncertain_write(self):
        for answer in (RuntimeError("boom"), object(), None):
            with self.subTest(answer=repr(answer)):
                self.serve_with(self.Scripted(self.BOXES, answer))
                receipt, _ = self.create()
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), ("uncertain_write", "commit_unknown", "unknown"))
                self.serve_with(self.Scripted(PortResult("qualified_success", "exited", True, 10, 0, value=self.ITEM), answer))
                self.aliases(("A-1", "one" + ALIAS_SUFFIX, "enabled"))
                receipt, _ = self.tool("disable_alias", {"vault": "work", "item_id": "A-1"})
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), ("uncertain_write", "commit_unknown", "unknown"))

    def test_a_create_that_names_no_address_or_no_item_is_never_called_ok(self):
        for item_id, value, known in (("A-1", None, True), ("A-1", {"address": 5}, True), ("A-1", {}, True), (None, {"address": "x" + ALIAS_SUFFIX}, False),
                                      ("a\nb", {"address": "x" + ALIAS_SUFFIX}, False)):
            with self.subTest(item_id=item_id, value=value):
                made = PortResult("qualified_success", "exited", True, 10, 0, value=value, item_id=item_id)
                self.serve_with(self.Scripted(self.BOXES, made, self.ITEM_READ))
                receipt, _ = self.create()
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), ("uncertain_write", "commit_unknown", "unknown"))
                self.assertEqual(("item_id" in receipt, "address" in receipt), (known, False))

    def test_a_create_that_the_port_proved_is_called_ok_only_after_the_control_read(self):
        made = PortResult("qualified_success", "exited", True, 10, 0, value={"address": "x" + ALIAS_SUFFIX}, item_id="A-1")
        self.serve_with(self.Scripted(self.BOXES, made, self.ITEM_READ))
        receipt, _ = self.create()
        self.assertEqual((receipt["outcome"], receipt["item_id"], receipt["address"], receipt["mailbox"], receipt["change"]),
                         ("ok", "A-1", "x" + ALIAS_SUFFIX, MAILBOX, "made"))
        port = self.Scripted(self.BOXES, made, PortResult("qualified_success", "exited", True, 10, 0, value=dict(self.ITEM, alias=None)))
        self.serve_with(port)
        self.assertEqual(self.create()[0]["outcome"], "uncertain_write")

    def test_a_failure_of_the_core_itself_after_the_write_was_started_is_an_uncertain_write(self):
        made = PortResult("qualified_success", "exited", True, 10, 0, value={"address": "x" + ALIAS_SUFFIX}, item_id="A-1")
        self.serve_with(self.Scripted(self.BOXES, made))
        with mock.patch.object(core.Core, "_write_triple", side_effect=RuntimeError("boom")):
            receipt, _ = self.create()
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), ("uncertain_write", "commit_unknown", "unknown"))

    def test_a_write_the_port_says_was_not_started_changed_nothing(self):
        refused = PortResult("unclassified", "spawn_failed", False, 0, 0, dispatch="not_started")
        self.serve_with(self.Scripted(self.BOXES, refused))
        receipt, _ = self.create()
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), ("unavailable", "upstream_unavailable", "none"))


class Uncontained(AliasCase):
    """The real runner never says a process was contained, so a step counts only when it is fully validated, and the last of a listing is."""

    def setUp(self):
        super().setUp()

        class Runner:
            def __init__(self, inner):
                self.inner = inner

            def run(self, spec):
                return dataclasses.replace(self.inner.run(spec), contained=False)

        self.server.core = self.new_core(runner=Runner(self.cli))
        self.aliases(("A-1", "one" + ALIAS_SUFFIX, "enabled"))

    def test_all_five_tools_work_with_a_runner_that_reports_no_containment(self):
        for name, arguments, outcome in (("list_mailboxes", {}, "ok"), ("list_aliases", {}, "ok"), ("disable_alias", {"item_id": "A-1"}, "ok"),
                                         ("enable_alias", {"item_id": "A-1"}, "ok"), ("create_alias", {"title": TITLE}, "ok")):
            with self.subTest(tool=name):
                receipt, _ = self.tool(name, dict(arguments, vault="work"))
                self.assertEqual(receipt["outcome"], outcome)

    def test_a_step_that_is_not_validated_is_still_upstream_unavailable(self):
        self.cli.faults["mailboxes"] = failed()
        self.assertEqual(self.tool("list_mailboxes", {"vault": "work"})[0]["code"], "upstream_unavailable")
        self.cli.faults["list"] = failed()
        self.assertEqual(self.tool("list_aliases", {"vault": "work"})[0]["code"], "upstream_unavailable")


class AdapterRoles(AliasCase):
    """The alias steps are bound to the operation they belong to and to the contract."""

    def request(self, role, operation, contract=None, item_id=None, **more):
        from protonpass_tools.live import COMMUNITY_CONTRACT

        return PortRequest(contract or COMMUNITY_CONTRACT, role, EXE, "/syn/d1", "S-1", item_id, operation, 1 << 20, 1 << 16, 10.0, "V-1", **more)

    def test_a_step_asked_for_by_another_operation_or_an_unbound_contract_never_starts_a_process(self):
        import dataclasses
        from protonpass_tools.live import COMMUNITY_CONTRACT

        adapter = cc.CommunityAdapter(self.cli)
        unbound = dataclasses.replace(COMMUNITY_CONTRACT, operations=COMMUNITY_CONTRACT.operations - {"alias.create", "alias.mailboxes"})
        for request in (self.request("mailboxes", "alias.disable"), self.request("mailboxes", "discover"), self.request("alias_get", "alias.list", item_id="A-1"),
                        self.request("alias_get", "alias.create", item_id=""), self.request("alias_enable", "alias.disable", item_id="A-1"),
                        self.request("alias_disable", "alias.enable", item_id="A-1"), self.request("alias_create", "alias.create"),
                        self.request("alias_create", "alias.create", title=TITLE, fields={"prefix": "a"}),
                        self.request("alias_create", "alias.create", title=TITLE, fields={"prefix": "a", "mailbox": MAILBOX, "suffix": "x"}),
                        self.request("alias_create", "alias.create", title=5, fields={"prefix": "a", "mailbox": MAILBOX}),
                        self.request("alias_create", "alias.create", title=TITLE, fields={"prefix": "A", "mailbox": MAILBOX}),
                        self.request("alias_create", "alias.disable", title=TITLE, fields={"prefix": "a", "mailbox": MAILBOX}),
                        self.request("mailboxes", "alias.mailboxes", unbound), self.request("alias_create", "alias.create", unbound, title=TITLE,
                                                                                         fields={"prefix": "a", "mailbox": MAILBOX})):
            with self.subTest(role=request.role, operation=request.selector_id):
                result = adapter.execute(request)
                self.assertEqual(result.termination, "spawn_failed")
        self.assertEqual(self.cli.calls, [])
        write = adapter.execute(self.request("alias_create", "alias.create", unbound, title=TITLE, fields={"prefix": "a", "mailbox": MAILBOX}))
        self.assertEqual(write.dispatch, "not_started")

    def test_a_step_of_its_own_operation_runs(self):
        adapter = cc.CommunityAdapter(self.cli)
        result = adapter.execute(self.request("mailboxes", "alias.mailboxes"))
        self.assertEqual((result.completion, [m["email"] for m in result.value]), ("qualified_success", [MAILBOX]))
        result = adapter.execute(self.request("alias_create", "alias.create", title=TITLE, fields={"prefix": "pre", "mailbox": MAILBOX}))
        self.assertEqual((result.completion, result.dispatch, result.item_id, result.value), ("qualified_success", "started", "A-1", {"address": "pre" + ALIAS_SUFFIX}))
        self.assertNotIn("pre" + ALIAS_SUFFIX, repr(result))
        result = adapter.execute(self.request("alias_get", "alias.disable", item_id="A-1"))
        self.assertEqual((result.completion, result.value["alias_status"]), ("qualified_success", "enabled"))
        result = adapter.execute(self.request("alias_disable", "alias.disable", item_id="A-1"))
        self.assertEqual((result.completion, result.item_id), ("qualified_success", None))
        self.assertEqual(self.cli.items[("S-1", "A-1")]["alias_status"], "disabled")
        result = adapter.execute(self.request("alias_get", "alias.disable", item_id="A-1"))
        self.assertEqual(result.value["alias_status"], "disabled")

    def test_an_item_of_another_share_in_a_step_is_a_scope_mismatch(self):
        adapter = cc.CommunityAdapter(self.cli)
        self.cli.add_item(seed_alias("S-1", "A-1", "x" + ALIAS_SUFFIX))
        self.cli.faults["get"] = reply(seed_alias("S-2", "A-1", "x" + ALIAS_SUFFIX))
        self.assertEqual(adapter.execute(self.request("alias_get", "alias.disable", item_id="A-1")).completion, "scope_mismatch")


if __name__ == "__main__":
    unittest.main()
