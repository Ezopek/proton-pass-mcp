"""The alias contacts (create, list) and the change of an alias's mailbox: the argv shapes, the parsers, the adapter steps and the three tools
over the fake backend. Their boundaries are the ones of tests/test_alias.py."""
import json
import unittest

from protonpass_tools import community_cli as cc
from protonpass_tools.contracts import PortRequest
from protonpass_tools.pass_cli import ProcessOutcome, ProcessSpec
from tests.support import EXE
from tests.support.fake_community_cli import ALIAS_SUFFIX, REVERSE_SUFFIX, seed_alias
from tests.test_alias import CONTACT, MAILBOX, OTHER, PAIR, AliasCase, failed, reply

UNVERIFIED = "unverified@example.invalid"
REVERSE = "rev1" + REVERSE_SUFFIX
WRITE = {"action": "created", "count": 1, "dry_run": False, "ids": ["1"], "kind": "contact", "name": CONTACT}
ROW = {"id": 1, "email": CONTACT, "reverse_alias": REVERSE, "blocked": False, "forwarded": 0, "replied": 0, "blocked_in": 0, "created": 1}
UPDATED = {"action": "updated", "count": 1, "dry_run": False, "ids": [PAIR], "kind": "item"}


def text(obj):
    return (json.dumps(obj, indent=2) + "\n").encode()


# ------------------------------------------------------------------------------------------------------------------------------
class ArgvShapes(unittest.TestCase):
    def test_the_three_shapes_are_accepted_by_the_check_the_builders_and_the_profile(self):
        built = (cc.build_contacts_argv(EXE, "S-1", "A-1"), cc.build_contact_create_argv(EXE, "S-1", "A-1", CONTACT),
                 cc.build_mailbox_set_argv(EXE, "S-1", "A-1", MAILBOX))
        for argv in built:
            with self.subTest(argv=argv):
                self.assertTrue(cc.argv_allowed(argv, EXE))
                self.assertTrue(cc.PROFILE.argv_allowed(argv, EXE))
                self.assertTrue(cc.PROFILE.stdin_fits(ProcessSpec(argv, "/syn/d1", 1 << 20, 1 << 16, 10.0, stdin=b""), EXE))
                self.assertFalse(cc.PROFILE.stdin_fits(ProcessSpec(argv, "/syn/d1", 1 << 20, 1 << 16, 10.0, stdin=b"x"), EXE))
        self.assertEqual(built[0], (EXE, "pass", "aliases", "contacts", "list", "--limit=0", "--output=json", "--", PAIR))
        self.assertEqual(built[1], (EXE, "pass", "aliases", "contacts", "create", "--output=json", "--", PAIR, CONTACT))
        self.assertEqual(built[2], (EXE, "pass", "items", "update", "--mailbox=" + MAILBOX, "--output=json", "--", PAIR))

    def test_every_other_form_is_refused(self):
        lst, create, update = (list(cc.build_contacts_argv(EXE, "S-1", "A-1")), list(cc.build_contact_create_argv(EXE, "S-1", "A-1", CONTACT)),
                               list(cc.build_mailbox_set_argv(EXE, "S-1", "A-1", MAILBOX)))
        pre = (EXE, "pass", "aliases", "contacts")
        bad = [
            pre, pre + ("list",), pre + ("list", "--limit=0", "--output=json"), pre + ("list", "--output=json", "--", PAIR),
            pre + ("list", "--limit", "0", "--output=json", "--", PAIR), pre + ("list", "--limit=5", "--output=json", "--", PAIR),
            pre + ("list", "--limit=0", "--output=json", PAIR), pre + ("list", "--limit=0", "--output=json", "--", "A-1"),
            pre + ("list", "--limit=0", "--output=json", "--", PAIR, "S-1/A-2"), pre + ("list", "--limit=0", "--output=json", "--all", "--", PAIR),
            pre + ("create", "--output=json", "--", PAIR), pre + ("create", "--output=json", PAIR, CONTACT),
            pre + ("create", "--output=json", "--", PAIR, CONTACT, "extra"), pre + ("create", "--name=x", "--output=json", "--", PAIR, CONTACT),
            pre + ("create", "--output=json", "--name=x", "--", PAIR, CONTACT), pre + ("create", "--", PAIR, CONTACT),
            pre + ("create", "--output=json", "--", "A-1", CONTACT), pre + ("create", "--output=json", "--", PAIR, "-" + CONTACT),
            pre + ("create", "--output=json", "--", PAIR, "a b@example.invalid"), pre + ("create", "--output=json", "--", PAIR, "x\n@example.invalid"),
            pre + ("create", "--output=json", "--", PAIR, "nobody"), pre + ("create", "--output=json", "--", PAIR, "@example.invalid"),
            pre + ("create", "--output=json", "--", PAIR, "friend@"), pre + ("create", "--output=json", "--", PAIR, ""),
            pre + ("create", "--output=json", "--", PAIR, "a" * 321 + "@x"), pre + ("create", "--output=json", "--", PAIR, 5),
            pre + ("block", "--output=json", "--", PAIR, CONTACT), pre + ("allow", "--output=json", "--", PAIR, CONTACT),
            pre + ("delete", "--output=json", "--", PAIR, CONTACT), pre + ("delete", "--yes", "--output=json", "--", PAIR, "1"),
            (EXE, "pass", "items", "update", "--mailbox=" + MAILBOX, "--output=json", "--"), (EXE, "pass", "items", "update", "--output=json", "--", PAIR),
            tuple(update[:4] + ["--mailbox", MAILBOX] + update[5:]), tuple(update[:4] + ["--mailbox="] + update[5:]),
            tuple(update[:4] + ["--mailbox=-x@y"] + update[5:]), tuple(update[:4] + ["--mailbox=a b@y"] + update[5:]),
            tuple(update[:4] + ["--mailbox=" + "a" * 321] + update[5:]), tuple(update[:4] + ["--mailbox=" + MAILBOX, "--mailbox=" + OTHER] + update[5:]),
            tuple(update[:5] + ["--secret-frames=-"] + update[5:]), tuple(update[:4] + ["--secret-frames=-", "--mailbox=" + MAILBOX] + update[5:]),
            tuple(update[:4] + ["--mailbox=" + MAILBOX, "--secret-frames=-"] + update[5:]), tuple(update[:5] + ["--display-name=x"] + update[5:]),
            tuple(update[:-1]) + ("--yes", update[-1]), tuple(update[:-1]) + ("--", "S-1/A-1"), tuple(update[:-1]) + ("S-1/A/1",),
            tuple(update[:-1] + ["A-1"]), ("/other",) + tuple(lst[1:]), ("/other",) + tuple(create[1:]), ("/other",) + tuple(update[1:]),
        ]
        for argv in bad:
            with self.subTest(argv=argv):
                self.assertFalse(cc.argv_allowed(tuple(argv), EXE))
                self.assertFalse(cc.PROFILE.argv_allowed(tuple(argv), EXE))
        for argv in (lst, create, update):
            self.assertFalse(cc.argv_allowed(argv, EXE))  # a tuple only

    def test_the_frames_update_of_a_login_is_still_the_only_other_update(self):
        self.assertTrue(cc.argv_allowed(cc.build_update_argv(EXE, "S-1", "L-1"), EXE))
        self.assertFalse(cc.argv_allowed((EXE, "pass", "items", "update", "--secret-frames=-", "--output=json", "--", "S-1/L-1", "x"), EXE))

    def test_a_builder_refuses_what_the_check_refuses(self):
        for email in ("", "-a@b", "a b@c", "nobody", "a@", "@b", "x\ny@z"):
            with self.subTest(email=email), self.assertRaises(ValueError):
                cc.build_contact_create_argv(EXE, "S-1", "A-1", email)
        for mailbox in ("", "-x", "a b", "x\ny", "a" * 321):
            with self.subTest(mailbox=mailbox), self.assertRaises(ValueError):
                cc.build_mailbox_set_argv(EXE, "S-1", "A-1", mailbox)
        for builder in (cc.build_contacts_argv, lambda *a: cc.build_contact_create_argv(*a, CONTACT), lambda *a: cc.build_mailbox_set_argv(*a, MAILBOX)):
            for share, item in (("S-1", ""), ("", "A-1"), ("S-1", "A/1"), ("S 1", "A-1")):
                with self.subTest(item=item), self.assertRaises(ValueError):
                    builder(EXE, share, item)


# ------------------------------------------------------------------------------------------------------------------------------
class Parsers(unittest.TestCase):
    LISTING = {"contacts": [ROW], "count": 1, "total": 1}

    def test_a_contact_listing_keeps_the_id_the_two_addresses_and_the_blocked_flag_only(self):
        self.assertEqual(cc.parse_contacts(text(self.LISTING)), ({"id": "1", "email": CONTACT, "reverse_alias": REVERSE, "blocked": False},))
        named = dict(ROW, id=2, name="A name", blocked=True)
        self.assertEqual(cc.parse_contacts(text({"contacts": [named], "count": 1}))[0]["blocked"], True)
        self.assertNotIn("A name", repr(cc.parse_contacts(text({"contacts": [named], "count": 1}))))
        self.assertEqual(cc.parse_contacts(text({"contacts": [], "count": 0})), ())

    def test_a_row_needs_only_its_three_fields_and_a_missing_blocked_state_is_none(self):
        bare = {"id": 4, "email": CONTACT, "reverse_alias": REVERSE}
        self.assertEqual(cc.parse_contacts(text({"contacts": [bare], "count": 1}))[0]["blocked"], None)

    def test_a_partial_or_odd_listing_is_malformed(self):
        bad = [dict(self.LISTING, has_more=True), dict(self.LISTING, limited=True), dict(self.LISTING, skipped=1), dict(self.LISTING, total=2),
               dict(self.LISTING, count=2), dict(self.LISTING, extra=1), {"count": 0}, {"contacts": {}, "count": 0}, {"contacts": ["x"], "count": 1}]
        bad += [{"contacts": [dict(ROW, **change)], "count": 1} for change in
                ({"id": "1"}, {"id": True}, {"email": ""}, {"email": 5}, {"reverse_alias": ""}, {"reverse_alias": None}, {"blocked": "no"},
                 {"blocked": 0}, {"forwarded": "0"}, {"name": 5}, {"other": 1})]
        bad += [{"contacts": [{k: v for k, v in ROW.items() if k != key}], "count": 1} for key in ("id", "email", "reverse_alias")]
        for doc in bad:
            with self.subTest(doc=doc), self.assertRaises(cc.MalformedOutput):
                cc.parse_contacts(text(doc))
        with self.assertRaises(cc.MalformedOutput):
            cc.parse_contacts(b"not json")

    def test_a_create_result_gives_the_contact_id_only_when_it_is_the_producers_object_for_this_address(self):
        self.assertEqual(cc.parse_contact_created(text(WRITE), CONTACT), "1")
        self.assertEqual(cc.parse_contact_created(text({k: v for k, v in WRITE.items() if k != "name"}), CONTACT), "1")
        self.assertEqual(cc.parse_contact_created(text(dict(WRITE, skipped=0)), CONTACT), "1")
        self.assertEqual(cc.parse_contact_created(text(dict(WRITE, skipped=0, type="item")), CONTACT), "1")  # every key the producer's object can carry
        for change in ({"action": "updated"}, {"count": 2}, {"count": 0}, {"dry_run": True}, {"dry_run": None}, {"kind": "alias"}, {"ids": []},
                       {"ids": ["1", "2"]}, {"ids": [1]}, {"ids": ["S-1/1"]}, {"ids": [""]}, {"ids": "1"}, {"name": OTHER}, {"extra": 1}):
            with self.subTest(change=change):
                self.assertIsNone(cc.parse_contact_created(text(dict(WRITE, **change)), CONTACT))
        for key in ("action", "count", "dry_run", "kind", "ids"):
            self.assertIsNone(cc.parse_contact_created(text({k: v for k, v in WRITE.items() if k != key}), CONTACT))
        for raw in (b"", b"[]", b"not json", b"null"):
            self.assertIsNone(cc.parse_contact_created(raw, CONTACT))


# ------------------------------------------------------------------------------------------------------------------------------
class ContactCase(AliasCase):
    """`work` may create, update and list titles; A-1 is an active alias forwarding to the one mailbox; A-3 is in the trash."""

    def setUp(self):
        super().setUp()
        self.aliases(("A-1", "one" + ALIAS_SUFFIX, "enabled"))
        self.cli.add_item(seed_alias("S-1", "A-3", "gone" + ALIAS_SUFFIX, state=2))

    def contact(self, item="A-1", email=CONTACT, **arguments):
        return self.tool("create_alias_contact", dict({"vault": "work", "item_id": item, "email": email}, **arguments))

    def contacts(self, item="A-1"):
        return self.tool("list_alias_contacts", {"vault": "work", "item_id": item})

    def move(self, mailbox, item="A-1", **arguments):
        return self.tool("set_alias_mailbox", dict({"vault": "work", "item_id": item, "mailbox": mailbox}, **arguments))


class CreateContact(ContactCase):
    def test_a_contact_is_made_and_its_reverse_address_comes_from_the_listing_after_the_write(self):
        receipt, error = self.contact()
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], error), ("ok", "none", "made", False))
        self.assertEqual(set(receipt), {"schema", "operation", "outcome", "code", "next_action", "observed_at", "change", "item_id", "vault",
                                        "email", "reverse_address"})
        self.assertEqual((receipt["item_id"], receipt["vault"], receipt["email"], receipt["reverse_address"]), ("A-1", "work", CONTACT, REVERSE))
        self.assertEqual(self.steps(), ["get", "aliases-contacts-create", "aliases-contacts-list"])
        self.assertEqual(self.call_of("aliases-contacts-create"), cc.build_contact_create_argv(EXE, "S-1", "A-1", CONTACT))
        self.assertEqual(self.call_of("aliases-contacts-list"), cc.build_contacts_argv(EXE, "S-1", "A-1"))
        self.assertEqual(len(self.cli.writes()), 1)

    def test_the_reverse_address_is_taken_from_the_row_the_create_named_not_from_another_contact_of_the_same_alias(self):
        self.cli.contacts[("S-1", "A-1")] = [dict(ROW, id=9, email="old@example.invalid", reverse_alias="old" + REVERSE_SUFFIX)]
        receipt, _ = self.contact()
        self.assertEqual((receipt["outcome"], receipt["reverse_address"]), ("ok", "rev2" + REVERSE_SUFFIX))

    def test_something_that_is_not_an_active_alias_is_refused_before_the_write(self):
        for item in ("L-1", "N-1", "A-3"):
            with self.subTest(item=item):
                self.cli.calls.clear()
                receipt, error = self.contact(item)
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"], receipt["change"], error),
                                 ("unavailable", "field_missing", "correct_request", "none", True))
                self.assertNotIn("reverse_address", receipt)
                self.assertEqual((self.steps(), self.cli.writes()), (["get"], []))
        receipt, _ = self.contact("A-9")
        self.assertEqual((receipt["code"], receipt["change"], self.cli.writes()), ("upstream_unavailable", "none", []))

    def test_a_listing_that_does_not_show_the_contact_leaves_the_write_unproved_and_nothing_is_written_again(self):
        self.cli.contacts_hidden = True
        receipt, error = self.contact()
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"], receipt["change"], error),
                         ("uncertain_write", "commit_unknown", "contact_operator", "unknown", True))
        self.assertEqual((receipt["item_id"], receipt["vault"]), ("A-1", "work"))
        self.assertTrue(not {"email", "reverse_address"} & set(receipt))
        self.assertEqual(self.steps(), ["get", "aliases-contacts-create", "aliases-contacts-list"])
        self.assertEqual(len(self.cli.writes()), 1)

    def test_a_listing_that_shows_two_rows_for_the_contact_another_address_or_nothing_usable_is_not_a_match(self):
        listings = {"two rows": {"contacts": [ROW, ROW], "count": 2}, "another address": {"contacts": [dict(ROW, email=OTHER)], "count": 1},
                    "another id": {"contacts": [dict(ROW, id=2)], "count": 1}, "partial": {"contacts": [ROW], "count": 1, "has_more": True},
                    "odd row": {"contacts": [dict(ROW, blocked="no")], "count": 1}, "skipped": {"contacts": [ROW], "count": 1, "skipped": 1}}
        for name, doc in listings.items():
            with self.subTest(name):
                self.cli.calls.clear()
                self.cli.faults["aliases-contacts-list"] = reply(doc)
                receipt, _ = self.contact()
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), ("uncertain_write", "commit_unknown", "unknown"))
                self.assertEqual(self.steps(), ["get", "aliases-contacts-create", "aliases-contacts-list"])
                self.assertEqual(len(self.cli.writes()), 1)
        for fault in (failed(), ProcessOutcome("timeout", None, b"", b"", True)):
            self.cli.faults["aliases-contacts-list"] = fault
            self.assertEqual(self.contact()[0]["outcome"], "uncertain_write")

    def test_the_case_of_the_address_does_not_matter_to_the_match_and_the_receipt_has_the_backends_spelling(self):
        self.cli.faults["aliases-contacts-list"] = reply({"contacts": [dict(ROW, email=CONTACT.upper())], "count": 1})
        receipt, _ = self.contact()
        self.assertEqual((receipt["outcome"], receipt["email"]), ("ok", CONTACT.upper()))

    def test_a_create_result_that_does_not_fit_is_an_uncertain_write_and_the_listing_is_not_asked(self):
        for change in ({"action": "updated"}, {"count": 0}, {"dry_run": True}, {"kind": "alias"}, {"ids": ["1", "2"]}, {"ids": ["S-1/1"]},
                       {"name": OTHER}, {"extra": 1}):
            with self.subTest(change=change):
                self.cli.calls.clear()
                self.cli.faults["aliases-contacts-create"] = reply(dict(WRITE, **change))
                receipt, _ = self.contact()
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), ("uncertain_write", "commit_unknown", "unknown"))
                self.assertEqual(self.steps(), ["get", "aliases-contacts-create"])

    def test_a_plan_without_contacts_is_an_uncertain_write_like_any_failed_write(self):
        self.cli.contacts_paid = False
        receipt, error = self.contact()
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], error), ("uncertain_write", "commit_unknown", "unknown", True))
        self.assertEqual(self.steps(), ["get", "aliases-contacts-create"])
        self.assertEqual(self.cli.contacts, {})

    def test_the_address_and_the_other_arguments_are_checked_before_the_backend_is_asked(self):
        for email in ("", "-friend@example.invalid", "a friend@example.invalid", "friend@example.invalid\n", "friend", "@example.invalid",
                      "friend@", 5, None, "a" * 4097):
            with self.subTest(email=email):
                self.assertEqual(self.contact(email=email)[0]["code"], "invalid_request")
        for arguments in ({"title": "t"}, {"name": "x"}, {"fields": {}}, {"item_id": ""}, {"item_id": "a\nb"}, {"item_id": 5}):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.tool("create_alias_contact", dict({"vault": "work", "item_id": "A-1", "email": CONTACT}, **arguments))[0]["code"],
                                 "invalid_request")
        self.assertEqual(self.tool("create_alias_contact", {"vault": "work", "item_id": "A-1"})[0]["code"], "invalid_request")
        self.assertEqual(self.tool("create_alias_contact", {"vault": "work", "email": CONTACT})[0]["code"], "invalid_request")
        self.assertEqual(self.contact(reason="")[0]["code"], "invalid_reason")
        self.assertEqual(self.contact(reason=5)[0]["code"], "invalid_request")
        self.assertEqual(self.contact(reason="r" * (16 * 1024))[0]["code"], "invalid_request")  # the request is over its size
        self.assertEqual(self.cli.calls, [])

    def test_the_shortest_address_with_an_at_inside_and_a_one_character_item_id_and_a_reason_are_fine(self):
        self.cli.add_item(seed_alias("S-1", "Z", "z" + ALIAS_SUFFIX))
        for email in ("a@b", "a@bc", "ab@c"):
            with self.subTest(email=email):
                receipt, _ = self.contact("Z", email, reason="because")
                self.assertEqual((receipt["outcome"], receipt["email"], receipt["item_id"]), ("ok", email, "Z"))
        self.assertEqual(self.move(MAILBOX, "Z", reason="because")[0]["outcome"], "ok")
        self.assertEqual(self.tool("list_alias_contacts", {"vault": "work", "item_id": "Z", "reason": "because"})[0]["outcome"], "ok")

    def test_a_configuration_that_loses_the_flag_between_the_read_and_the_write_stops_the_write(self):
        def hook(verb):
            if verb == "get":
                self.configure(work=dict(self.flags, create=False))
        self.flags = {"create": True, "update": True, "titles": True, "read": []}
        self.cli.on_call = hook
        receipt, _ = self.contact()
        self.assertEqual((receipt["code"], receipt["change"], self.cli.writes()), ("scope_denied", "none", []))


class ListContacts(ContactCase):
    def test_each_contact_has_its_address_its_reverse_address_and_the_blocked_state_and_nothing_else(self):
        self.cli.contacts[("S-1", "A-1")] = [dict(ROW, name="A private name"), dict(ROW, id=2, email=OTHER, reverse_alias="rev2" + REVERSE_SUFFIX,
                                                                                 blocked=True)]
        receipt, error = self.contacts()
        self.assertEqual((receipt["outcome"], receipt["code"], error), ("ok", "none", False))
        self.assertEqual(set(receipt), {"schema", "operation", "outcome", "code", "next_action", "observed_at", "vault", "item_id", "contacts"})
        self.assertEqual((receipt["vault"], receipt["item_id"]), ("work", "A-1"))
        self.assertEqual(receipt["contacts"], [{"email": CONTACT, "reverse_address": REVERSE, "blocked": False},
                                               {"email": OTHER, "reverse_address": "rev2" + REVERSE_SUFFIX, "blocked": True}])
        self.assertNotIn("A private name", json.dumps(receipt))
        self.assertEqual(self.steps(), ["get", "aliases-contacts-list"])
        self.assertEqual(self.cli.writes(), [])

    def test_a_row_that_does_not_say_blocked_has_no_blocked_key_and_an_alias_without_contacts_has_an_empty_list(self):
        self.cli.contacts[("S-1", "A-1")] = [{"id": 1, "email": CONTACT, "reverse_alias": REVERSE}]
        self.assertEqual(self.contacts()[0]["contacts"], [{"email": CONTACT, "reverse_address": REVERSE}])
        self.cli.contacts.clear()
        receipt, _ = self.contacts()
        self.assertEqual((receipt["outcome"], receipt["contacts"]), ("ok", []))

    def test_something_that_is_not_an_active_alias_is_refused_before_the_listing(self):
        for item in ("L-1", "A-3", "A-9"):
            with self.subTest(item=item):
                self.cli.calls.clear()
                receipt, _ = self.contacts(item)
                self.assertNotEqual(receipt["outcome"], "ok")
                self.assertNotIn("contacts", receipt)
                self.assertEqual(self.steps(), ["get"])

    def test_a_listing_that_is_partial_or_odd_is_a_schema_mismatch_and_gives_no_contact(self):
        for extra in ({"has_more": True}, {"limited": True}, {"skipped": 2}, {"total": 7}, {"unknown": 1}):
            with self.subTest(extra=extra):
                self.cli.contacts[("S-1", "A-1")] = [ROW]
                self.cli.contacts_extra = extra
                receipt, _ = self.contacts()
                self.assertEqual((receipt["outcome"], receipt["code"]), ("unavailable", "schema_mismatch"))
                self.assertNotIn("contacts", receipt)
        self.cli.contacts_extra = {}
        self.cli.faults["aliases-contacts-list"] = failed()
        self.assertEqual(self.contacts()[0]["code"], "upstream_unavailable")

    def test_the_other_arguments_are_refused(self):
        for arguments in ({"email": CONTACT}, {"item_id": ""}, {"limit": 1}):
            self.assertEqual(self.tool("list_alias_contacts", dict({"vault": "work", "item_id": "A-1"}, **arguments))[0]["code"], "invalid_request")
        self.assertEqual(self.tool("list_alias_contacts", {"vault": "work"})[0]["code"], "invalid_request")


class SetMailbox(ContactCase):
    def setUp(self):
        super().setUp()
        self.cli.add_mailbox(OTHER)
        self.cli.add_mailbox(UNVERIFIED, verified=False)

    def test_the_alias_is_pointed_at_the_one_mailbox_and_the_result_is_read_back(self):
        receipt, error = self.move(OTHER)
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], error), ("ok", "none", "made", False))
        self.assertEqual(set(receipt), {"schema", "operation", "outcome", "code", "next_action", "observed_at", "change", "item_id", "vault", "mailbox"})
        self.assertEqual((receipt["item_id"], receipt["vault"], receipt["mailbox"]), ("A-1", "work", OTHER))
        self.assertEqual(self.cli.items[("S-1", "A-1")]["alias_mailboxes"], [OTHER])
        self.assertEqual(self.steps(), ["get", "mailboxes", "update", "get"])
        self.assertEqual(self.call_of("update"), cc.build_mailbox_set_argv(EXE, "S-1", "A-1", OTHER))
        self.assertEqual(len(self.cli.writes()), 1)

    def test_an_alias_that_forwards_to_two_mailboxes_ends_with_exactly_one(self):
        self.cli.items[("S-1", "A-1")]["alias_mailboxes"] = [MAILBOX, OTHER]
        receipt, _ = self.move(MAILBOX)
        self.assertEqual((receipt["outcome"], receipt["change"], self.cli.items[("S-1", "A-1")]["alias_mailboxes"]), ("ok", "made", [MAILBOX]))

    def test_an_alias_that_already_forwards_to_exactly_that_mailbox_is_left_alone(self):
        receipt, error = self.move(MAILBOX)
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], receipt["mailbox"], error), ("ok", "none", "none", MAILBOX, False))
        self.assertEqual((receipt["item_id"], receipt["vault"]), ("A-1", "work"))
        self.assertEqual((self.steps(), self.cli.writes()), (["get", "mailboxes"], []))

    def test_a_mailbox_that_is_unknown_unverified_or_only_part_of_another_is_refused_before_the_write(self):
        self.cli.add_mailbox("not-" + MAILBOX)
        cases = (("nobody@example.invalid", "invalid_request"), (UNVERIFIED, "invalid_request"), ("example.invalid", "invalid_request"),
                 (MAILBOX.upper(), "invalid_request"), (MAILBOX, "mailbox_not_unique"))
        self.cli.items[("S-1", "A-1")]["alias_mailboxes"] = [OTHER]
        for mailbox, code in cases:
            with self.subTest(mailbox=mailbox):
                self.cli.calls.clear()
                receipt, error = self.move(mailbox)
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], error), ("denied", code, "none", True))
                self.assertNotIn("mailbox", receipt)
                self.assertEqual((self.steps(), self.cli.writes()), (["get", "mailboxes"], []))
        self.assertEqual(self.cli.items[("S-1", "A-1")]["alias_mailboxes"], [OTHER])

    def test_something_that_is_not_an_active_alias_is_refused_before_the_account_is_asked(self):
        for item in ("L-1", "N-1", "A-3"):
            with self.subTest(item=item):
                self.cli.calls.clear()
                receipt, _ = self.move(OTHER, item)
                self.assertEqual((receipt["code"], receipt["change"], self.steps(), self.cli.writes()), ("field_missing", "none", ["get"], []))

    def test_a_result_that_does_not_show_the_mailbox_is_an_uncertain_write_and_nothing_is_written_again(self):
        self.cli.faults["update"] = reply(UPDATED)  # an answer that fits, but the alias was not changed
        receipt, error = self.move(OTHER)
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], error), ("uncertain_write", "commit_unknown", "unknown", True))
        self.assertEqual((receipt["item_id"], receipt["vault"]), ("A-1", "work"))
        self.assertNotIn("mailbox", receipt)
        self.assertEqual(self.steps(), ["get", "mailboxes", "update", "get"])
        self.assertEqual(len(self.cli.writes()), 1)

    def test_a_result_that_shows_another_or_two_mailboxes_is_not_the_one_asked_for(self):
        for shown in ([MAILBOX], [OTHER, MAILBOX], []):
            with self.subTest(shown=shown):
                self.cli.items[("S-1", "A-1")]["alias_mailboxes"] = [MAILBOX]
                self.cli.on_call = lambda verb, shown=shown: self.cli.items[("S-1", "A-1")].update(alias_mailboxes=shown) if verb == "update" else None
                self.cli.faults["update"] = reply(UPDATED)
                self.assertEqual(self.move(OTHER)[0]["outcome"], "uncertain_write")

    def test_a_write_or_a_read_back_that_fails_is_an_uncertain_write(self):
        for fault in (failed(), ProcessOutcome("timeout", None, b"", b"", True), reply({"ok": True}), reply(dict(UPDATED, count=2)),
                      reply(dict(UPDATED, ids=["S-1/A-2"])), reply(dict(UPDATED, action="created"))):
            with self.subTest(fault=fault):
                self.cli.faults["update"] = fault
                receipt, _ = self.move(OTHER)
                self.assertEqual((receipt["outcome"], receipt["change"], self.cli.items[("S-1", "A-1")]["alias_mailboxes"]), ("uncertain_write", "unknown", [MAILBOX]))
        self.cli.calls.clear()
        self.cli.on_call = lambda verb: self.cli.faults.update(get=failed()) if verb == "update" else None  # the control read fails
        receipt, _ = self.move(OTHER)
        self.assertEqual((receipt["outcome"], receipt["change"], self.steps()), ("uncertain_write", "unknown", ["get", "mailboxes", "update", "get"]))

    def test_the_arguments_are_checked_before_the_backend_is_asked(self):
        for arguments in ({"mailbox": ""}, {"mailbox": 5}, {"mailbox": "a\nb"}, {"title": "t"}, {"prefix": "p"}):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.tool("set_alias_mailbox", dict({"vault": "work", "item_id": "A-1", "mailbox": OTHER}, **arguments))[0]["code"],
                                 "invalid_request")
        self.assertEqual(self.tool("set_alias_mailbox", {"vault": "work", "item_id": "A-1"})[0]["code"], "invalid_request")
        self.assertEqual(self.move(OTHER, reason="")[0]["code"], "invalid_reason")
        self.assertEqual(self.cli.calls, [])


class Permissions(ContactCase):
    """create for a new contact, update for the change of the mailbox, titles for the listing: the vault's existing flags."""

    ARGUMENTS = {"create_alias_contact": {"item_id": "A-1", "email": CONTACT}, "list_alias_contacts": {"item_id": "A-1"},
                 "set_alias_mailbox": {"item_id": "A-1", "mailbox": OTHER}}
    NEEDS = {"create": ("create_alias_contact",), "update": ("set_alias_mailbox",), "titles": ("list_alias_contacts",)}

    def setUp(self):
        super().setUp()
        self.cli.add_mailbox(OTHER)

    def test_each_flag_enables_its_own_tool_and_nothing_else(self):
        for flag, enabled in self.NEEDS.items():
            self.configure(work={"read": [], flag: True})
            for name, arguments in self.ARGUMENTS.items():
                with self.subTest(flag=flag, tool=name):
                    self.cli.calls.clear()
                    self.cli.items[("S-1", "A-1")]["alias_mailboxes"] = [MAILBOX]
                    receipt, _ = self.tool(name, dict(arguments, vault="work"))
                    if name in enabled:
                        self.assertEqual(receipt["outcome"], "ok")
                    else:
                        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"] if "change" in receipt else "none", self.cli.calls),
                                         ("denied", "scope_denied", "none", []))

    def test_no_flag_or_another_vault_means_every_tool_is_refused_before_the_backend(self):
        self.configure(work={"read": [], "search": False})
        for name, arguments in self.ARGUMENTS.items():
            for vault in ("work", "home", "nowhere"):
                if vault == "home" and name == "list_alias_contacts":
                    continue  # `home` has the titles flag, which is what the listing needs
                with self.subTest(tool=name, vault=vault):
                    receipt, error = self.tool(name, dict(arguments, vault=vault))
                    self.assertEqual((receipt["outcome"], receipt["code"], error), ("denied", "scope_denied", True))
        self.assertEqual(self.cli.calls, [])

    def test_the_status_shows_each_new_operation_under_its_own_flag(self):
        for flag, names in (("create", ["alias.contact_create"]), ("update", ["alias.set_mailbox"]), ("titles", ["alias.contact_list"])):
            self.configure(work={"read": [], flag: True})
            scope = self.tool("status", {})[0]["scope"]["work"]["operations"]
            self.assertTrue(all(scope[name]["enabled"] for name in names), (flag, scope))
            self.assertEqual([op for op in scope if op in ("alias.contact_create", "alias.contact_list", "alias.set_mailbox")], names)


class TheAuditLog(ContactCase):
    def test_the_audit_lines_name_the_tool_the_vault_and_the_item_and_no_address_or_title(self):
        self.cli.add_mailbox(OTHER)
        self.contact()
        self.contacts()
        self.move(OTHER)
        self.contact("L-1")
        lines = self.audit()
        self.assertEqual([(l["tool"], l["vault"], l["item_id"], l["outcome"], l["code"]) for l in lines], [
            ("create_alias_contact", "work", "A-1", "ok", "none"), ("list_alias_contacts", "work", "A-1", "ok", "none"),
            ("set_alias_mailbox", "work", "A-1", "ok", "none"), ("create_alias_contact", "work", "L-1", "unavailable", "field_missing")])
        for line in lines:
            self.assertEqual(set(line), {"tool", "vault", "item_id", "outcome", "code", "time"})
        # tearDown also checks the whole file for the contact, the reverse address, the mailboxes, the alias address, the title and any "@"


class AdapterRoles(ContactCase):
    def request(self, role, operation, contract=None, item_id="A-1", **more):
        from protonpass_tools.live import COMMUNITY_CONTRACT

        return PortRequest(contract or COMMUNITY_CONTRACT, role, EXE, "/syn/d1", "S-1", item_id, operation, 1 << 20, 1 << 16, 10.0, "V-1", **more)

    def test_a_step_asked_for_by_another_operation_or_an_unbound_contract_never_starts_a_process(self):
        import dataclasses
        from protonpass_tools.live import COMMUNITY_CONTRACT

        adapter = cc.CommunityAdapter(self.cli)
        unbound = dataclasses.replace(COMMUNITY_CONTRACT, operations=COMMUNITY_CONTRACT.operations - {"alias.contact_create", "alias.contact_list",
                                                                                                   "alias.set_mailbox"})
        email, box = {"email": CONTACT}, {"mailbox": MAILBOX}
        for request in (self.request("contacts", "alias.disable"), self.request("contacts", "alias.list"), self.request("contacts", "alias.contact_list", unbound),
                        self.request("contacts", "alias.contact_list", item_id=""), self.request("contacts", "alias.contact_list", item_id="A/1"),
                        self.request("contact_create", "alias.contact_list", fields=email), self.request("contact_create", "alias.contact_create"),
                        self.request("contact_create", "alias.contact_create", fields={}), self.request("contact_create", "alias.contact_create", fields=box),
                        self.request("contact_create", "alias.contact_create", fields=dict(email, name="x")),
                        self.request("contact_create", "alias.contact_create", fields={"email": "-x@y"}),
                        self.request("contact_create", "alias.contact_create", unbound, fields=email),
                        self.request("mailbox_set", "alias.set_mailbox"), self.request("mailbox_set", "alias.disable", fields=box),
                        self.request("mailbox_set", "alias.set_mailbox", fields=email), self.request("mailbox_set", "alias.set_mailbox", fields={"mailbox": "-x"}),
                        self.request("mailbox_set", "alias.set_mailbox", unbound, fields=box), self.request("alias_get", "alias.contact_list", unbound)):
            with self.subTest(role=request.role, operation=request.selector_id):
                self.assertEqual(cc.CommunityAdapter(self.cli).execute(request).termination, "spawn_failed")
        self.assertEqual(self.cli.calls, [])
        for role, fields in (("contact_create", email), ("mailbox_set", box)):
            result = adapter.execute(self.request(role, {"contact_create": "alias.contact_create", "mailbox_set": "alias.set_mailbox"}[role], unbound,
                                                  fields=fields))
            self.assertEqual(result.dispatch, "not_started")

    def test_a_step_of_its_own_operation_runs(self):
        adapter = cc.CommunityAdapter(self.cli)
        result = adapter.execute(self.request("contact_create", "alias.contact_create", fields={"email": CONTACT}))
        self.assertEqual((result.completion, result.dispatch, result.value), ("qualified_success", "started", {"contact_id": "1"}))
        self.assertNotIn(CONTACT, repr(result))
        result = adapter.execute(self.request("contacts", "alias.contact_create"))
        self.assertEqual((result.completion, [(row["id"], row["email"]) for row in result.value]), ("qualified_success", [("1", CONTACT)]))
        self.cli.add_mailbox(OTHER)
        result = adapter.execute(self.request("mailbox_set", "alias.set_mailbox", fields={"mailbox": OTHER}))
        self.assertEqual((result.completion, result.dispatch, result.item_id), ("qualified_success", "started", None))
        self.assertEqual(self.cli.items[("S-1", "A-1")]["alias_mailboxes"], [OTHER])
        result = adapter.execute(self.request("mailboxes", "alias.set_mailbox"))
        self.assertEqual(result.completion, "qualified_success")


class Uncontained(ContactCase):
    """The real runner never says a process was contained: the new steps are fully validated, so they still count."""

    def setUp(self):
        import dataclasses

        super().setUp()

        class Runner:
            def __init__(self, inner):
                self.inner = inner

            def run(self, spec):
                return dataclasses.replace(self.inner.run(spec), contained=False)

        self.cli.add_mailbox(OTHER)
        self.server.core = self.new_core(runner=Runner(self.cli))

    def test_all_three_tools_work_with_a_runner_that_reports_no_containment(self):
        self.assertEqual(self.contact()[0]["outcome"], "ok")
        self.assertEqual(self.contacts()[0]["outcome"], "ok")
        self.assertEqual(self.move(OTHER)[0]["outcome"], "ok")


if __name__ == "__main__":
    unittest.main()
