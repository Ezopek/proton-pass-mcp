"""Username and email travel on the private secret-frames channel, never in argv (community backend, create and update).

HARNESS ONLY. The real Core and the real community adapter run over tests/support/fake_community_cli.py, which models the SOURCE of the
pinned release v5.1.0-ezop.3 (frames may carry email, note, password and username). The producer's own Go tests
are in the fork tree; this file holds the plugin side. Every value is synthetic: a username or email can itself be an API secret,
so the sentinels below stand for exactly that.
"""

import json
import unittest

from protonpass_tools import community_cli as cc
from protonpass_tools.core import Core
from tests.support import EXE, FOUND, OK, UNCERTAIN_WRITE, HarnessCase, triple, two_vault_config
from tests.support.fake_community_cli import FakeCommunityCli, read_frames, seed_login, seed_note
from tests.test_community import ALL, CommunityCase

USER = "API-TOKEN-AS-USERNAME-SENTINEL-77aa"
MAIL = "api-key-as-email-sentinel-91cd@example.invalid"
TRICKY_USER = "  lead\ttrail \n"
TRICKY_MAIL = "é日@example.invalid \n"
PW = "SYNTHETIC-PASSWORD-SENTINEL-4d1e"
SENTINELS = (USER, MAIL, PW)


class Transport(CommunityCase):
    def tearDown(self):
        try:
            logs = " ".join(r.getMessage() for r in self._log_handler.records)
            argv = "\0".join("\0".join(call[0]) for call in self.cli.calls)
            for secret in SENTINELS + (TRICKY_USER, TRICKY_MAIL):
                self.assertNotIn(secret, logs, "a value that belongs on the private channel is in a log record")
                self.assertNotIn(secret, argv, "a value that belongs on the private channel is in argv")
            self.assertFalse([a for call in self.cli.calls for a in call[0] if a.startswith(("--username", "--email", "--password"))])
        finally:
            super().tearDown()

    def create(self, **fields):
        return self.call("create.login", title="Synthetic title", fields=fields)

    # -- create ----------------------------------------------------------------------------------------------------------------
    def test_create_sends_username_email_and_password_only_as_frames(self):
        receipt = self.create(**{"login.username": USER, "login.email": MAIL, "login.password": PW})
        self.assertEqual((triple(receipt), receipt["change"]), (OK, "made"))
        (argv, stdin), = self.cli.writes()
        self.assertEqual(read_frames(stdin), {"username": USER, "email": MAIL, "password": PW})
        self.assertEqual(argv, (EXE, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=Synthetic title",
                                "--secret-frames=-", "--output=json"))
        item = self.cli.items[("S-1", receipt["item_id"])]
        self.assertEqual((item["username"], item["email"], item["password"]), (USER, MAIL, PW))
        self.assertNotIn(USER, json.dumps(receipt) + MAIL)

    def test_values_are_stored_exactly_with_their_whitespace_and_unicode(self):
        receipt = self.create(**{"login.username": TRICKY_USER, "login.email": TRICKY_MAIL})
        self.assertEqual(receipt["change"], "made")
        (_, stdin), = self.cli.writes()
        self.assertEqual(read_frames(stdin), {"username": TRICKY_USER, "email": TRICKY_MAIL})
        item = self.cli.items[("S-1", receipt["item_id"])]
        self.assertEqual((item["username"], item["email"]), (TRICKY_USER, TRICKY_MAIL))  # nothing trimmed, nothing re-encoded

    def test_only_a_username_or_only_an_email_is_a_frames_create_too(self):
        for fields in ({"login.username": USER}, {"login.email": MAIL}):
            with self.subTest(fields=sorted(fields)):
                self.cli.calls.clear()
                self.assertEqual(self.create(**fields)["change"], "made")
                (argv, stdin), = self.cli.writes()
                self.assertIn("--secret-frames=-", argv)
                self.assertEqual(len(read_frames(stdin)), 1)

    def test_a_create_without_any_secret_value_still_sends_no_stdin_and_no_frames_flag(self):
        self.assertEqual(self.create()["change"], "made")
        (argv, stdin), = self.cli.writes()
        self.assertEqual((stdin, "--secret-frames=-" in argv), (b"", False))  # the legacy shape is unchanged when frames are not used

    def test_an_explicitly_empty_username_or_email_is_the_same_as_an_absent_one(self):
        receipt = self.create(**{"login.username": "", "login.email": "", "login.password": PW})
        self.assertEqual(receipt["change"], "made")
        (_, stdin), = self.cli.writes()
        self.assertEqual(read_frames(stdin), {"password": PW})
        item = self.cli.items[("S-1", receipt["item_id"])]
        self.assertNotIn("username", item)
        self.assertNotIn("email", item)

    def test_a_note_create_cannot_carry_a_login_identity(self):
        receipt = self.call("create.note", title="n", fields={"login.username": USER})
        self.assertEqual(receipt["outcome"], "denied")
        self.assertEqual(self.cli.calls, [])

    # -- update ----------------------------------------------------------------------------------------------------------------
    def test_update_changes_exactly_the_named_login_fields_and_keeps_every_other(self):
        for fields in ({"login.username": USER}, {"login.email": MAIL}, {"login.username": USER, "login.email": MAIL},
                       {"login.username": TRICKY_USER, "login.email": TRICKY_MAIL, "login.password": PW}):
            with self.subTest(fields=sorted(fields)):
                self.cli.items[("S-1", "L-1")] = dict(seed_login("S-1", "L-1"))
                self.cli.calls.clear()
                before = self.snapshot(self.cli.items[("S-1", "L-1")])
                receipt = self.call("update.login", item_id="L-1", fields=fields)
                self.assertEqual((triple(receipt), receipt["change"]), (OK, "made"))
                self.assertEqual(self.cli.verbs, ["vaults", "get", "update"])
                (argv, stdin), = self.cli.writes()
                names = {"login.username": "username", "login.email": "email", "login.password": "password"}
                self.assertEqual(read_frames(stdin), {names[k]: v for k, v in fields.items()})
                self.assertEqual(argv, (EXE, "pass", "items", "update", "--secret-frames=-", "--output=json", "--", "S-1/L-1"))
                after = self.snapshot(self.cli.items[("S-1", "L-1")])
                self.assertEqual(after.pop("revision"), before.pop("revision") + 1)
                for key in {names[k] for k in fields}:
                    self.assertEqual(after.pop(key), fields[{v: k for k, v in names.items()}[key]])
                    before.pop(key)
                self.assertEqual(after, before)  # note, totp, urls, passkeys, attachments, colliding custom fields: untouched

    def test_update_of_the_identity_is_refused_for_a_note_before_any_write(self):
        receipt = self.call("update.login", item_id="N-1", fields={"login.username": USER})
        self.assertEqual((receipt["outcome"], receipt["change"]), ("unavailable", "none"))
        self.assertEqual(self.cli.writes(), [])

    def test_update_still_refuses_an_empty_value_and_foreign_fields_before_any_process(self):
        for operation, fields in (("update.login", {"login.username": ""}), ("update.login", {"login.email": ""}),
                                  ("update.login", {"note.body": "x"}), ("update.note", {"login.username": USER}),
                                  ("update.login", {}), ("update.login", {"login.totp": "x"})):
            with self.subTest(operation=operation, fields=sorted(fields)):
                receipt = self.call(operation, item_id="L-1", fields=fields)
                self.assertIn(receipt["outcome"], ("unavailable", "denied"))
                self.assertEqual(receipt["change"], "none")
        self.assertEqual(self.cli.calls, [])

    def test_an_unproved_identity_update_is_uncertain_after_one_attempt_and_leaks_nothing(self):
        from protonpass_tools.pass_cli import ProcessOutcome

        self.cli.faults["update"] = ProcessOutcome("exited", 1, b"", b"nope " + USER.encode(), False)
        receipt = self.call("update.login", item_id="L-1", fields={"login.username": USER})
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), UNCERTAIN_WRITE[:2] + ("unknown",))
        self.assertEqual(self.cli.verbs, ["vaults", "get", "update"])
        self.assertNotIn(USER, json.dumps(receipt))

    # -- an older CLI cannot leak: it refuses the frame ------------------------------------------------------------------
    def test_a_producer_that_does_not_know_the_new_frames_fails_closed_without_putting_the_value_in_argv(self):
        self.cli.frames_carry_identity = False  # a CLI before the extension
        receipt = self.create(**{"login.username": USER})
        self.assertEqual((receipt["outcome"], receipt["change"]), ("uncertain_write", "unknown"))
        self.assertEqual(len(self.cli.writes()), 1)  # one attempt, never retried and never re-sent another way
        self.assertEqual(self.cli.items.keys(), {("S-1", "L-1"), ("S-1", "N-1"), ("S-2", "X-1")})  # nothing created


class Shapes(HarnessCase):
    def test_the_adapter_can_no_longer_express_a_username_or_email_flag(self):
        for argv in (
            (EXE, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--username=u", "--output=json"),
            (EXE, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--email=e@example.invalid", "--output=json"),
            (EXE, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--username=u", "--secret-frames=-", "--output=json"),
            (EXE, "pass", "items", "update", "--secret-frames=-", "--username=u", "--output=json", "--", "S-1/L-1"),
            (EXE, "pass", "items", "update", "--email=e", "--secret-frames=-", "--output=json", "--", "S-1/L-1"),
        ):
            with self.subTest(argv=argv):
                self.assertFalse(cc.argv_allowed(argv, EXE))
        with self.assertRaises(TypeError):
            cc.build_create_argv(EXE, "login", "S-1", "T", username="u")
        with self.assertRaises(TypeError):
            cc.build_create_argv(EXE, "login", "S-1", "T", email="e")
        self.assertTrue(cc.argv_allowed(cc.build_create_argv(EXE, "login", "S-1", "T", frames=True), EXE))

    def test_the_frames_writer_knows_the_four_fields_and_still_refuses_the_rest(self):
        data = cc.encode_frames({"username": USER, "email": MAIL, "password": PW, "note": "n"})
        self.assertEqual(read_frames(data), {"username": USER, "email": MAIL, "password": PW, "note": "n"})
        self.assertEqual(cc.encode_frames({"username": "é"}), b"secret-frames/1\nusername:2\n\xc3\xa9\n")
        for bad in ({"username": ""}, {"email": ""}, {"Username": "x"}, {"totp-uri": "x"}, {"name": "x"}, {"username": b"x"}):
            with self.assertRaises(cc.FrameError):
                cc.encode_frames(bad)


class Documentation(HarnessCase):
    def test_the_write_docstring_says_transport_is_backend_specific_and_names_what_is_in_argv(self):
        doc = Core._write.__doc__
        self.assertNotIn("travels only in\n        the in-memory port request", doc)
        for phrase in ("backend", "community", "title", "command-line argument"):
            self.assertIn(phrase, doc.lower())


if __name__ == "__main__":
    unittest.main()
