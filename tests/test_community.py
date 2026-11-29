"""The community proton-cli backend (`live_backend` = community-proton-cli-v5.6.0-ezop.1) through the real Core and the real adapter over a
fake CLI process runner.

HARNESS ONLY. The fake follows the source reading of the pinned release v5.6.0-ezop.1 (see tests/support/fake_community_cli.py); nothing
here shows what the released CLI prints, accepts or preserves against an account, and no account, session or network is involved. The official backend's
tests (test_adapter, test_note, test_read, test_write, test_live) are unchanged and still pin that backend.
"""

import dataclasses
import json
import os
import platform
import sys
import types
import unittest

from protonpass_tools import community_cli as cc
from protonpass_tools import live
from protonpass_tools.contracts import PortRequest
from protonpass_tools.core import Core
from protonpass_tools.pass_cli import ProcessOutcome, ProcessSpec
from tests.support import (
    COVERAGE, COVERAGE_ONE_TITLE, EXE, FIELD_MISSING, FOUND, SCOPE_FAIL, UNCERTAIN_WRITE, UPSTREAM, HarnessCase, two_vault_config,
)
from tests.support.tool_table import build_tools
from tests.support.fake_community_cli import FakeCommunityCli, read_frames, seed_login, seed_note

PW = "SYNTHETIC-PASSWORD-SENTINEL-4d1e"
NOTE = "SYNTHETIC-NOTE-SENTINEL-8a07"
TRICKY_PASSWORD = "  lead\x00and trail\t\n"
TRICKY_NOTE = "\n  multi\r\nline é日\U0001F510\n\n"
VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "support", "secret-frames-vectors.json")
ALL = {"create": True, "update": True}


class CommunityCase(HarnessCase):
    def setUp(self):
        super().setUp()
        self.cli = FakeCommunityCli(EXE)
        self.cli.add_vault("S-1", "V-1")
        self.cli.add_vault("S-2", "V-2")
        self.login = self.cli.add_item(seed_login("S-1", "L-1"))
        self.note = self.cli.add_item(seed_note("S-1", "N-1"))
        self.cli.add_item(seed_login("S-2", "X-1"))
        self.write_config(two_vault_config(work_titles=True, work_read=("login.password", "note.body"), work_write=ALL,
                                           home_read=("login.password",)))
        self.core = self.new_core()

    def new_core(self, runner=None, **contract_overrides):
        contract = dataclasses.replace(live.COMMUNITY_CONTRACT, platform_pin=(sys.platform, platform.machine()), **contract_overrides)
        return Core(host_identity=live.COMMUNITY_HOST, config_locator=self.config_path,
                    port=cc.CommunityAdapter(runner or self.cli), contracts=(contract,))

    def call(self, operation, **args):
        if operation != "discover":  # discovery names its vaults in a list
            args.setdefault("vault", "work")
        return self.core.call(operation, args, title_check=False)  # a read here is the value read; the titled read is in test_read_title

    def snapshot(self, doc):
        return json.loads(json.dumps(doc, sort_keys=True))

    def spec(self, argv, stdin=b""):
        return ProcessSpec(argv, "/syn/d1", 1 << 20, 1 << 16, 10.0, stdin=stdin)

    def tearDown(self):
        try:
            secrets = [PW, NOTE, TRICKY_PASSWORD, TRICKY_NOTE]
            shown = " ".join(" ".join(argv) for argv, _ in self.cli.calls) + " ".join(r.getMessage() for r in self._log_handler.records)
            for secret in secrets:
                self.assertNotIn(secret, shown, "a secret is in argv or a log record")
            for argv, _ in self.cli.calls:  # argv never carries a value that belongs on stdin
                self.assertNotIn("--note", argv)
                self.assertFalse([a for a in argv if a.startswith(("--password", "--note=", "--secret-file"))], argv)
        finally:
            super().tearDown()


# ------------------------------------------------------------------------------------------------------------------------------
class FrameEncoding(HarnessCase):
    def test_every_accepted_vector_is_reproduced_byte_for_byte_and_read_back_by_the_fake_cli(self):
        with open(VECTORS, encoding="utf-8") as handle:
            vectors = json.load(handle)
        self.assertGreaterEqual(len(vectors), 40)
        for vector in vectors:
            raw = bytes.fromhex(vector["input_hex"])
            with self.subTest(vector["name"]):
                got = read_frames(raw)
                if vector["ok"]:
                    fields = {k: bytes.fromhex(v).decode("utf-8") for k, v in vector["fields_hex"].items()}
                    self.assertEqual(got, fields)
                    self.assertEqual(cc.encode_frames(fields), raw)
                else:
                    self.assertIsNone(got)

    def test_values_are_never_trimmed_and_the_length_is_the_byte_length(self):
        data = cc.encode_frames({"password": TRICKY_PASSWORD, "note": TRICKY_NOTE})
        self.assertEqual(read_frames(data), {"password": TRICKY_PASSWORD, "note": TRICKY_NOTE})
        self.assertEqual(cc.encode_frames({"note": "é\U0001F510"}), b"secret-frames/1\nnote:6\n\xc3\xa9\xf0\x9f\x94\x90\n")

    def test_what_the_cli_would_refuse_is_refused_before_a_process_without_echoing_it(self):
        bad = [None, {}, [], {"password": ""}, {"note": ""}, {"password": b"x"}, {"password": 5}, {"totp-uri": "x"}, {"token": "x"},
               {5: "x", "note": "n"}, {"password": PW + "\ud800"}, {"note": "x" * (cc.MAX_FRAME_BYTES + 1)}]
        for fields in bad:
            with self.subTest(fields=repr(fields)[:40]):
                with self.assertRaises(cc.FrameError) as ctx:
                    cc.encode_frames(fields)
                self.assertNotIn(PW, str(ctx.exception))


class ArgvShapes(HarnessCase):
    def spec(self, argv, stdin=b""):
        return ProcessSpec(argv, "/syn/d1", 1 << 20, 1 << 16, 10.0, stdin=stdin)

    def test_the_builders_make_only_shapes_the_runner_profile_allows(self):
        for argv in (cc.build_vaults_argv(EXE), cc.build_list_argv(EXE, "S-1"), cc.build_get_argv(EXE, "S-1", "L-1"),
                     cc.build_update_argv(EXE, "S-1", "L-1"), cc.build_create_argv(EXE, "note", "S-1", "T"),
                     cc.build_create_argv(EXE, "login", "S-1", "T", frames=True),  # CHANGED: username/email are frames, not argv
                     cc.build_get_argv(EXE, "-lead_dash==", "-item_id==")):
            with self.subTest(argv=argv):
                self.assertTrue(cc.PROFILE.argv_allowed(argv, EXE))
                self.assertTrue(all(type(part) is str for part in argv))

    def test_the_profile_refuses_everything_else(self):
        ok = cc.build_get_argv(EXE, "S-1", "L-1")
        bad = [
            (EXE,), ok[:-1], ok + ("--extra",), ("/other",) + ok[1:], list(ok),
            (EXE, "pass", "items", "get", "--output=yaml", "--", "S-1/L-1"), (EXE, "pass", "items", "get", "--output=json", "S-1/L-1"),
            (EXE, "pass", "items", "get", "--output=json", "--", "S-1/L/1"), (EXE, "pass", "items", "get", "--output=json", "--", "S-1"),
            (EXE, "pass", "items", "get", "--output=json", "--", "S 1/L-1"), (EXE, "pass", "items", "trash", "--", "S-1/L-1"),
            (EXE, "pass", "items", "list", "--vault=S-1", "--output=json"), (EXE, "pass", "items", "list", "--vault=S-1", "--limit=5", "--output=json"),
            (EXE, "pass", "vaults", "list", "--output=json", "--all"), (EXE, "pass", "items", "export"), (EXE, "account", "login"),
            (EXE, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--note=x", "--output=json"),
            (EXE, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--password=x", "--output=json"),
            (EXE, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T", "--secret-file=password=-", "--output=json"),
            (EXE, "pass", "items", "create", "--type=note", "--vault=S-1", "--name=T", "--username=u", "--output=json"),
            (EXE, "pass", "items", "create", "--type=card", "--vault=S-1", "--name=T", "--output=json"),
            (EXE, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=T\nx", "--output=json"),
            (EXE, "pass", "items", "create", "--type=login", "--vault=S-1", "--name=", "--output=json"),
            (EXE, "pass", "items", "update", "--output=json", "--", "S-1/L-1"),
            (EXE, "pass", "items", "update", "--secret-frames=-", "--note=x", "--output=json", "--", "S-1/L-1"),
        ]
        for argv in bad:
            with self.subTest(argv=repr(argv)[:90]):
                self.assertFalse(cc.PROFILE.argv_allowed(argv, EXE))

    def test_the_builders_refuse_what_the_profile_would_refuse(self):
        for call in (lambda: cc.build_get_argv(EXE, "S/1", "L-1"), lambda: cc.build_get_argv(EXE, "S-1", ""),
                     lambda: cc.build_create_argv(EXE, "login", "S-1", "T\x00"), lambda: cc.build_create_argv(EXE, "card", "S-1", "T"),
                     lambda: cc.build_create_argv(EXE, "login", "S-1", "T\nx"), lambda: cc.build_create_argv(EXE, "login", "S-1", "")):
            with self.assertRaises(ValueError):
                call()

    def test_stdin_is_allowed_only_for_the_two_shapes_that_name_the_frames_flag_and_is_bounded(self):
        with_frames = cc.build_update_argv(EXE, "S-1", "L-1")
        without = cc.build_get_argv(EXE, "S-1", "L-1")
        self.assertTrue(cc.PROFILE.stdin_fits(self.spec(with_frames, b"x"), EXE))
        self.assertFalse(cc.PROFILE.stdin_fits(self.spec(with_frames, b""), EXE))
        self.assertFalse(cc.PROFILE.stdin_fits(self.spec(with_frames, b"x" * (cc.MAX_FRAME_BYTES + 1)), EXE))
        self.assertFalse(cc.PROFILE.stdin_fits(self.spec(without, b"x"), EXE))
        self.assertTrue(cc.PROFILE.stdin_fits(self.spec(without, b""), EXE))
        no_frames = cc.build_create_argv(EXE, "note", "S-1", "T")
        self.assertTrue(cc.PROFILE.stdin_fits(self.spec(no_frames, b""), EXE))
        self.assertFalse(cc.PROFILE.stdin_fits(self.spec(no_frames, b"x"), EXE))

    def test_the_child_environment_is_the_session_directory_and_fixed_constants_only(self):
        env = cc.PROFILE.environment("/syn/d1")
        self.assertEqual(env["HOME"], "/syn/d1")
        self.assertEqual(env["XDG_CONFIG_HOME"], "/syn/d1")
        self.assertIn("PROTON_NO_INPUT", env)
        self.assertEqual(set(env), {"HOME", "XDG_CONFIG_HOME", "PROTON_NO_INPUT", "PROTON_NO_LOG", "PROTON_NO_UPDATE_CHECK",
                                    "PROTON_LOG_LEVEL"})  # no diagnostic file, no update check (producer: config.go present())


# ------------------------------------------------------------------------------------------------------------------------------
class Reads(CommunityCase):
    def test_the_login_password_is_returned_exactly_and_a_colliding_custom_field_is_never_used(self):
        self.login["password"] = TRICKY_PASSWORD
        receipt = self.call("read.login", item_id="L-1", field="login.password")
        self.assertEqual((receipt["outcome"], receipt["code"]), ("ok", "none"))
        self.assertEqual(receipt["value"], TRICKY_PASSWORD)
        self.assertEqual([a[3] for a, _ in self.cli.calls if a[2] == "items"], ["get"])

    def test_an_empty_password_is_an_empty_value_not_a_fallback_to_a_custom_field(self):
        self.login["password"] = ""
        receipt = self.call("read.login", item_id="L-1", field="login.password")
        self.assertEqual((receipt["outcome"], receipt["value"]), ("ok", ""))

    def test_the_login_username_and_email_are_each_returned_alone_through_the_same_read_path(self):
        self.write_config(two_vault_config(work_titles=True, work_read=("login.username", "login.email"), work_write=ALL))
        self.login["username"], self.login["email"] = " user name\n", "mail@example.invalid"
        self.login["fields"].append({"name": "username", "value": "custom-colliding-username", "type": "text"})
        for selector, expected in (("login.username", " user name\n"), ("login.email", "mail@example.invalid")):
            with self.subTest(selector=selector):
                del self.cli.calls[:]
                receipt = self.call("read.login", item_id="L-1", field=selector)
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["value"]), ("ok", "none", expected))
                self.assertEqual([a[3] for a, _ in self.cli.calls if a[2] == "items"], ["get"])
                self.assertNotIn("old-password", json.dumps(receipt))

    def test_an_absent_or_empty_username_or_email_is_an_empty_value_never_another_fields(self):
        self.write_config(two_vault_config(work_titles=True, work_read=("login.username", "login.email"), work_write=ALL))
        del self.login["username"]  # the CLI omits an empty string
        self.login["email"] = ""
        for selector in ("login.username", "login.email"):
            with self.subTest(selector=selector):
                receipt = self.call("read.login", item_id="L-1", field=selector)
                self.assertEqual((receipt["outcome"], receipt["value"]), ("ok", ""))

    def test_a_username_or_email_that_is_not_text_is_a_schema_mismatch_and_releases_nothing(self):
        self.write_config(two_vault_config(work_titles=True, work_read=("login.username", "login.email"), work_write=ALL))
        for selector, key in (("login.username", "username"), ("login.email", "email")):
            with self.subTest(selector=selector):
                self.login[key] = ["not", "text"]
                receipt = self.call("read.login", item_id="L-1", field=selector)
                self.assertEqual(receipt["code"], "schema_mismatch")
                self.assertNotIn("value", receipt)

    def test_the_username_and_email_need_their_own_read_permission_and_the_login_type(self):
        for selector in ("login.username", "login.email"):  # the setUp grant lists the password and the note body only
            with self.subTest(selector=selector):
                receipt = self.call("read.login", item_id="L-1", field=selector)
                self.assertEqual(receipt["code"], "scope_denied")
                self.assertNotIn("value", receipt)
        self.assertEqual(self.cli.calls, [])
        self.write_config(two_vault_config(work_titles=True, work_read=("login.username", "login.email"), work_write=ALL))
        for selector in ("login.username", "login.email"):
            receipt = self.call("read.login", item_id="N-1", field=selector)
            self.assertEqual((receipt["outcome"], receipt["code"]), FIELD_MISSING[:2])
            self.assertNotIn("value", receipt)

    def test_the_note_body_is_returned_exactly_untrimmed(self):
        self.note["note"] = TRICKY_NOTE
        receipt = self.call("read.note", item_id="N-1")
        self.assertEqual((receipt["outcome"], receipt["value"]), ("ok", TRICKY_NOTE))

    def test_a_wrong_type_is_field_missing_and_releases_nothing(self):
        for operation, args, item in (("read.login", {"field": "login.password"}, "N-1"), ("read.note", {}, "L-1")):
            with self.subTest(operation=operation):
                receipt = self.call(operation, item_id=item, **args)
                self.assertEqual((receipt["outcome"], receipt["code"]), FIELD_MISSING[:2])
                self.assertNotIn("value", receipt)

    def test_an_item_of_another_share_is_refused_before_any_value_leaves(self):
        self.cli.items[("S-1", "L-1")]["share_id"] = "S-2"
        receipt = self.call("read.login", item_id="L-1", field="login.password")
        self.assertEqual((receipt["outcome"], receipt["code"]), SCOPE_FAIL[:2])
        self.assertNotIn("value", receipt)

    def test_a_vault_whose_id_is_not_the_configured_share_is_refused_before_the_item_is_even_requested(self):
        self.cli.vaults[0]["vault_id"] = "V-OTHER"
        receipt = self.call("read.login", item_id="L-1", field="login.password")
        self.assertEqual((receipt["outcome"], receipt["code"]), SCOPE_FAIL[:2])
        self.assertEqual(self.cli.verbs, ["vaults"])

    def test_a_malformed_item_is_a_schema_mismatch_and_a_failing_cli_is_upstream_unavailable(self):
        self.login["surprise"] = "x"  # a key the closed schema does not know
        self.assertEqual(self.call("read.login", item_id="L-1", field="login.password")["code"], "schema_mismatch")
        del self.login["surprise"]
        self.cli.faults["get"] = ProcessOutcome("exited", 1, b"", b"boom " + PW.encode(), False)
        receipt = self.call("read.login", item_id="L-1", field="login.password")
        self.assertEqual((receipt["outcome"], receipt["code"]), UPSTREAM[:2])
        self.assertNotIn(PW, json.dumps(receipt))

    def test_the_producers_skipped_count_does_not_stop_a_read_but_an_unknown_key_still_does(self):
        # producer: ui.withSkipped appends "skipped":N to a record that could not read all of its parts (e.g. an attachment)
        self.login["skipped"] = 2
        self.assertEqual(self.call("read.login", item_id="L-1", field="login.password")["value"], "old-password")
        self.login["skipped"] = "2"
        self.assertEqual(self.call("read.login", item_id="L-1", field="login.password")["code"], "schema_mismatch")

    def test_the_read_permission_still_decides(self):
        self.write_config(two_vault_config(work_titles=True, work_read=("note.body",), work_write=ALL))
        receipt = self.call("read.login", item_id="L-1", field="login.password")
        self.assertEqual(receipt["code"], "scope_denied")
        self.assertEqual(self.cli.calls, [])


class Discovery(CommunityCase):
    def test_enumeration_of_a_non_empty_listing_is_complete_for_active_items_and_lists_the_vault_ids_the_core_expects(self):
        # CHANGED by the search/delete slice: contract v2 covers the active state from the producer's listing code (a source reading)
        receipt = self.call("discover", mode="enumerate", vaults=["work"], projection="id_type", limit=50)
        self.assertEqual((receipt["outcome"], receipt["code"]), FOUND[:2])
        self.assertEqual({(m["id"], m["type"]) for m in receipt["matches"]}, {("L-1", "login"), ("N-1", "note")})
        self.assertTrue(receipt["coverage"]["complete"])
        self.assertEqual(self.cli.verbs, ["vaults", "list"])

    def test_an_empty_item_listing_is_complete_only_without_partial_marks_and_a_malformed_one_is_refused(self):
        def enumerate_work():
            return self.call("discover", mode="enumerate", vaults=["work"], projection="id_type", limit=50)

        for key in [k for k in self.cli.items if k[0] == "S-1"]:
            del self.cli.items[key]
        for extra in ({}, {"has_more": False, "limited": False, "skipped": 0, "total": 0}):
            with self.subTest(extra=extra):
                self.cli.list_extra = extra
                receipt = enumerate_work()
                self.assertEqual((receipt["matches"], receipt["coverage"]["complete"]), ([], True))
        for extra in ({"skipped": 1}, {"has_more": True}, {"limited": True}, {"total": 4}):
            with self.subTest(extra=extra):
                self.cli.list_extra = extra
                receipt = enumerate_work()
                self.assertEqual((receipt["code"], receipt["matches"], receipt["coverage"]["complete"]), ("coverage_unknown", [], False))
        self.cli.list_extra = {}
        for name, doc in {"count mismatch": {"items": [], "count": 1}, "unknown key": {"items": [], "count": 0, "extra": 1},
                          "skipped not an int": {"items": [], "count": 0, "skipped": "1"}, "no items key": {"count": 0}}.items():
            with self.subTest(malformed=name):
                self.cli.faults["list"] = ProcessOutcome("exited", 0, json.dumps(doc).encode(), b"", True)
                receipt = enumerate_work()
                self.assertFalse(receipt["coverage"]["complete"])
                self.assertNotIn(receipt["outcome"], ("found", "not_found"))

    def test_an_exact_id_and_a_unique_exact_title_are_found_and_titles_are_withheld_unless_asked(self):
        found = self.call("discover", mode="item_id_exact", vaults=["work"], projection="id_type", query="L-1", limit=2)
        self.assertEqual((found["outcome"], found["code"]), FOUND[:2])
        titled = self.call("discover", mode="title_exact", vaults=["work"], projection="id_type_title", query="Synthetic note", limit=2)
        self.assertEqual((titled["outcome"], titled["code"], titled["next_action"]), FOUND)  # CHANGED: complete coverage, one identity
        self.assertEqual(titled["matches"], [{"vault": "work", "id": "N-1", "type": "note", "title": "Synthetic note"}])
        self.assertNotIn("title", found["matches"][0])

    def test_a_vault_mapping_mismatch_stops_discovery_before_any_listing(self):
        self.cli.vaults[0]["share_id"] = "S-9"
        receipt = self.call("discover", mode="enumerate", vaults=["work"], projection="id_type", limit=50)
        self.assertNotIn(receipt["outcome"], ("found", "incomplete", "ok"))
        self.assertEqual(self.cli.verbs, ["vaults"])

    def test_a_row_of_another_share_is_a_scope_failure_and_trashed_items_are_not_invented(self):
        self.cli.items[("S-1", "L-1")]["state"] = 2
        receipt = self.call("discover", mode="enumerate", vaults=["work"], projection="id_type", limit=50)
        self.assertEqual([m["id"] for m in receipt["matches"]], ["N-1"])
        self.cli.items[("S-1", "N-1")]["share_id"] = "S-2"
        self.assertEqual(self.call("discover", mode="enumerate", vaults=["work"], projection="id_type", limit=50)["code"], "scope_denied")


# ------------------------------------------------------------------------------------------------------------------------------
class Creates(CommunityCase):
    def test_a_login_create_sends_password_and_username_on_stdin_as_exact_frames_and_returns_the_id(self):
        receipt = self.call("create.login", title="New login", fields={"login.username": "u@example.invalid", "login.password": TRICKY_PASSWORD})
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), ("ok", "none", "made"))
        self.assertEqual((receipt["item_id"], receipt["vault"], receipt["binding"]), ("C-1", "work", "requested"))
        (argv, stdin), = self.cli.writes()
        self.assertEqual(read_frames(stdin), {"password": TRICKY_PASSWORD, "username": "u@example.invalid"})  # CHANGED: the username is a frame
        self.assertIn("--name=New login", argv)
        self.assertFalse([a for a in argv if a.startswith("--username")])  # and no longer an argv token
        stored = self.cli.items[("S-1", "C-1")]
        self.assertEqual((stored["password"], stored["name"], stored["type"]), (TRICKY_PASSWORD, "New login", "login"))
        self.assertNotIn(TRICKY_PASSWORD, json.dumps(receipt))

    def test_a_note_create_sends_the_body_exactly_and_it_reads_back_exactly(self):
        receipt = self.call("create.note", title="New note", fields={"note.body": TRICKY_NOTE})
        self.assertEqual(receipt["change"], "made")
        (argv, stdin), = self.cli.writes()
        self.assertEqual(read_frames(stdin), {"note": TRICKY_NOTE})
        back = self.call("read.note", item_id=receipt["item_id"])
        self.assertEqual(back["value"], TRICKY_NOTE)

    def test_a_create_without_secret_values_sends_no_stdin_at_all(self):
        receipt = self.call("create.login", title="Only a title", fields={})
        self.assertEqual(receipt["change"], "made")
        (argv, stdin), = self.cli.writes()
        self.assertEqual(stdin, b"")
        self.assertNotIn("--secret-frames=-", argv)

    def test_the_vault_mapping_is_verified_before_a_create_and_a_mismatch_writes_nothing(self):
        self.cli.vaults[0]["vault_id"] = "V-OTHER"
        receipt = self.call("create.login", title="T", fields={"login.password": PW})
        self.assertEqual(receipt["change"], "none")
        self.assertEqual(self.cli.writes(), [])
        self.assertEqual(self.cli.verbs, ["vaults"])

    def test_an_unproved_create_is_uncertain_and_is_never_retried(self):
        for name, outcome in {
            "exit 1": ProcessOutcome("exited", 1, b"", b"nope " + PW.encode(), False),
            "timeout": ProcessOutcome("timeout", None, b"", b"", False),
            "short stdin": ProcessOutcome("exited", 0, b'{"action":"created"}\n', b"", False, stdin_written=False),
        }.items():
            with self.subTest(name):
                self.cli.calls.clear()
                self.cli.faults["create"] = outcome
                receipt = self.call("create.login", title="T", fields={"login.password": PW})
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), UNCERTAIN_WRITE[:2] + ("unknown",))
                self.assertEqual(self.cli.verbs, ["vaults", "create"])
                self.assertNotIn(PW, json.dumps(receipt))

    def test_an_exit_zero_whose_output_names_another_share_is_uncertain_and_claims_no_id(self):
        self.cli.faults["create"] = ProcessOutcome("exited", 0, json.dumps(
            {"action": "created", "count": 1, "dry_run": False, "ids": ["S-2/ZZ"], "kind": "item"}).encode() + b"\n", b"", False)
        receipt = self.call("create.note", title="T", fields={"note.body": NOTE})
        self.assertEqual(receipt["outcome"], "uncertain_write")
        self.assertNotIn("item_id", receipt)

    def result(self, **overrides):
        doc = {"action": "created", "count": 1, "dry_run": False, "ids": ["S-1/ZZ-9"], "kind": "item", "type": "note", "name": "T"}
        doc.update(overrides)
        return ProcessOutcome("exited", 0, (json.dumps({k: v for k, v in doc.items() if v is not None}, indent=2) + "\n").encode(), b"", True)

    def test_exit_zero_proves_a_create_only_together_with_the_producers_own_result_object(self):
        # producer: kit.Create -> ui.Result prints {"action","count","dry_run","ids",...} only after the service call returned
        self.cli.faults["create"] = self.result()
        receipt = self.call("create.note", title="T", fields={"note.body": NOTE})
        self.assertEqual((receipt["outcome"], receipt["change"], receipt["item_id"]), ("ok", "made", "ZZ-9"))  # positive control
        bad = {"not json": ProcessOutcome("exited", 0, b"created\n", b"", True), "empty output": ProcessOutcome("exited", 0, b"", b"", True),
               "empty object": ProcessOutcome("exited", 0, b"{}\n", b"", True), "no dry_run key": self.result(dry_run=None),
               "dry run": self.result(dry_run=True), "another action": self.result(action="updated"), "count 2": self.result(count=2),
               "two ids": self.result(ids=["S-1/A", "S-1/B"]), "no ids": self.result(ids=[]), "another share": self.result(ids=["S-2/ZZ"]),
               "no item": self.result(ids=["S-1/"]), "unknown key": self.result(surprise=1),
               "text format": ProcessOutcome("exited", 0, b"S-1/ZZ-9\n", b"", True)}
        for name, outcome in bad.items():
            with self.subTest(name):
                self.cli.calls.clear()
                self.cli.faults["create"] = outcome
                receipt = self.call("create.note", title="T", fields={"note.body": NOTE})
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), UNCERTAIN_WRITE[:2] + ("unknown",))
                self.assertNotIn("item_id", receipt)
                self.assertEqual(self.cli.verbs, ["vaults", "create"])  # one attempt, never retried

    def test_an_explicitly_empty_create_value_is_the_same_item_as_an_absent_one_and_nothing_is_dropped(self):
        # reachability: the Core hands an explicitly empty value to the port (the official backend sends it as an empty template value)
        from protonpass_tools.contracts import PortResult
        from tests.support import ScriptedPort

        probe = ScriptedPort(PortResult("qualified_success", "exited", True, 0, 0, item_id="X"))
        contract = dataclasses.replace(live.COMMUNITY_CONTRACT, platform_pin=(sys.platform, platform.machine()))
        core = Core(host_identity=live.COMMUNITY_HOST, config_locator=self.config_path, port=probe, contracts=(contract,))
        core.call("create.login", {"vault": "work", "title": "T", "fields": {"login.password": "", "login.username": ""}})
        self.assertEqual(probe.requests[0].fields, {"login.password": "", "login.username": ""})
        # outcome: an item with an empty password and no frames at all, exactly what an omitted field creates
        for fields in ({"login.password": ""}, {}):
            self.cli.calls.clear()
            receipt = self.call("create.login", title="T", fields=fields)
            self.assertEqual(receipt["change"], "made")
            stored = self.cli.items[("S-1", receipt["item_id"])]
            self.assertEqual((stored["password"], stored["note"]), ("", ""))
            (argv, stdin), = self.cli.writes()
            self.assertEqual((stdin, "--secret-frames=-" in argv), (b"", False))
        receipt = self.call("create.note", title="T", fields={"note.body": ""})
        self.assertEqual((receipt["change"], self.cli.items[("S-1", receipt["item_id"])]["note"]), ("made", ""))

    def test_a_whitespace_only_secret_is_not_empty_and_is_sent_exactly(self):
        for fields, key in (({"login.password": " \n\t"}, "password"),):
            self.cli.calls.clear()
            receipt = self.call("create.login", title="T", fields=fields)
            self.assertEqual(receipt["change"], "made")
            (argv, stdin), = self.cli.writes()
            self.assertEqual(read_frames(stdin), {key: " \n\t"})
        receipt = self.call("create.note", title="T", fields={"note.body": "\n"})
        self.assertEqual(self.cli.items[("S-1", receipt["item_id"])]["note"], "\n")

    def test_create_stays_off_unless_its_own_flag_is_on(self):
        self.write_config(two_vault_config(work_titles=True, work_read=("login.password",), work_write={"update": True}))
        receipt = self.call("create.login", title="T", fields={})
        self.assertEqual(receipt["code"], "scope_denied")
        self.assertEqual(self.cli.calls, [])


class Updates(CommunityCase):
    def test_a_password_update_changes_only_the_password_and_keeps_every_other_visible_field(self):
        before = self.snapshot(self.login)
        receipt = self.call("update.login", item_id="L-1", fields={"login.password": TRICKY_PASSWORD})
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), ("ok", "none", "made"))
        self.assertEqual(self.cli.verbs, ["vaults", "get", "update"])  # the target is verified before the write
        (argv, stdin), = self.cli.writes()
        self.assertEqual(read_frames(stdin), {"password": TRICKY_PASSWORD})
        after = self.snapshot(self.login)
        self.assertEqual(after.pop("password"), TRICKY_PASSWORD)
        self.assertEqual(after.pop("revision"), before.pop("revision") + 1)
        before.pop("password")
        self.assertEqual(after, before)  # login note, TOTP, URLs, passkeys, attachments, colliding custom fields: untouched
        self.assertEqual(self.login["note"], "login note\n  kept\n")
        self.assertEqual(self.login["fields"][0], {"name": "password", "value": "custom-colliding-password", "type": "hidden"})

    def test_a_note_update_changes_only_the_note_and_does_not_trim_it(self):
        before = self.snapshot(self.note)
        receipt = self.call("update.note", item_id="N-1", fields={"note.body": TRICKY_NOTE})
        self.assertEqual(receipt["change"], "made")
        (argv, stdin), = self.cli.writes()
        self.assertEqual(read_frames(stdin), {"note": TRICKY_NOTE})
        after = self.snapshot(self.note)
        self.assertEqual((after.pop("note"), after.pop("revision")), (TRICKY_NOTE, before.pop("revision") + 1))
        before.pop("note")
        self.assertEqual(after, before)

    def test_the_wrong_type_is_refused_before_any_write_for_both_operations(self):
        for operation, field, item in (("update.login", "login.password", "N-1"), ("update.note", "note.body", "L-1")):
            with self.subTest(operation=operation):
                self.cli.calls.clear()
                receipt = self.call(operation, item_id=item, fields={field: PW})
                self.assertEqual((receipt["outcome"], receipt["change"]), ("unavailable", "none"))
                self.assertEqual(self.cli.writes(), [])
        self.assertEqual(self.note["note"], " note body\n")
        self.assertEqual(self.login["password"], "old-password")

    def test_a_foreign_or_missing_target_is_refused_before_any_write(self):
        self.cli.items[("S-1", "L-1")]["share_id"] = "S-2"
        receipt = self.call("update.login", item_id="L-1", fields={"login.password": PW})
        self.assertEqual(receipt["change"], "none")
        self.assertEqual(self.call("update.login", item_id="NOPE", fields={"login.password": PW})["change"], "none")
        self.assertEqual(self.cli.writes(), [])

    def test_a_vault_mapping_mismatch_stops_an_update_after_one_call(self):
        self.cli.vaults[0]["vault_id"] = "V-OTHER"
        receipt = self.call("update.login", item_id="L-1", fields={"login.password": PW})
        self.assertEqual(receipt["change"], "none")
        self.assertEqual(self.cli.verbs, ["vaults"])

    def test_what_the_backend_does_not_edit_is_refused_before_any_process_starts(self):
        # (the Core already denies an empty value and invalid UTF-8 as invalid_request; the adapter refuses the rest)
        # CHANGED: username and email are now editable (as frames; see tests/test_private_transport.py); what stays refused is below
        cases = [("update.login", {"login.password": ""}), ("update.note", {"note.body": ""}),
                 ("update.login", {"login.password": PW, "login.totp": "x"}), ("update.login", {"login.password": PW + "\ud800"}),
                 ("update.note", {"login.username": "u"})]
        for operation, fields in cases:
            with self.subTest(operation=operation, fields=sorted(fields)):
                receipt = self.call(operation, item_id="L-1" if operation == "update.login" else "N-1", fields=fields)
                self.assertIn(receipt["outcome"], ("unavailable", "denied"))
                self.assertEqual(receipt["change"], "none")
        self.assertEqual(self.cli.calls, [])

    def test_an_unproved_update_is_uncertain_after_exactly_one_attempt(self):
        for name, outcome in {
            "exit 1": ProcessOutcome("exited", 1, b"", b"nope " + PW.encode(), False),
            "timeout": ProcessOutcome("timeout", None, b"", b"", False),
            "short stdin": ProcessOutcome("exited", 0, b"{}\n", b"", False, stdin_written=False),
        }.items():
            with self.subTest(name):
                self.cli.calls.clear()
                self.cli.faults["update"] = outcome
                receipt = self.call("update.login", item_id="L-1", fields={"login.password": PW})
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), UNCERTAIN_WRITE[:2] + ("unknown",))
                self.assertEqual(self.cli.verbs, ["vaults", "get", "update"])
                self.assertNotIn(PW, json.dumps(receipt))

    def test_exit_zero_proves_an_update_only_together_with_the_producers_own_result_object(self):
        def result(**overrides):
            doc = {"action": "updated", "count": 1, "dry_run": False, "ids": ["S-1/L-1"], "kind": "item"}
            doc.update(overrides)
            return ProcessOutcome("exited", 0, (json.dumps({k: v for k, v in doc.items() if v is not None}, indent=2) + "\n").encode(), b"", True)

        self.cli.faults["update"] = result()
        ok = self.call("update.login", item_id="L-1", fields={"login.password": PW})
        self.assertEqual((ok["outcome"], ok["change"]), ("ok", "made"))  # positive control
        bad = {"not json": ProcessOutcome("exited", 0, b"updated\n", b"", True), "empty output": ProcessOutcome("exited", 0, b"", b"", True),
               "empty object": ProcessOutcome("exited", 0, b"{}\n", b"", True), "no dry_run key": result(dry_run=None),
               "dry run": result(dry_run=True), "another action": result(action="created"), "count 0": result(count=0),
               "another item": result(ids=["S-1/L-2"]), "another share": result(ids=["S-2/L-1"]), "no ids": result(ids=[])}
        for name, outcome in bad.items():
            with self.subTest(name):
                self.cli.calls.clear()
                self.cli.faults["update"] = outcome
                receipt = self.call("update.login", item_id="L-1", fields={"login.password": PW})
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"]), UNCERTAIN_WRITE[:2] + ("unknown",))
                self.assertEqual(self.cli.verbs, ["vaults", "get", "update"])  # one attempt, never retried

    def test_update_stays_off_unless_its_own_flag_is_on(self):
        self.write_config(two_vault_config(work_titles=True, work_read=("login.password",), work_write={"create": True}))
        receipt = self.call("update.login", item_id="L-1", fields={"login.password": PW})
        self.assertEqual(receipt["code"], "scope_denied")
        self.assertEqual(self.cli.calls, [])

    def test_the_other_vault_keeps_its_own_permissions(self):
        receipt = self.call("update.login", vault="home", item_id="X-1", fields={"login.password": PW})
        self.assertEqual(receipt["code"], "scope_denied")
        self.assertEqual(self.cli.calls, [])


class RealRunnerContainment(CommunityCase):
    """The real runner reports contained=False for every call. The Core tolerates that only for a fully validated success."""

    def setUp(self):
        super().setUp()

        class Uncontained:
            def __init__(self, inner):
                self.inner = inner

            def run(self, spec):
                return dataclasses.replace(self.inner.run(spec), contained=False)

        self.core = self.new_core(runner=Uncontained(self.cli))

    def test_validated_successes_stand_and_every_refusal_is_the_fixed_upstream_receipt(self):
        self.assertEqual(self.call("read.login", item_id="L-1", field="login.password")["value"], "old-password")
        self.assertEqual(self.call("create.note", title="T", fields={"note.body": NOTE})["change"], "made")
        self.assertEqual(self.call("update.login", item_id="L-1", fields={"login.password": PW})["change"], "made")
        wrong = self.call("read.login", item_id="N-1", field="login.password")
        self.assertEqual((wrong["outcome"], wrong["code"]), UPSTREAM[:2])  # the Core's rule, pre-existing for the official backend
        self.assertNotIn("value", wrong)


class Adapter(HarnessCase):
    def request(self, role="read", **kw):
        values = dict(contract=dataclasses.replace(live.COMMUNITY_CONTRACT), role=role, executable=EXE, session_directory="/syn/d1",
                      share_id="S-1", item_id="L-1", selector_id="login.password", stdout_budget=1 << 20, stderr_budget=1 << 16,
                      remaining_s=10.0, vault_id="V-1")
        values.update(kw)
        return PortRequest(**values)

    def test_a_runner_that_raises_or_returns_garbage_is_a_not_started_write_and_leaks_nothing(self):
        class Raising:
            def run(self, spec):
                raise RuntimeError("EXC-SENTINEL " + PW)

        class Garbage:
            def run(self, spec):
                return PW

        for runner in (Raising(), Garbage()):
            for role, selector, extra in (("create", "create.login", {"title": "T", "fields": {"login.password": PW}}),
                                          ("update", "update.login", {"fields": {"login.password": PW}}), ("read", "login.password", {}),
                                          ("discovery", None, {})):
                with self.subTest(runner=type(runner).__name__, role=role):
                    result = cc.CommunityAdapter(runner).execute(self.request(role, selector_id=selector, **extra))
                    self.assertEqual(result.termination, "spawn_failed")
                    self.assertNotIn("SENTINEL", repr(result))
                    if role in ("create", "update"):
                        self.assertEqual(result.dispatch, "not_started")

    def test_a_request_without_a_vault_id_cannot_be_verified_and_starts_nothing(self):
        cli = FakeCommunityCli(EXE)
        result = cc.CommunityAdapter(cli).execute(self.request(vault_id=None))
        self.assertEqual((result.termination, cli.calls), ("spawn_failed", []))

    def test_the_budget_is_one_deadline_across_the_calls_of_one_operation(self):
        cli = FakeCommunityCli(EXE)
        cli.add_vault("S-1", "V-1")
        timeouts = []
        real = cli.run
        cli.run = lambda spec: (timeouts.append(spec.timeout_s), real(spec))[1]
        cc.CommunityAdapter(cli).execute(self.request(remaining_s=5.0))
        self.assertEqual(len(timeouts), 2)  # the vault check, then the read of an item the fake does not have
        self.assertTrue(0 < timeouts[1] <= timeouts[0] <= 5.0, timeouts)


class Registration(HarnessCase):
    def operations(self, settings):
        self.write_config(two_vault_config(work_write=ALL))
        ctx = build_tools(dict({"config_path": self.config_path}, **settings))
        status = json.loads(ctx.tools["protonpass_status"]["handler"]({}))
        return {name: info["enabled"] for name, info in status["scope"]["work"]["operations"].items()}, ctx

    ON = "community-proton-cli-v5.6.0-ezop.1"
    RECORD_PIN = "def97a2929ed86dc78e768c220b847db723d24ba84b85c43d77daa4f64e83a29"  # fork/verification/v5.6.0-ezop.1.md, the raw binary

    def test_the_community_backend_needs_its_exact_setting_and_no_other(self):
        for settings, enabled in (({"live_backend": self.ON}, True), ({"live_backend": self.ON + " "}, False),
                                  ({"live_backend": "community-proton-cli-5.1.0"}, False), ({"live_backend": "community"}, False),
                                  ({}, False)):
            with self.subTest(settings=settings):
                ops, _ = self.operations(settings)
                self.assertEqual(ops["update.login"], enabled)
                self.assertEqual(ops["create.login"], enabled)

    def test_the_old_scratch_value_fails_closed_even_with_a_valid_operator_hash_and_logs_one_fixed_warning(self):
        with self.assertLogs("protonpass_tools", "WARNING") as logs:
            ops, _ = self.operations({"live_backend": "community-proton-cli-5.1.0", "community_cli_sha256": "ab" * 32})
        self.assertEqual((ops["create.login"], ops["update.login"]), (False, False))
        self.assertEqual([r.getMessage() for r in logs.records], ["live_backend not applied"])

    def test_the_pin_is_the_code_constant_of_the_record_and_a_leftover_operator_hash_is_never_read_or_used(self):
        self.assertEqual(live.COMMUNITY_PIN, self.RECORD_PIN)
        self.assertNotEqual(live.COMMUNITY_PIN, "d9444d96de61656c602c078e2daeada35ebe4b03c1f3a180cd0b7d47040ab59b")  # the archive is not the pin
        leftover = "ab" * 32
        ops, _ = self.operations({"live_backend": self.ON, "community_cli_sha256": leftover})
        self.assertEqual((ops["create.login"], ops["update.login"]), (True, True))
        seen = []
        port = live.make_community_port(lambda executable, directory, pin: seen.append(pin) or (_ for _ in ()).throw(RuntimeError()))
        request = types.SimpleNamespace(executable="/syn/exe", session_directory="/syn/d1")
        self.assertEqual(port.execute(request).dispatch, "not_started")
        self.assertEqual(seen, [self.RECORD_PIN])

    def test_the_official_backend_and_the_default_are_unchanged(self):
        ops, _ = self.operations({"live_backend": "official-2.6.0"})
        self.assertEqual((ops["create.login"], ops["update.login"]), (True, False))  # update has no official variant
        ops, _ = self.operations({})
        self.assertEqual((ops["create.login"], ops["update.login"]), (False, False))


if __name__ == "__main__":
    unittest.main()
