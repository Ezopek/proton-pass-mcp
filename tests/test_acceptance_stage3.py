"""The scripted parts of stage 3 of the acceptance procedure (B1, B2, the cleanup and the control check) against the real server, core and
adapter over the fake community CLI.

``manage`` runs the steps of docs/ACCEPTANCE.md B1 and B2 over sessions it is given; here each session is the real server in this process.
HARNESS ONLY: no account, no process; the live results are what the procedure is for. Synthetic data only.
"""

import contextlib
import io
import json
import os
import re
import unittest
from unittest import mock

from acceptance import (MANAGED_LOGIN_TITLE, MANAGED_NOTE, MANAGED_NOTE_TITLE, MANAGED_NOTE_UPDATED, MANAGED_PASSWORD,
                        MANAGED_PASSWORD_UPDATED, MANAGED_USERNAME, NOTE_TITLE, OTHER_SECRET, OTHER_TITLE, OTHER_VAULT, SECRET, VAULT,
                        WEATHER_TITLE, cli, control, manage, scan)
from acceptance.cli import build_config, stage2_items, synthetic_items
from acceptance.expect import EXPECT
from tests.support import EXE
from tests.support.fake_community_cli import read_frames
from tests.test_server_tools import SESSION, ToolsCase

MANAGED = (MANAGED_USERNAME, MANAGED_PASSWORD, MANAGED_PASSWORD_UPDATED, MANAGED_NOTE, MANAGED_NOTE_UPDATED)


class Session:
    """What ``acceptance.process.ServerSession`` is to a real server: ``call`` and ``close``, here over the case's server."""

    def __init__(self, case, after_call=None):
        self.case, self.closed, self.after_call = case, False, after_call

    def initialize(self):
        pass

    def call(self, tool, arguments):
        receipt = self.case.tool(tool, arguments)[0]
        if self.after_call:
            self.after_call(tool, receipt)
        return receipt

    def close(self):
        self.closed = True


class Stage3(ToolsCase):
    """The two-vault configuration of ``acceptance.cli.build_config``: create, update and trash on in the first vault, off in the other."""

    def configure(self, work=None, home=None):
        config = build_config(EXE, SESSION["directory"], "V-1", "S-1", other=("V-2", "S-2"))
        config["vaults"][VAULT].update(work or {})
        config["vaults"][OTHER_VAULT].update(home or {})
        self.write_config(config)

    def setUp(self):
        super().setUp()
        weather = self.cli.items[("S-1", "L-1")]
        weather.update(name=WEATHER_TITLE, password=SECRET)  # the stage-2 login B1 reads first
        self.cli.items[("S-1", "N-1")]["name"] = NOTE_TITLE
        self.cli.items[("S-2", "X-1")].update(name=OTHER_TITLE, password=OTHER_SECRET)
        self.sessions = []

    def factory(self, after_call=None):
        def open_session():
            self.sessions.append(Session(self, after_call))
            return self.sessions[-1]
        return open_session

    def b1(self, tag="r1", **kwargs):
        return manage.run_b1(self.factory(**kwargs), tag)

    def names(self, verdict):
        return [step["step"] for step in verdict["steps"]]

    def verbs(self):
        return [self.cli.verb(argv) for argv, _ in self.cli.calls]

    def item(self, item_id):
        return self.cli.items[("S-1", item_id)]

    def assertNoValue(self, verdict):
        text = json.dumps(verdict) + json.dumps(self.audit())
        for value in MANAGED + (SECRET, OTHER_SECRET):
            self.assertNotIn(value, text)


class B1(Stage3):
    def test_the_full_path_passes_and_leaves_the_restored_login_and_the_note(self):
        verdict = self.b1()
        self.assertEqual([s["step"] for s in verdict["steps"] if not s["pass"]], [])
        self.assertTrue(verdict["passed"])
        self.assertEqual(self.names(verdict), [
            "search-stage-2-login", "read-stage-2-login", "create-login", "create-note", "search-created-login", "search-created-note",
            "update-login-password", "update-note-body", "read-login-username-kept", "read-login-password-changed", "read-note-body-changed",
            "trash-login", "search-trashed-login", "trash-list-shows-login", "restore-login", "trash-list-without-login",
            "control-search-login", "control-search-note", "control-read-login-username", "control-read-login-password",
            "control-read-note-body"])
        login, note = self.item(verdict["login_id"]), self.item(verdict["note_id"])
        self.assertEqual((login["name"], login["state"], login["username"], login["password"]),
                         (verdict["login_title"], 1, MANAGED_USERNAME, MANAGED_PASSWORD_UPDATED))
        self.assertEqual((note["name"], note["state"], note["note"]), (verdict["note_title"], 1, MANAGED_NOTE_UPDATED))
        self.assertEqual(verdict["left"], {"login": "active", "note": "active"})
        self.assertEqual((len(self.sessions), [s.closed for s in self.sessions]), (2, [True, True]))  # the control read is a second process
        self.assertNoValue(verdict)

    def test_the_update_sends_one_frame_for_the_one_field_it_changes(self):
        verdict = self.b1()
        updates = [stdin for argv, stdin in self.cli.calls if self.cli.verb(argv) == "update"]
        self.assertEqual([read_frames(stdin) for stdin in updates], [{"password": MANAGED_PASSWORD_UPDATED}, {"note": MANAGED_NOTE_UPDATED}])
        self.assertTrue(verdict["passed"])

    def test_every_pair_of_a_write_or_a_search_is_one_the_table_lists(self):
        for step in self.b1()["steps"]:
            name = step["step"]
            pair = (step["outcome"], step["code"])
            if name.startswith(("create", "update", "trash-login", "restore")):
                self.assertIn(pair, EXPECT["B1-write"], name)
            elif name == "search-trashed-login":
                self.assertIn(pair, EXPECT["B1-gone"], name)
            elif "search" in name:
                self.assertIn(pair, EXPECT["B1-found"], name)
            elif "read" in name:
                self.assertIn(pair, EXPECT["B1-read"], name)

    def test_a_second_run_with_another_tag_does_not_meet_the_first_runs_items(self):
        first, second = self.b1("r1"), self.b1("r2")
        self.assertEqual((first["passed"], second["passed"]), (True, True))
        self.assertNotEqual(first["login_id"], second["login_id"])
        self.assertNotEqual(first["login_title"], second["login_title"])

    def test_a_second_run_with_the_same_tag_stops_at_the_search_that_finds_two_items_with_the_title(self):
        self.b1("r1")
        again = self.b1("r1")  # the title is now carried by two items: the exact-title search is not one match
        self.assertFalse(again["passed"])
        self.assertEqual([s["step"] for s in again["steps"] if not s["pass"]], ["search-created-login", "search-created-note"])
        self.assertNotIn("update-login-password", self.names(again))

    def test_it_stops_at_the_first_step_that_fails_and_runs_nothing_after_it(self):
        self.configure(work={"create": False})
        verdict = self.b1()
        self.assertFalse(verdict["passed"])
        self.assertEqual(self.names(verdict), ["search-stage-2-login", "read-stage-2-login", "create-login"])
        self.assertEqual(verdict["steps"][-1]["code"], "scope_denied")
        self.assertEqual([v for v in self.verbs() if v in ("create", "update", "trash")], [])

    def test_an_update_that_loses_the_username_is_caught_by_the_read_that_follows_it(self):
        def drop_username(tool, receipt):
            if tool == "update_login":
                self.item(self.created["login"])["username"] = ""
        self.created = {}
        verdict = self.b1(after_call=lambda tool, receipt: (self.created.update(login=receipt["item_id"]) if tool == "create_login" else None,
                                                            drop_username(tool, receipt)))
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["steps"][-1]["step"], "read-login-username-kept")
        self.assertEqual(verdict["steps"][-1]["value_is_expected"], False)
        self.assertNotIn("trash-login", self.names(verdict))
        self.assertNoValue(verdict)

    def test_a_restore_that_did_not_happen_is_reported_as_left_in_the_trash(self):
        def lose_restore(tool, receipt):
            if tool == "trash_restore":
                self.item(self.login_id)["state"] = 2
        self.login_id = None

        def after(tool, receipt):
            if tool == "create_login":
                self.login_id = receipt["item_id"]
            lose_restore(tool, receipt)
        verdict = self.b1(after_call=after)
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["steps"][-1]["step"], "trash-list-without-login")  # the trash list still holds it: nothing after it runs
        self.assertEqual(len(self.sessions), 1)

    def test_an_uncertain_write_is_a_failed_step_and_is_not_retried(self):
        self.cli.faults["update"] = self.cli._fail(1, b"boom")
        verdict = self.b1()
        self.assertFalse(verdict["passed"])
        last = verdict["steps"][-1]
        self.assertEqual((last["step"], last["outcome"], last["change"]), ("update-login-password", "uncertain_write", "unknown"))
        self.assertEqual(self.verbs().count("update"), 1)
        self.assertEqual(verdict["left"], {"login": "active", "note": "active"})  # what a later run starts from: the two created items


class B2(Stage3):
    def test_each_tool_is_refused_and_the_listing_of_the_vault_is_the_same_before_and_after(self):
        verdict = manage.run_b2(self.factory())
        self.assertTrue(verdict["passed"], verdict)
        self.assertEqual(self.names(verdict), ["listing-before", "create-login", "create-note", "update-login", "update-note", "trash-item",
                                               "trash-list", "trash-restore", "listing-after"])
        for step in verdict["steps"][1:-1]:
            self.assertIn((step["outcome"], step["code"]), EXPECT["B2"], step["step"])
            self.assertEqual(step.get("change", "none"), "none")  # trash_list is no write and has no change
        self.assertEqual([v for v in self.verbs() if v != "vaults"], ["list", "list"])  # only the two listings reached the backend
        self.assertEqual([(l["tool"], l["vault"], l["outcome"], l["code"]) for l in self.audit()[1:-1]],
                         [(tool, OTHER_VAULT, "denied", "scope_denied") for tool in (
                             "create_login", "create_note", "update_login", "update_note", "trash_item", "trash_list", "trash_restore")])
        self.assertEqual(self.cli.items[("S-2", "X-1")]["password"], OTHER_SECRET)
        self.assertNoValue(verdict)

    def test_a_vault_that_has_the_permissions_on_is_not_the_one_b2_is_about(self):
        self.configure(home={"create": True, "update": True, "trash": True, "titles": True})
        verdict = manage.run_b2(self.factory())
        self.assertFalse(verdict["passed"])
        self.assertEqual(verdict["steps"][-1]["step"], "create-login")  # it stops at the first call that was not refused
        self.assertEqual(self.verbs().count("trash"), 0)

    def test_a_flag_left_out_of_the_file_is_off_as_well(self):
        config = build_config(EXE, SESSION["directory"], "V-1", "S-1", other=("V-2", "S-2"))
        for flag in ("create", "update", "trash"):
            del config["vaults"][OTHER_VAULT][flag]
        self.write_config(config)
        self.assertTrue(manage.run_b2(self.factory())["passed"])


class Cleanup(Stage3):
    def test_it_trashes_the_two_items_of_the_run_and_leaves_the_active_listing_as_it_was(self):
        before = sorted(key for key, doc in self.cli.items.items() if doc["state"] == 1)
        verdict = self.b1()
        cleanup = manage.run_cleanup(self.factory(), "r1")
        self.assertTrue(cleanup["passed"], cleanup)
        self.assertEqual(sorted(key for key, doc in self.cli.items.items() if doc["state"] == 1), before)
        self.assertEqual({doc["name"] for doc in self.cli.items.values() if doc["state"] == 2},
                         {verdict["login_title"], verdict["note_title"]})

    def test_a_run_with_nothing_to_clean_does_not_pass(self):
        self.assertFalse(manage.run_cleanup(self.factory(), "never-run")["passed"])


class Procedure(Stage3):
    """The text of the procedure against what the run does."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "ACCEPTANCE.md"), encoding="utf-8") as handle:
            text = handle.read()
        cls.b1_text = text[text.index("### B1"):text.index("### B2")]
        cls.b2_text = text[text.index("### B2"):text.index("## 7.")]

    def test_every_step_b1_makes_is_named_in_the_text_and_every_step_the_text_names_is_made(self):
        b1, b2 = self.b1(), manage.run_b2(self.factory())
        named = set(re.findall(r"`((?:search|read|create|update|trash|restore|control)-[a-z0-9-]+)`", self.b1_text))
        self.assertEqual(named, set(self.names(b1)) | {"trash-note"})  # the cleanup's second step is named in part 4
        self.assertEqual(len(b2["steps"]), 9)
        for name in ("listing-before", "listing-after", "same_as_before"):
            self.assertIn("`%s`" % name, self.b2_text)
        for tool in ("create_login", "create_note", "update_login", "update_note", "trash_item", "trash_restore", "trash_list"):
            self.assertIn("`%s`" % tool, self.b2_text)

    def test_the_audit_counts_the_text_gives_for_b1_are_the_ones_the_run_makes(self):
        self.b1()
        counts = {}
        for line in self.audit():
            counts[line["tool"]] = counts.get(line["tool"], 0) + 1
            self.assertEqual((line["outcome"] in ("ok", "found", "not_found"), line["code"], line["vault"]), (True, "none", VAULT))
        self.assertEqual(counts, {"create_login": 1, "create_note": 1, "update_login": 1, "update_note": 1, "trash_item": 1, "trash_list": 2,
                                  "trash_restore": 1, "read_login": 5, "read_note": 2, "search": 6})
        text = re.sub(r"\s+", " ", self.b1_text)
        for tool, count in counts.items():
            self.assertIn("`%s` %d" % (tool, count), text)


class Titles(unittest.TestCase):
    def test_the_titles_end_with_the_tag_and_hold_none_of_the_words_other_steps_search_for(self):
        login, note = manage.titles("t9")
        self.assertEqual((login, note), (MANAGED_LOGIN_TITLE + " t9", MANAGED_NOTE_TITLE + " t9"))
        known = {i["title"] for i in synthetic_items()} | {i["title"] for i in stage2_items()}
        self.assertFalse({login, note} & known)
        for title in (login, note):
            self.assertNotIn("weather", title.lower())  # A2 asks for the one match of "weather"
            self.assertNotIn("example.invalid", title.lower())  # A2's query for the absence of a title


class Markers(unittest.TestCase):
    def test_the_values_are_distinct_from_each_other_and_from_the_earlier_stages_and_the_scan_finds_each(self):
        from acceptance import NOTE_BODY, PASSWORD, SEED, USERNAME
        everything = MANAGED + (SECRET, NOTE_BODY, OTHER_SECRET, PASSWORD, SEED, USERNAME)
        self.assertEqual(len(set(everything)), len(everything))
        for value in MANAGED:
            self.assertEqual(scan.find({"f": "x %s y" % value}, scan.markers(0, 0)), [("f", "managed")])


class Control(unittest.TestCase):
    def doc(self, **overrides):
        return json.dumps(dict({"share_id": "S", "item_id": "I", "type": "login", "state": 1, "name": "T", "username": MANAGED_USERNAME,
                                "password": MANAGED_PASSWORD_UPDATED}, **overrides))

    def run_check(self, text, expect=(("username", "managed-username"), ("password", "managed-password-updated")), state="active",
                  title="T"):
        lines = []
        return control.check(text, "login", state, title, list(expect), out=lines.append), lines

    def test_a_restored_login_with_the_updated_password_and_the_kept_username_matches_and_no_value_is_printed(self):
        status, lines = self.run_check(self.doc())
        self.assertEqual(status, 0)
        self.assertEqual(lines, ["type: match", "state: match", "title: match", "username = managed-username: match",
                                 "password = managed-password-updated: match"])
        for value in MANAGED:
            self.assertNotIn(value, "\n".join(lines))

    def test_each_difference_is_a_no_match_and_a_nonzero_status(self):
        for text, kwargs, line in ((self.doc(state=2), {}, "state: no match"), (self.doc(name="U"), {}, "title: no match"),
                                   (self.doc(password=MANAGED_PASSWORD), {}, "password = managed-password-updated: no match"),
                                   (self.doc(username=""), {}, "username = managed-username: no match"),
                                   (self.doc(type="note"), {}, "type: no match")):
            status, lines = self.run_check(text, **kwargs)
            self.assertEqual(status, 1, line)
            self.assertIn(line, lines)

    def test_what_is_not_one_item_is_status_2(self):
        for text in ("", "not json", "[]", "{}", json.dumps({"type": 1})):
            self.assertEqual(self.run_check(text)[0], 2, text)

    def test_the_expectations_name_a_field_and_a_known_value(self):
        self.assertEqual(control.parse_expectations(["password=managed-password"]), [("password", "managed-password")])
        for bad in ("password", "title=managed-password", "password=nothing", "=", "password=managed-password=x"):
            self.assertIsNone(control.parse_expectations([bad]), bad)


class Command(Stage3):
    def run_main(self, *argv, stdin=None, factory=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch("sys.stdin", io.StringIO(stdin or "")):
            status = cli.main(list(argv), hooks={"session_factory": factory} if factory else None)
        return status, out.getvalue()

    def manage(self, scenario, *extra):
        return self.run_main("manage", scenario, "--config", "/syn/c.json", "--work-dir", os.path.join(self.tmp, "w"), "--audit-log", "/syn/a.jsonl", *extra,
                             factory=lambda config, audit, endpoint, home: Session(self))

    def test_b1_prints_the_verdict_without_a_value_and_exits_0(self):
        status, text = self.manage("b1", "--tag", "r1")
        self.assertEqual(status, 0)
        self.assertTrue(json.loads(text)["passed"])
        for value in MANAGED + (SECRET,):
            self.assertNotIn(value, text)

    def test_a_failed_run_exits_1(self):
        self.configure(work={"create": False})
        self.assertEqual(self.manage("b1", "--tag", "r1")[0], 1)

    def test_b2_needs_no_tag_and_b1_and_cleanup_need_a_safe_one(self):
        self.assertEqual(self.manage("b2")[0], 0)
        for scenario in ("b1", "cleanup"):
            for extra in ((), ("--tag", ""), ("--tag", "a b"), ("--tag", "x" * 33), ("--tag", "../x")):
                self.assertEqual(self.manage(scenario, *extra)[0], 2, (scenario, extra))

    def test_control_reads_the_item_from_standard_input(self):
        doc = json.dumps({"type": "note", "state": 2, "name": "T", "note": MANAGED_NOTE_UPDATED})
        status, text = self.run_main("control", "--type", "note", "--state", "trashed", "--title", "T", "--expect", "note=managed-note-updated",
                                     stdin=doc)
        self.assertEqual((status, text.splitlines()[-1]), (0, "note = managed-note-updated: match"))
        self.assertEqual(self.run_main("control", "--type", "note", "--state", "active", "--expect", "note=nothing", stdin=doc)[0], 2)


class Configuration(unittest.TestCase):
    def test_the_two_vault_configuration_has_the_write_permissions_on_in_the_first_vault_only(self):
        config = build_config(EXE, "/opt/example/acceptance-session", "v1", "s1", other=("v2", "s2"))
        first, second = config["vaults"][VAULT], config["vaults"][OTHER_VAULT]
        self.assertEqual((first["create"], first["update"], first["trash"]), (True, True, True))
        self.assertEqual((second["create"], second["update"], second["trash"]), (False, False, False))
        self.assertNotIn("create", build_config(EXE, "/d", "v1", "s1")["vaults"][VAULT])  # stage 1 changes nothing
