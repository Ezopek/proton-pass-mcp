"""`trash.list` (one vault's trash, ids/titles/types only) and `trash.restore` (one item out of the trash) over the community backend.

HARNESS ONLY. The real Core, the real community adapter and the real contract constants run over the fake community CLI of
tests/support/fake_community_cli.py. The fake's `trash list --vault=SHARE` is modelled from the request in Ezopek/proton-cli#25 (same
envelope and row shape as `items list`, rows in state Trashed); `trash restore -- SHARE/ITEM` follows the shape of `items trash`. Nothing
here shows what a built CLI prints or does; no account, network or credential is involved. Every secret-looking value is synthetic.
"""

import copy
import dataclasses
import json
import platform
import sys
import unittest

import protonpass_tools
from protonpass_tools import community_cli as cc
from protonpass_tools import live
from protonpass_tools.core import OPERATIONS, Core
from protonpass_tools.pass_cli import ProcessOutcome
from tests.support import (
    COVERAGE, DISABLED, EXE, FOUND, INVALID, OK, RESOURCE_INCOMPLETE, SCHEMA, SCOPE_DENIED, SCOPE_FAIL, UNCERTAIN_WRITE, UPSTREAM, triple,
)
from tests.support.fake_community_cli import seed_login, seed_note
from tests.test_search_trash import MAIL, NOTE, PW, Case, dumped

LIST_ARGV = (EXE, "pass", "trash", "list", "--vault=S-1", "--output=json")
RESTORE_ARGV = (EXE, "pass", "trash", "restore", "--output=json", "--", "S-1/L-1")


def line(doc):
    return json.dumps(doc).encode() + b"\n"  # the producer prints one document and one LF


def row(item="T-1", share="S-1", **overrides):
    doc = {"share_id": share, "item_id": item, "revision": 4, "state": 2, "type": "login", "name": "Old " + item}
    doc.update(overrides)
    return doc


def listing(rows, **extra):
    return line(dict({"items": rows, "count": len(rows), "total": len(rows)}, **extra))


def config(**flags):
    work = {"vault_id": "V-1", "share_id": "S-1", "search": False, "titles": False, "read": []}
    work.update(flags)
    return {"schema": "protonpass-tools.config/v1", "session": {"directory": "/syn/d1", "type": "user", "executable": EXE},
            "vaults": {"work": work, "home": {"vault_id": "V-2", "share_id": "S-2", "search": True, "titles": True,
                                              "read": ["login.password"], "trash": True}}}


class Seeded(Case):
    WRITE = {"trash": True}

    def setUp(self):
        super().setUp()
        self.active = self.cli.add_item(seed_login("S-1", "L-1", name="Live portal", password=PW, email=MAIL))
        self.t1 = self.cli.add_item(seed_login("S-1", "T-1", name="Old portal", password=PW, email=MAIL, state=2))
        self.t2 = self.cli.add_item(seed_note("S-1", "T-2", name="Old note", note=NOTE, state=2))
        self.other = self.cli.add_item(seed_login("S-2", "T-9", name="Other vault trash", password=PW, state=2))

    def trash_calls(self, verb):
        return [call for call in self.cli.calls if self.cli.verb(call[0]) == verb]


class Contract(unittest.TestCase):
    def test_both_operations_are_bound_by_the_community_contract_only_and_its_identity_is_unchanged(self):
        for name in ("trash.list", "trash.restore"):
            self.assertIn(name, live.COMMUNITY_CONTRACT.operations)
            self.assertNotIn(name, live.CONTRACT.operations)
            self.assertIn(name, OPERATIONS)
        self.assertEqual(live.COMMUNITY_CONTRACT.contract_id, "community-proton-cli-v5.1.0-ezop.3-v3")
        self.assertEqual(live.COMMUNITY_CONTRACT.covered_states, frozenset({"active"}))
        self.assertEqual(protonpass_tools.COMMUNITY_BACKEND_VALUE, "community-proton-cli-v5.1.0-ezop.3")

    def test_no_permanent_deletion_operation_exists(self):
        self.assertFalse([name for name in OPERATIONS if "delete" in name or "empty" in name])


class ArgvShapes(unittest.TestCase):
    def test_the_two_new_shapes_are_exact_and_the_builders_make_only_them(self):
        self.assertEqual(cc.build_trash_list_argv(EXE, "S-1"), LIST_ARGV)
        self.assertEqual(cc.build_restore_argv(EXE, "S-1", "L-1"), RESTORE_ARGV)
        self.assertTrue(cc.argv_allowed(LIST_ARGV, EXE))
        self.assertTrue(cc.argv_allowed(RESTORE_ARGV, EXE))
        self.assertTrue(cc.PROFILE.argv_allowed(RESTORE_ARGV, EXE))

    def test_no_other_trash_shape_can_be_expressed(self):
        bad = [
            (EXE, "pass", "trash", "list", "--output=json"), (EXE, "pass", "trash", "list", "--vault=S-1"),
            (EXE, "pass", "trash", "list", "--vault=S-1", "--limit=0", "--output=json"),
            (EXE, "pass", "trash", "list", "--vault=S-1", "--all", "--output=json"),
            (EXE, "pass", "trash", "list", "--output=json", "--vault=S-1"), (EXE, "pass", "trash", "list", "--vault=S 1", "--output=json"),
            (EXE, "pass", "trash", "list", "--vault=", "--output=json"), (EXE, "pass", "trash", "list", "--vault=S-1", "--output=yaml"),
            (EXE, "pass", "trash", "restore", "--output=json", "--all"), (EXE, "pass", "trash", "restore", "--all", "--output=json"),
            (EXE, "pass", "trash", "restore", "--yes", "--output=json", "--", "S-1/L-1"),
            (EXE, "pass", "trash", "restore", "--dry-run", "--output=json", "--", "S-1/L-1"),
            (EXE, "pass", "trash", "restore", "--vault=S-1", "--output=json", "--", "S-1/L-1"),
            (EXE, "pass", "trash", "restore", "--output=json", "--", "S-1/L-1", "S-1/L-2"),
            (EXE, "pass", "trash", "restore", "--output=json", "--"), (EXE, "pass", "trash", "restore", "--output=json", "S-1/L-1"),
            (EXE, "pass", "trash", "restore", "--output=json", "--", "L-1"), (EXE, "pass", "trash", "restore", "--output=json", "--", "S-1/L/1"),
            (EXE, "pass", "trash", "restore", "--output=json", "--", "--all"), (EXE, "pass", "trash", "restore", "--", "S-1/L-1"),
            (EXE, "pass", "trash", "empty", "--output=json"), (EXE, "pass", "trash", "empty", "--yes", "--output=json"),
            (EXE, "pass", "trash", "delete", "--output=json", "--", "S-1/L-1"), (EXE, "pass", "trash", "purge", "--output=json"),
            (EXE, "pass", "items", "delete", "--yes", "--output=json", "--", "S-1/L-1"), (EXE, "pass", "items", "restore", "--output=json", "--", "S-1/L-1"),
        ]
        for argv in bad:
            with self.subTest(argv=argv):
                self.assertFalse(cc.argv_allowed(argv, EXE))
        for share, item in (("S-1", ""), ("", "L-1"), ("S 1", "L-1"), ("S-1", "L/1"), ("S-1", "L 1"), ("S-1", "L\n1")):
            with self.assertRaises(ValueError):
                cc.build_restore_argv(EXE, share, item)
        for share in ("", "S 1", "S/1", "S\n1"):
            with self.assertRaises(ValueError):
                cc.build_trash_list_argv(EXE, share)

    def test_stdin_is_never_allowed_for_either_shape(self):
        from protonpass_tools.pass_cli import ProcessSpec

        for argv in (LIST_ARGV, RESTORE_ARGV):
            self.assertTrue(cc.PROFILE.stdin_fits(ProcessSpec(argv, "/syn/d1", 1 << 20, 1 << 16, 10.0, stdin=b""), EXE))
            self.assertFalse(cc.PROFILE.stdin_fits(ProcessSpec(argv, "/syn/d1", 1 << 20, 1 << 16, 10.0, stdin=b"x"), EXE))


class TrashList(Seeded):
    def listing(self, vault="work"):
        return self.tool("protonpass_trash_list", vault=vault)

    def test_the_answer_holds_exactly_the_vaults_trashed_ids_titles_and_types_and_no_secret_value(self):
        receipt = self.listing()
        self.assertEqual(triple(receipt), OK)
        self.assertEqual(set(receipt), {"schema", "operation", "outcome", "code", "next_action", "observed_at", "vault", "items", "complete"})
        self.assertEqual((receipt["operation"], receipt["vault"], receipt["complete"]), ("trash.list", "work", True))
        self.assertEqual(receipt["items"], [{"id": "T-1", "type": "login", "title": "Old portal"},
                                            {"id": "T-2", "type": "note", "title": "Old note"}])
        for entry in receipt["items"]:
            self.assertEqual(set(entry), {"id", "title", "type"})
        shown = dumped(receipt)
        for secret in (PW, NOTE, MAIL, "old-password", "https://one.example.invalid", "otpauth", "S-1", "V-1"):
            self.assertNotIn(secret, shown)  # no secret, url, totp, username/email and no share or vault id
        self.assertNotIn("L-1", shown)  # the active item is not in the trash
        self.assertNotIn("T-9", shown)  # nor is another vault's trash
        self.assertEqual(self.cli.verbs, ["vaults", "trash-list"])
        self.assertEqual(self.trash_calls("trash-list"), [(LIST_ARGV, b"")])

    def test_each_row_is_judged_alone_the_title_of_an_unnamed_row_is_empty_and_the_order_is_by_id(self):
        self.cli.items[("S-1", "T-1")].pop("name")
        self.cli.add_item(seed_login("S-1", "A-0", name="First", state=2))
        receipt = self.listing()
        self.assertEqual([(e["id"], e["title"]) for e in receipt["items"]], [("A-0", "First"), ("T-1", ""), ("T-2", "Old note")])

    def test_both_settings_are_needed_and_nothing_starts_without_them(self):
        for flags in ({"trash": True}, {"titles": True}, {"search": True, "titles": True, "read": ["login.password"]},
                      {"create": True, "update": True, "search": True}, {}):
            with self.subTest(flags=flags):
                self.write_config(config(**flags))
                receipt = self.listing()
                self.assertEqual(triple(receipt), SCOPE_DENIED)
                self.assertNotIn("items", receipt)
                self.assertEqual(self.cli.calls, [])
        self.write_config(config(trash=True, titles=True))  # positive control: exactly these two, no search or read
        self.assertEqual(triple(self.listing()), OK)
        self.assertEqual(self.tool("protonpass_trash_list", vault="nowhere")["code"], "scope_denied")

    def test_status_lists_the_operation_only_where_both_settings_are_on(self):
        self.write_config(config(trash=True, titles=True))
        operations = self.tool("protonpass_status")["scope"]["work"]["operations"]
        self.assertEqual(operations["trash.list"], {"enabled": True, "reason_required": False})
        self.write_config(config(trash=True))
        self.assertNotIn("trash.list", self.tool("protonpass_status")["scope"]["work"]["operations"])

    def test_a_row_of_another_share_is_a_scope_failure_as_in_the_item_listing_and_nothing_is_shown(self):
        self.cli.faults["trash-list"] = ProcessOutcome("exited", 0, listing([row("T-1"), row("T-2", share="S-2")]), b"", True)
        receipt = self.listing()
        self.assertEqual(triple(receipt), SCOPE_FAIL)  # the same receipt as test_community's foreign row in `items list`
        self.assertNotIn("items", receipt)
        self.assertNotIn("items", receipt)
        self.assertEqual(self.cli.verbs.count("trash-list"), 1)

    def test_a_row_that_is_not_trashed_is_malformed(self):
        self.cli.faults["trash-list"] = ProcessOutcome("exited", 0, listing([row("T-1"), row("L-1", state=1)]), b"", True)
        self.assertEqual(triple(self.listing()), SCHEMA)

    def test_the_strict_row_and_envelope_rules_of_the_item_listing_apply(self):
        bad = {"unknown row key": listing([row(surprise=1)]), "unknown envelope key": listing([row()], surprise=1),
               "no state": listing([{k: v for k, v in row().items() if k != "state"}]), "unknown state": listing([row(state=7)]),
               "unknown type": listing([row(type="weird")]), "name not text": listing([row(name=5)]),
               "count differs": line({"items": [row()], "count": 2, "total": 1}), "items not a list": line({"items": {}, "count": 0}),
               "not json": b"trash\n", "not an object": b"[]\n", "empty output": b""}
        for name, raw in bad.items():
            with self.subTest(name):
                self.cli.faults["trash-list"] = ProcessOutcome("exited", 0, raw, b"", True)
                receipt = self.listing()
                self.assertEqual(triple(receipt), SCHEMA)
                self.assertNotIn("items", receipt)

    def test_two_rows_with_one_id_and_different_content_are_refused(self):
        self.cli.faults["trash-list"] = ProcessOutcome("exited", 0, listing([row("T-1"), row("T-1", name="Other")]), b"", True)
        self.assertEqual(triple(self.listing()), SCHEMA)

    def test_a_listing_the_producer_marks_partial_is_incomplete_but_still_shows_what_it_listed(self):
        for extra in ({"has_more": True}, {"limited": True}, {"skipped": 2}, {"total": 99}):
            with self.subTest(extra=extra):
                self.cli.trash_list_extra = dict(extra)
                receipt = self.listing()
                self.assertEqual((triple(receipt), receipt["complete"]), (COVERAGE, False))
                self.assertEqual([e["id"] for e in receipt["items"]], ["T-1", "T-2"])
        self.cli.trash_list_extra = {"has_more": False, "limited": False, "skipped": 0}  # explicit "nothing hidden" flags
        self.assertEqual(triple(self.listing()), OK)

    def test_a_valid_empty_trash_is_complete_but_an_unreadable_vault_is_not(self):
        for key in list(self.cli.items):
            if self.cli.items[key]["state"] == 2:
                self.cli.items[key]["state"] = 1
        receipt = self.listing()
        self.assertEqual((triple(receipt), receipt["items"], receipt["complete"]), (OK, [], True))
        self.cli.unreadable_shares.add("S-1")  # the pinned producer counts a vault it cannot read in `skipped`: an empty, partial answer
        receipt = self.listing()
        self.assertEqual((triple(receipt), receipt["items"], receipt["complete"]), (COVERAGE, [], False))

    def test_an_empty_trash_with_a_partial_mark_or_an_inconsistent_total_is_not_complete(self):
        for key in list(self.cli.items):
            if self.cli.items[key]["state"] == 2:
                self.cli.items[key]["state"] = 1
        for extra in ({"has_more": True}, {"limited": True}, {"skipped": 1}, {"total": 3}):
            with self.subTest(extra=extra):
                self.cli.trash_list_extra = dict(extra)
                receipt = self.listing()
                self.assertEqual((triple(receipt), receipt["items"], receipt["complete"]), (COVERAGE, [], False))
        self.cli.trash_list_extra = {"has_more": False, "limited": False, "skipped": 0, "total": 0}
        self.assertEqual((triple(self.listing()), self.listing()["complete"]), (OK, True))

    def test_more_than_a_hundred_entries_are_cut_and_said_to_be_incomplete(self):
        for index in range(101):
            self.cli.add_item(seed_login("S-1", "Z-%03d" % index, name="Bulk %03d" % index, state=2))
        receipt = self.listing()
        self.assertEqual((triple(receipt), receipt["complete"], len(receipt["items"])), (RESOURCE_INCOMPLETE, False, 100))
        self.assertEqual(receipt["items"][0]["id"], "T-1")

    def test_a_failing_cli_is_never_an_answer_and_is_asked_exactly_once(self):
        faults = ((ProcessOutcome("exited", 1, b"", b"error " + PW.encode(), True), UPSTREAM),
                  (ProcessOutcome("exited", 2, b"usage", b"", True), UPSTREAM),
                  (ProcessOutcome("timeout", None, b"", b"", True), RESOURCE_INCOMPLETE),  # the discovery rule: a wall clock is a limit
                  (ProcessOutcome("limit", None, b"", b"", True), RESOURCE_INCOMPLETE))
        for fault, expected in faults:
            with self.subTest(fault=fault.termination, code=fault.exit_code):
                self.cli.calls.clear()
                self.cli.faults["trash-list"] = fault
                receipt = self.listing()
                self.assertEqual(triple(receipt), expected)
                self.assertNotIn("items", receipt)
                self.assertNotIn("change", receipt)  # a read, not a write
                self.assertNotIn(PW, dumped(receipt))
                self.assertEqual(self.cli.verbs, ["vaults", "trash-list"])

    def test_the_vault_pair_is_verified_first_and_a_mismatch_lists_nothing(self):
        self.cli.vaults[0]["vault_id"] = "V-OTHER"
        receipt = self.listing()
        self.assertEqual(triple(receipt), UPSTREAM)  # as for a discovery: a pair that does not exist is an upstream failure
        self.assertNotIn("items", receipt)
        self.assertEqual(self.cli.verbs, ["vaults"])

    def test_a_request_names_a_vault_and_a_reason_and_nothing_else(self):
        for extra in ({"item_id": "T-1"}, {"limit": 5}, {"states": ["trashed"]}, {"all": True}, {"fields": {}}):
            with self.subTest(extra=extra):
                self.assertEqual(triple(self.listing_with(extra)), INVALID)
        for vault in (5, None, ["work"]):
            self.assertEqual(triple(self.core.call("trash.list", {"vault": vault})), INVALID)
        self.assertEqual(triple(self.core.call("trash.list", {"vault": ""})), SCOPE_DENIED)  # (an empty key names no configured vault)
        self.assertEqual(triple(self.core.call("trash.list", {})), INVALID)
        self.assertEqual(triple(self.tool("protonpass_trash_list", vault="work", reason="look")), OK)
        self.assertEqual(self.cli.verbs.count("trash-list"), 1)

    def listing_with(self, extra):
        return self.tool("protonpass_trash_list", vault="work", **extra)

    def test_the_official_backend_does_not_offer_it(self):
        contract = dataclasses.replace(live.CONTRACT, platform_pin=(sys.platform, platform.machine()))
        core = Core(host_identity=live.HOST, config_locator=self.config_path, port=self.port, contracts=(contract,))
        self.assertEqual(triple(core.call("trash.list", {"vault": "work"})), DISABLED)
        self.assertEqual(self.port.calls, [])

    def test_the_log_record_names_no_item_title_or_value(self):
        self.listing()
        record = self.log_dicts()[-1]
        self.assertEqual((record["operation"], set(record)), ("trash.list", {"operation", "vault_keys", "outcome", "code", "timestamp"}))
        self.assertNotIn("Old portal", json.dumps(self.log_dicts()))


class Restore(Seeded):
    def restore(self, item_id="T-1", **extra):
        return self.tool("protonpass_trash_restore", vault="work", item_id=item_id, **extra)

    def test_one_trashed_item_comes_back_and_every_other_item_is_untouched(self):
        before = copy.deepcopy(self.cli.items)
        receipt = self.restore()
        self.assertEqual(triple(receipt), OK)
        self.assertEqual((receipt["operation"], receipt["change"]), ("trash.restore", "made"))
        self.assertNotIn("value", receipt)
        after = copy.deepcopy(self.cli.items)
        self.assertEqual(after[("S-1", "T-1")]["state"], 1)
        self.assertEqual(after[("S-1", "T-1")]["revision"], before[("S-1", "T-1")]["revision"] + 1)
        for key in before:
            if key != ("S-1", "T-1"):
                self.assertEqual(after[key], before[key], key)
        self.assertEqual(self.cli.verbs, ["vaults", "get", "trash-restore"])
        self.assertEqual(self.trash_calls("trash-restore"), [((EXE, "pass", "trash", "restore", "--output=json", "--", "S-1/T-1"), b"")])
        self.assertNotIn(PW, dumped(receipt))

    def test_a_restored_item_is_active_again_and_a_trash_restore_round_trip_changes_nothing_else(self):
        found = self.tool("protonpass_discover", mode="item_id_exact", vaults=["work"], projection="id_type", query="T-1", limit=2)
        self.assertEqual(found["matches"], [])  # in the trash: not in the active listing
        self.assertEqual(triple(self.restore()), OK)
        found = self.tool("protonpass_discover", mode="item_id_exact", vaults=["work"], projection="id_type", query="T-1", limit=2)
        self.assertEqual((triple(found), [m["id"] for m in found["matches"]]), (FOUND, ["T-1"]))
        self.assertEqual(triple(self.tool("protonpass_trash_item", vault="work", item_id="T-1")), OK)  # and it can be trashed again
        self.assertEqual(self.cli.items[("S-1", "T-1")]["state"], 2)

    def test_the_trash_setting_alone_authorizes_it_and_nothing_else_does(self):
        for flags in ({"create": True, "update": True, "search": True, "titles": True, "read": ["login.password"]}, {}, {"titles": True}):
            with self.subTest(flags=flags):
                self.write_config(config(**flags))
                receipt = self.restore()
                self.assertEqual((triple(receipt), receipt["change"]), (SCOPE_DENIED, "none"))
                self.assertEqual(self.cli.calls, [])
        self.write_config(config(trash=True))  # no titles, search, read, create or update is needed or implied
        self.assertEqual(triple(self.restore()), OK)
        other = self.tool("protonpass_trash_restore", vault="home", item_id="T-9")  # "home" has its own setting and its own trash
        self.assertEqual((triple(other), other["change"], self.cli.items[("S-2", "T-9")]["state"]), (OK, "made", 1))
        unknown = self.tool("protonpass_trash_restore", vault="nowhere", item_id="T-1")
        self.assertEqual(triple(unknown), SCOPE_DENIED)

    def test_status_lists_the_operation_only_where_the_setting_is_on(self):
        scope = self.tool("protonpass_status")["scope"]
        self.assertEqual(scope["work"]["operations"]["trash.restore"], {"enabled": True, "reason_required": False})
        self.write_config(config(titles=True))
        self.assertNotIn("trash.restore", self.tool("protonpass_status")["scope"]["work"]["operations"])

    def test_the_target_must_be_the_trashed_item_asked_for_before_anything_is_restored(self):
        for label, item in {"missing": "T-404", "still_active": "L-1"}.items():
            with self.subTest(label=label):
                self.cli.calls.clear()
                receipt = self.restore(item)
                self.assertEqual((triple(receipt), receipt["change"]), (UPSTREAM, "none"))
                self.assertEqual(self.cli.verbs, ["vaults", "get"])  # no restore was ever sent
        self.cli.calls.clear()
        self.cli.items[("S-1", "T-3")] = dict(seed_login("S-1", "T-3", state=2), share_id="S-9")  # the CLI answers with another share's item
        self.assertEqual((triple(self.restore("T-3")), self.cli.verbs), (UPSTREAM, ["vaults", "get"]))
        self.cli.calls.clear()
        self.cli.items[("S-1", "T-4")] = dict(seed_login("S-1", "T-4", state=2), item_id="T-5")  # ... or another item of the right share
        self.assertEqual((triple(self.restore("T-4")), self.cli.verbs), (UPSTREAM, ["vaults", "get"]))
        self.cli.calls.clear()
        self.cli.vaults[0]["share_id"] = "S-9"  # the configured pair does not exist
        receipt = self.restore()
        self.assertEqual((triple(receipt), receipt["change"], self.cli.verbs), (UPSTREAM, "none", ["vaults"]))
        self.assertEqual(self.cli.items[("S-1", "T-1")]["state"], 2)
        self.assertEqual(self.cli.items[("S-1", "L-1")]["state"], 1)

    def test_an_unproved_restore_is_uncertain_after_exactly_one_attempt(self):
        faults = (ProcessOutcome("exited", 1, b"", b"error", True), ProcessOutcome("timeout", None, b"", b"", True),
                  ProcessOutcome("limit", None, b"", b"", True), ProcessOutcome("exited", 0, b"", b"", True),
                  ProcessOutcome("exited", 0, b"not json", b"", True), ProcessOutcome("exited", 0, b"restored\n", b"", True))
        for fault in faults:
            with self.subTest(fault=fault.termination, code=fault.exit_code, out=fault.stdout[:8]):
                self.cli.calls.clear()
                self.cli.faults["trash-restore"] = fault
                receipt = self.restore()
                self.assertEqual((triple(receipt), receipt["change"]), (UNCERTAIN_WRITE, "unknown"))
                self.assertEqual(self.cli.verbs.count("trash-restore"), 1)  # never retried

    def test_exit_zero_proves_a_restore_only_together_with_the_producers_own_matching_result_object(self):
        good = {"action": "restored", "count": 1, "dry_run": False, "ids": ["S-1/T-1"], "kind": "item"}
        wrong = {"another action": dict(good, action="trashed"), "created": dict(good, action="created"), "count 2": dict(good, count=2),
                 "count 0": dict(good, count=0), "dry run": dict(good, dry_run=True), "another item": dict(good, ids=["S-1/T-2"]),
                 "another share": dict(good, ids=["S-2/T-1"]), "two ids": dict(good, ids=["S-1/T-1", "S-1/T-2"]), "no ids": dict(good, ids=[]),
                 "no action": {k: v for k, v in good.items() if k != "action"}, "no dry_run": {k: v for k, v in good.items() if k != "dry_run"},
                 "unknown key": dict(good, surprise=1), "dry_run not bool": dict(good, dry_run=0)}
        for name, doc in wrong.items():
            with self.subTest(name):
                self.cli.calls.clear()
                self.cli.faults["trash-restore"] = ProcessOutcome("exited", 0, line(doc), b"", True)
                receipt = self.restore()
                self.assertEqual((triple(receipt), receipt["change"]), (UNCERTAIN_WRITE, "unknown"))
                self.assertEqual(self.cli.verbs.count("trash-restore"), 1)
        with self.subTest("no final line feed"):
            self.cli.faults["trash-restore"] = ProcessOutcome("exited", 0, json.dumps(good).encode(), b"", True)
            self.assertEqual(triple(self.restore()), UNCERTAIN_WRITE)
        self.cli.faults["trash-restore"] = ProcessOutcome("exited", 0, line(good), b"", True)
        self.assertEqual(triple(self.restore()), OK)  # the matching object proves it
        self.cli.faults["trash-restore"] = ProcessOutcome("exited", 0, line(dict(good, skipped=1)), b"", True)
        self.assertEqual(triple(self.restore()), OK)  # the producer's own skipped count is an allowed key

    def test_a_request_may_name_a_vault_and_an_item_and_nothing_else(self):
        for extra in ({"fields": {"login.password": "x"}}, {"title": "x"}, {"all": True}, {"state": "trashed"}, {"permanent": True}):
            with self.subTest(extra=extra):
                receipt = self.restore(**extra)
                self.assertEqual((triple(receipt), receipt["change"]), (INVALID, "none"))
        for item in ("", "bad\nid", "x" * 513, 5, None):
            receipt = self.core.call("trash.restore", {"vault": "work", "item_id": item})
            self.assertEqual((triple(receipt), receipt["change"]), (INVALID, "none"))
        self.assertEqual(self.cli.calls, [])
        self.assertEqual(triple(self.restore(reason="undo")), OK)

    def test_the_official_backend_does_not_offer_it(self):
        contract = dataclasses.replace(live.CONTRACT, platform_pin=(sys.platform, platform.machine()))
        core = Core(host_identity=live.HOST, config_locator=self.config_path, port=self.port, contracts=(contract,))
        receipt = core.call("trash.restore", {"vault": "work", "item_id": "T-1"})
        self.assertEqual((triple(receipt), receipt["change"]), (DISABLED, "none"))
        self.assertEqual(self.port.calls, [])

    def test_the_log_record_names_no_item_title_or_value(self):
        self.restore()
        records = self.log_dicts()
        self.assertEqual((records[-1]["operation"], set(records[-1])), ("trash.restore", {"operation", "vault_keys", "outcome", "code", "timestamp"}))
        self.assertNotIn("T-1", json.dumps(records))


if __name__ == "__main__":
    unittest.main()
