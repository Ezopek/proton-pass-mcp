"""User-visible title search (`discover` mode `title_contains`) and reversible item removal (`trash.item`) over the community backend.

HARNESS ONLY. The real Core, the real community adapter and the real contract constants run over the fake community CLI of
tests/support/fake_community_cli.py, which follows the SOURCE READING of the pinned release v5.6.0-ezop.1. Calls that model the user's
journey go through the tool handlers of tests/support/tool_table.py. Nothing here shows what a built CLI prints or does;
no account, network or credential is involved. Every secret-looking value is synthetic.
"""

import copy
import dataclasses
import json
import platform
import sys
import unittest

from protonpass_tools import community_cli as cc
from protonpass_tools import live
from protonpass_tools.core import Core
from protonpass_tools.pass_cli import ProcessOutcome
from tests.support import (
    AMBIGUOUS, COVERAGE, DISABLED, EXE, FOUND, INVALID, NOT_FOUND, OK, RESOURCE_INCOMPLETE, SCOPE_DENIED, UNCERTAIN_WRITE, UPSTREAM, SCHEMA,
    HarnessCase, triple, two_vault_config,
)
from tests.support.fake_community_cli import FakeCommunityCli, seed_login, seed_note
from tests.support.tool_table import RegisteredTools

PW = "SYNTHETIC-PASSWORD-SENTINEL-4d1e"
NOTE = "SYNTHETIC-NOTE-SENTINEL-8a07"
MAIL = "private-address@example.invalid"
SENTINELS = (PW, NOTE, MAIL, "old-password", "custom-colliding-password", "https://one.example.invalid")
BANKS = ("Bank of Synthetic", "MY BANK", "bAnK card", "Savings bank", "Online-Banking", "Bank", "Offshore BANK account",
         "bank-2", "Joint Bank", "Mybank")  # ten titles that contain "bank" in some case


def dumped(receipt):
    return json.dumps(receipt, sort_keys=True)


class Case(HarnessCase):
    WRITE = None  # extra per-vault flags of the work vault (the trash cases turn on `trash`)

    def setUp(self):
        super().setUp()
        self.cli = FakeCommunityCli(EXE)
        self.cli.add_vault("S-1", "V-1")
        self.cli.add_vault("S-2", "V-2")
        self.write_config(two_vault_config(work_titles=True, work_read=("login.password", "note.body"), home_titles=False,
                                           work_write=self.WRITE))
        self.core = self.new_core()
        self.ctx = RegisteredTools(self.core)
        self.seen = []

    def new_core(self, runner=None, contract=None):
        contract = dataclasses.replace(contract or live.COMMUNITY_CONTRACT, platform_pin=(sys.platform, platform.machine()))
        return Core(host_identity=live.COMMUNITY_HOST, config_locator=self.config_path,
                    port=cc.CommunityAdapter(runner or self.cli), contracts=(contract,))

    def tool(self, name, **args):
        """The tool boundary: the handler a host would call, answering JSON text."""
        receipt = json.loads(self.ctx.tools[name]["handler"](args))
        self.seen.append(receipt)
        return receipt

    def fill(self, total, titles, share="S-1"):
        """`total` synthetic logins in the vault: the given titles last in id order, the rest are fillers that sort first."""
        for index in range(total - len(titles)):
            self.cli.add_item(seed_login(share, "F-%04d" % index, name="Filler entry %04d" % index, password=PW, email=MAIL))
        for index, title in enumerate(titles):
            self.cli.add_item(seed_login(share, "M-%04d" % index, name=title, password=PW, email=MAIL))

    def ids(self, receipt):
        return [m["id"] for m in receipt["matches"]]

    def tearDown(self):
        try:
            logs = " ".join(r.getMessage() for r in self._log_handler.records)
            argv = " ".join(" ".join(call[0]) for call in self.cli.calls)
            blob = " ".join(dumped(r) for r in self.seen)
            for secret in SENTINELS:
                self.assertNotIn(secret, logs, "a secret-looking value is in a log record")
                self.assertNotIn(secret, argv, "a secret-looking value is in argv")
                self.assertNotIn(secret, blob, "a secret-looking value is in a receipt")
            self.assertEqual(self.cli.permanent_deletes, [], "a permanent deletion reached the CLI")
        finally:
            super().tearDown()


class Contract(unittest.TestCase):
    def test_the_community_listing_is_declared_complete_for_active_items_and_for_nothing_else(self):
        contract = live.COMMUNITY_CONTRACT
        self.assertEqual(contract.covered_states, frozenset({"active"}))  # the listing drops every trashed item before it prints
        self.assertTrue(contract.restrictions_proved)
        self.assertTrue(contract.contract_id.endswith("-v3"))
        self.assertIn("trash.item", contract.operations)
        self.assertNotIn("delete.item", contract.operations)

    def test_the_official_contract_is_not_changed_by_the_community_analysis(self):
        contract = live.CONTRACT
        self.assertEqual(contract.covered_states, frozenset())
        self.assertFalse(contract.restrictions_proved)
        self.assertNotIn("trash.item", contract.operations)


class Search(Case):
    def test_200_entries_with_10_bank_titles_return_exactly_those_ten_with_no_coverage_warning(self):
        self.fill(200, BANKS)
        receipt = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="bank", limit=100)
        self.assertEqual(triple(receipt), FOUND)
        self.assertEqual(sorted(m["title"] for m in receipt["matches"]), sorted(BANKS))
        self.assertEqual({m["type"] for m in receipt["matches"]}, {"login"})
        self.assertEqual({m["vault"] for m in receipt["matches"]}, {"work"})
        coverage = receipt["coverage"]
        self.assertEqual((coverage["complete"], coverage["limit_reached"], coverage["states"]), (True, False, ["active"]))
        self.assertEqual(self.cli.verbs, ["vaults", "list"])  # one listing; no per-item reads

    def test_the_result_does_not_depend_on_how_large_the_vault_is(self):
        for total in (10, 11, 200, 2500):
            with self.subTest(total=total):
                self.cli.items.clear()
                self.cli.calls.clear()
                self.fill(total, BANKS)
                receipt = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="BANK", limit=100)
                self.assertEqual((triple(receipt), len(receipt["matches"]), receipt["coverage"]["complete"]), (FOUND, 10, True))

    def test_only_titles_are_searched_never_emails_urls_notes_or_passwords(self):
        self.fill(30, BANKS)
        self.cli.add_item(seed_login("S-1", "A-1", name="Unrelated", email="bank@example.invalid", username="bank-user", note="bank note"))
        receipt = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="bank", limit=100)
        self.assertNotIn("A-1", self.ids(receipt))
        self.assertEqual(len(receipt["matches"]), 10)
        none = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type", query="example.invalid", limit=100)
        self.assertEqual((triple(none), none["matches"]), (NOT_FOUND, []))

    def test_case_accents_width_and_compatibility_forms_do_not_matter(self):
        for stored, query in (("3D Portal", "3d"), ("3D Portal", "PORTAL"), ("Café Dupont", "cafe"), ("Cafe Dupont", "CAFÉ"),
                              ("Straße Bank", "STRASSE"), ("ＢＡＮＫ Fullwidth", "bank"), ("Bank Fullwidth", "ＢＡＮＫ"),
                              ("Ångström", "angstrom"), ("ﬁnance", "FINANCE"), ("İstanbul", "istanbul")):
            with self.subTest(stored=stored, query=query):
                self.cli.items.clear()
                self.cli.add_item(seed_login("S-1", "U-1", name=stored))
                self.cli.add_item(seed_login("S-1", "U-2", name="Nothing alike"))
                receipt = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query=query, limit=10)
                self.assertEqual((triple(receipt), self.ids(receipt)), (FOUND, ["U-1"]))

    def test_every_word_of_the_query_must_occur_in_any_order_and_extra_whitespace_is_ignored(self):
        for index, title in enumerate(("3D Portal", "3D Printer", "Portal of Light", "Photo  portal   3d archive")):
            self.cli.add_item(seed_login("S-1", "P-%d" % index, name=title))
        discover = lambda q: self.ids(self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query=q, limit=10))
        self.assertEqual(discover("3d"), ["P-0", "P-1", "P-3"])
        self.assertEqual(discover("portal"), ["P-0", "P-2", "P-3"])
        self.assertEqual(discover("3d portal"), ["P-0", "P-3"])
        self.assertEqual(discover("  PORTAL   3D "), ["P-0", "P-3"])
        self.assertEqual(discover("portal 3d printer"), [])  # all words, not any
        self.assertEqual(discover("ort"), ["P-0", "P-2", "P-3"])  # a fragment inside a word

    def test_the_user_journey_find_a_title_fragment_disambiguate_then_read_the_selected_field(self):
        self.cli.add_item(seed_login("S-1", "J-1", name="3D Portal", password=PW))
        self.cli.add_item(seed_login("S-1", "J-2", name="3D Printer cloud", password="other-password-sentinel-xyz"))
        self.cli.add_item(seed_note("S-1", "J-3", name="Wifi notes"))
        found = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="3d", limit=20)
        self.assertEqual((triple(found), found["coverage"]["complete"]), (FOUND, True))
        self.assertEqual([(m["id"], m["type"], m["title"]) for m in found["matches"]],
                         [("J-1", "login", "3D Portal"), ("J-2", "login", "3D Printer cloud")])
        narrowed = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="portal", limit=20)
        self.assertEqual(self.ids(narrowed), ["J-1"])
        read = self.tool("protonpass_read_login", vault="work", item_id="J-1", field="login.password")
        self.assertEqual((triple(read), read["value"]), (OK, PW))
        self.seen.pop()  # the one authorized disclosure of this test
        self.assertNotIn("other-password-sentinel-xyz", dumped(found) + dumped(narrowed))

    def test_no_match_in_a_non_empty_vault_is_not_found_and_complete(self):
        self.fill(40, BANKS)
        receipt = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="zzz", limit=10)
        self.assertEqual((triple(receipt), receipt["matches"], receipt["coverage"]["complete"]), (NOT_FOUND, [], True))

    def test_the_hundred_result_limit_applies_to_matches_not_to_an_early_unfiltered_hundred(self):
        titles = ["Needle %03d" % i for i in range(3)]
        self.fill(260, titles)  # 257 fillers sort before the three matches
        receipt = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="needle", limit=100)
        self.assertEqual((triple(receipt), len(receipt["matches"])), (FOUND, 3))

    def test_zero_exactly_one_hundred_and_one_hundred_and_one_matches(self):
        def run(matching, total):
            self.cli.items.clear()
            self.fill(total, ["Match %03d" % i for i in range(matching)])
            return self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="match", limit=100)

        zero = run(0, 150)
        self.assertEqual((triple(zero), zero["matches"], zero["coverage"]["complete"]), (NOT_FOUND, [], True))
        exact = run(100, 300)
        self.assertEqual((triple(exact), len(exact["matches"]), exact["coverage"]["complete"], exact["coverage"]["limit_reached"]),
                         (FOUND, 100, True, False))
        over = run(101, 300)
        self.assertEqual(triple(over), RESOURCE_INCOMPLETE)  # a true truncation is reported as one
        self.assertEqual((len(over["matches"]), over["coverage"]["complete"], over["coverage"]["limit_reached"]), (100, False, True))
        self.assertEqual(self.ids(over), ["M-%04d" % i for i in range(100)])  # the first hundred by id, deterministic

    def test_a_smaller_requested_limit_truncates_honestly(self):
        self.fill(50, BANKS)
        ten = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="bank", limit=10)
        self.assertEqual((triple(ten), len(ten["matches"])), (FOUND, 10))
        nine = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="bank", limit=9)
        self.assertEqual((triple(nine), len(nine["matches"]), nine["coverage"]["limit_reached"]), (RESOURCE_INCOMPLETE, 9, True))

    def test_type_filter_narrows_a_contains_search(self):
        self.cli.add_item(seed_login("S-1", "T-1", name="Portal login"))
        self.cli.add_item(seed_note("S-1", "T-2", name="Portal notes"))
        receipt = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="portal",
                            type_filter="note", limit=10)
        self.assertEqual((triple(receipt), self.ids(receipt), receipt["matches"][0]["type"]), (FOUND, ["T-2"], "note"))

    def test_the_title_permission_decides_before_anything_is_listed(self):
        self.cli.add_item(seed_login("S-2", "H-1", name="Home bank"))
        for projection in ("id_type", "id_type_title"):  # matching reveals titles even when the projection omits them
            denied = self.tool("protonpass_discover", mode="title_contains", vaults=["home"], projection=projection, query="bank", limit=10)
            self.assertEqual(triple(denied), SCOPE_DENIED)
            mixed = self.tool("protonpass_discover", mode="title_contains", vaults=["work", "home"], projection=projection, query="bank", limit=10)
            self.assertEqual(triple(mixed), SCOPE_DENIED)
            self.assertNotIn("matches", mixed)  # a refused scope returns no result at all, not even an empty one
        self.assertEqual(self.cli.calls, [])  # no process for a denied scope
        self.write_config(two_vault_config(work_titles=True, work_search=False, home_titles=False, work_read=("login.password",)))
        off = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="bank", limit=10)
        self.assertEqual(triple(off), SCOPE_DENIED)
        self.assertEqual(self.cli.calls, [])

    def test_several_vaults_are_searched_and_labelled_by_their_own_keys(self):
        self.write_config(two_vault_config(work_titles=True, home_titles=True, work_read=("login.password",)))
        self.cli.add_item(seed_login("S-1", "W-1", name="Work bank"))
        self.cli.add_item(seed_login("S-2", "H-1", name="Home bank"))
        receipt = self.tool("protonpass_discover", mode="title_contains", vaults=["work", "home"], projection="id_type_title", query="bank", limit=10)
        self.assertEqual((triple(receipt), [(m["vault"], m["id"]) for m in receipt["matches"]]), (FOUND, [("work", "W-1"), ("home", "H-1")]))

    def test_unsuitable_queries_are_refused_before_any_process(self):
        too_many = " ".join("w%d" % i for i in range(9))
        for query in ("", "   ", "\t\n", "a" * 257, too_many, "bank\x00", "ban‮k", 5, None, ["bank"]):
            with self.subTest(query=repr(query)):
                args = {"mode": "title_contains", "vaults": ["work"], "projection": "id_type_title", "limit": 10, "query": query}
                self.assertEqual(triple(self.tool("protonpass_discover", **args)), INVALID)
        absent = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", limit=10)
        self.assertEqual(triple(absent), INVALID)
        self.assertEqual(self.cli.calls, [])

    def test_the_existing_exact_modes_stay_exact_and_are_distinct_from_contains(self):
        self.cli.add_item(seed_login("S-1", "E-1", name="3D Portal"))
        self.cli.add_item(seed_login("S-1", "E-2", name="3D Portal"))
        self.cli.add_item(seed_login("S-1", "E-3", name="3D portal archive"))
        exact = self.tool("protonpass_discover", mode="title_exact", vaults=["work"], projection="id_type_title", query="3D Portal", limit=10)
        self.assertEqual((triple(exact), self.ids(exact)), (AMBIGUOUS, ["E-1", "E-2"]))  # complete coverage: two identities are ambiguity
        case = self.tool("protonpass_discover", mode="title_exact", vaults=["work"], projection="id_type_title", query="3d portal", limit=10)
        self.assertEqual((triple(case), case["matches"]), (NOT_FOUND, []))  # exact means exact
        by_id = self.tool("protonpass_discover", mode="item_id_exact", vaults=["work"], projection="id_type", query="E-3", limit=2)
        self.assertEqual((triple(by_id), self.ids(by_id)), (FOUND, ["E-3"]))
        missing = self.tool("protonpass_discover", mode="item_id_exact", vaults=["work"], projection="id_type", query="E-9", limit=2)
        self.assertEqual((triple(missing), missing["coverage"]["complete"]), (NOT_FOUND, True))
        enumerated = self.tool("protonpass_discover", mode="enumerate", vaults=["work"], projection="id_type", limit=10)
        self.assertEqual((triple(enumerated), len(enumerated["matches"]), enumerated["coverage"]["complete"]), (FOUND, 3, True))

    # -- what is not known is said, not hidden -----------------------------------------------------------------------------
    def listing(self, **extra):
        self.fill(30, BANKS)
        self.cli.list_extra = extra
        return self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="bank", limit=100)

    def test_a_listing_the_producer_marks_partial_keeps_its_matches_and_says_coverage_is_unknown(self):
        for extra in ({"skipped": 2}, {"has_more": True}, {"limited": True}, {"total": 999}):
            with self.subTest(extra=extra):
                self.cli.items.clear()
                receipt = self.listing(**extra)
                self.assertEqual(triple(receipt), COVERAGE)
                self.assertEqual((len(receipt["matches"]), receipt["coverage"]["complete"]), (10, False))

    def test_a_valid_empty_listing_without_partial_marks_is_complete_and_so_a_search_may_say_not_found(self):
        receipt = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="bank", limit=10)
        self.assertEqual((triple(receipt), receipt["matches"], receipt["coverage"]["complete"]), (NOT_FOUND, [], True))
        self.fill(5, ["Only bank"])
        self.assertEqual(triple(self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="bank", limit=10)), FOUND)

    def test_a_vault_the_producer_counts_as_skipped_is_never_reported_absent_or_complete_in_any_mode(self):
        # Reproduces (from the pinned release's SOURCE, service/pass itemsFull, fork commit 2c148a9e) a vault that holds items but cannot
        # be read: no rows, exit 0, and `skipped` counts the vault. A non-zero skipped count is a partial answer, so no mode may call
        # it complete, and none may say not_found.
        self.fill(30, BANKS)
        self.cli.unreadable_shares = {"S-1"}
        cases = (("title_contains", "bank"), ("title_exact", "Bank"), ("item_id_exact", "M-0000"), ("enumerate", None))
        for mode, query in cases:
            with self.subTest(mode=mode):
                args = dict(mode=mode, vaults=["work"], projection="id_type_title", limit=10)
                if query is not None:
                    args["query"] = query
                receipt = self.tool("protonpass_discover", **args)
                self.assertEqual((triple(receipt), receipt["matches"], receipt["coverage"]["complete"]), (COVERAGE, [], False))
        self.cli.unreadable_shares = set()  # the same vault, readable again on a LATER call: nothing was retried inside the failed one
        self.assertEqual(self.cli.verbs.count("list"), len(cases))
        self.assertEqual(triple(self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title",
                                          query="bank", limit=100)), FOUND)

    def test_one_skipped_vault_makes_the_whole_multi_vault_answer_incomplete_but_keeps_what_was_seen(self):
        self.write_config(two_vault_config(work_titles=True, home_titles=True, work_read=("login.password",)))
        self.cli.add_item(seed_login("S-1", "W-1", name="Work bank"))
        self.cli.add_item(seed_login("S-2", "H-1", name="Home bank"))
        self.cli.unreadable_shares = {"S-2"}
        receipt = self.tool("protonpass_discover", mode="title_contains", vaults=["work", "home"], projection="id_type_title",
                            query="bank", limit=10)
        self.assertEqual(triple(receipt), COVERAGE)
        self.assertEqual([(m["vault"], m["id"]) for m in receipt["matches"]], [("work", "W-1")])
        self.assertFalse(receipt["coverage"]["complete"])

    def test_a_row_without_a_name_cannot_make_a_title_search_complete_or_report_absence(self):
        # Review finding: the producer prints `name` with omitempty and itemFromProto leaves Name "" when the metadata is missing, so a
        # row with no name is an item whose title is NOT known. A title search must not call such a listing complete or not_found.
        self.fill(30, BANKS)
        self.cli.add_item(seed_login("S-1", "Z-1", name="x"))
        del self.cli.items[("S-1", "Z-1")]["name"]
        for mode, query, hit in (("title_contains", "zzz", False), ("title_exact", "No such title", False),
                                 ("title_contains", "bank", True), ("title_exact", "Bank", True)):
            with self.subTest(mode=mode, query=query):
                receipt = self.tool("protonpass_discover", mode=mode, vaults=["work"], projection="id_type_title", query=query, limit=100)
                self.assertEqual(receipt["code"], "coverage_unknown")
                self.assertNotIn(receipt["outcome"], ("not_found", "found", "ambiguous"))
                self.assertFalse(receipt["coverage"]["complete"])
                self.assertEqual(bool(receipt["matches"]), hit)  # what was seen is still returned
        # the modes that do not judge by title are unaffected by an untitled row
        by_id = self.tool("protonpass_discover", mode="item_id_exact", vaults=["work"], projection="id_type", query="M-0000", limit=2)
        self.assertEqual((triple(by_id), by_id["coverage"]["complete"]), (FOUND, True))
        missing = self.tool("protonpass_discover", mode="item_id_exact", vaults=["work"], projection="id_type", query="E-9", limit=2)
        self.assertEqual((triple(missing), missing["coverage"]["complete"]), (NOT_FOUND, True))
        listing = self.tool("protonpass_discover", mode="enumerate", vaults=["work"], projection="id_type", limit=100)
        self.assertEqual((triple(listing), listing["coverage"]["complete"]), (FOUND, True))

    def test_a_vault_without_untitled_rows_is_unaffected(self):
        self.fill(30, BANKS)
        receipt = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="zzz", limit=100)
        self.assertEqual((triple(receipt), receipt["coverage"]["complete"]), (NOT_FOUND, True))

    def test_trashed_items_are_not_listed_so_asking_for_them_is_unknown_not_empty(self):
        self.fill(30, BANKS)
        trashed = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="bank",
                            states=["trashed"], limit=10)
        self.assertEqual((triple(trashed), trashed["matches"], trashed["coverage"]["complete"]), (COVERAGE, [], False))
        both = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="bank",
                         states=["active", "trashed"], limit=100)
        self.assertEqual((triple(both), len(both["matches"]), both["coverage"]["complete"]), (COVERAGE, 10, False))

    def test_a_trashed_item_is_absent_from_an_active_search(self):
        self.fill(30, BANKS)
        self.cli.items[("S-1", "M-0000")]["state"] = 2
        receipt = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="bank", limit=100)
        self.assertEqual((triple(receipt), len(receipt["matches"])), (FOUND, 9))
        self.assertNotIn("M-0000", self.ids(receipt))

    def test_backend_failures_are_failures_never_empty_results(self):
        self.fill(30, BANKS)
        args = dict(mode="title_contains", vaults=["work"], projection="id_type_title", query="bank", limit=100)
        self.cli.faults["list"] = ProcessOutcome("exited", 1, b"", b"boom", True)
        failed = self.tool("protonpass_discover", **args)
        self.assertEqual((triple(failed), failed["matches"]), (UPSTREAM, []))
        self.cli.faults["list"] = ProcessOutcome("exited", 0, b"not json", b"", True)
        garbled = self.tool("protonpass_discover", **args)
        self.assertEqual((triple(garbled), garbled["matches"]), (SCHEMA, []))
        self.cli.faults["list"] = ProcessOutcome("timeout", None, b"", b"", True)
        slow = self.tool("protonpass_discover", **args)
        self.assertEqual(slow["matches"], [])
        self.assertNotIn(slow["outcome"], ("found", "not_found", "ok"))
        self.cli.faults["vaults"] = ProcessOutcome("exited", 1, b"", b"", True)
        unbound = self.tool("protonpass_discover", **args)
        self.assertEqual((triple(unbound), unbound["matches"]), (UPSTREAM, []))

    def test_a_row_with_an_unknown_shape_fails_the_whole_listing_closed(self):
        self.fill(10, BANKS[:3])
        self.cli.items[("S-1", "M-0000")]["type"] = "future-kind"
        receipt = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="bank", limit=10)
        self.assertEqual((triple(receipt), receipt["matches"]), (SCHEMA, []))

class Trash(Case):
    WRITE = {"trash": True}

    def setUp(self):
        super().setUp()
        self.target = self.cli.add_item(seed_login("S-1", "L-1", name="Old portal", password=PW, email=MAIL))
        self.cli.add_item(seed_login("S-1", "L-2", name="Keep me", password=PW))
        self.cli.add_item(seed_note("S-1", "N-1", name="Keep note", note=NOTE))
        self.cli.add_item(seed_login("S-2", "L-1", name="Other vault same id", password=PW))

    def trash(self, item_id="L-1", **extra):
        return self.tool("protonpass_trash_item", vault="work", item_id=item_id, **extra)

    def test_one_item_goes_to_the_trash_and_every_other_item_is_untouched(self):
        before = copy.deepcopy(self.cli.items)
        receipt = self.trash()
        self.assertEqual(triple(receipt), OK)
        self.assertEqual((receipt["operation"], receipt["change"]), ("trash.item", "made"))
        self.assertNotIn("value", receipt)
        after = copy.deepcopy(self.cli.items)
        self.assertEqual(after[("S-1", "L-1")]["state"], 2)
        self.assertEqual(after[("S-1", "L-1")]["revision"], before[("S-1", "L-1")]["revision"] + 1)
        for key in before:
            if key != ("S-1", "L-1"):
                self.assertEqual(after[key], before[key], key)  # the same id in the other vault included
        self.assertEqual(self.cli.verbs, ["vaults", "get", "trash"])
        calls = [call for call in self.cli.calls if self.cli.verb(call[0]) == "trash"]
        self.assertEqual(calls, [((EXE, "pass", "items", "trash", "--output=json", "--", "S-1/L-1"), b"")])

    def test_the_item_then_disappears_from_search_and_the_recovery_path_is_the_producers_own(self):
        self.assertEqual(self.ids(self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title",
                                            query="portal", limit=5)), ["L-1"])
        self.trash()
        gone = self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="portal", limit=5)
        self.assertEqual((triple(gone), gone["matches"]), (NOT_FOUND, []))

    def test_permanent_deletion_and_bulk_selection_cannot_be_expressed(self):
        good = (EXE, "pass", "items", "trash", "--output=json", "--", "S-1/L-1")
        self.assertTrue(cc.argv_allowed(good, EXE))
        self.assertEqual(cc.build_trash_argv(EXE, "S-1", "L-1"), good)
        bad = [
            (EXE, "pass", "items", "delete", "--output=json", "--", "S-1/L-1"),
            (EXE, "pass", "items", "delete", "--yes", "--output=json", "--", "S-1/L-1"),
            (EXE, "pass", "items", "trash", "--yes", "--output=json", "--", "S-1/L-1"),
            (EXE, "pass", "items", "trash", "--all", "--output=json"),
            (EXE, "pass", "items", "trash", "--vault=S-1", "--output=json"),
            (EXE, "pass", "items", "trash", "--type=login", "--output=json"),
            (EXE, "pass", "items", "trash", "--older-than=1d", "--output=json"),
            (EXE, "pass", "items", "trash", "--limit=0", "--output=json", "--", "S-1/L-1"),
            (EXE, "pass", "items", "trash", "--dry-run", "--output=json", "--", "S-1/L-1"),
            (EXE, "pass", "items", "trash", "--output=json", "--", "S-1/L-1", "S-1/L-2"),
            (EXE, "pass", "items", "trash", "--output=json", "--"),
            (EXE, "pass", "items", "trash", "--output=json", "S-1/L-1"),
            (EXE, "pass", "items", "trash", "--output=json", "--", "L-1"),
            (EXE, "pass", "items", "trash", "--output=json", "--", "S-1/L-1/x"),
            (EXE, "pass", "items", "trash", "--output=json", "--", "S 1/L-1"),
            (EXE, "pass", "items", "trash", "--output=json", "--", "--all"),
            (EXE, "pass", "trash", "empty", "--output=json"),
            (EXE, "pass", "trash", "restore", "--output=json", "--all"),
            (EXE, "pass", "trash", "list", "--output=json"),
            (EXE, "pass", "items", "restore", "--output=json", "--", "S-1/L-1"),
        ]
        for argv in bad:
            with self.subTest(argv=argv):
                self.assertFalse(cc.argv_allowed(argv, EXE))
        for share, item in (("S-1", ""), ("", "L-1"), ("S 1", "L-1"), ("S-1", "L/1"), ("S-1", "L 1"), ("S-1", "L\n1")):
            with self.assertRaises(ValueError):
                cc.build_trash_argv(EXE, share, item)

    def test_nothing_named_delete_exists_among_the_operations(self):
        from protonpass_tools.core import OPERATIONS

        self.assertFalse([name for name in OPERATIONS if "delete" in name])
        self.assertEqual(self.core.call("delete.item", {"vault": "work", "item_id": "L-1"})["code"], "unknown_operation")
        self.assertEqual(self.cli.calls, [])

    def test_the_trash_setting_is_its_own_standing_permission(self):
        def config(**flags):
            work = {"vault_id": "V-1", "share_id": "S-1", "search": False, "titles": False, "read": []}
            work.update(flags)
            self.write_config({"schema": "protonpass-tools.config/v1",
                               "session": {"directory": "/syn/d1", "type": "user", "executable": EXE},
                               "vaults": {"work": work,
                                          "home": {"vault_id": "V-2", "share_id": "S-2", "search": True, "titles": True, "read": ["login.password"]}}})

        config(search=True, titles=True, read=["login.password"], create=True, update=True)  # everything but trash
        denied = self.trash()
        self.assertEqual((triple(denied), denied["change"]), (SCOPE_DENIED, "none"))
        self.assertEqual(self.cli.calls, [])
        config(trash=True)  # trash alone: no search, titles, read, create or update is needed or implied
        self.assertEqual(triple(self.trash()), OK)
        other = self.tool("protonpass_trash_item", vault="home", item_id="L-1")  # the other vault never had the setting
        self.assertEqual((triple(other), other["change"]), (SCOPE_DENIED, "none"))
        self.assertEqual(self.cli.items[("S-2", "L-1")]["state"], 1)
        unknown = self.tool("protonpass_trash_item", vault="nowhere", item_id="L-1")
        self.assertEqual(triple(unknown), SCOPE_DENIED)
        config(trash="yes")  # not a boolean: the file is unusable and everything fails closed
        self.assertEqual(triple(self.trash("L-2")), DISABLED)
        self.assertEqual(self.cli.items[("S-1", "L-2")]["state"], 1)

    def test_the_other_write_settings_never_authorize_a_trash(self):
        for flags in ({"create": True}, {"update": True}, {"create": True, "update": True, "search": True, "titles": True}):
            with self.subTest(flags=flags):
                work = {"vault_id": "V-1", "share_id": "S-1", "search": False, "titles": False, "read": []}
                work.update(flags)
                self.write_config({"schema": "protonpass-tools.config/v1",
                                   "session": {"directory": "/syn/d1", "type": "user", "executable": EXE}, "vaults": {"work": work}})
                self.assertEqual(triple(self.trash()), SCOPE_DENIED)
        self.assertEqual(self.cli.calls, [])

    def test_status_lists_the_operation_only_where_the_setting_is_on(self):
        scope = self.tool("protonpass_status")["scope"]
        self.assertEqual(scope["work"]["operations"]["trash.item"], {"enabled": True, "reason_required": False})
        self.assertNotIn("trash.item", scope["home"]["operations"])

    def test_the_target_must_be_the_active_item_asked_for_before_anything_is_trashed(self):
        self.cli.items[("S-1", "L-2")]["state"] = 2  # already in the trash
        cases = {"missing": "L-404", "already_trashed": "L-2"}
        for label, item in cases.items():
            with self.subTest(label=label):
                self.cli.calls.clear()
                receipt = self.trash(item)
                self.assertEqual((triple(receipt), receipt["change"]), (UPSTREAM, "none"))
                self.assertEqual(self.cli.verbs, ["vaults", "get"])  # no trash was ever sent
        self.cli.calls.clear()
        self.cli.items[("S-1", "L-3")] = dict(seed_login("S-1", "L-3"), share_id="S-9")  # the CLI answers with another share's item
        self.assertEqual((triple(self.trash("L-3")), self.cli.verbs), (UPSTREAM, ["vaults", "get"]))
        self.cli.calls.clear()
        self.cli.vaults[0]["share_id"] = "S-9"  # the configured pair does not exist
        receipt = self.trash()
        self.assertEqual((triple(receipt), receipt["change"], self.cli.verbs), (UPSTREAM, "none", ["vaults"]))  # as for a create or an update
        self.assertEqual(self.cli.items[("S-1", "L-1")]["state"], 1)

    def test_an_unproved_trash_is_uncertain_after_exactly_one_attempt(self):
        faults = (ProcessOutcome("exited", 1, b"", b"error", True), ProcessOutcome("timeout", None, b"", b"", True),
                  ProcessOutcome("limit", None, b"", b"", True), ProcessOutcome("exited", 0, b"", b"", True),
                  ProcessOutcome("exited", 0, b"not json", b"", True))
        for fault in faults:
            with self.subTest(fault=fault.termination, code=fault.exit_code):
                self.cli.calls.clear()
                self.cli.faults["trash"] = fault
                receipt = self.trash()
                self.assertEqual((triple(receipt), receipt["change"]), (UNCERTAIN_WRITE, "unknown"))
                self.assertEqual(self.cli.verbs.count("trash"), 1)  # never retried

    def test_exit_zero_proves_a_trash_only_together_with_the_producers_own_matching_result_object(self):
        good = {"action": "trashed", "count": 1, "dry_run": False, "ids": ["S-1/L-1"], "kind": "item"}
        wrong = [dict(good, action="deleted"), dict(good, action="moved"), dict(good, count=2), dict(good, dry_run=True),
                 dict(good, ids=["S-1/L-2"]), dict(good, ids=["S-2/L-1"]), dict(good, ids=["S-1/L-1", "S-1/L-2"]), dict(good, ids=[]),
                 {k: v for k, v in good.items() if k != "action"}, dict(good, surprise=1)]
        line = lambda doc: json.dumps(doc).encode() + b"\n"  # the producer prints one document and one LF
        for doc in wrong:
            with self.subTest(doc=doc):
                self.cli.calls.clear()
                self.cli.faults["trash"] = ProcessOutcome("exited", 0, line(doc), b"", True)
                receipt = self.trash()
                self.assertEqual((triple(receipt), receipt["change"]), (UNCERTAIN_WRITE, "unknown"))
        with self.subTest("no final line feed"):
            self.cli.faults["trash"] = ProcessOutcome("exited", 0, json.dumps(good).encode(), b"", True)
            self.assertEqual(triple(self.trash()), UNCERTAIN_WRITE)
        self.cli.faults["trash"] = ProcessOutcome("exited", 0, line(good), b"", True)
        self.assertEqual(triple(self.trash()), OK)  # the matching object proves it
        self.cli.faults["trash"] = ProcessOutcome("exited", 0, line(dict(good, skipped=1)), b"", True)
        self.assertEqual(triple(self.trash()), OK)  # the producer's own skipped count is an allowed key

    def test_a_request_may_name_a_vault_and_an_item_and_nothing_else(self):
        for extra in ({"fields": {"login.password": "x"}}, {"title": "x"}, {"all": True}, {"state": "trashed"}, {"permanent": True}):
            with self.subTest(extra=extra):
                receipt = self.trash(**extra)
                self.assertEqual((triple(receipt), receipt["change"]), (INVALID, "none"))
        for item in ("", "bad\nid", "x" * 513, 5, None):
            receipt = self.core.call("trash.item", {"vault": "work", "item_id": item})
            self.assertEqual((triple(receipt), receipt["change"]), (INVALID, "none"))
        self.assertEqual(triple(self.trash(reason="tidy up")), OK)  # a reason is validated and discarded, as everywhere
        self.assertEqual(self.cli.calls and self.cli.verbs.count("trash"), 1)

    def test_the_log_record_names_no_item_title_or_value(self):
        self.trash()
        records = self.log_dicts()
        self.assertEqual(records[-1]["operation"], "trash.item")
        self.assertEqual(set(records[-1]), {"operation", "vault_keys", "outcome", "code", "timestamp"})
        self.assertNotIn("L-1", json.dumps(records))

    def test_the_official_backend_does_not_offer_trash(self):
        contract = dataclasses.replace(live.CONTRACT, platform_pin=(sys.platform, platform.machine()))
        core = Core(host_identity=live.HOST, config_locator=self.config_path, port=self.port, contracts=(contract,))
        receipt = core.call("trash.item", {"vault": "work", "item_id": "L-1"})
        self.assertEqual((triple(receipt), receipt["change"]), (DISABLED, "none"))
        self.assertEqual(self.port.calls, [])


if __name__ == "__main__":
    unittest.main()
