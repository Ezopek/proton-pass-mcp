"""Review follow-up (LIVE-FOLLOWUP-PLUGIN-REVIEW.txt): an untitled record only makes a title answer unknown when it COULD be the answer, and the
200-entries / limit-10 result shape. HARNESS ONLY: the real Core and community adapter over the fake community CLI; no network, no credential.

The existing proof of 200 entries / 10 matching with limit 100 is tests/test_search_trash.py::Search::
test_200_entries_with_10_bank_titles_return_exactly_those_ten_with_no_coverage_warning (kept as it is); this file adds limit 10 and truncation.
"""

import json

from tests.support import COVERAGE, FOUND, NOT_FOUND, RESOURCE_INCOMPLETE, triple
from tests.support.fake_community_cli import seed_login, seed_note
from tests.test_search_trash import BANKS, Case


def untitled(cli, share, item_id, maker):
    """An active entry the producer lists WITHOUT a name (it prints `name` with omitempty)."""
    doc = cli.add_item(maker(share, item_id, name="x"))
    del doc["name"]
    return doc


class UntitledRecords(Case):
    def search(self, mode, query, **extra):
        args = dict(mode=mode, vaults=["work"], projection="id_type_title", query=query, limit=100)
        args.update(extra)
        return self.tool("protonpass_discover", **args)

    def setUp(self):
        super().setUp()
        self.cli.add_item(seed_login("S-1", "A-1", name="Bank login"))
        self.cli.add_item(seed_login("S-1", "A-2", name="Other login"))
        self.cli.add_item(seed_note("S-1", "A-3", name="Bank note"))

    # -- a record that the type filter excludes cannot be the answer ---------------------------------------------------------------
    def test_an_untitled_note_does_not_make_a_login_only_search_unknown(self):
        untitled(self.cli, "S-1", "U-1", seed_note)
        for mode, query in (("title_contains", "bank"), ("title_exact", "Bank login")):
            with self.subTest(mode=mode, positive=True):
                receipt = self.search(mode, query, type_filter="login")
                self.assertEqual((triple(receipt), receipt["coverage"]["complete"]), (FOUND, True))
                self.assertEqual([m["id"] for m in receipt["matches"]], ["A-1"])
        for mode, query in (("title_contains", "zzz"), ("title_exact", "No such title")):
            with self.subTest(mode=mode, positive=False):
                receipt = self.search(mode, query, type_filter="login")
                self.assertEqual((triple(receipt), receipt["matches"], receipt["coverage"]["complete"]), (NOT_FOUND, [], True))

    def test_an_untitled_login_does_not_make_a_note_only_search_unknown(self):
        untitled(self.cli, "S-1", "U-1", seed_login)
        receipt = self.search("title_contains", "zzz", type_filter="note")
        self.assertEqual((triple(receipt), receipt["coverage"]["complete"]), (NOT_FOUND, True))

    # -- a record that COULD be the answer keeps the answer unknown ------------------------------------------------------------------
    def test_an_untitled_record_of_the_requested_type_keeps_the_answer_unknown(self):
        untitled(self.cli, "S-1", "U-1", seed_login)
        for mode, query in (("title_contains", "zzz"), ("title_exact", "No such title")):
            with self.subTest(mode=mode):
                receipt = self.search(mode, query, type_filter="login")
                self.assertEqual(triple(receipt), COVERAGE)
                self.assertFalse(receipt["coverage"]["complete"])
        seen = self.search("title_contains", "bank", type_filter="login")
        self.assertEqual((triple(seen), [m["id"] for m in seen["matches"]], seen["coverage"]["complete"]), (COVERAGE, ["A-1"], False))

    def test_without_a_type_filter_any_untitled_record_keeps_the_answer_unknown(self):
        untitled(self.cli, "S-1", "U-1", seed_note)
        for mode, query in (("title_contains", "zzz"), ("title_exact", "No such title")):
            with self.subTest(mode=mode):
                receipt = self.search(mode, query)
                self.assertEqual((triple(receipt), receipt["coverage"]["complete"]), (COVERAGE, False))

    def test_the_other_modes_ignore_untitled_records_as_before(self):
        untitled(self.cli, "S-1", "U-1", seed_note)
        by_id = self.search("item_id_exact", "A-1", type_filter="login", projection="id_type")
        self.assertEqual((triple(by_id), by_id["coverage"]["complete"]), (FOUND, True))
        listing = self.tool("protonpass_discover", mode="enumerate", vaults=["work"], projection="id_type", limit=100)
        self.assertEqual((triple(listing), listing["coverage"]["complete"]), (FOUND, True))

    def test_an_untitled_record_is_judged_the_same_for_two_vaults_by_its_own_type(self):
        # one vault with an untitled note (excluded by the filter), the other with an untitled login (relevant)
        from tests.support import two_vault_config

        self.write_config(two_vault_config(work_titles=True, home_titles=True, work_read=("login.password",)))
        untitled(self.cli, "S-1", "U-1", seed_note)
        self.cli.add_item(seed_login("S-2", "H-1", name="Home bank"))
        clean = self.tool("protonpass_discover", mode="title_contains", vaults=["work", "home"], projection="id_type_title", query="bank",
                          type_filter="login", limit=100)
        self.assertEqual((triple(clean), clean["coverage"]["complete"]), (FOUND, True))
        untitled(self.cli, "S-2", "U-2", seed_login)
        unsure = self.tool("protonpass_discover", mode="title_contains", vaults=["work", "home"], projection="id_type_title", query="bank",
                           type_filter="login", limit=100)
        self.assertEqual((triple(unsure), unsure["coverage"]["complete"]), (COVERAGE, False))


class TwoHundredEntries(Case):
    """200 synthetic entries, 10 with 'bank' in some case: the limit-10 shape and a real truncation (limit_reason from the live follow-up)."""

    def search(self, limit):
        return self.tool("protonpass_discover", mode="title_contains", vaults=["work"], projection="id_type_title", query="bank", limit=limit)

    def test_limit_ten_returns_exactly_the_ten_with_no_truncation_and_no_reason(self):
        self.fill(200, BANKS)
        self.assertEqual(len(self.cli.items), 200)
        receipt = self.search(10)
        self.assertEqual(triple(receipt), FOUND)
        self.assertEqual(len(receipt["matches"]), 10)
        self.assertEqual(sorted(m["title"] for m in receipt["matches"]), sorted(BANKS))
        self.assertEqual((receipt["coverage"]["complete"], receipt["coverage"]["limit_reached"]), (True, False))
        self.assertNotIn("limit_reason", receipt["coverage"])

    def test_one_below_the_matches_is_a_real_truncation_with_its_reason(self):
        self.fill(200, BANKS)
        receipt = self.search(9)
        self.assertEqual(triple(receipt), RESOURCE_INCOMPLETE)
        self.assertEqual(len(receipt["matches"]), 9)
        self.assertEqual((receipt["coverage"]["complete"], receipt["coverage"]["limit_reached"], receipt["coverage"]["limit_reason"]),
                         (False, True, "matches_over_limit"))
        self.assertEqual([m["id"] for m in receipt["matches"]], ["M-%04d" % i for i in range(9)])  # deterministic: the first nine by id

    def test_more_than_ten_matches_with_limit_ten_truncates_to_ten(self):
        self.fill(200, BANKS + ("Another BANK entry", "Bank number twelve"))  # twelve matches
        receipt = self.search(10)
        self.assertEqual(triple(receipt), RESOURCE_INCOMPLETE)
        self.assertEqual((len(receipt["matches"]), receipt["coverage"]["limit_reason"]), (10, "matches_over_limit"))
        self.assertTrue(json.dumps(receipt))  # (a plain, serializable receipt)

    def test_the_existing_proof_with_limit_one_hundred_is_still_the_same_shape(self):
        self.fill(200, BANKS)
        receipt = self.search(100)
        self.assertEqual((triple(receipt), len(receipt["matches"]), receipt["coverage"]["complete"]), (FOUND, 10, True))
