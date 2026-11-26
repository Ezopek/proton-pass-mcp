"""Why is a discovery answer `resource_limit`? (live follow-up: an `enumerate` of the real synthetic vault came back incomplete/resource_limit while
`title_contains` over the SAME listing was found and complete, and the receipt could not say which limit had been hit.)

HARNESS ONLY: the real Core and the real community adapter over the fake community CLI; no network, credential or session. The characterization
tests (class Causes) show what the pre-existing code already does: four different causes give the SAME receipt triple, and which causes also
break a title search. The class Reasons is the demonstrated gap: nothing in the receipt names the cause. The fix is one bounded fixed word,
``coverage.limit_reason``, present only when a limit was reached.
"""

import dataclasses
import platform
import sys
import time

from protonpass_tools import community_cli as cc
from protonpass_tools import live
from protonpass_tools.contracts import Limits
from protonpass_tools.core import Core
from protonpass_tools.pass_cli import ProcessOutcome
from tests.support import EXE, FOUND, HarnessCase, RESOURCE_INCOMPLETE, RESOURCE_UNAVAILABLE, NOT_FOUND, triple, two_vault_config
from tests.support.fake_community_cli import FakeCommunityCli, seed_login

ENUMERATE = {"mode": "enumerate", "vaults": ["work"], "projection": "id_type", "limit": 100}
SEARCH = {"mode": "title_contains", "vaults": ["work"], "projection": "id_type_title", "query": "needle", "limit": 100}


class SlowList:
    """A runner that makes the item listing slow (the other calls are immediate): a cold, slow first listing."""

    def __init__(self, cli, delay):
        self.cli, self.delay = cli, delay

    def run(self, spec):
        if tuple(spec.argv[2:4]) == ("items", "list"):  # (`vaults list` also contains the word "list"; it stays fast)
            time.sleep(self.delay)
        return self.cli.run(spec)


class Base(HarnessCase):
    def setUp(self):
        super().setUp()
        self.cli = FakeCommunityCli(EXE)
        self.cli.add_vault("S-1", "V-1")
        self.cli.add_vault("S-2", "V-2")
        self.write_config(two_vault_config(work_titles=True, work_read=("login.password",), home_titles=False))

    def core(self, limits=None, runner=None):
        contract = dataclasses.replace(live.COMMUNITY_CONTRACT, platform_pin=(sys.platform, platform.machine()))
        return Core(host_identity=live.COMMUNITY_HOST, config_locator=self.config_path, port=cc.CommunityAdapter(runner or self.cli),
                    contracts=(contract,), limits=limits or Limits())

    def fill(self, total, needles=5):
        for i in range(total - needles):
            self.cli.add_item(seed_login("S-1", "F-%04d" % i, name="Filler entry %04d" % i))
        for i in range(needles):
            self.cli.add_item(seed_login("S-1", "N-%04d" % i, name="Special Needle %d" % i))


class Causes(Base):
    """Characterization: what the code did BEFORE the reason field, and what that implies for reading the live receipt."""

    def test_four_different_causes_give_the_same_enumerate_receipt_triple(self):
        self.fill(150)
        receipts = {}
        receipts["more_than_limit_active_entries"] = self.core().call("discover", ENUMERATE)
        receipts["output_budget"] = self.core(Limits(metadata_stdout_bytes=1500)).call("discover", ENUMERATE)
        self.fill(0, 0)
        self.cli.faults["list"] = ProcessOutcome("timeout", None, b"", b"", True)
        receipts["timeout_outcome"] = self.core().call("discover", ENUMERATE)
        receipts["record_ceiling"] = self.core(Limits(scanned_records=50)).call("discover", ENUMERATE)
        for name, receipt in receipts.items():
            with self.subTest(cause=name):
                self.assertEqual(triple(receipt), RESOURCE_INCOMPLETE)
                self.assertTrue(receipt["coverage"]["limit_reached"])
                self.assertFalse(receipt["coverage"]["complete"])
        self.assertEqual(len(receipts["more_than_limit_active_entries"]["matches"]), 100)  # only this one still returned the first 100

    def test_a_title_search_is_not_hurt_by_the_vault_having_more_than_limit_entries_but_is_by_every_listing_limit(self):
        # This is the inference from the live receipt: a title search completed over the same listing, so a listing limit (output budget,
        # record ceiling, timeout) did not hit that call; "more than 100 active entries" is the cause that leaves it untouched.
        self.fill(150)
        ok = self.core().call("discover", SEARCH)
        self.assertEqual((triple(ok), len(ok["matches"]), ok["coverage"]["complete"]), (FOUND, 5, True))
        self.assertEqual(triple(self.core().call("discover", dict(SEARCH, query="zzz"))), NOT_FOUND)
        for limits in (Limits(metadata_stdout_bytes=1500), Limits(scanned_records=50)):
            with self.subTest(limits=limits):
                hit = self.core(limits).call("discover", SEARCH)
                self.assertEqual(triple(hit), RESOURCE_INCOMPLETE)
                self.assertTrue(hit["coverage"]["limit_reached"])
        slow = self.core(Limits(wall_clock_s=0.05), SlowList(self.cli, 0.2)).call("discover", SEARCH)
        self.assertEqual(triple(slow), RESOURCE_INCOMPLETE)

    def test_exactly_the_limit_is_not_a_limit(self):
        self.fill(100)
        receipt = self.core().call("discover", ENUMERATE)
        self.assertEqual((triple(receipt), len(receipt["matches"]), receipt["coverage"]["limit_reached"]), (FOUND, 100, False))


class Reasons(Base):
    def reason(self, receipt):
        return receipt["coverage"].get("limit_reason")

    def test_more_than_limit_matches(self):
        self.fill(150)
        receipt = self.core().call("discover", ENUMERATE)
        self.assertEqual(self.reason(receipt), "matches_over_limit")
        small = self.core().call("discover", dict(ENUMERATE, limit=10))
        self.assertEqual(self.reason(small), "matches_over_limit")

    def test_the_listing_output_budget(self):
        self.fill(150)
        for request in (ENUMERATE, SEARCH):
            self.assertEqual(self.reason(self.core(Limits(metadata_stdout_bytes=1500)).call("discover", request)), "output_limit")

    def test_the_scanned_record_ceiling(self):
        self.fill(150)
        for request in (ENUMERATE, SEARCH):
            self.assertEqual(self.reason(self.core(Limits(scanned_records=50)).call("discover", request)), "records_limit")

    def test_a_timeout_reported_by_the_process_and_a_listing_that_returns_after_the_deadline(self):
        self.fill(20)
        self.cli.faults["list"] = ProcessOutcome("timeout", None, b"", b"", True)
        self.assertEqual(self.reason(self.core().call("discover", ENUMERATE)), "timeout")
        late = self.core(Limits(wall_clock_s=0.05), SlowList(self.cli, 0.2)).call("discover", ENUMERATE)
        self.assertEqual(triple(late), RESOURCE_INCOMPLETE)
        self.assertEqual(self.reason(late), "timeout")

    def test_a_busy_instance_is_named_as_such(self):
        self.fill(20)
        core = self.core(Limits(concurrent_calls=1))
        core._permits.acquire()  # another call holds the only permit
        receipt = core.call("discover", ENUMERATE)
        self.assertEqual(triple(receipt), RESOURCE_UNAVAILABLE)
        self.assertEqual(self.reason(receipt), "busy")
        self.assertEqual(self.cli.calls, [])

    def test_no_reason_is_given_when_no_limit_was_reached_or_the_answer_failed_for_another_reason(self):
        self.fill(20)
        full = self.core().call("discover", ENUMERATE)
        self.assertNotIn("limit_reason", full["coverage"])
        self.assertNotIn("limit_reason", self.core().call("discover", SEARCH)["coverage"])
        self.cli.faults["list"] = ProcessOutcome("exited", 1, b"", b"x", True)
        failed = self.core().call("discover", ENUMERATE)
        self.assertEqual(failed["code"], "upstream_unavailable")
        self.assertNotIn("limit_reason", failed["coverage"])
        denied = self.core().call("discover", dict(ENUMERATE, vaults=["home"], projection="id_type_title"))
        self.assertNotIn("coverage", denied)  # a refused scope has no coverage object at all

    def test_the_reason_is_one_of_five_fixed_words_and_never_carries_data(self):
        words = set()
        self.fill(150)
        for core in (self.core(), self.core(Limits(metadata_stdout_bytes=1500)), self.core(Limits(scanned_records=50))):
            words.add(self.reason(core.call("discover", ENUMERATE)))
        self.assertEqual(words, {"matches_over_limit", "output_limit", "records_limit"})
        for word in words:
            self.assertRegex(word, r"^[a-z_]{4,24}$")
