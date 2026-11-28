"""The entry title in ``read.login`` and ``read.note``: the real core and the real community adapter over the fake community CLI.

The model's call names the item by id AND by its exact title; the core compares the title with the item's real one before the value is
read (the rule ``fill`` has). Every refusal below must happen with no ``items get``, the call that returns a value. Synthetic data only.
"""

import json
import unicodedata
import unittest

from tests.support import (DISABLED, FIELD_MISSING, INVALID, OK, PERMISSION, RESOURCE_INCOMPLETE, SCOPE_DENIED, UPSTREAM, AdapterCase,
                           two_vault_config)
from tests.support.fake_community_cli import seed_login, seed_note
from tests.test_community import ALL, NOTE, PW, CommunityCase

COVERAGE = ("incomplete", "coverage_unknown", "inspect_capability")
MISMATCH = ("denied", "title_mismatch", "correct_request")
NOT_UNIQUE = ("denied", "title_not_unique", "contact_operator")
LOGIN = "Synthetic login"
NOTE_TITLE = "Synthetic note"


class TitledCase(CommunityCase):
    def setUp(self):
        super().setUp()
        self.cli.items[("S-1", "L-1")]["password"] = PW
        self.cli.items[("S-1", "N-1")]["note"] = NOTE
        self.cli.calls.clear()

    def configure(self, **kwargs):
        settings = dict(work_titles=True, work_read=("login.password", "note.body"), work_write=ALL, home_read=("login.password",))
        settings.update(kwargs)
        self.write_config(two_vault_config(**settings))

    def read_login(self, title=LOGIN, **overrides):
        args = {"vault": "work", "item_id": "L-1", "item_title": title, "field": "login.password"}
        args.update(overrides)
        args = {k: v for k, v in args.items() if v is not None}
        return self.core.call("read.login", args)

    def read_note(self, title=NOTE_TITLE, **overrides):
        args = {"vault": "work", "item_id": "N-1", "item_title": title}
        args.update(overrides)
        args = {k: v for k, v in args.items() if v is not None}
        return self.core.call("read.note", args)

    def assertRefused(self, receipt, expected):
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), expected)
        self.assertNotIn("value", receipt)
        self.assertNotIn("get", self.cli.verbs, "the item's value was asked for before the refusal")

    @property
    def steps(self):
        return [verb for verb in self.cli.verbs if verb != "vaults"]  # the adapter's own check of the vault is no step of the title rule

    def assertNothingStarted(self):
        self.assertEqual(self.cli.calls, [])


class Accepted(TitledCase):
    def test_a_correct_unique_title_returns_the_value_after_one_listing_and_one_get(self):
        receipt = self.read_login()
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["value"]), ("ok", "none", PW))
        self.assertEqual(self.steps, ["list", "get"])
        self.cli.calls.clear()
        receipt = self.read_note()
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["value"]), ("ok", "none", NOTE))
        self.assertEqual(self.steps, ["list", "get"])

    def test_the_value_is_the_one_the_call_without_a_title_returns(self):
        self.assertEqual(self.read_login()["value"], self.core.call("read.login", {"vault": "work", "item_id": "L-1",
                         "field": "login.password"}, title_check=False)["value"])

    def test_the_search_permission_is_not_needed_to_read_the_title_for_the_check(self):
        self.configure(work_search=False)
        self.assertEqual(self.read_login()["value"], PW)
        self.assertEqual(self.core.call("discover", {"mode": "enumerate", "vaults": ["work"], "projection": "id_type", "limit": 5}
                                        )["code"], "scope_denied")  # the vault still cannot be searched

    def test_a_title_that_only_looks_like_another_items_is_not_a_duplicate(self):
        for title in ("synthetic login", "Synthetic login ", "Synthetic  login", "Synthetic login 2"):
            self.cli.add_item(seed_login("S-1", "L-" + str(len(self.cli.items)), name=title))
        self.assertEqual(self.read_login()["value"], PW)

    def test_a_same_title_in_another_vault_is_not_a_duplicate(self):
        self.cli.add_item(seed_login("S-2", "X-9", name=LOGIN))
        self.assertEqual(self.read_login()["value"], PW)


class Refused(TitledCase):
    def test_a_vault_without_the_titles_permission_refuses_every_title_the_same_and_asks_for_nothing(self):
        self.configure(work_titles=False)
        receipts = [self.read_login(title) for title in (LOGIN, "Another title", "synthetic login", "x" * 256, "é")]
        receipts += [self.read_note(title) for title in (NOTE_TITLE, "Another title")]
        for receipt in receipts:
            self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), PERMISSION)
            self.assertNotIn("value", receipt)
        self.assertEqual(len({tuple(sorted((k, v) for k, v in r.items() if k not in ("observed_at", "operation"))) for r in receipts}), 1)
        self.assertNothingStarted()

    def test_a_title_that_differs_in_any_way_is_a_mismatch_and_nothing_is_read(self):
        decomposed = unicodedata.normalize("NFD", "Café")
        composed = unicodedata.normalize("NFC", "Café")
        self.cli.items[("S-1", "L-1")]["name"] = composed
        for title in ("synthetic login", "SYNTHETIC LOGIN", "Synthetic login ", " Synthetic login", "Synthetic\u00a0login",
                      "Synthetic  login", "Synthetic login.", "Other", decomposed, "Café "):
            with self.subTest(title=title):
                self.cli.calls.clear()
                self.assertRefused(self.read_login(title), MISMATCH)
        self.cli.calls.clear()
        self.assertEqual(self.read_login(composed)["value"], PW)  # the exact spelling is accepted
        self.cli.calls.clear()
        self.assertRefused(self.read_note(NOTE_TITLE.upper()), MISMATCH)
        self.assertRefused(self.read_note(NOTE_TITLE + " "), MISMATCH)

    def test_an_item_whose_title_another_active_item_has_is_refused_as_not_unique_and_nothing_is_read(self):
        self.cli.add_item(seed_login("S-1", "L-2", name=LOGIN))
        self.assertRefused(self.read_login(), NOT_UNIQUE)
        self.cli.calls.clear()
        self.assertRefused(self.read_login(item_id="L-2"), NOT_UNIQUE)  # from either side
        self.cli.calls.clear()
        self.cli.add_item(seed_note("S-1", "N-2", name=NOTE_TITLE))
        self.assertRefused(self.read_note(), NOT_UNIQUE)
        self.cli.calls.clear()
        self.cli.add_item(seed_note("S-1", "N-3", name=LOGIN))  # a note with the login's title (the type does not matter)
        self.assertRefused(self.read_login(item_id="L-1"), NOT_UNIQUE)

    def test_the_mismatch_is_checked_before_the_duplicate_and_a_missing_item_is_field_missing(self):
        self.cli.add_item(seed_login("S-1", "L-2", name=LOGIN))
        self.assertRefused(self.read_login("Other"), MISMATCH)
        self.cli.calls.clear()
        self.assertRefused(self.read_login(item_id="NO-SUCH"), FIELD_MISSING)

    def test_an_item_that_is_not_active_is_not_read(self):
        self.cli.items[("S-1", "L-1")]["state"] = 2
        self.assertRefused(self.read_login(), FIELD_MISSING)

    def test_a_title_cannot_be_used_on_the_read_permission_alone(self):
        self.configure(work_read=("login.username",))
        self.assertEqual((self.read_login()["code"], self.cli.calls), ("scope_denied", []))
        self.configure(work_read=("login.password",))
        self.assertEqual((self.read_note()["code"], self.cli.calls), ("scope_denied", []))
        self.assertEqual(self.read_login(vault="ghost")["code"], "scope_denied")

    def test_a_listing_that_cannot_prove_it_is_complete_proves_no_uniqueness(self):
        self.core = self.new_core(restrictions_proved=False)
        self.assertRefused(self.read_login(), COVERAGE)
        self.cli.calls.clear()
        self.core = self.new_core()
        self.cli.list_extra = {"has_more": True}
        self.assertRefused(self.read_login(), COVERAGE)

    def test_a_listing_that_fails_or_is_malformed_ends_the_call_before_any_value_is_read(self):
        from protonpass_tools.runner import ProcessOutcome
        self.cli.faults["list"] = ProcessOutcome("exited", 1, b"", b"nope", True)
        receipt = self.read_login()
        self.assertEqual(receipt["code"], "upstream_unavailable")
        self.assertNotIn("value", receipt)
        self.assertEqual(self.steps, ["list"])
        self.cli.calls.clear()
        self.cli.faults["list"] = ProcessOutcome("exited", 0, b"not json", b"", True)
        receipt = self.read_login()
        self.assertEqual(receipt["code"], "schema_mismatch")
        self.assertEqual(self.steps, ["list"])


class Shape(TitledCase):
    def test_a_call_without_a_title_or_with_a_bad_one_is_invalid_and_starts_nothing(self):
        bad = (None, "", 5, ["Synthetic login"], "line\nbreak", "tab\there", "nul\x00", "bidi\u202e", "zero\u200bwidth", "x" * 100000, "\ud800")
        for title in bad:
            with self.subTest(title=repr(title)[:30]):
                receipt = self.read_login(title)
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), INVALID)
                self.assertNotIn("value", receipt)
                receipt = self.read_note(title)
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), INVALID)
        self.assertNothingStarted()

    def test_a_title_as_long_as_a_search_query_may_be_is_a_mismatch_not_a_shape_error(self):
        from protonpass_tools.contracts import Limits
        limit = Limits().title_query_bytes
        self.assertEqual(self.read_login("é" * (limit // 2))["code"], "title_mismatch")
        self.assertEqual(self.read_login("é" * (limit // 2 + 1))["code"], "invalid_request")

    def test_the_title_check_is_no_argument_of_the_call(self):
        for extra in ({"title_check": False}, {"title_check": True}):
            self.assertEqual(self.read_login(**extra)["code"], "invalid_request")
        self.assertNothingStarted()


class Bounds(TitledCase):
    """The bounds that the shape check puts on a titled read, each pinned at its edge (the mutation run showed them unpinned)."""

    def test_a_request_over_the_size_limit_is_invalid_before_the_vault_is_looked_up(self):
        for call in (self.read_login, self.read_note):
            with self.subTest(call=call.__name__):
                receipt = call(vault="v" * (16 * 1024))  # each field is within its own bound; only the whole request is too big
                self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"]), INVALID)
        self.assertNothingStarted()

    def test_a_vault_name_or_reason_over_one_mebibyte_is_invalid_whatever_the_request_limit_is(self):
        import dataclasses
        import platform
        import sys

        from protonpass_tools import community_cli, live
        from protonpass_tools.contracts import Limits
        from protonpass_tools.core import Core
        contract = dataclasses.replace(live.COMMUNITY_CONTRACT, platform_pin=(sys.platform, platform.machine()))
        self.core = Core(host_identity=live.COMMUNITY_HOST, config_locator=self.config_path, port=community_cli.CommunityAdapter(self.cli),
                         contracts=(contract,), limits=Limits(request_bytes=4 << 20))
        edge = 1 << 20
        for call in (self.read_login, self.read_note):
            with self.subTest(call=call.__name__):
                self.assertEqual(call(vault="v" * (edge + 1))["code"], "invalid_request")
                self.assertEqual(call(reason="r" * (edge + 1))["code"], "invalid_request")
                self.assertEqual(call(vault="v" * edge)["code"], "scope_denied")  # at the bound the name is only an unknown vault
        self.assertNothingStarted()

    def test_an_item_id_of_one_byte_is_a_valid_id(self):
        self.cli.add_item(seed_note("S-1", "N", name="One byte"))
        self.cli.items[("S-1", "N")]["note"] = NOTE
        receipt = self.read_note("One byte", item_id="N")
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["value"]), ("ok", "none", NOTE))
        self.assertEqual(self.read_note("One byte", item_id="")["code"], "invalid_request")


class TitleListing(AdapterCase):
    """The one listing of the title check, seen at the port seam (scripted results, a fake clock). It is made in the bound session, before
    the value is read, and what it returns is judged like any listing: late, unusable or over a limit it ends the call."""

    VALUE = "synthetic-read-value"
    ARGS = {"vault": "work", "item_id": "I-1", "item_title": "t", "field": "login.password"}  # the record of good_result() is I-1 named "t"

    def setUp(self):
        super().setUp()
        self.write_config(two_vault_config(work_titles=True, work_read=("login.password",)))
        self.selected_ok = True  # the tests that read a value select one

    def titled(self, results, advances=(), **limits):
        from protonpass_tools.contracts import Limits
        from tests.test_discovery_faults import ClockedPort, FakeClock, clocked

        clock = FakeClock()
        port = ClockedPort(clock, results, advances)
        core = self.make_core(port=port, contracts=(self.contract(),), limits=Limits(**limits))
        with clocked(clock):
            return self.call("read.login", dict(self.ARGS), core), port

    def assertNoValue(self, receipt, port, expected):
        self.assertTriple(receipt, expected)
        self.assertNotIn("value", receipt)
        self.assertEqual([request.role for request in port.requests], ["discovery"])

    def test_the_listing_is_made_in_the_bound_session_for_the_bound_vault(self):
        from tests.support import EXE
        from tests.test_discovery_faults import good_result
        from tests.test_read import read_result

        receipt, port = self.titled([good_result(), read_result(self.VALUE)])
        self.assertEqual(receipt["value"], self.VALUE)
        listing = port.requests[0]
        self.assertEqual((listing.role, listing.executable, listing.session_directory, listing.share_id, listing.vault_id),
                         ("discovery", EXE, "/syn/d1", "S-1", "V-1"))
        self.assertGreater(listing.remaining_s, 0)

    def test_a_listing_that_returns_after_the_deadline_is_never_accepted_and_the_deadline_itself_is_late(self):
        from tests.test_discovery_faults import good_result
        from tests.test_read import read_result

        for advance in (61.0, 60.0):
            with self.subTest(advance=advance):
                self.assertNoValue(*self.titled([good_result(), read_result(self.VALUE)], [advance]), RESOURCE_INCOMPLETE)
        receipt, port = self.titled([good_result(), read_result(self.VALUE)], [59.5])  # half a second left is not late
        self.assertEqual((receipt["code"], receipt["value"], len(port.requests)), ("none", self.VALUE, 2))

    def test_a_result_that_is_no_port_result_ends_the_call_as_upstream_unavailable(self):
        class Raising:
            def __init__(self):
                self.requests = []

            def execute(self, request):
                self.requests.append(request)
                raise RuntimeError("EXC-SENTINEL")

        for case, result in (("none", None), ("a str", "listing"), ("an object", object())):
            with self.subTest(case=case):
                self.assertNoValue(*self.titled([result]), UPSTREAM)
        port = Raising()
        receipt = self.call("read.login", dict(self.ARGS), self.make_core(port=port, contracts=(self.contract(),)))
        self.assertTriple(receipt, UPSTREAM)
        self.assertNotIn("EXC-SENTINEL", json.dumps(receipt))
        self.assertEqual(len(port.requests), 1)

    def test_a_listing_that_lost_its_process_but_is_complete_and_valid_stands(self):
        from tests.test_discovery_faults import good_result
        from tests.test_read import read_result

        receipt, port = self.titled([good_result(contained=False), read_result(self.VALUE)])
        self.assertEqual((receipt["code"], receipt["value"], len(port.requests)), ("none", self.VALUE, 2))
        self.assertNoValue(*self.titled([good_result(contained=False, completion="malformed")]), UPSTREAM)  # a lost, invalid one does not

    def test_the_record_ceiling_counts_the_listing_from_zero(self):
        from tests.test_discovery_faults import good_result
        from tests.test_read import read_result

        receipt, port = self.titled([good_result(), read_result(self.VALUE)], scanned_records=1)  # one record, a ceiling of one
        self.assertEqual((receipt["code"], len(port.requests)), ("none", 2))
        self.assertNoValue(*self.titled([good_result()], scanned_records=0), RESOURCE_INCOMPLETE)


class WithoutATitle(TitledCase):
    """run_with_secret and the process-local selected read call the core with ``title_check=False``: as on main, one ``items get``."""

    def test_the_untitled_read_asks_for_the_item_only_and_takes_no_title(self):
        args = {"vault": "work", "item_id": "L-1", "field": "login.password"}
        self.assertEqual(self.core.call("read.login", args, title_check=False)["value"], PW)
        self.assertEqual(self.steps, ["get"])
        self.cli.calls.clear()
        self.assertEqual(self.core.call("read.note", {"vault": "work", "item_id": "N-1"}, title_check=False)["value"], NOTE)
        self.assertEqual(self.steps, ["get"])
        self.cli.calls.clear()
        for operation, extra in (("read.login", {"field": "login.password"}), ("read.note", {})):
            receipt = self.core.call(operation, dict({"vault": "work", "item_id": "L-1", "item_title": LOGIN}, **extra), title_check=False)
            self.assertEqual(receipt["code"], "invalid_request")
        self.assertNothingStarted()

    def test_the_untitled_read_works_in_a_vault_without_titles(self):
        self.configure(work_titles=False)
        self.assertEqual(self.core.call("read.login", {"vault": "work", "item_id": "L-1", "field": "login.password"},
                                        title_check=False)["value"], PW)

    def test_the_titled_call_is_the_default(self):
        receipt = self.core.call("read.login", {"vault": "work", "item_id": "L-1", "field": "login.password"})
        self.assertEqual(receipt["code"], "invalid_request")
        self.assertNothingStarted()

    def test_the_flag_changes_nothing_for_the_other_operations(self):
        self.assertEqual(self.core.call("status", {}, title_check=False)["outcome"], "ok")
        self.assertEqual(self.core.call("discover", {"mode": "enumerate", "vaults": ["work"], "projection": "id_type", "limit": 5},
                                        title_check=False)["outcome"], "found")


if __name__ == "__main__":
    unittest.main()
