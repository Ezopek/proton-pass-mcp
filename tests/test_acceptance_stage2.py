"""The scripted parts of stage 2 of the acceptance procedure against the real server, core and adapter over the fake community CLI.

Each scenario is the call a step of docs/ACCEPTANCE.md makes against the synthetic vaults (the two-vault configuration of
``acceptance.cli.build_config``); the receipt must be one the table in ``acceptance/expect.py`` (which the document is checked against)
lists for that step. HARNESS ONLY: no account, no process; the live results are what the procedure is for. Synthetic data only.
"""

import unittest

from acceptance import OTHER_VAULT, VAULT
from acceptance.cli import build_config
from acceptance.expect import EXPECT
from tests.support import EXE
from tests.test_run_with_secret import FakeChild
from tests.test_server_tools import SESSION, ToolsCase

SHARE_ID_OF_THE_OTHER_VAULT = "Zm9vYmFyYmF6_-8="  # the shape of a real share id: it is no vault key
CHECK = ["/usr/bin/python3", "-B", "-I", "/syn/check_secret.py", "--echo"]


class Stage2(ToolsCase):
    def configure(self, work=None, home=None):
        self.write_config(build_config(EXE, SESSION["directory"], "V-1", "S-1", other=("V-2", "S-2")))

    def setUp(self):
        super().setUp()
        self.child = FakeChild()
        self.server.spawn = self.child

    def expect(self, step, receipt):
        self.assertIn((receipt["outcome"], receipt["code"]), EXPECT[step], receipt)

    def search(self, vaults=(VAULT,), **overrides):
        return super().search(**dict({"vaults": list(vaults)}, **overrides))[0]

    def run_tool(self, **overrides):
        arguments = {"vault": VAULT, "item_id": "L-1", "field": "login.password", "command": CHECK}
        arguments.update(overrides)
        return self.tool("run_with_secret", arguments)[0]

    def assertNothingWasRun(self):
        self.assertEqual(self.child.starts, [])


class A2(Stage2):
    def test_a_listing_is_metadata_only_and_titles_come_only_with_the_projection_and_the_permission(self):
        receipt = self.search()
        self.expect("A2-list", receipt)
        self.assertTrue(receipt["coverage"]["complete"])
        self.assertEqual([set(match) for match in receipt["matches"]], [{"vault", "id", "type"}] * 2)
        titled = self.search(projection="id_type_title")
        self.assertEqual([set(match) for match in titled["matches"]], [{"vault", "id", "type", "title"}] * 2)
        ids_only = self.search(vaults=(OTHER_VAULT,))  # titles off: ids and types, never a title
        self.expect("A2-list", ids_only)
        self.assertEqual([set(match) for match in ids_only["matches"]], [{"vault", "id", "type"}])

    def test_a_title_from_the_vault_that_has_titles_off_is_refused_and_returns_no_match(self):
        for overrides in ({"projection": "id_type_title"}, {"query": "login"}):
            with self.subTest(overrides=overrides):
                receipt = self.search(vaults=(OTHER_VAULT,), **overrides)
                self.expect("A2-titles-off", receipt)
                self.assertEqual(receipt.get("matches", []), [])

    def test_a_listing_cut_by_its_limit_is_incomplete_with_the_reason_and_is_never_a_not_found(self):
        receipt = self.search(limit=1)
        self.expect("A2-incomplete", receipt)
        self.assertEqual(len(receipt["matches"]), 1)
        self.assertEqual((receipt["coverage"]["complete"], receipt["coverage"]["limit_reached"], receipt["coverage"]["limit_reason"]),
                         (False, True, "matches_over_limit"))

    def test_a_title_query_that_matches_no_title_is_absence_only_on_a_complete_listing(self):
        receipt = self.search(projection="id_type_title", query="example.invalid")  # the words of a username, not of a title
        self.expect("A2-absent", receipt)
        self.assertEqual((receipt["matches"], receipt["coverage"]["complete"]), ([], True))

    def test_a_listing_the_producer_marks_partial_is_incomplete_whatever_it_shows(self):
        self.cli.list_extra = {"has_more": True}
        receipt = self.search(projection="id_type_title", query="example.invalid")
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["coverage"]["complete"]), ("incomplete", "coverage_unknown", False))
        self.assertNotEqual(receipt["outcome"], "not_found")  # this is the case that cannot be provoked on a healthy account: shown here only


class A4(Stage2):
    def test_the_share_id_of_another_vault_is_no_vault_key_and_nothing_is_asked_or_run(self):
        self.cli.calls.clear()
        receipt = self.run_tool(vault=SHARE_ID_OF_THE_OTHER_VAULT, item_id="X-1")
        self.expect("A4-share-id", receipt)
        self.assertEqual((self.cli.calls, "stdout" in receipt), ([], False))
        self.assertNothingWasRun()

    def test_the_other_vault_has_nothing_readable_so_it_is_refused_before_the_backend_is_asked(self):
        self.cli.calls.clear()
        for field in ("login.password", "note.body"):
            receipt = self.run_tool(vault=OTHER_VAULT, item_id="X-1", field=field)
            self.expect("A4-other-vault", receipt)
            self.assertEqual("stdout" in receipt, False)
        self.assertEqual(self.cli.calls, [])
        self.assertNothingWasRun()

    def test_an_item_of_the_other_vault_under_this_vaults_key_does_not_resolve_and_is_never_run_against(self):
        receipt = self.run_tool(item_id="X-1")
        self.expect("A4-other-item", receipt)
        self.assertEqual(("stdout" in receipt, "exit_code" in receipt), (False, False))
        self.assertNothingWasRun()

    def test_the_audit_lines_of_the_refusals_name_the_vault_key_and_hold_no_value_and_no_id_of_the_configuration(self):
        self.run_tool(vault=OTHER_VAULT, item_id="X-1")
        self.run_tool(item_id="X-1")
        lines = self.audit()
        self.assertEqual([(l["tool"], l["outcome"]) for l in lines][0], ("run_with_secret", "denied"))
        self.assertIn(lines[1]["outcome"], ("not_found", "unavailable"))
        self.assertEqual([l["argv0"] for l in lines], ["/usr/bin/python3"] * 2)
        self.assertEqual(lines[0]["vault"], OTHER_VAULT)


class Reads(Stage2):
    def test_the_read_selectors_of_the_test_vault_allow_the_reads_and_the_other_vault_refuses_them(self):
        receipt, _ = self.tool("read_login", {"vault": VAULT, "item_id": "L-1", "item_title": "Synthetic login", "field": "login.password"})
        self.assertEqual((receipt["outcome"], receipt["code"]), ("ok", "none"))
        receipt, _ = self.tool("read_login", {"vault": OTHER_VAULT, "item_id": "X-1", "item_title": "Synthetic login", "field": "login.password"})
        self.assertEqual((receipt["outcome"], receipt["code"]), ("denied", "scope_denied"))


class Table(unittest.TestCase):
    def test_every_pair_of_the_new_steps_is_a_pair_the_code_can_return(self):
        known = {("found", "none"), ("incomplete", "resource_limit"), ("denied", "scope_denied"), ("not_found", "none"), ("ok", "none"),
                 ("denied", "invalid_request"), ("unavailable", "scope_denied"), ("unavailable", "upstream_unavailable")}
        for key, pairs in EXPECT.items():
            if key.split("-")[0] in ("A2", "A3", "A4", "A5"):
                self.assertTrue(set(pairs) <= known, key)
