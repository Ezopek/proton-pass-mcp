"""Story 1.2: exact metadata discovery through the real core, adapter and fake CLI (design section 7)."""

import json
import re
import unittest

from tests.support import (
    AMBIGUOUS, COVERAGE, COVERAGE_ONE_TITLE, DEL, DISABLED, EXE, FOUND, INVALID, INVALID_REASON, NOT_FOUND, OBSERVED_AT,
    RESOURCE_INCOMPLETE, SCHEMA, SCOPE_DENIED, SCOPE_FAIL, UPSTREAM, AdapterCase, make_config, two_vault_config,
)
from tests.support.fake_contract import make_contract
from tests.support.fake_pass_cli import SENT, FakeItem, Fault, record_dict

# Cf: ZWSP, RLO, BOM; Zl; Zp (spelled as escapes so the intent is auditable)
ESCAPED_CONTROLS = tuple(chr(c) for c in (0x200B, 0x202E, 0xFEFF, 0x2028, 0x2029)) + ("​", "‮", "﻿", " ", " ")
COVERAGE_KEYS = {"vaults", "states", "type_filter", "visibility_contract", "started_at", "ended_at", "complete", "limit_reached"}


def m(vault, item_id, type_="login", **extra):
    return dict({"vault": vault, "id": item_id, "type": type_}, **extra)


class Found(AdapterCase):
    """A1, A2, A3."""

    def test_A1_enumerate_one_vault_id_type_and_exact_argv(self):
        receipt = self.discover()
        self.assertTriple(receipt, FOUND)
        self.assertReceiptShape(receipt, "discover")
        self.assertEqual(set(receipt), {"schema", "operation", "outcome", "code", "next_action", "observed_at", "matches", "coverage"})
        self.assertEqual(receipt["matches"], [m("work", "I-1"), m("work", "I-2", "note")])
        coverage = receipt["coverage"]
        self.assertEqual(set(coverage), COVERAGE_KEYS)
        self.assertEqual((coverage["vaults"], coverage["states"], coverage["type_filter"], coverage["complete"], coverage["limit_reached"]),
                         (["work"], ["active"], None, True, False))
        self.assertEqual(coverage["visibility_contract"], "fake-pass-cli-offline-v0")
        self.assertRegex(coverage["started_at"], OBSERVED_AT)
        self.assertRegex(coverage["ended_at"], OBSERVED_AT)
        self.assertLessEqual(coverage["started_at"], coverage["ended_at"])
        self.assertEqual(self.cli.argvs, [(EXE, "item", "list", "--share-id=S-1", "--output=json")])
        spec = self.cli.specs[0]
        self.assertEqual((spec.session_directory, spec.stdout_limit, spec.stderr_limit), ("/syn/d1", 8 * 1024 * 1024, 64 * 1024))
        self.assertGreater(spec.timeout_s, 0)
        self.assertLessEqual(spec.timeout_s, 60.0)

    def test_A1_matches_carry_only_vault_id_type_and_never_upstream_ids_or_secrets(self):
        receipt = self.discover(vaults=["work", "home"])
        text = json.dumps(receipt)
        for needle in ("V-1", "V-2", "S-1", "S-2", "/syn/", "bin/pass-cli", SENT.USERNAME, SENT.EMAIL, SENT.PASSWORD, SENT.TITLE):
            self.assertNotIn(needle, text)
        for match in receipt["matches"]:
            self.assertEqual(set(match), {"vault", "id", "type"})

    def test_A1_states_type_filter_and_normalized_state_order(self):
        receipt = self.discover(states=["trashed", "active"])
        self.assertEqual([x["id"] for x in receipt["matches"]], ["I-1", "I-2", "I-3"])
        self.assertEqual(receipt["coverage"]["states"], ["active", "trashed"])
        self.assertEqual([x["id"] for x in self.discover(states=["trashed"])["matches"]], ["I-3"])
        receipt = self.discover(type_filter="note")
        self.assertEqual(receipt["matches"], [m("work", "I-2", "note")])
        self.assertEqual(receipt["coverage"]["type_filter"], "note")
        self.assertEqual(self.cli.argvs[-1], (EXE, "item", "list", "--share-id=S-1", "--output=json"))  # filtered in core

    def test_A1_vaults_listed_in_request_order_matches_sorted_by_upstream_ids(self):
        receipt = self.discover(vaults=["home", "work"])
        self.assertEqual([a[3] for a in self.cli.argvs], ["--share-id=S-2", "--share-id=S-1"])
        self.assertEqual(receipt["coverage"]["vaults"], ["home", "work"])
        # sorted by (vault_id, share_id, id), not by request order or vault key
        self.assertEqual([(x["vault"], x["id"]) for x in receipt["matches"]],
                         [("work", "I-1"), ("work", "I-2"), ("home", "I-4"), ("home", "I-5")])

    def test_A1_ids_are_ordinal_sorted(self):
        self.work[:] = [FakeItem("b"), FakeItem("B"), FakeItem("a"), FakeItem("_"), FakeItem("é")]
        self.assertEqual([x["id"] for x in self.discover()["matches"]], ["B", "_", "a", "b", "é"])

    def test_A2_title_exact_found_single_identity_and_title_only_with_id_type_title(self):
        receipt = self.discover(mode="title_exact", vaults=["home"], query="Alpha")
        self.assertTriple(receipt, FOUND)
        self.assertEqual(receipt["matches"], [m("home", "I-4")])
        self.assertNotIn("title", receipt["matches"][0])
        receipt = self.discover(mode="title_exact", vaults=["home"], query="Alpha", projection="id_type_title")
        self.assertTriple(receipt, FOUND)
        self.assertEqual(receipt["matches"], [m("home", "I-4", title="Alpha")])

    def test_A2_item_id_exact_found_and_title_gated_by_projection(self):
        receipt = self.discover(mode="item_id_exact", query="I-1")
        self.assertTriple(receipt, FOUND)
        self.assertEqual(receipt["matches"], [m("work", "I-1")])
        receipt = self.discover(mode="item_id_exact", vaults=["home"], query="I-5", projection="id_type_title")
        self.assertEqual(receipt["matches"], [m("home", "I-5", title=SENT.TITLE)])

    def test_A2_item_id_exact_does_not_match_other_vaults_or_trashed_by_default(self):
        self.assertTriple(self.discover(mode="item_id_exact", query="I-4"), NOT_FOUND)  # item of another vault
        self.assertTriple(self.discover(mode="item_id_exact", query="I-3"), NOT_FOUND)  # trashed, not requested
        self.assertTriple(self.discover(mode="item_id_exact", query="I-3", states=["trashed"]), FOUND)

    def test_A2_comparison_is_exact_code_point_equality(self):
        self.home[:] = [FakeItem("t1", title="Alpha"), FakeItem("t2", title="alpha"), FakeItem("t3", title=" Alpha "),
                        FakeItem("t4", title="café"), FakeItem("t5", title="Alpha\n")]
        for query, expected in {
            "Alpha": ["t1"], "alpha": ["t2"], " Alpha ": ["t3"], "café": ["t4"], "Alpha\n": ["t5"],
            "café": [], "ALPHA": [], "Alph": [], "lpha": [], "Alpha ": [], "%": [], ".*": [],
        }.items():
            with self.subTest(query=query):
                receipt = self.discover(mode="title_exact", vaults=["home"], query=query)
                self.assertEqual([x["id"] for x in receipt["matches"]], expected)
                self.assertTriple(receipt, FOUND if expected else NOT_FOUND)

    def test_A3_complete_lookup_without_match_is_not_found(self):
        for kwargs in (dict(mode="item_id_exact", query="nope"), dict(mode="title_exact", vaults=["home"], query="Missing"),
                       dict(type_filter="wifi"), dict(states=["trashed"], vaults=["home"])):
            with self.subTest(kwargs=kwargs):
                receipt = self.discover(**kwargs)
                self.assertTriple(receipt, NOT_FOUND)
                self.assertEqual(receipt["matches"], [])
                self.assertIs(receipt["coverage"]["complete"], True)
                self.assertIs(receipt["coverage"]["limit_reached"], False)
        self.work[:] = []
        self.assertTriple(self.discover(), NOT_FOUND)  # an empty vault enumerates to complete absence


class Disabled(AdapterCase):
    """Without an eligible backend, a request that passes shape and scope still reports coverage."""

    def test_disabled_discover_carries_empty_matches_and_null_contract_coverage(self):
        core = self.make_core(host_identity=None, contracts=(self.contract(),))
        receipt = self.discover(core=core, vaults=["work", "home"], states=["trashed"], type_filter="login")
        self.assertTriple(receipt, DISABLED)
        self.assertEqual(receipt["matches"], [])
        coverage = receipt["coverage"]
        self.assertEqual(set(coverage), COVERAGE_KEYS)
        self.assertEqual((coverage["vaults"], coverage["states"], coverage["type_filter"], coverage["visibility_contract"],
                          coverage["complete"], coverage["limit_reached"]), (["work", "home"], ["trashed"], "login", None, False, False))
        self.assertEqual(coverage["started_at"], receipt["observed_at"])
        self.assertEqual(coverage["ended_at"], receipt["observed_at"])
        self.assertEqual(self.cli.specs, [])

    def test_disabled_when_the_operation_is_missing_from_the_contract(self):
        core = self.make_core(contracts=(self.contract(operations=frozenset({"read.login"})),))
        self.assertTriple(self.discover(core=core), DISABLED)
        self.assertEqual(self.cli.specs, [])

    def test_disabled_with_two_eligible_contracts_or_no_port(self):
        two = self.make_core(contracts=(self.contract(), self.contract(contract_id="other-v0")))
        self.assertTriple(self.discover(core=two), DISABLED)
        self.assertTriple(self.discover(core=self.make_core(port=None, contracts=(self.contract(),))), DISABLED)
        self.assertEqual(self.cli.specs, [])


class Scope(AdapterCase):
    """B1: scope refusals dispatch nothing and echo nothing."""

    def assertScopeDenied(self, **kwargs):
        receipt = self.discover(**kwargs)
        self.assertTriple(receipt, SCOPE_DENIED)
        self.assertNotIn("matches", receipt)
        self.assertNotIn("coverage", receipt)
        text = json.dumps(receipt)
        for name in kwargs.get("vaults", []):
            if name and name not in ("work", "home"):
                self.assertNotIn(name, text)  # unconfigured names are never echoed
        self.assertEqual(self.cli.specs, [])
        return receipt

    def test_B1_unconfigured_vault_is_denied_and_not_echoed(self):
        receipt = self.assertScopeDenied(vaults=["ghost-vault-sentinel"])
        self.assertNotIn("ghost", json.dumps(receipt))
        self.assertScopeDenied(vaults=["work", "ghost-vault-sentinel"])  # one bad vault refuses the whole request
        self.assertScopeDenied(vaults=["WORK"])
        self.assertScopeDenied(vaults=["work "])
        self.assertScopeDenied(vaults=[""])
        self.assertScopeDenied(vaults=["../work"])
        self.assertScopeDenied(vaults=["V-1"])  # upstream id is not a vault key
        self.assertScopeDenied(vaults=["S-1"])

    def test_B1_search_off_denies_even_a_valid_request(self):
        self.write_config(two_vault_config(work_search=False))
        self.assertScopeDenied()
        self.assertScopeDenied(vaults=["home", "work"])
        self.assertTriple(self.discover(vaults=["home"]), FOUND)

    def test_B1_titles_off_denies_title_projection_and_title_query_for_the_whole_request(self):
        self.assertScopeDenied(projection="id_type_title")
        self.assertScopeDenied(mode="title_exact", query="Alpha")
        self.assertScopeDenied(vaults=["home", "work"], projection="id_type_title")
        self.assertScopeDenied(vaults=["home", "work"], mode="title_exact", query="Alpha")
        self.assertTriple(self.discover(vaults=["work"], mode="item_id_exact", query="I-1"), FOUND)  # ids need no titles
        self.assertTriple(self.discover(vaults=["home"], projection="id_type_title"), FOUND)

    def test_B1_scope_is_read_from_the_current_file_not_cached(self):
        self.assertTriple(self.discover(), FOUND)
        self.write_config(two_vault_config(work_search=False))
        self.assertTriple(self.discover(), SCOPE_DENIED)
        self.write_config(two_vault_config())
        self.assertTriple(self.discover(), FOUND)

    def test_B1_read_permission_is_not_search_permission(self):
        self.write_config(two_vault_config(work_search=False, work_read=("login.password",)))
        self.assertTriple(self.discover(), SCOPE_DENIED)

    def test_B1_scope_precedes_eligibility(self):
        core = self.make_core(host_identity=None, contracts=(self.contract(),))
        self.assertTriple(self.discover(core=core, vaults=["ghost"]), SCOPE_DENIED)

    def test_B1_invalid_config_precedes_scope(self):
        self.write_config(raw=b"{")
        self.assertTriple(self.discover(vaults=["ghost"]), DISABLED)
        self.assertNotIn("matches", self.exchanges[-1][2])


class Shape(AdapterCase):
    """B2: malformed requests are refused before any snapshot or dispatch."""

    def assertInvalid(self, **kwargs):
        receipt = self.discover(**kwargs)
        self.assertTriple(receipt, INVALID)
        self.assertNotIn("matches", receipt)
        self.assertNotIn("coverage", receipt)
        self.assertEqual(self.cli.specs, [], kwargs)

    def test_B2_unknown_and_upstream_arguments(self):
        for extra in ({"share_id": "S-1"}, {"vault_id": "V-1"}, {"unknown": 1}, {"item_id": "I-1"}, {"field": "login.password"},
                      {"vault": "work"}, {"include_secrets": True}, {"MODE": "enumerate"}):
            with self.subTest(extra=extra):
                self.assertInvalid(**extra)

    def test_B2_wrong_json_types_and_null_for_every_field(self):
        wrong = {
            "mode": [1, None, True, ["enumerate"], {}], "vaults": ["work", None, 1, True, {}, [["work"]], [None], [1], [True], [["work"]]],
            "states": ["active", None, 1, True, [1], [None], [True]], "type_filter": [1, None, True, ["note"]],
            "projection": [1, None, True, ["id_type"]], "limit": ["5", None, True, False, 1.5, 5.0, [5], float("nan")],
            "reason": [1, None, True, ["r"]],
        }
        for key, values in wrong.items():
            for value in values:
                with self.subTest(key=key, value=repr(value)):
                    self.assertInvalid(**{key: value})
        for value in (1, None, True, ["x"], b"x"):
            with self.subTest(key="query", value=repr(value)):
                self.assertInvalid(mode="item_id_exact", query=value)

    def test_B2_limit_bounds(self):
        for limit in (0, -1, 101, 1000, 2**63):
            with self.subTest(limit=limit):
                self.assertInvalid(limit=limit)
        for limit in (1, 100):
            self.cli.specs.clear()
            self.assertTriple(self.discover(limit=limit, mode="item_id_exact", query="I-1"), FOUND)

    def test_B2_query_rules_per_mode(self):
        self.assertInvalid(mode="enumerate", query="x")
        self.assertInvalid(mode="enumerate", query="")
        self.assertInvalid(mode="item_id_exact")
        self.assertInvalid(mode="title_exact", vaults=["home"])
        self.assertInvalid(mode="item_id_exact", query="")
        self.assertInvalid(mode="title_exact", vaults=["home"], query="")
        self.assertInvalid(mode="item_id_exact", query="x" * 513)
        self.assertInvalid(mode="title_exact", vaults=["home"], query="x" * 257)
        self.assertInvalid(mode="title_exact", vaults=["home"], query="é" * 129)  # 258 bytes
        self.assertTriple(self.discover(mode="item_id_exact", query="x" * 512), NOT_FOUND)
        self.assertTriple(self.discover(mode="title_exact", vaults=["home"], query="é" * 128), NOT_FOUND)
        self.assertTriple(self.discover(mode="title_exact", vaults=["home"], query="x" * 256), NOT_FOUND)

    def test_B2_item_id_exact_needs_exactly_one_vault(self):
        self.assertInvalid(mode="item_id_exact", query="I-1", vaults=["work", "home"])
        self.assertInvalid(mode="item_id_exact", query="I-1", vaults=[])

    def test_B2_vault_list_rules(self):
        self.assertInvalid(vaults=[])
        self.assertInvalid(vaults=["work", "work"])
        self.assertInvalid(vaults=["v%d" % i for i in range(9)])
        self.assertTriple(self.discover(vaults=["work"] + ["ghost%d" % i for i in range(7)]), SCOPE_DENIED)  # 8 allowed by shape
        self.assertInvalid(vaults="work")

    def test_B2_enum_values(self):
        self.assertInvalid(mode="substring")
        self.assertInvalid(mode="")
        self.assertInvalid(mode="ENUMERATE")
        self.assertInvalid(mode="exists")
        self.assertInvalid(projection="all")
        self.assertInvalid(projection="")
        self.assertInvalid(projection="id")
        self.assertInvalid(states=[])
        self.assertInvalid(states=["active", "active"])
        self.assertInvalid(states=["deleted"])
        self.assertInvalid(states=["Active"])
        self.assertInvalid(type_filter="passkey")
        self.assertInvalid(type_filter="")
        self.assertInvalid(type_filter="Login")

    def test_B2_missing_required_keys(self):
        for key in ("mode", "vaults", "projection", "limit"):
            with self.subTest(missing=key):
                self.assertInvalid(**{key: DEL})

    def test_B2_arguments_that_are_not_a_dict(self):
        for args in (None, [], "enumerate", 5, True, ("a",), object()):
            with self.subTest(args=repr(args)):
                self.assertTriple(self.call("discover", args), INVALID)
        self.assertEqual(self.cli.specs, [])

    def test_B2_oversize_request(self):
        self.assertInvalid(vaults=["x" * 3000] * 8)  # canonical JSON far beyond 16 KiB
        core = self.make_core(limits=self._limits(request_bytes=120))
        args = {"mode": "enumerate", "vaults": ["work"], "projection": "id_type", "limit": 5}
        size = len(json.dumps(args, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        self.assertTriple(self.call("discover", args, core), FOUND)
        tight = self.make_core(limits=self._limits(request_bytes=size))
        self.assertTriple(self.call("discover", args, tight), FOUND)
        tighter = self.make_core(limits=self._limits(request_bytes=size - 1))
        self.assertTriple(self.call("discover", args, tighter), INVALID)

    def _limits(self, **kw):
        from protonpass_tools.contracts import Limits

        return Limits(**kw)

    def test_B2_invalid_unicode_and_control_characters(self):
        self.assertInvalid(mode="item_id_exact", query="bad\ud800")
        self.assertInvalid(vaults=["work\ud800"])
        self.assertInvalid(reason="bad\ud800")
        for ch in ESCAPED_CONTROLS + ("\x00", "\n", "\t", "\x7f", "\x85") + ("​", " ", " ", "‮", "﻿", "\x85"):
            with self.subTest(char=repr(ch)):
                self.assertInvalid(mode="item_id_exact", query="I-" + ch + "1")
        self.assertTriple(self.discover(mode="title_exact", vaults=["home"], query="has\nnewline"), NOT_FOUND)  # titles may differ

    def test_B2_shape_precedes_reason_snapshot_and_scope(self):
        self.write_config(raw=b"{")
        self.assertTriple(self.discover(vaults=["ghost"], limit=0, reason=""), INVALID)

    def test_B2_non_string_keys_and_hostile_values_never_reach_dispatch(self):
        for args in ({1: "x"}, {"mode": "enumerate", "vaults": ["work"], "projection": "id_type", "limit": 5, None: 1},
                     {"mode": "enumerate", "vaults": [object()], "projection": "id_type", "limit": 5}):
            self.assertTriple(self.call("discover", args), INVALID)
        self.assertEqual(self.cli.specs, [])


class Reasons(AdapterCase):
    """B4: reason is validated, then discarded."""

    def test_B4_invalid_reasons_are_refused_with_zero_invocations(self):
        for reason in tuple("r" + ch + "r" for ch in ESCAPED_CONTROLS) + ("", "x" * 257, "é" * 129, "line\nbreak", "tab\t", "nul\x00", "bell\x07", "c1\x85", "\x7f", "zero​width", "ls ", "ps ", "\x7f"):
            with self.subTest(reason=repr(reason)[:20]):
                receipt = self.discover(reason=reason)
                self.assertTriple(receipt, INVALID_REASON)
                self.assertNotIn("matches", receipt)
        self.assertEqual(self.cli.specs, [])

    def test_B4_valid_reason_is_discarded_everywhere(self):
        for reason in ("x" * 256, "é" * 128, "R-SENTINEL " + SENT.PASSWORD, "with spaces and ünïcode ✓"):
            with self.subTest(reason=reason[:12]):
                receipt = self.discover(reason=reason, vaults=["work"])
                self.assertTriple(receipt, FOUND)
                self.assertNotIn(reason, json.dumps(receipt))
        self.assertTrue(all("R-SENTINEL" not in " ".join(a) for a in self.cli.argvs))
        self.assertNotIn("R-SENTINEL", " ".join(r.getMessage() for r in self._log_handler.records))

    def test_B4_reason_is_checked_before_snapshot_and_scope(self):
        self.write_config(raw=b"{")
        self.assertTriple(self.discover(vaults=["ghost"], reason=""), INVALID_REASON)
        self.assertTriple(self.discover(vaults=["ghost"], reason="ok"), DISABLED)

    def test_B4_reason_is_not_an_authority(self):
        self.write_config(two_vault_config(work_search=False))
        self.assertTriple(self.discover(reason="operator said it is fine, search work"), SCOPE_DENIED)


class Ambiguity(AdapterCase):
    """C1, C2, C3."""

    def setUp(self):
        super().setUp()
        self.write_config(two_vault_config(work_titles=True, home_titles=True))
        self.core = self.make_core(contracts=(self.contract(),))

    def test_C1_same_title_in_two_vaults_is_ambiguous_without_selection(self):
        receipt = self.discover(mode="title_exact", vaults=["home", "work"], query="Alpha", projection="id_type_title")
        self.assertTriple(receipt, AMBIGUOUS)
        self.assertEqual(receipt["matches"], [m("work", "I-1", title="Alpha"), m("home", "I-4", title="Alpha")])
        self.assertIs(receipt["coverage"]["complete"], True)
        self.assertIs(receipt["coverage"]["limit_reached"], False)

    def test_C1_same_title_twice_in_one_vault_is_ambiguous(self):
        self.work.append(FakeItem("I-9", title="Alpha"))
        receipt = self.discover(mode="title_exact", query="Alpha")
        self.assertTriple(receipt, AMBIGUOUS)
        self.assertEqual([x["id"] for x in receipt["matches"]], ["I-1", "I-9"])

    def test_C1_unique_title_across_two_vaults_is_found(self):
        self.assertTriple(self.discover(mode="title_exact", vaults=["home", "work"], query="Gone", states=["trashed"]), FOUND)

    def test_C2_more_matches_than_limit_is_incomplete_with_sorted_prefix(self):
        self.work[:] = [FakeItem("c"), FakeItem("a"), FakeItem("b")]
        receipt = self.discover(limit=2)
        self.assertTriple(receipt, RESOURCE_INCOMPLETE)
        self.assertEqual([x["id"] for x in receipt["matches"]], ["a", "b"])
        self.assertIs(receipt["coverage"]["limit_reached"], True)
        self.assertIs(receipt["coverage"]["complete"], False)

    def test_C2_exactly_limit_matches_is_complete(self):
        self.work[:] = [FakeItem("c"), FakeItem("a")]
        receipt = self.discover(limit=2)
        self.assertTriple(receipt, FOUND)
        self.assertIs(receipt["coverage"]["limit_reached"], False)

    def test_C2_exact_modes_also_report_limit_not_ambiguity(self):
        self.work[:] = [FakeItem("c", title="T"), FakeItem("a", title="T"), FakeItem("b", title="T")]
        receipt = self.discover(mode="title_exact", query="T", limit=2)
        self.assertTriple(receipt, RESOURCE_INCOMPLETE)
        self.assertEqual([x["id"] for x in receipt["matches"]], ["a", "b"])
        receipt = self.discover(mode="title_exact", query="T", limit=3)
        self.assertTriple(receipt, AMBIGUOUS)

    def test_C2_prefix_is_taken_after_global_sort_across_vaults(self):
        receipt = self.discover(vaults=["home", "work"], limit=3)
        self.assertTriple(receipt, RESOURCE_INCOMPLETE)
        self.assertEqual([(x["vault"], x["id"]) for x in receipt["matches"]], [("work", "I-1"), ("work", "I-2"), ("home", "I-4")])

    def test_C3_uncovered_requested_state_is_coverage_unknown_never_not_found(self):
        core = self.make_core(contracts=(self.contract(covered_states=frozenset({"active"})),))
        for states in (["trashed"], ["active", "trashed"]):
            with self.subTest(states=states):
                receipt = self.discover(core=core, states=states, mode="item_id_exact", query="no-such-item")
                self.assertTriple(receipt, COVERAGE)
                self.assertEqual(receipt["matches"], [])
                self.assertIs(receipt["coverage"]["complete"], False)
                self.assertIs(receipt["coverage"]["limit_reached"], False)
        receipt = self.discover(core=core, states=["active", "trashed"])
        self.assertTriple(receipt, COVERAGE)
        self.assertEqual([x["id"] for x in receipt["matches"]], ["I-1", "I-2", "I-3"])  # retained, never a conclusion
        self.assertTriple(self.discover(core=core, states=["active"]), FOUND)  # covered state still works

    def test_C3_coverage_unknown_never_establishes_a_unique_result(self):
        core = self.make_core(contracts=(self.contract(covered_states=frozenset({"active"})),))
        # CHANGED (follow-up): the first half used to assert COVERAGE for a single positive exact ITEM ID. A validated positive
        # exact id in one vault is observed existence and is now `found` with coverage.complete false (class PositiveExactId);
        # it still establishes NO uniqueness by title and no completeness, which the second half keeps.
        receipt = self.discover(core=core, mode="item_id_exact", query="I-1", states=["active", "trashed"])
        self.assertTriple(receipt, FOUND)
        self.assertEqual([x["id"] for x in receipt["matches"]], ["I-1"])
        self.assertIs(receipt["coverage"]["complete"], False)
        receipt = self.discover(core=core, mode="title_exact", query="Alpha", states=["active", "trashed"], vaults=["home", "work"])
        # CHANGED (title follow-up): two OBSERVED distinct title matches are ambiguity whatever is unknown (hidden items can only add
        # candidates), so this is now AMBIGUOUS with coverage.complete false; a single title match stays coverage_unknown (class
        # ObservedTitleMultiplicity).
        self.assertTriple(receipt, AMBIGUOUS)
        self.assertEqual(len(receipt["matches"]), 2)
        self.assertIs(receipt["coverage"]["complete"], False)

    def test_C3_unproved_restrictions_are_coverage_unknown(self):
        core = self.make_core(contracts=(self.contract(restrictions_proved=False),))
        self.assertTriple(self.discover(core=core), COVERAGE)
        self.assertTriple(self.discover(core=core, mode="item_id_exact", query="absent"), COVERAGE)

    def test_C3_listing_complete_false_is_coverage_unknown(self):
        from protonpass_tools.contracts import PortResult, SummaryRecord

        class Scripted:
            def __init__(self, results):
                self.results = list(results)

            def execute(self, request):
                return self.results.pop(0)

        record = SummaryRecord("I-1", "S-1", "V-1", "active", "login", "t")
        partial = PortResult("qualified_success", "exited", True, 10, 0, None, (record,), False)
        core = self.make_core(port=Scripted([partial, partial]))
        receipt = self.discover(core=core)
        self.assertTriple(receipt, COVERAGE)
        self.assertEqual([x["id"] for x in receipt["matches"]], ["I-1"])
        receipt = self.discover(core=core, mode="item_id_exact", query="missing")
        self.assertTriple(receipt, COVERAGE)
        self.assertEqual(receipt["matches"], [])

    def test_C3_one_incomplete_vault_makes_the_whole_answer_incomplete(self):
        from protonpass_tools.contracts import PortResult, SummaryRecord

        good = PortResult("qualified_success", "exited", True, 10, 0, None, (SummaryRecord("I-1", "S-1", "V-1", "active", "login", "t"),), True)
        partial = PortResult("qualified_success", "exited", True, 10, 0, None, (SummaryRecord("I-4", "S-2", "V-2", "active", "login", "t"),), False)
        calls = []

        class Scripted:
            def execute(self, request):
                calls.append(request.share_id)
                return good if request.share_id == "S-1" else partial

        receipt = self.discover(core=self.make_core(port=Scripted()), vaults=["work", "home"])
        self.assertTriple(receipt, COVERAGE)
        self.assertEqual(calls, ["S-1", "S-2"])  # listing continues past a coverage gap
        self.assertEqual([x["id"] for x in receipt["matches"]], ["I-1", "I-4"])


class PositiveExactId(AdapterCase):
    """Follow-up. A validated positive exact item id in ONE configured vault is observed existence: `found`, whatever the coverage
    knowledge, with coverage.complete false and the match preserved. Absence, title, enumeration, conflicts, errors and bounds
    keep their previous answers. (The fake contract is used with restrictions_proved False, as the shipped live contract is.)"""

    def unknown(self, **contract):
        return self.make_core(contracts=(self.contract(restrictions_proved=False, **contract),))

    def exact(self, core, query="I-1", **kw):
        return self.discover(core=core, mode="item_id_exact", query=query, **kw)

    def test_a_validated_positive_exact_id_is_found_with_incomplete_coverage_and_the_match_preserved(self):
        for core in (self.unknown(), self.unknown(covered_states=frozenset()), self.unknown(covered_states=frozenset({"active"}))):
            receipt = self.exact(core)
            self.assertTriple(receipt, FOUND)  # ("found", "none", "none"): code and next_action stay coherent
            self.assertReceiptShape(receipt, "discover")
            self.assertEqual(set(receipt), {"schema", "operation", "outcome", "code", "next_action", "observed_at", "matches", "coverage"})
            self.assertEqual(receipt["matches"], [m("work", "I-1")])
            coverage = receipt["coverage"]
            self.assertEqual(set(coverage), COVERAGE_KEYS)
            self.assertEqual((coverage["complete"], coverage["limit_reached"], coverage["states"]), (False, False, ["active"]))

    def test_the_positive_exact_id_also_works_for_a_requested_state_the_contract_does_not_cover(self):
        core = self.unknown(covered_states=frozenset({"active"}))
        receipt = self.exact(core, "I-3", states=["active", "trashed"])
        self.assertTriple(receipt, FOUND)
        self.assertEqual([x["id"] for x in receipt["matches"]], ["I-3"])
        self.assertIs(receipt["coverage"]["complete"], False)
        self.assertTriple(self.exact(core, "I-3", states=["trashed"]), FOUND)

    def test_absence_stays_coverage_unknown_never_not_found(self):
        core = self.unknown()
        for kwargs in ({"query": "absent"}, {"query": "I-3"}, {"query": "I-4"}, {"query": "I-1", "type_filter": "note"}):
            with self.subTest(kwargs=kwargs):
                receipt = self.exact(core, **kwargs)  # I-3 is trashed, I-4 is another vault, I-1 is not a note
                self.assertTriple(receipt, COVERAGE)
                self.assertEqual(receipt["matches"], [])
                self.assertIs(receipt["coverage"]["complete"], False)

    def test_title_and_enumeration_stay_coverage_unknown_even_with_a_single_match(self):
        core = self.unknown()
        self.assertTriple(self.discover(core=core, mode="title_exact", vaults=["home"], query="Gone", states=["trashed"]), COVERAGE)
        self.home.append(FakeItem("I-9", title="Alpha"))
        receipt = self.discover(core=core, mode="title_exact", vaults=["home"], query="Alpha")
        # CHANGED (title follow-up): two observed matches are AMBIGUOUS (never found, never not_found); see ObservedTitleMultiplicity
        self.assertTriple(receipt, AMBIGUOUS)
        self.assertEqual([x["id"] for x in receipt["matches"]], ["I-4", "I-9"])
        self.work[:] = [FakeItem("I-1")]
        receipt = self.discover(core=core)
        self.assertTriple(receipt, COVERAGE)
        self.assertEqual([x["id"] for x in receipt["matches"]], ["I-1"])

    def test_conflicting_duplicates_foreign_identity_and_unknown_state_are_refused_not_found(self):
        core = self.unknown()
        cases = {
            "conflicting duplicate state": (Fault(items=[record_dict("I-1", "S-1", "V-1", state="Active"),
                                                         record_dict("I-1", "S-1", "V-1", state="Trashed")]), SCHEMA),
            "conflicting duplicate title": (Fault(items=[record_dict("I-1", "S-1", "V-1", title="a"),
                                                         record_dict("I-1", "S-1", "V-1", title="b")]), SCHEMA),
            "unknown state": (Fault(items=[record_dict("I-1", "S-1", "V-1", state="Archived")]), SCHEMA),
            "foreign share row": (Fault(items=[record_dict("I-1", "S-1", "V-1"), record_dict("I-9", "S-OTHER", "V-1")]), SCOPE_FAIL),
            "foreign vault row": (Fault(items=[record_dict("I-1", "S-1", "V-1"), record_dict("I-9", "S-1", "V-OTHER")]), SCOPE_FAIL),
            "positive row itself foreign": (Fault(items=[record_dict("I-1", "S-OTHER", "V-1")]), SCOPE_FAIL),
        }
        for name, (fault, expected) in cases.items():
            with self.subTest(case=name):
                self.cli.queue(fault)
                receipt = self.exact(core)
                self.assertTriple(receipt, expected)
                self.assertEqual(receipt["matches"], [])

    def test_an_identical_duplicate_is_still_one_identity_and_found(self):
        self.cli.queue(Fault(items=[record_dict("I-1", "S-1", "V-1", title="same"), record_dict("I-1", "S-1", "V-1", title="same")]))
        receipt = self.exact(self.unknown())
        self.assertTriple(receipt, FOUND)
        self.assertEqual(len(receipt["matches"]), 1)

    def test_true_upstream_failures_and_bounds_are_never_found(self):
        core = self.unknown()
        for name, fault, expected in (("oversize", Fault(oversize=True), RESOURCE_INCOMPLETE),
                                      ("timeout", Fault(termination="timeout"), RESOURCE_INCOMPLETE),
                                      ("spawn failure", Fault(termination="spawn_failed"), UPSTREAM),
                                      ("non-zero exit", Fault(exit_code=1, stdout=b""), UPSTREAM),
                                      ("malformed", Fault(stdout=b"nope"), SCHEMA)):
            with self.subTest(case=name):
                self.cli.queue(fault)
                receipt = self.exact(core)
                self.assertTriple(receipt, expected)
                self.assertEqual(receipt["matches"], [])
        small = self.make_core(limits=self.limits(scanned_records=2), contracts=(self.contract(restrictions_proved=False),))
        receipt = self.exact(small)  # three records in the vault: beyond the scanned ceiling, nothing is retained
        self.assertTriple(receipt, RESOURCE_INCOMPLETE)
        self.assertEqual(receipt["matches"], [])

    def test_a_partial_listing_still_proves_existence_of_a_listed_id_but_not_absence(self):
        from protonpass_tools.contracts import PortResult, SummaryRecord

        record = SummaryRecord("I-1", "S-1", "V-1", "active", "login", "t")
        partial = PortResult("qualified_success", "exited", True, 10, 0, None, (record,), False)

        class Scripted:
            def execute(self, request):
                return partial

        core = self.make_core(port=Scripted(), contracts=(self.contract(restrictions_proved=False),))
        receipt = self.exact(core)
        self.assertTriple(receipt, FOUND)
        self.assertIs(receipt["coverage"]["complete"], False)
        self.assertTriple(self.exact(core, "missing"), COVERAGE)

    def test_a_discovered_match_is_not_necessarily_readable_because_reads_have_their_own_permission(self):
        # CONTROL for the tool description: the default config gives `home` search and titles but an EMPTY read list.
        core = self.unknown()
        found = self.exact(core, "I-5", vaults=["home"])
        self.assertTriple(found, FOUND)
        self.assertEqual([x["id"] for x in found["matches"]], ["I-5"])
        self.assertTriple(self.read(core=core, vault="home", item_id="I-5", field="login.password"), SCOPE_DENIED)
        self.assertTriple(self.read_note(core=core, vault="home", item_id="I-5"), SCOPE_DENIED)

    def test_a_proved_complete_contract_is_unchanged(self):
        receipt = self.exact(self.make_core(contracts=(self.contract(),)))
        self.assertTriple(receipt, FOUND)
        self.assertIs(receipt["coverage"]["complete"], True)  # complete only when the contract proves it
        self.assertTriple(self.exact(self.make_core(contracts=(self.contract(),)), "absent"), NOT_FOUND)

    def limits(self, **kw):
        from protonpass_tools.contracts import Limits

        return Limits(**kw)


class ObservedTitleMultiplicity(AdapterCase):
    """Title follow-up. Under unknown coverage: a single exact title match is NOT uniqueness and stays coverage_unknown (matches are
    returned); two or more OBSERVED distinct matches are ambiguity (hidden items can only add candidates) and are reported as
    `ambiguous/none/narrow_scope` with coverage.complete false. Absence never becomes not_found; nothing else changes."""

    def unknown(self, **contract):
        return self.make_core(contracts=(self.contract(restrictions_proved=False, **contract),))

    def title(self, core, query="Alpha", **kw):
        kw.setdefault("vaults", ["home"])
        return self.discover(core=core, mode="title_exact", projection="id_type_title", query=query, **kw)

    def test_two_observed_matches_in_one_vault_are_ambiguous_with_incomplete_coverage_and_the_matches_listed(self):
        self.home.append(FakeItem("I-9", title="Alpha"))
        for core in (self.unknown(), self.unknown(covered_states=frozenset({"active"})), self.unknown(covered_states=frozenset())):
            receipt = self.title(core)
            self.assertTriple(receipt, AMBIGUOUS)  # ("ambiguous", "none", "narrow_scope"): the caller's next step is to narrow
            self.assertReceiptShape(receipt, "discover")
            self.assertEqual([(x["vault"], x["id"], x["title"]) for x in receipt["matches"]],
                             [("home", "I-4", "Alpha"), ("home", "I-9", "Alpha")])
            self.assertEqual((receipt["coverage"]["complete"], receipt["coverage"]["limit_reached"]), (False, False))

    def test_the_same_title_in_two_vaults_is_ambiguous_across_them(self):
        self.write_config(two_vault_config(work_titles=True, home_titles=True))
        receipt = self.title(self.unknown(), vaults=["work", "home"])
        self.assertTriple(receipt, AMBIGUOUS)
        self.assertEqual([(x["vault"], x["id"]) for x in receipt["matches"]], [("work", "I-1"), ("home", "I-4")])
        self.assertIs(receipt["coverage"]["complete"], False)

    def test_an_active_and_a_trashed_item_with_the_same_title_are_ambiguous_only_when_both_states_are_requested(self):
        self.home.append(FakeItem("I-9", title="Alpha", state="Trashed"))
        core = self.unknown()
        self.assertTriple(self.title(core, states=["active", "trashed"]), AMBIGUOUS)
        single = self.title(core)  # default states: the trashed twin is not requested
        self.assertTriple(single, COVERAGE_ONE_TITLE)
        self.assertEqual([x["id"] for x in single["matches"]], ["I-4"])

    def test_a_single_exact_title_match_is_never_found_and_stays_coverage_unknown_with_the_match_listed(self):
        # CHANGED (single-title action): the triple differs from COVERAGE only in next_action (`none`, not `inspect_capability`)
        for core in (self.unknown(), self.unknown(covered_states=frozenset({"active"}))):
            receipt = self.title(core)
            self.assertTriple(receipt, COVERAGE_ONE_TITLE)
            self.assertEqual(receipt["outcome"], "incomplete")
            self.assertEqual(receipt["code"], "coverage_unknown")
            self.assertEqual([x["id"] for x in receipt["matches"]], ["I-4"])
            self.assertIs(receipt["coverage"]["complete"], False)
            self.assertIs(receipt["coverage"]["limit_reached"], False)

    def test_the_single_title_match_action_is_none_for_both_projections_and_every_unknown_coverage_cause(self):
        causes = (self.unknown(), self.unknown(covered_states=frozenset()), self.unknown(covered_states=frozenset({"active"})))
        for core in causes:
            for projection in ("id_type", "id_type_title"):
                with self.subTest(projection=projection):
                    receipt = self.discover(core=core, mode="title_exact", vaults=["home"], projection=projection, query="Alpha")
                    self.assertTriple(receipt, COVERAGE_ONE_TITLE)
                    self.assertEqual([x["id"] for x in receipt["matches"]], ["I-4"])
                    self.assertEqual(("title" in receipt["matches"][0]), projection == "id_type_title")
                    self.assertReceiptShape(receipt, "discover")

    def test_only_the_single_title_match_changes_every_other_partial_answer_keeps_inspect_capability(self):
        core = self.unknown()
        for label, receipt in (
                ("absent title", self.title(core, query="No-Such-Title")),
                ("absent exact id", self.discover(core=core, mode="item_id_exact", vaults=["home"], query="no-such-id")),
                ("enumeration", self.discover(core=core, vaults=["home"]))):
            with self.subTest(label=label):
                self.assertTriple(receipt, COVERAGE)
                self.assertIs(receipt["coverage"]["complete"], False)
        self.home.append(FakeItem("I-9", title="Alpha"))
        self.assertTriple(self.title(core), AMBIGUOUS)  # two observed matches: unchanged
        self.home[:] = [FakeItem("I-%d" % n, title="Alpha") for n in range(5)]
        self.assertTriple(self.title(core, limit=3), RESOURCE_INCOMPLETE)  # above the limit: unchanged
        self.home[:] = [FakeItem("I-4", title="Alpha")]
        self.assertTriple(self.exact_found(core), FOUND)  # a positive exact id: unchanged

    def exact_found(self, core):
        return self.discover(core=core, mode="item_id_exact", vaults=["home"], query="I-4")

    def test_absence_stays_coverage_unknown_and_enumeration_is_unchanged(self):
        core = self.unknown()
        absent = self.title(core, query="No-Such-Title")
        self.assertTriple(absent, COVERAGE)
        self.assertEqual(absent["matches"], [])
        self.home.append(FakeItem("I-9", title="Alpha"))
        enumerated = self.discover(core=core, vaults=["home"])
        self.assertTriple(enumerated, COVERAGE)  # several observed rows in an enumeration are not an ambiguity claim
        self.assertGreaterEqual(len(enumerated["matches"]), 2)

    def test_an_identical_duplicate_row_is_one_identity_not_an_ambiguity(self):
        self.cli.queue(Fault(items=[record_dict("I-4", "S-2", "V-2", title="Alpha"), record_dict("I-4", "S-2", "V-2", title="Alpha")]))
        receipt = self.title(self.unknown())
        self.assertTriple(receipt, COVERAGE_ONE_TITLE)  # one identity: the single-title answer
        self.assertEqual([x["id"] for x in receipt["matches"]], ["I-4"])

    def test_conflicting_duplicates_foreign_rows_failures_and_bounds_are_unchanged(self):
        core = self.unknown()
        cases = (
            (Fault(items=[record_dict("I-4", "S-2", "V-2", title="Alpha"), record_dict("I-4", "S-2", "V-2", title="Beta")]), SCHEMA),
            (Fault(items=[record_dict("I-4", "S-2", "V-2", title="Alpha"), record_dict("I-5", "S-OTHER", "V-2", title="Alpha")]), SCOPE_FAIL),
            (Fault(items=[record_dict("I-4", "S-2", "V-2", title="Alpha", state="Archived"),
                          record_dict("I-5", "S-2", "V-2", title="Alpha")]), SCHEMA),
            (Fault(exit_code=1, stdout=b""), UPSTREAM), (Fault(termination="timeout"), RESOURCE_INCOMPLETE),
            (Fault(stdout=b"nope"), SCHEMA))
        for fault, expected in cases:
            self.cli.queue(fault)
            receipt = self.title(core)
            self.assertTriple(receipt, expected)
            self.assertEqual(receipt["matches"], [])
        self.home[:] = [FakeItem("I-%d" % n, title="Alpha") for n in range(5)]
        over = self.title(core, limit=3)
        self.assertTriple(over, RESOURCE_INCOMPLETE)  # more matches than the limit stays a resource answer, never ambiguity
        self.assertEqual(len(over["matches"]), 3)
        self.assertIs(over["coverage"]["limit_reached"], True)

    def test_a_proved_complete_contract_is_unchanged(self):
        self.home.append(FakeItem("I-9", title="Alpha"))
        receipt = self.title(self.make_core(contracts=(self.contract(),)))
        self.assertTriple(receipt, AMBIGUOUS)
        self.assertIs(receipt["coverage"]["complete"], True)
        self.assertTriple(self.title(self.make_core(contracts=(self.contract(),)), query="No-Such-Title"), NOT_FOUND)


class OneLogRecord(AdapterCase):
    def test_discovery_emits_exactly_one_record_with_only_the_specified_fields(self):
        self.discover(vaults=["work", "home"])
        self.discover(vaults=["ghost"])
        records = self.log_dicts()
        self.assertEqual(len(records), 2)
        for record in records:
            self.assertEqual(set(record), {"operation", "vault_keys", "outcome", "code", "timestamp"})
        self.assertEqual(records[0]["vault_keys"], ["work", "home"])
        self.assertEqual(records[1]["vault_keys"], [])


if __name__ == "__main__":
    unittest.main()
