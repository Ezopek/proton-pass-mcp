"""Story 3.2: native read-only composition over the pinned official CLI, default disabled (offline, fake CLI only).

The real Core and the real PassCliAdapter run over the fake official CLI, wrapped so that every outcome reports
``contained=False`` exactly like the real runner (which never contains descendants). Nothing here starts a process,
touches an account or the official binary. The live module is loaded through ``load_live`` so a missing module is an
explicit assertion failure of the test, never an import error of this file. Test names avoid the matrix-row prefix.
"""

import dataclasses
import importlib
import json
import logging
import platform
import sys
import unittest
from unittest import mock

from protonpass_tools.pass_cli import ProcessOutcome
from tests.support import (AMBIGUOUS, COVERAGE, COVERAGE_ONE_TITLE, DISABLED, EXE, OK, RESOURCE_INCOMPLETE, SCOPE_DENIED, UPSTREAM, HarnessCase,
                           make_config, triple)
from tests.support.tool_table import build_tools
from tests.support.fake_pass_cli import SENT, FakeItem, FakePassCli, Fault, record_dict
from tests.support import note_fixtures

SETTING = "official-2.6.0"
PINNED = "36e5657688297cff66f66eef1db28528013be5387fecad2200a5cd4a904cb781"  # the observed release (vendor claim)
WARNING_TEXT = "live_backend not applied"
HOST_PAIR = (sys.platform, platform.machine())
NOT_ENABLING = (None, "", "official-2.6", "OFFICIAL-2.6.0", " official-2.6.0", "official-2.6.0 ", "official-2.6.0\n", "live",
                "1")
NON_STRING = (123, True, False, 1.5, ["official-2.6.0"], {"v": SETTING}, b"official-2.6.0")


def load_live(case):
    try:
        return importlib.import_module("protonpass_tools.live")
    except ImportError:
        case.fail("protonpass_tools.live does not exist: the Story 3.2 host-boundary module is missing")


class Uncontained:
    """The real runner reports contained=False on every outcome; the fake CLI is wrapped the same way."""

    def __init__(self, cli):
        self.cli = cli

    def run(self, spec):
        out = self.cli.run(spec)
        return ProcessOutcome(out.termination, out.exit_code, out.stdout, out.stderr, False)


class LiveCase(HarnessCase):
    VAULT_READ = ["login.password", "login.username", "note.body"]

    def setUp(self):
        super().setUp()
        self.cli = FakePassCli(EXE)
        items = [FakeItem("I-%03d" % i, title="T-%03d" % i, item_type="login" if i == 0 else "note") for i in range(100)]
        items.append(FakeItem("I-100", title="T-100", item_type="note", state="Trashed"))  # 100 Active + 1 Trashed
        self.work_items = self.cli.add_share("S-1", "V-1", items)
        self.cli.add_share("S-2", "V-2", [FakeItem("I-200", title="Other")])
        self.write_config(make_config({
            "work": {"vault_id": "V-1", "share_id": "S-1", "search": True, "titles": True, "read": list(self.VAULT_READ)},
            "home": {"vault_id": "V-2", "share_id": "S-2", "search": True, "titles": True, "read": []}}))
        self.factory_calls = []

    def factory(self, executable, session_directory, pin, key_provider):
        self.factory_calls.append((executable, session_directory, pin, key_provider))
        return Uncontained(self.cli)

    def register_enabled(self, factory=None, settings=None, platform_pin=HOST_PAIR):
        live = load_live(self)
        port = live.make_port(factory or self.factory)
        contract = dataclasses.replace(live.CONTRACT, platform_pin=platform_pin)  # the host's own pair: any host passes
        with mock.patch.object(live, "make_port", return_value=port), mock.patch.object(live, "CONTRACT", contract):
            return build_tools(dict({"config_path": self.config_path, "live_backend": SETTING}, **(settings or {})))

    @staticmethod
    def call(ctx, tool, args):
        return json.loads(ctx.tools[tool]["handler"](args))

    def discover(self, ctx, **overrides):
        args = {"mode": "enumerate", "vaults": ["work"], "projection": "id_type", "limit": 100}
        args.update(overrides)
        return self.call(ctx, "protonpass_discover", args)

    def warnings(self):
        return [r for r in self._log_handler.records if r.levelno >= logging.WARNING]


class DefaultDisabled(LiveCase):
    """Positive controls: today's behavior must hold for every setting that is not exactly the enabling value."""

    def assertFailClosed(self, ctx):
        self.assertEqual(triple(self.call(ctx, "protonpass_status", {})), OK)
        self.assertEqual(triple(self.discover(ctx)), DISABLED)
        self.assertEqual(triple(self.call(ctx, "protonpass_read_login", {"vault": "work", "item_id": "I-000", "field": "login.password"})), DISABLED)
        self.assertEqual(triple(self.call(ctx, "protonpass_read_note", {"vault": "work", "item_id": "I-001"})), DISABLED)
        self.assertEqual(self.cli.specs, [])  # no process, no port

    def test_absent_empty_unknown_and_non_string_settings_keep_the_fail_closed_core_without_importing_the_live_module(self):
        blocked = {"protonpass_tools.live": None, "protonpass_tools.runner": None}  # any import attempt would fail
        for value in NOT_ENABLING + NON_STRING:
            with self.subTest(setting=repr(value)):
                settings = {"config_path": self.config_path}
                if value is not None:
                    settings["live_backend"] = value
                with mock.patch.dict(sys.modules, blocked):
                    ctx = build_tools(settings)
                self.assertFailClosed(ctx)
                status = self.call(ctx, "protonpass_status", {})
                self.assertFalse(any(op["enabled"] for v in status["scope"].values() for op in v["operations"].values()))

    def test_non_string_and_absent_and_empty_settings_log_nothing(self):
        for value in (None, "") + NON_STRING:
            with self.subTest(setting=repr(value)):
                before = len(self.warnings())
                settings = {"config_path": self.config_path}
                if value is not None:
                    settings["live_backend"] = value
                build_tools(settings)
                self.assertEqual(len(self.warnings()), before)


class UnknownValueWarning(LiveCase):
    def test_a_non_empty_unknown_string_logs_exactly_one_fixed_valueless_warning_and_stays_disabled(self):
        for value in ("official-2.6", "OFFICIAL-2.6.0", "official-2.6.0 ", "super-secret-looking-value-9", "x" * 300):
            with self.subTest(setting=value[:20]):
                before = list(self._log_handler.records)
                ctx = build_tools({"config_path": self.config_path, "live_backend": value})
                new = [r for r in self._log_handler.records if r not in before]
                warnings = [r for r in new if r.levelno >= logging.WARNING]
                self.assertEqual(len(warnings), 1)
                self.assertEqual((warnings[0].name, warnings[0].levelno, warnings[0].getMessage()),
                                 ("protonpass_tools", logging.WARNING, WARNING_TEXT))
                self.assertNotIn(value[:12], " ".join(r.getMessage() for r in new))
                self.assertIsNone(warnings[0].exc_info)
                self.assertEqual(triple(self.discover(ctx)), DISABLED)

    def test_an_error_while_enabling_falls_back_with_the_same_fixed_warning_and_no_error_text(self):
        live = load_live(self)
        secret = "ERROR-TEXT-THAT-MUST-NOT-LEAK"
        with mock.patch.object(live, "make_port", side_effect=RuntimeError(secret)):
            ctx = build_tools({"config_path": self.config_path, "live_backend": SETTING})
        warnings = self.warnings()
        self.assertEqual([w.getMessage() for w in warnings], [WARNING_TEXT])
        self.assertNotIn(secret, " ".join(r.getMessage() for r in self._log_handler.records))
        self.assertIsNone(warnings[0].exc_info)
        self.assertEqual(triple(self.discover(ctx)), DISABLED)

    def test_an_import_failure_of_the_live_module_falls_back_closed_with_the_fixed_warning(self):
        with mock.patch.dict(sys.modules, {"protonpass_tools.live": None}):
            ctx = build_tools({"config_path": self.config_path, "live_backend": SETTING})
        self.assertEqual([w.getMessage() for w in self.warnings()], [WARNING_TEXT])
        self.assertEqual(triple(self.discover(ctx)), DISABLED)


class ContractConstants(LiveCase):
    def test_the_contract_is_exactly_the_observed_one(self):
        live = load_live(self)
        c = live.CONTRACT
        self.assertIs(c.restrictions_proved, False)
        # CHANGED (create): the two create variants are bound (the operator's per-vault `create` flag decides); update is NOT bound
        self.assertEqual(c.operations, frozenset({"discover", "read.login", "read.note", "create.login", "create.note"}))
        self.assertEqual(dict(c.selector_map), {"login.password": "password"})
        self.assertEqual(dict(c.state_map), {"Active": "active", "Trashed": "trashed"})
        self.assertEqual(c.covered_states, frozenset())
        self.assertEqual(c.error_classes, ())
        self.assertEqual(c.platform_pin, ("linux", "x86_64"))
        self.assertEqual(c.session_types, frozenset({"user"}))
        self.assertEqual((live.HOST.product, live.HOST.version), ("Proton Pass CLI", "2.6.0"))
        self.assertEqual(c.host_pin, live.HOST)

    def test_the_pin_is_the_observed_release_digest_and_equals_the_vendor_claim(self):
        from protonpass_tools import qualification

        live = load_live(self)
        self.assertEqual(live.PIN, PINNED)
        self.assertEqual(live.PIN, qualification.VENDOR_CLAIMS[0].sha256)

    def test_the_default_runner_factory_forwards_pin_and_key_provider_to_the_real_runner_class(self):
        live = load_live(self)
        seen = []

        class Spy:
            def __init__(self, executable, session_directory, pin, *, key_provider=None, **kw):
                seen.append((executable, session_directory, pin, key_provider))

        with mock.patch.object(live, "OfficialProcessRunner", Spy):
            live.new_runner("/e", "/s", live.PIN, "fs")
        self.assertEqual(seen, [("/e", "/s", PINNED, "fs")])


class EnabledWiring(LiveCase):
    def test_status_with_the_setting_reports_a_bound_contract_not_a_verified_binary_and_starts_nothing(self):
        ctx = self.register_enabled()
        status = self.call(ctx, "protonpass_status", {})
        self.assertEqual(triple(status), OK)
        work = status["scope"]["work"]
        self.assertEqual({k: v["enabled"] for k, v in work["operations"].items()},
                         {"discover": True, "read.login": True, "read.note": True, "alias.list": False, "alias.mailboxes": False,
                          "alias.contact_list": False})  # the official contract binds no alias
        self.assertEqual(work["read"], {"login.password": {"enabled": True}, "login.username": {"enabled": False},
                                        "note.body": {"enabled": True}})
        self.assertEqual((self.factory_calls, self.cli.specs), ([], []))  # "enabled" means contract bound: no runner, no process

    def test_the_port_asks_the_factory_with_executable_session_the_pin_and_the_fs_provider(self):
        ctx = self.register_enabled()
        self.discover(ctx)
        self.assertEqual(self.factory_calls, [(EXE, "/syn/d1", PINNED, "fs")])

    def test_a_runner_that_was_built_successfully_is_reused(self):
        ctx = self.register_enabled()
        self.discover(ctx)
        self.discover(ctx)
        self.assertEqual(len(self.factory_calls), 1)
        self.assertEqual(len(self.cli.specs), 2)

    def test_a_runner_construction_refusal_is_upstream_unavailable_not_cached_and_retried_on_the_next_call(self):
        outcomes = [RuntimeError("session directory refused")]

        def flaky(executable, session_directory, pin, key_provider):
            self.factory_calls.append((executable, session_directory, pin, key_provider))
            if outcomes:
                raise outcomes.pop(0)
            return Uncontained(self.cli)

        ctx = self.register_enabled(factory=flaky)
        first = self.discover(ctx)
        self.assertEqual(triple(first), UPSTREAM)
        self.assertNotIn("refused", json.dumps(first))
        self.assertEqual(self.cli.specs, [])  # nothing ran for the refused call
        second = self.discover(ctx)
        self.assertEqual(triple(second), COVERAGE)
        self.assertEqual(len(self.factory_calls), 2)  # the failure was not cached
        self.assertEqual(len(self.cli.specs), 1)

    def test_a_failed_cli_operation_is_never_retried(self):
        ctx = self.register_enabled()
        self.cli.queue(Fault(exit_code=1, stdout=b""))
        self.assertEqual(triple(self.discover(ctx)), UPSTREAM)
        self.assertEqual(len(self.cli.specs), 1)  # one process for the failed call, no second attempt


class DiscoveryMatrix(LiveCase):
    def test_default_enumerate_with_100_active_and_1_trashed_returns_100_matches_as_coverage_unknown(self):
        ctx = self.register_enabled()
        receipt = self.discover(ctx)
        self.assertEqual(triple(receipt), COVERAGE)
        self.assertEqual(len(receipt["matches"]), 100)
        self.assertNotIn("I-100", json.dumps(receipt))  # the Trashed row is neither returned nor stripped from the batch
        self.assertEqual((receipt["coverage"]["complete"], receipt["coverage"]["limit_reached"]), (False, False))

    def test_asking_for_trashed_too_hits_the_cores_cap_of_100(self):
        ctx = self.register_enabled()
        receipt = self.discover(ctx, states=["active", "trashed"])
        self.assertEqual(triple(receipt), RESOURCE_INCOMPLETE)
        self.assertEqual(len(receipt["matches"]), 100)
        self.assertEqual((receipt["coverage"]["complete"], receipt["coverage"]["limit_reached"]), (False, True))

    def test_trashed_only_returns_exactly_the_trashed_row(self):
        ctx = self.register_enabled()
        receipt = self.discover(ctx, states=["trashed"])
        self.assertEqual(triple(receipt), COVERAGE)
        self.assertEqual([m["id"] for m in receipt["matches"]], ["I-100"])

    def test_exact_title_selects_the_last_entry_and_an_absent_title_is_never_not_found(self):
        ctx = self.register_enabled()
        one = self.discover(ctx, mode="title_exact", projection="id_type_title", query="T-099")
        self.assertEqual((triple(one), [m["id"] for m in one["matches"]]), (COVERAGE_ONE_TITLE, ["I-099"]))  # CHANGED: action `none`
        none = self.discover(ctx, mode="title_exact", projection="id_type_title", query="T-ABSENT")
        self.assertEqual((triple(none), none["matches"]), (COVERAGE, []))

    def test_no_discovery_receipt_is_ever_found_not_found_or_ambiguous(self):
        # CHANGED (follow-up): the `item_id_exact` row with a positive id moved to ExactQueryOutcomes (it is now `found`); the
        # absent exact id, every UNIQUE title query and every enumeration still never produce found/not_found/ambiguous (two observed
        # same-title matches are `ambiguous`, see ExactQueryOutcomes.test_two_observed_same_title_matches_...).
        ctx = self.register_enabled()
        for args in ({}, {"states": ["trashed"]}, {"mode": "title_exact", "projection": "id_type_title", "query": "T-001"},
                     {"mode": "item_id_exact", "query": "I-NO-SUCH"}, {"mode": "item_id_exact", "query": "I-100"},
                     {"mode": "title_exact", "projection": "id_type_title", "query": "none"}):
            with self.subTest(args=args):
                self.assertNotIn(self.discover(ctx, **args)["outcome"], ("found", "not_found", "ambiguous"))

    def test_every_port_level_failure_ends_as_the_fixed_upstream_receipt_without_text(self):
        ctx = self.register_enabled()
        good = record_dict("I-000", "S-1", "V-1", title="T")
        faults = {
            "unknown state token": Fault(items=[record_dict("I-000", "S-1", "V-1", state="Archived")]),
            "foreign share row": Fault(items=[good, record_dict("I-X", "S-9", "V-9")]),
            "non-zero exit": Fault(exit_code=1, stdout=b""),
            "timeout": Fault(termination="timeout"),
            "malformed output": Fault(stdout=b"not json"),
            "oversize output": Fault(oversize=True),
            "spawn failure": Fault(termination="spawn_failed"),
        }
        for name, fault in faults.items():
            with self.subTest(case=name):
                self.cli.queue(fault)
                receipt = self.discover(ctx)
                self.assertEqual(triple(receipt), UPSTREAM)
                self.assertEqual(receipt["matches"], [])
                self.assertNotIn(SENT.STDERR, json.dumps(receipt))

    def test_a_discovery_naming_two_vaults_ends_upstream_unavailable_with_an_uncontained_runner(self):
        ctx = self.register_enabled()
        self.assertEqual(triple(self.discover(ctx, vaults=["work", "home"])), UPSTREAM)


class ReadMatrix(LiveCase):
    def test_login_password_returns_only_the_selected_value(self):
        ctx = self.register_enabled()
        receipt = self.call(ctx, "protonpass_read_login", {"vault": "work", "item_id": "I-000", "field": "login.password"})
        self.assertEqual((triple(receipt), receipt["value"]), (OK, SENT.PASSWORD))
        shown = json.dumps({k: v for k, v in receipt.items() if k != "value"})
        for other in (SENT.USERNAME, SENT.EMAIL, SENT.NOTE, SENT.TOTP, SENT.CUSTOM):
            self.assertNotIn(other, shown)
        self.assertEqual(self.cli.argvs[-1][-1], "--output=json")  # CHANGED (login-collision fix): the selected item's JSON, never --field
        self.assertFalse([a for a in self.cli.argvs[-1] if a.startswith("--field")])

    def test_other_login_selectors_are_capability_disabled_or_scope_denied_and_start_nothing(self):
        ctx = self.register_enabled()
        username = self.call(ctx, "protonpass_read_login", {"vault": "work", "item_id": "I-000", "field": "login.username"})
        email = self.call(ctx, "protonpass_read_login", {"vault": "work", "item_id": "I-000", "field": "login.email"})
        self.assertEqual((triple(username), triple(email)), (DISABLED, SCOPE_DENIED))  # listed in read vs not listed
        self.assertEqual(self.cli.specs, [])

    def test_note_read_returns_only_the_builtin_note(self):
        ctx = self.register_enabled()
        receipt = self.call(ctx, "protonpass_read_note", {"vault": "work", "item_id": "I-001"})
        self.assertEqual((triple(receipt), receipt["value"]), (OK, SENT.NOTE))
        shown = json.dumps({k: v for k, v in receipt.items() if k != "value"})
        for other in (SENT.PASSWORD, SENT.TOTP, SENT.CUSTOM, SENT.ATTACH):
            self.assertNotIn(other, shown)

    def test_a_foreign_item_a_wrong_type_item_and_read_failures_give_no_value(self):
        ctx = self.register_enabled()
        foreign = note_fixtures.render(note_fixtures.item_details(FakeItem("I-001", item_type="note"), "S-9", "V-9"))
        cases = {
            "foreign item json": ("protonpass_read_note", {"vault": "work", "item_id": "I-001"}, Fault(stdout=foreign)),
            "login item on the note path": ("protonpass_read_note", {"vault": "work", "item_id": "I-000"}, None),
            "non-zero exit": ("protonpass_read_login", {"vault": "work", "item_id": "I-000", "field": "login.password"},
                              Fault(exit_code=1, stdout=b"")),
            "timeout": ("protonpass_read_login", {"vault": "work", "item_id": "I-000", "field": "login.password"},
                        Fault(termination="timeout")),
            "unknown item": ("protonpass_read_login", {"vault": "work", "item_id": "I-NOPE", "field": "login.password"}, None),
        }
        for name, (tool, args, fault) in cases.items():
            with self.subTest(case=name):
                if fault is not None:
                    self.cli.queue(fault)
                receipt = self.call(ctx, tool, args)
                self.assertEqual(triple(receipt), UPSTREAM)
                self.assertNotIn("value", receipt)

    def test_a_wrong_binary_or_platform_or_session_type_never_starts_a_process(self):
        refused = self.register_enabled(factory=lambda *a: (_ for _ in ()).throw(RuntimeError("hash mismatch")))
        self.assertEqual(triple(self.discover(refused)), UPSTREAM)
        wrong_platform = self.register_enabled(platform_pin=("plan9", "vax"))
        self.assertEqual(triple(self.discover(wrong_platform)), DISABLED)
        self.write_config(make_config({"work": {"vault_id": "V-1", "share_id": "S-1", "search": True, "titles": True,
                                                "read": ["login.password"]}},
                                      session={"directory": "/syn/d1", "type": "agent", "executable": EXE}))
        wrong_type = self.register_enabled()
        self.assertEqual(triple(self.discover(wrong_type)), DISABLED)
        self.assertEqual(self.cli.specs, [])


class RegressionProtection(LiveCase):
    """Regression-protection controls for behavior the product already has: the read-list selector gate, the runner
    cache key and the exact-title state filter."""

    def test_login_email_in_the_read_list_is_capability_disabled_and_starts_no_process(self):
        self.write_config(make_config({"work": {"vault_id": "V-1", "share_id": "S-1", "search": True, "titles": True,
                                                "read": ["login.password", "login.email"]}}))
        ctx = self.register_enabled()
        email = self.call(ctx, "protonpass_read_login", {"vault": "work", "item_id": "I-000", "field": "login.email"})
        self.assertEqual(triple(email), DISABLED)  # listed in read, but not in the contract's selector map
        self.assertNotIn("value", email)
        self.assertEqual((self.factory_calls, self.cli.specs), ([], []))  # refused before any runner or process
        work = self.call(ctx, "protonpass_status", {})["scope"]["work"]["read"]
        self.assertEqual(work["login.email"], {"enabled": False})
        self.assertEqual(work["login.password"], {"enabled": True})
        password = self.call(ctx, "protonpass_read_login", {"vault": "work", "item_id": "I-000", "field": "login.password"})
        self.assertEqual((triple(password), password["value"]), (OK, SENT.PASSWORD))  # the listed supported field still reads

    def test_changing_the_session_directory_on_the_same_port_builds_a_distinct_runner(self):
        ctx = self.register_enabled()
        self.discover(ctx)
        self.discover(ctx)
        self.assertEqual(self.factory_calls, [(EXE, "/syn/d1", PINNED, "fs")])  # same key: one runner
        self.write_config(make_config({"work": {"vault_id": "V-1", "share_id": "S-1", "search": True, "titles": True,
                                                "read": list(self.VAULT_READ)}},
                                      session={"directory": "/syn/d2", "type": "user", "executable": EXE}))
        self.assertEqual(triple(self.discover(ctx)), COVERAGE)
        self.assertEqual(self.factory_calls, [(EXE, "/syn/d1", PINNED, "fs"), (EXE, "/syn/d2", PINNED, "fs")])
        self.discover(ctx)
        self.assertEqual(len(self.factory_calls), 2)  # the new key is cached too
        self.assertEqual(len(self.cli.specs), 4)

    def test_exact_title_of_the_trashed_row_is_excluded_by_default_and_included_when_trashed_is_requested(self):
        ctx = self.register_enabled()
        default = self.discover(ctx, mode="title_exact", projection="id_type_title", query="T-100")
        self.assertEqual((triple(default), default["matches"]), (COVERAGE, []))  # never not_found
        trashed = self.discover(ctx, mode="title_exact", projection="id_type_title", query="T-100", states=["trashed"])
        self.assertEqual((triple(trashed), [m["id"] for m in trashed["matches"]]), (COVERAGE_ONE_TITLE, ["I-100"]))  # CHANGED: action `none`
        both = self.discover(ctx, mode="title_exact", projection="id_type_title", query="T-100", states=["active", "trashed"])
        self.assertEqual((triple(both), [m["id"] for m in both["matches"]]), (COVERAGE_ONE_TITLE, ["I-100"]))  # one match: cap not hit


class ExactQueryOutcomes(LiveCase):
    """What a caller can tell apart for exact queries under the shipped live contract (finite, observed behavior; the contract
    proves no restrictions and covers no state, so absence is never a conclusion):
    a positive exact ITEM ID is ``found`` (observed existence; ``coverage.complete`` stays false); a positive exact title is
    visible in ``matches`` but stays ``coverage_unknown`` (a hidden same-title item cannot be excluded); an absent query is
    ``coverage_unknown`` with no matches; a true upstream failure is ``upstream_unavailable`` with no matches, never absence."""

    QUERIES = ({"mode": "item_id_exact", "query": "I-NO-SUCH"},
               {"mode": "title_exact", "projection": "id_type_title", "query": "T-NO-SUCH"})
    FAULTS = {"non-zero exit": lambda: Fault(exit_code=1, stdout=b""), "timeout": lambda: Fault(termination="timeout"),
              "malformed output": lambda: Fault(stdout=b"not json"), "oversize output": lambda: Fault(oversize=True),
              "spawn failure": lambda: Fault(termination="spawn_failed")}

    def test_a_positive_exact_match_is_visible_and_an_absent_query_is_coverage_unknown_with_no_matches(self):
        ctx = self.register_enabled()
        by_id = self.discover(ctx, mode="item_id_exact", query="I-001")
        by_title = self.discover(ctx, mode="title_exact", projection="id_type_title", query="T-001")
        self.assertEqual(triple(by_id), ("found", "none", "none"))  # CHANGED (follow-up): was coverage_unknown
        self.assertEqual(triple(by_title), COVERAGE_ONE_TITLE)  # CHANGED (single-title action): next_action is `none`
        for receipt in (by_id, by_title):
            self.assertEqual([m["id"] for m in receipt["matches"]], ["I-001"])
            self.assertEqual((receipt["coverage"]["complete"], receipt["coverage"]["limit_reached"]), (False, False))
        self.assertEqual(by_id["matches"], [{"vault": "work", "id": "I-001", "type": "note"}])
        for args in self.QUERIES:
            with self.subTest(absent=args["mode"]):
                receipt = self.discover(ctx, **args)
                self.assertEqual((triple(receipt), receipt["matches"]), (COVERAGE, []))
                self.assertEqual((receipt["coverage"]["complete"], receipt["coverage"]["limit_reached"]), (False, False))

    def test_a_true_upstream_failure_during_an_exact_query_is_never_reported_as_absence(self):
        ctx = self.register_enabled()
        for args in self.QUERIES:
            for name, make in self.FAULTS.items():
                with self.subTest(mode=args["mode"], fault=name):
                    self.cli.queue(make())
                    receipt = self.discover(ctx, **args)
                    self.assertEqual(triple(receipt), UPSTREAM)
                    self.assertEqual(receipt["matches"], [])
                    self.assertNotIn(receipt["outcome"], ("found", "not_found", "ambiguous", "incomplete"))

    def test_two_observed_same_title_matches_are_ambiguous_one_is_not_unique_and_absence_is_unknown(self):
        ctx = self.register_enabled()
        single = self.discover(ctx, mode="title_exact", projection="id_type_title", query="T-001")
        self.assertEqual((triple(single), [m["id"] for m in single["matches"]]), (COVERAGE_ONE_TITLE, ["I-001"]))  # one match: not unique
        self.work_items.append(FakeItem("I-DUP", title="T-001", item_type="note"))
        both = self.discover(ctx, mode="title_exact", projection="id_type_title", query="T-001")
        self.assertEqual((triple(both), sorted(m["id"] for m in both["matches"])), (AMBIGUOUS, ["I-001", "I-DUP"]))
        self.assertEqual((both["coverage"]["complete"], both["coverage"]["limit_reached"]), (False, False))
        absent = self.discover(ctx, mode="title_exact", projection="id_type_title", query="T-NO-SUCH")
        self.assertEqual((triple(absent), absent["matches"]), (COVERAGE, []))
        self.cli.queue(Fault(exit_code=1, stdout=b""))
        failed = self.discover(ctx, mode="title_exact", projection="id_type_title", query="T-001")
        self.assertEqual((triple(failed), failed["matches"]), (UPSTREAM, []))  # a true failure is never ambiguity or absence

    def test_the_trashed_row_is_reachable_by_exact_id_only_when_trashed_is_requested(self):
        ctx = self.register_enabled()
        default = self.discover(ctx, mode="item_id_exact", query="I-100")
        both = self.discover(ctx, mode="item_id_exact", query="I-100", states=["trashed"])
        self.assertEqual((triple(default), default["matches"]), (COVERAGE, []))
        self.assertEqual((triple(both), [m["id"] for m in both["matches"]]), (("found", "none", "none"), ["I-100"]))  # CHANGED
        self.assertIs(both["coverage"]["complete"], False)


if __name__ == "__main__":
    unittest.main()
