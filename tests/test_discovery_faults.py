"""Story 1.2: discovery failures, mid-call configuration changes, sessions and concurrency (design 5, 7)."""

import json
import threading
import time
import unittest
from unittest import mock

from tests.support import (
    COVERAGE, DISABLED, EXE, FOUND, NOT_FOUND, PERMISSION, RESOURCE_INCOMPLETE, RESOURCE_UNAVAILABLE, SCHEMA,
    SCOPE_DENIED, SCOPE_FAIL, SESSION, UPSTREAM, AdapterCase, ScriptedPort, two_vault_config,
)
from tests.support.fake_pass_cli import SENT, FakeItem, Fault, record_dict, assert_safe_argv


def rec(item_id, share="S-1", vault="V-1", **over):
    return record_dict(item_id, share, vault, **over)


class Background:
    """Run a call on a thread; join with a bound so a failure cannot hang the suite."""

    def __init__(self, fn):
        self.result = None
        self.error = None
        self.thread = threading.Thread(target=self._run, args=(fn,), daemon=True)
        self.thread.start()

    def _run(self, fn):
        try:
            self.result = fn()
        except BaseException as exc:  # noqa: BLE001 - surfaced by join()
            self.error = exc

    def join(self, test, timeout=10):
        self.thread.join(timeout)
        test.assertFalse(self.thread.is_alive(), "call did not finish")
        if self.error is not None:
            raise self.error
        return self.result


class SchemaFailures(AdapterCase):
    """C4."""

    def assertDiscarded(self, receipt, expected):
        self.assertTriple(receipt, expected)
        self.assertEqual(receipt["matches"], [])
        self.assertIs(receipt["coverage"]["complete"], False)

    def test_C4_malformed_listing_variants_are_schema_mismatch_and_discard_everything(self):
        good = rec("I-1")
        cases = {
            "garbage": Fault(stdout=b"not json"),
            "empty": Fault(stdout=b""),
            "folders key nonempty": Fault(top={"items": [good], "folders": [{"id": "F-1"}]}),
            "extra top key": Fault(top={"items": [good], "extra": 1}),
            "extra record key": Fault(items=[rec("I-1", username=SENT.USERNAME)]),
            "unknown type": Fault(items=[rec("I-1", item_type="passkey")]),
            "unknown state": Fault(items=[rec("I-1", state="Archived")]),
            "conflicting duplicate title": Fault(items=[rec("I-1", title="a"), rec("I-1", title="b")]),
            "conflicting duplicate state": Fault(items=[rec("I-1", state="Active"), rec("I-1", state="Trashed")]),
            "conflicting duplicate type": Fault(items=[rec("I-1", item_type="login"), rec("I-1", item_type="note")]),
            "not a document": Fault(stdout=b"[]"),
        }
        for name, fault in cases.items():
            with self.subTest(case=name):
                self.cli.queue(fault)
                self.assertDiscarded(self.discover(), SCHEMA)

    def test_C4_malformed_second_vault_discards_the_valid_first(self):
        self.cli.queue(None, Fault(stdout=b"not json"))
        self.assertDiscarded(self.discover(vaults=["work", "home"]), SCHEMA)
        self.assertEqual(len(self.cli.specs), 2)

    def test_C4_identical_duplicate_is_deduplicated(self):
        self.cli.queue(Fault(items=[rec("I-1", title="same"), rec("I-1", title="same"), rec("I-2")]))
        receipt = self.discover()
        self.assertTriple(receipt, FOUND)
        self.assertEqual([x["id"] for x in receipt["matches"]], ["I-1", "I-2"])

    def test_C4_identical_duplicate_does_not_create_ambiguity(self):
        self.write_config(two_vault_config(work_titles=True))
        self.cli.queue(Fault(items=[rec("I-1", title="T"), rec("I-1", title="T")]))
        receipt = self.discover(mode="title_exact", query="T")
        self.assertTriple(receipt, FOUND)
        self.assertEqual(len(receipt["matches"]), 1)

    def test_C4_conflicting_duplicates_matter_even_if_filtered_out(self):
        self.cli.queue(Fault(items=[rec("I-1", state="Active"), rec("I-1", state="Trashed")]))
        self.assertDiscarded(self.discover(states=["trashed"], type_filter="note"), SCHEMA)

    def test_D1_foreign_share_or_vault_is_scope_failure_and_discards(self):
        for name, fault in {
            "foreign share": Fault(items=[rec("I-1"), rec("I-9", share="S-OTHER")]),
            "foreign vault": Fault(items=[rec("I-1"), rec("I-9", vault="V-OTHER")]),
            "both foreign": Fault(items=[rec("I-9", share="S-2", vault="V-2")]),
            "share of other configured vault": Fault(items=[rec("I-9", share="S-2")]),
        }.items():
            with self.subTest(case=name):
                self.cli.queue(fault)
                self.assertDiscarded(self.discover(), SCOPE_FAIL)

    def test_D1_foreign_record_in_second_vault_discards_the_first(self):
        self.cli.queue(None, Fault(items=[rec("I-4", share="S-2", vault="V-2"), rec("I-9", share="S-1", vault="V-1")]))
        self.assertDiscarded(self.discover(vaults=["work", "home"]), SCOPE_FAIL)

    def test_D1_foreign_records_are_scope_failure_even_if_filtered_out_by_type_or_state(self):
        self.cli.queue(Fault(items=[rec("I-1"), rec("I-9", share="S-OTHER", state="Trashed", item_type="wifi")]))
        self.assertDiscarded(self.discover(type_filter="login"), SCOPE_FAIL)


class ResourceFailures(AdapterCase):
    """C5."""

    def limits(self, **kw):
        from protonpass_tools.contracts import Limits

        return Limits(**kw)

    def test_C5_oversize_truncated_and_timeout_are_resource_incomplete(self):
        for name, fault in {
            "oversize stdout": Fault(oversize=True),
            "limit termination": Fault(termination="limit", stdout=b'{"items": ['),
            "timeout": Fault(termination="timeout"),
            "oversize stderr": Fault(stderr=b"e" * (64 * 1024 + 1)),
        }.items():
            with self.subTest(case=name):
                self.cli.queue(fault)
                receipt = self.discover()
                self.assertTriple(receipt, RESOURCE_INCOMPLETE)
                self.assertEqual(receipt["matches"], [])
                self.assertIs(receipt["coverage"]["limit_reached"], True)
                self.assertIs(receipt["coverage"]["complete"], False)

    def test_C5_second_vault_timeout_retains_the_first_vault(self):
        for fault in (Fault(termination="timeout"), Fault(oversize=True), Fault(termination="limit")):
            with self.subTest(fault=fault.termination or "oversize"):
                self.cli.queue(None, fault)
                receipt = self.discover(vaults=["work", "home"])
                self.assertTriple(receipt, RESOURCE_INCOMPLETE)
                self.assertEqual([(x["vault"], x["id"]) for x in receipt["matches"]], [("work", "I-1"), ("work", "I-2")])
                self.assertIs(receipt["coverage"]["limit_reached"], True)

    def test_C5_failed_vault_contributes_nothing_even_if_its_output_looked_valid(self):
        self.cli.queue(None, Fault(termination="timeout", stdout=json_items(rec("I-4", "S-2", "V-2"))))
        receipt = self.discover(vaults=["work", "home"])
        self.assertTriple(receipt, RESOURCE_INCOMPLETE)
        self.assertNotIn("I-4", [x["id"] for x in receipt["matches"]])

    def test_C5_process_schema_or_scope_failure_in_second_vault_discards_both(self):
        for name, fault, expected in (
            ("spawn_failed", Fault(termination="spawn_failed"), UPSTREAM),
            ("unclassified exit", Fault(exit_code=7, stderr=b"???"), UPSTREAM),
            ("schema", Fault(stdout=b"nope"), SCHEMA),
            ("scope", Fault(items=[rec("I-4", "S-X", "V-X")]), SCOPE_FAIL),
            ("runner exception", Fault(raises=RuntimeError("EXC-SENTINEL")), UPSTREAM),
        ):
            with self.subTest(case=name):
                self.cli.queue(None, fault)
                receipt = self.discover(vaults=["work", "home"])
                self.assertTriple(receipt, expected)
                self.assertEqual(receipt["matches"], [])
                self.assertNotIn("EXC-SENTINEL", json.dumps(receipt))

    def test_C5_scanned_record_ceiling_is_core_owned_across_vaults(self):
        core = self.make_core(limits=self.limits(scanned_records=4), contracts=(self.contract(),))
        # work has 3 records, home 2: the second batch exceeds the remaining ceiling of 1
        receipt = self.discover(core=core, vaults=["work", "home"])
        self.assertTriple(receipt, RESOURCE_INCOMPLETE)
        self.assertEqual([x["id"] for x in receipt["matches"]], ["I-1", "I-2"])
        # a single vault with more records than the ceiling retains nothing
        core = self.make_core(limits=self.limits(scanned_records=2), contracts=(self.contract(),))
        receipt = self.discover(core=core)
        self.assertTriple(receipt, RESOURCE_INCOMPLETE)
        self.assertEqual(receipt["matches"], [])
        # exactly at the ceiling is fine
        core = self.make_core(limits=self.limits(scanned_records=3), contracts=(self.contract(),))
        self.assertTriple(self.discover(core=core), FOUND)

    def test_C5_output_and_stderr_budgets_are_shared_not_reset_per_vault(self):
        self.cli.queue(Fault(stdout=json_items(rec("I-1")), stderr=b"w" * 10), None)
        first = len(json_items(rec("I-1")))
        core = self.make_core(limits=self.limits(metadata_stdout_bytes=first + 5000, stderr_bytes=100),
                              contracts=(self.contract(),))
        self.discover(core=core, vaults=["work", "home"])
        one, two = self.cli.specs
        self.assertEqual((one.stdout_limit, one.stderr_limit), (first + 5000, 100))
        self.assertEqual((two.stdout_limit, two.stderr_limit), (5000, 90))

    def test_C5_exhausted_budget_before_next_vault_is_resource_with_first_retained(self):
        first = len(json_items(rec("I-1")))
        self.cli.queue(Fault(stdout=json_items(rec("I-1"))))
        core = self.make_core(limits=self.limits(metadata_stdout_bytes=first), contracts=(self.contract(),))
        receipt = self.discover(core=core, vaults=["work", "home"])
        self.assertTriple(receipt, RESOURCE_INCOMPLETE)
        self.assertEqual([x["id"] for x in receipt["matches"]], ["I-1"])
        self.assertEqual(len(self.cli.specs), 1)  # the second vault was never dispatched with a fresh allowance

    def test_C5_wall_clock_is_shared_across_vaults(self):
        core = self.make_core(limits=self.limits(wall_clock_s=30.0), contracts=(self.contract(),))
        self.cli.on_call = lambda spec: time.sleep(0.05)
        self.discover(core=core, vaults=["work", "home"])
        one, two = self.cli.specs
        self.assertLessEqual(one.timeout_s, 30.0)
        self.assertLess(two.timeout_s, one.timeout_s - 0.04)

    def test_C5_wall_clock_exhausted_during_a_vault_is_a_timeout_and_the_next_is_not_dispatched(self):
        # updated by the deadline invariant: the late vault's own payload is no longer accepted (it used to be,
        # with the refusal only at the next vault's pre-port check); it is now a resource timeout, earlier
        # validated vaults stay retained (none here) and the next vault is never listed
        core = self.make_core(limits=self.limits(wall_clock_s=0.2), contracts=(self.contract(),))
        self.cli.on_call = lambda spec: time.sleep(0.3)
        receipt = self.discover(core=core, vaults=["work", "home"])
        self.assertTriple(receipt, RESOURCE_INCOMPLETE)
        self.assertEqual(receipt["matches"], [])
        self.assertEqual(len(self.cli.specs), 1)


def json_items(*records):
    return json.dumps({"items": list(records)}).encode("utf-8")


class FakeClock:
    """Deterministic stand-in for the `time` module as the core sees it (patched onto core.time only)."""

    def __init__(self, now=1000.0, step=0.0):
        self.now, self.step = now, step

    def monotonic(self):
        value = self.now
        self.now += self.step
        return value

    strftime = staticmethod(time.strftime)
    gmtime = staticmethod(time.gmtime)


class ClockedPort:
    """Returns scripted results and advances the fake clock while 'running' (fault injection at the port seam)."""

    def __init__(self, clock, results, advances=()):
        self.clock, self.results, self.advances, self.requests = clock, list(results), list(advances), []

    def execute(self, request):
        index = len(self.requests)
        self.requests.append(request)
        if index < len(self.advances):
            self.clock.now += self.advances[index]
        return self.results[min(index, len(self.results) - 1)]


def clocked(clock):
    import protonpass_tools.core as core_module

    return mock.patch.object(core_module, "time", clock)


def good_result(records=None, **over):
    from protonpass_tools.contracts import PortResult, SummaryRecord

    fields = dict(completion="qualified_success", termination="exited", contained=True, consumed_stdout=10,
                  consumed_stderr=0, error_class=None, listing_complete=True,
                  records=(SummaryRecord("I-1", "S-1", "V-1", "active", "login", "t"),) if records is None else records)
    fields.update(over)
    return PortResult(**fields)


class Deadline(AdapterCase):
    """The call deadline binds after every port return: a late payload is never accepted (fault injection at
    the port seam with a mocked monotonic clock; not a claim about what the real CLI parser can produce)."""

    def run_with(self, results, advances, vaults=("work",), step=0.0):
        clock = FakeClock(step=step)
        port = ClockedPort(clock, results, advances)
        core = self.make_core(port=port, contracts=(self.contract(),))
        with clocked(clock):
            receipt = self.discover(core=core, vaults=list(vaults))
        return receipt, port

    def second(self, **over):
        from protonpass_tools.contracts import SummaryRecord

        return good_result(records=(SummaryRecord("I-4", "S-2", "V-2", "active", "login", "t"),), **over)

    def test_C5_late_result_on_the_only_vault_is_resource_incomplete_not_complete(self):
        receipt, port = self.run_with([good_result()], [61.0])
        self.assertTriple(receipt, RESOURCE_INCOMPLETE)
        self.assertEqual(receipt["matches"], [])
        self.assertIs(receipt["coverage"]["complete"], False)
        self.assertIs(receipt["coverage"]["limit_reached"], True)
        self.assertEqual(len(port.requests), 1)

    def test_C5_late_last_vault_keeps_only_the_earlier_validated_vault(self):
        receipt, _ = self.run_with([good_result(), self.second()], [0.0, 61.0], vaults=("work", "home"))
        self.assertTriple(receipt, RESOURCE_INCOMPLETE)
        self.assertEqual([x["id"] for x in receipt["matches"]], ["I-1"])  # never the expired vault's I-4

    def test_C5_late_first_vault_stops_the_call_and_retains_nothing(self):
        receipt, port = self.run_with([good_result(), self.second()], [61.0], vaults=("work", "home"))
        self.assertTriple(receipt, RESOURCE_INCOMPLETE)
        self.assertEqual(receipt["matches"], [])
        self.assertEqual(len(port.requests), 1, "the second vault must not be dispatched after expiry")

    def test_C5_the_deadline_is_exclusive_at_remaining_zero(self):
        receipt, _ = self.run_with([good_result()], [59.999])
        self.assertTriple(receipt, FOUND)
        receipt, _ = self.run_with([good_result()], [60.0])  # remaining exactly 0 is already expired
        self.assertTriple(receipt, RESOURCE_INCOMPLETE)

    def test_C5_late_result_that_also_lost_containment_keeps_the_containment_precedence(self):
        receipt, _ = self.run_with([good_result(contained=False)], [61.0])
        self.assertTriple(receipt, UPSTREAM)
        self.assertEqual(receipt["matches"], [])

    def test_C5_a_non_positive_remaining_time_is_never_dispatched(self):
        for step in (15.0, 20.0, 25.0, 30.0):
            with self.subTest(step=step):
                _, port = self.run_with([good_result(), self.second()], [], vaults=("work", "home"), step=step)
                if step < 30.0:
                    self.assertTrue(port.requests, "the first vault is dispatched while time remains")
                for request in port.requests:  # at step 30 the allowance is already 0: nothing may be dispatched
                    self.assertGreater(request.remaining_s, 0)
                    self.assertLessEqual(request.remaining_s, 60.0)

    def test_C5_an_exhausted_allowance_is_refused_before_the_port(self):
        from protonpass_tools.contracts import Limits

        clock = FakeClock()
        port = ClockedPort(clock, [good_result()], [])
        core = self.make_core(port=port, contracts=(self.contract(),), limits=Limits(wall_clock_s=0.0))
        with clocked(clock):
            receipt = self.discover(core=core)
        self.assertTriple(receipt, RESOURCE_UNAVAILABLE)
        self.assertEqual((receipt["matches"], port.requests), ([], []))


class PortContract(AdapterCase):
    """C5/E2: the core enforces the port contract itself; a misbehaving port never becomes a success."""

    def run_with(self, *results, vaults=("work",)):
        port = ScriptedPort(*results)
        receipt = self.discover(core=self.make_core(port=port, contracts=(self.contract(),)), vaults=list(vaults))
        return receipt, port

    def good(self, **over):
        from protonpass_tools.contracts import PortResult, SummaryRecord

        fields = dict(completion="qualified_success", termination="exited", contained=True, consumed_stdout=10,
                      consumed_stderr=0, error_class=None, listing_complete=True,
                      records=(SummaryRecord("I-1", "S-1", "V-1", "active", "login", "t"),))
        fields.update(over)
        return PortResult(**fields)

    def test_C5_the_core_rechecks_the_stdout_and_stderr_budget_itself(self):
        receipt, _ = self.run_with(self.good(consumed_stdout=8 * 1024 * 1024 + 1))
        self.assertTriple(receipt, RESOURCE_INCOMPLETE)
        self.assertEqual(receipt["matches"], [])
        receipt, _ = self.run_with(self.good(consumed_stderr=64 * 1024 + 1))
        self.assertTriple(receipt, RESOURCE_INCOMPLETE)
        self.assertEqual(receipt["matches"], [])
        receipt, _ = self.run_with(self.good(consumed_stdout=8 * 1024 * 1024, consumed_stderr=64 * 1024))
        self.assertTriple(receipt, FOUND)  # exactly at both budgets is within them

    def test_C5_over_budget_in_a_later_vault_keeps_only_the_validated_first(self):
        from protonpass_tools.contracts import SummaryRecord

        second = self.good(consumed_stdout=8 * 1024 * 1024 + 1,
                           records=(SummaryRecord("I-4", "S-2", "V-2", "active", "login", "t"),))
        receipt, _ = self.run_with(self.good(), second, vaults=("work", "home"))
        self.assertTriple(receipt, RESOURCE_INCOMPLETE)
        self.assertEqual([x["id"] for x in receipt["matches"]], ["I-1"])

    def test_E2_a_port_that_returns_garbage_is_upstream_unavailable_never_a_success(self):
        for name, bad in {
            "none": None, "string": "ok", "tuple": ("qualified_success",), "object": object(),
            "negative stdout": self.good(consumed_stdout=-1), "negative stderr": self.good(consumed_stderr=-1),
            "none stdout": self.good(consumed_stdout=None), "float stdout": self.good(consumed_stdout=1.0),
            "bool stdout": self.good(consumed_stdout=True), "str stderr": self.good(consumed_stderr="0"),
            "non-bool contained": self.good(contained=1), "none contained": self.good(contained=None),
        }.items():
            with self.subTest(case=name):
                receipt, _ = self.run_with(bad)
                self.assertTriple(receipt, UPSTREAM)
                self.assertEqual(receipt["matches"], [])

    def test_E2_a_garbage_result_in_a_later_vault_discards_the_earlier_one(self):
        receipt, _ = self.run_with(self.good(), None, vaults=("work", "home"))
        self.assertTriple(receipt, UPSTREAM)
        self.assertEqual(receipt["matches"], [])

    def test_E2_a_negative_consumption_cannot_grow_the_shared_budget(self):
        receipt, port = self.run_with(self.good(consumed_stdout=-5_000_000), self.good(), vaults=("work", "home"))
        self.assertTriple(receipt, UPSTREAM)
        self.assertEqual(len(port.requests), 1)


class Containment(AdapterCase):
    """contained=False stands only if every requested vault already exited within limits and validated."""

    def test_contained_false_on_the_last_validated_vault_stands(self):
        self.cli.queue(Fault(contained=False))
        self.assertTriple(self.discover(), FOUND)
        self.cli.queue(None, Fault(contained=False))
        self.assertTriple(self.discover(vaults=["work", "home"]), FOUND)

    def test_contained_false_before_remaining_vaults_stops_the_call_and_discards(self):
        self.cli.queue(Fault(contained=False))
        receipt = self.discover(vaults=["work", "home"])
        self.assertTriple(receipt, UPSTREAM)
        self.assertEqual(receipt["matches"], [])
        self.assertEqual(len(self.cli.specs), 1)  # the second vault is not listed

    def test_contained_false_without_validated_output_is_upstream_and_discards(self):
        for fault in (Fault(contained=False, termination="timeout"), Fault(contained=False, oversize=True),
                      Fault(contained=False, stdout=b"garbage"), Fault(contained=False, termination="limit"),
                      Fault(contained=False, exit_code=1, stderr=b"FAKE_SESSION_LOCKED\n")):
            with self.subTest(fault=fault.termination or "x"):
                self.cli.queue(None, fault)
                receipt = self.discover(vaults=["work", "home"])
                self.assertTriple(receipt, UPSTREAM)
                self.assertEqual(receipt["matches"], [])


class Sessions(AdapterCase):
    """E1, E2, E3 for discovery."""

    def test_E1_locked_and_expired_sessions(self):
        for state in ("locked", "expired"):
            with self.subTest(state=state):
                self.cli.session_state = state
                receipt = self.discover()
                self.assertTriple(receipt, SESSION)
                self.assertEqual(receipt["matches"], [])
                self.assertIs(receipt["coverage"]["complete"], False)

    def test_E1_session_failure_in_second_vault_discards_first(self):
        self.cli.queue(None, Fault(exit_code=1, stderr=b"FAKE_SESSION_EXPIRED\n"))
        receipt = self.discover(vaults=["work", "home"])
        self.assertTriple(receipt, SESSION)
        self.assertEqual(receipt["matches"], [])

    def test_E2_unknown_session_state_is_upstream_unavailable(self):
        self.cli.session_state = "unknown"
        receipt = self.discover()
        self.assertTriple(receipt, UPSTREAM)
        self.assertEqual(receipt["matches"], [])
        self.assertNotIn(SENT.STDERR, json.dumps(receipt))

    def test_permission_and_other_error_classes(self):
        self.cli.queue(Fault(exit_code=1, stderr=b"FAKE_PERMISSION_DENIED\n"))
        self.assertTriple(self.discover(), PERMISSION)
        for stderr in (b"FAKE_OTHER_FAILURE\n", b"FAKE_ITEM_NOT_IN_SHARE\n", b"FAKE_FIELD_MISSING\n"):
            self.cli.queue(Fault(exit_code=1, stderr=stderr))
            self.assertTriple(self.discover(), UPSTREAM)

    def test_E1_ready_session_is_the_control(self):
        self.assertEqual(self.cli.session_state, "ready")
        self.assertTriple(self.discover(), FOUND)

    def test_E3_every_call_runs_only_item_list(self):
        self.discover(vaults=["work", "home"])
        self.cli.session_state = "locked"
        self.discover()
        self.cli.session_state = "unknown"
        self.discover()
        self.assertTrue(self.cli.specs)
        assert_safe_argv(self, self.cli.specs)
        for argv in self.cli.argvs:
            self.assertEqual(argv[1:3], ("item", "list"))
            self.assertEqual(len(argv), 5)

    def test_E3_a_locked_session_is_never_unlocked_or_retried(self):
        self.cli.session_state = "locked"
        self.discover()
        self.assertEqual(len(self.cli.specs), 1)  # no retry, no unlock attempt


class ConfigChangesBetweenVaults(AdapterCase):
    """D3 for discovery: snapshot is re-read before every port call; refuse, never retarget."""

    def change_during_first_call(self, config_fn):
        def hook(spec):
            if len(self.cli.specs) == 1:
                config_fn()

        self.cli.on_call = hook

    def run_two_vaults(self, config_fn):
        self.change_during_first_call(config_fn)
        receipt = self.discover(vaults=["work", "home"])
        self.assertEqual(len(self.cli.specs), 1, "the later vault must not be listed")
        self.assertEqual(receipt["matches"], [])
        return receipt

    def test_D3_pair_remapped_between_vaults(self):
        for name, vaults in {
            "vault_id remapped": {"work": ("V-1", "S-1"), "home": ("V-X", "S-2")},
            "share_id remapped": {"work": ("V-1", "S-1"), "home": ("V-2", "S-X")},
        }.items():
            with self.subTest(case=name):
                self.cli.specs.clear()
                self.write_config(two_vault_config())
                cfg = two_vault_config()
                cfg["vaults"]["home"]["vault_id"], cfg["vaults"]["home"]["share_id"] = vaults["home"]
                receipt = self.run_two_vaults(lambda cfg=cfg: self.write_config(cfg))
                self.assertTriple(receipt, SCOPE_DENIED)

    def test_D3_permission_removed_between_vaults(self):
        receipt = self.run_two_vaults(lambda: self.write_config(two_vault_config(home_search=False)))
        self.assertTriple(receipt, SCOPE_DENIED)

    def test_D3_titles_removed_between_vaults_for_a_title_request(self):
        self.write_config(two_vault_config(work_titles=True, home_titles=True))
        self.change_during_first_call(lambda: self.write_config(two_vault_config(work_titles=True, home_titles=False)))
        receipt = self.discover(vaults=["work", "home"], projection="id_type_title")
        self.assertTriple(receipt, SCOPE_DENIED)
        self.assertEqual(receipt["matches"], [])
        self.assertEqual(len(self.cli.specs), 1)

    def test_D3_vault_removed_between_vaults(self):
        cfg = two_vault_config()
        del cfg["vaults"]["home"]
        receipt = self.run_two_vaults(lambda: self.write_config(cfg))
        self.assertTriple(receipt, SCOPE_DENIED)

    def test_D3_session_value_changed_between_vaults(self):
        for name, session in {
            "directory": {"directory": "/syn/d2", "type": "user", "executable": EXE},
            "executable": {"directory": "/syn/d1", "type": "user", "executable": "/syn/bin/other-cli"},
            "type": {"directory": "/syn/d1", "type": "agent", "executable": EXE},
        }.items():
            with self.subTest(case=name):
                self.cli.specs.clear()
                self.write_config(two_vault_config())
                cfg = two_vault_config()
                cfg["session"] = session
                receipt = self.run_two_vaults(lambda cfg=cfg: self.write_config(cfg))
                self.assertTriple(receipt, DISABLED)

    def test_D3_contract_no_longer_eligible_after_session_type_change(self):
        core = self.make_core(contracts=(self.contract(session_types=frozenset({"user"})),))
        self.change_during_first_call(lambda: self.write_config(two_vault_config(session_type="pat")))
        receipt = self.discover(core=core, vaults=["work", "home"])
        self.assertTriple(receipt, DISABLED)
        self.assertEqual(len(self.cli.specs), 1)

    def test_D3_file_made_invalid_between_vaults(self):
        for raw in (b"{", b"", b'{"schema": "protonpass-tools.config/v1"}'):
            with self.subTest(raw=raw):
                self.cli.specs.clear()
                self.write_config(two_vault_config())
                receipt = self.run_two_vaults(lambda raw=raw: self.write_config(raw=raw))
                self.assertTriple(receipt, DISABLED)

    def test_D3_file_deleted_between_vaults(self):
        import os

        receipt = self.run_two_vaults(lambda: os.remove(self.config_path))
        self.assertTriple(receipt, DISABLED)

    def test_D3_unrelated_config_change_is_not_a_refusal(self):
        cfg = two_vault_config()
        cfg["vaults"]["work"]["read"] = ["login.email"]  # untouched permissions for discovery
        self.change_during_first_call(lambda: self.write_config(cfg))
        self.assertTriple(self.discover(vaults=["work", "home"]), FOUND)
        self.assertEqual(len(self.cli.specs), 2)

    def test_D3_added_permission_elsewhere_does_not_retarget(self):
        cfg = two_vault_config()
        cfg["vaults"]["extra"] = {"vault_id": "V-9", "share_id": "S-9", "search": True}
        self.change_during_first_call(lambda: self.write_config(cfg))
        self.discover(vaults=["work", "home"])
        self.assertEqual([a[3] for a in self.cli.argvs], ["--share-id=S-1", "--share-id=S-2"])

    def test_D3_first_port_call_is_prechecked_after_slot_wait(self):
        gate = self.cli.gate_call(0)
        a = Background(lambda: self.discover())
        self.assertTrue(gate.entered.wait(5))
        b = Background(lambda: self.discover())  # waits for the /syn/d1 slot
        time.sleep(0.2)
        self.write_config(raw=b"{")  # made invalid while B waits
        gate.release.set()
        self.assertTriple(a.join(self), FOUND)
        receipt = b.join(self)
        self.assertTriple(receipt, DISABLED)
        self.assertEqual(receipt["matches"], [])
        self.assertEqual(len(self.cli.specs), 1, "B must be refused before its own port call")

    def test_D3_binding_is_to_the_snapshot_taken_at_call_start(self):
        # a config rewritten before the call starts is simply the new truth; the call binds to it
        self.write_config(two_vault_config(directory="/syn/d7"))
        self.discover()
        self.assertEqual(self.cli.specs[0].session_directory, "/syn/d7")


class Concurrency(AdapterCase):
    """I2, I3 (discovery variants). Fake concurrency only: no alias, physical-directory or live-process claim."""

    def setUp(self):
        super().setUp()
        self.threads = []

    def tearDown(self):
        for gate in list(self.cli._gates.values()):
            gate.release.set()
        for bg in self.threads:
            bg.thread.join(5)
        super().tearDown()

    def bg(self, fn):
        bg = Background(fn)
        self.threads.append(bg)
        return bg

    def set_dir(self, directory):
        self.write_config(two_vault_config(directory=directory))

    def test_I3_new_directory_proceeds_while_old_is_blocked_and_same_directory_waits(self):
        gate = self.cli.gate_call(0)
        self.set_dir("/syn/d1")
        a = self.bg(lambda: self.discover())
        self.assertTrue(gate.entered.wait(5))
        self.set_dir("/syn/d2")
        b = self.discover()  # (a) completes while A is still blocked
        self.assertTriple(b, FOUND)
        self.assertEqual(self.cli.specs[1].session_directory, "/syn/d2")
        self.assertTrue(a.thread.is_alive())
        self.set_dir("/syn/d1")
        c = self.bg(lambda: self.discover())  # (b) waits behind A on the same declared directory
        time.sleep(0.3)
        self.assertEqual(len(self.cli.specs), 2, "C must not start its port call while A holds /syn/d1")
        self.assertTrue(c.thread.is_alive())
        gate.release.set()  # (c)
        self.assertTriple(a.join(self), FOUND)
        self.assertTriple(c.join(self), FOUND)
        self.assertEqual([s.session_directory for s in self.cli.specs], ["/syn/d1", "/syn/d2", "/syn/d1"])

    def test_I3_two_vault_discovery_whose_directory_changed_is_refused_pre_port_for_the_next_vault(self):
        gate = self.cli.gate_call(0)
        self.set_dir("/syn/d1")
        a = self.bg(lambda: self.discover(vaults=["work", "home"]))
        self.assertTrue(gate.entered.wait(5))
        self.set_dir("/syn/d2")  # (d)
        gate.release.set()
        receipt = a.join(self)
        self.assertTriple(receipt, DISABLED)
        self.assertEqual(receipt["matches"], [])
        self.assertEqual(len(self.cli.specs), 1)  # second vault never listed, never retargeted to /syn/d2

    def test_I3_slots_are_never_removed_so_a_returning_directory_still_excludes(self):
        gate = self.cli.gate_call(0)
        self.set_dir("/syn/d1")
        a = self.bg(lambda: self.discover())
        self.assertTrue(gate.entered.wait(5))
        for directory in ("/syn/d2", "/syn/d3", "/syn/d1"):
            self.set_dir(directory)
            if directory != "/syn/d1":
                self.assertTriple(self.discover(), FOUND)
        waiting = self.bg(lambda: self.discover())
        time.sleep(0.2)
        self.assertEqual(len(self.cli.specs), 3)
        gate.release.set()
        a.join(self)
        self.assertTriple(waiting.join(self), FOUND)

    def test_I2_fifth_concurrent_call_is_refused_without_dispatch(self):
        gate = self.cli.gate_call(0)
        self.set_dir("/syn/d1")
        calls = [self.bg(lambda: self.discover())]
        self.assertTrue(gate.entered.wait(5))
        calls += [self.bg(lambda: self.discover()) for _ in range(3)]  # three more wait on the same slot
        time.sleep(0.3)
        receipt = self.discover()
        self.assertTriple(receipt, RESOURCE_UNAVAILABLE)
        self.assertEqual(receipt["matches"], [])
        self.assertIs(receipt["coverage"]["complete"], False)
        self.assertIs(receipt["coverage"]["limit_reached"], True)
        self.assertIsNone(receipt["coverage"]["visibility_contract"])
        self.assertEqual(len(self.cli.specs), 1)
        gate.release.set()
        for call in calls:
            self.assertTriple(call.join(self), FOUND)
        self.assertEqual(len(self.cli.specs), 4)
        self.assertTriple(self.discover(), FOUND)  # slots and permits were released

    def test_I2_the_cap_counts_calls_on_every_directory(self):
        g1, g2 = self.cli.gate_call(0), self.cli.gate_call(1)
        self.set_dir("/syn/d1")
        a = self.bg(lambda: self.discover())
        self.assertTrue(g1.entered.wait(5))
        self.set_dir("/syn/d2")
        x = self.bg(lambda: self.discover())
        self.assertTrue(g2.entered.wait(5))
        self.set_dir("/syn/d1")
        c = self.bg(lambda: self.discover())
        time.sleep(0.2)  # let C take its snapshot (bound to /syn/d1) before the file changes again
        self.set_dir("/syn/d2")
        d = self.bg(lambda: self.discover())
        time.sleep(0.3)
        self.assertTriple(self.discover(), RESOURCE_UNAVAILABLE)
        g1.release.set()
        g2.release.set()
        for call in (a, x, d):
            self.assertTriple(call.join(self), FOUND)
        # C was bound to /syn/d1 but the file now says /syn/d2: refused after its slot wait, never retargeted
        refused = c.join(self)
        self.assertTriple(refused, DISABLED)
        self.assertEqual(refused["matches"], [])
        self.assertEqual(sorted(s.session_directory for s in self.cli.specs), ["/syn/d1", "/syn/d2", "/syn/d2"])

    def test_I2_slot_wait_expiry_is_resource_limit_without_dispatch(self):
        from protonpass_tools.contracts import Limits

        core = self.make_core(limits=Limits(wall_clock_s=0.4), contracts=(self.contract(),))
        gate = self.cli.gate_call(0)
        a = self.bg(lambda: self.discover(core=core))
        self.assertTrue(gate.entered.wait(5))
        started = time.monotonic()
        receipt = self.discover(core=core)
        waited = time.monotonic() - started
        self.assertTriple(receipt, RESOURCE_UNAVAILABLE)
        self.assertEqual(receipt["matches"], [])
        self.assertIs(receipt["coverage"]["limit_reached"], True)
        self.assertGreaterEqual(waited, 0.3)
        self.assertLess(waited, 3.0)
        self.assertEqual(len(self.cli.specs), 1)
        gate.release.set()
        a.join(self)
        self.assertTriple(self.discover(core=core), FOUND)

    def test_I2_cap_and_slots_are_per_core_instance(self):
        other = self.make_core(contracts=(self.contract(),))
        gate = self.cli.gate_call(0)
        a = self.bg(lambda: self.discover())
        self.assertTrue(gate.entered.wait(5))
        self.assertTriple(self.discover(core=other), FOUND)  # a different instance does not wait on this one's slot
        gate.release.set()
        a.join(self)


if __name__ == "__main__":
    unittest.main()
