"""G2 and F1: the registered handler -> core -> PassCliAdapter -> fake CLI -> mock API journey (design 11-13).

This is synthetic evidence for the product's own contract. It is not official CLI,
account, host or live API compatibility.
"""

import json
import unittest

from tests.support import (
    AMBIGUOUS, COVERAGE, DISABLED, EXE, FIELD_MISSING, FOUND, INVALID, NOT_FOUND, OK, RESOURCE_INCOMPLETE,
    SCOPE_DENIED, SESSION, UPSTREAM, AdapterCase, two_vault_config, triple,
)
from tests.support.tool_table import RegisteredTools
from tests.support.fake_pass_cli import ALL_SENTINELS, SENT, Fault, sentinels_in
from tests.support.synthetic_consumer import API_URL, MockTransport, run_synthetic_api_call, run_synthetic_note_call

BEARER = "Bearer " + SENT.PASSWORD


class CountingPort:
    """Wraps the real adapter to prove the request actually crossed it."""

    def __init__(self, inner):
        self.inner = inner
        self.requests = []

    def execute(self, request):
        self.requests.append(request)
        return self.inner.execute(request)


class Journey(AdapterCase):
    def setUp(self):
        super().setUp()
        self.write_config(two_vault_config(work_read=("login.password", "login.username"), home_read=("login.email",)))
        self.counting = CountingPort(self.port)
        self.core = self.make_core(port=self.counting, contracts=(self.contract(),))
        self.ctx = RegisteredTools(self.core)
        self.handler = self.ctx.tools["protonpass_read_login"]["handler"]

    def run_consumer(self, transport, vault="work", item_id="I-1"):
        self.selected_ok = True
        return run_synthetic_api_call(self.handler, vault, item_id, transport)

    def test_G2_registered_handler_to_mock_api_returns_200(self):
        transport = MockTransport(BEARER)
        result = self.run_consumer(transport)
        self.assertEqual(result, {"api_status": 200, "read_outcome": "ok", "read_code": "none"})
        # the real path was traversed: handler -> core -> PassCliAdapter -> fake CLI
        self.assertEqual([r.role for r in self.counting.requests], ["read"])
        self.assertEqual(self.cli.argvs, [(EXE, "item", "view", "--share-id=S-1", "--item-id=I-1", "--output=json")])  # CHANGED (login-collision fix)
        self.assertEqual(len(transport.requests), 1)
        request = transport.requests[0]
        self.assertEqual((request.method, request.url), ("GET", API_URL))
        self.assertEqual(dict(request.headers), {"Authorization": BEARER})
        self.assertEqual(self.log_dicts()[0]["operation"], "read.login")

    def test_G2_wrong_value_gets_401(self):
        transport = MockTransport("Bearer some-other-value")
        result = self.run_consumer(transport)
        self.assertEqual(result, {"api_status": 401, "read_outcome": "ok", "read_code": "none"})
        self.assertEqual(len(transport.requests), 1)

    def test_G2_refused_or_failed_reads_never_reach_the_transport(self):
        cases = [
            ("unconfigured vault", dict(vault="ghost"), "denied", "scope_denied"),
            ("item of another share", dict(item_id="I-4"), "unavailable", "field_missing"),
            ("unknown item", dict(item_id="nope"), "unavailable", "field_missing"),
            ("invalid item id", dict(item_id=""), "denied", "invalid_request"),
        ]
        for name, kwargs, outcome, code in cases:
            with self.subTest(case=name):
                transport = MockTransport(BEARER)
                result = self.run_consumer(transport, **kwargs)
                self.assertEqual(result, {"api_status": None, "read_outcome": outcome, "read_code": code})
                self.assertEqual(transport.requests, [])

    def test_G2_session_and_port_failures_never_reach_the_transport(self):
        for state, outcome, code in (("locked", "unavailable", "session_unavailable"), ("expired", "unavailable", "session_unavailable"),
                                     ("unknown", "unavailable", "upstream_unavailable")):
            with self.subTest(state=state):
                self.cli.session_state = state
                transport = MockTransport(BEARER)
                self.assertEqual(self.run_consumer(transport), {"api_status": None, "read_outcome": outcome, "read_code": code})
                self.assertEqual(transport.requests, [])
        self.cli.session_state = "ready"
        for fault in (Fault(termination="timeout", stdout=(SENT.PASSWORD + "\n").encode()), Fault(oversize=True), Fault(stdout=b"junk")):
            transport = MockTransport(BEARER)
            self.cli.queue(fault)
            result = self.run_consumer(transport)
            self.assertIsNone(result["api_status"])
            self.assertEqual(transport.requests, [])

    def test_G2_read_permission_removed_between_calls_is_honored_by_the_consumer(self):
        transport = MockTransport(BEARER)
        self.assertEqual(self.run_consumer(transport)["api_status"], 200)
        self.write_config(two_vault_config(work_read=("login.username",)))
        self.assertEqual(self.run_consumer(transport)["api_status"], None)
        self.assertEqual(len(transport.requests), 1)

    def test_G2_default_core_is_fail_closed_for_the_consumer(self):
        import protonpass_tools

        ctx = RegisteredTools(protonpass_tools.build_core(self.config_path, None))
        transport = MockTransport(BEARER)
        result = run_synthetic_api_call(ctx.tools["protonpass_read_login"]["handler"], "work", "I-1", transport)
        self.assertEqual(result, {"api_status": None, "read_outcome": "unavailable", "read_code": "capability_disabled"})
        self.assertEqual(transport.requests, [])
        self.assertEqual(self.cli.specs, [])

    def test_G2_consumer_result_never_contains_the_value(self):
        result = self.run_consumer(MockTransport(BEARER))
        self.assertEqual(set(result), {"api_status", "read_outcome", "read_code"})
        self.assertEqual(sentinels_in(json.dumps(result)), [])

    def test_G2_consumer_tolerates_a_handler_that_returns_garbage(self):
        transport = MockTransport(BEARER)
        for raw in ("not json", None, "[]x"):
            self.assertEqual(run_synthetic_api_call(lambda args, raw=raw: raw, "work", "I-1", transport),
                             {"api_status": None, "read_outcome": None, "read_code": None})
        self.assertEqual(transport.requests, [])
        # valid JSON that is not an object is garbage too, for both consumer paths (login and Story 2.1 note)
        for name, run in (("login", run_synthetic_api_call), ("note", run_synthetic_note_call)):
            for raw in ("[]", "null", "5", "1.5", '"x"', "true", "false", '[{"outcome": "ok", "value": "v"}]'):
                with self.subTest(consumer=name, raw=raw):
                    self.assertEqual(run(lambda args, raw=raw: raw, "work", "I-1", transport),
                                     {"api_status": None, "read_outcome": None, "read_code": None})
        self.assertEqual(transport.requests, [])

    def test_G2_mock_request_hides_the_header_in_its_repr(self):
        transport = MockTransport(BEARER)
        self.run_consumer(transport)
        self.assertNotIn(SENT.PASSWORD, repr(transport.requests[0]))
        self.assertNotIn(SENT.PASSWORD, repr(transport.requests))


class Sentinels(AdapterCase):
    """F1: unselected sentinels and the stderr sentinel never leave the adapter; the selected value only
    appears in its own value field and the mock Authorization header."""

    def setUp(self):
        super().setUp()
        self.write_config(two_vault_config(work_titles=False, home_titles=True, work_read=("login.password",), home_read=("login.email",)))
        self.core = self.make_core(contracts=(self.contract(),))
        self.ctx = RegisteredTools(self.core)
        self.selected_ok = True
        self.transport = MockTransport(BEARER)
        self.results = []

    def drive(self):
        """A broad adversarial sweep through the registered handlers (every row's flavour)."""
        discover = self.ctx.tools["protonpass_discover"]["handler"]
        read = self.ctx.tools["protonpass_read_login"]["handler"]
        status = self.ctx.tools["protonpass_status"]["handler"]
        calls = [
            (status, {}),
            (discover, {"mode": "enumerate", "vaults": ["work", "home"], "projection": "id_type", "limit": 50}),
            (discover, {"mode": "enumerate", "vaults": ["work"], "projection": "id_type_title", "limit": 50}),  # titles off: refused
            (discover, {"mode": "title_exact", "vaults": ["home"], "projection": "id_type", "query": SENT.TITLE, "limit": 5, "reason": SENT.USERNAME}),
            (discover, {"mode": "item_id_exact", "vaults": ["work"], "projection": "id_type", "query": "I-1", "limit": 5, "reason": SENT.NOTE}),
            (discover, {"mode": "enumerate", "vaults": ["work"], "projection": "id_type", "limit": 5, "share_id": SENT.CUSTOM}),
            (read, {"vault": "work", "item_id": "I-1", "field": "login.username"}),  # not permitted
            (read, {"vault": "work", "item_id": "I-1", "field": "login.password", "reason": SENT.TOTP}),
            (read, {"vault": "home", "item_id": "I-4", "field": "login.email"}),
            (read, {"vault": "work", "item_id": "I-4", "field": "login.password"}),
            (read, {"vault": "work", "item_id": "I-1", "field": "note.body"}),
        ]
        for handler, args in calls:
            self.results.append(handler(args))
        for state in ("locked", "expired", "unknown"):
            self.cli.session_state = state
            self.results.append(read({"vault": "work", "item_id": "I-1", "field": "login.password"}))
            self.results.append(discover({"mode": "enumerate", "vaults": ["work"], "projection": "id_type", "limit": 5}))
        self.cli.session_state = "ready"
        for fault in (Fault(stdout=b"junk " + SENT.STDERR.encode()), Fault(exit_code=1, stderr=SENT.STDERR.encode()),
                      Fault(raises=RuntimeError(SENT.STDERR)), Fault(termination="timeout", stderr=SENT.STDERR.encode())):
            self.cli.queue(fault)
            self.results.append(read({"vault": "work", "item_id": "I-1", "field": "login.password"}))
            self.cli.queue(fault)
            self.results.append(discover({"mode": "enumerate", "vaults": ["work"], "projection": "id_type", "limit": 5}))
        self.results.append(run_synthetic_api_call(read, "work", "I-1", self.transport))

    def test_F1_no_unselected_sentinel_in_any_result_log_argv_or_transport(self):
        self.drive()
        everything = json.dumps(self.results)
        selected_allowed = (SENT.PASSWORD, SENT.EMAIL)  # values legitimately selected in the sweep above
        # receipts: unselected sentinels never appear anywhere
        leaked = sentinels_in(everything, allow=selected_allowed)
        self.assertEqual(leaked, [])
        logs = " ".join(r.getMessage() for r in self._log_handler.records)
        argv = " ".join(" ".join(spec.argv) for spec in self.cli.specs)
        self.assertEqual(sentinels_in(logs), [])
        self.assertEqual(sentinels_in(argv), [])
        # the selected values appear only where authorized
        for raw in self.results:
            if not isinstance(raw, str) or not raw.startswith("{"):
                continue  # the last entry is the consumer's own result dict (checked above)
            receipt = json.loads(raw)
            if "value" in receipt:
                self.assertEqual(receipt["outcome"], "ok")
                self.assertIn(receipt["value"], selected_allowed)
                rest = dict(receipt)
                del rest["value"]
                self.assertEqual(sentinels_in(json.dumps(rest)), [])
        # transport: only the Authorization header carries the value
        self.assertEqual(len(self.transport.requests), 1)
        request = self.transport.requests[0]
        self.assertEqual(dict(request.headers), {"Authorization": BEARER})
        self.assertEqual(sentinels_in(request.method + request.url + repr(request)), [])

    def test_F1_stderr_sentinel_in_every_upstream_failure_stays_out_of_everything(self):
        self.drive()
        text = json.dumps(self.results) + " ".join(r.getMessage() for r in self._log_handler.records)
        self.assertNotIn(SENT.STDERR, text)
        self.assertNotIn("FAKE_UNKNOWN_FAILURE", text)

    def test_F1_title_sentinel_only_where_titles_are_configured_and_requested(self):
        discover = self.ctx.tools["protonpass_discover"]["handler"]
        out = discover({"mode": "enumerate", "vaults": ["home"], "projection": "id_type_title", "limit": 50})
        self.results.append(out)
        self.assertIn(SENT.TITLE, out)  # titles on for home and requested
        for projection, vaults in (("id_type", ["home"]), ("id_type", ["work"]), ("id_type_title", ["work"])):
            out = discover({"mode": "enumerate", "vaults": vaults, "projection": projection, "limit": 50})
            self.results.append(out)
            self.assertNotIn(SENT.TITLE, out)
        self.assertNotIn(SENT.TITLE, " ".join(r.getMessage() for r in self._log_handler.records))

    def test_F1_whole_item_output_is_never_requested(self):
        # CHANGED (login-collision fix): a login read is now the one selected item's JSON (the sentinels below prove that only the
        # requested value leaves) and never the CLI's field mode, whose upstream resolver can answer a same-named custom field
        self.drive()
        for argv in self.cli.argvs:
            if argv[2] == "view":
                self.assertEqual(len(argv), 6)
                self.assertEqual(argv[5], "--output=json")
                self.assertFalse([a for a in argv if a.startswith("--field")])
        self.assertEqual(sentinels_in(json.dumps(self.results), allow=(SENT.PASSWORD, SENT.EMAIL)), [])

    def test_F1_exceptions_and_refusals_carry_no_secret_bearing_chains(self):
        class Boom:
            def execute(self, request):
                raise RuntimeError(SENT.PASSWORD + " " + SENT.STDERR)

        core = self.make_core(port=Boom(), contracts=(self.contract(),))
        for receipt in (self.read(core=core), self.discover(core=core)):
            self.assertEqual(sentinels_in(json.dumps(receipt)), [])
            self.assertNotIn("RuntimeError", json.dumps(receipt))
            self.assertNotIn("Traceback", json.dumps(receipt))
        self.assertEqual(sentinels_in(" ".join(r.getMessage() for r in self._log_handler.records)), [])

    def test_F1_sentinel_set_is_what_the_fake_actually_holds(self):
        # guard against a vacuous sweep: every sentinel really is in the fake's data
        from protonpass_tools.pass_cli import ProcessSpec

        probe = ProcessSpec((EXE, "item", "view", "--share-id=S-1", "--item-id=I-1"), "/syn/d1", 10 ** 6, 10 ** 6, 5.0)
        whole = self.cli.run(probe).stdout.decode()
        for name in ("USERNAME", "EMAIL", "PASSWORD", "NOTE", "TOTP", "CUSTOM"):
            self.assertIn(getattr(SENT, name), whole)
        self.assertEqual(len(ALL_SENTINELS), 9)  # Story 2.1 added the attachment sentinel (SENT.ATTACH)
        self.cli.specs.clear()  # this direct probe is a harness check, not a product call


if __name__ == "__main__":
    unittest.main()
