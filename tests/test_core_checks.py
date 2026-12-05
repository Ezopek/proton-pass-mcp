"""B3 and J1 plus the operation-independent parts of the check order (design section 5, 9)."""

import json
import logging
import re
import unittest

from tests.support import (DISABLED, INVALID, OBSERVED_AT, OK, UNKNOWN_OP, HarnessCase, make_config, triple)

LOG_KEYS = {"operation", "vault_keys", "outcome", "code", "timestamp"}
RECEIPT_KEYS = {"schema", "operation", "outcome", "code", "next_action", "observed_at"}
# CHANGED (create): `failed`/`upstream_rejected` and `uncertain_write`/`commit_unknown` are the write outcomes of the design vocabulary
# CHANGED (run_with_secret): `unknown` / `timeout` is a command that was started and not seen to finish, `failed` / `spawn_failed` one that was never started
VOCAB_OUTCOMES = {"ok", "denied", "unavailable", "not_found", "found", "ambiguous", "incomplete", "failed", "uncertain_write", "unknown"}
VOCAB_CODES = {"none", "unknown_operation", "invalid_request", "invalid_reason", "scope_denied",
               "capability_disabled", "permission_denied", "session_unavailable", "upstream_unavailable",
               "schema_mismatch", "field_missing", "resource_limit", "coverage_unknown", "upstream_rejected", "commit_unknown",
               # CHANGED (browser login fill): the fill tool's own refusals
               "browser_required", "no_matching_login", "no_fields", "origin_changed", "snapshot_changed", "otp_expiring",
               # CHANGED (login item title): the title check's refusals
               "title_mismatch", "title_not_unique", "form_not_submittable",
               # CHANGED (create_alias): the chosen mailbox address is part of another mailbox's address
               "mailbox_not_unique",
               # CHANGED (login.totp): the item has no TOTP seed
               "no_totp",
               # CHANGED (run_with_secret): how a command ends
               "spawn_failed", "timeout"}
VOCAB_NEXT = {"none", "correct_request", "contact_operator", "inspect_capability", "narrow_scope"}


class Vocabulary(unittest.TestCase):
    """The fixed vocabulary has one product definition and independent copies here; they must agree."""

    def test_contracts_vocabulary_equals_the_independent_design_sets(self):
        from protonpass_tools import contracts

        self.assertEqual(set(contracts.OUTCOMES), VOCAB_OUTCOMES)
        self.assertEqual(set(contracts.CODES), VOCAB_CODES)
        self.assertEqual(set(contracts.NEXT_ACTIONS), VOCAB_NEXT)

    def test_every_triple_the_core_and_the_harness_can_emit_is_in_the_vocabulary(self):
        import tests.support as support
        from protonpass_tools import core

        not_triples = {"SESSION_TYPES", "SELECTORS", "DISCOVER_MODES", "OPERATIONS"}  # 3-item lists, not receipt triples

        def triples(module):
            return {name: value for name, value in vars(module).items()
                    if name.isupper() and name not in not_triples and isinstance(value, tuple)
                    and len(value) == 3 and all(isinstance(part, str) for part in value)}

        for module in (core, support):
            found = triples(module)
            self.assertGreaterEqual(len(found), 10, module.__name__)
            for name, (outcome, code, next_action) in found.items():
                with self.subTest(module=module.__name__, name=name):
                    self.assertIn(outcome, VOCAB_OUTCOMES)
                    self.assertIn(code, VOCAB_CODES)
                    self.assertIn(next_action, VOCAB_NEXT)


class UnknownOperation(HarnessCase):
    def test_B3_unknown_operations_are_denied_without_dispatch_or_echo(self):
        self.write_config()
        core = self.make_core()
        # Story 2.1 made `read.note` a registry operation (test_note.py); near spellings stay unknown
        names = ["nope", "", "STATUS", "status ", "read_login", "protonpass_status", "exists", "read.notes", "READ.NOTE",
                 "read.note ", "read_note", "protonpass_read_note",
                 # CHANGED (create): create.login and update.login are operations now; their near spellings stay unknown
                 "create.logins", "CREATE.LOGIN", "update.login ", "create.alias", "delete.login", "export", "discover\n", "../etc/passwd", "UNKNOWN-OP-SENTINEL", None, 5, ["status"], b"status"]
        for name in names:
            with self.subTest(name=repr(name)):
                before = len(self.log_dicts())
                receipt = core.call(name, {"vaults": ["work"], "reason": "SENTINEL-REASON"})
                self.assertTriple(receipt, UNKNOWN_OP)
                self.assertReceiptShape(receipt, "unknown")
                self.assertNotIn("SENTINEL", json.dumps(receipt))
                self.assertEqual(len(self.log_dicts()), before + 1)
                record = self.log_dicts()[-1]
                self.assertEqual(record["operation"], "unknown")
                self.assertEqual(record["vault_keys"], [])
                self.assertNotIn("SENTINEL", json.dumps(record))
        self.assertEqual(self.port.calls, [])

    def test_B3_unknown_operation_is_independent_of_configuration_state(self):
        core = self.make_core(config_locator=None, host_identity=None, port=None, contracts=())
        self.assertTriple(core.call("nope", {}), UNKNOWN_OP)  # no snapshot is needed to refuse it


class StatusShape(HarnessCase):
    def test_status_takes_no_arguments_not_even_reason(self):
        self.write_config()
        core = self.make_core()
        self.assertTriple(core.call("status", {}), OK)
        for args in ({"reason": "why"}, {"x": 1}, {"vault": "work"}, None, [], "", 0, False, ("a",), set()):
            with self.subTest(args=repr(args)):
                receipt = core.call("status", args)
                self.assertTriple(receipt, INVALID)
                self.assertNotIn("scope", receipt)
        self.assertEqual(self.port.calls, [])

    def test_shape_failure_precedes_snapshot_so_it_needs_no_valid_config(self):
        core = self.make_core(config_locator=None)
        self.assertTriple(core.call("status", {"x": 1}), INVALID)
        self.assertTriple(core.call("status", {}), DISABLED)

    def test_core_call_never_raises_on_hostile_input(self):
        self.write_config()
        core = self.make_core()
        deep = cur = {}
        for _ in range(5000):
            cur["a"] = {}
            cur = cur["a"]

        class Evil:
            def __repr__(self):
                raise RuntimeError("repr must not be called")

            def __eq__(self, other):
                raise RuntimeError("eq must not be called")

            __hash__ = None

        for op in ("status", "discover", "read.login", "nope"):
            for args in (deep, {"vaults": [Evil()]}, {1: 2}, {"vault": "\ud800"}, {"a": float("nan")}, object(), Evil()):
                with self.subTest(op=op, args=type(args).__name__):
                    receipt = core.call(op, args)
                    self.assertIn(receipt["outcome"], VOCAB_OUTCOMES)

    def test_vocabulary_is_the_closed_fixed_set(self):
        self.write_config()
        core = self.make_core()
        for op, args in (("status", {}), ("status", {"a": 1}), ("nope", {}), ("discover", {}), ("read.login", {})):
            receipt = core.call(op, args)
            self.assertIn(receipt["outcome"], VOCAB_OUTCOMES)
            self.assertIn(receipt["code"], VOCAB_CODES)
            self.assertIn(receipt["next_action"], VOCAB_NEXT)

    def test_receipt_envelope_keys_and_timestamp_format(self):
        self.write_config()
        receipt = self.make_core().call("status", {})
        self.assertEqual(set(receipt), RECEIPT_KEYS | {"scope"})
        self.assertReceiptShape(receipt, "status")
        refusal = self.make_core().call("status", {"x": 1})
        self.assertEqual(set(refusal), RECEIPT_KEYS)


class Logging(HarnessCase):
    """J1: exactly one record per call with exactly the specified fields."""

    def test_J1_one_record_per_call_with_exact_fields(self):
        self.write_config(make_config({
            "work": {"vault_id": "V-1", "share_id": "S-1", "search": True, "titles": False, "read": ["login.password"]},
            "home": {"vault_id": "V-2", "share_id": "S-2"},
        }))
        core = self.make_core()
        calls = [
            ("status", {}), ("status", {"bad": 1}), ("nope", {}),
            ("discover", {"mode": "enumerate", "vaults": ["work", "ghost", "home"], "projection": "id_type", "limit": 5}),
            ("read.login", {"vault": "work", "item_id": "I-1", "field": "login.password"}),
            ("read.login", {"vault": "ghost", "item_id": "I-1", "field": "login.password"}),
            ("discover", {"mode": "enumerate", "vaults": ["work"], "projection": "id_type", "limit": 5, "reason": ""}),
        ]
        for count, (op, args) in enumerate(calls, 1):
            receipt = core.call(op, args)
            records = self.log_dicts()
            self.assertEqual(len(records), count, "exactly one log record per call")
            record = records[-1]
            self.assertEqual(set(record), LOG_KEYS)
            self.assertEqual(record["outcome"], receipt["outcome"])
            self.assertEqual(record["code"], receipt["code"])
            self.assertRegex(record["timestamp"], OBSERVED_AT)
        for raw in self._log_handler.records:
            self.assertEqual(raw.name, "protonpass_tools")
            self.assertEqual(raw.levelno, logging.INFO)

    def test_J1_operation_and_vault_keys_values(self):
        self.write_config(make_config({
            "work": {"vault_id": "V-1", "share_id": "S-1", "search": True, "read": ["login.password"]},
            "home": {"vault_id": "V-2", "share_id": "S-2", "search": True},
        }))
        core = self.make_core()
        core.call("status", {})
        core.call("nope", {})
        core.call("discover", {"mode": "enumerate", "vaults": ["home", "ghost", "work"], "projection": "id_type", "limit": 5})
        core.call("read.login", {"vault": "work", "item_id": "I", "item_title": "T", "field": "login.password"})
        core.call("read.login", {"vault": "ghost", "item_id": "I", "item_title": "T", "field": "login.password"})
        core.call("discover", {"mode": "bogus", "vaults": ["work"], "projection": "id_type", "limit": 5})
        got = [(r["operation"], r["vault_keys"]) for r in self.log_dicts()]
        self.assertEqual(got, [
            ("status", []), ("unknown", []),
            ("discover", ["home", "work"]),  # configured keys named by the request, in request order
            ("read.login", ["work"]),
            ("read.login", []),  # unconfigured keys are never logged
            ("discover", []),  # shape failure happens before any snapshot
        ])

    def test_J1_without_a_valid_snapshot_vault_keys_are_empty(self):
        core = self.make_core(config_locator=None)
        core.call("discover", {"mode": "enumerate", "vaults": ["work"], "projection": "id_type", "limit": 1})
        self.write_config(raw=b"{")
        self.make_core().call("status", {})
        for record in self.log_dicts():
            self.assertEqual(record["vault_keys"], [])

    def test_J1_log_never_carries_values_reasons_paths_or_exception_text(self):
        self.write_config()
        core = self.make_core()
        core.call("discover", {"mode": "title_exact", "vaults": ["work"], "projection": "id_type_title",
                               "query": "TITLE-SENTINEL", "limit": 1, "reason": "REASON-SENTINEL"})
        core.call("read.login", {"vault": "work", "item_id": "ITEM-SENTINEL", "field": "login.password", "reason": "REASON-SENTINEL"})
        core.call("read.login", {"vault": "work", "item_id": "ITEM-SENTINEL", "field": "login.password", "reason": "\x00REASON-SENTINEL"})
        text = " ".join(r.getMessage() for r in self._log_handler.records)
        for needle in ("SENTINEL", self.config_path, "/syn/", "V-1", "S-1", "Traceback"):
            self.assertNotIn(needle, text)
        self.assertEqual(len(self.log_dicts()), 3)

    def test_J1_message_is_json_with_no_extra_formatting(self):
        self.write_config()
        self.make_core().call("status", {})
        message = self._log_handler.records[0].getMessage()
        self.assertEqual(message, json.dumps(json.loads(message), sort_keys=True))
        self.assertFalse(re.search(r"[\r\n]", message))

    def test_J1_internal_failure_still_emits_exactly_one_record_and_no_exception_text(self):
        class Boom:
            def __getattr__(self, name):
                raise RuntimeError("EXC-SENTINEL")

        core = self.make_core(contracts=(Boom(),))
        self.write_config()
        receipt = core.call("status", {})
        self.assertTriple(receipt, DISABLED)
        self.assertEqual(len(self.log_dicts()), 1)
        self.assertNotIn("EXC-SENTINEL", json.dumps(receipt) + self._log_handler.records[0].getMessage())


if __name__ == "__main__":
    unittest.main()
