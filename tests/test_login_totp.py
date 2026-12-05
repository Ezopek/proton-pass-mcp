"""``login.totp``: the current TOTP code as a readable field of ``read.login`` and ``run_with_secret``, over the fake community CLI.

HARNESS ONLY, synthetic data. What is decided here: the vault's ``read`` list gates the field before the backend is asked, an item that
is no login or has no seed is ``no_totp`` before the code is asked for, the 4 s rule (one wait for the next code) holds, and the seed is
in no result, argv or log record.
"""

import dataclasses
import json
import unittest
from unittest import mock

from protonpass_tools import community_cli as cc
from protonpass_tools import live
from protonpass_tools.contracts import PortRequest
from protonpass_tools.secret_run import run_with_secret
from tests.support import EXE
from tests.test_fill import SEED, SESSION, FakeClock, FillCase, fill_login, vault
from tests.test_run_with_secret import FakeChild

NO_TOTP = ("unavailable", "no_totp", "correct_request")
EXPIRING = ("unavailable", "otp_expiring", "none")
DENIED = ("denied", "scope_denied", "contact_operator")
READ = {"vault": "work", "item_id": "L-1", "field": "login.totp"}


def triple(receipt):
    return receipt["outcome"], receipt["code"], receipt["next_action"]


class TotpFieldCase(FillCase):
    WORK = {"read": ["login.totp"], "titles": True}

    def read(self, title_check=False, **overrides):
        args = dict(READ, **overrides)
        if not title_check:
            return self.core.call("read.login", args, title_check=False)
        return self.core.call("read.login", dict(args, item_id="L-2", item_title="Other"))

    def tearDown(self):
        try:
            logs = " ".join(r.getMessage() for r in self._log_handler.records)
            argv = " ".join(" ".join(call[0]) for call in self.cli.calls)
            self.assertNotIn(SEED, logs + argv)
        finally:
            super().tearDown()


class Read(TotpFieldCase):
    def test_the_code_is_the_value_after_items_get_and_items_totp_and_the_seed_is_not(self):
        receipt = self.read()
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["value"]), ("ok", "none", "246810"))
        self.assertEqual(self.verbs(), ["vaults", "get", "vaults", "totp"])
        self.assertNotIn(SEED, json.dumps(receipt))
        self.assertNotIn("otpauth", json.dumps(receipt))

    def test_read_login_with_the_item_title_returns_the_code_too(self):
        receipt = self.read(title_check=True)
        self.assertEqual((receipt["outcome"], receipt["value"]), ("ok", "246810"))

    def test_a_seed_in_a_totp_custom_field_counts(self):
        self.login.update(totp="", fields=[{"name": "2fa", "value": "otpauth://totp/X?secret=" + SEED, "type": "totp"}])
        self.assertEqual(self.read()["value"], "246810")

    def test_a_login_without_a_seed_is_no_totp_and_the_code_is_never_asked_for(self):
        self.login.update(totp="", fields=[])
        receipt = self.read()
        self.assertEqual(triple(receipt), NO_TOTP)
        self.assertNotIn("value", receipt)
        self.assertNotIn("totp", self.verbs())

    def test_an_item_of_another_type_is_no_totp(self):
        receipt = self.read(item_id="N-1")
        self.assertEqual(triple(receipt), NO_TOTP)
        self.assertNotIn("totp", self.verbs())

    def test_an_item_that_does_not_exist_is_not_no_totp(self):
        receipt = self.read(item_id="MISSING")
        self.assertNotEqual(receipt["code"], "no_totp")
        self.assertEqual(receipt["outcome"], "unavailable")
        self.assertNotIn("totp", self.verbs())

    def test_without_login_totp_on_the_read_list_the_backend_is_not_asked(self):
        self.configure(work={"read": ["login.password"], "titles": True})
        receipt = self.read()
        self.assertEqual(triple(receipt), DENIED)
        self.assertEqual(self.cli.calls, [])

    def test_login_totp_alone_does_not_grant_the_password(self):
        receipt = self.read(field="login.password")
        self.assertEqual(triple(receipt), DENIED)
        self.assertEqual(self.cli.calls, [])

    def test_the_plain_read_role_never_returns_the_seed(self):
        contract = dataclasses.replace(live.COMMUNITY_CONTRACT)
        request = PortRequest(contract, "read", EXE, SESSION["directory"], "S-1", "L-1", "login.totp", 4096, 4096, 5.0, "V-1")
        result = cc.CommunityAdapter(self.cli).execute(request)
        self.assertEqual(result.termination, "spawn_failed")
        self.assertEqual(self.cli.calls, [])

    def test_the_read_list_losing_the_entry_after_the_item_was_read_stops_the_code(self):
        def revoke(verb):
            if verb == "get":
                self.configure(work={"read": ["login.password"], "titles": True})
        self.cli.on_call = revoke
        receipt = self.read()
        self.assertEqual(triple(receipt), DENIED)
        self.assertNotIn("value", receipt)


class Wait(TotpFieldCase):
    def setUp(self):
        super().setUp()
        self.clock = FakeClock()
        patch = mock.patch("protonpass_tools.core.time", self.clock.module())
        patch.start()
        self.addCleanup(patch.stop)
        self.answers = [("111111", 2), ("222222", 25)]
        self.seen = []

        def hook(verb):
            if verb == "totp":
                self.seen.append(verb)
                code, expires = self.answers[min(len(self.seen), len(self.answers)) - 1]
                self.cli.totp_answer = {"code": code, "expires_in_seconds": expires}
        self.cli.on_call = hook

    def test_a_short_code_is_dropped_and_the_next_one_returned_after_one_wait(self):
        receipt = self.read()
        self.assertEqual((receipt["outcome"], receipt["value"]), ("ok", "222222"))
        self.assertEqual(self.clock.sleeps, [2.5])
        self.assertEqual(len(self.seen), 2)
        self.assertNotIn("111111", json.dumps(receipt))

    def test_exactly_the_threshold_is_enough(self):
        self.answers = [("111111", 4)]
        self.assertEqual(self.read()["value"], "111111")
        self.assertEqual(self.clock.sleeps, [])

    def test_a_second_short_code_is_otp_expiring_and_nothing_is_returned(self):
        self.answers = [("111111", 2), ("222222", 3)]
        receipt = self.read()
        self.assertEqual(triple(receipt), EXPIRING)
        self.assertNotIn("value", receipt)
        self.assertEqual(len(self.seen), 2)

    def test_the_setting_moves_the_threshold(self):
        self.core = self.new_core(min_otp_validity_s=10)
        self.answers = [("111111", 9), ("222222", 25)]
        self.assertEqual(self.read()["value"], "222222")
        self.assertEqual(len(self.clock.sleeps), 1)


class RunWithSecret(TotpFieldCase):
    def run_tool(self, child, **overrides):
        args = {"vault": "work", "item_id": "L-1", "field": "login.totp", "command": ["tool"]}
        args.update(overrides)
        return run_with_secret(self.core, args, child)

    def test_the_code_goes_on_stdin_and_is_masked_in_the_output(self):
        child = FakeChild(echo=True)
        receipt = self.run_tool(child)
        self.assertEqual((receipt["outcome"], receipt["code"]), ("ok", "none"))
        self.assertEqual(child.starts[0]["stdin"], b"246810")
        self.assertEqual((receipt["stdout"], receipt["masked_count"]), ("[masked]", 1))
        self.assertNotIn("246810", json.dumps(receipt))
        self.assertNotIn(SEED, json.dumps(receipt))
        self.assertNotIn("246810", json.dumps(child.starts[0]["argv"]))

    def test_the_code_can_be_delivered_in_a_variable(self):
        child = FakeChild()
        self.run_tool(child, env="OTP")
        self.assertEqual(child.starts[0]["env"], {"OTP": "246810"})

    def test_an_item_without_a_seed_is_no_totp_and_no_command_starts(self):
        self.login.update(totp="", fields=[])
        child = FakeChild()
        receipt = self.run_tool(child)
        self.assertEqual(triple(receipt), NO_TOTP)
        self.assertEqual(child.starts, [])

    def test_without_login_totp_on_the_read_list_the_result_is_scope_denied_and_the_backend_is_not_asked(self):
        self.configure(work={"read": ["login.password"]})
        child = FakeChild()
        receipt = self.run_tool(child)
        self.assertEqual(triple(receipt), DENIED)
        self.assertEqual((child.starts, self.cli.calls), ([], []))

    def test_an_expiring_code_waits_once_and_the_command_gets_the_next_one(self):
        clock = FakeClock()
        with mock.patch("protonpass_tools.core.time", clock.module()):
            answers = iter([("111111", 1), ("222222", 25)])

            def hook(verb):
                if verb == "totp":
                    code, expires = next(answers)
                    self.cli.totp_answer = {"code": code, "expires_in_seconds": expires}
            self.cli.on_call = hook
            child = FakeChild()
            receipt = self.run_tool(child)
        self.assertEqual(receipt["code"], "none")
        self.assertEqual(child.starts[0]["stdin"], b"222222")
        self.assertEqual(len(clock.sleeps), 1)

    def test_an_expiring_code_that_cannot_be_replaced_starts_no_command(self):
        clock = FakeClock()
        with mock.patch("protonpass_tools.core.time", clock.module()):
            self.cli.totp_answer = {"code": "111111", "expires_in_seconds": 1}
            child = FakeChild()
            receipt = self.run_tool(child)
        self.assertEqual(triple(receipt), EXPIRING)
        self.assertEqual(child.starts, [])


if __name__ == "__main__":
    unittest.main()
