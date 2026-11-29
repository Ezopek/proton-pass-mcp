"""G1: the default ``build_core`` (no ``live_backend``) is fail closed: status answers, every spawning operation is disabled (offline)."""

import json
import unittest

import protonpass_tools
from tests.support import DISABLED, OK, HarnessCase, make_config, triple
from tests.support.tool_table import RegisteredTools


class DefaultCore(HarnessCase):
    def tools(self, locator):
        return RegisteredTools(protonpass_tools.build_core(locator, None))

    def test_G1_status_ok_with_everything_disabled_and_discover_read_fail_closed(self):
        self.write_config(make_config({
            "work": {"vault_id": "V-1", "share_id": "S-1", "search": True, "titles": True,
                     "read": ["login.password", "login.email", "note.body"]},
        }))
        ctx = self.tools(self.config_path)
        receipt = json.loads(ctx.tools["protonpass_status"]["handler"]({}))
        self.assertEqual(triple(receipt), OK)
        self.assertEqual(receipt["operation"], "status")
        self.assertEqual(receipt["scope"], {
            "work": {
                "titles": True,
                "operations": {
                    "alias.list": {"enabled": False, "reason_required": False},  # the alias listings need `titles` only
                    "alias.contact_list": {"enabled": False, "reason_required": False},
                    "alias.mailboxes": {"enabled": False, "reason_required": False},
                    "discover": {"enabled": False, "reason_required": False},
                    "read.login": {"enabled": False, "reason_required": False},
                    "read.note": {"enabled": False, "reason_required": False},
                },
                "read": {"login.email": {"enabled": False}, "login.password": {"enabled": False},
                         "note.body": {"enabled": False}},
            },
        })
        calls = (
            ("protonpass_discover", {"mode": "enumerate", "vaults": ["work"], "projection": "id_type", "limit": 5}),
            ("protonpass_read_login", {"vault": "work", "item_id": "I-1", "field": "login.password"}),
            ("protonpass_read_note", {"vault": "work", "item_id": "I-2"}),
        )
        for name, args in calls:
            with self.subTest(tool=name):
                refused = json.loads(ctx.tools[name]["handler"](args))
                self.assertEqual(triple(refused), DISABLED)
                self.assertNotIn("value", refused)

    def test_G1_unusable_locators_fail_closed_even_for_status(self):
        self.write_config()
        for name, locator in (("missing", None), ("non-string", 7), ("empty", ""), ("relative", "relative/config.json"),
                              ("unnormalized", self.config_path + "/../config.json")):
            with self.subTest(case=name):
                receipt = json.loads(self.tools(locator).tools["protonpass_status"]["handler"]({}))
                self.assertEqual(triple(receipt), DISABLED)
                self.assertNotIn("scope", receipt)


if __name__ == "__main__":
    unittest.main()
