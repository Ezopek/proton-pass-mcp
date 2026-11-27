"""The management tools at process level: the real server, core and adapter, and the real process runner, over the synthetic community
stand-in executable (process_tests/fixtures/community_stub.py). It is not the community CLI.

Synthetic data only; no account, no network, no session. What is shown here is what the offline suite cannot show: that the values of a
create and an update reach a real child process only as stdin frames (no argv, no environment of the child carries them), that they appear
in no tool result and no audit line, and that trash and restore start the child with exactly one SHARE/ITEM reference.

Nothing here imports ``tests.*`` (that package installs a process guard).
"""

import json
import os
import unittest

import server
from process_tests.test_community import VAULTS, CommunityProcessCase, item, scripted
from protonpass_tools import community_cli as cc

PASSWORD = "  new\x00pass\tword\n-SYNTHETIC-c41d"
USERNAME = "SYNTHETIC-user-3a9e"
BODY = "\n  body of a note\r\nżółć \U0001F510\n-SYNTHETIC-77b0"
TITLE = "Synthetic title 12ab"
DONE = {"count": 1, "dry_run": False, "kind": "item"}


class ManagementProcessCase(CommunityProcessCase):
    def setUp(self):
        super().setUp()
        self.audit_path = os.path.join(self.base, "state", "audit.jsonl")
        self.server = server.Server(self.core(), self.audit_path, open_page=lambda origin: None)
        self.replies = []

    def tool(self, name, arguments):
        line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}).encode()
        reply = self.server.handle(line)
        self.replies.append(reply)
        return json.loads(reply["result"]["content"][0]["text"]), reply["result"]["isError"]

    def tearDown(self):
        try:  # no value is in a result, an audit line, an argv or an environment name of any child that was started
            texts = [json.dumps(json.loads(reply["result"]["content"][0]["text"])) for reply in self.replies]
            if os.path.exists(self.audit_path):
                with open(self.audit_path, encoding="utf-8") as handle:
                    texts.append(handle.read())
            audit = texts[-1] if os.path.exists(self.audit_path) else ""
            texts += [" ".join(record["argv"]) + " " + " ".join(record["env_names"]) for record in self.records()]
            for text in texts:
                for secret in (PASSWORD, USERNAME, BODY):
                    self.assertNotIn(secret.strip(), text)
                    self.assertNotIn(json.dumps(secret)[1:-1], text)
            self.assertNotIn(TITLE, audit)
            self.assertNotIn(TITLE, " ".join(texts[:len(self.replies)]))
        finally:
            super().tearDown()


class Values(ManagementProcessCase):
    def test_the_values_of_a_login_create_reach_the_child_only_as_stdin_frames(self):
        self.state({"vaults": scripted(VAULTS),
                    "create": scripted(dict(DONE, action="created", ids=["S-1/N-9"], type="login", name=TITLE))})
        receipt, error = self.tool("create_login", {"vault": "work", "title": TITLE,
                                                    "fields": {"login.password": PASSWORD, "login.username": USERNAME}})
        self.assertEqual((receipt["outcome"], receipt["change"], receipt["item_id"], error), ("ok", "made", "N-9", False))
        create = self.records()[-1]
        self.assertEqual(create["verb"], "create")
        self.assertEqual(bytes.fromhex(create["stdin_hex"]), cc.encode_frames({"password": PASSWORD, "username": USERNAME}))
        self.assertIn("--secret-frames=-", create["argv"])
        self.assertIn("--name=%s" % TITLE, create["argv"])  # the title is the entry's name and, with this backend, an argument
        self.assertEqual([a for a in create["argv"] if a.startswith(("--username", "--email", "--password", "--note"))], [])
        with open(self.audit_path, encoding="utf-8") as handle:
            (line,) = [json.loads(text) for text in handle]
        self.assertEqual((line["tool"], line["vault"], line["item_id"], line["outcome"]), ("create_login", "work", "N-9", "ok"))

    def test_the_body_of_a_note_create_and_of_a_note_update_reach_the_child_only_as_stdin_frames(self):
        self.state({"vaults": scripted(VAULTS),
                    "create": scripted(dict(DONE, action="created", ids=["S-1/N-9"], type="note", name=TITLE)),
                    "get": scripted(item("note", "N-9", note="old")),
                    "update": scripted(dict(DONE, action="updated", ids=["S-1/N-9"], name=""))})
        self.assertEqual(self.tool("create_note", {"vault": "work", "title": TITLE, "fields": {"note.body": BODY}})[0]["change"], "made")
        self.assertEqual(self.tool("update_note", {"vault": "work", "item_id": "N-9", "fields": {"note.body": BODY}})[0]["change"], "made")
        writes = [r for r in self.records() if r["verb"] in ("create", "update")]
        self.assertEqual([r["verb"] for r in writes], ["create", "update"])
        for record in writes:
            self.assertEqual(bytes.fromhex(record["stdin_hex"]), cc.encode_frames({"note": BODY}))
        self.assertEqual(writes[1]["argv"][-3:], ["--output=json", "--", "S-1/N-9"])

    def test_an_update_asks_the_child_for_the_named_field_and_no_other(self):
        self.state({"vaults": scripted(VAULTS),
                    "get": scripted(item(password="old", username="keep-me")),
                    "update": scripted(dict(DONE, action="updated", ids=["S-1/L-1"], name=""))})
        receipt, _ = self.tool("update_login", {"vault": "work", "item_id": "L-1", "fields": {"login.password": PASSWORD}})
        self.assertEqual((receipt["outcome"], receipt["change"]), ("ok", "made"))
        update = [r for r in self.records() if r["verb"] == "update"][0]
        self.assertEqual(bytes.fromhex(update["stdin_hex"]), cc.encode_frames({"password": PASSWORD}))
        self.assertEqual(update["argv"], ["pass", "items", "update", "--secret-frames=-", "--output=json", "--", "S-1/L-1"])

    def test_a_child_that_fails_and_prints_the_value_does_not_put_it_in_the_result(self):
        self.state({"vaults": scripted(VAULTS),
                    "get": scripted(item(password="old")), "update": scripted(None, 1)})
        receipt, error = self.tool("update_login", {"vault": "work", "item_id": "L-1", "fields": {"login.password": PASSWORD}})
        self.assertEqual((receipt["outcome"], error), ("uncertain_write", True))


class Trash(ManagementProcessCase):
    def test_trash_listing_and_restore_start_the_child_with_exactly_one_reference_and_no_stdin(self):
        trashed = [{"share_id": "S-1", "item_id": "T-1", "revision": 2, "state": 2, "type": "login", "name": "Gone"}]
        self.state({"vaults": scripted(VAULTS), "get": scripted(item("login", "T-1")),
                    "trash": scripted(dict(DONE, action="trashed", ids=["S-1/T-1"]))})
        self.assertEqual(self.tool("trash_item", {"vault": "work", "item_id": "T-1"})[0]["change"], "made")
        self.state({"vaults": scripted(VAULTS), "get": scripted(item("login", "T-1", state=2)),  # now it is in the trash
                    "trash-list": scripted({"items": trashed, "count": 1, "total": 1}),
                    "trash-restore": scripted(dict(DONE, action="restored", ids=["S-1/T-1"]))})
        listing, _ = self.tool("trash_list", {"vault": "work"})
        self.assertEqual(listing["items"], [{"id": "T-1", "type": "login", "title": "Gone"}])
        self.assertEqual(self.tool("trash_restore", {"vault": "work", "item_id": "T-1"})[0]["change"], "made")
        records = {r["verb"]: r for r in self.records() if r["verb"] != "vaults" and r["verb"] != "get"}
        self.assertEqual(records["trash"]["argv"], ["pass", "items", "trash", "--output=json", "--", "S-1/T-1"])
        self.assertEqual(records["trash-restore"]["argv"], ["pass", "trash", "restore", "--output=json", "--", "S-1/T-1"])
        self.assertEqual(records["trash-list"]["argv"], ["pass", "trash", "list", "--vault=S-1", "--output=json"])
        for record in records.values():
            self.assertEqual(record["stdin_hex"], "")
            self.assertFalse([a for a in record["argv"] if a in ("delete", "empty", "--all", "--yes") or a.startswith("--limit")])

    def test_a_vault_without_the_permission_never_starts_the_child(self):
        with open(self.config, encoding="utf-8") as handle:
            config = json.load(handle)
        config["vaults"]["work"].update(create=False, update=False, trash=False)
        with open(self.config, "w", encoding="utf-8") as handle:
            json.dump(config, handle)
        for name, arguments in (("create_note", {"vault": "work", "title": TITLE, "fields": {"note.body": BODY}}),
                                ("update_login", {"vault": "work", "item_id": "L-1", "fields": {"login.password": PASSWORD}}),
                                ("trash_item", {"vault": "work", "item_id": "L-1"}), ("trash_list", {"vault": "work"}),
                                ("trash_restore", {"vault": "work", "item_id": "L-1"})):
            with self.subTest(tool=name):
                receipt, error = self.tool(name, arguments)
                self.assertEqual((receipt["code"], error), ("scope_denied", True))
        self.assertEqual(self.records(), [])


if __name__ == "__main__":
    unittest.main()
