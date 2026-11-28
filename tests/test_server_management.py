"""The management tools `create_login`, `create_note`, `update_login`, `update_note`, `trash_item`, `trash_list` and `trash_restore`:
the real server, the real core and the real adapter over the fake community CLI.

Synthetic data only; HARNESS: no account, no network, no process. The core's write rules are tested in test_write, test_community and
test_trash_list_restore; this file shows what the server passes on, what it refuses before the backend is asked, what reaches the backend
and where, and what the receipt and the audit line hold.
"""

import json
import os
import unittest

from protonpass_tools import community_cli as cc
from tests.support import EXE
from tests.support.fake_community_cli import read_frames
from tests.test_server_tools import SESSION, ToolsCase, vault

NEW_PASSWORD = "SYNTHETIC-NEW-PASSWORD-61c2"
NEW_NOTE = "SYNTHETIC-NEW-NOTE-27ae\n  with a second line"
NEW_USER = "SYNTHETIC-NEW-USER-90bd"
TITLE = "Synthetic title 5e8f"
ALL = {"create": True, "update": True, "trash": True, "titles": True}
VALUES = (NEW_PASSWORD, NEW_NOTE, NEW_USER)


class ManagementCase(ToolsCase):
    """`work` may create, update, trash and list its trash. `home` has none of the four."""

    def setUp(self):
        super().setUp()
        self.configure(work=dict(ALL, read=[]))

    def configure(self, work=None, home=None):
        self.write_config({"schema": "protonpass-tools.config/v1", "session": SESSION,
                           "vaults": {"work": vault("V-1", "S-1", **(work or {"read": []})),
                                      "home": vault("V-2", "S-2", **(home or {"titles": True}))}})

    def verbs_called(self):
        return [self.cli.verb(argv) for argv, _ in self.cli.calls if self.cli.verb(argv) != "vaults"]

    def call_of(self, verb):
        return next(call for call in self.cli.calls if self.cli.verb(call[0]) == verb)

    def tearDown(self):
        try:  # no value of a create or an update is in a result, an audit line or an argv; the title is in no result or audit line
            texts = [json.dumps(json.loads(reply["result"]["content"][0]["text"])) for reply in self.replies]
            if os.path.exists(self.audit_path):
                with open(self.audit_path, encoding="utf-8") as handle:
                    texts.append(handle.read())
            for value in VALUES:
                for text in texts + [" ".join(argv) for argv, _ in self.cli.calls]:
                    self.assertNotIn(value, text)
            audit = "\n".join(texts[len(self.replies):])
            self.assertNotIn(TITLE, audit)
            self.assertNotIn(TITLE, "\n".join(texts[:len(self.replies)]))
        finally:
            super().tearDown()


class Listing(ManagementCase):
    def test_each_tool_has_the_schema_of_its_core_parser(self):
        tools = {t["name"]: t for t in self.server._tools_list()["tools"]}
        expected = {"create_login": ({"vault", "title", "fields", "reason"}, ["vault", "title", "fields"]),
                    "create_note": ({"vault", "title", "fields", "reason"}, ["vault", "title", "fields"]),
                    "update_login": ({"vault", "item_id", "fields", "reason"}, ["vault", "item_id", "fields"]),
                    "update_note": ({"vault", "item_id", "fields", "reason"}, ["vault", "item_id", "fields"]),
                    "trash_item": ({"vault", "item_id", "reason"}, ["vault", "item_id"]),
                    "trash_restore": ({"vault", "item_id", "reason"}, ["vault", "item_id"]),
                    "trash_list": ({"vault", "reason"}, ["vault"])}
        for name, (properties, required) in expected.items():
            with self.subTest(tool=name):
                schema = tools[name]["inputSchema"]
                self.assertEqual((set(schema["properties"]), schema["required"], schema["additionalProperties"]),
                                 (properties, required, False))
                self.assertFalse(tools[name]["annotations"].get("readOnlyHint", False) and name != "trash_list")
        login = ["login.email", "login.password", "login.username"]
        self.assertEqual(sorted(tools["create_login"]["inputSchema"]["properties"]["fields"]["properties"]), login)
        self.assertEqual(sorted(tools["update_login"]["inputSchema"]["properties"]["fields"]["properties"]), login)
        self.assertEqual(list(tools["create_note"]["inputSchema"]["properties"]["fields"]["properties"]), ["note.body"])
        self.assertEqual(tools["update_login"]["inputSchema"]["properties"]["fields"]["minProperties"], 1)
        self.assertEqual(tools["update_note"]["inputSchema"]["properties"]["fields"]["minProperties"], 1)
        self.assertEqual(tools["create_login"]["inputSchema"]["properties"]["fields"]["minProperties"], 0)

    def test_the_descriptions_say_what_the_tool_does_what_the_title_is_and_that_the_trash_is_recoverable(self):
        tools = {t["name"]: t["description"] for t in self.server._tools_list()["tools"]}
        for name in ("create_login", "create_note"):
            self.assertIn("not a secret", tools[name])
            self.assertIn("command-line argument", tools[name])
            self.assertIn("never repeated in the result", tools[name])
        for name in ("update_login", "update_note"):
            self.assertIn("never repeated in the result", tools[name])
            self.assertIn("must not be empty" if name == "update_login" else "replaces the old one", tools[name])
        for name in ("trash_item", "trash_list", "trash_restore"):
            self.assertIn("trash", tools[name])
        self.assertIn("recoverable", tools["trash_item"])
        self.assertIn("trash_restore", tools["trash_item"])
        self.assertIn("exactly the one item", tools["trash_item"])

    def test_the_trash_listing_is_read_only_and_nothing_else_here_is(self):
        tools = {t["name"]: t["annotations"] for t in self.server._tools_list()["tools"]}
        self.assertTrue(tools["trash_list"]["readOnlyHint"])
        for name in ("create_login", "create_note", "update_login", "update_note", "trash_item", "trash_restore"):
            self.assertFalse(tools[name]["readOnlyHint"], name)


class Create(ManagementCase):
    def test_a_login_create_is_a_receipt_with_the_new_id_and_the_values_only_on_stdin(self):
        receipt, error = self.tool("create_login", {"vault": "work", "title": TITLE, "fields": {
            "login.password": NEW_PASSWORD, "login.username": NEW_USER}, "reason": "the user asked"})
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], receipt["item_id"], error), ("ok", "none", "made", "C-1", False))
        self.assertNotIn("value", receipt)
        argv, stdin = self.call_of("create")
        self.assertIn("--secret-frames=-", argv)
        self.assertIn("--name=%s" % TITLE, argv)  # the title is the entry's name: with this backend it is an argument
        self.assertEqual(read_frames(stdin), {"password": NEW_PASSWORD, "username": NEW_USER})
        self.assertEqual(self.cli.items[("S-1", "C-1")]["password"], NEW_PASSWORD)
        self.assertEqual(self.verbs_called(), ["create"])

    def test_a_note_create_sends_the_body_as_one_frame(self):
        receipt, error = self.tool("create_note", {"vault": "work", "title": TITLE, "fields": {"note.body": NEW_NOTE}})
        self.assertEqual((receipt["outcome"], receipt["change"], receipt["item_id"], error), ("ok", "made", "C-1", False))
        argv, stdin = self.call_of("create")
        self.assertEqual(read_frames(stdin), {"note": NEW_NOTE})
        self.assertEqual(argv[4], "--type=note")

    def test_a_title_alone_is_a_create(self):
        receipt, error = self.tool("create_note", {"vault": "work", "title": TITLE, "fields": {}})
        self.assertEqual((receipt["outcome"], receipt["change"], error), ("ok", "made", False))

    def test_the_audit_line_names_the_new_id_and_neither_a_title_nor_a_value(self):
        self.tool("create_login", {"vault": "work", "title": TITLE, "fields": {"login.password": NEW_PASSWORD}})
        (line,) = self.audit()
        self.assertEqual({k: line[k] for k in ("tool", "vault", "item_id", "outcome", "code")},
                         {"tool": "create_login", "vault": "work", "item_id": "C-1", "outcome": "ok", "code": "none"})
        self.assertEqual(set(line), {"tool", "vault", "item_id", "outcome", "code", "time"})

    def test_a_create_the_backend_refused_carries_no_value_and_no_item_id(self):
        self.cli.faults["create"] = self.cli._fail(1, b"refused: " + NEW_PASSWORD.encode())
        receipt, error = self.tool("create_login", {"vault": "work", "title": TITLE, "fields": {"login.password": NEW_PASSWORD}})
        self.assertTrue(error)
        self.assertNotIn("item_id", receipt)
        self.assertEqual(self.audit()[0]["item_id"], None)

    def test_the_wrong_fields_and_the_wrong_shape_are_refused_before_the_backend(self):
        for name, arguments in (("create_login", {"vault": "work", "title": TITLE, "fields": {"note.body": NEW_NOTE}}),
                                ("create_note", {"vault": "work", "title": TITLE, "fields": {"login.password": NEW_PASSWORD}}),
                                ("create_login", {"vault": "work", "fields": {}}),
                                ("create_login", {"vault": "work", "title": "", "fields": {}}),
                                ("create_login", {"vault": "work", "title": TITLE}),
                                ("create_login", {"vault": "work", "title": TITLE, "fields": {"login.password": 5}}),
                                ("create_login", {"vault": "work", "title": TITLE, "fields": {}, "item_id": "L-1"}),
                                ("create_note", {"vault": "work", "title": TITLE, "fields": {"note.body": NEW_NOTE}, "extra": 1})):
            with self.subTest(tool=name, arguments=sorted(arguments)):
                receipt, error = self.tool(name, arguments)
                self.assertEqual((receipt["code"], error), ("invalid_request", True))
        self.assertEqual(self.cli.calls, [])


class AuditFailure(ManagementCase):
    def break_the_audit_log(self):
        blocker = os.path.join(self.tmp, "blocker")
        with open(blocker, "w"):
            pass
        self.server._audit_path = os.path.join(blocker, "audit.jsonl")

    def test_a_write_whose_audit_line_cannot_be_written_still_says_that_it_happened(self):
        self.break_the_audit_log()
        receipt, error = self.tool("create_login", {"vault": "work", "title": TITLE, "fields": {"login.password": NEW_PASSWORD}})
        self.assertEqual((receipt["code"], receipt["change"], receipt["item_id"], receipt["vault"], error), ("audit_unavailable", "made", "C-1", "work", True))
        receipt, _ = self.tool("update_login", {"vault": "work", "item_id": "L-1", "fields": {"login.password": NEW_PASSWORD}})
        self.assertEqual((receipt["code"], receipt["change"]), ("audit_unavailable", "made"))
        receipt, _ = self.tool("trash_item", {"vault": "work", "item_id": "L-1"})
        self.assertEqual((receipt["code"], receipt["change"]), ("audit_unavailable", "made"))
        self.assertEqual(self.cli.items[("S-1", "L-1")]["state"], 2)  # it did happen

    def test_a_listing_or_a_refusal_with_no_audit_line_carries_nothing(self):
        self.break_the_audit_log()
        receipt, _ = self.tool("trash_list", {"vault": "work"})
        self.assertNotIn("items", receipt)
        receipt, _ = self.tool("trash_item", {"vault": "home", "item_id": "X-1"})
        self.assertEqual((receipt["code"], receipt.get("change", "none")), ("audit_unavailable", "none"))  # nothing changed, and it says so


class Update(ManagementCase):
    def test_an_empty_value_cannot_be_written_and_changes_nothing(self):
        before = self.cli.items[("S-1", "L-1")]["password"]
        receipt, error = self.tool("update_login", {"vault": "work", "item_id": "L-1", "fields": {"login.password": ""}})
        self.assertTrue(error)
        self.assertNotEqual(receipt.get("change"), "made")
        self.assertEqual(self.cli.items[("S-1", "L-1")]["password"], before)

    def test_only_the_named_field_is_sent_and_every_other_field_keeps_its_value(self):
        before = json.loads(json.dumps(self.cli.items[("S-1", "L-1")]))
        receipt, error = self.tool("update_login", {"vault": "work", "item_id": "L-1", "fields": {"login.password": NEW_PASSWORD}})
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["change"], error), ("ok", "none", "made", False))
        argv, stdin = self.call_of("update")
        self.assertEqual(read_frames(stdin), {"password": NEW_PASSWORD})  # no frame for the username, the email or the note
        self.assertEqual(argv, cc.build_update_argv(EXE, "S-1", "L-1"))  # and no option either
        after = self.cli.items[("S-1", "L-1")]
        for key in before:
            if key not in ("password", "revision"):
                self.assertEqual(after[key], before[key], key)
        self.assertEqual(after["password"], NEW_PASSWORD)

    def test_two_named_fields_are_two_frames_and_nothing_more(self):
        self.tool("update_login", {"vault": "work", "item_id": "L-1", "fields": {"login.email": NEW_USER, "login.password": NEW_PASSWORD}})
        self.assertEqual(read_frames(self.call_of("update")[1]), {"email": NEW_USER, "password": NEW_PASSWORD})

    def test_a_note_update_names_only_the_body(self):
        receipt, _ = self.tool("update_note", {"vault": "work", "item_id": "N-1", "fields": {"note.body": NEW_NOTE}})
        self.assertEqual((receipt["outcome"], receipt["change"]), ("ok", "made"))
        argv, stdin = self.call_of("update")
        self.assertEqual((read_frames(stdin), argv), ({"note": NEW_NOTE}, cc.build_update_argv(EXE, "S-1", "N-1")))

    def test_an_update_audit_line_names_the_item_and_no_value(self):
        self.tool("update_note", {"vault": "work", "item_id": "N-1", "fields": {"note.body": NEW_NOTE}})
        (line,) = self.audit()
        self.assertEqual((line["tool"], line["vault"], line["item_id"], line["outcome"], line["code"]),
                         ("update_note", "work", "N-1", "ok", "none"))

    def test_no_fields_and_the_wrong_fields_are_refused_before_the_backend(self):
        for name, arguments in (("update_login", {"vault": "work", "item_id": "L-1", "fields": {}}),
                                ("update_note", {"vault": "work", "item_id": "N-1", "fields": {}}),
                                ("update_login", {"vault": "work", "item_id": "L-1", "fields": {"note.body": NEW_NOTE}}),
                                ("update_note", {"vault": "work", "item_id": "N-1", "fields": {"login.password": NEW_PASSWORD}}),
                                ("update_login", {"vault": "work", "item_id": "L-1", "fields": {"login.totp": "x"}}),
                                ("update_login", {"vault": "work", "item_id": "L-1"}),
                                ("update_login", {"vault": "work", "fields": {"login.password": NEW_PASSWORD}}),
                                ("update_login", {"vault": "work", "item_id": "L-1", "title": "x", "fields": {"login.password": NEW_PASSWORD}})):
            with self.subTest(tool=name, arguments=sorted(arguments)):
                receipt, error = self.tool(name, arguments)
                self.assertEqual((receipt["code"], error), ("invalid_request", True))
        self.assertEqual(self.cli.calls, [])

    def test_a_failed_update_does_not_echo_the_value_the_backend_printed(self):
        self.cli.faults["update"] = self.cli._fail(1, b"cannot set " + NEW_PASSWORD.encode())
        receipt, error = self.tool("update_login", {"vault": "work", "item_id": "L-1", "fields": {"login.password": NEW_PASSWORD}})
        self.assertEqual((receipt["outcome"], receipt["change"], error), ("uncertain_write", "unknown", True))


class Trash(ManagementCase):
    def test_trash_and_restore_act_on_one_share_item_reference_and_nothing_else(self):
        receipt, error = self.tool("trash_item", {"vault": "work", "item_id": "L-1"})
        self.assertEqual((receipt["outcome"], receipt["change"], error), ("ok", "made", False))
        self.assertEqual(self.cli.items[("S-1", "L-1")]["state"], 2)
        self.assertEqual(self.cli.items[("S-1", "N-1")]["state"], 1)  # the vault's other items stay where they are
        receipt, error = self.tool("trash_restore", {"vault": "work", "item_id": "L-1"})
        self.assertEqual((receipt["outcome"], receipt["change"], error), ("ok", "made", False))
        self.assertEqual(self.cli.items[("S-1", "L-1")]["state"], 1)
        argv_trash, stdin_trash = self.call_of("trash")
        argv_restore, stdin_restore = self.call_of("trash-restore")
        self.assertEqual(argv_trash, cc.build_trash_argv(EXE, "S-1", "L-1"))
        self.assertEqual(argv_restore, cc.build_restore_argv(EXE, "S-1", "L-1"))
        self.assertEqual((stdin_trash, stdin_restore), (b"", b""))
        self.assertEqual(self.cli.permanent_deletes, [])

    def test_every_trash_argv_has_exactly_one_reference_and_never_a_filter_or_a_bulk_option(self):
        awkward = ["L-1", "N-1", "--all", "-", "S-2/X-1", "L-1/../N-1", "L-1 N-1", "L-1\n", "*", "S1", "", "--vault=S1", "L-1,N-1"]
        for tool in ("trash_item", "trash_restore"):
            for item_id in awkward:
                with self.subTest(tool=tool, item_id=item_id):
                    self.tool(tool, {"vault": "work", "item_id": item_id})
        calls = [argv for argv, _ in self.cli.calls if self.cli.verb(argv) in ("trash", "trash-restore")]
        self.assertTrue(calls)
        for argv in calls:
            self.assertEqual(len(argv), 7, argv)
            self.assertEqual(argv[1:4], ("pass", "items", "trash") if argv[2] == "items" else ("pass", "trash", "restore"))
            self.assertEqual(argv[4:6], ("--output=json", "--"))
            share, slash, item = argv[6].partition("/")
            self.assertEqual((share, slash), ("S-1", "/"))
            self.assertRegex(item, r"^[A-Za-z0-9_=-]{1,128}$")
            self.assertFalse([a for a in argv if a.startswith(("--vault", "--all", "--limit", "--yes"))], argv)
            self.assertNotIn("delete", argv)
            self.assertNotIn("empty", argv)
        self.assertEqual(self.cli.permanent_deletes, [])
        self.assertEqual([doc["state"] for key, doc in sorted(self.cli.items.items()) if key[0] == "S-2"], [1])  # the other vault is untouched

    def test_the_trash_listing_returns_id_type_and_title_only(self):
        self.tool("trash_item", {"vault": "work", "item_id": "N-1"})
        self.cli.calls.clear()
        receipt, error = self.tool("trash_list", {"vault": "work"})
        self.assertEqual((receipt["outcome"], receipt["code"], error, receipt["complete"]), ("ok", "none", False, True))
        self.assertEqual(receipt["items"], [{"id": "N-1", "type": "note", "title": self.cli.items[("S-1", "N-1")]["name"]}])
        self.assertNotIn("change", receipt)
        self.assertEqual(self.cli.verbs, ["vaults", "trash-list"])
        argv, stdin = self.call_of("trash-list")
        self.assertEqual((argv, stdin), (cc.build_trash_list_argv(EXE, "S-1"), b""))

    def test_the_audit_line_of_a_trash_call_names_the_item_and_no_title(self):
        self.tool("trash_item", {"vault": "work", "item_id": "N-1"})
        self.tool("trash_list", {"vault": "work"})
        self.tool("trash_restore", {"vault": "work", "item_id": "N-1"})
        lines = self.audit()
        self.assertEqual([(l["tool"], l["vault"], l["item_id"], l["outcome"], l["code"]) for l in lines], [
            ("trash_item", "work", "N-1", "ok", "none"), ("trash_list", "work", None, "ok", "none"),
            ("trash_restore", "work", "N-1", "ok", "none")])
        with open(self.audit_path, encoding="utf-8") as handle:
            self.assertNotIn(self.cli.items[("S-1", "N-1")]["name"], handle.read())

    def test_there_is_no_tool_to_delete_for_good_or_to_empty_the_trash(self):
        names = [t["name"] for t in self.server._tools_list()["tools"]]
        self.assertEqual([n for n in names if "delete" in n or "empty" in n or "purge" in n], [])
        reply = self.server.handle(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                               "params": {"name": "trash_empty", "arguments": {"vault": "work"}}}).encode())
        self.assertEqual(reply["error"]["message"], "unknown tool")

    def test_bad_arguments_are_refused_before_the_backend(self):
        for name, arguments in (("trash_item", {"vault": "work"}), ("trash_item", {"item_id": "L-1"}),
                                ("trash_item", {"vault": "work", "item_id": "L-1", "all": True}),
                                ("trash_item", {"vault": "work", "item_id": ["L-1"]}),
                                ("trash_restore", {"vault": "work", "item_id": "L-1", "fields": {}}),
                                ("trash_list", {}), ("trash_list", {"vault": "work", "item_id": "L-1"}),
                                ("trash_list", {"vault": "work", "limit": 5})):
            with self.subTest(tool=name, arguments=arguments):
                receipt, error = self.tool(name, arguments)
                self.assertEqual((receipt["code"], error), ("invalid_request", True))
        self.assertEqual(self.cli.calls, [])


class Permissions(ManagementCase):
    CALLS = (("create_login", {"vault": "home", "title": TITLE, "fields": {"login.password": NEW_PASSWORD}}),
             ("create_note", {"vault": "home", "title": TITLE, "fields": {"note.body": NEW_NOTE}}),
             ("update_login", {"vault": "home", "item_id": "X-1", "fields": {"login.password": NEW_PASSWORD}}),
             ("update_note", {"vault": "home", "item_id": "N-1", "fields": {"note.body": NEW_NOTE}}),
             ("trash_item", {"vault": "home", "item_id": "X-1"}), ("trash_list", {"vault": "home"}),
             ("trash_restore", {"vault": "home", "item_id": "X-1"}))

    def test_a_vault_without_the_permission_is_refused_before_the_backend_is_started(self):
        for name, arguments in self.CALLS:  # `home` has titles but none of create, update and trash
            with self.subTest(tool=name):
                receipt, error = self.tool(name, arguments)
                self.assertEqual((receipt["outcome"], receipt["code"], error), ("denied", "scope_denied", True))
        self.assertEqual(self.cli.calls, [])
        self.assertEqual([(l["outcome"], l["code"]) for l in self.audit()], [("denied", "scope_denied")] * len(self.CALLS))

    def test_the_default_is_off_for_every_flag_and_an_unknown_vault_is_refused_too(self):
        self.configure(work={"read": ["login.password"], "titles": True})  # no flag named at all
        for name, arguments in self.CALLS:
            with self.subTest(tool=name):
                self.assertEqual(self.tool(name, dict(arguments, vault="work"))[0]["code"], "scope_denied")
                self.assertEqual(self.tool(name, dict(arguments, vault="nowhere"))[0]["code"], "scope_denied")
        self.assertEqual(self.cli.calls, [])

    def test_each_flag_enables_its_own_tools_and_nothing_else(self):
        cases = {"create": ("create_login", "create_note"), "update": ("update_login", "update_note"),
                 "trash": ("trash_item", "trash_restore", "trash_list")}
        for flag, enabled in cases.items():
            self.configure(work={"read": [], "titles": True, flag: True})
            for name, arguments in self.CALLS:
                with self.subTest(flag=flag, tool=name):
                    self.cli.calls.clear()
                    receipt, _ = self.tool(name, dict(arguments, vault="work", **({"item_id": "L-1"} if "item_id" in arguments else {})))
                    if name in enabled:
                        self.assertNotEqual(receipt["code"], "scope_denied")
                    else:
                        self.assertEqual((receipt["code"], self.cli.calls), ("scope_denied", []))

    def test_the_trash_listing_needs_the_titles_permission_as_well(self):
        self.configure(work={"read": [], "trash": True, "titles": False})
        receipt, error = self.tool("trash_list", {"vault": "work"})
        self.assertEqual((receipt["code"], error, self.cli.calls), ("scope_denied", True, []))
        self.assertNotIn("items", receipt)
        self.assertEqual(self.tool("trash_item", {"vault": "work", "item_id": "L-1"})[0]["outcome"], "ok")  # the trash flag alone trashes

    def test_the_permissions_are_read_from_the_file_on_every_call(self):
        arguments = {"vault": "work", "item_id": "L-1", "fields": {"login.password": NEW_PASSWORD}}
        self.assertEqual(self.tool("update_login", arguments)[0]["outcome"], "ok")
        self.configure(work={"read": [], "update": False})
        self.assertEqual(self.tool("update_login", arguments)[0]["code"], "scope_denied")
        self.configure(work=dict(ALL, read=[]))
        self.assertEqual(self.tool("update_login", arguments)[0]["outcome"], "ok")

    def test_the_other_tools_behave_as_before(self):
        receipt, error = self.tool("status", {})
        self.assertEqual((receipt["outcome"], error), ("ok", False))
        operations = receipt["scope"]["work"]["operations"]
        for name in ("create.login", "create.note", "update.login", "update.note", "trash.item", "trash.restore", "trash.list"):
            self.assertIn(name, operations)
        self.assertEqual(self.search()[0]["outcome"], "found")


if __name__ == "__main__":
    unittest.main()
