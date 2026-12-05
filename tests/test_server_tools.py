"""The server tools `search`, `read_login` and `read_note`: the real server, the real core and the real adapter over the fake community CLI.

Synthetic data only; HARNESS: no account, no network, no process. The core's own rules are tested elsewhere (test_community,
test_search_trash); this file shows what the server passes on, what it refuses before the backend is asked, and what its audit line holds.
"""

import itertools
import json
import os
import unittest
from unittest import mock

import server
from tests import test_community as base
from tests.support import EXE, make_config
from tests.support.fake_community_cli import seed_login, seed_note

SESSION = {"directory": "/syn/d1", "type": "user", "executable": EXE}
PW = base.PW
NOTE = base.NOTE
LOGIN_TITLE, NOTE_TITLE = "Synthetic login", "Synthetic note"  # the titles seed_login and seed_note give
TITLED_READS = {"read": ["login.password", "note.body"], "titles": True}  # the reads need the titles permission as well


def read_bytes(path):
    with open(path, "rb") as handle:
        return handle.read()


def vault(vault_id, share_id, **flags):
    return dict({"vault_id": vault_id, "share_id": share_id, "search": True, "titles": False, "read": []}, **flags)


class ToolsCase(base.CommunityCase):
    """`work`: no titles, may read passwords and note bodies. `home`: titles, may be searched, reads nothing."""

    def setUp(self):
        super().setUp()
        self.cli.items[("S-1", "L-1")]["password"] = PW
        self.cli.items[("S-1", "N-1")]["note"] = NOTE
        self.configure()
        self.server = server.Server(self.core, os.path.join(self.tmp, "state", "audit.jsonl"))
        self.audit_path = self.server._audit_path
        self.replies = []

    def configure(self, work=None, home=None):
        self.write_config(make_config({"work": vault("V-1", "S-1", **(work or {"read": ["login.password", "note.body"]})),
                                       "home": vault("V-2", "S-2", **(home or {"titles": True}))}, session=SESSION))

    def tool(self, name, arguments):
        line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}).encode()
        reply = self.server.handle(line)
        self.replies.append(reply)
        result = reply["result"]
        receipt = json.loads(result["content"][0]["text"])
        return receipt, result["isError"]

    def search(self, **overrides):
        arguments = {"vaults": ["work"], "projection": "id_type", "limit": 50}
        arguments.update(overrides)
        return self.tool("search", arguments)

    def audit(self):
        with open(self.audit_path, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle]

    def tearDown(self):
        try:
            for reply in self.replies:  # a value appears only in the one tool that returns it, and only as `value`
                receipt = json.loads(reply["result"]["content"][0]["text"])
                receipt.pop("value", None)
                self.assertNotIn(PW, json.dumps(receipt))
                self.assertNotIn(NOTE, json.dumps(receipt))
            if os.path.exists(self.audit_path):
                with open(self.audit_path, encoding="utf-8") as handle:
                    text = handle.read()
                for secret in (PW, NOTE, "V-1", "S-1"):
                    self.assertNotIn(secret, text, "a value or an id of the configuration is in the audit log")
        finally:
            super().tearDown()


class Listing(ToolsCase):
    def test_the_tools_are_listed_with_their_schemas(self):
        tools = {t["name"]: t for t in self.server._tools_list()["tools"]}
        self.assertEqual(list(tools), [
            "status", "login", "search", "run_with_secret", "read_login", "read_note", "create_login", "create_note",
            "update_login", "update_note", "trash_item", "trash_list", "trash_restore", "create_alias", "list_aliases", "list_mailboxes",
            "disable_alias", "enable_alias", "create_alias_contact", "list_alias_contacts", "set_alias_mailbox"])
        self.assertEqual(set(tools["search"]["inputSchema"]["properties"]),
                         {"vaults", "query", "mode", "type_filter", "states", "projection", "limit"})
        self.assertEqual(tools["search"]["inputSchema"]["required"], ["vaults", "projection", "limit"])
        self.assertEqual(tools["read_login"]["inputSchema"]["properties"]["field"]["enum"],
                         ["login.email", "login.password", "login.totp", "login.username"])
        self.assertEqual(tools["read_login"]["inputSchema"]["required"], ["vault", "item_id", "item_title", "field"])
        self.assertEqual(tools["read_note"]["inputSchema"]["required"], ["vault", "item_id", "item_title"])
        for name in ("search", "read_login", "read_note"):
            self.assertFalse(tools[name]["inputSchema"]["additionalProperties"])

    def test_the_read_tools_name_item_title_as_a_required_property_copied_from_search(self):
        tools = {t["name"]: t for t in self.server._tools_list()["tools"]}
        for name in ("read_login", "read_note"):
            self.assertEqual(tools[name]["inputSchema"]["properties"]["item_title"]["type"], "string")
            self.assertIn("copied exactly from a search result", tools[name]["inputSchema"]["properties"]["item_title"]["description"])
        self.assertNotIn("item_title", tools["run_with_secret"]["inputSchema"]["properties"])

    def test_the_read_tools_say_they_return_the_value_and_name_run_with_secret(self):
        tools = {t["name"]: t["description"] for t in self.server._tools_list()["tools"]}
        for name in ("read_login", "read_note"):
            self.assertIn("returns the secret value to you", tools[name])
            self.assertIn("only when the value itself is needed", tools[name])
            self.assertIn("run_with_secret", tools[name])
            self.assertIn("item_title", tools[name])
            self.assertIn("exact title", tools[name])
            self.assertIn("title_mismatch", tools[name])
            self.assertIn("copied from a search result", tools[name])
        self.assertNotIn("secret value to you", tools["search"])
        self.assertIn("coverage.complete", tools["search"])

    def test_status_and_login_are_the_ones_of_before(self):
        tools = self.server._tools_list()["tools"]
        self.assertEqual([t["name"] for t in tools][:2], ["status", "login"])
        receipt, error = self.tool("status", {})
        self.assertEqual((receipt["outcome"], error), ("ok", False))


class Search(ToolsCase):
    def test_a_search_returns_ids_and_types_and_never_a_value_or_a_title_without_the_permission(self):
        receipt, error = self.search()
        self.assertEqual((receipt["outcome"], receipt["code"], error), ("found", "none", False))
        self.assertEqual(receipt["matches"], [{"vault": "work", "id": "L-1", "type": "login"}, {"vault": "work", "id": "N-1", "type": "note"}])
        self.assertTrue(receipt["coverage"]["complete"])
        self.assertNotIn("value", receipt)
        self.assertNotIn("password", json.dumps(receipt))

    def test_titles_come_only_from_a_vault_with_the_titles_permission(self):
        receipt, _ = self.search(vaults=["home"], projection="id_type_title")
        self.assertEqual(receipt["matches"], [{"vault": "home", "id": "X-1", "type": "login", "title": "Synthetic login"}])
        for arguments in ({"projection": "id_type_title"}, {"query": "login"}, {"mode": "title_exact", "query": "Synthetic login"}):
            with self.subTest(arguments=arguments):
                self.cli.calls.clear()
                receipt, error = self.search(**arguments)  # work has no titles: neither shown nor matched on
                self.assertEqual((receipt["outcome"], receipt["code"], error), ("denied", "scope_denied", True))
                self.assertNotIn("matches", receipt)
                self.assertEqual(self.cli.calls, [])

    def test_without_the_search_permission_nothing_is_listed(self):
        self.configure(work={"search": False, "read": ["login.password"]})
        receipt, error = self.search()
        self.assertEqual((receipt["code"], error, self.cli.calls), ("scope_denied", True, []))

    def test_a_query_without_a_mode_matches_words_in_the_title_and_the_mode_can_be_named(self):
        receipt, _ = self.search(vaults=["home"], projection="id_type_title", query="synthetic LOGIN")
        self.assertEqual([m["id"] for m in receipt["matches"]], ["X-1"])
        receipt, _ = self.search(vaults=["home"], projection="id_type", mode="item_id_exact", query="X-1")
        self.assertEqual((receipt["outcome"], [m["id"] for m in receipt["matches"]]), ("found", ["X-1"]))
        receipt, error = self.search(vaults=["home"], projection="id_type_title", query="nothing like it")
        self.assertEqual((receipt["outcome"], receipt["matches"], receipt["coverage"]["complete"], error), ("not_found", [], True, False))

    def test_an_incomplete_listing_is_reported_as_incomplete_never_as_no_match(self):
        self.cli.items.clear()
        self.cli.list_extra = {"has_more": True}
        receipt, error = self.search()
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["matches"], error), ("incomplete", "coverage_unknown", [], True))
        self.assertIs(receipt["coverage"]["complete"], False)

    def test_more_matches_than_the_limit_is_incomplete_too(self):
        receipt, error = self.search(limit=1)
        self.assertEqual((receipt["outcome"], len(receipt["matches"]), error), ("incomplete", 1, True))
        self.assertEqual((receipt["coverage"]["complete"], receipt["coverage"]["limit_reached"]), (False, True))

    def test_bad_arguments_are_refused_before_the_backend(self):
        for arguments in ({"vaults": "work"}, {"projection": "everything"}, {"limit": 0}, {"limit": 10 ** 6}, {"query": 5},
                          {"mode": "regex", "query": "x"}, {"states": ["deleted"]}, {"type_filter": "secret"}, {"extra": 1}):
            with self.subTest(arguments=arguments):
                receipt, error = self.search(**arguments)
                self.assertEqual((receipt["outcome"], receipt["code"], error), ("denied", "invalid_request", True))
        self.assertEqual(self.cli.calls, [])
        receipt, _ = self.tool("search", {})
        self.assertEqual(receipt["code"], "invalid_request")

    def test_an_unknown_vault_is_a_scope_refusal(self):
        receipt, error = self.search(vaults=["nowhere"])
        self.assertEqual((receipt["code"], error, self.cli.calls), ("scope_denied", True, []))

    def test_the_permissions_are_read_from_the_file_on_every_call(self):
        self.assertEqual(self.search()[0]["outcome"], "found")
        self.configure(work={"search": False})
        self.assertEqual(self.search()[0]["code"], "scope_denied")
        self.configure(work={"search": True})
        self.assertEqual(self.search()[0]["outcome"], "found")


class OutOfTime(ToolsCase):
    """The wall clock runs out between taking the session and the re-read of the configuration: nothing is started, and the answer says it was time."""

    def setUp(self):
        super().setUp()
        self.configure(work=TITLED_READS)

    def run_out_of_time(self, name, arguments):
        ticks = itertools.chain([0.0, 0.0], itertools.repeat(10.0 ** 9))  # the call's start and the slot, then far past the deadline
        with mock.patch("time.monotonic", side_effect=lambda: next(ticks)):
            return self.tool(name, arguments)

    def test_a_read_that_is_out_of_time_is_a_resource_limit_and_starts_nothing(self):
        receipt, error = self.run_out_of_time("read_login", {"vault": "work", "item_id": "L-1", "item_title": LOGIN_TITLE,
                                                                    "field": "login.password"})
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["next_action"], error),
                         ("unavailable", "resource_limit", "narrow_scope", True))
        self.assertNotIn("value", receipt)
        self.assertEqual(self.cli.calls, [])

    def test_a_search_that_is_out_of_time_says_which_limit_and_is_never_an_empty_answer(self):
        receipt, error = self.run_out_of_time("search", {"vaults": ["work"], "projection": "id_type", "limit": 10})
        self.assertEqual((receipt["outcome"], receipt["code"], receipt["matches"], error), ("unavailable", "resource_limit", [], True))
        self.assertIs(receipt["coverage"]["complete"], False)
        self.assertIs(receipt["coverage"]["limit_reached"], True)
        self.assertEqual(receipt["coverage"]["limit_reason"], "timeout")
        self.assertEqual(self.cli.calls, [])


class Reads(ToolsCase):
    def setUp(self):
        super().setUp()
        self.configure(work=TITLED_READS)

    def test_a_login_field_and_a_note_body_are_returned_as_the_value(self):
        receipt, error = self.tool("read_login", {"vault": "work", "item_id": "L-1", "item_title": LOGIN_TITLE, "field": "login.password"})
        self.assertEqual((receipt["outcome"], receipt["value"], error), ("ok", PW, False))
        receipt, error = self.tool("read_note", {"vault": "work", "item_id": "N-1", "item_title": NOTE_TITLE})
        self.assertEqual((receipt["outcome"], receipt["value"], error), ("ok", NOTE, False))

    def test_a_missing_read_selector_refuses_before_the_backend_is_asked_for_anything(self):
        refusals = (("read_login", {"vault": "work", "item_id": "L-1", "item_title": LOGIN_TITLE, "field": "login.username"}),  # password only
                    ("read_login", {"vault": "home", "item_id": "X-1", "item_title": LOGIN_TITLE, "field": "login.password"}),  # reads nothing
                    ("read_note", {"vault": "home", "item_id": "N-1", "item_title": NOTE_TITLE}))
        for name, arguments in refusals:
            with self.subTest(tool=name, arguments=arguments):
                receipt, error = self.tool(name, arguments)
                self.assertEqual((receipt["outcome"], receipt["code"], error), ("denied", "scope_denied", True))
                self.assertNotIn("value", receipt)
                self.assertEqual(self.cli.calls, [], "the backend was started for a refused read")
        self.configure(work={"read": ["login.password"], "titles": True})
        receipt, _ = self.tool("read_note", {"vault": "work", "item_id": "N-1", "item_title": NOTE_TITLE})  # the note body is its own selector
        self.assertEqual((receipt["code"], self.cli.calls), ("scope_denied", []))

    def test_the_selectors_are_read_from_the_file_on_every_call(self):
        arguments = {"vault": "work", "item_id": "L-1", "item_title": LOGIN_TITLE, "field": "login.password"}
        self.assertEqual(self.tool("read_login", arguments)[0]["outcome"], "ok")
        self.configure(work={"read": [], "titles": True})
        self.assertEqual(self.tool("read_login", arguments)[0]["code"], "scope_denied")
        self.configure(work={"read": ["login.password"], "titles": True})
        self.assertEqual(self.tool("read_login", arguments)[0]["outcome"], "ok")
        self.configure(work={"read": ["login.password"]})  # the titles permission is switched off: the same call is now refused
        self.assertEqual(self.tool("read_login", arguments)[0]["code"], "permission_denied")

    def test_bad_arguments_and_wrong_items_are_refused_with_the_core_codes(self):
        for name, arguments in (("read_login", {"vault": "work", "item_id": "L-1", "item_title": LOGIN_TITLE}),
                                ("read_login", {"vault": "work", "item_id": "L-1", "item_title": LOGIN_TITLE, "field": "note.body"}),
                                ("read_login", {"vault": "work", "item_id": 1, "item_title": LOGIN_TITLE, "field": "login.password"}),
                                ("read_login", {"vault": "work", "item_id": "L-1", "field": "login.password"}),  # no title
                                ("read_note", {"vault": "work", "item_id": "N-1"}),  # no title
                                ("read_note", {"vault": "work", "item_title": NOTE_TITLE}),
                                ("read_note", {"vault": "work", "item_id": "N-1", "item_title": NOTE_TITLE, "field": "x"})):
            with self.subTest(tool=name, arguments=arguments):
                receipt, error = self.tool(name, arguments)
                self.assertEqual((receipt["code"], error), ("invalid_request", True))
        self.assertEqual(self.cli.calls, [])
        receipt, error = self.tool("read_login", {"vault": "work", "item_id": "NO-SUCH", "item_title": LOGIN_TITLE, "field": "login.password"})
        self.assertTrue(error)
        self.assertNotIn("value", receipt)
        receipt, error = self.tool("read_login", {"vault": "work", "item_id": "N-1", "item_title": NOTE_TITLE,
                                                  "field": "login.password"})  # a note is no login
        self.assertTrue(error)
        self.assertNotIn("value", receipt)


class ConfigAndAudit(ToolsCase):
    def setUp(self):
        super().setUp()
        self.configure(work=TITLED_READS)

    def calls(self):
        yield self.search()
        yield self.search(vaults=["home"], projection="id_type_title")
        yield self.search(projection="id_type_title")
        yield self.tool("read_login", {"vault": "work", "item_id": "L-1", "item_title": LOGIN_TITLE, "field": "login.password"})
        yield self.tool("read_login", {"vault": "home", "item_id": "X-1", "item_title": LOGIN_TITLE, "field": "login.password"})
        yield self.tool("read_note", {"vault": "work", "item_id": "N-1", "item_title": NOTE_TITLE})
        yield self.tool("read_note", {"vault": "work"})

    def test_the_server_never_writes_its_configuration_file(self):
        os.chmod(self.config_path, 0o400)
        before = (read_bytes(self.config_path), os.stat(self.config_path), sorted(os.listdir(self.tmp)))
        list(self.calls())
        after = (read_bytes(self.config_path), os.stat(self.config_path), sorted(os.listdir(self.tmp)))
        self.assertEqual(before[0], after[0])
        self.assertEqual([getattr(before[1], k) for k in ("st_mtime_ns", "st_ino", "st_mode", "st_size")],
                         [getattr(after[1], k) for k in ("st_mtime_ns", "st_ino", "st_mode", "st_size")])
        self.assertEqual(before[2] + ["state"], after[2])  # only the audit directory appeared

    def test_one_audit_line_per_call_with_the_tool_the_vault_the_item_and_the_outcome_and_no_value(self):
        list(self.calls())
        lines = self.audit()
        self.assertEqual([(l["tool"], l["vault"], l["item_id"], l["outcome"], l["code"]) for l in lines], [
            ("search", "work", None, "found", "none"),
            ("search", "home", None, "found", "none"),
            ("search", "work", None, "found", "none"),
            ("read_login", "work", "L-1", "ok", "none"),
            ("read_login", "home", "X-1", "denied", "scope_denied"),
            ("read_note", "work", "N-1", "ok", "none"),
            ("read_note", "work", None, "denied", "invalid_request")])
        for line in lines:
            self.assertEqual(set(line), {"tool", "vault", "item_id", "outcome", "code", "time"} | ({"field"} if line["tool"] == "read_login" else set()))

    def test_a_search_over_several_vaults_names_them_all(self):
        self.search(vaults=["work", "home"])
        self.assertEqual(self.audit()[0]["vault"], "work,home")

    def test_only_text_shaped_like_a_key_or_an_id_reaches_the_log(self):
        sentinel = "pass word with spaces\n and a line"
        self.tool("read_login", {"vault": sentinel, "item_id": sentinel, "item_title": sentinel, "field": "login.password"})
        self.tool("read_note", {"vault": 5, "item_id": ["N-1"], "item_title": NOTE_TITLE})
        self.tool("read_note", {"vault": "X" * 100, "item_id": "a" * 600, "item_title": NOTE_TITLE})
        self.search(vaults=[sentinel, 3])
        for line in self.audit():
            self.assertEqual((line["vault"], line["item_id"]), (None, None))
        with open(self.audit_path, encoding="utf-8") as handle:
            self.assertNotIn("spaces", handle.read())

    def test_a_call_whose_audit_line_cannot_be_written_returns_no_value(self):
        blocker = os.path.join(self.tmp, "blocker")
        with open(blocker, "w"):
            pass
        self.server._audit_path = os.path.join(blocker, "audit.jsonl")
        receipt, error = self.tool("read_login", {"vault": "work", "item_id": "L-1", "item_title": LOGIN_TITLE, "field": "login.password"})
        self.assertEqual((receipt["code"], error, "value" in receipt), ("audit_unavailable", True, False))


if __name__ == "__main__":
    unittest.main()
