"""The ``login`` tool end to end: the MCP server, the real CDP client and the fake community CLI, with an in-memory DevTools endpoint.

Covers the rules of the tool one by one: item choice, tab choice, the form's ``action``, the permission gate and the permissions read on
every call, every result code, the tool description and the audit line. Synthetic data only; HARNESS: no browser, JavaScript or network.
"""

import json
import os
import unittest
from unittest import mock

import server
from protonpass_tools import browser_fill as bf
from protonpass_tools import cdp
from tests import test_fill as base
from tests.support.fake_cdp import FakeBrowser, FakePage

ORIGIN, PW, USER, SEED = base.ORIGIN, base.PW, base.USER, base.SEED


class LoginCase(base.FillCase):
    def setUp(self):
        super().setUp()
        for name, value in (("SUBMIT_WAIT_S", 0.03), ("POLL_S", 0.01)):  # the wait for a navigation that does not come, shortened
            patcher = mock.patch.object(bf, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.browser = FakeBrowser()
        self.tab = self.browser.add_tab(FakePage(ORIGIN))
        self.page = self.tab["page"]
        self.audit_path = os.path.join(self.tmp, "state", "audit.jsonl")
        self.server = server.Server(self.core, self.audit_path, cdp.make_open_page(connector=self.browser.connect))
        self.raw = []
        self.next_id = 0

    def rpc(self, method, params=None):
        self.next_id += 1
        line = json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params or {}}).encode()
        reply = self.server.handle(line)
        self.raw.append(json.dumps(reply))
        return reply

    def call_login(self, arguments=None):
        reply = self.rpc("tools/call", {"name": "login", "arguments": {"origin": ORIGIN} if arguments is None else arguments})
        result = json.loads(reply["result"]["content"][0]["text"])
        self.assertEqual(reply["result"]["isError"], result["outcome"] != "ok")
        return result

    def audit(self):
        if not os.path.exists(self.audit_path):
            return []
        with open(self.audit_path, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle]

    def refused(self, result, triple):
        self.assertEqual((result["outcome"], result["code"], result["next_action"]), triple, result)
        self.assertEqual(self.page.dom, {})
        self.assertEqual(self.browser.session_scripts("write"), [], "a refusal wrote into the page")
        self.assertEqual(self.page.submits, 0)

    def written(self):
        return self.browser.session_scripts("write")

    def tearDown(self):
        try:
            everything = " ".join(self.raw) + json.dumps(self.audit())
            everything += " ".join(r.getMessage() for r in self._log_handler.records)
            for message in self.browser.messages:  # the values travel in the write call only
                if "Runtime.callFunctionOn" == message.get("method") and message["params"]["functionDeclaration"] == bf.WRITE_JS:
                    continue
                everything += json.dumps(message)
            for secret in (PW, SEED, USER, "246810"):
                self.assertNotIn(secret, everything, "a value outside the one write call")
            self.assertEqual(self.browser.close_count(), len(self.browser.sockets), "a connection was left open")
        finally:
            super().tearDown()


class Success(LoginCase):
    def test_a_login_is_filled_and_submitted_and_the_model_gets_a_fixed_code_and_opaque_ids_only(self):
        self.page.on_submit = lambda page: page.navigate(ORIGIN)
        result = self.call_login()
        self.assertEqual((result["outcome"], result["code"], result["next_action"]), bf.OK)
        self.assertEqual((result["filled"], result["submitted"], result["vault"], result["item_id"]),
                         (["username", "password"], True, "work", "L-1"))
        self.assertEqual(set(result), {"schema", "operation", "outcome", "code", "next_action", "observed_at", "filled", "submitted",
                                       "vault", "item_id"})
        self.assertEqual(result["operation"], "login")
        plan = self.written()[0]["arguments"][0]["value"]
        self.assertEqual((plan["values"], plan["origin"]), ({"username": USER, "password": PW}, ORIGIN))

    def test_the_audit_has_one_line_per_call_with_the_chosen_ids_on_success_and_no_value(self):
        self.page.on_submit = lambda page: page.navigate(ORIGIN)
        self.call_login()
        self.call_login({"origin": "https://nobody.example.invalid"})
        self.call_login({})
        lines = self.audit()
        self.assertEqual([(l["tool"], l["vault"], l["item_id"], l["outcome"], l["code"]) for l in lines], [
            ("login", "work", "L-1", "ok", "none"), ("login", None, None, "unavailable", "browser_required"),
            ("login", None, None, "denied", "invalid_request")])
        for line in lines:
            self.assertEqual(set(line), {"tool", "vault", "item_id", "outcome", "code", "time"})
        with open(self.audit_path, encoding="utf-8") as handle:
            text = handle.read()
        for word in ("example.invalid", PW, USER, "origin"):
            self.assertNotIn(word, text)

    def test_the_tool_description_and_schema(self):
        tools = {t["name"]: t for t in self.rpc("tools/list")["result"]["tools"]}
        tool = tools["login"]
        self.assertIn("never returned", tool["description"])
        self.assertIn("close the tab", tool["description"])
        self.assertIn("ambiguous_tab", tool["description"])
        self.assertEqual(tool["inputSchema"], {"type": "object", "required": ["origin"], "additionalProperties": False, "properties": {
            "origin": {"type": "string", "description": "scheme://host[:port] of the open login page"},
            "item_id": {"type": "string", "description": "one candidate item id from an ambiguous result"},
            "item_title": {"type": "string", "description": "that candidate's title, copied exactly; required with item_id"}}})
        self.assertIn("item_id and item_title set to one candidate's item id and title, copied exactly", tool["description"])
        self.assertIn("A candidate listed without a title key cannot be chosen: tell the user.", tool["description"])

    def test_the_input_is_closed_through_the_server(self):
        for arguments in ({}, {"item_id": "L-1"}, {"origin": ORIGIN, "item_id": "L-1"}, {"origin": ORIGIN, "item_title": "Synthetic login"},
                          {"origin": ORIGIN, "vault": "work"}, {"origin": ORIGIN + "/path"}, {"origin": 5}):
            with self.subTest(arguments=arguments):
                self.refused(self.call_login(arguments), bf.INVALID_REQUEST)
        reply = self.rpc("tools/call", {"name": "login", "arguments": "x"})  # not an object: a protocol error, logged under its name
        self.assertEqual(reply["error"]["code"], -32602)
        self.assertEqual(self.browser.sockets, [], "no tab was looked at")
        self.assertEqual(self.audit()[-1]["tool"], "login")


class ItemChoice(LoginCase):
    def add_second(self):
        self.cli.add_item(base.fill_login("S-1", "L-3", name="Second work login", urls=[ORIGIN], password="second-password"))

    def test_several_items_with_the_origin_are_ambiguous_with_ids_and_a_second_call_names_one(self):
        self.add_second()
        result = self.call_login()
        self.refused(result, base.AMBIGUOUS)
        self.assertEqual(result["candidates"], [{"vault": "work", "item_id": "L-1"}, {"vault": "work", "item_id": "L-3"}])
        self.assertEqual(self.browser.close_count(), len(self.browser.sockets))
        self.configure(work={"fill": True, "fill_otp": True, "titles": True})  # an item is chosen by its id and title
        named = self.call_login({"origin": ORIGIN, "item_id": "L-3", "item_title": "Second work login"})
        self.assertEqual((named["outcome"], named["item_id"]), ("ok", "L-3"))
        self.assertEqual(self.written()[0]["arguments"][0]["value"]["values"]["password"], "second-password")
        self.assertEqual([(l["code"], l["item_id"]) for l in self.audit()], [("none", None), ("none", "L-3")])

    def test_the_candidates_carry_titles_where_the_vault_has_titles(self):
        self.add_second()
        self.configure(work={"fill": True, "fill_otp": True, "titles": True})
        result = self.call_login()
        self.assertEqual([c["title"] for c in result["candidates"]], ["Synthetic login", "Second work login"])
        self.assertNotIn(PW, json.dumps(result))

    def test_a_named_item_that_is_not_a_candidate_finds_no_login_and_reads_no_secret(self):
        for item_id in ("L-2", "N-1", "X-9"):  # another origin, a note, no such item
            with self.subTest(item_id=item_id):
                self.refused(self.call_login({"origin": ORIGIN, "item_id": item_id, "item_title": "Synthetic login"}), base.NO_MATCH)
        self.assertNotIn("get", self.verbs())

    def test_an_origin_without_a_saved_login_finds_none(self):
        other = "https://nobody.example.invalid"
        self.browser.add_tab(FakePage(other))
        self.refused(self.call_login({"origin": other}), base.NO_MATCH)
        self.assertNotIn("get", self.verbs())


class TabChoice(LoginCase):
    def test_several_tabs_with_the_origin_are_ambiguous_tab_and_no_script_runs_and_nothing_is_read(self):
        self.browser.add_tab(FakePage(ORIGIN))
        result = self.call_login()
        self.refused(result, bf.AMBIGUOUS_TAB)
        self.assertEqual(set(result), {"schema", "operation", "outcome", "code", "next_action", "observed_at"})
        self.assertEqual(self.browser.sessions, {})
        self.assertEqual(self.cli.calls, [])
        self.assertEqual([(l["outcome"], l["code"]) for l in self.audit()], [("ambiguous", "ambiguous_tab")])

    def test_closing_the_left_over_tab_makes_the_next_call_work(self):
        extra = self.browser.add_tab(FakePage(ORIGIN))
        self.assertEqual(self.call_login()["code"], "ambiguous_tab")
        self.browser.tabs.remove(extra)
        self.page.on_submit = lambda page: page.navigate(ORIGIN)
        self.assertEqual(self.call_login()["outcome"], "ok")

    def test_no_tab_with_the_origin_is_browser_required(self):
        self.browser.tabs.clear()
        self.browser.add_tab(FakePage("https://elsewhere.example.invalid"))
        self.refused(self.call_login(), bf.BROWSER_REQUIRED)
        self.assertEqual(self.cli.calls, [])

    def test_no_browser_is_browser_required(self):
        self.browser.refuse_connect = ConnectionRefusedError("refused at 127.0.0.1:9222")
        result = self.call_login()
        self.refused(result, bf.BROWSER_REQUIRED)
        self.assertNotIn("127.0.0.1", json.dumps(result))

    def test_an_endpoint_that_does_not_speak_cdp_is_browser_required(self):
        self.browser.accept_wrong = True
        self.refused(self.call_login(), bf.BROWSER_REQUIRED)

    def test_a_tab_that_navigated_away_before_the_inspection_is_origin_changed(self):
        self.browser.on_attach = lambda sid, capture: self.page.navigate("https://elsewhere.example.invalid")
        self.refused(self.call_login(), bf.ORIGIN_CHANGED)
        self.assertEqual(self.cli.calls, [])


class FormAction(LoginCase):
    def test_a_form_that_posts_to_another_origin_is_origin_changed_and_nothing_is_read_or_written(self):
        self.page.action_same = False
        self.refused(self.call_login(), bf.ORIGIN_CHANGED)
        self.assertEqual(self.cli.calls, [])
        self.assertEqual(self.browser.session_scripts("clear"), [])

    def test_an_action_changed_after_the_inspection_is_refused_by_the_write_script(self):
        self.cli.on_call = lambda verb: setattr(self.page, "action_same", False) if verb == "get" else None
        result = self.call_login()
        self.assertEqual((result["outcome"], result["code"], result["next_action"]), bf.ORIGIN_CHANGED)
        self.assertEqual((self.page.dom, self.page.submits), ({}, 0))
        self.assertEqual(len(self.written()), 1, "the script was sent and answered that it wrote nothing")
        self.assertEqual(self.browser.session_scripts("clear"), [])

    def test_the_scripts_resolve_the_action_through_the_prototype_getter_and_compare_origins(self):
        for script in (bf.INSPECT_JS, bf.WRITE_JS):
            self.assertIn('Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action").get.call(form)', script)
            self.assertIn("new URL(", script)
            self.assertIn(".origin === location.origin", script)
            self.assertNotIn("form.action", script.replace("not form.action", ""))


class Permissions(LoginCase):
    def test_fill_is_off_by_default_and_nothing_touches_the_browser(self):
        self.configure(work={}, home={})
        self.refused(self.call_login(), base.SCOPE_DENIED)
        self.assertEqual(self.browser.sockets, [])
        self.assertEqual(self.cli.calls, [])

    def test_a_vault_with_other_permissions_but_not_fill_is_refused_before_the_browser(self):
        self.configure(work={"search": True, "titles": True, "read": ["login.password"]}, home={})
        self.refused(self.call_login(), base.SCOPE_DENIED)
        self.assertEqual(self.browser.sockets, [])

    def test_the_file_is_read_on_every_call(self):
        self.page.on_submit = lambda page: page.navigate(ORIGIN)
        self.assertEqual(self.call_login()["outcome"], "ok")
        writes = len(self.written())
        self.configure(work={"fill": False})
        result = self.call_login()
        self.assertEqual((result["outcome"], result["code"]), base.SCOPE_DENIED[:2])
        self.assertEqual(len(self.written()), writes)
        self.configure(work={"fill": True})
        self.page.navigate(ORIGIN)
        self.assertEqual(self.call_login()["outcome"], "ok")
        self.write_config(raw="{")
        result = self.call_login()
        self.assertEqual((result["outcome"], result["code"]), ("unavailable", "capability_disabled"))
        self.assertEqual(len(self.written()), writes + 1)

    def test_a_code_field_without_fill_otp_is_refused_after_the_inspection_with_nothing_read_or_typed(self):
        self.configure(work={"fill": True})
        self.page.fields = {"username": True, "password": True, "otp": True}
        self.refused(self.call_login(), base.PERMISSION_DENIED)
        self.assertNotIn("get", self.verbs())
        self.assertNotIn("totp", self.verbs())

    def test_a_code_field_with_fill_otp_is_typed_in_the_same_call(self):
        self.page.fields = {"username": True, "password": True, "otp": True}
        self.page.on_submit = lambda page: page.navigate(ORIGIN)
        result = self.call_login()
        self.assertEqual((result["outcome"], result["filled"]), ("ok", ["username", "password", "otp"]))
        self.assertEqual(self.written()[0]["arguments"][0]["value"]["values"]["otp"], "246810")

    def test_without_a_backend_the_tool_fails_closed_before_the_browser(self):
        from protonpass_tools.core import Core

        core = Core(host_identity=None, config_locator=self.config_path, port=None)
        self.server = server.Server(core, self.audit_path, cdp.make_open_page(connector=self.browser.connect))
        self.refused(self.call_login(), ("unavailable", "capability_disabled", "inspect_capability"))
        self.assertEqual(self.browser.sockets, [])


class ResultCodes(LoginCase):
    """Every result code of the tool, through the whole stack."""

    def submit_navigates(self):
        self.page.on_submit = lambda page: page.navigate(ORIGIN)

    def scenarios(self):
        def ok():
            self.submit_navigates()

        def ambiguous():
            self.cli.add_item(base.fill_login("S-1", "L-3", name="Second", urls=[ORIGIN]))

        def ambiguous_tab():
            self.browser.add_tab(FakePage(ORIGIN))

        def browser_required():
            self.browser.tabs.clear()

        def no_fields():
            self.page.fields = {"username": False, "password": False, "otp": False}

        def no_matching_login():
            self.login_args = {"origin": ORIGIN, "item_id": "nope", "item_title": "x"}

        def origin_changed():
            self.page.action_same = False

        def invalid_request():
            self.login_args = {"origin": "not an origin"}

        def scope_denied():
            self.configure(work={}, home={})

        def capability_disabled():
            self.write_config(raw="{")

        def form_not_submittable():
            self.page.has_form = False

        def commit_unknown():
            self.browser.on_attach = lambda sid, capture: capture.errors.update({"write": RuntimeError("x")})

        def cleanup_unverified():
            self.page.sticky = ("password",)

        def permission_denied():
            self.configure(work={"fill": True})
            self.page.fields = {"username": True, "password": True, "otp": True}

        def field_missing():
            self.login.update(password="")

        def snapshot_changed():
            self.cli.on_call = lambda verb: self.login.update(revision=9) if verb == "get" else None

        def otp_expiring():
            self.page.fields = {"username": True, "password": True, "otp": True}
            self.cli.totp_answer = {"code": "246810", "expires_in_seconds": 2}

        return [(ok, bf.OK), (ambiguous, base.AMBIGUOUS), (ambiguous_tab, bf.AMBIGUOUS_TAB), (browser_required, bf.BROWSER_REQUIRED),
                (no_fields, bf.NO_FIELDS), (no_matching_login, base.NO_MATCH), (origin_changed, bf.ORIGIN_CHANGED),
                (invalid_request, bf.INVALID_REQUEST), (scope_denied, bf.SCOPE_DENIED), (capability_disabled, bf.DISABLED),
                (form_not_submittable, bf.FORM_NOT_SUBMITTABLE), (commit_unknown, bf.UNCERTAIN),
                (cleanup_unverified, bf.CLEANUP_UNVERIFIED), (permission_denied, base.PERMISSION_DENIED),
                (field_missing, base.FIELD_MISSING), (snapshot_changed, base.CHANGED), (otp_expiring, base.EXPIRING)]

    def test_every_code_is_reached_and_carries_no_value_selector_or_page_content(self):
        seen = set()
        for scenario, expected in self.scenarios():
            with self.subTest(code=expected[1]):
                self.setUp()  # a fresh page, browser and CLI for each scenario
                self.login_args = None
                scenario()
                result = self.call_login(self.login_args)
                self.assertEqual((result["outcome"], result["code"], result["next_action"]), expected, result)
                seen.add(expected)
                allowed = {"schema", "operation", "outcome", "code", "next_action", "observed_at", "filled", "submitted", "vault", "item_id",
                           "candidates"}
                self.assertLessEqual(set(result), allowed)
                for text in (PW, USER, SEED, "example.invalid", "#password", "input"):
                    self.assertNotIn(text, json.dumps(result))
        constants = {value for name, value in vars(bf).items()
                     if name.isupper() and name != "FIELDS" and isinstance(value, tuple) and len(value) == 3 and all(isinstance(v, str) for v in value)}
        self.assertEqual(constants - seen, set(), "a result triple of browser_fill that no scenario reaches")
        self.assertIn(bf.AMBIGUOUS_TAB, seen)
        self.assertIn(base.AMBIGUOUS, seen)


if __name__ == "__main__":
    unittest.main()
