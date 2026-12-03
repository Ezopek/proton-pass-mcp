"""Browser login fill, handler half: ``fill_login`` over a fake CDP handle and the fake community CLI.

HARNESS ONLY, synthetic data. ``tests/support/fake_cdp.py`` models one page in Python and answers by which page script it was sent; no
browser, JavaScript or host runs here, so what the real scripts do in Chromium is not shown (that is the follow-up trial).
"""

import json
import re
import time
import unittest
import unittest.mock

from protonpass_tools import browser_fill as bf
from protonpass_tools.core import Core
from tests import test_fill as base
from tests.support import make_config
from tests.support.fake_cdp import FakeCapture, FakePage

PW, SEED, USER, ORIGIN, CODE = base.PW, base.SEED, base.USER, base.ORIGIN, "246810"
PERMISSION_DENIED = ("denied", "permission_denied", "contact_operator")
FIELD_MISSING = ("unavailable", "field_missing", "correct_request")


def make_handler(core, open_page, sleep=time.sleep):
    return lambda args: json.dumps(bf.fill_login(core, args, open_page, sleep), sort_keys=True)


class Browser(base.FillCase):
    def setUp(self):
        super().setUp()
        self.page = FakePage()
        self.capture = FakeCapture(self.page)
        self.results = []
        self.sleeps = []
        self.handler = make_handler(self.core, self.capture, self.sleeps.append)

    def tool(self, args=None):
        raw = self.handler({"origin": ORIGIN} if args is None else args)
        self.assertIsInstance(raw, str)
        result = json.loads(raw)
        self.results.append(raw)
        return result

    def refused(self, result, triple):
        self.assertEqual((result["outcome"], result["code"], result["next_action"]), triple, result)
        self.assertEqual(self.page.dom, {}, "a refusal wrote into the page")
        self.assertEqual(self.capture.scripts("write"), [])
        self.assertEqual(self.capture.scripts("clear"), [], "a refusal before the write has nothing to check")
        for key in ("filled", "submitted"):
            if key in result:
                self.assertIn(result[key], ([], False))

    def tearDown(self):
        try:
            outside = self.capture.text_outside_writes()
            everything = outside + " ".join(self.results) + " ".join(r.getMessage() for r in self._log_handler.records)
            for secret in (PW, SEED, CODE):
                self.assertNotIn(secret, everything, "a secret outside the one write call")
            for raw in self.results:
                self.assertFalse({"credentials", "password", "username", "urls", "url", "seed", "otp"} & set(json.loads(raw)))
                self.assertNotIn(USER, raw)
                self.assertNotIn("example.invalid", raw)
            for params in self.capture.scripts("write"):  # the values travel only as the argument of the write
                self.assertNotIn(PW, params["functionDeclaration"])
        finally:
            super().tearDown()


class Login(Browser):
    def test_a_login_is_written_and_submitted_and_the_model_gets_fixed_words_only(self):
        self.page.on_submit = lambda page: page.navigate("https://one.example.invalid")  # the form navigates
        result = self.tool()
        self.assertEqual((result["outcome"], result["code"], result["next_action"]), bf.OK)
        self.assertEqual((result["filled"], result["submitted"]), (["username", "password"], True))
        self.assertEqual(set(result), {"schema", "operation", "outcome", "code", "next_action", "observed_at", "filled", "submitted",
                                       "vault", "item_id"})
        self.assertEqual((result["vault"], result["item_id"]), ("work", "L-1"))  # non-secret: a later call can name the same login
        self.assertEqual(self.page.submits, 1)
        self.assertEqual(self.capture.captured, [ORIGIN])
        self.assertEqual(self.capture.closed, 1, "the handle is closed when the call ends")
        writes = self.capture.scripts("write")
        self.assertEqual(len(writes), 1)
        plan = writes[0]["arguments"][0]["value"]
        self.assertEqual((plan["values"], plan["origin"]), ({"username": USER, "password": PW}, ORIGIN))
        self.assertEqual(set(plan), {"nonce", "origin", "values"})  # no switch: the form is always submitted
        self.assertEqual(writes[0]["executionContextId"], 1)
        clears = self.capture.scripts("clear")
        self.assertEqual([c["executionContextId"] for c in clears], [2], "the page left the document: the new one is read in a new world")
        self.assertEqual([m for m, _ in self.capture.calls[:3]], ["Page.getFrameTree", "Page.createIsolatedWorld", "Runtime.callFunctionOn"])
        inspect_plan = self.capture.scripts("inspect")[0]
        self.assertEqual(inspect_plan["arguments"][0]["value"], plan["nonce"])  # the nonce that was set is the one the write presents
        self.assertRegex(plan["nonce"], r"^[0-9a-f]{32}$")
        self.assertEqual(clears[0]["arguments"][0]["value"], {"nonce": plan["nonce"]})  # the final check finds the inspection's elements by it
        self.assertEqual(dict(self.capture.timeouts)["write"], bf.WRITE_TIMEOUT_S, "the write must not outlive the code's validity margin")
        self.assertEqual(self.sleeps and self.sleeps[0], bf.POLL_S)

    def test_every_result_names_its_schema_and_operation(self):
        for result in (self.tool(), self.tool({})):  # a login and an invalid request
            self.assertEqual((result["schema"], result["operation"]), ("v1", "login"))

    def test_the_log_gets_the_status_gate_line_and_the_fill_line_and_no_value(self):
        self.tool()
        self.assertEqual([(line["operation"], line["outcome"]) for line in self.log_dicts()], [("status", "ok"), ("fill", "ok")])

    def test_a_named_item_is_used_when_it_is_a_candidate(self):
        self.cli.add_item(base.fill_login("S-1", "L-3", name="Second", urls=[ORIGIN], password="second-password"))
        self.configure(work={"fill": True, "fill_otp": True, "titles": True})
        self.assertEqual(self.tool()["outcome"], "ambiguous")
        result = self.tool({"origin": ORIGIN, "item_id": "L-1", "item_title": "Synthetic login"})
        self.assertEqual(result["outcome"], "ok")
        self.assertEqual(self.capture.scripts("write")[0]["arguments"][0]["value"]["values"]["password"], PW)

    def test_an_ambiguity_returns_candidates_and_writes_nothing(self):
        self.cli.add_item(base.fill_login("S-1", "L-3", name="Second", urls=[ORIGIN]))
        self.refused(self.tool(), ("ambiguous", "none", "narrow_scope"))
        result = json.loads(self.results[-1])
        self.assertEqual(result["candidates"], [{"vault": "work", "item_id": "L-1"}, {"vault": "work", "item_id": "L-3"}])
        self.assertEqual((result["filled"], result["submitted"]), ([], False), "a refusal says that nothing was typed or submitted")

    def test_a_page_without_a_form_is_refused_before_a_secret_is_asked_for(self):
        self.page.has_form = False  # a single-page app whose button submits by script: there is no form to submit
        self.refused(self.tool(), bf.FORM_NOT_SUBMITTABLE)
        self.assertEqual(self.cli.calls, [], "no item was listed or read")
        self.assertEqual([m for m, _ in self.capture.calls], ["Page.getFrameTree", "Page.createIsolatedWorld", "Runtime.callFunctionOn"])

    def test_a_username_only_step_is_filled_and_submitted(self):
        self.page.fields = {"username": True, "password": False, "otp": False}
        result = self.tool()
        self.assertEqual((result["filled"], result["submitted"]), (["username"], True))

    def test_an_item_without_a_password_for_a_page_with_a_password_field_types_nothing(self):
        self.login.update(password="")
        self.refused(self.tool(), FIELD_MISSING)


class FinalCheck(Browser):
    """Criterion 4: every branch after the first write ends in a read-back of the current top-level document."""

    def sabotage_clearing(self, error):
        self.capture.errors = {"clear": error}

    def assert_unverified(self, result, **known):
        self.assertEqual((result["outcome"], result["code"], result["next_action"]), bf.CLEANUP_UNVERIFIED)
        self.assertEqual({k: result[k] for k in ("filled", "submitted") if k in result}, known)
        self.assertNotIn("vault", result)

    def test_a_submit_that_changes_nothing_clears_the_password_and_the_code_but_keeps_the_username(self):
        self.page.fields = {"username": True, "password": True, "otp": True}
        result = self.tool()  # no on_submit: a wrong password or a single-page app, the same document stays
        self.assertEqual((result["outcome"], result["submitted"]), ("ok", True))
        self.assertEqual(len(self.capture.scripts("clear")), 1)
        self.assertEqual(self.page.dom, {"username": USER})
        self.assertEqual(len(self.sleeps), int(bf.SUBMIT_WAIT_S / bf.POLL_S))

    def test_a_navigation_after_the_submit_is_noticed_by_the_document_identity_and_the_new_document_is_read_in_a_new_world(self):
        self.page.on_submit = lambda page: page.navigate()
        result = self.tool()
        self.assertEqual(result["outcome"], "ok")
        self.assertEqual([c["executionContextId"] for c in self.capture.scripts("clear")], [2])
        self.assertEqual(len(self.sleeps), 1)

    def test_a_new_document_that_sends_the_password_back_has_it_cleared(self):
        def echo(page):
            page.navigate()
            page.dom = {"password": PW}  # the server's page carries the submitted password in the field's value
        self.page.on_submit = echo
        result = self.tool()
        self.assertEqual((result["outcome"], result["submitted"]), ("ok", True))
        self.assertEqual(self.page.dom, {})
        self.assertEqual(len(self.capture.scripts("clear")), 1)

    def test_a_value_that_comes_back_after_the_clearing_is_cleanup_unverified(self):
        self.page.sticky = ("password",)  # a framework writes its state back into the field
        self.assert_unverified(self.tool(), filled=["username", "password"], submitted=True)

    def test_a_new_document_still_being_parsed_is_not_verified(self):
        def slow(page):
            page.navigate()
            page.ready = False
        self.page.on_submit = slow
        self.assert_unverified(self.tool(), filled=["username", "password"], submitted=True)
        self.assertEqual(len(self.sleeps), int(bf.SUBMIT_WAIT_S / bf.POLL_S))
        self.assertEqual(set(self.sleeps), {bf.POLL_S})

    def test_a_document_replaced_without_a_submit_is_read_in_a_new_world(self):
        self.page.vanish = "password"  # nothing is submitted: the check does not wait, it only compares the document identity
        trees = []

        def swap(method, kind):
            if method == "Page.getFrameTree":
                trees.append(method)
                if len(trees) == 2:  # the first read is the inspection, the second the final check
                    self.page.navigate()
        self.capture.before = swap
        result = self.tool()
        self.assertEqual((result["outcome"], result["filled"], result["submitted"]), ("ok", ["username"], False))
        self.assertEqual([c["executionContextId"] for c in self.capture.scripts("clear")], [2])

    def test_a_cdp_error_while_clearing_is_cleanup_unverified_and_its_text_is_dropped(self):
        self.sabotage_clearing(RuntimeError("boom " + PW))
        self.assert_unverified(self.tool(), filled=["username", "password"], submitted=True)
        self.assertNotIn(PW, self.results[-1])

    def test_a_page_exception_in_the_clearing_script_is_cleanup_unverified(self):
        original = self.capture.call

        def thrown(method, params=None, **kw):
            if method == "Runtime.callFunctionOn" and self.capture._kind(params) == "clear":
                self.capture.calls.append((method, params))
                return {"id": 9, "result": {"exceptionDetails": {"text": "Uncaught " + PW}, "result": {"type": "object"}}}
            return original(method, params, **kw)

        self.capture.call = thrown
        self.assert_unverified(self.tool(), filled=["username", "password"], submitted=True)

    def test_a_dropped_connection_while_waiting_is_cleanup_unverified(self):
        self.page.on_submit = lambda page: setattr(self.capture, "valid", False)
        self.assert_unverified(self.tool(), filled=["username", "password"], submitted=True)
        self.assertEqual(self.capture.scripts("clear"), [])

    def test_a_cdp_error_while_waiting_for_the_document_is_cleanup_unverified(self):
        self.page.on_submit = lambda page: self.capture.errors.update({"Page.getFrameTree": RuntimeError("x")})
        self.assert_unverified(self.tool(), filled=["username", "password"], submitted=True)

    def test_a_field_that_vanishes_while_the_values_are_typed_is_not_submitted_and_the_rest_is_checked(self):
        self.page.vanish = "password"  # a listener of the page removes the field once the username was typed
        result = self.tool()
        self.assertEqual((result["outcome"], result["filled"], result["submitted"]), ("ok", ["username"], False))
        self.assertEqual(self.page.submits, 0)
        self.assertEqual(len(self.capture.scripts("clear")), 1)
        self.assertEqual(self.sleeps, [], "nothing was submitted: no wait for a navigation")

    def test_a_field_that_vanishes_and_cannot_be_checked_is_cleanup_unverified(self):
        self.page.vanish = "password"
        self.sabotage_clearing(RuntimeError("x"))
        self.assert_unverified(self.tool(), filled=["username"], submitted=False)

    def test_a_cdp_error_at_the_write_is_unknown_and_checked_too(self):
        self.capture.errors = {"write": RuntimeError("Cannot find context " + PW + CODE)}
        result = self.tool()  # the page may have taken the write before the answer was lost: not a refusal
        self.assertEqual((result["outcome"], result["code"], result["next_action"]), bf.UNCERTAIN)
        self.assertNotIn("filled", result)
        self.assertNotIn("submitted", result)
        self.assertEqual(len(self.capture.scripts("clear")), 1)
        self.assertNotIn(PW, self.results[-1])

    def test_a_lost_answer_after_the_page_took_the_write_is_unknown_and_the_page_is_cleared(self):
        original = self.capture.call

        def lose_the_answer(method, params=None, **kw):
            reply = original(method, params, **kw)  # the page ran the script: typed, submitted, and a document that echoes the password came back
            if method == "Runtime.callFunctionOn" and self.capture._kind(params) == "write":
                self.page.navigate()
                self.page.dom = {"password": PW}
                raise RuntimeError("connection closed")
            return reply

        self.capture.call = lose_the_answer
        result = self.tool()
        self.assertEqual((result["outcome"], result["code"], result["next_action"]), bf.UNCERTAIN)
        self.assertNotIn("filled", result)
        self.assertNotIn("submitted", result)
        self.assertEqual(self.page.dom, {})
        self.assertNotIn(PW, self.results[-1])

    def test_a_cdp_error_reply_at_the_write_and_a_failed_check_is_cleanup_unverified_with_nothing_known(self):
        self.capture.errors = {"write": RuntimeError("x"), "clear": RuntimeError("y")}
        self.assert_unverified(self.tool())  # neither filled nor submitted is claimed

    def test_a_write_that_times_out_is_unknown_and_the_fields_are_checked(self):
        self.page.fields = {"username": True, "password": True, "otp": True}
        self.timeout_after_the_page_took_the_write()
        result = self.tool()
        self.assertEqual((result["outcome"], result["code"], result["next_action"]), bf.UNCERTAIN)
        self.assertNotIn("submitted", result)
        self.assertEqual(len(self.capture.scripts("clear")), 1)
        self.assertEqual(self.page.dom, {"username": USER})
        self.assertEqual(len(self.sleeps), int(bf.SUBMIT_WAIT_S / bf.POLL_S), "whether it was submitted is unknown: the page gets the wait")

    def test_a_write_that_times_out_and_a_submit_that_lands_late_is_checked_in_the_new_document(self):
        def echo(page):
            page.navigate()
            page.dom = {"password": PW}

        def navigate_while_waiting(seconds):
            self.sleeps.append(seconds)
            if len(self.sleeps) == 3 and self.page.loader == 1:  # the response arrives after the timeout, during the wait
                echo(self.page)

        self.handler = make_handler(self.core, self.capture, navigate_while_waiting)
        self.timeout_after_the_page_took_the_write()
        result = self.tool()
        self.assertEqual((result["outcome"], result["code"]), bf.UNCERTAIN[:2])
        self.assertEqual(self.page.dom, {})
        self.assertEqual([c["executionContextId"] for c in self.capture.scripts("clear")], [2])
        self.assertEqual(len(self.sleeps), 3)

    def test_a_write_that_times_out_and_a_failed_check_is_cleanup_unverified(self):
        self.timeout_after_the_page_took_the_write()
        self.sabotage_clearing(RuntimeError("x"))
        self.assert_unverified(self.tool())

    def timeout_after_the_page_took_the_write(self):
        original = self.capture.call

        def timeout(method, params=None, **kw):
            reply = original(method, params, **kw)
            if method == "Runtime.callFunctionOn" and self.capture._kind(params) == "write":
                raise TimeoutError("no reply " + PW)
            return reply

        self.capture.call = timeout

    def test_the_final_check_runs_even_when_the_write_step_itself_has_a_bug(self):
        with unittest.mock.patch.object(bf, "_write", side_effect=RuntimeError("bug")):
            result = self.tool()
        self.assertEqual(len(self.capture.scripts("clear")), 1)  # the `finally` ran before the fixed answer
        self.assertNotEqual(result["outcome"], "ok")


class Totp(Browser):
    def setUp(self):
        super().setUp()
        self.page.fields = {"username": True, "password": True, "otp": True}

    def test_the_code_field_on_the_same_page_is_typed_in_the_same_call_and_never_returned(self):
        self.page.on_submit = lambda page: page.navigate()
        result = self.tool()
        self.assertEqual((result["outcome"], result["filled"], result["submitted"]), ("ok", ["username", "password", "otp"], True))
        values = self.capture.scripts("write")[0]["arguments"][0]["value"]["values"]
        self.assertEqual(values, {"username": USER, "password": PW, "otp": CODE})
        self.assertIn("totp", self.verbs())

    def test_a_later_code_step_runs_the_full_check_again_and_types_only_the_code(self):
        self.page.fields = {"username": False, "password": False, "otp": True}
        self.page.on_submit = lambda page: page.navigate()
        result = self.tool()
        self.assertEqual((result["filled"], result["submitted"]), (["otp"], True))
        self.assertEqual(self.capture.scripts("write")[0]["arguments"][0]["value"]["values"], {"otp": CODE})
        self.assertEqual(self.verbs()[:4], ["vaults", "list", "vaults", "get"])  # list and get again, then the code

    def test_a_code_step_on_another_origin_is_refused_and_the_code_is_never_fetched(self):
        self.page.fields = {"username": False, "password": False, "otp": True}
        self.page.origin = "https://login.other.example.invalid"
        self.refused(self.tool({"origin": self.page.origin}), base.NO_MATCH)
        self.assertNotIn("totp", self.verbs())

    def test_a_code_field_without_fill_otp_is_refused_before_any_item_is_read_and_nothing_is_typed(self):
        self.configure(work={"fill": True})
        self.refused(self.tool(), PERMISSION_DENIED)
        self.assertNotIn("get", self.verbs())
        self.assertNotIn("totp", self.verbs())

    def test_a_code_step_without_fill_otp_is_refused_the_same_way(self):
        self.configure(work={"fill": True})
        self.page.fields = {"username": False, "password": False, "otp": True}
        self.refused(self.tool(), PERMISSION_DENIED)
        self.assertNotIn("get", self.verbs())
        self.assertNotIn("totp", self.verbs())

    def test_an_item_without_a_seed_for_a_page_with_a_code_field_types_nothing_and_asks_for_no_code(self):
        self.login.update(totp="")
        self.refused(self.tool(), FIELD_MISSING)
        self.assertNotIn("totp", self.verbs())

    def test_a_code_about_to_expire_is_refused_with_nothing_typed(self):
        self.cli.totp_answer = {"code": CODE, "expires_in_seconds": 2}
        self.refused(self.tool(), base.EXPIRING)


class Refusals(Browser):
    def test_without_fill_in_the_configuration_nothing_touches_the_page(self):
        self.configure(work={"search": True, "read": ["login.password"]})
        self.refused(self.tool(), base.SCOPE_DENIED)
        self.assertEqual(self.capture.captured, [])
        self.assertEqual(self.capture.calls, [])
        self.assertEqual(self.cli.calls, [])

    def test_a_vault_that_has_no_fill_is_never_a_source_of_the_login(self):
        self.configure(work={"fill": False}, home={"fill": False})  # no vault has fill: the same refusal, before any tab is opened
        self.refused(self.tool(), base.SCOPE_DENIED)
        self.assertEqual(self.capture.calls, [])
        self.assertEqual(self.capture.captured, [])

    def test_without_a_backend_the_tool_fails_closed_before_the_page(self):
        core = Core(host_identity=None, config_locator=self.config_path, port=None)
        handler = make_handler(core, self.capture, lambda s: None)
        result = json.loads(handler({"origin": ORIGIN}))
        self.assertEqual((result["outcome"], result["code"]), ("unavailable", "capability_disabled"))
        self.assertEqual(self.capture.calls, [])

    def test_without_a_configuration_file_it_fails_closed(self):
        self.write_config(raw="{")
        self.refused(self.tool(), ("unavailable", "capability_disabled", "inspect_capability"))
        self.assertEqual(self.capture.calls, [])

    def test_the_input_is_closed(self):
        for args in ({"url": ORIGIN}, {"selector": "#password"}, {"value": PW}, {"endpoint": "ws://x"}, {}, {"item_id": "L-1"},
                     {"origin": ORIGIN, "vault": "work"}, {"origin": ORIGIN, "item_id": ""}, {"origin": ORIGIN, "item_id": 5},
                     {"origin": ORIGIN, "item_id": "L-1"}, {"origin": ORIGIN, "item_title": "Synthetic login"},
                     {"origin": ORIGIN, "item_id": "L-1", "item_title": ""}, {"origin": ORIGIN, "item_id": "L-1", "item_title": 5},
                     {"origin": ORIGIN, "item_id": "", "item_title": "Synthetic login"},
                     {"origin": ORIGIN, "submit": True}, {"origin": ORIGIN, "url": ORIGIN}, {"origin": ORIGIN + "/"},
                     {"origin": ORIGIN + "/login"}, {"origin": "https://One.example.invalid"}, {"origin": "one.example.invalid"},
                     {"origin": "null"}, {"origin": 5}, {"origin": None}, {"origin": ["https://one.example.invalid"]}, [], "x", None):
            with self.subTest(args=args):
                result = json.loads(self.handler(args))
                self.assertEqual((result["outcome"], result["code"]), ("denied", "invalid_request"))
        self.assertEqual(self.capture.calls, [])
        self.assertEqual(self.capture.captured, [])
        self.assertEqual(self.cli.calls, [])

    def test_a_tab_that_is_not_on_the_requested_origin_is_origin_changed_and_never_reaches_items_get(self):
        for origin in ("https://evil.example.invalid", ORIGIN + ":8443", "http://one.example.invalid", "https://one.example.invalid.evil.test"):
            with self.subTest(origin=origin):
                self.page = FakePage(origin)  # the tab moved on after it was chosen
                self.capture = FakeCapture(self.page)
                self.handler = make_handler(self.core, self.capture, lambda s: None)
                self.cli.calls.clear()
                self.refused(self.tool(), bf.ORIGIN_CHANGED)
                self.assertEqual(self.cli.calls, [])

    def test_an_origin_without_a_saved_login_finds_none_and_never_reaches_items_get(self):
        other = "https://nobody.example.invalid"
        self.page = FakePage(other)
        self.capture = FakeCapture(self.page)
        self.handler = make_handler(self.core, self.capture, lambda s: None)
        self.refused(self.tool({"origin": other}), base.NO_MATCH)
        self.assertNotIn("get", self.verbs())

    def test_page_text_cannot_name_another_item_the_model_cannot_either(self):
        self.refused(self.tool({"origin": ORIGIN, "item_id": "X-1", "item_title": "Home one"}), base.NO_MATCH)  # an item of a vault without fill
        self.assertNotIn("get", self.verbs())

    def test_an_opaque_origin_names_no_site(self):
        self.page.origin = "null"
        self.refused(self.tool(), bf.ORIGIN_CHANGED)
        self.assertEqual(self.cli.calls, [])

    def test_a_form_whose_action_has_another_origin_is_origin_changed_before_any_secret_is_read_or_value_typed(self):
        self.page.action_same = False
        self.refused(self.tool(), bf.ORIGIN_CHANGED)
        self.assertEqual(self.cli.calls, [])
        self.assertEqual([m for m, _ in self.capture.calls], ["Page.getFrameTree", "Page.createIsolatedWorld", "Runtime.callFunctionOn"])

    def test_a_form_whose_action_changed_after_the_inspection_is_refused_by_the_write_script_and_nothing_is_written(self):
        self.cli.on_call = lambda verb: setattr(self.page, "action_same", False) if verb == "get" else None
        result = self.tool()
        self.assertEqual((result["outcome"], result["code"], result["next_action"]), bf.ORIGIN_CHANGED)
        self.assertEqual(self.page.dom, {})
        self.assertEqual(self.page.submits, 0)
        self.assertEqual(self.capture.scripts("clear"), [], "the script said it wrote nothing")

    def test_a_listener_that_moves_the_action_while_typing_stops_the_typing_and_is_origin_changed_not_success(self):
        self.page.flip_action_after = "username"
        result = self.tool()
        self.assertEqual((result["outcome"], result["code"], result["next_action"]), bf.ORIGIN_CHANGED)
        self.assertNotIn("filled", result)
        self.assertEqual(self.page.dom, {"username": USER}, "the password was never written; the identifier stays, as after any submit")
        self.assertEqual((self.page.submits, len(self.capture.scripts("clear"))), (0, 1))

    def test_a_focus_listener_that_moves_the_action_stops_the_typing_before_the_value_is_set(self):
        for kind, dom in (("password", {"username": USER}), ("username", {})):
            with self.subTest(kind=kind):
                self.setUp()
                self.page.flip_action_on_focus = kind
                result = self.tool()
                self.assertEqual((result["outcome"], result["code"]), bf.ORIGIN_CHANGED[:2])
                self.assertEqual(self.page.dom, dom, "the value of the field whose focus moved the action was never set")
                self.assertEqual(self.page.submits, 0)

    def test_a_listener_that_moves_the_action_after_the_last_field_is_origin_changed_too(self):
        self.page.flip_action_after = "password"
        result = self.tool()
        self.assertEqual((result["outcome"], result["code"]), bf.ORIGIN_CHANGED[:2])
        self.assertEqual(self.page.submits, 0)
        self.assertEqual(self.page.dom, {"username": USER}, "the password typed was cleared by the final check")

    def test_a_moved_action_and_a_failed_final_check_is_cleanup_unverified(self):
        self.page.flip_action_after = "password"
        self.page.sticky = ("password",)
        self.assertEqual(self.tool()["code"], "cleanup_unverified")

    def test_two_tabs_with_the_origin_are_ambiguous_tab_and_no_page_script_runs(self):
        def two(origin):
            raise bf.AmbiguousTab()

        self.handler = make_handler(self.core, two, lambda s: None)
        result = self.tool()
        self.assertEqual((result["outcome"], result["code"], result["next_action"]), bf.AMBIGUOUS_TAB)
        self.assertEqual(set(result), {"schema", "operation", "outcome", "code", "next_action", "observed_at"})
        self.assertEqual(self.cli.calls, [])

    def test_a_page_with_no_fields_gets_no_secret_read(self):
        self.page.fields = {"username": False, "password": False, "otp": False}  # an iframe-only or passkey-only page looks like this
        self.refused(self.tool(), bf.NO_FIELDS)
        self.assertEqual(self.cli.calls, [])

    def test_no_supervisor_or_an_unattached_page_is_browser_required(self):
        for failure in (RuntimeError("no running browser supervisor"), ImportError("no module named tools"), KeyError("x")):
            with self.subTest(failure=type(failure).__name__):
                self.capture = FakeCapture(self.page, fail=failure)
                self.handler = make_handler(self.core, self.capture, lambda s: None)
                self.refused(self.tool(), bf.BROWSER_REQUIRED)
        self.assertEqual(self.cli.calls, [])

    def test_a_handle_that_is_no_longer_valid_is_browser_required_without_reading_a_secret(self):
        self.capture.valid = False
        self.refused(self.tool(), bf.BROWSER_REQUIRED)
        self.assertEqual(self.cli.calls, [])

    def test_a_cdp_error_during_the_inspection_is_browser_required_and_its_text_is_dropped(self):
        for error in (RuntimeError("boom " + PW), TimeoutError("late " + PW)):
            with self.subTest(error=type(error).__name__):
                self.capture.errors = {"inspect": error}
                self.refused(self.tool(), bf.BROWSER_REQUIRED)
        self.capture.errors = {}
        for reply_error in ("Page.getFrameTree", "Page.createIsolatedWorld"):
            self.capture.errors = {reply_error: RuntimeError("x")}
            self.refused(self.tool(), bf.BROWSER_REQUIRED)
        self.assertEqual(self.cli.calls, [])

    def test_a_backend_error_is_the_cores_fixed_refusal_and_nothing_is_typed(self):
        from protonpass_tools.pass_cli import ProcessOutcome

        self.cli.faults["get"] = ProcessOutcome("exited", 1, b"", b"error " + PW.encode(), True)
        self.refused(self.tool(), ("unavailable", "upstream_unavailable", "contact_operator"))


class BetweenInspectionAndWrite(Browser):
    def test_a_navigation_after_the_inspection_destroys_the_context_and_nothing_is_written_but_a_cdp_error_is_unknown(self):
        self.cli.on_call = lambda verb: self.page.navigate(ORIGIN) if verb == "get" else None  # same origin, new document
        result = self.tool()  # a destroyed context and a lost answer look alike: no refusal is claimed
        self.assertEqual((result["outcome"], result["code"]), bf.UNCERTAIN[:2])
        self.assertEqual(self.page.dom, {})
        self.assertEqual(len(self.capture.scripts("write")), 1)  # the write was attempted and the host refused it
        self.assertEqual([c["executionContextId"] for c in self.capture.scripts("clear")], [2])  # the new document was read back too
        self.assertEqual(self.page.submits, 0)

    def test_a_navigation_to_another_origin_writes_nothing_either(self):
        self.cli.on_call = lambda verb: self.page.navigate("https://evil.example.invalid") if verb == "get" else None
        self.assertEqual(self.tool()["code"], "commit_unknown")
        self.assertEqual(self.page.dom, {})

    def test_the_write_script_checks_nonce_and_origin_itself_when_the_context_survives(self):
        def swap(verb):
            if verb == "get":
                self.page.origin = "https://evil.example.invalid"  # the context is not destroyed, the document is another
        self.cli.on_call = swap
        self.assertEqual(self.tool()["code"], "origin_changed")
        self.assertEqual(self.page.dom, {})
        self.page.origin = ORIGIN
        self.cli.on_call = lambda verb: setattr(self.page, "nonce", "forged") if verb == "get" else None
        self.assertEqual(self.tool()["code"], "origin_changed")
        self.assertEqual(self.page.dom, {})

    def test_a_snapshot_change_between_the_listing_and_the_get_writes_nothing(self):
        self.cli.on_call = lambda verb: self.login.update(revision=9) if verb == "get" else None
        self.refused(self.tool(), base.CHANGED)

    def test_a_vault_repointed_or_fill_switched_off_after_the_inspection_writes_nothing(self):
        self.cli.on_call = lambda verb: self.configure(work={"fill": False}) if verb == "list" else None
        self.refused(self.tool(), base.SCOPE_DENIED)

    def test_the_connection_dropping_before_the_write_is_cleanup_unverified(self):
        self.cli.on_call = lambda verb: setattr(self.capture, "valid", False) if verb == "get" else None
        result = self.tool()  # the write call was made: whether the page took it is unknown, and the handle cannot say
        self.assertEqual((result["outcome"], result["code"], result["next_action"]), bf.CLEANUP_UNVERIFIED)
        self.assertEqual(self.page.dom, {})  # the handle refused the write


class WriteFailures(Browser):
    def test_a_malformed_write_reply_is_a_refusal(self):
        original = self.capture.call

        def junk(method, params=None, **kw):
            reply = original(method, params, **kw)
            if method == "Runtime.callFunctionOn" and self.capture._kind(params) == "write":
                return {"id": 9, "result": {"result": {"type": "object", "value": {"code": "ok", "filled": "all"}}}}
            return reply

        self.capture.call = junk
        self.assertEqual(self.tool()["code"], "origin_changed")

    def test_a_page_exception_in_the_script_is_unknown_with_a_fixed_code(self):
        original = self.capture.call

        def thrown(method, params=None, **kw):
            if method == "Runtime.callFunctionOn" and self.capture._kind(params) == "write":
                self.capture.calls.append((method, params))
                return {"id": 9, "result": {"exceptionDetails": {"text": "Uncaught " + PW}, "result": {"type": "object"}}}
            return original(method, params, **kw)

        self.capture.call = thrown
        result = self.tool()  # the script may have typed before it threw
        self.assertEqual((result["outcome"], result["code"]), bf.UNCERTAIN[:2])
        self.assertNotIn(PW, self.results[-1])

    def test_nothing_the_page_could_fill_is_no_fields(self):
        self.page.fields["username"] = self.page.fields["password"] = True
        original = self.capture.call

        def vanish(method, params=None, **kw):
            if method == "Runtime.callFunctionOn" and self.capture._kind(params) == "write":
                self.capture.calls.append((method, params))
                return {"id": 9, "result": {"result": {"type": "object", "value": {"code": "ok", "filled": [], "submitted": False}}}}
            return original(method, params, **kw)

        self.capture.call = vanish
        self.assertEqual(self.tool()["code"], "no_fields")

    def test_an_unexpected_exception_inside_the_tool_is_a_fixed_receipt(self):
        class Broken:
            def call(self, operation, args):
                raise RuntimeError("EXC " + PW)

        result = json.loads(make_handler(Broken(), self.capture)({"origin": ORIGIN}))
        self.assertEqual((result["outcome"], result["code"]), ("unavailable", "capability_disabled"))
        self.assertNotIn(PW, json.dumps(result))


class WriteReplies(Browser):
    def test_a_script_that_wrote_nothing_is_not_checked_and_one_that_may_have_is(self):
        for code in ("nonce", "origin", "form"):
            with self.subTest(code=code):
                self.capture._write = lambda page, plan, code=code: {"code": code}
                result = self.tool()
                self.assertEqual((result["outcome"], result["code"]), bf.ORIGIN_CHANGED[:2])
                self.assertEqual(self.capture.scripts("clear"), [], "the script said it wrote nothing")
        self.capture._write = lambda page, plan: {"code": "action", "filled": ["username"]}
        self.assertEqual(self.tool()["code"], "origin_changed")
        self.assertEqual(len(self.capture.scripts("clear")), 1, "a script that stopped after typing is checked")

    def test_a_reply_of_the_wrong_shape_may_have_typed_and_is_checked(self):
        for count, reply in enumerate(({"code": "ok", "filled": ["username"], "submitted": "yes"},
                                       {"code": "ok", "filled": "username", "submitted": True}, {"code": "ok", "filled": ["username"]}), 1):
            with self.subTest(reply=reply):
                self.capture._write = lambda page, plan, reply=reply: reply
                self.assertEqual(self.tool()["code"], "origin_changed")
                self.assertEqual(len(self.capture.scripts("clear")), count)


class Inspection(Browser):
    GOOD = {"origin": ORIGIN, "fields": {"username": True, "password": True, "otp": False}, "form": True, "action": True}

    def test_a_reply_of_the_wrong_shape_is_browser_required_and_asks_for_nothing(self):
        for change in ({"fields": {"username": 1, "password": True, "otp": False}}, {"fields": {"username": True, "password": True}},
                       {"fields": ["username"]}, {"fields": "username"}, {"form": "yes"}, {"form": 1}, {"action": "yes"}, {"action": None}):
            with self.subTest(change=change):
                reply = dict(self.GOOD, **change)
                self.capture._inspect = lambda page, nonce, reply=reply: reply
                self.refused(self.tool(), bf.BROWSER_REQUIRED)
                self.assertEqual(self.cli.calls, [])


class Handler(unittest.TestCase):
    """``fill_login`` over a scripted Core: what the gate and the result mapping do with the answers they are given."""

    class Core:
        def __init__(self, status, fill=None):
            self.status, self.fill = status, fill

        def call(self, operation, args):
            return self.status if operation == "status" else self.fill

    def run_with(self, status, fill=None):
        capture = FakeCapture(FakePage())
        return bf.fill_login(self.Core(status, fill), {"origin": ORIGIN}, capture, lambda seconds: None), capture

    def test_a_status_that_is_not_ok_or_a_vault_without_operations_ends_the_call_before_any_tab(self):
        enabled = {"work": {"operations": {"fill": {"enabled": True}}}}
        for status, triple in (({"outcome": "unavailable", "scope": enabled}, bf.DISABLED), ({"outcome": "ok", "scope": "work"}, bf.DISABLED),
                               ({"outcome": "ok", "scope": {"work": {}}}, bf.SCOPE_DENIED),
                               ({"outcome": "ok", "scope": {"work": {"operations": {"fill": {"enabled": False}}}}}, bf.DISABLED)):
            with self.subTest(status=status):
                result, capture = self.run_with(status)
                self.assertEqual((result["outcome"], result["code"], result["next_action"]), triple)
                self.assertEqual(capture.captured, [])

    def test_candidates_come_only_with_an_ambiguity(self):
        status = {"outcome": "ok", "scope": {"work": {"operations": {"fill": {"enabled": True}}}}}
        candidates = [{"vault": "work", "item_id": "L-1"}]
        for outcome, code, kept in (("ambiguous", "none", True), ("not_found", "no_matching_login", False)):
            with self.subTest(outcome=outcome):
                result, _ = self.run_with(status, {"outcome": outcome, "code": code, "next_action": "narrow_scope", "candidates": candidates})
                self.assertEqual(("candidates" in result), kept)


if __name__ == "__main__":
    unittest.main()


class ComposedEvents(unittest.TestCase):
    def test_every_input_and_change_event_of_the_write_and_the_clean_up_crosses_shadow_roots(self):
        for script in (bf.WRITE_JS, bf.CLEAR_JS):
            events = re.findall(r"new Event\(([^)]*)\)", script)
            self.assertEqual(sorted(e.split(",")[0] for e in events), ['"change"', '"input"'])
            for event in events:
                self.assertIn("bubbles: true", event)
                self.assertIn("composed: true", event)


class CodeFieldRules(unittest.TestCase):
    """The page scripts are text here (no browser runs); what is pinned is that one rule text serves the inspection and the clean-up."""

    def test_one_predicate_text_is_pasted_into_the_inspection_and_the_clean_up(self):
        self.assertNotIn("/*CODE_RULES*/", bf.INSPECT_JS + bf.CLEAR_JS)
        for script in (bf.INSPECT_JS, bf.CLEAR_JS):
            self.assertIn(bf.CODE_RULES_JS, script)
            self.assertEqual(script.count("function nameClass("), 1)
        self.assertNotIn(bf.CODE_RULES_JS, bf.WRITE_JS)

    def test_the_clean_up_chooses_by_the_same_functions_as_the_inspection_and_tracks_every_box(self):
        secretish = bf.CLEAR_JS[bf.CLEAR_JS.index("function secretish"):bf.CLEAR_JS.index("function scan")]
        for call in ("shortCode(el)", "namedCode(el)"):
            self.assertIn(call, secretish)
            self.assertIn(call, bf.INSPECT_JS.replace(bf.CODE_RULES_JS, ""))
        self.assertNotIn("boxMember", secretish)
        self.assertIn("concat(st.boxes || [])", bf.CLEAR_JS)

    def test_the_rule_text_has_the_words_the_design_names_and_the_exclusions(self):
        for word in ("totp", "2fa", "mfa", "onetimecode", "twofactor", "verificationcode", "otpattempt", "passcode", "token", "pin", "backup", "recovery",
                     "sms", "email", "captcha", "coupon"):
            self.assertIn('"%s"' % word, bf.CODE_RULES_JS, word)
        self.assertIn("el.maxLength === -1", bf.CODE_RULES_JS)  # an absent maxlength is accepted, a long one is not
        self.assertIn("el.maxLength <= 10", bf.CODE_RULES_JS)

    def test_the_exclusions_stop_the_short_numeric_rule_too_but_not_a_declared_one_time_code(self):
        self.assertEqual(bf.CODE_RULES_JS.count("function excludedName("), 1)
        self.assertIn("if (excludedName(el)) return \"\";", bf.CODE_RULES_JS)
        self.assertIn("(hasCodeHint(el) || !excludedName(el))", bf.CODE_RULES_JS)
        self.assertEqual(bf.CODE_RULES_JS.count('"backup"'), 1)  # the list exists once, shared by both rules

    def test_a_masked_field_with_a_strong_code_name_is_not_the_password_but_a_weak_name_keeps_it_one(self):
        self.assertIn('el.type === "password" && !hasCodeHint(el) && nameClass(el) === "strong"', bf.CODE_RULES_JS)
        self.assertIn("!maskedCode(el)", bf.INSPECT_JS)

    def test_a_username_only_step_takes_a_field_by_a_whole_token_of_its_name_or_id_and_never_a_search_field(self):
        inspect = bf.INSPECT_JS.replace(bf.CODE_RULES_JS, "")
        self.assertIn('["user", "username", "login", "email", "identifier"].indexOf(w) >= 0', inspect)  # whole tokens (nameTokens), never a substring
        self.assertIn('nameTokens(a || "")', inspect)
        self.assertIn('w === "search" || w === "query" || w === "q"', inspect)
        self.assertIn("!searchLike(el) && !codeNamed(el)", inspect)  # a code-named field, e-mail codes too, is never the username
        self.assertNotIn("nameClass", inspect.split("function codeNamed")[1].split("var passwords")[0])  # nameClass leaves e-mail and SMS codes out
        self.assertIn("texts.filter(function (el) { return !searchLike(el) && (el.type", inspect)  # a search field never shadows the rule
        self.assertIn('n.localName === "search"', inspect)
        self.assertIn('getAttribute("role") || "").toLowerCase() === "search"', inspect)
        self.assertIn("n.parentNode || n.host", inspect)  # an open shadow root is crossed

    def test_the_name_rule_decides_only_when_no_declared_username_field_exists_and_one_field_matches(self):
        self.assertIn("var byName2 = named2.length ? [] : texts.filter(userByName);", bf.INSPECT_JS)
        self.assertIn("if (named2.length === 1) user = named2[0];", bf.INSPECT_JS)
        self.assertIn("else if (!named2.length && byName2.length === 1) user = byName2[0];", bf.INSPECT_JS)

    def test_the_write_script_types_nothing_unless_the_box_count_is_the_code_length(self):
        self.assertIn("g.length === plan.values[kinds[i]].length", bf.WRITE_JS)
        self.assertLess(bf.WRITE_JS.index("if (!whole()) return { code: \"form\" };"), bf.WRITE_JS.index("setter.call(el"))

    def test_one_time_code_fields_that_belong_to_a_row_of_boxes_select_the_row(self):
        self.assertIn("groups.filter(function (g) { return g.some(function (el) { return coded.indexOf(el) >= 0; }); })", bf.INSPECT_JS)
        self.assertIn("else if (coded.length === 1) otp = coded[0];", bf.INSPECT_JS)
        self.assertIn("coded.every(function (el) { return own[0].indexOf(el) >= 0; })", bf.INSPECT_JS)

    def test_the_clean_up_never_takes_an_untracked_field_for_a_box_by_its_shape(self):
        self.assertNotIn("boxMember(el)", bf.CLEAR_JS.replace(bf.CODE_RULES_JS, ""))
