"""Browser login fill, handler half (browser login fill): `protonpass_fill_login` over a fake captured CDP handle and the fake community CLI.

HARNESS ONLY, synthetic data. ``tests/support/fake_cdp.py`` models one page in Python and answers by which page script it was sent; no
browser, JavaScript or host runs here, so what the real scripts do in Chromium is not shown (that is the follow-up trial).
"""

import json
import unittest
import unittest.mock

from protonpass_tools import browser_fill as bf
from protonpass_tools.core import Core
from tests import test_fill as base
from tests.support import make_config
from tests.support.fake_cdp import FakeCapture, FakePage

PW, SEED, USER, ORIGIN, CODE = base.PW, base.SEED, base.USER, base.ORIGIN, "246810"
TASK = "TASK-1"
PERMISSION_DENIED = ("denied", "permission_denied", "contact_operator")
FIELD_MISSING = ("unavailable", "field_missing", "correct_request")


def no_focus(task_id):
    """A focus that does nothing, as when the host cannot point the session at another tab."""
    return None


class Browser(base.FillCase):
    def setUp(self):
        super().setUp()
        self.page = FakePage()
        self.capture = FakeCapture(self.page)
        self.results = []
        self.sleeps = []
        self.handler = bf.make_handler(self.core, capture=self.capture, focus=no_focus, sleep=self.sleeps.append)

    def tool(self, args=None, task_id=TASK):
        kwargs = {} if task_id is None else {"task_id": task_id, "session_id": "SESSION-X", "user_task": "x"}
        raw = self.handler({} if args is None else args, **kwargs)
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
        self.assertEqual(self.capture.captured, [TASK])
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
        self.assertEqual(self.sleeps and self.sleeps[0], bf.POLL_S)

    def test_the_log_gets_the_status_gate_line_and_the_fill_line_and_no_value(self):
        self.tool()
        self.assertEqual([(line["operation"], line["outcome"]) for line in self.log_dicts()], [("status", "ok"), ("fill", "ok")])

    def test_without_a_task_id_the_default_supervisor_key_is_used(self):
        self.tool(task_id=None)
        self.assertEqual(self.capture.captured, ["default"])

    def test_a_named_item_is_used_when_it_is_a_candidate(self):
        self.cli.add_item(base.fill_login("S-1", "L-3", name="Second", urls=[ORIGIN], password="second-password"))
        self.assertEqual(self.tool()["outcome"], "ambiguous")
        result = self.tool({"vault": "work", "item_id": "L-1"})
        self.assertEqual(result["outcome"], "ok")
        self.assertEqual(self.capture.scripts("write")[0]["arguments"][0]["value"]["values"]["password"], PW)

    def test_an_ambiguity_returns_candidates_and_writes_nothing(self):
        self.cli.add_item(base.fill_login("S-1", "L-3", name="Second", urls=[ORIGIN]))
        self.refused(self.tool(), ("ambiguous", "none", "narrow_scope"))
        result = json.loads(self.results[-1])
        self.assertEqual(result["candidates"], [{"vault": "work", "item_id": "L-1"}, {"vault": "work", "item_id": "L-3"}])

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
        result = self.tool({})  # no on_submit: a wrong password or a single-page app, the same document stays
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

        self.handler = bf.make_handler(self.core, capture=self.capture, focus=no_focus, sleep=navigate_while_waiting)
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
        self.refused(self.tool(), base.NO_MATCH)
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

    def test_a_named_vault_without_fill_is_refused_before_the_page(self):
        self.refused(self.tool({"vault": "home"}), base.SCOPE_DENIED)
        self.assertEqual(self.capture.calls, [])

    def test_without_a_backend_the_tool_fails_closed_before_the_page(self):
        core = Core(host_identity=None, config_locator=self.config_path, port=None)
        handler = bf.make_handler(core, capture=self.capture, focus=no_focus, sleep=lambda s: None)
        result = json.loads(handler({}, task_id=TASK))
        self.assertEqual((result["outcome"], result["code"]), ("unavailable", "capability_disabled"))
        self.assertEqual(self.capture.calls, [])

    def test_without_a_configuration_file_it_fails_closed(self):
        self.write_config(raw="{")
        self.refused(self.tool(), ("unavailable", "capability_disabled", "inspect_capability"))
        self.assertEqual(self.capture.calls, [])

    def test_the_input_is_closed(self):
        for args in ({"url": ORIGIN}, {"selector": "#password"}, {"value": PW}, {"endpoint": "ws://x"}, {"origin": ORIGIN},
                     {"item_id": "L-1"}, {"vault": ""}, {"vault": 5}, {"vault": "work", "item_id": ""}, {"submit": True},
                     {"submit": False}, {"vault": "work", "submit": True}, [], "x", None):
            with self.subTest(args=args):
                result = json.loads(self.handler(args, task_id=TASK))
                self.assertEqual((result["outcome"], result["code"]), ("denied", "invalid_request"))
        self.assertEqual(self.capture.calls, [])

    def test_a_foreign_origin_and_a_foreign_port_find_no_login_and_never_reach_items_get(self):
        for origin in ("https://evil.example.invalid", ORIGIN + ":8443", "http://one.example.invalid", "https://one.example.invalid.evil.test"):
            with self.subTest(origin=origin):
                self.page = FakePage(origin)
                self.capture = FakeCapture(self.page)
                self.handler = bf.make_handler(self.core, capture=self.capture, focus=no_focus, sleep=lambda s: None)
                self.cli.calls.clear()
                self.refused(self.tool(), base.NO_MATCH)
                self.assertNotIn("get", self.verbs())

    def test_page_text_cannot_name_another_item_the_model_cannot_either(self):
        self.refused(self.tool({"vault": "work", "item_id": "X-1"}), base.NO_MATCH)  # an item of another vault and origin set
        self.assertNotIn("get", self.verbs())

    def test_an_opaque_origin_names_no_site(self):
        self.page.origin = "null"
        self.refused(self.tool(), base.NO_MATCH)
        self.assertEqual(self.cli.calls, [])

    def test_a_page_with_no_fields_gets_no_secret_read(self):
        self.page.fields = {"username": False, "password": False, "otp": False}  # an iframe-only or passkey-only page looks like this
        self.refused(self.tool(), bf.NO_FIELDS)
        self.assertEqual(self.cli.calls, [])

    def test_no_supervisor_or_an_unattached_page_is_browser_required(self):
        for failure in (RuntimeError("no running browser supervisor"), ImportError("no module named tools"), KeyError("x")):
            with self.subTest(failure=type(failure).__name__):
                self.capture = FakeCapture(self.page, fail=failure)
                self.handler = bf.make_handler(self.core, capture=self.capture, focus=no_focus, sleep=lambda s: None)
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

        result = json.loads(bf.make_handler(Broken(), capture=self.capture, focus=no_focus)({}, task_id=TASK))
        self.assertEqual((result["outcome"], result["code"]), ("unavailable", "capability_disabled"))
        self.assertNotIn(PW, json.dumps(result))


class Focus(Browser):
    """The model's tab: ``focus`` runs after the gate and before ``capture``, and what it switches to is what the whole call acts on."""

    def setUp(self):
        super().setUp()
        self.model_tab = self.page  # the page with the login (ORIGIN)
        self.attach_tab = FakePage("https://elsewhere.example.invalid")  # where the CDP handle was first attached
        self.capture.page = self.attach_tab
        self.focused = []
        self.at_focus = []
        self.switch = True
        self.failure = None
        self.handler = bf.make_handler(self.core, capture=self.capture, sleep=self.sleeps.append, focus=self.focus)

    def focus(self, task_id):
        self.focused.append(task_id)
        self.at_focus.append(([line["operation"] for line in self.log_dicts()], list(self.capture.captured), list(self.capture.calls)))
        if self.failure is not None:
            raise self.failure
        if self.switch:
            self.capture.page = self.model_tab

    def test_focus_runs_after_the_gate_and_before_capture_with_the_same_key(self):
        self.model_tab.on_submit = lambda page: page.navigate("https://one.example.invalid")
        self.assertEqual(self.tool()["outcome"], "ok")
        self.assertEqual(self.focused, [TASK])
        self.assertEqual(self.at_focus, [(["status"], [], [])], "the gate ran, nothing was captured or sent yet")
        self.assertEqual(self.capture.captured, [TASK])

    def test_without_a_task_id_focus_gets_the_default_key_too(self):
        self.tool(task_id=None)
        self.assertEqual((self.focused, self.capture.captured), (["default"], ["default"]))

    def test_no_focus_on_invalid_arguments_or_a_gate_refusal(self):
        self.refused(self.tool({"url": ORIGIN}), bf.INVALID_REQUEST)
        self.configure(work={"search": True})
        self.refused(self.tool(), base.SCOPE_DENIED)
        self.assertEqual(self.focused, [])
        self.assertEqual(self.capture.captured, [])

    def test_a_focus_that_switches_the_page_sends_inspection_write_and_the_final_check_there(self):
        self.model_tab.on_submit = lambda page: page.navigate("https://one.example.invalid")
        result = self.tool()
        self.assertEqual((result["outcome"], result["submitted"]), ("ok", True))
        self.assertEqual((self.model_tab.submits, self.attach_tab.submits, self.attach_tab.contexts, self.attach_tab.dom), (1, 0, 0, {}))
        self.assertEqual(len(self.capture.scripts("inspect")) + len(self.capture.scripts("write")) + len(self.capture.scripts("clear")), 3)
        self.assertEqual(self.model_tab.contexts, 2, "the inspection's world and the new document's world of the final check")

    def test_the_final_check_reads_the_new_page_too(self):
        self.model_tab.sticky = ("password",)  # written back after the clearing
        result = self.tool()
        self.assertEqual((result["outcome"], result["code"]), bf.CLEANUP_UNVERIFIED[:2])
        self.assertEqual(self.attach_tab.contexts, 0)

    def test_a_focus_with_no_effect_follows_the_path_of_today(self):
        self.switch = False  # the host found no http(s) tab, or the focus was refused: the attach-time page stays
        self.refused(self.tool(), base.NO_MATCH)
        self.assertEqual(self.focused, [TASK])
        self.assertEqual((self.attach_tab.contexts, self.model_tab.contexts), (1, 0))

    def test_a_focus_that_raises_follows_the_path_of_today_and_leaks_nothing(self):
        self.failure = RuntimeError("focus failed at https://focus.example.invalid/secret-path " + PW)
        self.refused(self.tool(), base.NO_MATCH)
        everything = " ".join(self.results) + " ".join(r.getMessage() for r in self._log_handler.records)
        for text in ("focus.example.invalid", "secret-path", "focus failed", PW):
            self.assertNotIn(text, everything)
        self.assertEqual(self.capture.captured, [TASK])

    def test_a_focus_that_returns_a_reply_with_a_url_leaks_nothing(self):
        self.focus = lambda task_id: {"ok": True, "url": "https://focus.example.invalid/path"}
        self.handler = bf.make_handler(self.core, capture=self.capture, sleep=self.sleeps.append, focus=self.focus)
        self.capture.page = self.model_tab
        self.assertEqual(self.tool()["outcome"], "ok")
        everything = " ".join(self.results) + " ".join(r.getMessage() for r in self._log_handler.records)
        self.assertNotIn("focus.example.invalid", everything)

    def test_a_focus_that_raises_does_not_stop_a_login_on_the_page_that_is_already_right(self):
        self.capture.page = self.model_tab
        self.failure = ValueError("no")
        self.assertEqual(self.tool()["outcome"], "ok")


if __name__ == "__main__":
    unittest.main()
