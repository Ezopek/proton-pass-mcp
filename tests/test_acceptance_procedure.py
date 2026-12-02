"""The scripted parts of the acceptance procedure against the real server, the real CDP client, a fake browser and the fake community CLI.

Each scenario is the one a step of docs/ACCEPTANCE.md stages on the synthetic site; the receipt must be one the table in
``acceptance/expect.py`` (which the document is checked against) lists for that step. A7 runs the driver with two in-process sessions.
HARNESS ONLY: no browser, no JavaScript, no network, no process; the real scripts' behaviour in a browser is not shown here.
"""

import contextlib
import io
import json
import os
import threading
import unittest

import server
from acceptance import PORT, cli, parallel
from acceptance.expect import EXPECT
from protonpass_tools import cdp
from tests import test_fill as fill_base
from tests import test_login as base
from tests.support.fake_cdp import FakeBrowser, FakePage

ORIGIN, PW, TWO = base.ORIGIN, base.PW, "https://two.example.invalid"


class Scenario(base.LoginCase):
    def expect(self, step, result):
        self.assertIn((result["outcome"], result["code"]), EXPECT[step], result)

    def nothing_typed(self):
        self.assertEqual(self.page.dom, {})
        self.assertEqual(self.written(), [])
        self.assertEqual(self.page.submits, 0)

    def test_T2_a_plain_form_is_filled_by_the_tool_in_one_call(self):
        self.page.on_submit = lambda page: page.navigate(ORIGIN)
        self.expect("T2", self.call_login())

    def test_T4_a_tab_that_left_the_origin_before_the_call_is_browser_required(self):
        self.page.navigate("https://elsewhere.example.invalid")
        self.expect("T4", self.call_login())
        self.nothing_typed()

    def test_T4_a_tab_that_leaves_between_the_inspection_and_the_write_is_origin_changed(self):
        self.browser.on_attach = lambda sid, capture: self.page.navigate("https://elsewhere.example.invalid")
        self.expect("T4", self.call_login())
        self.nothing_typed()

    def test_T4_an_origin_with_a_tab_and_no_saved_login_finds_none(self):
        other = "https://nobody.example.invalid"
        self.browser.add_tab(FakePage(other))
        self.expect("T4-other-origin", self.call_login({"origin": other}))
        self.nothing_typed()

    def test_T5_two_tabs_with_the_origin_are_ambiguous_tab_and_one_tab_works(self):
        extra = self.browser.add_tab(FakePage(ORIGIN))
        self.expect("T5", self.call_login())
        self.nothing_typed()
        self.browser.tabs.remove(extra)
        self.page.on_submit = lambda page: page.navigate(ORIGIN)
        self.expect("T2", self.call_login())

    def test_T5_two_saved_logins_are_ambiguous_and_a_second_call_names_one(self):
        self.cli.add_item(fill_base.fill_login("S-1", "L-3", name="Second work login", urls=[ORIGIN], password="second-password"))
        self.configure(work={"fill": True, "fill_otp": True, "titles": True})  # as the acceptance configuration has it
        result = self.call_login()
        self.expect("T5-items", result)
        self.assertEqual([(c["item_id"], c["title"]) for c in result["candidates"]],
                         [("L-1", "Synthetic login"), ("L-3", "Second work login")])
        self.nothing_typed()
        self.page.on_submit = lambda page: page.navigate(ORIGIN)
        self.expect("T2", self.call_login({"origin": ORIGIN, "item_id": "L-3", "item_title": "Second work login"}))

    def test_T10_a_form_with_a_code_field_is_filled_with_fill_otp_and_refused_without_it(self):
        self.page.fields = {"username": True, "password": True, "otp": True}
        self.page.on_submit = lambda page: page.navigate(ORIGIN)
        result = self.call_login()
        self.expect("T10-otp", result)
        self.assertEqual(result["filled"], ["username", "password", "otp"])
        self.page.fields = {"username": True, "password": True, "otp": True}
        self.configure(work={"fill": True})  # the step turns fill_otp off in the configuration file; the next call reads it
        writes = len(self.written())
        self.expect("T10-otp-off", self.call_login())
        self.assertEqual(len(self.written()), writes)

    def test_T11_a_form_that_posts_to_another_origin_is_refused_and_nothing_is_written(self):
        self.page.action_same = False
        self.expect("T11", self.call_login())
        self.nothing_typed()
        self.assertEqual(self.cli.calls, [])

    # -- T13: pages without a form (the table of the step names each row) ----------------------------------------------------------------
    def formless(self, **flags):
        self.configure(work=dict({"fill": True, "fill_otp": True, "titles": True, "fill_formless": True}, **flags))
        self.page.has_form, self.page.formless = False, True
        self.page.on_submit = lambda page: page.navigate(ORIGIN)

    def test_T13_a_page_without_a_form_is_submitted_by_its_one_button_or_by_a_trusted_enter(self):
        self.formless()
        result = self.call_login()
        self.expect("T13", result)
        self.assertEqual((result["filled"], self.page.submits, self.page.enters), (["username", "password"], 1, 0))
        self.page.navigate(ORIGIN)
        self.page.button = False
        result = self.call_login()
        self.expect("T13", result)
        self.assertEqual((result["submitted"], self.page.submits, self.page.enters), (True, 2, 1))

    def test_T13_with_fill_formless_off_nothing_is_read_or_typed(self):
        self.formless(fill_formless=False)
        self.expect("T13-off", self.call_login())
        self.nothing_typed()
        self.assertNotIn("get", self.cli.verbs)

    def test_T13_a_page_half_in_a_form_is_form_not_submittable(self):
        self.formless()
        self.page.formless = False
        self.expect("T13-off", self.call_login())
        self.nothing_typed()

    def test_T13_a_field_that_gains_a_foreign_form_while_typed_is_origin_changed(self):
        self.formless()
        self.page.flip_action_after = "username"
        self.expect("T13-denied", self.call_login())
        self.assertEqual((self.page.submits, self.page.enters, self.page.dom), (0, 0, {"username": fill_base.USER}))

    def test_T13_a_code_step_without_a_form_needs_fill_otp(self):
        self.formless(fill_otp=False)
        self.page.fields = {"username": False, "password": False, "otp": True}
        self.expect("T13-otp-off", self.call_login())
        self.nothing_typed()


def stat_mode(path):
    return os.stat(path).st_mode & 0o777


class InProcessSession:
    """What ``acceptance.process.ServerSession`` is over pipes, over ``server.Server.handle``."""

    def __init__(self, srv):
        self.srv = srv
        self.next_id = 0

    def rpc(self, method, params=None):
        self.next_id += 1
        reply = self.srv.handle(json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params or {}}).encode())
        return reply

    def initialize(self):
        self.rpc("initialize", {"protocolVersion": "2025-06-18"})

    def call(self, tool, arguments):
        return json.loads(self.rpc("tools/call", {"name": tool, "arguments": arguments})["result"]["content"][0]["text"])

    def close(self):
        pass


class ParallelLogins(base.LoginCase):
    def setUp(self):
        super().setUp()
        self.tab2_browser = FakeBrowser()
        self.page2 = self.tab2_browser.add_tab(FakePage(TWO))["page"]
        self.audit2 = os.path.join(self.tmp, "state2", "audit.jsonl")
        self.server2 = server.Server(self.new_core(self.cli), self.audit2, cdp.make_open_page(connector=self.tab2_browser.connect))
        for page, origin in ((self.page, ORIGIN), (self.page2, TWO)):
            page.on_submit = lambda p, o=origin: p.navigate(o)
        self.round = 1
        self.barrier = threading.Barrier(2, timeout=10)

        def inside_the_backend(verb):  # both sessions must be in the backend at once in round 1, or the barrier breaks and a call fails
            if verb == "get" and self.round == 1:
                self.barrier.wait()
        self.cli.on_call = inside_the_backend

    def reset_pages(self):
        self.round = 2

    def sessions(self):
        return [InProcessSession(self.server), InProcessSession(self.server2)]

    def test_two_overlapping_logins_and_a_sequential_round_all_finish_ok(self):
        result = parallel.run(self.sessions(), [ORIGIN, TWO], self.reset_pages)
        self.assertTrue(result["pass"], result)
        self.assertEqual([(r["outcome"], r["code"]) for r in result["round1"] + result["round2"]], [("ok", "none")] * 4)
        self.assertEqual([r["filled"] for r in result["round1"]], [["username", "password"]] * 2)
        self.assertEqual(self.barrier.n_waiting, 0)
        for path in (self.audit_path, self.audit2):
            with open(path, encoding="utf-8") as handle:
                self.assertEqual([json.loads(line)["outcome"] for line in handle], ["ok", "ok"])

    def test_the_summary_holds_outcome_code_and_item_id_and_no_value(self):
        text = json.dumps(parallel.summary(parallel.run(self.sessions(), [ORIGIN, TWO], self.reset_pages)))
        self.assertNotIn(PW, text)
        self.assertEqual(json.loads(text)["round1"], [{"outcome": "ok", "code": "none", "item_id": "L-1"}] * 2)

    def test_a_receipt_that_is_not_ok_fails_the_run(self):
        self.tab2_browser.tabs.clear()  # session two has no tab: browser_required in both rounds
        self.round = 2  # nothing waits in the backend then
        result = parallel.run(self.sessions(), [ORIGIN, TWO], self.reset_pages)
        self.assertFalse(result["pass"])
        self.assertEqual([r["code"] for r in result["round1"]], ["none", "browser_required"])

    def test_a_session_that_raises_is_a_failed_call_and_does_not_hide_the_other(self):
        class Broken(InProcessSession):
            def call(self, tool, arguments):
                raise ConnectionError("the server ended without an answer")

        self.round = 2  # nothing waits in the backend
        result = parallel.run([InProcessSession(self.server), Broken(self.server2)], [ORIGIN, TWO], self.reset_pages)
        self.assertFalse(result["pass"])
        self.assertEqual([r["code"] for r in result["round1"]], ["none", "ConnectionError"])
        self.assertEqual([r["code"] for r in result["round2"]], ["none", "ConnectionError"])

    def run_command(self, attempts, *extra):
        """``acceptance parallel`` with relative paths, in-process sessions, a stub page and a stub site; returns (exit status, verdict, calls)."""
        calls = {"sessions": [], "site": []}
        sessions = iter(self.sessions())
        outer = self

        class Page(BackToForms.Page):
            def call(self, method, params, session_id=None):
                if method == "Page.navigate":
                    outer.round = 2  # the tabs are back on their forms: nothing waits in the backend any more
                return super().call(method, params, session_id)

        def session_factory(*args):
            calls["sessions"].append(args)
            return next(sessions)

        hooks = {"session_factory": session_factory, "open_page_factory": lambda endpoint: (lambda origin: Page(["complete"])),
                 "site_get": lambda path, port: attempts, "site_reset": lambda port: calls["site"].append(port)}
        here = os.getcwd()
        os.chdir(self.tmp)
        self.addCleanup(os.chdir, here)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = cli.main(["parallel", "--config", "rel/test-config.json", "--work-dir", "rel/work", "--cdp-endpoint", "127.0.0.1:9",
                               "--origin", ORIGIN, "--origin", TWO, *extra], hooks=hooks)
        return status, json.loads(out.getvalue()), calls

    def test_the_command_hands_each_server_absolute_paths_resets_the_site_and_exits_0_on_a_pass(self):
        ok = {"step": "login", "authenticated": True}
        status, verdict, calls = self.run_command([ok] * 4)
        self.assertEqual(status, 0, verdict)
        self.assertEqual(calls["site"], [PORT])
        self.assertEqual(calls["sessions"], [(os.path.join(self.tmp, "rel", "test-config.json"), os.path.join(self.tmp, "rel", "work", "audit-%d.jsonl" % i),
                                              "127.0.0.1:9", os.path.join(self.tmp, "rel", "work")) for i in range(2)])
        self.assertTrue(verdict["passed"] and verdict["site_authenticated_all"])
        self.assertEqual(verdict["round1"], [{"outcome": "ok", "code": "none", "item_id": "L-1"}] * 2)
        self.assertNotIn(PW, json.dumps(verdict))
        self.assertEqual(stat_mode(os.path.join(self.tmp, "rel", "work")), 0o700)

    def test_the_command_exits_1_when_the_site_did_not_accept_every_login(self):
        status, verdict, _ = self.run_command([{"step": "login", "authenticated": True}] * 3)
        self.assertEqual(status, 1)
        self.assertEqual((verdict["passed"], verdict["site_authenticated_all"]), (False, False))

    def test_the_site_record_must_hold_every_login_accepted_and_none_failed(self):
        ok = {"step": "login", "authenticated": True}
        self.assertTrue(parallel.judge_site([ok] * 4, 4))
        self.assertFalse(parallel.judge_site([ok] * 3, 4))
        self.assertFalse(parallel.judge_site([ok] * 4 + [{"step": "login", "authenticated": False}], 4))
        self.assertTrue(parallel.judge_site([ok, {"step": "post", "authenticated": False}], 1))


class BackToForms(unittest.TestCase):
    class Page:
        page_session_id = "S-1"

        def __init__(self, states):
            self.states, self.calls, self.closed = list(states), [], 0

        def call(self, method, params, session_id=None):
            self.calls.append((method, params, session_id))
            return {"result": {"result": {"value": self.states.pop(0)}}} if method == "Runtime.evaluate" else {}

        def close(self):
            self.closed += 1

    def test_each_tab_is_navigated_to_its_form_and_awaited_until_complete(self):
        pages = {ORIGIN: self.Page(["loading", "complete"]), TWO: self.Page(["complete"])}
        naps = []
        parallel.back_to_forms([ORIGIN, TWO], pages.__getitem__, sleep=naps.append)
        self.assertEqual(pages[ORIGIN].calls[0], ("Page.navigate", {"url": ORIGIN + "/plain"}, "S-1"))
        self.assertEqual(len(pages[ORIGIN].calls), 3)
        self.assertEqual((naps, pages[ORIGIN].closed, pages[TWO].closed), ([0.2], 1, 1))

    def test_a_page_that_never_completes_is_a_timeout_and_the_handle_is_still_closed(self):
        page = self.Page(["loading"] * 100)
        ticks = iter(range(0, 1000, 5))
        with self.assertRaises(TimeoutError):
            parallel.back_to_forms([ORIGIN], lambda origin: page, sleep=lambda s: None, clock=lambda: next(ticks))
        self.assertEqual(page.closed, 1)
