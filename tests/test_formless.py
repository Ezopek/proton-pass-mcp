"""Pages whose fields sit in no ``<form>``: the per-vault ``fill_formless`` flag in the Core and the click-or-Enter submit of ``login``.

HARNESS: no browser and no JavaScript run here (the page is the Python model of ``tests.support.fake_cdp``); the page scripts are pinned as text.
Synthetic data only.
"""

import time
import types
import unittest
from unittest import mock

from protonpass_tools import browser_fill as bf
from tests import test_fill as base
from tests import test_login as login
from tests.support.fake_cdp import FakePage

ORIGIN, PW, USER = base.ORIGIN, base.PW, base.USER
FORM_NOT_SUBMITTABLE = ("denied", "form_not_submittable", "none")
FLAGS = {"fill": True, "fill_otp": True, "titles": True, "fill_formless": True}


class CoreFlag(base.FillCase):
    def triple(self, receipt):
        return (receipt["outcome"], receipt["code"], receipt["next_action"])

    def test_a_page_without_a_form_is_refused_before_the_item_is_read_when_the_flag_is_off(self):
        receipt = self.fill(formless=True)
        self.assertEqual(self.triple(receipt), FORM_NOT_SUBMITTABLE)
        self.assertNotIn("credentials", receipt)
        self.assertEqual(self.verbs(), ["vaults", "list"])  # the listing chose the vault; no `items get`, no `items totp`

    def test_the_same_page_is_filled_when_the_flag_is_on_and_a_page_with_a_form_never_needs_it(self):
        self.configure(work=FLAGS)
        self.assertEqual(self.fill(formless=True)["credentials"], {"username": USER, "password": PW})
        self.configure(work={"fill": True})
        self.assertEqual(self.fill()["outcome"], "ok")

    def test_a_code_step_without_a_form_needs_both_flags_and_the_code_refusal_still_comes_first(self):
        self.configure(work={"fill": True, "fill_formless": True})
        self.assertEqual(self.triple(self.fill(username=False, password=False, otp=True, formless=True)), PERMISSION_DENIED)
        self.assertNotIn("get", self.verbs())

    def test_the_flag_does_nothing_without_fill(self):
        self.configure(work={"fill_formless": True})
        self.assertEqual(self.fill(formless=True)["code"], "scope_denied")
        self.assertEqual(self.cli.calls, [])

    def test_the_flag_switched_off_after_the_selection_returns_nothing(self):
        self.configure(work=FLAGS)

        def hook(verb):
            if verb == "get":
                self.configure(work={"fill": True, "fill_otp": True, "titles": True})
        self.cli.on_call = hook
        receipt = self.fill(formless=True)
        self.assertEqual((receipt["outcome"], receipt["code"]), ("denied", "scope_denied"))
        self.assertNotIn("credentials", receipt)

    def test_the_request_field_is_a_boolean(self):
        self.assertEqual(self.fill(formless="yes")["code"], "invalid_request")
        self.assertEqual(self.cli.calls, [])

    def test_status_reports_the_flag_like_the_other_scopes(self):
        self.assertNotIn("fill.formless", self.core.call("status", {})["scope"]["work"]["operations"])
        self.configure(work=FLAGS)
        scope = self.core.call("status", {})["scope"]
        self.assertEqual(scope["work"]["operations"]["fill.formless"], {"enabled": True, "reason_required": False})
        self.configure(work={"fill_formless": True})
        self.assertEqual(self.core.call("status", {})["scope"]["work"]["operations"], {})

    def test_a_non_boolean_flag_makes_the_configuration_unusable(self):
        self.write_config(base.make_config({"work": base.vault("V-1", "S-1", fill=True, fill_formless="yes")}, session=base.SESSION))
        self.assertEqual(self.fill()["code"], "capability_disabled")


PERMISSION_DENIED = base.PERMISSION_DENIED


class Formless(login.LoginCase):
    """``login`` on a page without a form, through the whole stack."""

    def setUp(self):
        super().setUp()
        self.configure(work=FLAGS)
        self.page.has_form, self.page.formless = False, True
        self.page.on_submit = lambda page: page.navigate(ORIGIN)

    def keys(self):
        return [(m, p.get("type")) for capture in self.browser.sessions.values() for m, p in capture.calls if m == "Input.dispatchKeyEvent"]

    def test_the_one_button_is_clicked_and_no_key_is_sent(self):
        result = self.call_login()
        self.assertEqual((result["outcome"], result["code"], result["filled"], result["submitted"]), ("ok", "none", ["username", "password"], True))
        self.assertEqual((self.page.submits, self.page.enters, self.keys()), (1, 0, []))

    def test_without_one_button_a_trusted_enter_is_sent_on_the_last_field_and_that_is_the_only_submit(self):
        self.page.button = False
        result = self.call_login()
        self.assertEqual((result["outcome"], result["filled"], result["submitted"]), ("ok", ["username", "password"], True))
        self.assertEqual((self.page.submits, self.page.enters), (1, 1))
        self.assertEqual(self.keys(), [("Input.dispatchKeyEvent", "keyDown"), ("Input.dispatchKeyEvent", "keyUp")])
        sent = [p for capture in self.browser.sessions.values() for m, p in capture.calls if m == "Input.dispatchKeyEvent"]
        self.assertEqual((sent[0]["key"], sent[0]["code"], sent[0]["windowsVirtualKeyCode"], sent[0]["text"]), ("Enter", "Enter", 13, "\r"))
        self.assertNotIn("text", sent[1])

    def test_the_enter_is_not_sent_when_the_write_call_has_used_its_time(self):
        self.page.button = False
        clock = iter([100.0, 100.0 + bf.WRITE_TIMEOUT_S + 0.1] + [200.0] * 20)
        with mock.patch.object(bf, "time", types.SimpleNamespace(monotonic=lambda: next(clock), strftime=time.strftime, gmtime=time.gmtime)):
            result = self.call_login()
        self.assertEqual((result["outcome"], result["filled"], result["submitted"]), ("ok", ["username", "password"], False))
        self.assertEqual((self.keys(), self.page.enters), ([], 0))
        self.assertEqual(len(self.browser.session_scripts("clear")), 1, "the clean-up ran")

    def test_a_lost_enter_is_commit_unknown_and_the_clean_up_runs(self):
        self.page.button = False
        self.browser.on_attach = lambda sid, capture: capture.errors.update({"Input.dispatchKeyEvent": RuntimeError("gone")})
        result = self.call_login()
        self.assertEqual((result["outcome"], result["code"]), ("uncertain_write", "commit_unknown"))
        self.assertEqual(len(self.browser.session_scripts("clear")), 1)

    def test_with_the_flag_off_nothing_is_read_or_typed_and_no_key_is_sent(self):
        self.configure(work={"fill": True, "fill_otp": True, "titles": True})
        self.refused(self.call_login(), FORM_NOT_SUBMITTABLE)
        self.assertNotIn("get", self.verbs())
        self.assertEqual(self.keys(), [])

    def test_a_page_with_fields_both_in_a_form_and_outside_it_is_form_not_submittable_with_the_flag_on(self):
        self.page.formless = False  # the inspection found fields in no one form and not all without a form
        self.refused(self.call_login(), FORM_NOT_SUBMITTABLE)
        self.assertNotIn("get", self.verbs())

    def test_a_field_that_gains_a_form_while_typing_ends_origin_changed_without_a_click_or_a_key(self):
        for button in (True, False):
            with self.subTest(button=button):
                self.page.navigate(ORIGIN)
                self.page.button, self.page.action_same, self.page.flip_action_after = button, True, "username"
                result = self.call_login()
                self.assertEqual((result["outcome"], result["code"]), ("denied", "origin_changed"))
                self.assertEqual((self.page.submits, self.keys()), (0, []))
                self.assertEqual(self.page.dom, {"username": USER})  # the password is never typed

    def test_a_code_step_without_a_form_keeps_the_fill_otp_refusal_before_any_read(self):
        self.configure(work={"fill": True, "fill_formless": True})
        self.page.fields = {"username": False, "password": False, "otp": True}
        self.refused(self.call_login(), PERMISSION_DENIED)
        self.assertNotIn("get", self.verbs())
        self.assertNotIn("totp", self.verbs())

    def test_the_clean_up_runs_after_an_enter_on_a_page_that_stays(self):
        self.page.button = False
        self.page.on_submit = None  # a single-page app: the document does not change
        result = self.call_login()
        self.assertEqual((result["outcome"], result["submitted"]), ("ok", True))
        self.assertEqual(self.page.dom, {"username": USER}, "the password was cleared; the identifier stays")

    def test_the_results_and_the_audit_hold_no_value_after_an_enter(self):
        self.page.button = False
        self.call_login()  # tearDown scans every answer, the audit and the log for each value


class PageScripts(unittest.TestCase):
    """The scripts are text here; their behaviour on real DOM shapes is the acceptance run T13."""

    def test_the_owner_of_a_field_is_read_through_the_prototype_getter_never_as_el_form(self):
        for script in (bf.INSPECT_JS, bf.WRITE_JS):
            self.assertIn('Object.getOwnPropertyDescriptor(tag === "input" ? HTMLInputElement.prototype : HTMLButtonElement.prototype, "form").get.call(el)', script)
            self.assertNotRegex(script.replace("(not el.form)", ""), r"\b(el|pass|found\[0\]|groups\[0\]\[0\])\.form\b")

    def test_the_write_script_checks_for_an_owner_before_each_field_and_before_the_click(self):
        write = bf.WRITE_JS
        self.assertIn("if (formless) return groups.every(", write)
        self.assertLess(write.index("if (!sameAction()) { moved = true; return; }"), write.index("setter.call(el"))
        self.assertLess(write.index("usable(st.button)"), write.index("st.button.click()"))

    def test_an_excluded_word_removes_a_control_before_the_explicit_submit_rule(self):
        find = bf.INSPECT_JS[bf.INSPECT_JS.index("function findButton"):]
        self.assertLess(find.index("!wordsOf(c).some(inList(EXCLUDED))"), find.index('=== "submit"'))

    def test_the_button_words_are_english_only_and_whole_words(self):
        for word in ("login", "signin", "continue", "next", "verify", "confirm", "google", "register", "forgot", "show", "hide", "delete"):
            self.assertIn('"%s"' % word, bf.INSPECT_JS)
        for word in ("zaloguj", "dalej", "potwierd", "kontynuuj", "anuluj", "wstecz"):
            self.assertNotIn(word, bf.INSPECT_JS.lower())
        self.assertNotIn("indexOf(w) >= 0 &&", "")  # words are compared whole
        self.assertIn("function inList(list) { return function (w) { return list.indexOf(w) >= 0; }; }", bf.INSPECT_JS)


if __name__ == "__main__":
    unittest.main()
