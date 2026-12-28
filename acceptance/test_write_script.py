"""Test of the write script (``internal/fill/js/write.js``) with the real inspection and clearing scripts in a real headless Chromium (T18).

Each page of the synthetic site is opened, inspected, written to as the host does it (an isolated world of the top frame, the promise of the
script awaited), left some time, and cleared; the assertions are on what the SERVER accepted (``Site.trace``, ``Site.attempts``: booleans only),
on the script's answer and on what is left in the fields. Skipped when no Chromium or Chrome is found; the line ``Ran 1 test`` of this module
with ``OK`` and without ``skipped`` shows that it ran. Run: ``python3 -B -m unittest acceptance.test_write_script``."""

import time
import unittest

from . import PASSWORD, USERNAME
from .browsercase import BrowserCase, script
from .site import KEY
from .totp import totp

OK = ("ok", True)
# page -> (the script's answer, the events the server saw from the page, post to the other origin's sink)
SUBMITTED = {
    # the reported layout and its variants: the code reaches the server only through the click on the button
    "/subunnamed": (OK, ["code"]),
    "/subnamed": (OK, ["code"]),
    "/submicro": (OK, ["code"]),
    "/subslow": (OK, ["code"]),
    "/subresend": (OK, ["code"]),  # "Resend" is excluded: no resend request
    "/subicon": (OK, ["signin"]),  # two candidates: requestSubmit(), the icon is not clicked
    "/subnobtn1": (OK, ["code"]),
    "/subnobtn2": (OK, ["signin"]),
    "/subformaction": (OK, ["code"]),  # the button is not clicked: the form's own action
    "/subzaloguj": (OK, ["signin"]),  # no sign-in word is needed: the only submit button
    "/subcancel": (OK, ["signin"]),  # two candidates: requestSubmit(), "Anuluj" is not clicked
    # refused: the native submission is cancelled
    "/subrerender": (OK, ["code"]),  # the button is replaced in a microtask after the input: the click is in the same turn as the choice
    "/subnever": (("blocked", "get"), []),
    "/subgetpass": (("blocked", "get"), []),
    "/subshadow": (("blocked", "get"), []),  # a form in a shadow root: its submit event is watched from the root
    "/submove": (("blocked", "origin"), []),
}
# the pages that already worked: the same result as before
KEPT = ("/plain", "/otp", "/otpstep", "/dlgotp?step=2", "/nfplain", "/nfotp")


class WriteScriptTest(BrowserCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.inspect, cls.write, cls.clear = script("inspect"), script("write"), script("clear")

    def run_in(self, session, world, source, argument):
        reply = self.cdp.call("Runtime.callFunctionOn", {"functionDeclaration": source, "executionContextId": world, "arguments": [{"value": argument}],
                                                         "returnByValue": True, "awaitPromise": True}, session_id=session)["result"]
        self.assertNotIn("exceptionDetails", reply, reply)
        return reply["result"]["value"]

    def world(self, session):
        frame = self.cdp.call("Page.getFrameTree", session_id=session)["result"]["frameTree"]["frame"]
        made = self.cdp.call("Page.createIsolatedWorld", {"frameId": frame["id"], "worldName": "write_test"}, session_id=session)
        return frame["loaderId"], made["result"]["executionContextId"]

    def attempt(self, page):
        """What the three scripts do on the page: (the write answer, the events of the T18 pages, attempts, what is left in the secret fields)."""
        self.site.trace.clear()
        self.site.attempts.clear()
        target, session = self.open_page(page)
        try:
            loader, world = self.world(session)
            found = self.run_in(session, world, self.inspect, "nonce")
            have = found["fields"]
            values = {kind: value for kind, value in (("username", USERNAME), ("password", PASSWORD), ("otp", totp(KEY, time.time()))) if have[kind]}
            answer = self.run_in(session, world, self.write, {"nonce": "nonce", "origin": found["origin"], "values": values})
            time.sleep(1.0)  # the page's own request, or the navigation, is over
            loader_now, world_now = self.world(session)
            self.run_in(session, world_now, self.clear, {"nonce": "nonce"})
            left = self.cdp.call("Runtime.evaluate", {"expression": "(function walk(root) { return Array.from(root.querySelectorAll('*')).map(function (e) {"
                                 "var own = e.localName === 'input' && e.name !== 'username' && e.type !== 'hidden' ? e.value : '';"
                                 "return own + (e.shadowRoot ? walk(e.shadowRoot) : ''); }).join(''); })(document)",
                                 "returnByValue": True}, session_id=session)["result"]["result"]["value"]
            return answer, [e["event"] for e in self.site.trace], list(self.site.attempts), left
        finally:
            self.cdp.call("Target.closeTarget", {"targetId": target})

    def test_the_new_pages(self):
        for page, (want, events) in SUBMITTED.items():
            with self.subTest(page=page):
                answer, got, attempts, left = self.attempt(page)
                if want == OK:
                    self.assertEqual((answer["code"], answer["submitted"]), want, answer)
                else:
                    self.assertEqual((answer["code"], answer.get("reason")), want, answer)
                    self.assertNotIn("submitted", answer)
                self.assertEqual(got, events)  # in particular: no request had a value in its URL, no resend, no icon, no "Anuluj"
                self.assertEqual(len([a for a in attempts if a["variant"] == "sink"]), 0)  # nothing went to the other origin
                self.assertEqual(left, "")  # no password and no code is left in the page

    def test_the_pages_that_worked_before_work_as_before(self):
        for page in KEPT:
            with self.subTest(page=page):
                answer, got, attempts, left = self.attempt(page)
                self.assertEqual((answer["code"], answer["submitted"], answer["enter"]), ("ok", True, False), answer)
                self.assertTrue(any(a["authenticated"] for a in attempts), attempts)  # the server accepted the sign-in
                self.assertEqual((got, left), ([], ""))


if __name__ == "__main__":
    unittest.main()
