"""Test of the inspection page script (``internal/fill/js/inspect.js``) in a real headless Chromium, on the pages of the synthetic site.

The second pass for a code step that opens over the old sign-in form (T17) rests on a hit test (``elementFromPoint``), which no artificial
DOM can check, so the real script (assembled as ``internal/fill/scripts.go`` does) runs in a real browser at a 1200x800 window. Skipped when no
Chromium or Chrome is found (set ``PP_TEST_BROWSER`` to point at one). Run: ``python3 -B -m unittest acceptance.test_inspect_script``."""

import json
import unittest

from .browsercase import BrowserCase, script


# page -> (username, password, otp, form, action, formless): what the inspection reports. The first group is the code step over the old form.
EXPECTED = {
    "/dlgotp?step=2": (False, False, True, True, True, False),
    "/dlgmarks?step=2": (False, False, True, True, True, False),
    "/dlgnative?step=2": (False, False, True, True, True, False),
    "/dlgkeep?step=2": (False, False, True, True, True, False),
    "/dlgcross?step=2": (False, False, True, True, False, False),
    "/dlgnosign": (True, True, True, False, True, False),  # two forms, no mark and no cover: refused
    "/dlgnews": (True, True, False, True, True, False),  # a newsletter modal over a plain sign-in: the sign-in form stays
    # unchanged by the second pass
    "/otpstep": (False, False, True, True, True, False),
    "/plain": (True, True, False, True, True, False),
    "/otp": (True, True, True, True, True, False),
    "/nfplain": (True, True, False, False, True, True),
    "/nfotp": (False, False, True, False, True, True),
    "/nfmixed": (True, True, False, False, True, False),  # still refused
}


class InspectScriptTest(BrowserCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.script = script("inspect")

    def inspect(self, page):
        target, session = self.open_page(page)
        try:
            reply = self.cdp.call("Runtime.evaluate", {"expression": "(%s)('nonce')" % self.script, "returnByValue": True}, session_id=session)
            return reply["result"]["result"]["value"]
        finally:
            self.cdp.call("Target.closeTarget", {"targetId": target})

    def test_pages(self):
        for page, want in EXPECTED.items():
            with self.subTest(page=page):
                got = self.inspect(page)
                fields = got["fields"]
                self.assertEqual((fields["username"], fields["password"], fields["otp"], got["form"], got["action"], got["formless"]), want,
                                 json.dumps(got))


if __name__ == "__main__":
    unittest.main()
