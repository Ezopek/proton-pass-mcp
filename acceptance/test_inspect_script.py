"""Test of the inspection page script (``internal/fill/js/inspect.js``) in a real headless Chromium, on the pages of the synthetic site.

The second pass for a code step that opens over the old sign-in form (T17) rests on a hit test (``elementFromPoint``), which no artificial
DOM can check, so the real script (assembled as ``internal/fill/scripts.go`` does) runs in a real browser at a 1200x800 window. Skipped when no
Chromium or Chrome is found (set ``PP_TEST_BROWSER`` to point at one). Run: ``python3 -B -m unittest acceptance.test_inspect_script``."""

import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

from . import cdp, live
from .site import Site

JS = Path(__file__).resolve().parent.parent / "internal" / "fill" / "js"


def find_browser():
    given = os.environ.get("PP_TEST_BROWSER")
    if given:
        return given if os.path.exists(given) else None
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome-headless-shell"):
        found = shutil.which(name)
        if found:
            return found
    return None


def inspect_script():
    def read(name):
        return (JS / (name + ".js")).read_text(encoding="utf-8")

    return read("inspect").replace("/*CODE_RULES*/", read("coderules")).replace("/*DOM*/", read("dom"))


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


@unittest.skipUnless(find_browser(), "no Chromium or Chrome is installed")
class InspectScriptTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cdp = None
        cls.server = live.make_server(Site(), 0, threading.Lock())
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        cls.profile = tempfile.mkdtemp()
        cls.browser = subprocess.Popen(
            [find_browser(), "--headless", "--no-sandbox", "--disable-gpu", "--window-size=1200,800", "--remote-debugging-port=%d" % port,
             "--user-data-dir=" + cls.profile, "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 30
        while True:
            try:
                sock = cdp.connect_socket("127.0.0.1", port, 1)
                try:
                    version = cdp.http_get_json(sock, "127.0.0.1:%d" % port, "/json/version", time.monotonic() + 3)
                finally:
                    sock.close()
                break
            except (OSError, cdp.CdpError, TimeoutError):
                if time.monotonic() > deadline:
                    cls.tearDownClass()
                    raise
                time.sleep(0.2)
        ws = cdp.WebSocket(cdp.connect_socket("127.0.0.1", port, 3))
        path = version["webSocketDebuggerUrl"].split(str(port), 1)[1]
        ws.handshake("127.0.0.1:%d" % port, path, time.monotonic() + 5)
        cls.cdp = cdp.Cdp(ws)
        cls.script = inspect_script()

    @classmethod
    def tearDownClass(cls):
        if cls.cdp:
            cls.cdp.close()
        cls.browser.kill()
        cls.browser.wait()
        cls.server.shutdown()
        shutil.rmtree(cls.profile, ignore_errors=True)

    def inspect(self, page):
        call = self.cdp.call
        target = call("Target.createTarget", {"url": "about:blank"})["result"]["targetId"]
        session = call("Target.attachToTarget", {"targetId": target, "flatten": True})["result"]["sessionId"]
        try:
            call("Emulation.setDeviceMetricsOverride", {"width": 1200, "height": 800, "deviceScaleFactor": 1, "mobile": False}, session_id=session)
            call("Page.navigate", {"url": self.base + page}, session_id=session)
            want = "complete:/" + page.split("?")[0].strip("/")
            for _ in range(100):  # the page is complete and its script has run
                state = call("Runtime.evaluate", {"expression": "document.readyState + ':' + location.pathname"}, session_id=session)
                if state["result"]["result"].get("value", "") == want:
                    break
                time.sleep(0.1)
            time.sleep(0.2)
            reply = call("Runtime.evaluate", {"expression": "(%s)('nonce')" % self.script, "returnByValue": True}, session_id=session)
            return reply["result"]["result"]["value"]
        finally:
            call("Target.closeTarget", {"targetId": target})

    def test_pages(self):
        for page, want in EXPECTED.items():
            with self.subTest(page=page):
                got = self.inspect(page)
                fields = got["fields"]
                self.assertEqual((fields["username"], fields["password"], fields["otp"], got["form"], got["action"], got["formless"]), want,
                                 json.dumps(got))


if __name__ == "__main__":
    unittest.main()
