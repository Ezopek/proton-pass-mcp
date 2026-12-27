"""A real headless Chromium and the synthetic site, for the tests of the page scripts (``internal/fill/js``) that need a hit test, a real event
loop or a real navigation, which no artificial DOM gives. Skipped when no Chromium or Chrome is found (set ``PP_TEST_BROWSER`` to point at one)."""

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


def script(name):
    """The page script as ``internal/fill/scripts.go`` assembles it."""

    def read(part):
        return (JS / (part + ".js")).read_text(encoding="utf-8")

    return read(name).replace("/*CODE_RULES*/", read("coderules")).replace("/*DOM*/", read("dom"))


@unittest.skipUnless(find_browser(), "no Chromium or Chrome is installed")
class BrowserCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cdp = None
        cls.site = Site()
        cls.server = live.make_server(cls.site, 0, threading.Lock())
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

    @classmethod
    def tearDownClass(cls):
        if cls.cdp:
            cls.cdp.close()
        cls.browser.kill()
        cls.browser.wait()
        cls.server.shutdown()
        shutil.rmtree(cls.profile, ignore_errors=True)

    def open_page(self, page):
        """A new target at ``page`` once its document is complete and its script has run: (target id, session id)."""
        call = self.cdp.call
        target = call("Target.createTarget", {"url": "about:blank"})["result"]["targetId"]
        session = call("Target.attachToTarget", {"targetId": target, "flatten": True})["result"]["sessionId"]
        call("Emulation.setDeviceMetricsOverride", {"width": 1200, "height": 800, "deviceScaleFactor": 1, "mobile": False}, session_id=session)
        call("Page.navigate", {"url": self.base + page}, session_id=session)
        want = "complete:/" + page.split("?")[0].strip("/")
        for _ in range(100):
            state = call("Runtime.evaluate", {"expression": "document.readyState + ':' + location.pathname"}, session_id=session)
            if state["result"]["result"].get("value", "") == want:
                break
            time.sleep(0.1)
        time.sleep(0.2)
        return target, session
