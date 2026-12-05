"""Route B of the CDP client: the browser found through the DevToolsActivePort file. Synthetic files in a temporary directory and the
in-memory DevTools endpoint of tests/support/fake_cdp.py; no socket exists in this suite."""

import os
import tempfile
import unittest
import unittest.mock

from protonpass_tools import cdp
from tests.support.fake_cdp import BROWSER_PATH, FakeBrowser, FakePage

ORIGIN = "https://one.example.invalid"


class ActivePort(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.browser = FakeBrowser()
        self.browser.add_tab(FakePage(ORIGIN))

    def write(self, text, directory=None):
        with open(os.path.join(directory or self.dir.name, "DevToolsActivePort"), "w") as handle:
            handle.write(text)

    def open_page(self):
        return cdp.make_open_page(connector=self.browser.connect, user_data_dir=self.dir.name)(ORIGIN)

    def test_a_valid_file_connects_straight_to_the_websocket_without_json_version(self):
        self.write("9333\n%s\n" % BROWSER_PATH)
        handle = self.open_page()
        self.assertEqual(handle.page_session_id, "SESSION-1")
        self.assertEqual([path for path, _ in self.browser.requests], [BROWSER_PATH])
        self.assertEqual(self.browser.sockets[0].address[:2], ("127.0.0.1", 9333))
        self.assertEqual(self.browser.requests[0][1]["host"], "127.0.0.1:9333")

    def test_the_file_is_read_from_the_top_level_not_from_default(self):
        os.mkdir(os.path.join(self.dir.name, "Default"))
        self.write("9333\n%s\n" % BROWSER_PATH, os.path.join(self.dir.name, "Default"))
        self.open_page()
        self.assertEqual([path for path, _ in self.browser.requests][0], "/json/version", "fell back to the default endpoint")
        self.assertEqual(self.browser.sockets[0].address[:2], ("127.0.0.1", 9222))

    def test_a_missing_file_falls_back_to_the_default_endpoint(self):
        self.open_page()
        self.assertEqual([path for path, _ in self.browser.requests], ["/json/version", BROWSER_PATH])
        self.assertEqual(self.browser.sockets[0].address[:2], ("127.0.0.1", 9222))

    def test_the_host_is_always_loopback_whatever_the_file_says(self):
        self.write("9333\n%s\nevil.example.invalid:1\n" % BROWSER_PATH)
        self.open_page()
        self.assertTrue(all(sock.address[0] == "127.0.0.1" for sock in self.browser.sockets))
        self.write("9333\nws://evil.example.invalid/devtools/browser/x\n")
        with self.assertRaises(cdp.CdpError):
            self.open_page()

    def test_a_wrong_port_or_path_fails_and_never_falls_back(self):
        for text in ("", "9333", "0\n%s" % BROWSER_PATH, "65536\n%s" % BROWSER_PATH, "x\n%s" % BROWSER_PATH, "-1\n%s" % BROWSER_PATH,
                     "9333\n/devtools/browser/", "9333\n/devtools/page/abc", "9333\n/devtools/browser/a/b", "9333\n/json/version"):
            with self.subTest(text=text):
                self.write(text)
                with self.assertRaises(cdp.CdpError):
                    self.open_page()
        self.assertEqual(self.browser.sockets, [])

    def test_a_refused_connection_or_a_denied_handshake_fails(self):
        self.write("9333\n%s\n" % BROWSER_PATH)
        self.browser.refuse_connect = ConnectionRefusedError()
        with self.assertRaises(ConnectionRefusedError):
            self.open_page()
        self.browser.refuse_connect = None
        self.browser.status = "403 Forbidden"
        with self.assertRaises(cdp.CdpError):
            self.open_page()
        self.assertEqual(self.browser.close_count(), 1, "the socket of the denied handshake is closed")

    def test_no_click_times_out(self):
        self.write("9333\n%s\n" % BROWSER_PATH)
        self.browser.hang = True
        original = cdp.APPROVAL_TIMEOUT_S
        cdp.APPROVAL_TIMEOUT_S = 0.05
        self.addCleanup(setattr, cdp, "APPROVAL_TIMEOUT_S", original)
        with self.assertRaises(TimeoutError):
            self.open_page()

    def test_only_the_file_path_has_the_long_handshake(self):
        self.assertGreater(cdp.APPROVAL_TIMEOUT_S, cdp.CONNECT_TIMEOUT_S)
        self.assertEqual(cdp.CONNECT_TIMEOUT_S, 3.0)
        self.write("9333\n%s\n" % BROWSER_PATH)
        self.open_page()
        self.assertEqual(self.browser.sockets[0].address[2], cdp.CONNECT_TIMEOUT_S, "the connect limit is unchanged")

    def test_default_directories(self):
        self.assertEqual(cdp.default_user_data_dir("linux", {}, "/h"), "/h/.config/google-chrome")
        self.assertEqual(cdp.default_user_data_dir("darwin", {}, "/h"), "/h/Library/Application Support/Google/Chrome")
        self.assertEqual(cdp.default_user_data_dir("win32", {"LOCALAPPDATA": "C:\\L"}, "/h"), os.path.join("C:\\L", "Google", "Chrome", "User Data"))
        self.assertIsNone(cdp.default_user_data_dir("win32", {}, "/h"))


class Options(unittest.TestCase):
    def test_the_two_options_exclude_each_other(self):
        import io
        import server
        with self.assertRaises(SystemExit), unittest.mock.patch("sys.stderr", io.StringIO()):
            server.main(["--cdp-endpoint", "127.0.0.1:9222", "--browser-user-data-dir", "/x"], stdin=io.BytesIO(), stdout=io.BytesIO())

    def test_an_explicit_endpoint_never_reads_the_file(self):
        import io
        import server
        with unittest.mock.patch.object(server, "make_open_page") as make, unittest.mock.patch.object(server, "serve"):
            server.main(["--cdp-endpoint", "127.0.0.1:9333"], stdin=io.BytesIO(), stdout=io.BytesIO())
            make.assert_called_once_with("127.0.0.1:9333")
            make.reset_mock()
            server.main(["--browser-user-data-dir", "/x"], stdin=io.BytesIO(), stdout=io.BytesIO())
            make.assert_called_once_with(user_data_dir="/x")


class MinOtpValidityOption(unittest.TestCase):
    def run_main(self, *args):
        import io
        import server
        with unittest.mock.patch.object(server, "make_open_page"), unittest.mock.patch.object(server, "serve") as serve:
            server.main(list(args), stdin=io.BytesIO(), stdout=io.BytesIO())
        return serve

    def test_unset_the_default_reaches_serve(self):
        self.assertEqual(self.run_main().call_args[0][-1], 4)

    def test_a_given_value_reaches_serve(self):
        self.assertEqual(self.run_main("--min-otp-validity", "9").call_args[0][-1], 9)

    def test_a_bad_value_stops_the_start_with_a_message(self):
        import io
        import server
        for bad in ("3", "21", "5.5", "abc", ""):
            with self.subTest(bad=bad):
                err = io.StringIO()
                with unittest.mock.patch.object(server, "serve") as serve, unittest.mock.patch("sys.stderr", err):
                    with self.assertRaises(SystemExit) as stop:
                        server.main(["--min-otp-validity", bad], stdin=io.BytesIO(), stdout=io.BytesIO())
                self.assertEqual(stop.exception.code, 2)
                serve.assert_not_called()
                self.assertIn("whole number of seconds from 4 to 20", err.getvalue())
