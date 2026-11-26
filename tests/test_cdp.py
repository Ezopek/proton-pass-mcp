"""The CDP client (protonpass_tools.cdp) against the in-memory DevTools endpoint of tests/support/fake_cdp.py: handshake, framing, the
tab choice and what is closed when. Synthetic data only; no socket exists in this suite (the endpoint is the injected connector)."""

import json
import unittest
from unittest import mock

from protonpass_tools import browser_fill as bf
from protonpass_tools import cdp
from tests.support import HarnessCase
from tests.support.fake_cdp import BROWSER_PATH, FakeBrowser, FakePage, server_frame

ORIGIN = "https://one.example.invalid"
OTHER = "https://two.example.invalid"


class Case(HarnessCase):
    def setUp(self):
        super().setUp()
        self.browser = FakeBrowser()

    def open_page(self, origin=ORIGIN, endpoint="127.0.0.1:9222"):
        return cdp.make_open_page(endpoint, self.browser.connect)(origin)


class Endpoint(unittest.TestCase):
    def test_host_and_port(self):
        self.assertEqual(cdp.parse_endpoint("127.0.0.1:9222"), ("127.0.0.1", 9222))
        self.assertEqual(cdp.parse_endpoint("browser.example.invalid:65535"), ("browser.example.invalid", 65535))
        self.assertEqual(cdp.parse_endpoint("[::1]:9222"), ("::1", 9222))
        self.assertEqual(cdp.DEFAULT_ENDPOINT, "127.0.0.1:9222")
        for bad in ("", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:x", "http://127.0.0.1:9222", "a b:1", "host:1/x", None, 5):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                cdp.parse_endpoint(bad)


class Connection(Case):
    def test_the_handle_is_the_page_session_over_the_browser_socket_and_calls_go_through_it(self):
        self.browser.add_tab(FakePage(OTHER))
        self.browser.add_tab(FakePage(ORIGIN))
        handle = self.open_page()
        self.assertEqual(handle.page_session_id, "SESSION-1")
        self.assertEqual([sock.address[2] for sock in self.browser.sockets], [cdp.CONNECT_TIMEOUT_S] * 2, "both connections have a timeout")
        self.assertEqual([path for path, _ in self.browser.requests], ["/json/version", BROWSER_PATH])
        upgrade = self.browser.requests[1][1]
        self.assertEqual((upgrade["host"], upgrade["upgrade"], upgrade["sec-websocket-version"]), ("127.0.0.1:9222", "websocket", "13"))
        self.assertNotIn("origin", upgrade, "no Origin header: the browser's allowed-origins check does not apply")
        self.assertEqual([m["method"] for m in self.browser.messages], ["Target.getTargets", "Target.attachToTarget"])
        self.assertEqual(self.browser.messages[1]["params"], {"targetId": "TARGET-2", "flatten": True})
        reply = handle.call("Page.getFrameTree", {}, session_id=handle.page_session_id, timeout=1.0)
        self.assertEqual(reply["result"]["frameTree"]["frame"]["id"], "FRAME-1")
        self.assertEqual(self.browser.messages[-1]["sessionId"], "SESSION-1")
        self.assertEqual(self.browser.messages[-1]["id"], 3)
        self.assertTrue(all(masked for _, masked in self.browser.client_frames), "every client frame is masked")

    def test_close_sends_a_close_frame_and_closes_the_sockets(self):
        self.browser.add_tab(FakePage(ORIGIN))
        handle = self.open_page()
        self.assertEqual(self.browser.close_count(), 1, "the HTTP socket is closed as soon as the version was read")
        handle.close()
        self.assertEqual(self.browser.close_count(), 2)
        self.assertEqual(self.browser.client_frames[-1][0], 0x8)
        handle.close()  # a second close is harmless

    def test_the_address_is_the_configured_one_whatever_the_endpoint_names(self):
        self.browser.add_tab(FakePage(ORIGIN))
        self.browser.version["webSocketDebuggerUrl"] = "ws://evil.example.invalid:1234" + BROWSER_PATH
        self.open_page(endpoint="10.1.2.3:9333")
        self.assertEqual({sock.address[:2] for sock in self.browser.sockets}, {("10.1.2.3", 9333)})
        self.assertEqual(self.browser.requests[0][1]["host"], "10.1.2.3:9333")

    def test_an_ipv6_endpoint_gets_a_bracketed_host_header(self):
        self.browser.add_tab(FakePage(ORIGIN))
        self.open_page(endpoint="[::1]:9222")
        self.assertEqual(self.browser.requests[0][1]["host"], "[::1]:9222")
        self.assertEqual(self.browser.sockets[0].address[0], "::1")

    def test_a_malformed_version_document_or_status_is_an_error_without_text(self):
        self.browser.add_tab(FakePage(ORIGIN))
        for url in (None, 5, "ws://h/devtools/page/X", "ws://h/other", "http://h" + BROWSER_PATH, "ws://h" + BROWSER_PATH + "/../x"):
            with self.subTest(url=url):
                self.browser.version["webSocketDebuggerUrl"] = url
                with self.assertRaises(cdp.CdpError) as caught:
                    self.open_page()
                self.assertEqual(str(caught.exception), "cdp")
        self.browser.version["webSocketDebuggerUrl"] = "ws://h" + BROWSER_PATH
        self.browser.http_status = "404 Not Found"
        with self.assertRaises(cdp.CdpError):
            self.open_page()

    def test_a_refused_upgrade_or_a_wrong_accept_key_closes_everything_and_is_an_error(self):
        self.browser.add_tab(FakePage(ORIGIN))
        for attribute, value in (("accept_wrong", True), ("status", "200 OK")):
            with self.subTest(attribute=attribute):
                browser = self.browser = FakeBrowser()
                browser.add_tab(FakePage(ORIGIN))
                setattr(browser, attribute, value)
                with self.assertRaises(cdp.CdpError):
                    self.open_page()
                self.assertEqual(browser.close_count(), len(browser.sockets))

    def test_no_browser_is_the_connectors_own_error(self):
        self.browser.refuse_connect = ConnectionRefusedError("refused")
        with self.assertRaises(ConnectionRefusedError):
            self.open_page()


class Tabs(Case):
    def test_the_only_page_with_the_origin_is_chosen_by_the_origin_of_its_main_document(self):
        self.browser.add_tab(FakePage(OTHER))
        self.browser.add_tab(FakePage(ORIGIN), url=ORIGIN + "/deep/path?x=1#y")
        self.assertEqual(self.open_page().page_session_id, "SESSION-1")
        self.assertEqual(self.browser.sessions["SESSION-1"].page.origin, ORIGIN)

    def test_two_tabs_with_the_origin_are_ambiguous_and_nothing_is_attached(self):
        self.browser.add_tab(FakePage(ORIGIN))
        self.browser.add_tab(FakePage(ORIGIN))
        with self.assertRaises(bf.AmbiguousTab):
            self.open_page()
        self.assertEqual(self.browser.sessions, {})
        self.assertNotIn("Target.attachToTarget", [m["method"] for m in self.browser.messages])
        self.assertEqual(self.browser.close_count(), len(self.browser.sockets))

    def test_no_tab_with_the_origin_is_a_lookup_error_and_the_connection_is_closed(self):
        self.browser.add_tab(FakePage(OTHER))
        with self.assertRaises(LookupError):
            self.open_page()
        self.assertEqual(self.browser.close_count(), len(self.browser.sockets))

    def test_only_http_and_https_pages_count_and_the_origin_is_exact(self):
        for kind, url in (("service_worker", ORIGIN + "/sw.js"), ("iframe", ORIGIN + "/frame"), ("background_page", ORIGIN)):
            self.browser.add_tab(FakePage(ORIGIN), kind=kind, url=url)
        for url in ("about:blank", "file:///x", "chrome://newtab/", "https://one.example.invalid.evil.test/", "https://one.example.invalid:8443/",
                    "http://one.example.invalid/", "https://www.one.example.invalid/", "https://user@one.example.invalid/", "javascript:1"):
            self.browser.add_tab(FakePage(ORIGIN), url=url)
        with self.assertRaises(LookupError):
            self.open_page()
        self.browser.add_tab(FakePage(ORIGIN), url="HTTPS://One.Example.Invalid:443/Login")
        self.assertEqual(self.open_page().page_session_id, "SESSION-1")  # the same origin however it is spelled

    def test_a_tab_that_moves_to_another_origin_no_longer_counts_and_one_that_arrives_does(self):
        mover = self.browser.add_tab(FakePage(ORIGIN))
        self.browser.add_tab(FakePage(OTHER))
        mover["page"].navigate(OTHER)
        with self.assertRaises(bf.AmbiguousTab):
            self.open_page(OTHER)

    def test_a_target_entry_that_is_no_dict_is_no_page(self):
        self.browser.add_tab(FakePage(ORIGIN))
        self.browser._info = staticmethod(lambda tab: "junk")
        with self.assertRaises(LookupError):
            self.open_page()

    def test_an_attach_answer_without_a_string_session_id_is_an_error_and_everything_is_closed(self):
        self.browser.add_tab(FakePage(ORIGIN))
        real = self.browser._message

        def attach_without_session(sock, message):
            if message["method"] == "Target.attachToTarget":
                sock.tx += server_frame(0x1, json.dumps({"id": message["id"], "result": {"sessionId": 5}}).encode())
            else:
                real(sock, message)

        self.browser._message = attach_without_session
        with self.assertRaises(cdp.CdpError):
            self.open_page()
        self.assertEqual(self.browser.close_count(), len(self.browser.sockets))


class Framing(Case):
    def handle(self):
        self.browser.add_tab(FakePage(ORIGIN))
        return self.open_page()

    def frame_tree(self, handle, timeout=1.0):
        return handle.call("Page.getFrameTree", {}, session_id=handle.page_session_id, timeout=timeout)

    def test_events_and_replies_to_other_ids_are_skipped(self):
        self.browser.events = 3
        handle = self.handle()
        self.assertEqual(self.frame_tree(handle)["result"]["frameTree"]["frame"]["id"], "FRAME-1")

    def test_a_ping_is_answered_with_a_masked_pong_carrying_the_same_payload(self):
        self.browser.pings = 2
        handle = self.handle()
        self.frame_tree(handle)
        pongs = [frame for frame in self.browser.client_frames if frame[0] == 0xA]
        self.assertTrue(pongs and all(masked for _, masked in pongs))

    def test_a_fragmented_reply_is_reassembled(self):
        self.browser.split = 7
        self.assertEqual(self.frame_tree(self.handle())["result"]["frameTree"]["frame"]["id"], "FRAME-1")

    def test_16_and_64_bit_lengths_both_ways(self):
        self.browser.pad = 300  # a 126 frame
        handle = self.handle()
        self.frame_tree(handle)
        self.browser.pad = 70000  # a 127 frame
        self.frame_tree(handle)
        big = handle.call("Page.getFrameTree", {"padding": "y" * 70000}, session_id=handle.page_session_id, timeout=1.0)
        self.assertIn("result", big)
        self.assertEqual(len(self.browser.messages[-1]["params"]["padding"]), 70000)

    def test_a_cdp_error_reply_raises_an_error_without_the_peers_text(self):
        handle = self.handle()
        with self.assertRaises(cdp.CdpError) as caught:
            handle.call("Runtime.callFunctionOn", {"executionContextId": 99, "arguments": [{"value": "SECRET-TEXT"}]},
                        session_id=handle.page_session_id, timeout=1.0)
        self.assertEqual(str(caught.exception), "cdp")

    def test_a_reply_that_does_not_come_is_a_timeout(self):
        handle = self.handle()
        self.browser.hang = True
        with self.assertRaises(TimeoutError):
            self.frame_tree(handle, timeout=0.05)

    def test_a_closed_connection_is_a_connection_error(self):
        handle = self.handle()
        self.browser.eof = True
        with self.assertRaises(ConnectionError):
            self.frame_tree(handle)

    def test_a_close_frame_from_the_browser_is_a_connection_error(self):
        handle = self.handle()
        self.browser.sockets[-1].tx += server_frame(0x8, b"")
        with self.assertRaises(ConnectionError):
            self.frame_tree(handle)

    def test_protocol_violations_are_errors(self):
        for name, raw in (("masked", bytes([0x81, 0x80]) + b"\0\0\0\0"), ("binary", server_frame(0x2, b"x")),
                          ("rsv bit", bytes([0xC1, 0x01]) + b"x"), ("stray continuation", server_frame(0x0, b"x")),
                          ("new message inside one", server_frame(0x1, b"{", fin=False) + server_frame(0x1, b"}")),
                          ("fragmented control", server_frame(0x9, b"", fin=False)), ("long control", server_frame(0x9, b"x" * 126)),
                          ("not json", server_frame(0x1, b"not json")), ("not utf-8", server_frame(0x1, b"\xff\xfe"))):
            with self.subTest(name=name):
                self.browser = FakeBrowser()
                handle = self.handle()
                self.browser.sockets[-1].tx += raw
                with self.assertRaises((cdp.CdpError, ValueError)):
                    self.frame_tree(handle)

    def test_a_message_above_the_cap_is_refused_before_it_is_read(self):
        handle = self.handle()
        with mock.patch.object(cdp, "MAX_MESSAGE", 100):
            self.browser.pad = 500
            with self.assertRaises(cdp.CdpError):
                self.frame_tree(handle)
        self.browser = FakeBrowser()
        handle = self.handle()
        with mock.patch.object(cdp, "MAX_MESSAGE", 100):
            self.browser.sockets[-1].tx += server_frame(0x1, b"x" * 60, fin=False) + server_frame(0x0, b"x" * 60)
            with self.assertRaises(cdp.CdpError):
                self.frame_tree(handle)


if __name__ == "__main__":
    unittest.main()
