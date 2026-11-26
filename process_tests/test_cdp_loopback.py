"""The CDP client over real loopback sockets: protonpass_tools.cdp against a tiny WebSocket DevTools endpoint run in a thread of this test.

The offline suite shows the client against an in-memory fake; this one shows the socket path itself (connect, HTTP, upgrade, framing,
close) inside the sandbox of scripts/test_runner.py, where only the loopback interface exists. Synthetic data only; no browser.
"""

import base64
import hashlib
import json
import socket
import struct
import threading
import unittest
import unittest.mock

from protonpass_tools import cdp
from protonpass_tools.browser_fill import AmbiguousTab

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
PATH = "/devtools/browser/11111111-2222-4333-8444-555555555555"
ORIGIN = "https://one.example.invalid"


def frame(opcode, payload):
    size = len(payload)
    head = bytes([0x80 | opcode]) + (bytes([size]) if size < 126 else bytes([126]) + struct.pack(">H", size))
    return head + payload


def read_exact(conn, count):
    data = b""
    while len(data) < count:
        chunk = conn.recv(count - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


class Endpoint(threading.Thread):
    """Accepts connections one after another: ``GET /json/version``, then the browser WebSocket with two kinds of target lists."""

    def __init__(self, urls):
        super().__init__(daemon=True)
        self.urls = urls
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.seen = []  # (method, sessionId) of every command
        self.closed = threading.Event()  # a client close frame arrived
        self.origin_header = []

    def run(self):
        try:
            while True:
                conn, _ = self.listener.accept()
                with conn:
                    self.serve(conn)
        except OSError:
            return

    def serve(self, conn):
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            head += read_exact(conn, 1)
        lines = head.decode().split("\r\n")
        headers = {line.split(":", 1)[0].lower(): line.split(":", 1)[1].strip() for line in lines[1:] if ":" in line}
        self.origin_header.append("origin" in headers)
        if lines[0].split(" ")[1] == "/json/version":
            body = json.dumps({"webSocketDebuggerUrl": "ws://127.0.0.1:%d%s" % (self.port, PATH)}).encode()
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
            return
        accept = base64.b64encode(hashlib.sha1((headers["sec-websocket-key"] + GUID).encode()).digest())
        conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        while True:
            first, second = read_exact(conn, 2)
            size = second & 0x7F
            if size == 126:
                size = struct.unpack(">H", read_exact(conn, 2))[0]
            key = read_exact(conn, 4)
            payload = bytes(b ^ key[i % 4] for i, b in enumerate(read_exact(conn, size)))
            if first & 0x0F == 0x8:
                self.closed.set()
                return
            message = json.loads(payload)
            self.seen.append((message["method"], message.get("sessionId")))
            if message["method"] == "Target.getTargets":
                result = {"targetInfos": [{"targetId": "T%d" % i, "type": "page", "url": url} for i, url in enumerate(self.urls)]}
            elif message["method"] == "Target.attachToTarget":
                result = {"sessionId": "S-" + message["params"]["targetId"]}
            else:
                result = {"echo": message["params"]}
            conn.sendall(frame(0x1, json.dumps({"method": "Event.noise", "params": {}}).encode()))  # an event before every reply
            conn.sendall(frame(0x1, json.dumps({"id": message["id"], "result": result}).encode()))

    def stop(self):
        self.listener.close()


class Loopback(unittest.TestCase):
    def endpoint(self, *urls):
        endpoint = Endpoint(urls)
        endpoint.start()
        self.addCleanup(endpoint.stop)
        return endpoint

    def test_the_one_tab_with_the_origin_is_attached_and_a_call_round_trips_over_a_real_socket(self):
        endpoint = self.endpoint("https://two.example.invalid/", ORIGIN + "/login?next=1")
        handle = cdp.make_open_page("127.0.0.1:%d" % endpoint.port)(ORIGIN)
        self.assertEqual(handle.page_session_id, "S-T1")
        padding = "x" * 5000  # a 16-bit length frame out
        reply = handle.call("Runtime.evaluate", {"padding": padding}, session_id=handle.page_session_id, timeout=2.0)
        self.assertEqual(reply["result"], {"echo": {"padding": padding}})
        self.assertEqual(endpoint.seen[-1], ("Runtime.evaluate", "S-T1"))
        self.assertEqual(endpoint.origin_header, [False, False], "no Origin header on either request")
        handle.close()
        self.assertTrue(endpoint.closed.wait(2.0), "the close frame reached the endpoint")

    def test_two_tabs_with_the_origin_are_ambiguous_and_none_is_a_lookup_error(self):
        endpoint = self.endpoint(ORIGIN + "/a", ORIGIN + "/b")
        with self.assertRaises(AmbiguousTab):
            cdp.make_open_page("127.0.0.1:%d" % endpoint.port)(ORIGIN)
        with self.assertRaises(LookupError):
            cdp.make_open_page("127.0.0.1:%d" % endpoint.port)("https://nobody.example.invalid")
        self.assertNotIn("Target.attachToTarget", [method for method, _ in endpoint.seen])

    def test_no_listener_is_a_connection_error_and_a_silent_peer_is_a_timeout(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.listen(1)  # accepts the connection (the kernel does) and never answers
        self.addCleanup(listener.close)
        with unittest.mock.patch.object(cdp, "CONNECT_TIMEOUT_S", 0.3), self.assertRaises(TimeoutError):
            cdp.make_open_page("127.0.0.1:%d" % port)(ORIGIN)
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        free = dead.getsockname()[1]
        dead.close()
        with self.assertRaises(OSError):
            cdp.make_open_page("127.0.0.1:%d" % free)(ORIGIN)


if __name__ == "__main__":
    unittest.main()
