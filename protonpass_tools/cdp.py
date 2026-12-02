"""Host boundary of the browser login: a minimal Chrome DevTools Protocol client over the standard library.

It connects to the configured DevTools endpoint (``host:port``, default ``127.0.0.1:9222``), asks it for the browser WebSocket
(``GET /json/version``, taking only the PATH of ``webSocketDebuggerUrl``: the connection always goes to the configured host and port),
opens that WebSocket without an ``Origin`` header, finds the one page whose main document has the requested origin and attaches to it
with a flat session. The result is the handle ``browser_fill`` needs: ``page_session_id`` and ``call(method, params, session_id=,
timeout=)``. One handle per call of the tool; ``close()`` ends the connection, which detaches the session.

Three layers, each small: ``_Http`` (one GET), ``WebSocket`` (RFC 6455 text messages over a socket-like object) and ``Cdp`` (request ids,
replies, events skipped). The socket comes from an injected ``connector(host, port, timeout)``; the tests inject an in-memory fake, so no
network exists in the offline suites. Nothing here is kept between calls and nothing of a reply, an error or a URL is ever put into an
exception text: callers turn every failure into a fixed code.
"""

import base64
import hashlib
import json
import os
import re
import socket
import struct
import sys
import time

from .browser_fill import AmbiguousTab
from .core import url_origin

DEFAULT_ENDPOINT = "127.0.0.1:9222"
CONNECT_TIMEOUT_S = 3.0
APPROVAL_TIMEOUT_S = 30.0  # handshake allowance on the DevToolsActivePort path: a person may need to click "Allow" in the browser
MAX_PORT_FILE = 4096  # bytes read of DevToolsActivePort
CALL_TIMEOUT_S = 5.0
MAX_MESSAGE = 8 * 1024 * 1024  # bytes of one WebSocket message
MAX_HTTP = 64 * 1024  # bytes of the HTTP answer (head and body)
_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_ENDPOINT = re.compile(r"(?P<host>[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]):(?P<port>[0-9]{1,5})")
_PATH = re.compile(r"/devtools/browser/[A-Za-z0-9-]+")
_BROWSER_PATH = re.compile(r"wss?://[^/?#]+(?P<path>/devtools/browser/[A-Za-z0-9-]+)")


class CdpError(Exception):
    """A CDP error reply, a protocol violation or a refused handshake. Carries no text of the peer."""

    def __init__(self):
        super().__init__("cdp")


def parse_endpoint(text):
    """``host:port`` -> (host, port) with an IPv6 host unbracketed. Raises ValueError."""
    match = _ENDPOINT.fullmatch(text) if isinstance(text, str) else None
    if match is None or not 0 < int(match.group("port")) < 65536:
        raise ValueError("endpoint")
    return match.group("host").strip("[]"), int(match.group("port"))


def connect_socket(host, port, timeout):
    return socket.create_connection((host, port), timeout)


def _read_exact(sock, count, deadline):
    """``count`` bytes from the socket-like object before ``deadline`` (``time.monotonic`` seconds), else TimeoutError / ConnectionError."""
    data = bytearray()
    while len(data) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("cdp")
        sock.settimeout(remaining)
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("cdp")
        data += chunk
    return bytes(data)


def _read_head(sock, deadline):
    """The HTTP head up to and including the blank line, read byte by byte so no byte of a following frame is consumed."""
    head = bytearray()
    while not head.endswith(b"\r\n\r\n"):
        if len(head) >= MAX_HTTP:
            raise CdpError()
        head += _read_exact(sock, 1, deadline)
    return bytes(head)


def _headers(head):
    lines = head.decode("latin-1").split("\r\n")
    fields = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            fields[name.strip().lower()] = value.strip()
    return lines[0], fields


def http_get_json(sock, host_header, path, deadline):
    """One ``GET`` answered ``200`` with a ``Content-Length`` JSON object body; the object, else CdpError."""
    sock.settimeout(max(deadline - time.monotonic(), 0.001))
    sock.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (path, host_header)).encode("ascii"))
    status, fields = _headers(_read_head(sock, deadline))
    length = fields.get("content-length", "")
    if status.split(" ")[1:2] != ["200"] or not length.isdigit() or int(length) > MAX_HTTP:
        raise CdpError()
    body = json.loads(_read_exact(sock, int(length), deadline).decode("utf-8")) if int(length) else None
    if type(body) is not dict:
        raise CdpError()
    return body


def _mask(payload, key):
    return bytes(byte ^ key[index % 4] for index, byte in enumerate(payload))


class WebSocket:
    """Text messages of RFC 6455 as a client: masked frames out, fragments reassembled, ping answered, no extensions, no ``Origin``."""

    def __init__(self, sock):
        self._sock = sock

    def handshake(self, host_header, path, deadline):
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        self._sock.settimeout(max(deadline - time.monotonic(), 0.001))
        self._sock.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                            "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (path, host_header, key)).encode("ascii"))
        status, fields = _headers(_read_head(self._sock, deadline))
        accept = base64.b64encode(hashlib.sha1((key + _GUID).encode("ascii")).digest()).decode("ascii")
        if (status.split(" ")[1:2] != ["101"] or fields.get("upgrade", "").lower() != "websocket"
                or fields.get("sec-websocket-accept") != accept):
            raise CdpError()

    def _send_frame(self, opcode, payload):
        size = len(payload)
        head = bytes([0x80 | opcode])
        if size < 126:
            head += bytes([0x80 | size])
        elif size < 1 << 16:
            head += bytes([0x80 | 126]) + struct.pack(">H", size)
        else:
            head += bytes([0x80 | 127]) + struct.pack(">Q", size)
        key = os.urandom(4)
        self._sock.sendall(head + key + _mask(payload, key))

    def send_text(self, text, deadline):
        self._sock.settimeout(max(deadline - time.monotonic(), 0.001))
        self._send_frame(0x1, text.encode("utf-8"))

    def recv_text(self, deadline):
        """The next complete text message, or TimeoutError at the deadline, or ConnectionError / CdpError."""
        message, started = bytearray(), False
        while True:
            first, second = _read_exact(self._sock, 2, deadline)
            fin, opcode, masked, size = bool(first & 0x80), first & 0x0F, bool(second & 0x80), second & 0x7F
            if first & 0x70 or masked:
                raise CdpError()  # no extension is negotiated; a server never masks
            if size == 126:
                size = struct.unpack(">H", _read_exact(self._sock, 2, deadline))[0]
            elif size == 127:
                size = struct.unpack(">Q", _read_exact(self._sock, 8, deadline))[0]
            if size > MAX_MESSAGE or len(message) + size > MAX_MESSAGE:
                raise CdpError()
            payload = _read_exact(self._sock, size, deadline) if size else b""
            if opcode >= 0x8:  # control frame
                if not fin or size > 125:
                    raise CdpError()
                if opcode == 0x8:
                    raise ConnectionError("cdp")
                if opcode == 0x9:
                    self._sock.settimeout(max(deadline - time.monotonic(), 0.001))
                    self._send_frame(0xA, payload)
                continue
            if opcode not in (0x0, 0x1) or (opcode == 0x0) != started:
                raise CdpError()  # a binary message, a continuation out of order or a new message inside one
            started = True
            message += payload
            if fin:
                return message.decode("utf-8")

    def close(self):
        try:
            self._sock.settimeout(0.2)
            self._send_frame(0x8, b"")
        except Exception:  # noqa: BLE001 - closing is best effort
            pass
        try:
            self._sock.close()
        except Exception:  # noqa: BLE001
            pass


class Cdp:
    """The handle ``browser_fill`` uses: ``page_session_id`` and ``call``."""

    def __init__(self, ws):
        self._ws = ws
        self._next = 0
        self.page_session_id = None

    def call(self, method, params=None, *, session_id=None, timeout=CALL_TIMEOUT_S):
        """Send one command and return its reply message (a dict with ``result``). A CDP error reply raises CdpError, a late reply
        TimeoutError. Events and replies to other ids are skipped."""
        deadline = time.monotonic() + timeout
        self._next += 1
        request = {"id": self._next, "method": method, "params": params or {}}
        if session_id is not None:
            request["sessionId"] = session_id
        self._ws.send_text(json.dumps(request), deadline)
        while True:
            try:
                reply = json.loads(self._ws.recv_text(deadline))
            except ValueError:
                raise CdpError() from None
            if type(reply) is dict and reply.get("id") == self._next:
                if "error" in reply or type(reply.get("result")) is not dict:
                    raise CdpError()
                return reply

    def close(self):
        self._ws.close()


def _attach(ws, host_header, path, deadline, origin):
    cdp = Cdp(ws)
    try:
        ws.handshake(host_header, path, deadline)
        infos = cdp.call("Target.getTargets")["result"].get("targetInfos")
        found = [info["targetId"] for info in infos if type(info) is dict and info.get("type") == "page"
                 and type(info.get("targetId")) is str and url_origin(info.get("url")) == origin]
        if len(found) > 1:
            raise AmbiguousTab()
        if not found:
            raise LookupError("no tab")
        session = cdp.call("Target.attachToTarget", {"targetId": found[0], "flatten": True})["result"].get("sessionId")
        if type(session) is not str or not session:
            raise CdpError()
        cdp.page_session_id = session
        return cdp
    except BaseException:
        ws.close()
        raise


def _open(connector, host, port, origin):
    host_header = "[%s]:%d" % (host, port) if ":" in host else "%s:%d" % (host, port)
    deadline = time.monotonic() + CONNECT_TIMEOUT_S
    sock = connector(host, port, CONNECT_TIMEOUT_S)
    try:
        version = http_get_json(sock, host_header, "/json/version", deadline)
    finally:
        sock.close()
    url = version.get("webSocketDebuggerUrl")
    match = _BROWSER_PATH.fullmatch(url) if type(url) is str else None
    if match is None:
        raise CdpError()
    return _attach(WebSocket(connector(host, port, CONNECT_TIMEOUT_S)), host_header, match.group("path"), deadline, origin)


def default_user_data_dir(platform=None, env=None, home=None):
    """The Chrome Stable user-data directory of this system, or None when it cannot be named (Windows without LOCALAPPDATA)."""
    platform = platform or sys.platform
    env = os.environ if env is None else env
    home = home or os.path.expanduser("~")
    if platform.startswith("win"):
        base = env.get("LOCALAPPDATA")
        return os.path.join(base, "Google", "Chrome", "User Data") if base else None
    if platform == "darwin":
        return os.path.join(home, "Library", "Application Support", "Google", "Chrome")
    return os.path.join(home, ".config", "google-chrome")


def read_active_port(user_data_dir):
    """(port, path) from ``DevToolsActivePort`` at the top level of the directory; None when the file does not exist.

    Any other problem (unreadable, malformed, port out of range, path not ``/devtools/browser/<id>``) raises CdpError."""
    try:
        with open(os.path.join(user_data_dir, "DevToolsActivePort"), "rb") as handle:
            data = handle.read(MAX_PORT_FILE + 1)
    except FileNotFoundError:
        return None
    except OSError:
        raise CdpError() from None
    if len(data) > MAX_PORT_FILE:
        raise CdpError()
    lines = data.decode("ascii", "replace").splitlines()
    if len(lines) < 2 or not re.fullmatch(r"[0-9]{1,5}", lines[0]) or not 0 < int(lines[0]) < 65536 or not _PATH.fullmatch(lines[1]):
        raise CdpError()
    return int(lines[0]), lines[1]


def _open_from_file(connector, port, path, origin):
    """The browser socket named by DevToolsActivePort: always ``127.0.0.1``, no ``/json/version``, a long handshake for the approval."""
    host_header = "127.0.0.1:%d" % port
    sock = connector("127.0.0.1", port, CONNECT_TIMEOUT_S)
    return _attach(WebSocket(sock), host_header, path, time.monotonic() + APPROVAL_TIMEOUT_S, origin)


def make_open_page(endpoint=DEFAULT_ENDPOINT, connector=connect_socket, user_data_dir=None):
    """``open_page(origin)`` for ``browser_fill``: the handle on the one tab whose main document has that origin.

    Raises ``AmbiguousTab`` for several such tabs and any other exception for no tab, no browser or a failed exchange; the caller maps
    those to fixed codes. ``endpoint`` is ``host:port`` (ValueError when malformed, at build time). With ``user_data_dir`` the
    ``DevToolsActivePort`` file there is tried first; when it does not exist the endpoint is used as above, and any other failure on
    the file path is a failure of the call."""
    host, port = parse_endpoint(endpoint)

    def open_page(origin):
        found = read_active_port(user_data_dir) if user_data_dir else None
        if found is not None:
            return _open_from_file(connector, found[0], found[1], origin)
        return _open(connector, host, port, origin)

    return open_page
