"""HARNESS ONLY: a fake of the CDP handle that ``browser_fill`` receives from its ``open_page`` callable, over a Python model of one page,
and (``FakeBrowser``) an in-memory fake of a whole DevTools endpoint for the real client of ``protonpass_tools.cdp``.

It answers by WHICH page script was sent (the three constants of ``browser_fill``) and simulates what the script would do to the page in
Python; no browser, no JavaScript and no host are involved, so the real scripts' behaviour in Chromium is not shown by it. Every call is
recorded (method and a deep copy of its parameters) so a test can say where a marker value travelled.
"""

import base64
import copy
import hashlib
import json
import struct

from protonpass_tools import browser_fill as bf


class FakePage:
    """The state of one tab: its origin, which fields exist, a document identity (loader) and the DOM values written so far."""

    def __init__(self, origin="https://one.example.invalid", fields=("username", "password"), has_form=True, formless=False, button=True):
        self.origin = origin
        self.fields = {kind: kind in fields for kind in bf.FIELDS}
        self.has_form = has_form and not formless
        self.formless = formless  # the fields sit in no <form>: the page is submitted by a click on its one button, else by an Enter
        self.button = button  # formless only: the inspection found the one sign-in button
        self.focused = False  # formless, no button: the write script left the focus on the last field and asked for an Enter
        self.enters = 0  # trusted Enter key events that reached the page
        self.loader = 1
        self.context = None
        self.contexts = 0
        self.nonce = None
        self.dom = {}  # field kind -> value currently in the DOM
        self.submits = 0
        self.on_submit = None  # callable(page): what the submit does (navigate, or nothing like a single-page app)
        self.vanish = None  # a field kind that disappears while the values are typed (a listener of the page removes it)
        self.sticky = ()  # field kinds a page framework writes back after they were cleared
        self.ready = True  # False: the current document is still being parsed
        self.action_same = True  # False: the form's action (as the browser resolves it) has another origin than the page
        self.flip_action_on_focus = None  # a field kind whose focus listener points the form's action at another origin
        self.flip_action_after = None  # a field kind whose input listener points the form's action at another origin once it was typed

    def navigate(self, origin=None):
        """A new document: the old isolated world is destroyed."""
        self.loader += 1
        self.context = None
        self.nonce = None
        self.dom = {}
        if origin is not None:
            self.origin = origin


class FakeCapture:
    """Callable like ``open_page(origin)``; returns itself as the handle (``call``, ``page_session_id``, ``close``)."""

    page_session_id = "SESSION-1"

    def __init__(self, page=None, fail=None):
        self.page = page or FakePage()
        self.fail = fail  # an exception raised by capture itself
        self.valid = True
        self.captured = []  # origins asked for
        self.closed = 0  # how many times the handle was closed
        self.calls = []  # (method, params)
        self.before = None  # callable(method, kind) run before answering a call (kind: the script's name for callFunctionOn)
        self.errors = {}  # kind or method -> exception to raise instead of answering
        self.timeouts = []  # (kind, timeout) of every call: the allowance the caller gave it

    def __call__(self, origin):
        self.captured.append(origin)
        if self.fail is not None:
            raise self.fail
        return self

    def close(self):
        self.closed += 1

    @staticmethod
    def _kind(params):
        return {bf.INSPECT_JS: "inspect", bf.WRITE_JS: "write", bf.CLEAR_JS: "clear"}.get(params.get("functionDeclaration"), "?")

    def call(self, method, params=None, *, session_id=None, timeout=10.0, before_send=None):
        params = params or {}
        self.calls.append((method, copy.deepcopy(params)))
        kind = self._kind(params) if method == "Runtime.callFunctionOn" else method
        self.timeouts.append((kind, timeout))
        if self.before is not None:
            self.before(method, kind)
        if kind in self.errors:
            raise self.errors[kind]
        if session_id != self.page_session_id or not self.valid:
            raise RuntimeError("invalid handle")
        page = self.page
        if method == "Page.getFrameTree":
            return {"id": 1, "result": {"frameTree": {"frame": {"id": "FRAME-1", "loaderId": "LOADER-%d" % page.loader}}}}
        if method == "Input.dispatchKeyEvent":
            if params.get("type") == "keyDown" and params.get("key") == "Enter" and page.focused:
                page.enters += 1
                page.submits += 1
                if page.on_submit is not None:
                    page.on_submit(page)
            return {"id": 4, "result": {}}
        if method == "Page.createIsolatedWorld":
            page.contexts += 1
            page.context = page.contexts
            return {"id": 2, "result": {"executionContextId": page.context}}
        if method != "Runtime.callFunctionOn" or params.get("executionContextId") != page.context or page.context is None:
            raise RuntimeError("Cannot find context with specified id")
        argument = params["arguments"][0]["value"]
        return {"id": 3, "result": {"result": {"type": "object", "value": getattr(self, "_" + kind)(page, argument)}}}

    @staticmethod
    def _inspect(page, nonce):
        page.nonce = nonce
        return {"origin": page.origin, "fields": dict(page.fields), "form": page.has_form, "action": page.action_same,
                "formless": page.formless}

    @staticmethod
    def _write(page, plan):
        if page.nonce != plan["nonce"]:
            return {"code": "nonce"}
        if page.origin != plan["origin"]:
            return {"code": "origin"}
        kinds = [kind for kind in bf.FIELDS if kind in plan["values"]]
        if not (page.has_form or page.formless) or not page.action_same or not all(page.fields[kind] for kind in kinds):
            return {"code": "form"}  # all fields in one form that posts to this origin, or nothing is written
        filled = []
        for kind in [kind for kind in kinds if kind != page.vanish]:
            if kind == page.flip_action_on_focus:
                page.action_same = False
            if not page.action_same:
                return {"code": "action", "filled": filled}  # the form moved while typing (or on a focus): nothing more is typed
            page.dom[kind] = plan["values"][kind]
            filled.append(kind)
            if kind == page.flip_action_after:
                page.action_same = False
        if not page.action_same:
            return {"code": "action", "filled": filled}
        whole = len(filled) == len(kinds)
        if whole and page.formless and not page.button:
            page.focused = True
            return {"code": "ok", "filled": filled, "submitted": False, "enter": True}
        submitted = whole
        if submitted:
            page.submits += 1
            if page.on_submit is not None:
                page.on_submit(page)
        return {"code": "ok", "filled": filled, "submitted": submitted, "enter": False}

    @staticmethod
    def _clear(page, plan):
        """The final check: it needs no nonce (a new document has none), clears the password and code fields and reads them back."""
        present = [kind for kind in ("password", "otp") if kind in page.dom]
        cleared = [kind for kind in present if kind not in page.sticky]
        for kind in cleared:
            del page.dom[kind]
        return {"code": "ok", "cleared": len(present), "left": len(present) - len(cleared), "ready": page.ready}

    # -- what a test asks of the record ----------------------------------------------------------------------------------------
    def scripts(self, kind):
        return [params for method, params in self.calls if method == "Runtime.callFunctionOn" and self._kind(params) == kind]

    def text_outside_writes(self):
        """Every recorded call except the one that carries the values, as text."""
        return json.dumps([call for call in self.calls
                           if not (call[0] == "Runtime.callFunctionOn" and self._kind(call[1]) == "write")], sort_keys=True)


# -- a whole DevTools endpoint, in memory ---------------------------------------------------------------------------------------------
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
BROWSER_PATH = "/devtools/browser/00000000-0000-4000-8000-000000000000"


def server_frame(opcode, payload, fin=True):
    """One unmasked server frame."""
    size = len(payload)
    head = bytes([(0x80 if fin else 0) | opcode])
    if size < 126:
        head += bytes([size])
    elif size < 1 << 16:
        head += bytes([126]) + struct.pack(">H", size)
    else:
        head += bytes([127]) + struct.pack(">Q", size)
    return head + payload


class FakeSock:
    """The socket-like object the client's ``connector`` returns: it speaks HTTP, then the WebSocket server side, in memory."""

    def __init__(self, browser):
        self.browser = browser
        self.rx = bytearray()  # what the client sent and was not parsed yet
        self.tx = bytearray()  # what the client will read
        self.state = "http"
        self.closed = False
        self.timeouts = []

    def settimeout(self, value):
        self.timeouts.append(value)

    def close(self):
        self.closed = True

    def recv(self, count):
        if self.browser.eof:
            return b""
        if self.browser.hang or not self.tx:
            raise TimeoutError("timed out")
        chunk = bytes(self.tx[:count])
        del self.tx[:count]
        return chunk

    def sendall(self, data):
        if self.closed:
            raise BrokenPipeError("closed")
        self.rx += data
        self.browser.pump(self)


class FakeBrowser:
    """A DevTools endpoint: ``connect`` is the ``connector``. Tabs are ``FakePage`` models; sessions are ``FakeCapture`` per attach."""

    def __init__(self):
        self.tabs = []  # [{"id", "type", "page"}]
        self.sessions = {}  # session id -> FakeCapture
        self.sockets = []
        self.requests = []  # (path, headers) of every HTTP request, in order
        self.messages = []  # every CDP message the client sent, parsed
        self.client_frames = []  # (opcode, masked) of every frame the client sent
        self.version = {"Browser": "Fake/1", "webSocketDebuggerUrl": "ws://127.0.0.1:9222" + BROWSER_PATH}
        self.accept_wrong = False  # a handshake answer with a wrong Sec-WebSocket-Accept
        self.status = "101 Switching Protocols"
        self.http_status = "200 OK"
        self.hang = False  # a peer that never answers
        self.eof = False  # a peer that closed
        self.events = 0  # events sent before each reply
        self.pings = 0  # pings sent before each reply
        self.split = None  # replies are sent as fragments of this many bytes
        self.pad = 0  # padding bytes in each reply (long frames)
        self.refuse_connect = None  # an exception ``connect`` raises
        self.on_attach = None  # callable(session_id, capture)
        self.next_session = 0

    def add_tab(self, page=None, kind="page", url=None):
        page = page or FakePage()
        tab = {"id": "TARGET-%d" % (len(self.tabs) + 1), "type": kind, "page": page, "url": url}
        self.tabs.append(tab)
        return tab

    def connect(self, host, port, timeout):
        if self.refuse_connect is not None:
            raise self.refuse_connect
        sock = FakeSock(self)
        sock.address = (host, port, timeout)
        self.sockets.append(sock)
        return sock

    def close_count(self):
        return sum(1 for sock in self.sockets if sock.closed)

    # -- the server side of one socket -----------------------------------------------------------------------------------------
    def pump(self, sock):
        if sock.state == "http":
            end = sock.rx.find(b"\r\n\r\n")
            if end < 0:
                return
            head = bytes(sock.rx[:end]).decode("latin-1").split("\r\n")
            del sock.rx[:end + 4]
            path = head[0].split(" ")[1]
            headers = dict((line.split(":", 1)[0].lower(), line.split(":", 1)[1].strip()) for line in head[1:])
            self.requests.append((path, headers))
            if path == "/json/version":
                body = json.dumps(self.version).encode()
                sock.tx += ("HTTP/1.1 %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (self.http_status, len(body))).encode() + body
            else:
                accept = base64.b64encode(hashlib.sha1((headers["sec-websocket-key"] + GUID).encode()).digest()).decode()
                if self.accept_wrong:
                    accept = "AAAA"
                sock.tx += ("HTTP/1.1 %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n"
                            % (self.status, accept)).encode()
                sock.state = "ws"
        while sock.state == "ws" and self._frame(sock):
            pass

    def _frame(self, sock):
        data = sock.rx
        if len(data) < 2:
            return False
        opcode, masked, size, offset = data[0] & 0x0F, bool(data[1] & 0x80), data[1] & 0x7F, 2
        if size == 126 and len(data) >= 4:
            size, offset = struct.unpack(">H", bytes(data[2:4]))[0], 4
        elif size == 127 and len(data) >= 10:
            size, offset = struct.unpack(">Q", bytes(data[2:10]))[0], 10
        elif size >= 126:
            return False
        if len(data) < offset + 4 + size:
            return False
        key = bytes(data[offset:offset + 4])
        payload = bytes(byte ^ key[index % 4] for index, byte in enumerate(data[offset + 4:offset + 4 + size]))
        del data[:offset + 4 + size]
        self.client_frames.append((opcode, masked))
        if opcode == 0x1:
            self._message(sock, json.loads(payload.decode("utf-8")))
        elif opcode == 0x8:
            sock.state = "closed"
        return True

    def _message(self, sock, message):
        self.messages.append(message)
        method, params, session = message["method"], message.get("params", {}), message.get("sessionId")
        reply = {"id": message["id"]}
        try:
            if session is not None:
                inner = self.sessions[session].call(method, params, session_id=session)
                reply["result"] = inner["result"]
                reply["sessionId"] = session
            elif method == "Target.getTargets":
                reply["result"] = {"targetInfos": [self._info(tab) for tab in self.tabs]}
            elif method == "Target.attachToTarget":
                tab = next(t for t in self.tabs if t["id"] == params["targetId"])
                self.next_session += 1
                sid = "SESSION-%d" % self.next_session
                capture = FakeCapture(tab["page"])
                capture.page_session_id = sid
                self.sessions[sid] = capture
                if self.on_attach is not None:
                    self.on_attach(sid, capture)
                reply["result"] = {"sessionId": sid}
            else:
                raise KeyError(method)
        except Exception:  # noqa: BLE001 - the fake answers any failure as CDP does
            reply = {"id": message["id"], "error": {"code": -32000, "message": "fake failure"}}
        for index in range(self.events):
            sock.tx += server_frame(0x1, json.dumps({"method": "Target.targetInfoChanged", "params": {"n": index}}).encode())
        for _ in range(self.pings):
            sock.tx += server_frame(0x9, b"ping")
        if self.pad:
            reply["pad"] = "x" * self.pad
        payload = json.dumps(reply).encode()
        if self.split:
            parts = [payload[i:i + self.split] for i in range(0, len(payload), self.split)]
            for index, part in enumerate(parts):
                sock.tx += server_frame(0x1 if index == 0 else 0x0, part, fin=index == len(parts) - 1)
        else:
            sock.tx += server_frame(0x1, payload)

    @staticmethod
    def _info(tab):
        page = tab["page"]
        url = tab["url"] if tab["url"] is not None else (page.origin + "/login?next=1" if page.origin.startswith("http") else "about:blank")
        return {"targetId": tab["id"], "type": tab["type"], "title": "Synthetic", "url": url, "attached": False}

    # -- what a test asks of the record ----------------------------------------------------------------------------------------
    def session_scripts(self, kind):
        return [params for capture in self.sessions.values() for params in capture.scripts(kind)]
