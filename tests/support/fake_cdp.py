"""HARNESS ONLY: a fake of the captured CDP handle that ``browser_fill`` receives from its ``capture`` callable, over a Python model of one page.

It answers by WHICH page script was sent (the three constants of ``browser_fill``) and simulates what the script would do to the page in
Python; no browser, no JavaScript and no host are involved, so the real scripts' behaviour in Chromium is not shown by it. Every call is
recorded (method and a deep copy of its parameters) so a test can say where a marker value travelled.
"""

import copy
import json

from protonpass_tools import browser_fill as bf


class FakePage:
    """The state of one tab: its origin, which fields exist, a document identity (loader) and the DOM values written so far."""

    def __init__(self, origin="https://one.example.invalid", fields=("username", "password"), has_form=True):
        self.origin = origin
        self.fields = {kind: kind in fields for kind in bf.FIELDS}
        self.has_form = has_form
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

    def navigate(self, origin=None):
        """A new document: the old isolated world is destroyed."""
        self.loader += 1
        self.context = None
        self.nonce = None
        self.dom = {}
        if origin is not None:
            self.origin = origin


class FakeCapture:
    """Callable like ``capture(task_id)``; returns itself as the handle (``call``, ``page_session_id``, ``is_valid``)."""

    page_session_id = "SESSION-1"

    def __init__(self, page=None, fail=None):
        self.page = page or FakePage()
        self.fail = fail  # an exception raised by capture itself
        self.valid = True
        self.captured = []  # task ids asked for
        self.calls = []  # (method, params)
        self.before = None  # callable(method, kind) run before answering a call (kind: the script's name for callFunctionOn)
        self.errors = {}  # kind or method -> exception to raise instead of answering

    def __call__(self, task_id):
        self.captured.append(task_id)
        if self.fail is not None:
            raise self.fail
        return self

    def is_valid(self):
        return self.valid

    @staticmethod
    def _kind(params):
        return {bf.INSPECT_JS: "inspect", bf.WRITE_JS: "write", bf.CLEAR_JS: "clear"}.get(params.get("functionDeclaration"), "?")

    def call(self, method, params=None, *, session_id=None, timeout=10.0, before_send=None):
        params = params or {}
        self.calls.append((method, copy.deepcopy(params)))
        kind = self._kind(params) if method == "Runtime.callFunctionOn" else method
        if self.before is not None:
            self.before(method, kind)
        if kind in self.errors:
            raise self.errors[kind]
        if session_id != self.page_session_id or not self.valid:
            raise RuntimeError("invalid handle")
        page = self.page
        if method == "Page.getFrameTree":
            return {"id": 1, "result": {"frameTree": {"frame": {"id": "FRAME-1", "loaderId": "LOADER-%d" % page.loader}}}}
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
        return {"origin": page.origin, "fields": dict(page.fields), "form": page.has_form}

    @staticmethod
    def _write(page, plan):
        if page.nonce != plan["nonce"]:
            return {"code": "nonce"}
        if page.origin != plan["origin"]:
            return {"code": "origin"}
        kinds = [kind for kind in bf.FIELDS if kind in plan["values"]]
        if not page.has_form or not all(page.fields[kind] for kind in kinds):
            return {"code": "form"}  # all fields in one form, or nothing is written
        filled = [kind for kind in kinds if kind != page.vanish]
        for kind in filled:
            page.dom[kind] = plan["values"][kind]
        submitted = len(filled) == len(kinds)
        if submitted:
            page.submits += 1
            if page.on_submit is not None:
                page.on_submit(page)
        return {"code": "ok", "filled": filled, "submitted": submitted}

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
