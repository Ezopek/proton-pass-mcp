"""Host boundary of the browser login fill: logs in on the page a CDP-driven browser already has open.

It imports no browser or host module and runs no process. The CDP handle and the tab focus are injected: ``make_handler`` and ``fill_login``
take a ``capture`` callable (returns the handle on the page session, or raises when there is none) and a ``focus`` callable (a best-effort
request to point that session at a suitable tab; its result and any exception are dropped). The tests inject fakes. It opens no socket itself:
the CDP handle is the caller's.

One call, in this order (the design is the browser-login-fill proposal, settled here):

1. The model's input is closed: at most ``vault`` and ``item_id``. No URL, value, endpoint, selector or switch exists to name; the tool always
   submits.
2. The permission gate: ``core.call("status")`` must show a vault with ``fill`` enabled, else the call ends before any page script ran. (This
   is a second log record of the plugin for the call: one ``status`` line before the ``fill`` line.)
3. The handle: first ``focus(task_id or "default")`` asks the host to point its page session at
   a tab (the host's choice, typically the tab being driven if it is ``http(s)``, else the first ``http(s)`` tab); when the focus does nothing or
   fails in any way, the session stays as it is. Then
   ``capture(task_id or "default")`` takes the handle on that session. None: ``browser_required``. The login can therefore happen in a different
   tab from the one the model is looking at (the host's choice); the item match by exact origin and the isolated-world checks are unchanged.
4. Inspection, in an ISOLATED WORLD of the top-level frame (``Page.createIsolatedWorld``): the page's own scripts cannot read its globals, so
   the one-time nonce and the element references kept there are not forgeable by the page; the DOM is shared. The inspection reads
   ``location.origin`` of the top document, finds the username, password and code fields (visible, enabled, top document and open shadow
   roots only; iframes are not looked into) and returns the origin, which fields exist and whether they all sit in one ``<form>`` that has
   ``requestSubmit``, nothing else. No such form: ``form_not_submittable``, before any secret is asked for.
5. ``core.call("fill", ...)`` with that origin: it selects the login (exact origin), checks the snapshot and returns the secrets to this
   process only (``Core._fill``). It refuses (a code field without ``fill_otp``, a field the item has no value for) before anything is typed,
   so a form is never filled in part.
6. One ``Runtime.callFunctionOn`` in the same isolated world context writes the values and submits the form. The script itself checks nonce,
   ``location.origin`` and the form first and answers ``origin_changed`` before it writes anything. A navigation destroys the context, so the CDP
   call fails; so does a lost answer after the write, and the two cannot be told apart: a CDP error is ``commit_unknown``.
7. From that call on, whatever happens (a reply, a refusal, a timeout, a CDP error, a dropped connection), the final check runs: it waits for
   the page to leave the document after a submit (``SUBMIT_WAIT_S``), clears every password and code field of the top-level document that is
   current then (the same one, or the new one in a new isolated world) and reads them back. A failed or non-empty read-back is
   ``cleanup_unverified``, never ``ok``. No retry.

The result holds fixed words, the candidates of an ambiguity (a title only for a vault with ``titles``) and booleans. Never a password,
username, code, seed or URL; every exception is turned into a fixed code and no text of it is kept or logged. The final check protects the DOM
of the current top-level document against an ordinary page read; it does not protect against code that reads the page's own script state, the
host's CDP events or the browser's profile files.
"""

import json
import secrets
import time

from .core import FILL, url_origin

TOOL_NAME = "protonpass_fill_login"
CDP_TIMEOUT_S = 5.0
WRITE_TIMEOUT_S = 3.0  # the TOTP code is checked for MIN_OTP_VALIDITY_S left; the write must not outlive that margin
SUBMIT_WAIT_S = 3.0  # how long after a submit the page may take to leave the document (and, there, to finish parsing) before the check
POLL_S = 0.25
WORLD_NAME = "protonpass_fill"
FIELDS = ("username", "password", "otp")

# (outcome, code, next_action) of this tool's own refusals; the Core's triples are copied as they come.
BROWSER_REQUIRED = ("unavailable", "browser_required", "correct_request")
NO_FIELDS = ("not_found", "no_fields", "correct_request")
NO_MATCHING_LOGIN = ("not_found", "no_matching_login", "correct_request")
ORIGIN_CHANGED = ("denied", "origin_changed", "none")
INVALID_REQUEST = ("denied", "invalid_request", "correct_request")
SCOPE_DENIED = ("denied", "scope_denied", "contact_operator")
DISABLED = ("unavailable", "capability_disabled", "inspect_capability")
FORM_NOT_SUBMITTABLE = ("denied", "form_not_submittable", "none")
UNCERTAIN = ("uncertain_write", "commit_unknown", "contact_operator")
CLEANUP_UNVERIFIED = ("uncertain_write", "cleanup_unverified", "contact_operator")  # after the first write only: the fields' state is unknown
OK = ("ok", "none", "none")

# -- page scripts: static text, run as function declarations in the isolated world (arguments travel as CDP argument values) -----------
INSPECT_JS = r"""function (nonce) {
  var st = { nonce: nonce, els: {} };
  globalThis.__ppFill = st;
  function visible(el) {
    if (!el.isConnected || el.disabled || el.readOnly) return false;
    var rects = el.getClientRects();
    if (!rects.length || rects[0].width === 0 || rects[0].height === 0) return false;
    var cs = getComputedStyle(el);
    return cs.visibility !== "hidden" && cs.display !== "none";
  }
  var inputs = [];
  (function walk(root) {
    var all = root.querySelectorAll("*");
    for (var i = 0; i < all.length; i++) {
      if (all[i].tagName === "INPUT") inputs.push(all[i]);
      if (all[i].shadowRoot) walk(all[i].shadowRoot);
    }
  })(document);
  var vis = inputs.filter(visible);
  function ac(el) { return (el.getAttribute("autocomplete") || "").toLowerCase(); }
  var coded = vis.filter(function (el) { return ac(el).indexOf("one-time-code") >= 0; });
  // an input that declares itself a one-time code is never the password, even when it is masked
  var passwords = vis.filter(function (el) { return el.type === "password" && coded.indexOf(el) < 0; });
  var pass = passwords.length === 1 ? passwords[0] : null;
  var texts = vis.filter(function (el) { return el !== pass && coded.indexOf(el) < 0 && (el.type === "text" || el.type === "email"); });
  // the username is chosen first, so a short numeric account-number field is a username and not a code
  var user = null;
  if (pass) {
    var before = texts.filter(function (el) {
      return (!pass.form || el.form === pass.form) && (el.compareDocumentPosition(pass) & Node.DOCUMENT_POSITION_FOLLOWING);
    });
    var named = before.filter(function (el) { return /(^|\s)(username|email)(\s|$)/.test(ac(el)); });
    user = named.length ? named[named.length - 1] : (before.length ? before[before.length - 1] : null);
  } else {
    var named2 = texts.filter(function (el) { return el.type === "email" || /(^|\s)(username|email)(\s|$)/.test(ac(el)); });
    if (named2.length === 1) user = named2[0];
  }
  var otp = null;
  if (coded.length === 1) {
    otp = coded[0];
  } else if (!coded.length) {
    var shorts = vis.filter(function (el) {
      return el !== pass && el !== user && (!pass || (pass.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_FOLLOWING)) &&
        (el.type === "text" || el.type === "tel" || el.type === "number") && el.maxLength >= 4 && el.maxLength <= 10 &&
        (el.inputMode === "numeric" || el.type === "tel" || el.type === "number" || /\d|0-9/.test(el.pattern || ""));
    });
    if (shorts.length === 1) otp = shorts[0];
  }
  st.els = { username: user, password: pass, otp: otp };
  // submittable: every field found is in one <form> that can requestSubmit (an identifier-only step is its single field)
  var found = [user, pass, otp].filter(Boolean);
  var form = found.length ? found[0].form : null;
  var one = !!form && typeof form.requestSubmit === "function" && found.every(function (el) { return el.form === form; });
  return { origin: location.origin, fields: { username: !!user, password: !!pass, otp: !!otp }, form: one };
}"""

WRITE_JS = r"""function (plan) {
  var st = globalThis.__ppFill;
  if (!st || st.nonce !== plan.nonce) return { code: "nonce" };
  if (location.origin !== plan.origin) return { code: "origin" };
  var kinds = ["username", "password", "otp"].filter(function (kind) { return typeof plan.values[kind] === "string"; });
  var els = kinds.map(function (kind) { return st.els[kind]; });
  var form = els.length && els[0] ? els[0].form : null;
  // the page may have changed since the inspection (also inside the loop below, by an input listener): all fields, one form, or nothing
  function whole() {
    return !!form && typeof form.requestSubmit === "function" &&
      els.every(function (el) { return el && el.isConnected && el.form === form; });
  }
  if (!whole()) return { code: "form" };
  var setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
  var filled = [];
  kinds.forEach(function (kind, i) {
    var el = els[i];
    if (!el.isConnected) return;
    el.focus();
    setter.call(el, plan.values[kind]);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    filled.push(kind);
  });
  var submitted = false;
  if (filled.length === kinds.length && whole()) {
    form.requestSubmit();
    submitted = true;
  }
  return { code: "ok", filled: filled, submitted: submitted };
}"""

# The final check. It holds no value and needs no state: it finds the password and code fields of the current top-level document itself
# (type=password or a password / one-time-code autocomplete hint, a short numeric field not declared a username like the one the inspection takes for a code, open shadow roots
# included, visible or not), and in the same document also the two elements the inspection kept. Each non-empty one is cleared with the
# native setter, `input`/`change` and removal of the `value` attribute. The read-back then scans the document AGAIN (a listener may have
# replaced a field while it was cleared) and looks at every field of both scans. `ready` is false while the document is still being
# parsed: a field may still arrive, so nothing is verified yet.
CLEAR_JS = r"""function (plan) {
  var st = globalThis.__ppFill;
  var tracked = st && st.nonce === plan.nonce ? [st.els.password, st.els.otp] : [];
  function secretish(el) {
    var ac = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (el.type === "password" || /(^|\s)(current-password|new-password|one-time-code)(\s|$)/.test(ac)) return true;  // also a "show password" text field
    if (/(^|\s)(username|email)(\s|$)/.test(ac)) return false;  // the inspection takes these for the identifier, which is kept
    return (el.type === "text" || el.type === "tel" || el.type === "number") && el.maxLength >= 4 && el.maxLength <= 10 &&
      (el.inputMode === "numeric" || el.type === "tel" || el.type === "number" || /\d|0-9/.test(el.pattern || ""));
  }
  function scan(into) {
    tracked.forEach(function (el) { if (el && into.indexOf(el) < 0) into.push(el); });
    (function walk(root) {
      var all = root.querySelectorAll("*");
      for (var i = 0; i < all.length; i++) {
        if (all[i].tagName === "INPUT" && secretish(all[i]) && into.indexOf(all[i]) < 0) into.push(all[i]);
        if (all[i].shadowRoot) walk(all[i].shadowRoot);
      }
    })(document);
    return into;
  }
  function dirty(el) { return el.value !== "" || (el.getAttribute("value") || "") !== ""; }
  var setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
  var seen = scan([]), cleared = 0;
  seen.forEach(function (el) {
    if (!dirty(el)) return;
    setter.call(el, "");
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    el.removeAttribute("value");
    cleared++;
  });
  return { code: "ok", cleared: cleared, left: scan(seen).filter(dirty).length, ready: document.readyState !== "loading" };
}"""


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _result(triple, **extra):
    outcome, code, next_action = triple
    out = {"schema": "v1", "operation": "fill_login", "outcome": outcome, "code": code, "next_action": next_action,
           "observed_at": _now()}
    out.update(extra)
    return out


class _Stop(Exception):
    """Internal: the call ends with this result. Carries no page or secret text."""

    def __init__(self, result):
        super().__init__("stop")
        self.result = result


def _parse(args):
    if not isinstance(args, dict) or not set(args) <= {"vault", "item_id"}:
        raise _Stop(_result(INVALID_REQUEST))
    vault, item_id = args.get("vault"), args.get("item_id")
    if ("vault" in args and (type(vault) is not str or not vault)) or ("item_id" in args and (type(item_id) is not str or not item_id)):
        raise _Stop(_result(INVALID_REQUEST))
    if item_id is not None and vault is None:
        raise _Stop(_result(INVALID_REQUEST))
    return vault, item_id


def _gate(core, vault):
    """Refuse before any page script when no vault (or not the named one) has `fill` on and bound to a backend."""
    status = core.call("status", {})
    if status.get("outcome") != "ok" or not isinstance(status.get("scope"), dict):
        raise _Stop(_result(DISABLED))
    scope = status["scope"]
    entries = [scope.get(vault)] if vault is not None else list(scope.values())
    operations = [entry.get("operations", {}).get(FILL) for entry in entries if isinstance(entry, dict)]
    if not any(operations):
        raise _Stop(_result(SCOPE_DENIED))
    if not any(op.get("enabled") for op in operations if op):
        raise _Stop(_result(DISABLED))


class _Page:
    """The captured handle and the isolated world of the top-level frame of one call."""

    def __init__(self, cdp):
        self.cdp = cdp
        self.session = cdp.page_session_id
        self.frame_id = self.loader_id = self.context_id = None

    def call(self, method, params, timeout=CDP_TIMEOUT_S):
        return self.cdp.call(method, params, session_id=self.session, timeout=timeout)

    def frame(self):
        frame = self.call("Page.getFrameTree", {})["result"]["frameTree"]["frame"]
        if type(frame["id"]) is not str or type(frame["loaderId"]) is not str:
            raise ValueError("frame")
        return frame["id"], frame["loaderId"]

    def open(self):
        self.frame_id, self.loader_id = self.frame()
        world = self.call("Page.createIsolatedWorld", {"frameId": self.frame_id, "worldName": WORLD_NAME})
        self.context_id = world["result"]["executionContextId"]
        if type(self.context_id) is not int:
            raise ValueError("context")

    def run(self, script, argument, timeout=CDP_TIMEOUT_S):
        """The script's returned object; a thrown page exception or a malformed reply is an error here, with no text kept."""
        reply = self.call("Runtime.callFunctionOn", {
            "functionDeclaration": script, "executionContextId": self.context_id, "arguments": [{"value": argument}],
            "returnByValue": True, "awaitPromise": False}, timeout)
        inner = reply["result"]
        if "exceptionDetails" in inner:
            raise ValueError("page exception")
        value = inner["result"]["value"]
        if type(value) is not dict:
            raise ValueError("value")
        return value


def _inspect(page, nonce):
    try:
        page.open()
        found = page.run(INSPECT_JS, nonce)
        origin = url_origin(found["origin"]) if type(found["origin"]) is str else None
        fields = found["fields"]
        if not (type(fields) is dict and all(type(fields.get(kind)) is bool for kind in FIELDS) and type(found["form"]) is bool):
            raise ValueError("fields")
    except Exception:  # noqa: BLE001 - no handle, no page, a CDP error or a malformed reply: never carry its text
        raise _Stop(_result(BROWSER_REQUIRED)) from None
    if origin is None:
        raise _Stop(_result(NO_MATCHING_LOGIN))  # an opaque origin (about:blank, file:, data:, a sandbox) names no site
    if not any(fields.values()):
        raise _Stop(_result(NO_FIELDS))
    if not found["form"]:
        raise _Stop(_result(FORM_NOT_SUBMITTABLE))  # a form is always submitted: with none to submit nothing is typed, nothing is asked for
    return origin, {kind: fields[kind] for kind in FIELDS}


# What is known of the write call. ``verdict``: None for a usable reply, else the fixed refusal for it. ``filled``/``submitted``: None when the
# page's reply was not read (a timeout, an error): unknown, not "nothing". ``touched``: False only when the script itself said it wrote nothing.
class Wrote:
    def __init__(self, verdict, filled, submitted, touched):
        self.verdict, self.filled, self.submitted, self.touched = verdict, filled, submitted, touched


def _write(page, plan):
    """The one write call. Never raises: every failure is a ``Wrote``."""
    try:
        done = page.run(WRITE_JS, plan, WRITE_TIMEOUT_S)
        if done.get("code") != "ok":
            return Wrote(ORIGIN_CHANGED, None, None, done.get("code") not in ("nonce", "origin", "form"))  # these three wrote nothing
        if type(done.get("submitted")) is not bool or not isinstance(done.get("filled"), list):
            return Wrote(ORIGIN_CHANGED, None, None, True)
        filled = [kind for kind in FIELDS if kind in done["filled"]]
        return Wrote(None if filled else NO_FIELDS, filled, done["submitted"], bool(filled))
    except TimeoutError:
        return Wrote(UNCERTAIN, None, None, True)  # the page may have taken the write
    except Exception:  # noqa: BLE001 - a CDP error, a dropped connection or a page exception: its text is dropped on purpose
        return Wrote(UNCERTAIN, None, None, True)  # the answer is lost, not the write: the form may have been typed and submitted


def _clean(page, nonce, sleep, wait):
    """The final check: True only when a read-back of the current top-level document found no password or code value in it. Never raises.

    ``wait``: a form was, or may have been, submitted (not known to be unsubmitted), so give the page up to ``SUBMIT_WAIT_S`` to leave the document. A new document (another ``loaderId``) gets a
    new isolated world; one still being parsed is read again until the same budget is spent. Any CDP error, a dropped handle, a document still
    loading at the end or a non-empty field after the clearing is False. One clearing, no retry of it."""
    try:
        waited, changed = 0.0, False
        if wait:
            while not changed and waited < SUBMIT_WAIT_S:
                sleep(POLL_S)
                waited += POLL_S
                changed = page.frame()[1] != page.loader_id
        else:
            changed = page.frame()[1] != page.loader_id
        if changed:
            page.open()
        while True:
            done = page.run(CLEAR_JS, {"nonce": nonce})
            if done.get("ready") is True or waited >= SUBMIT_WAIT_S:
                return done.get("code") == "ok" and done.get("ready") is True and done.get("left") == 0
            sleep(POLL_S)
            waited += POLL_S
    except Exception:  # noqa: BLE001 - the text of the error is dropped on purpose
        return False


def fill_login(core, args, task_id, capture, focus, sleep=time.sleep):
    """The whole call; returns the result dict. Never raises."""
    try:
        return _fill_login(core, args, task_id, capture, focus, sleep)
    except _Stop as stop:
        return stop.result
    except Exception:  # noqa: BLE001 - never raise into the host, never carry exception text
        return _result(DISABLED)


def _fill_login(core, args, task_id, capture, focus, sleep):
    vault, item_id = _parse(args)
    _gate(core, vault)
    try:
        focus(task_id or "default")
    except Exception:  # noqa: BLE001 - an injected focus that raises: the session stays as it is
        pass
    try:
        cdp = capture(task_id or "default")
        page = _Page(cdp)
    except Exception:  # noqa: BLE001 - no browser session, no attached page
        raise _Stop(_result(BROWSER_REQUIRED)) from None
    nonce = secrets.token_hex(16)
    origin, fields = _inspect(page, nonce)
    request = dict({"origin": origin}, **fields)
    if vault is not None:
        request["vault"] = vault
    if item_id is not None:
        request["item_id"] = item_id
    receipt = core.call(FILL, request)
    triple = (receipt.get("outcome"), receipt.get("code"), receipt.get("next_action"))
    if triple[0] != "ok":
        extra = {"candidates": receipt["candidates"]} if triple[0] == "ambiguous" and isinstance(receipt.get("candidates"), list) else {}
        return _result(triple, filled=[], submitted=False, **extra)
    plan = {"nonce": nonce, "origin": origin, "values": receipt["credentials"]}
    chosen = {"vault": receipt["vault"], "item_id": receipt["item_id"]}  # non-secret: a later call can name the same login
    del receipt
    # From the write call on, the final check always runs, whatever the write does
    wrote, clean = Wrote(UNCERTAIN, None, None, True), False
    try:
        wrote = _write(page, plan)
    finally:
        del plan
        clean = _clean(page, nonce, sleep, wrote.submitted is not False) if wrote.touched else True
    if not clean:
        known = {} if wrote.filled is None else {"filled": wrote.filled, "submitted": wrote.submitted}
        return _result(CLEANUP_UNVERIFIED, **known)
    if wrote.verdict is not None:
        return _result(wrote.verdict)
    return _result(OK, filled=wrote.filled, submitted=wrote.submitted, **chosen)


def make_handler(core, capture, focus, sleep=time.sleep):
    def handler(args, **kwargs):  # host task/session kwargs other than task_id are ignored and never logged
        return json.dumps(fill_login(core, args, kwargs.get("task_id"), capture, focus, sleep), sort_keys=True)

    return handler
