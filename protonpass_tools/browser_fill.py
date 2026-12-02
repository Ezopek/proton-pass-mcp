"""Host boundary of the browser login fill: logs in on the page a CDP-driven browser already has open.

It imports no browser or host module and runs no process. The CDP handle is injected: ``fill_login`` takes an ``open_page`` callable that
gets the origin the model asked for and returns the handle on the one tab whose main document has that origin (``cdp.make_open_page``), raises
``AmbiguousTab`` when several tabs have it and any other exception when there is none. The tests inject fakes. It opens no socket itself.

One call, in this order (the design is the browser-login-fill proposal, settled here):

1. The model's input is closed: ``origin`` (required, exactly ``scheme://host[:port]`` as ``core.url_origin`` spells it), ``item_id``
   (optional) and ``item_title`` (the entry's name, required if and only if there is an ``item_id``; the client's permission prompt shows
   it, and the Core refuses a title that does not belong to the item before any secret is read). No URL, value, endpoint, selector or switch exists to name; the tool always submits.
2. The permission gate: ``core.call("status")`` must show a vault with ``fill`` enabled, else the call ends before any tab was opened or
   page script ran. (This is a second log record of the server for the call: one ``status`` line before the ``fill`` line.)
3. The handle: ``open_page(origin)``. Several tabs: ``ambiguous_tab``; none or a failure: ``browser_required``. The handle is closed when
   the call ends.
4. Inspection, in an ISOLATED WORLD of the top-level frame (``Page.createIsolatedWorld``): the page's own scripts cannot read its globals, so
   the one-time nonce and the element references kept there are not forgeable by the page; the DOM is shared. The inspection reads
   ``location.origin`` of the top document, finds the username, password and code fields (visible, enabled, top document and open shadow
   roots only; iframes are not looked into) and returns the origin, which fields exist, whether they all sit in one ``<form>`` that has
   ``requestSubmit`` and whether that form's ``action`` has the page's origin, nothing else. Another origin than the requested one, or an
   ``action`` on another origin: ``origin_changed``, nothing written, no secret asked for. No such form: ``form_not_submittable``.
5. ``core.call("fill", ...)`` with that origin: it selects the login (exact origin), checks the snapshot and returns the secrets to this
   process only (``Core._fill``). It refuses (a code field without ``fill_otp``, a field the item has no value for) before anything is typed,
   so a form is never filled in part.
6. One ``Runtime.callFunctionOn`` in the same isolated world context writes the values and submits the form. The script itself checks nonce,
   ``location.origin``, the form and its ``action`` first and answers ``origin_changed`` before it writes anything, and stops typing (``origin_changed``, never ``ok``) when a listener of the page moves the
   ``action`` to another origin while the fields are typed. A navigation destroys
   the context, so the CDP call fails; so does a lost answer after the write, and the two cannot be told apart: a CDP error is
   ``commit_unknown``.
7. From that call on, whatever happens (a reply, a refusal, a timeout, a CDP error, a dropped connection), the final check runs: it waits for
   the page to leave the document after a submit (``SUBMIT_WAIT_S``), clears every password and code field of the top-level document that is
   current then (the same one, or the new one in a new isolated world) and reads them back. A failed or non-empty read-back is
   ``cleanup_unverified``, never ``ok``. No retry.

The result holds fixed words, the candidates of an ambiguity (a title only for a vault with ``titles``) and booleans. Never a password,
username, code, seed, URL or tab detail; every exception is turned into a fixed code and no text of it is kept or logged. The final check
protects the DOM of the current top-level document against an ordinary page read; it does not protect against code that reads the page's
own script state, the host's CDP events or the browser's profile files.
"""

import secrets
import time

from .core import FILL, url_origin

CDP_TIMEOUT_S = 5.0
WRITE_TIMEOUT_S = 3.0  # the TOTP code is checked for MIN_OTP_VALIDITY_S left; the write must not outlive that margin
SUBMIT_WAIT_S = 3.0  # how long after a submit the page may take to leave the document (and, there, to finish parsing) before the check
POLL_S = 0.25
WORLD_NAME = "protonpass_fill"
FIELDS = ("username", "password", "otp")

# (outcome, code, next_action) of this tool's own refusals; the Core's triples are copied as they come.
BROWSER_REQUIRED = ("unavailable", "browser_required", "correct_request")
NO_FIELDS = ("not_found", "no_fields", "correct_request")
AMBIGUOUS_TAB = ("ambiguous", "ambiguous_tab", "narrow_scope")
ORIGIN_CHANGED = ("denied", "origin_changed", "none")
INVALID_REQUEST = ("denied", "invalid_request", "correct_request")
SCOPE_DENIED = ("denied", "scope_denied", "contact_operator")
DISABLED = ("unavailable", "capability_disabled", "inspect_capability")
FORM_NOT_SUBMITTABLE = ("denied", "form_not_submittable", "none")
UNCERTAIN = ("uncertain_write", "commit_unknown", "contact_operator")
CLEANUP_UNVERIFIED = ("uncertain_write", "cleanup_unverified", "contact_operator")  # after the first write only: the fields' state is unknown
OK = ("ok", "none", "none")

# The code-field rules, ONE text: it is pasted into INSPECT_JS (which chooses the field to fill) and into the ``secretish`` check of CLEAR_JS
# (which must see everything the inspection could have filled). The functions read one input element and nothing else.
CODE_RULES_JS = r"""
  function acOf(el) { return (el.getAttribute("autocomplete") || "").toLowerCase(); }
  function hasCodeHint(el) { return acOf(el).indexOf("one-time-code") >= 0; }
  function numericHint(el) { return el.inputMode === "numeric" || el.type === "tel" || el.type === "number" || /\d|0-9/.test(el.pattern || ""); }
  function textLike(el) { return el.type === "text" || el.type === "tel" || el.type === "number"; }
  // a name or id is cut into tokens at anything but a letter or digit and at a change of case (otpCode -> otp, code); letter/digit is no boundary (2fa)
  function nameTokens(text) {
    return text.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  }
  // a name or id that says another kind of code (backup, sms, ...): never the one-time code, by any rule
  function excludedName(el) {
    return [el.getAttribute("name"), el.getAttribute("id")].some(function (a) {
      var joined = nameTokens(a || "").join("");
      return ["backup", "recovery", "sms", "email", "mail", "phone", "tel", "postal", "zip", "promo", "coupon", "captcha"].some(function (w) { return joined.indexOf(w) >= 0; });
    });
  }
  // "strong": a name that says one-time code; "weak": code, passcode, token, pin; "": neither, or an excluded kind of code (backup, sms, ...)
  function nameClass(el) {
    if (excludedName(el)) return "";
    var strong = false, weak = false, attrs = [el.getAttribute("name"), el.getAttribute("id")];
    for (var i = 0; i < attrs.length; i++) {
      var tokens = nameTokens(attrs[i] || ""), joined = tokens.join("");
      var has = function (list) { return list.some(function (w) { return tokens.indexOf(w) >= 0; }); };
      var inside = function (list) { return list.some(function (w) { return joined.indexOf(w) >= 0; }); };
      if (has(["otp", "totp", "2fa", "tfa", "mfa", "twofa"]) ||
          inside(["onetimecode", "twofactor", "twofa", "authcode", "verificationcode", "otpcode", "otpattempt"])) strong = true;
      else if (has(["code", "passcode", "token", "pin"])) weak = true;
    }
    return strong ? "strong" : weak ? "weak" : "";
  }
  function lengthOk(el) { return el.maxLength === -1 || (el.maxLength >= 4 && el.maxLength <= 10); }
  // a masked field that names itself a one-time code is the code and never the account password
  function maskedCode(el) { return el.type === "password" && !hasCodeHint(el) && nameClass(el) === "strong"; }
  // what one field must look like for each rule: a short numeric field, a code name (strong, or weak: no numeric hint needed), a single-digit box
  function shortCode(el) { return textLike(el) && (hasCodeHint(el) || !excludedName(el)) && el.maxLength >= 4 && el.maxLength <= 10 && numericHint(el); }
  function namedCode(el) { return lengthOk(el) && (maskedCode(el) || (textLike(el) && nameClass(el) !== "")); }
  function boxMember(el) {
    var coded = hasCodeHint(el);
    return (textLike(el) || (coded && el.type === "password")) && (el.maxLength === 1 || el.maxLength === -1) && (coded || numericHint(el));
  }
"""

# -- page scripts: static text, run as function declarations in the isolated world (arguments travel as CDP argument values) -----------
INSPECT_JS = r"""function (nonce) {/*CODE_RULES*/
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
  function ac(el) { return acOf(el); }
  var coded = vis.filter(hasCodeHint);
  // a username-only step: a text/email field whose name or id has a whole token that says identifier, and that is no search field
  function inSearch(el) {
    for (var n = el; n; n = n.parentNode || n.host) {
      if (n.nodeType === 1 && (n.localName === "search" || (n.getAttribute("role") || "").toLowerCase() === "search")) return true;
    }
    return false;
  }
  function tokensOf(el) {
    var tokens = [];
    [el.getAttribute("name"), el.getAttribute("id")].forEach(function (a) { tokens = tokens.concat(nameTokens(a || "")); });
    return tokens;
  }
  function searchLike(el) {
    return tokensOf(el).some(function (w) { return w === "search" || w === "query" || w === "q"; }) || inSearch(el);
  }
  // a field that names a code of any kind (also an e-mail or SMS one, which nameClass leaves out) is never the username
  function codeNamed(el) {
    var tokens = tokensOf(el), joined = tokens.join("");
    return tokens.some(function (w) { return ["otp", "totp", "2fa", "tfa", "mfa", "twofa", "code", "passcode", "token", "pin"].indexOf(w) >= 0; }) ||
      ["onetimecode", "twofactor", "authcode", "verificationcode", "otpcode", "otpattempt"].some(function (w) { return joined.indexOf(w) >= 0; });
  }
  function userByName(el) {
    return tokensOf(el).some(function (w) { return ["user", "username", "login", "email", "identifier"].indexOf(w) >= 0; }) &&
      !searchLike(el) && !codeNamed(el);
  }
  var passwords = vis.filter(function (el) { return el.type === "password" && coded.indexOf(el) < 0 && !maskedCode(el); });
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
    var named2 = texts.filter(function (el) { return !searchLike(el) && (el.type === "email" || /(^|\s)(username|email)(\s|$)/.test(ac(el))); });
    // a field declared as an identifier decides alone; only when there is none, one field whose name or id says so (and is no search field) is it
    var byName2 = named2.length ? [] : texts.filter(userByName);
    if (named2.length === 1) user = named2[0];
    else if (!named2.length && byName2.length === 1) user = byName2[0];
  }
  function later(el) { return el !== pass && el !== user && (!pass || (pass.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_FOLLOWING)); }
  // groups of single-digit boxes: 6 or 8 visible boxes in a row, in one form, with no other input between them
  var runs = [], run = [];
  function flush() { if (run.length) runs.push(run); run = []; }
  inputs.forEach(function (el) {
    if (el.type === "hidden") return;
    var ok = visible(el) && later(el) && boxMember(el);
    if (ok && run.length && run[0].form !== el.form) flush();
    if (ok) run.push(el); else flush();
  });
  flush();
  var groups = runs.filter(function (r) { return r.length === 6 || r.length === 8; });
  // the rules in order; the first one that finds a candidate decides, and two or more candidates in it mean no code at all
  var otp = null, boxes = null;
  function pick(list) { if (list.length === 1) { boxes = list[0]; otp = boxes[0]; } }
  if (coded.length) {
    // fields that declare a code may be some or all of a row of boxes: then the row is the code field, and its size is checked at the write
    var own = groups.filter(function (g) { return g.some(function (el) { return coded.indexOf(el) >= 0; }); });
    if (own.length === 1 && coded.every(function (el) { return own[0].indexOf(el) >= 0; })) pick(own);
    else if (coded.length === 1) otp = coded[0];
  } else {
    var shorts = vis.filter(function (el) { return later(el) && shortCode(el); });
    if (shorts.length === 1) {
      otp = shorts[0];
    } else if (!shorts.length) {
      if (groups.length) {
        pick(groups);
      } else {
        var byName = vis.filter(function (el) { return later(el) && namedCode(el); });
        if (byName.length === 1) otp = byName[0];
      }
    }
  }
  st.els = { username: user, password: pass, otp: otp };
  st.boxes = boxes;
  // submittable: every field found is in one <form> that can requestSubmit (an identifier-only step is its single field)
  var found = [user, pass].concat(boxes || [otp]).filter(Boolean);
  var form = found.length ? found[0].form : null;
  var one = !!form && typeof form.requestSubmit === "function" && found.every(function (el) { return el.form === form; });
  // the form's target must have the page's origin: the prototype getter (not form.action, which a field named "action" shadows) gives the resolved URL
  var same = true;
  if (form) {
    try { same = new URL(Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action").get.call(form)).origin === location.origin; }
    catch (e) { same = false; }
  }
  return { origin: location.origin, fields: { username: !!user, password: !!pass, otp: !!otp }, form: one, action: same };
}""".replace("/*CODE_RULES*/", CODE_RULES_JS)

WRITE_JS = r"""function (plan) {
  var st = globalThis.__ppFill;
  if (!st || st.nonce !== plan.nonce) return { code: "nonce" };
  if (location.origin !== plan.origin) return { code: "origin" };
  var kinds = ["username", "password", "otp"].filter(function (kind) { return typeof plan.values[kind] === "string"; });
  // a code field is one element, or the boxes the inspection found (one character each)
  var groups = kinds.map(function (kind) { return kind === "otp" && st.boxes ? st.boxes : [st.els[kind]]; });
  var form = groups.length && groups[0][0] ? groups[0][0].form : null;
  // the page may have changed since the inspection (also inside the loop below, by an input listener): all fields, one form that posts to this origin, or nothing
  function sameAction() {
    try { return new URL(Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action").get.call(form)).origin === location.origin; }
    catch (e) { return false; }
  }
  // boxes: exactly one per character of the code, else nothing is typed
  function whole() {
    return !!form && typeof form.requestSubmit === "function" && sameAction() &&
      groups.every(function (g, i) {
        return (g.length === 1 || g.length === plan.values[kinds[i]].length) &&
          g.every(function (el) { return el && el.isConnected && el.form === form; });
      });
  }
  if (!whole()) return { code: "form" };
  var setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
  var filled = [], moved = false;
  kinds.forEach(function (kind, i) {
    var typed = 0, parts = groups[i].length > 1 ? plan.values[kind].split("") : [plan.values[kind]];
    groups[i].forEach(function (el, j) {
      if (moved || !el.isConnected) return;
      el.focus();
      // a listener of the page (on the focus, or on the field typed before) may have pointed the form at another origin: type nothing more
      if (!sameAction()) { moved = true; return; }
      setter.call(el, parts[j]);
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      typed++;
    });
    if (typed === groups[i].length) filled.push(kind);
  });
  if (moved || !sameAction()) return { code: "action", filled: filled };  // typed, but the form no longer posts to this origin: not submitted, not success
  var submitted = false;
  if (filled.length === kinds.length && whole()) {
    form.requestSubmit();
    submitted = true;
  }
  return { code: "ok", filled: filled, submitted: submitted };
}"""

# The final check. It holds no value and needs no state: it finds the password and code fields of the current top-level document itself
# (type=password or a password / one-time-code autocomplete hint, or any field the shared code rules (CODE_RULES_JS) accept: a short numeric field, a field
# with a code name, a single-digit box; not one declared a username; open shadow roots included, visible or not), and in the same document also the
# elements the inspection kept (every box of a group). Each non-empty one is cleared with the
# native setter, `input`/`change` and removal of the `value` attribute. The read-back then scans the document AGAIN (a listener may have
# replaced a field while it was cleared) and looks at every field of both scans. `ready` is false while the document is still being
# parsed: a field may still arrive, so nothing is verified yet.
CLEAR_JS = r"""function (plan) {/*CODE_RULES*/
  var st = globalThis.__ppFill;
  var tracked = st && st.nonce === plan.nonce ? [st.els.password, st.els.otp].concat(st.boxes || []) : [];
  function secretish(el) {
    var ac = acOf(el);
    if (el.type === "password" || /(^|\s)(current-password|new-password|one-time-code)(\s|$)/.test(ac)) return true;  // also a "show password" text field
    if (/(^|\s)(username|email)(\s|$)/.test(ac)) return false;  // the inspection takes these for the identifier, which is kept
    // the same rules the inspection chooses by, except the boxes: those are cleared only when the inspection tracked them (st.boxes), never by shape
    return shortCode(el) || namedCode(el);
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
}""".replace("/*CODE_RULES*/", CODE_RULES_JS)


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _result(triple, **extra):
    outcome, code, next_action = triple
    out = {"schema": "v1", "operation": "login", "outcome": outcome, "code": code, "next_action": next_action,
           "observed_at": _now()}
    out.update(extra)
    return out


class _Stop(Exception):
    """Internal: the call ends with this result. Carries no page or secret text."""

    def __init__(self, result):
        super().__init__("stop")
        self.result = result


def _parse(args):
    if not isinstance(args, dict) or "origin" not in args or not set(args) <= {"origin", "item_id", "item_title"}:
        raise _Stop(_result(INVALID_REQUEST))
    origin, item_id, item_title = args["origin"], args.get("item_id"), args.get("item_title")
    if (type(origin) is not str or url_origin(origin) != origin or ("item_id" in args) != ("item_title" in args)
            or any(name in args and (type(args[name]) is not str or not args[name]) for name in ("item_id", "item_title"))):
        raise _Stop(_result(INVALID_REQUEST))
    return origin, item_id, item_title


def _gate(core):
    """Refuse before any tab is opened or page script runs when no vault has `fill` on and bound to a backend."""
    status = core.call("status", {})
    if status.get("outcome") != "ok" or not isinstance(status.get("scope"), dict):
        raise _Stop(_result(DISABLED))
    operations = [entry.get("operations", {}).get(FILL) for entry in status["scope"].values() if isinstance(entry, dict)]
    if not any(operations):
        raise _Stop(_result(SCOPE_DENIED))
    if not any(op.get("enabled") for op in operations if op):
        raise _Stop(_result(DISABLED))


class AmbiguousTab(Exception):
    """Raised by ``open_page`` when several tabs have the requested origin."""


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


def _inspect(page, nonce, requested):
    try:
        page.open()
        found = page.run(INSPECT_JS, nonce)
        origin = url_origin(found["origin"]) if type(found["origin"]) is str else None
        fields = found["fields"]
        if not (type(fields) is dict and all(type(fields.get(kind)) is bool for kind in FIELDS)
                and type(found["form"]) is bool and type(found["action"]) is bool):
            raise ValueError("fields")
    except Exception:  # noqa: BLE001 - no handle, no page, a CDP error or a malformed reply: never carry its text
        raise _Stop(_result(BROWSER_REQUIRED)) from None
    if origin != requested:
        raise _Stop(_result(ORIGIN_CHANGED))  # the tab moved on since it was chosen (an opaque origin names no site and never equals)
    if not any(fields.values()):
        raise _Stop(_result(NO_FIELDS))
    if not found["form"]:
        raise _Stop(_result(FORM_NOT_SUBMITTABLE))  # a form is always submitted: with none to submit nothing is typed, nothing is asked for
    if not found["action"]:
        raise _Stop(_result(ORIGIN_CHANGED))  # the form would send what is typed to another origin: nothing is typed, nothing is asked for
    return {kind: fields[kind] for kind in FIELDS}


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


def fill_login(core, args, open_page, sleep=time.sleep):
    """The whole call; returns the result dict. Never raises."""
    try:
        return _fill_login(core, args, open_page, sleep)
    except _Stop as stop:
        return stop.result
    except Exception:  # noqa: BLE001 - never raise into the host, never carry exception text
        return _result(DISABLED)


def _fill_login(core, args, open_page, sleep):
    origin, item_id, item_title = _parse(args)
    _gate(core)
    try:
        cdp = open_page(origin)
    except AmbiguousTab:
        raise _Stop(_result(AMBIGUOUS_TAB)) from None
    except Exception:  # noqa: BLE001 - no browser, no tab with this origin, a failed exchange
        raise _Stop(_result(BROWSER_REQUIRED)) from None
    try:
        return _fill_page(core, origin, item_id, item_title, cdp, sleep)
    finally:
        try:
            cdp.close()
        except Exception:  # noqa: BLE001 - the connection is gone either way
            pass


def _fill_page(core, origin, item_id, item_title, cdp, sleep):
    page = _Page(cdp)
    nonce = secrets.token_hex(16)
    fields = _inspect(page, nonce, origin)
    request = dict({"origin": origin}, **fields)
    if item_id is not None:
        request["item_id"], request["item_title"] = item_id, item_title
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

