function (nonce) {/*CODE_RULES*//*DOM*/
  var st = { nonce: nonce, els: {} };
  globalThis.__ppFill = st;
  var inputs = [], controls = [];
  function isControl(el) {
    var type = (el.getAttribute("type") || "").toLowerCase();
    if (el.localName === "button") return type === "" || type === "submit" || type === "button";
    if (el.localName === "input") return type === "submit" || type === "button" || type === "image";
    return (el.getAttribute("role") || "").toLowerCase() === "button" && !(el.localName === "a" && el.hasAttribute("href"));
  }
  (function walk(root) {
    var all = root.querySelectorAll("*");
    for (var i = 0; i < all.length; i++) {
      if (all[i].tagName === "INPUT") inputs.push(all[i]);
      if (isControl(all[i])) controls.push(all[i]);
      if (all[i].shadowRoot) walk(all[i].shadowRoot);
    }
  })(document);
  // one whole field search over the visible fields that are not in skip; the second pass of the code-step rule below runs it again
  function attempt(skip) {
  var vis = inputs.filter(function (el) { return skip.indexOf(el) < 0 && visible(el); });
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
      return (!ownerOf(pass) || ownerOf(el) === ownerOf(pass)) && (el.compareDocumentPosition(pass) & Node.DOCUMENT_POSITION_FOLLOWING);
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
    var ok = skip.indexOf(el) < 0 && visible(el) && later(el) && boxMember(el);
    if (ok && run.length && ownerOf(run[0]) !== ownerOf(el)) flush();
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
  // a page whose fields sit in no <form>: the secret fields (or, on a username-only step, the username) have no owner. Then the button that
  // submits is the one in the area R around the last of them, and the login field of a password step is the one in R (no R: a named one)
  function noOwner(el) { return ownerOf(el) === null; }
  var WORDS = ["login", "signin", "logon", "submit", "continue", "next", "verify", "confirm"];
  var EXCLUDED = ["google", "apple", "facebook", "microsoft", "github", "sso", "passkey", "register", "signup", "create", "forgot", "reset", "cancel",
                  "back", "show", "hide", "toggle", "resend", "send", "pay", "buy", "order", "delete", "remove"];
  // whole words of the attributes and the text of a control (never a substring); "sign in" and "log in" also as one word
  function wordsOf(el) {
    var parts = [];
    ["id", "name", "class", "aria-label", "title", "value"].forEach(function (a) {
      var v = el.getAttribute(a);
      if (v) parts.push(v.replace(/(\p{Ll})(\p{Lu})/gu, "$1 $2"));
    });
    parts.push(el.textContent || "");
    var words = parts.join(" ").toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean), out = words.slice();
    for (var i = 0; i + 1 < words.length; i++) {
      if ((words[i] === "sign" || words[i] === "log") && (words[i + 1] === "in" || words[i + 1] === "on")) out.push(words[i] + words[i + 1]);
    }
    return out;
  }
  function inList(list) { return function (w) { return list.indexOf(w) >= 0; }; }
  // from the anchor up, ancestor by ancestor (a shadow host counts), the first level with exactly one candidate after the anchor: an explicit
  // type=submit one, else one with a sign-in word; a control with an excluded word never counts. Two or more at a level end the search.
  function findButton(anchor) {
    for (var level = up(anchor); level && level !== document.documentElement && level !== document; level = up(level)) {
      if (level.nodeType !== 1) continue;
      // a control with an excluded word (Google, register, show, ...) is no candidate, whatever its type
      var cands = controls.filter(function (c) {
        return inside(level, c) && usable(c) && after(anchor, c) && !wordsOf(c).some(inList(EXCLUDED));
      });
      var submits = cands.filter(function (c) { return (c.getAttribute("type") || "").toLowerCase() === "submit"; });
      if (submits.length === 1) return { button: submits[0], region: level };
      if (submits.length > 1) return null;
      var wordy = cands.filter(function (c) { var w = wordsOf(c); return w.some(inList(WORDS)); });
      if (wordy.length === 1) return { button: wordy[0], region: level };
      if (wordy.length > 1) return null;
    }
    return null;
  }
  var secrets = [pass].concat(boxes || [otp]).filter(Boolean);
  var formless = secrets.length ? secrets.every(noOwner) : !!user && noOwner(user);
  var button = null;
  if (formless) {
    var anchor = secrets.length ? secrets.reduce(function (a, b) { return after(a, b) ? b : a; }) : user;
    var hit = findButton(anchor);
    if (pass) {
      var cand = texts.filter(function (el) { return !searchLike(el) && after(el, pass); });
      var isNamed = function (el) { return el.type === "email" || /(^|\s)(username|email)(\s|$)/.test(ac(el)) || userByName(el); };
      var pool = hit ? cand.filter(function (el) { return inside(hit.region, el); }) : cand.filter(isNamed);
      var nm = pool.filter(function (el) { return /(^|\s)(username|email)(\s|$)/.test(ac(el)); });
      user = nm.length ? nm[nm.length - 1] : (pool.length ? pool[pool.length - 1] : null);
    }
    var every = [user, pass].concat(boxes || [otp]).filter(Boolean);
    formless = every.every(noOwner);  // an owned login field beside secret fields without owner: a page half in a form
    if (formless && hit && every.every(function (el) { return inside(hit.region, el); })) button = hit.button;
  }
  // submittable: every field found is in one <form> that can requestSubmit (an identifier-only step is its single field)
  var found = [user, pass].concat(boxes || [otp]).filter(Boolean);
  var form = found.length ? ownerOf(found[0]) : null;
  var one = !!form && typeof form.requestSubmit === "function" && found.every(function (el) { return ownerOf(el) === form; });
  return { user: user, pass: pass, otp: otp, boxes: boxes, button: button, found: found, form: form, one: one, formless: formless };
  }
  // a page whose code step opens over the old sign-in form: the first search found fields but neither one form nor no form. Then the fields
  // the page itself puts behind the dialog (inert, aria-hidden, outside an open modal, or covered at their centre) are left out and the
  // search runs once more. Its result stands only when it has the code field and a shape accepted today.
  function modals() {
    var out = [];
    (function walk(root) {
      var all = root.querySelectorAll("*");
      for (var i = 0; i < all.length; i++) {
        var m = false;
        try { m = all[i].matches("dialog:modal"); } catch (e) { m = false; }
        if (m || (all[i].getAttribute("aria-modal") === "true" && all[i].getClientRects().length > 0)) out.push(all[i]);
        if (all[i].shadowRoot) walk(all[i].shadowRoot);
      }
    })(document);
    return out;
  }
  function topAt(x, y) {
    var el = document.elementFromPoint(x, y);
    while (el && el.shadowRoot) {
      var inner = el.shadowRoot.elementFromPoint(x, y);
      if (!inner || inner === el) break;
      el = inner;
    }
    return el;
  }
  function behind(el, open) {
    for (var n = el; n; n = up(n)) {
      if (n.nodeType === 1 && (n.hasAttribute("inert") || n.getAttribute("aria-hidden") === "true")) return true;
    }
    if (open.some(function (m) { return !inside(m, el); })) return true;
    var r = el.getClientRects()[0], x = r.left + r.width / 2, y = r.top + r.height / 2;
    if (x < 0 || y < 0 || x >= window.innerWidth || y >= window.innerHeight) return false;  // no evidence outside the window
    var top = topAt(x, y);
    if (top === el) return false;
    var label = top && top.closest ? top.closest("label") : null;
    return !(label && label.control === el);
  }
  var res = attempt([]);
  if (res.found.length && !res.one && !(res.formless && res.found.length > 0)) {
    var open = modals(), skip = inputs.filter(function (el) { return visible(el) && behind(el, open); });
    if (skip.length) {
      var again = attempt(skip);
      if (again.otp && (again.one || again.formless)) res = again;
    }
  }
  st.els = { username: res.user, password: res.pass, otp: res.otp };
  st.boxes = res.boxes;
  st.formless = res.formless;
  st.button = res.button;
  // the form's target must have the page's origin: the prototype getter (not form.action, which a field named "action" shadows) gives the resolved URL
  var same = true;
  var form = res.form;
  if (form) {
    try { same = new URL(Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action").get.call(form)).origin === location.origin; }
    catch (e) { same = false; }
  }
  return { origin: location.origin, fields: { username: !!res.user, password: !!res.pass, otp: !!res.otp }, form: res.one, action: same,
           formless: res.formless && res.found.length > 0 };
}
