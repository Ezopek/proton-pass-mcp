
  function visible(el) {
    if (!el.isConnected || el.disabled || el.readOnly) return false;
    var rects = el.getClientRects();
    if (!rects.length || rects[0].width === 0 || rects[0].height === 0) return false;
    var cs = getComputedStyle(el);
    return cs.visibility !== "hidden" && cs.display !== "none";
  }
  // the form that owns an input or a button, by the prototype getter (not el.form); anything else has none
  function ownerOf(el) {
    var tag = el.localName;
    if (tag !== "input" && tag !== "button") return null;
    return Object.getOwnPropertyDescriptor(tag === "input" ? HTMLInputElement.prototype : HTMLButtonElement.prototype, "form").get.call(el);
  }
  function up(n) { return n.parentNode || n.host || null; }
  function inside(root, el) { for (var n = el; n; n = up(n)) { if (n === root) return true; } return false; }
  // is b after a in document order; the tree of an open shadow root counts as before the light children of its host
  function after(a, b) {
    function chain(n) { var c = []; for (; n; n = up(n)) c.unshift(n); return c; }
    var ca = chain(a), cb = chain(b), i = 0;
    while (i < ca.length && i < cb.length && ca[i] === cb[i]) i++;
    if (i === ca.length || i === cb.length) return false;
    if (ca[i].nodeType === 11) return true;
    if (cb[i].nodeType === 11) return false;
    return !!(ca[i].compareDocumentPosition(cb[i]) & Node.DOCUMENT_POSITION_FOLLOWING);
  }
  // a button of the page that may submit it: it has no owner form, is shown and enabled
  function usable(el) { return visible(el) && el.getAttribute("aria-disabled") !== "true" && ownerOf(el) === null; }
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
  // a control with a word of the exclusion list (Google, register, show, cancel, ...): never the button that signs in, whatever its type
  function excluded(el) { return wordsOf(el).some(inList(EXCLUDED)); }
