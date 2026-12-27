async function (plan) {/*DOM*/
  var st = globalThis.__ppFill;
  if (!st || st.nonce !== plan.nonce) return { code: "nonce" };
  if (location.origin !== plan.origin) return { code: "origin" };
  var kinds = ["username", "password", "otp"].filter(function (kind) { return typeof plan.values[kind] === "string"; });
  // a code field is one element, or the boxes the inspection found (one character each)
  var groups = kinds.map(function (kind) { return kind === "otp" && st.boxes ? st.boxes : [st.els[kind]]; });
  // a page without a <form> (the inspection found no owner): the fields must still have none; otherwise the one form of them
  var formless = st.formless === true;
  var form = !formless && groups.length && groups[0][0] ? ownerOf(groups[0][0]) : null;
  // the page may have changed since the inspection (also inside the loop below, by an input listener): all fields, one form that posts to this origin, or nothing
  function sameAction() {
    if (formless) return groups.every(function (g) { return g.every(function (el) { return !el || !el.isConnected || ownerOf(el) === null; }); });
    try { return new URL(Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action").get.call(form)).origin === location.origin; }
    catch (e) { return false; }
  }
  // boxes: exactly one per character of the code, else nothing is typed
  function whole() {
    return (formless || (!!form && typeof form.requestSubmit === "function")) && sameAction() &&
      groups.every(function (g, i) {
        return (g.length === 1 || g.length === plan.values[kinds[i]].length) &&
          g.every(function (el) { return el && el.isConnected && ownerOf(el) === (formless ? null : form); });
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
      el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
      el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
      typed++;
    });
    if (typed === groups[i].length) filled.push(kind);
  });
  if (moved || !sameAction()) return { code: "action", filled: filled };  // typed, but the form no longer posts to this origin: not submitted, not success
  // the submit buttons of the form: button (type submit, also by default) and input (type submit or image) that it owns, also bound with form=,
  // hidden and disabled ones included; a control with a word of the exclusion list is no candidate
  function candidates() {
    var out = [];
    (function walk(root) {
      var all = root.querySelectorAll("button, input");
      for (var i = 0; i < all.length; i++) {
        var el = all[i], tag = el.localName;
        var type = Object.getOwnPropertyDescriptor(tag === "input" ? HTMLInputElement.prototype : HTMLButtonElement.prototype, "type").get.call(el);
        if (ownerOf(el) === form && (tag === "button" ? type === "submit" : type === "submit" || type === "image") && !excluded(el)) out.push(el);
      }
      var hosts = root.querySelectorAll("*");
      for (var j = 0; j < hosts.length; j++) { if (hosts[j].shadowRoot) walk(hosts[j].shadowRoot); }
    })(document);
    return out;
  }
  function clickable(el) { return visible(el) && el.getAttribute("aria-disabled") !== "true"; }
  function pause(ms) { return new Promise(function (resolve) { setTimeout(resolve, ms); }); }
  // the only candidate if it can be clicked now; null: none or several (requestSubmit() instead); undefined: the only one, not clickable yet
  function look() {
    var list = candidates();
    return list.length !== 1 ? null : clickable(list[0]) ? list[0] : undefined;
  }
  // the origin that a form target (a resolved URL) has; a target that does not parse has none
  function originOf(url) { try { return new URL(url).origin; } catch (e) { return null; } }
  // the click or requestSubmit() runs with one submit listener on the window (bubbling, so after the page's own): an event that the page did not
  // cancel is a native submission; one to another origin, or a GET with a password or a code in it, is cancelled. Returns the reason or "".
  function send(button, sensitive) {
    var reason = "";
    function guard(e) {
      if (e.defaultPrevented) return;
      var by = Object.getOwnPropertyDescriptor(SubmitEvent.prototype, "submitter").get.call(e);
      var proto = by ? (by.localName === "input" ? HTMLInputElement.prototype : HTMLButtonElement.prototype) : null;
      var own = function (attr, getter) { return by && by.hasAttribute(attr) ? Object.getOwnPropertyDescriptor(proto, getter).get.call(by) : ""; };
      var target = own("formaction", "formAction") || Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action").get.call(form);
      var method = own("formmethod", "formMethod") || Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "method").get.call(form);
      if (originOf(target) !== location.origin) reason = "origin";
      else if (method === "get" && sensitive) reason = "get";
      if (reason) e.preventDefault();
    }
    // a button whose formaction goes to another origin is not clicked: the form's own target is used
    if (button && button.hasAttribute("formaction") &&
        originOf(Object.getOwnPropertyDescriptor(button.localName === "input" ? HTMLInputElement.prototype : HTMLButtonElement.prototype, "formAction").get.call(button)) !== location.origin) {
      button = null;
    }
    // submit does not cross a shadow root: a form in one is watched from its root
    var root = form.getRootNode(), watch = root.nodeType === 11 ? root : window;
    watch.addEventListener("submit", guard, false);
    try {
      if (button) button.click(); else form.requestSubmit();
    } finally {
      watch.removeEventListener("submit", guard, false);
    }
    return reason;
  }
  var submitted = false, enter = false;
  if (filled.length === kinds.length && whole()) {
    if (!formless) {
      // the form's only submit button is clicked (a page may react to the click alone), else requestSubmit()
      // no await when the button is ready: a page may re-render in a microtask, and the click must be in the same turn as the choice
      var button = look(), until = Date.now() + 1000;
      while (button === undefined) {
        if (Date.now() >= until) { button = null; break; }
        await pause(50);
        if (location.origin !== plan.origin || !whole()) return { code: "action", filled: filled };  // the form or the origin changed while waiting
        button = look();
      }
      var reason = send(button, filled.indexOf("password") >= 0 || filled.indexOf("otp") >= 0);
      if (reason) return { code: "blocked", reason: reason };
      submitted = true;
    } else if (st.button) {
      // the one sign-in button of the inspection, still there, shown, enabled and owned by no form; else nothing is clicked
      if (st.button.isConnected && usable(st.button)) { st.button.click(); submitted = true; }
    } else {
      // no one button: the host sends a trusted Enter to the last field typed
      var lastGroup = groups[groups.length - 1];
      lastGroup[lastGroup.length - 1].focus();
      enter = true;
    }
  }
  return { code: "ok", filled: filled, submitted: submitted, enter: enter };
}
