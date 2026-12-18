function (plan) {/*CODE_RULES*/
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
    // a field the page has already taken out of the document (a single-page sign-in replaces its form with the next step) is emptied
    // without events: its listeners are still attached and would hand the page's app the old form's data as if the user had typed it
    if (!el.isConnected) { el.removeAttribute("value"); cleared++; return; }
    el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
    el.removeAttribute("value");
    cleared++;
  });
  return { code: "ok", cleared: cleared, left: scan(seen).filter(dirty).length, ready: document.readyState !== "loading" };
}