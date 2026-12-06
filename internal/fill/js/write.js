function (plan) {/*DOM*/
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
  var submitted = false, enter = false;
  if (filled.length === kinds.length && whole()) {
    if (!formless) {
      form.requestSubmit();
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