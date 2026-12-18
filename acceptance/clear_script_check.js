// Run by test_clear_script.py with node. Synthetic data only. A minimal fake DOM, just enough for the final-check script (clear.js)
// to run unchanged: it models a single-page sign-in whose app state is replaced when a new step is shown, and whose old step's form
// elements stay detached but keep their listeners (what a component framework does).
"use strict";
const fs = require("fs");
const path = require("path");
const js = (name) => fs.readFileSync(path.join(__dirname, "..", "internal", "fill", "js", name), "utf8");
const CLEAR = js("clear.js").replace("/*CODE_RULES*/", js("coderules.js"));

class Input {
  constructor(attrs) { this.attrs = Object.assign({}, attrs); this.listeners = {}; this.parent = null; this.connected = false; this._v = ""; }
  get type() { return this.attrs.type || "text"; }
  get tagName() { return "INPUT"; }
  get inputMode() { return ""; }
  get pattern() { return ""; }
  get maxLength() { return this.attrs.maxlength === undefined ? -1 : Number(this.attrs.maxlength); }
  get isConnected() { return this.connected; }
  get shadowRoot() { return null; }
  getAttribute(n) { return n in this.attrs ? this.attrs[n] : null; }
  removeAttribute(n) { delete this.attrs[n]; }
  addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
  dispatchEvent(ev) { for (let n = this; n; n = n.parent) (n.listeners[ev.type] || []).forEach((f) => f({ type: ev.type, target: this })); return true; }
}
Object.defineProperty(Input.prototype, "value", { get() { return this._v; }, set(v) { this._v = String(v); }, configurable: true });
const document = { readyState: "complete", all: [], querySelectorAll() { return this.all.filter((e) => e.connected); } };

// the page's app: one state object; the form of a step keeps its own data and, on any field event, hands it to the app as the whole state
const app = { state: {} };
function showStep(fields) {
  const form = { data: {}, parent: null, listeners: {} };
  const els = {};
  fields.forEach((attrs) => {
    const el = new Input(attrs); el.parent = form; el.connected = true; document.all.push(el); els[attrs.name] = el; form.data[attrs.name] = "";
    const onEvent = () => { form.data = Object.assign({}, form.data, { [attrs.name]: el.value }); app.state = form.data; };
    form.listeners.input = (form.listeners.input || []).concat(onEvent); form.listeners.change = (form.listeners.change || []).concat(onEvent);
  });
  app.state = form.data;
  return els;
}
function replaceStep(els) { Object.values(els).forEach((el) => { el.connected = false; }); }  // detached, listeners kept

globalThis.document = document;
globalThis.HTMLInputElement = Input;
globalThis.Event = class { constructor(type) { this.type = type; } };
const nonce = "n1";
const clear = () => (0, eval)("(" + CLEAR + ")")({ nonce });

// step 1: username and password; the sign-in script tracked the password field; the page then shows step 2 (the code alone)
const one = showStep([{ name: "username", type: "text", autocomplete: "username" }, { name: "password", type: "password", autocomplete: "current-password" }]);
one.username.value = "synthetic-user"; one.password.value = "synthetic-secret";
globalThis.__ppFill = { nonce, els: { password: one.password } };
replaceStep(one);
const two = showStep([{ name: "code", type: "text", autocomplete: "one-time-code", maxlength: "6" }]);
const before = JSON.stringify(Object.keys(app.state));
const out = clear();

const fail = (m) => { console.error("FAIL: " + m); process.exit(1); };
if (JSON.stringify(Object.keys(app.state)) !== before || Object.keys(app.state).join() !== "code") fail("the page's state after the final check is " + JSON.stringify(Object.keys(app.state)) + ", want the code step's own fields only");
if (one.password.value !== "") fail("the detached password field still holds its value");
if (out.code !== "ok" || out.left !== 0) fail("the read-back is not clean: " + JSON.stringify(out));
console.log("ok");
