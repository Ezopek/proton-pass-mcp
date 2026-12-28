// Package fill is the host boundary of the browser login fill: it logs in on the page a CDP-driven browser already has open.
// Port of the Python server's browser_fill.py.
//
// It imports no browser or host module and runs no process. The CDP handle is injected: Login takes an OpenPage callable that gets
// the origin the model asked for and returns the handle on the one tab whose main document has that origin (cdp.MakeOpenPage), fails
// with cdp.ErrAmbiguousTab when several tabs have it and with any other error when there is none. It opens no socket itself.
//
// One call, in this order:
//
//  1. The model's input is closed: origin (required, exactly scheme://host[:port] as core.URLOrigin spells it), item_id (optional) and
//     item_title (the entry's name, required if and only if there is an item_id). No URL, value, endpoint, selector or switch exists
//     to name; the tool always submits.
//  2. The permission gate: core.Call("status") must show a vault with fill enabled, else the call ends before any tab was opened or
//     page script ran.
//  3. The handle: OpenPage(origin). Several tabs: ambiguous_tab; none or a failure: browser_required. The handle is closed when the
//     call ends.
//  4. Inspection, in an ISOLATED WORLD of the top-level frame (Page.createIsolatedWorld): the page's own scripts cannot read its
//     globals, so the one-time nonce and the element references kept there are not forgeable by the page; the DOM is shared. The
//     inspection reads location.origin of the top document, finds the username, password and code fields and returns the origin, which
//     fields exist, whether they all sit in one <form> that has requestSubmit and whether that form's action has the page's origin, or
//     whether none of them has a form owner (formless), nothing else. Another origin than the requested one, or an action on another
//     origin: origin_changed, nothing written, no secret asked for. Fields partly in a form, or in several forms: form_not_submittable,
//     except when the page puts the old fields behind a code step: if the first search ends neither in one form nor in no form, the
//     search runs once more without the fields that are inert, aria-hidden, outside an open modal or covered at their centre; that
//     result stands only when it holds the code field and has one of the two accepted shapes, else the first result and its refusal stand.
//  5. core.Call("fill", ...) with that origin: it selects the login (exact origin), checks the snapshot and returns the secrets to this
//     process only. It refuses before anything is typed, so a form is never filled in part.
//  6. One Runtime.callFunctionOn in the same isolated world context writes the values and submits the form. The script itself checks
//     nonce, location.origin, the form and its action first, and stops typing when a listener of the page moves the action to another
//     origin. Without a form it clicks the one button, or focuses the last field and answers enter: this package then sends a trusted
//     Enter over CDP if the write call has time left (WriteTimeout), else nothing. A CDP error is commit_unknown.
//  7. From that call on, whatever happens, the final check runs: it waits for the page to leave the document after a submit
//     (SubmitWait), clears every password and code field of the top-level document that is current then and reads them back. A failed
//     or non-empty read-back is cleanup_unverified, never ok. The write is never repeated: nothing is typed or submitted a second time.
//     The check keeps real time: sleeps and the time spent in browser calls both count, and it ends at CheckLimit (30 s), the fixed upper
//     limit of the whole check. A browser call that times out (a page that is busy after the sign-in) is tried again while that time
//     lasts: the wait for the document, the new world, the clearing and the read-back all go on. A new document that is still loading
//     when SubmitWait has passed is read again until it is ready or CheckLimit ends. When the limit ends without a completed
//     read-back of the current document, the result is cleanup_unverified. Any other error of a call ends the check at once.
//
// The result holds fixed words, the candidates of an ambiguity and booleans. Never a password, username, code, seed, URL or tab detail;
// every error is turned into a fixed code and no text of it is kept or logged.
package fill

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/audit"
	"github.com/Ezopek/proton-pass-mcp/internal/cdp"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
)

// Timings. The variables may be shortened by tests.
var (
	CDPTimeout   = 5 * time.Second
	WriteTimeout = 3 * time.Second  // a TOTP code has at least 4 s of validity left; the write must not outlive that margin
	SubmitWait   = 10 * time.Second // how long after a submit the page may take to leave the document before the check
	Poll         = 250 * time.Millisecond
	CheckLimit   = 30 * time.Second // the whole final check, calls included, whatever the page does
)

const worldName = "protonpass_fill"

// Kinds are the fields the page may have, in the order of the results.
var Kinds = []string{"username", "password", "otp"}

// A Triple is the outcome, the code and the next action of a result. A receipt of the core is copied as it comes (a value may be nil).
type Triple [3]any

// The refusals of this tool; the core's triples are copied as they come.
var (
	BrowserRequired    = Triple{"unavailable", "browser_required", "correct_request"}
	NoFields           = Triple{"not_found", "no_fields", "correct_request"}
	AmbiguousTab       = Triple{"ambiguous", "ambiguous_tab", "narrow_scope"}
	OriginChanged      = Triple{"denied", "origin_changed", "none"}
	InvalidRequest     = Triple{"denied", "invalid_request", "correct_request"}
	ScopeDenied        = Triple{"denied", "scope_denied", "contact_operator"}
	Disabled           = Triple{"unavailable", "capability_disabled", "inspect_capability"}
	FormNotSubmittable = Triple{"denied", "form_not_submittable", "none"}
	Uncertain          = Triple{"uncertain_write", "commit_unknown", "contact_operator"}
	CleanupUnverified  = Triple{"uncertain_write", "cleanup_unverified", "contact_operator"} // after the first write only
	OK                 = Triple{"ok", "none", "none"}
)

// Core is what the tool needs of the core: the status operation (the permission gate) and the fill operation.
type Core interface {
	Call(operation string, args map[string]any) map[string]any
}

// Page is the handle on one browser page (cdp.Handle).
type Page interface {
	PageSessionID() string
	Call(method string, params map[string]any, sessionID string, timeout time.Duration) (map[string]any, error)
	Close()
}

// OpenPage returns the handle on the one tab with the origin.
type OpenPage func(origin string) (Page, error)

// FromCDP adapts the opener of the cdp package.
func FromCDP(open cdp.OpenPage) OpenPage {
	return func(origin string) (Page, error) {
		h, err := open(origin)
		if err != nil {
			return nil, err
		}
		return h, nil
	}
}

// Result is the answer of the tool: a map of fixed words and booleans.
type Result = map[string]any

func result(t Triple, extra Result) Result {
	r := Result{"schema": "v1", "operation": "login", "outcome": t[0], "code": t[1], "next_action": t[2],
		"observed_at": audit.Time(time.Now())}
	for k, v := range extra {
		r[k] = v
	}
	return r
}

// stop ends the call with this result.
type stop struct{ result Result }

func parse(args map[string]any) (origin string, itemID, itemTitle *string) {
	if args == nil {
		panic(stop{result(InvalidRequest, nil)})
	}
	if _, ok := args["origin"]; !ok {
		panic(stop{result(InvalidRequest, nil)})
	}
	for k := range args {
		if k != "origin" && k != "item_id" && k != "item_title" {
			panic(stop{result(InvalidRequest, nil)})
		}
	}
	origin, isStr := args["origin"].(string)
	if canon, ok := core.URLOrigin(origin); !isStr || !ok || canon != origin {
		panic(stop{result(InvalidRequest, nil)})
	}
	_, hasID := args["item_id"]
	_, hasTitle := args["item_title"]
	if hasID != hasTitle {
		panic(stop{result(InvalidRequest, nil)})
	}
	for _, name := range []string{"item_id", "item_title"} {
		if v, present := args[name]; present {
			s, isString := v.(string)
			if !isString || s == "" {
				panic(stop{result(InvalidRequest, nil)})
			}
		}
	}
	if hasID {
		id, title := args["item_id"].(string), args["item_title"].(string)
		return origin, &id, &title
	}
	return origin, nil, nil
}

// gate refuses before any tab is opened or page script runs when no vault has `fill` on and bound to a backend.
func gate(c Core) {
	status := c.Call("status", map[string]any{})
	scope, isMap := status["scope"].(map[string]any)
	if status["outcome"] != "ok" || !isMap {
		panic(stop{result(Disabled, nil)})
	}
	var operations []map[string]any
	anyEntry := false
	for _, entry := range scope {
		e, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		ops, _ := e["operations"].(map[string]any)
		op, _ := ops["fill"].(map[string]any) // not a map: no entry (Python would raise on a truthy non-dict: a disabled result too)
		if op != nil {
			anyEntry = anyEntry || len(op) > 0
		}
		operations = append(operations, op)
	}
	if !anyEntry {
		panic(stop{result(ScopeDenied, nil)})
	}
	for _, op := range operations {
		if len(op) > 0 && truthy(op["enabled"]) {
			return
		}
	}
	panic(stop{result(Disabled, nil)})
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case float64:
		return x != 0
	case map[string]any:
		return len(x) > 0
	case []any:
		return len(x) > 0
	}
	return true
}

// page is the captured handle and the isolated world of the top-level frame of one call.
type page struct {
	cdp       Page
	session   string
	loaderID  string
	frameID   string
	contextID float64

	// The state of the final check: its clock is the sleeps plus the time spent in calls, and it ends at CheckLimit.
	checking bool
	spent    time.Duration // sleeps requested plus time in calls
	started  time.Time     // monotonic start of the check
	sleep    func(time.Duration)
}

func (p *page) call(method string, params map[string]any, timeout time.Duration) (map[string]any, error) {
	if !p.checking {
		return p.cdp.Call(method, params, p.session, timeout)
	}
	left := CheckLimit - p.elapsed()
	if left <= 0 {
		return nil, cdp.ErrTimeout
	}
	started := time.Now()
	reply, err := p.cdp.Call(method, params, p.session, min(timeout, left))
	p.spent += time.Since(started)
	return reply, err
}

// elapsed is the time of the check: the monotonic wall time, or the sum of sleeps and calls when that is more (a faked sleep takes no wall time).
func (p *page) elapsed() time.Duration { return max(p.spent, time.Since(p.started)) }

// nap sleeps within the final check and counts the time.
func (p *page) nap(d time.Duration) {
	d = min(d, max(CheckLimit-p.elapsed(), 0))
	if d <= 0 {
		return
	}
	p.sleep(d)
	p.spent += d
}

// retry runs f until it succeeds. A timeout of a browser call is tried again while CheckLimit lasts; any other error ends it at once.
func (p *page) retry(f func() error) bool {
	for p.elapsed() < CheckLimit {
		err := f()
		if err == nil {
			return true
		}
		if !errors.Is(err, cdp.ErrTimeout) {
			return false
		}
		p.nap(Poll)
	}
	return false
}

// sync reads the identity of the current document and opens a new world when it is not the one the world was made for.
func (p *page) sync() bool {
	var loader string
	if !p.retry(func() (err error) { _, loader, err = p.frame(); return }) {
		return false
	}
	return loader == p.loaderID || p.retry(p.open)
}

func sub(m map[string]any, keys ...string) (map[string]any, bool) {
	for _, k := range keys {
		next, ok := m[k].(map[string]any)
		if !ok {
			return nil, false
		}
		m = next
	}
	return m, true
}

var errShape = errors.New("shape")

func (p *page) frame() (string, string, error) {
	reply, err := p.call("Page.getFrameTree", map[string]any{}, CDPTimeout)
	if err != nil {
		return "", "", err
	}
	frame, ok := sub(reply, "result", "frameTree", "frame")
	if !ok {
		return "", "", errShape
	}
	id, ok1 := frame["id"].(string)
	loader, ok2 := frame["loaderId"].(string)
	if !ok1 || !ok2 {
		return "", "", errShape
	}
	return id, loader, nil
}

func (p *page) open() error {
	var err error
	if p.frameID, p.loaderID, err = p.frame(); err != nil {
		return err
	}
	reply, err := p.call("Page.createIsolatedWorld", map[string]any{"frameId": p.frameID, "worldName": worldName}, CDPTimeout)
	if err != nil {
		return err
	}
	result, _ := reply["result"].(map[string]any)
	id, ok := result["executionContextId"].(float64)
	if !ok || id != math.Trunc(id) {
		return errShape
	}
	p.contextID = id
	return nil
}

// run is the script's returned object; a thrown page exception or a malformed reply is an error here, with no text kept.
func (p *page) run(script string, argument any, timeout time.Duration) (map[string]any, error) {
	reply, err := p.call("Runtime.callFunctionOn", map[string]any{
		"functionDeclaration": script, "executionContextId": p.contextID, "arguments": []any{map[string]any{"value": argument}},
		"returnByValue": true, "awaitPromise": true}, timeout)
	if err != nil {
		return nil, err
	}
	inner, _ := reply["result"].(map[string]any)
	if _, thrown := inner["exceptionDetails"]; thrown {
		return nil, errShape
	}
	value, ok := sub(inner, "result")
	if !ok {
		return nil, errShape
	}
	obj, ok := value["value"].(map[string]any)
	if !ok {
		return nil, errShape
	}
	return obj, nil
}

func isBool(v any) bool { _, ok := v.(bool); return ok }

func (p *page) inspect(nonce, requested string) map[string]any {
	found, err := func() (map[string]any, error) {
		if err := p.open(); err != nil {
			return nil, err
		}
		found, err := p.run(InspectJS, nonce, CDPTimeout)
		if err != nil {
			return nil, err
		}
		fields, ok := found["fields"].(map[string]any)
		if !ok || !isBool(found["form"]) || !isBool(found["action"]) || !isBool(found["formless"]) {
			return nil, errShape
		}
		for _, kind := range Kinds {
			if !isBool(fields[kind]) {
				return nil, errShape
			}
		}
		return found, nil
	}()
	if err != nil { // no handle, no page, a CDP error or a malformed reply: never carry its text
		panic(stop{result(BrowserRequired, nil)})
	}
	origin, _ := found["origin"].(string)
	canon, isOrigin := core.URLOrigin(origin)
	if !isOrigin || canon != requested {
		panic(stop{result(OriginChanged, nil)}) // the tab moved on since it was chosen (an opaque origin names no site and never equals)
	}
	fields := found["fields"].(map[string]any)
	if !fields["username"].(bool) && !fields["password"].(bool) && !fields["otp"].(bool) {
		panic(stop{result(NoFields, nil)})
	}
	out := map[string]any{}
	for _, kind := range Kinds {
		out[kind] = fields[kind]
	}
	if found["formless"].(bool) {
		out["formless"] = true // the core decides whether this vault may fill a page without a form
		return out
	}
	if !found["form"].(bool) {
		panic(stop{result(FormNotSubmittable, nil)}) // fields in no one form: nothing is typed, nothing is asked for
	}
	if !found["action"].(bool) {
		panic(stop{result(OriginChanged, nil)}) // the form would send what is typed to another origin
	}
	return out
}

// wrote is what is known of the write call. verdict is nil for a usable reply, else the fixed refusal for it. filled and submitted are
// unknown (nil) when the page's reply was not read: unknown, not "nothing". touched is false only when the script itself said it wrote nothing.
type wrote struct {
	verdict   *Triple
	filled    []any
	submitted *bool
	touched   bool
}

func ptr[T any](v T) *T { return &v }

func (p *page) enter(started time.Time) (bool, error) {
	if WriteTimeout-time.Since(started) <= 0 {
		return false, nil
	}
	for _, kind := range []string{"keyDown", "keyUp"} {
		left := WriteTimeout - time.Since(started)
		if left < 100*time.Millisecond {
			left = 100 * time.Millisecond // each key gets what is left of the write budget
		}
		key := map[string]any{"type": kind, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13}
		if kind == "keyDown" {
			key["text"] = "\r"
		}
		if _, err := p.call("Input.dispatchKeyEvent", key, left); err != nil {
			return false, err
		}
	}
	return true, nil
}

func (p *page) write(plan map[string]any) wrote {
	uncertain := wrote{verdict: &Uncertain, touched: true} // the answer is lost, not the write
	started := time.Now()
	done, err := p.run(WriteJS, plan, WriteTimeout)
	if err != nil {
		return uncertain
	}
	if done["code"] == "blocked" { // the page's own native submission would have left the origin or put a value into the URL: cancelled, nothing was sent
		verdict := &OriginChanged
		if done["reason"] == "get" {
			verdict = &FormNotSubmittable
		}
		return wrote{verdict: verdict, submitted: ptr(false), touched: true} // not submitted: the check clears at once, no wait for a navigation
	}
	if done["code"] != "ok" {
		code, _ := done["code"].(string)
		return wrote{verdict: &OriginChanged, touched: code != "nonce" && code != "origin" && code != "form"} // these three wrote nothing
	}
	list, isList := done["filled"].([]any)
	submitted, isBoolean := done["submitted"].(bool)
	if !isBoolean || !isList {
		return wrote{verdict: &OriginChanged, touched: true}
	}
	var filled []any
	for _, kind := range Kinds {
		for _, got := range list {
			if got == kind {
				filled = append(filled, kind)
				break
			}
		}
	}
	if done["enter"] == true { // a page without a <form> and without one sign-in button: Enter instead of a click
		if submitted, err = p.enter(started); err != nil {
			return uncertain
		}
	}
	w := wrote{filled: filled, submitted: &submitted, touched: len(filled) > 0}
	if len(filled) == 0 {
		w.verdict = &NoFields
		w.filled = []any{}
	}
	return w
}

// clean is the final check: true only when a read-back of the current top-level document found no password or code value in it.
// wait says that a form was, or may have been, submitted, so the page gets up to SubmitWait to leave the document. One clearing, no
// retry of the write. The time is real: sleeps and calls count, and a browser call that times out is tried again until CheckLimit.
// The wait to leave the old document is SubmitWait; a new document that is still loading is read again until it is ready or CheckLimit ends.
func (p *page) clean(nonce string, sleep func(time.Duration), wait bool) bool {
	p.sleep, p.checking, p.spent, p.started = sleep, true, 0, time.Now()
	defer func() { p.checking = false }()
	limit := SubmitWait
	if !wait {
		limit = 0
	}
	changed := false
	for first := true; first || (!changed && p.elapsed() < limit); first = false {
		if wait {
			p.nap(Poll)
		}
		var loader string
		if !p.retry(func() (err error) { _, loader, err = p.frame(); return }) {
			return false
		}
		changed = loader != p.loaderID
	}
	if changed && !p.retry(p.open) {
		return false
	}
	for p.elapsed() < CheckLimit {
		done, err := p.run(ClearJS, map[string]any{"nonce": nonce}, CDPTimeout)
		if errors.Is(err, cdp.ErrTimeout) { // the page may have changed in the meantime
			p.nap(Poll)
			if !p.sync() {
				return false
			}
			continue
		}
		if err != nil {
			return false
		}
		if p.elapsed() > CheckLimit { // a read-back that came after the limit does not count
			return false
		}
		ready := done["ready"] == true
		if ready { // a document that is still loading is read again, past SubmitWait, until CheckLimit
			left, isNum := done["left"].(float64)
			return done["code"] == "ok" && ready && isNum && left == 0
		}
		p.nap(Poll)
	}
	return false
}

// Login is the whole call; it returns the result and never panics. The sleep is time.Sleep when nil.
func Login(c Core, args map[string]any, open OpenPage, sleep func(time.Duration)) (out Result) {
	if sleep == nil {
		sleep = time.Sleep
	}
	defer func() {
		switch r := recover().(type) {
		case nil:
		case stop:
			out = r.result
		default: // never panic into the host, never carry the text of a failure
			out = result(Disabled, nil)
		}
	}()
	return login(c, args, open, sleep)
}

func login(c Core, args map[string]any, open OpenPage, sleep func(time.Duration)) Result {
	origin, itemID, itemTitle := parse(args)
	gate(c)
	handle, err := open(origin)
	if errors.Is(err, cdp.ErrAmbiguousTab) {
		panic(stop{result(AmbiguousTab, nil)})
	}
	if err != nil { // no browser, no tab with this origin, a failed exchange
		panic(stop{result(BrowserRequired, nil)})
	}
	defer func() { _ = recover2(handle.Close) }()
	return fillPage(c, origin, itemID, itemTitle, handle, sleep)
}

// recover2 runs f and drops any panic: the connection is gone either way.
func recover2(f func()) (r any) {
	defer func() { r = recover() }()
	f()
	return nil
}

func originHint(receipt map[string]any) map[string]any {
	out := map[string]any{}
	for _, name := range []string{"matched_origin", "near_origin"} {
		if s, ok := receipt[name].(string); ok {
			if canon, isOrigin := core.URLOrigin(s); isOrigin && canon == s {
				out[name] = s
			}
		}
	}
	return out
}

func newNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func credentialsOf(v any) (map[string]any, bool) {
	switch c := v.(type) {
	case map[string]any:
		return c, true
	case map[string]string:
		out := map[string]any{}
		for k, s := range c {
			out[k] = s
		}
		return out, true
	}
	return nil, false
}

func fillPage(c Core, origin string, itemID, itemTitle *string, handle Page, sleep func(time.Duration)) Result {
	p := &page{cdp: handle, session: handle.PageSessionID()}
	nonce := newNonce()
	request := p.inspect(nonce, origin)
	request["origin"] = origin
	if itemID != nil {
		request["item_id"], request["item_title"] = *itemID, *itemTitle
	}
	receipt := c.Call("fill", request)
	triple := Triple{receipt["outcome"], receipt["code"], receipt["next_action"]}
	if triple[0] != "ok" {
		extra := map[string]any{}
		if triple[0] == "ambiguous" {
			if list, ok := receipt["candidates"].([]any); ok {
				extra["candidates"] = list
			} else if receipt["candidates"] != nil {
				if list, ok := receipt["candidates"].([]map[string]any); ok {
					extra["candidates"] = list
				}
			}
		}
		for k, v := range originHint(receipt) {
			extra[k] = v
		}
		extra["filled"], extra["submitted"] = []any{}, false
		return result(triple, extra)
	}
	credentials, ok := credentialsOf(receipt["credentials"])
	if !ok {
		panic(errShape)
	}
	plan := map[string]any{"nonce": nonce, "origin": origin, "values": credentials}
	chosen := map[string]any{"vault": receipt["vault"], "item_id": receipt["item_id"]} // non-secret: a later call can name the same login
	for k, v := range originHint(receipt) {
		chosen[k] = v
	}
	receipt, credentials = nil, nil
	// From the write call on, the final check always runs, whatever the write does
	w := wrote{verdict: &Uncertain, touched: true}
	clean := false
	func() {
		defer func() {
			plan = nil
			clean = true
			if w.touched {
				clean = p.clean(nonce, sleep, w.submitted == nil || *w.submitted)
			}
		}()
		w = p.write(plan)
	}()
	if !clean {
		known := map[string]any{}
		if w.filled != nil {
			known["filled"], known["submitted"] = w.filled, w.submitted != nil && *w.submitted
		}
		return result(CleanupUnverified, known)
	}
	if w.verdict != nil {
		return result(*w.verdict, nil)
	}
	extra := map[string]any{"filled": w.filled, "submitted": *w.submitted}
	for k, v := range chosen {
		extra[k] = v
	}
	return result(OK, extra)
}
