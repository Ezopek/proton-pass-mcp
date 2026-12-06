// Package cdptest is HARNESS ONLY: a fake of the CDP handle that the fill package receives from its OpenPage callable, over a Go
// model of one page, and (Browser) an in-memory fake of a whole DevTools endpoint for the real client of the cdp package.
//
// It answers by WHICH page script was sent (the three scripts of the fill package) and simulates what the script would do to the page
// in Go; no browser, no JavaScript and no host are involved, so the real scripts' behaviour in Chromium is not shown by it. Every call
// is recorded (method and a deep copy of its parameters) so a test can say where a marker value travelled.
// Port of tests/support/fake_cdp.py.
package cdptest

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/fill"
)

// Page is the state of one tab: its origin, which fields exist, a document identity (loader) and the DOM values written so far.
type Page struct {
	Origin   string
	Fields   map[string]bool
	HasForm  bool
	Formless bool // the fields sit in no <form>: the page is submitted by a click on its one button, else by an Enter
	Button   bool // formless only: the inspection found the one sign-in button
	Focused  bool // formless, no button: the write script left the focus on the last field and asked for an Enter
	Enters   int  // trusted Enter key events that reached the page
	Loader   int
	Context  int
	Contexts int
	Nonce    string
	DOM      map[string]string // field kind -> value currently in the DOM
	Submits  int
	OnSubmit func(*Page) // what the submit does (navigate, or nothing like a single-page app)
	Vanish   string      // a field kind that disappears while the values are typed (a listener of the page removes it)
	Sticky   []string    // field kinds a page framework writes back after they were cleared
	Ready    bool        // false: the current document is still being parsed
	// ActionSame is false when the form's action (as the browser resolves it) has another origin than the page.
	ActionSame        bool
	FlipActionOnFocus string // a field kind whose focus listener points the form's action at another origin
	FlipActionAfter   string // a field kind whose input listener points the form's action at another origin once it was typed
}

// NewPage is a page with a form holding a username and a password field.
func NewPage(origin string) *Page {
	if origin == "" {
		origin = "https://one.example.invalid"
	}
	return &Page{Origin: origin, Fields: map[string]bool{"username": true, "password": true}, HasForm: true, Button: true,
		Loader: 1, DOM: map[string]string{}, Ready: true, ActionSame: true}
}

// SetFields sets exactly these field kinds.
func (p *Page) SetFields(kinds ...string) *Page {
	p.Fields = map[string]bool{}
	for _, k := range kinds {
		p.Fields[k] = true
	}
	return p
}

// MakeFormless puts the fields in no form.
func (p *Page) MakeFormless(button bool) *Page {
	p.HasForm, p.Formless, p.Button = false, true, button
	return p
}

// Navigate is a new document: the old isolated world is destroyed.
func (p *Page) Navigate(origin string) {
	p.Loader++
	p.Context = 0
	p.Nonce = ""
	p.DOM = map[string]string{}
	if origin != "" {
		p.Origin = origin
	}
}

// Call is one recorded call.
type Call struct {
	Method string
	Params map[string]any
}

// Timeout is the allowance the caller gave one call.
type Timeout struct {
	Kind    string
	Timeout time.Duration
}

// Capture is callable like OpenPage; it is its own handle (Call, PageSessionID, Close).
type Capture struct {
	Session  string
	Page     *Page
	Fail     error // an error returned by the open itself
	Valid    bool
	Captured []string // origins asked for
	Closed   int      // how many times the handle was closed
	Calls    []Call
	// Before is run before answering a call (kind: the script's name for callFunctionOn).
	Before   func(method, kind string)
	Errors   map[string]error // kind or method -> error returned instead of answering
	Timeouts []Timeout
	// Around, when set, wraps the answer of every call after it was recorded: proceed gives the usual answer.
	Around func(method, kind string, params map[string]any, proceed func() (map[string]any, error)) (map[string]any, error)
	// InspectReply and WriteReply replace the reply of the script (the page model is not touched by it).
	InspectReply func(p *Page, nonce string) map[string]any
	WriteReply   func(p *Page, plan map[string]any) map[string]any
}

// NewCapture is a capture of a page (a default one when nil).
func NewCapture(page *Page) *Capture {
	if page == nil {
		page = NewPage("")
	}
	return &Capture{Session: "SESSION-1", Page: page, Valid: true, Errors: map[string]error{}}
}

// Open is the fill.OpenPage of the capture.
func (c *Capture) Open(origin string) (fill.Page, error) {
	c.Captured = append(c.Captured, origin)
	if c.Fail != nil {
		return nil, c.Fail
	}
	return c, nil
}

// PageSessionID is the session of the handle.
func (c *Capture) PageSessionID() string { return c.Session }

// Close counts the closes.
func (c *Capture) Close() { c.Closed++ }

func kindOf(params map[string]any) string {
	switch params["functionDeclaration"] {
	case fill.InspectJS:
		return "inspect"
	case fill.WriteJS:
		return "write"
	case fill.ClearJS:
		return "clear"
	}
	return "?"
}

func deepCopy(m map[string]any) map[string]any {
	raw, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		panic(err)
	}
	return out
}

// Call answers one command the way the browser would for the model page.
func (c *Capture) Call(method string, params map[string]any, sessionID string, timeout time.Duration) (map[string]any, error) {
	if params == nil {
		params = map[string]any{}
	}
	c.Calls = append(c.Calls, Call{method, deepCopy(params)})
	kind := method
	if method == "Runtime.callFunctionOn" {
		kind = kindOf(params)
	}
	c.Timeouts = append(c.Timeouts, Timeout{kind, timeout})
	if c.Around != nil {
		return c.Around(method, kind, params, func() (map[string]any, error) { return c.answer(method, kind, params, sessionID) })
	}
	return c.answer(method, kind, params, sessionID)
}

func (c *Capture) answer(method, kind string, params map[string]any, sessionID string) (map[string]any, error) {
	if c.Before != nil {
		c.Before(method, kind)
	}
	if err, ok := c.Errors[kind]; ok {
		return nil, err
	}
	if sessionID != c.Session || !c.Valid {
		return nil, errors.New("invalid handle")
	}
	page := c.Page
	switch method {
	case "Page.getFrameTree":
		return reply(map[string]any{"frameTree": map[string]any{"frame": map[string]any{"id": "FRAME-1", "loaderId": fmt.Sprintf("LOADER-%d", page.Loader)}}}), nil
	case "Input.dispatchKeyEvent":
		if params["type"] == "keyDown" && params["key"] == "Enter" && page.Focused {
			page.Enters++
			page.Submits++
			if page.OnSubmit != nil {
				page.OnSubmit(page)
			}
		}
		return reply(map[string]any{}), nil
	case "Page.createIsolatedWorld":
		page.Contexts++
		page.Context = page.Contexts
		return reply(map[string]any{"executionContextId": float64(page.Context)}), nil
	}
	ctx, _ := params["executionContextId"].(float64)
	if method != "Runtime.callFunctionOn" || int(ctx) != page.Context || page.Context == 0 {
		return nil, errors.New("Cannot find context with specified id")
	}
	arg := params["arguments"].([]any)[0].(map[string]any)["value"]
	var value map[string]any
	switch kind {
	case "inspect":
		if c.InspectReply != nil {
			value = c.InspectReply(page, arg.(string))
		} else {
			value = c.inspect(arg.(string))
		}
	case "write":
		if c.WriteReply != nil {
			value = c.WriteReply(page, arg.(map[string]any))
		} else {
			value = c.write(arg.(map[string]any))
		}
	case "clear":
		value = c.clear()
	default:
		return nil, errors.New("unknown script")
	}
	return reply(map[string]any{"result": map[string]any{"type": "object", "value": value}}), nil
}

func reply(result map[string]any) map[string]any { return map[string]any{"id": 1, "result": result} }

func (c *Capture) inspect(nonce string) map[string]any {
	p := c.Page
	p.Nonce = nonce
	fields := map[string]any{}
	for _, kind := range fill.Kinds {
		fields[kind] = p.Fields[kind]
	}
	return map[string]any{"origin": p.Origin, "fields": fields, "form": p.HasForm, "action": p.ActionSame, "formless": p.Formless}
}

func (c *Capture) write(plan map[string]any) map[string]any {
	p := c.Page
	if p.Nonce != plan["nonce"] {
		return map[string]any{"code": "nonce"}
	}
	if p.Origin != plan["origin"] {
		return map[string]any{"code": "origin"}
	}
	values, _ := plan["values"].(map[string]any)
	var kinds []string
	for _, kind := range fill.Kinds {
		if _, ok := values[kind]; ok {
			kinds = append(kinds, kind)
		}
	}
	allFields := true
	for _, kind := range kinds {
		allFields = allFields && p.Fields[kind]
	}
	if !(p.HasForm || p.Formless) || !p.ActionSame || !allFields {
		return map[string]any{"code": "form"} // all fields in one form that posts to this origin, or nothing is written
	}
	filled := []any{}
	for _, kind := range kinds {
		if kind == p.Vanish {
			continue
		}
		if kind == p.FlipActionOnFocus {
			p.ActionSame = false
		}
		if !p.ActionSame {
			return map[string]any{"code": "action", "filled": filled} // the form moved while typing: nothing more is typed
		}
		p.DOM[kind], _ = values[kind].(string)
		filled = append(filled, kind)
		if kind == p.FlipActionAfter {
			p.ActionSame = false
		}
	}
	if !p.ActionSame {
		return map[string]any{"code": "action", "filled": filled}
	}
	whole := len(filled) == len(kinds)
	if whole && p.Formless && !p.Button {
		p.Focused = true
		return map[string]any{"code": "ok", "filled": filled, "submitted": false, "enter": true}
	}
	if whole {
		p.Submits++
		if p.OnSubmit != nil {
			p.OnSubmit(p)
		}
	}
	return map[string]any{"code": "ok", "filled": filled, "submitted": whole, "enter": false}
}

// clear is the final check: it needs no nonce (a new document has none), clears the password and code fields and reads them back.
func (c *Capture) clear() map[string]any {
	p := c.Page
	present, cleared := 0, 0
	for _, kind := range []string{"password", "otp"} {
		if _, ok := p.DOM[kind]; !ok {
			continue
		}
		present++
		sticky := false
		for _, s := range p.Sticky {
			sticky = sticky || s == kind
		}
		if !sticky {
			delete(p.DOM, kind)
			cleared++
		}
	}
	return map[string]any{"code": "ok", "cleared": float64(present), "left": float64(present - cleared), "ready": p.Ready}
}

// Scripts are the calls of one kind of script, as their recorded parameters.
func (c *Capture) Scripts(kind string) []map[string]any {
	var out []map[string]any
	for _, call := range c.Calls {
		if call.Method == "Runtime.callFunctionOn" && kindOf(call.Params) == kind {
			out = append(out, call.Params)
		}
	}
	return out
}

// TextOutsideWrites is every recorded call except the one that carries the values, as text.
func (c *Capture) TextOutsideWrites() string {
	var rest []Call
	for _, call := range c.Calls {
		if !(call.Method == "Runtime.callFunctionOn" && kindOf(call.Params) == "write") {
			rest = append(rest, call)
		}
	}
	raw, err := json.Marshal(rest)
	if err != nil {
		panic(err)
	}
	return string(raw)
}
