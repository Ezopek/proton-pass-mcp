// Package mcp is the MCP layer of the server: the SDK's server behind a strict transport,
// answering initialize and tools/list byte-for-meaning like the Python server does, and
// carrying the 21 tool definitions.
package mcp

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Ezopek/proton-pass-mcp/internal/audit"
	"github.com/Ezopek/proton-pass-mcp/internal/child"
	"github.com/Ezopek/proton-pass-mcp/internal/contract"
	"github.com/Ezopek/proton-pass-mcp/internal/core"
	"github.com/Ezopek/proton-pass-mcp/internal/secretrun"
	"github.com/Ezopek/proton-pass-mcp/internal/strictjson"
)

// Name is the server's name in serverInfo.
const Name = "proton-pass-mcp"

// ProtocolVersions are the MCP versions the server speaks, newest first. A client that asks
// for another version gets the newest.
var ProtocolVersions = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

// Instructions are sent to the client in the initialize result.
const Instructions = "Proton Pass access scope. Results carry fixed codes and opaque ids, never secret values, except read_login and " +
	"read_note, which return the value you ask for. run_with_secret returns the output of your command with the exact " +
	"value masked. The create, update and trash tools change the vault; the values you give them are tool arguments " +
	"that you can see, and the result never repeats them."

// toolsJSON is the tools/list array exactly as the Python server shows it: the 21 names,
// descriptions, input schemas and annotations. The differential harness compares it with the
// Python server's own answer.
//
//go:embed tools.json
var toolsJSON []byte

// Options configure New.
type Options struct {
	Version   string // serverInfo.version
	AuditPath string
	Now       func() time.Time // default time.Now
	// Core serves the tools that are ported. Without one, the server uses a core with no
	// configuration, which fails closed.
	Core *core.Core
	// Reader is the selected read of run_with_secret; the default is Core. Spawn is its process
	// boundary; the default is child.Run. Tests replace both.
	Reader secretrun.Reader
	Spawn  child.Func
}

type tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations json.RawMessage `json:"annotations"`
}

// Tools returns the tool definitions in the order the server lists them.
func Tools() ([]tool, error) {
	var tools []tool
	if err := json.Unmarshal(toolsJSON, &tools); err != nil {
		return nil, err
	}
	return tools, nil
}

type server struct {
	opts  Options
	known map[string]bool
}

// New builds the SDK server. Serve it with Serve, which connects it through StrictTransport.
func New(opts Options) (*sdk.Server, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	tools, err := Tools()
	if err != nil {
		return nil, err
	}
	if opts.Core == nil {
		opts.Core = core.New(core.Options{Now: opts.Now})
	}
	if opts.Reader == nil {
		opts.Reader = opts.Core
	}
	if opts.Spawn == nil {
		opts.Spawn = child.Run
	}
	s := &server{opts: opts, known: map[string]bool{}}
	srv := sdk.NewServer(&sdk.Implementation{Name: Name, Version: opts.Version}, &sdk.ServerOptions{
		Instructions:              Instructions,
		SupportedProtocolVersions: ProtocolVersions,
		Capabilities:              &sdk.ServerCapabilities{},
	})
	for _, t := range tools {
		s.known[t.Name] = true
		// The SDK's own copy of the definition is never shown: tools/list is answered from
		// toolsJSON (see rewrite), so that the answer is the Python server's and not the SDK's rendering.
		srv.AddTool(&sdk.Tool{Name: t.Name, Description: t.Description, InputSchema: t.InputSchema}, s.handler(t.Name))
	}
	srv.AddReceivingMiddleware(s.middleware)
	return srv, nil
}

// Serve runs srv over the strict transport until the input ends or ctx is cancelled.
func Serve(ctx context.Context, srv *sdk.Server, t *StrictTransport) error {
	return srv.Run(ctx, t)
}

// raw is a Result that is written as the given JSON, whatever the SDK would render.
type raw struct {
	sdk.Result
	body []byte
}

func (r raw) MarshalJSON() ([]byte, error) { return r.body, nil }

func (s *server) middleware(next sdk.MethodHandler) sdk.MethodHandler {
	return func(ctx context.Context, method string, req sdk.Request) (sdk.Result, error) {
		switch method {
		case "tools/call":
			if params, ok := req.GetParams().(*sdk.CallToolParamsRaw); ok && !s.known[params.Name] {
				// an unknown name is never echoed or logged (the client chose it)
				s.logCall("unknown", nil, "denied", "unknown_operation", nil)
				return nil, &jsonrpc.Error{Code: CodeInvalidParams, Message: "unknown tool"}
			}
		}
		res, err := next(ctx, method, req)
		if err != nil && method == "initialize" {
			// the SDK refuses a second initialize; Python answers every one
			if params, ok := req.GetParams().(*sdk.InitializeParams); ok && params != nil {
				return raw{Result: &sdk.InitializeResult{}, body: initializeBody(negotiate(params.ProtocolVersion), s.opts.Version)}, nil
			}
		}
		if err != nil {
			return res, err
		}
		switch method {
		case "initialize":
			if init, ok := res.(*sdk.InitializeResult); ok {
				return raw{Result: res, body: initializeBody(init.ProtocolVersion, s.opts.Version)}, nil
			}
		case "tools/list":
			return raw{Result: res, body: toolsListBody()}, nil
		case "tools/call":
			// the SDK leaves out isError when it is false; Python always sends it
			if call, ok := res.(*sdk.CallToolResult); ok && !call.IsError && len(call.Content) == 1 {
				if text, ok := call.Content[0].(*sdk.TextContent); ok {
					body, merr := json.Marshal(struct {
						Content []map[string]string `json:"content"`
						IsError bool                `json:"isError"`
					}{[]map[string]string{{"type": "text", "text": text.Text}}, false})
					if merr == nil {
						return raw{Result: res, body: body}, nil
					}
				}
			}
		}
		return res, nil
	}
}

func negotiate(requested string) string {
	for _, v := range ProtocolVersions {
		if v == requested {
			return v
		}
	}
	return ProtocolVersions[0]
}

func initializeBody(protocolVersion, version string) []byte {
	body, _ := json.Marshal(struct {
		ProtocolVersion string         `json:"protocolVersion"`
		Capabilities    map[string]any `json:"capabilities"`
		ServerInfo      map[string]any `json:"serverInfo"`
		Instructions    string         `json:"instructions"`
	}{protocolVersion, map[string]any{"tools": map[string]any{"listChanged": false}},
		map[string]any{"name": Name, "version": version}, Instructions})
	return body
}

func toolsListBody() []byte {
	var compact bytes.Buffer
	_ = json.Compact(&compact, toolsJSON)
	return append(append([]byte(`{"tools":`), compact.Bytes()...), '}')
}

// Receipts and the audit line.

// disabled is the receipt of a call the server cannot serve: outcome unavailable, code
// capability_disabled. Until the core is ported, every tool answers this way.
var disabled = [3]string{"unavailable", "capability_disabled", "inspect_capability"}

func (s *server) receipt(operation string, triple [3]string) map[string]any {
	return map[string]any{"schema": "v1", "operation": operation, "outcome": triple[0], "code": triple[1], "next_action": triple[2],
		"observed_at": audit.Time(s.opts.Now())}
}

// logCall appends the audit line of one tools/call. It reports whether the line was written.
func (s *server) logCall(tool string, vault, outcome, code any, more audit.Record) bool {
	rec := audit.Record{}
	for k, v := range more {
		rec[k] = v
	}
	if _, named := rec["item_id"]; !named { // a tool that names its item passes it in more
		rec["item_id"] = nil
	}
	rec["tool"], rec["vault"], rec["outcome"], rec["code"], rec["time"] = tool, vault, outcome, code, audit.Time(s.opts.Now())
	return audit.Append(s.opts.AuditPath, rec) == nil
}

func (s *server) handler(name string) sdk.ToolHandler {
	return func(_ context.Context, req *sdk.CallToolRequest) (*sdk.CallToolResult, error) {
		if !validArguments(req.Params.Arguments) {
			s.logCall(name, nil, "denied", "invalid_request", nil)
			return nil, &jsonrpc.Error{Code: CodeInvalidParams, Message: "invalid arguments"}
		}
		rcpt := s.receipt(name, disabled)
		var vault any
		var more audit.Record
		switch name {
		case "status":
			rcpt = s.opts.Core.Call("status", decodeArguments(req.Params.Arguments))
		case secretrun.Operation:
			rcpt, vault, more = s.runWithSecret(req.Params.Arguments)
		}
		if !s.logCall(name, vault, rcpt["outcome"], rcpt["code"], more) {
			rcpt = s.receipt(name, [3]string{"unavailable", "audit_unavailable", "contact_operator"})
		}
		return result(rcpt)
	}
}

// runWithSecret is the tool: the model's command with one secret field on its stdin (or in one
// variable). The audit line adds the vault, the item id, argv[0] and the field, never a value. A
// failure that is not an answer is the fixed internal-failure receipt, audited without any of them.
func (s *server) runWithSecret(arguments json.RawMessage) (rcpt map[string]any, vault any, more audit.Record) {
	defer func() {
		if recover() != nil { // no panic value is carried
			rcpt, vault, more = s.opts.Core.FailureReceipt(secretrun.Operation), nil, nil
		}
	}()
	args := &strictjson.Object{Values: map[string]any{}}
	if len(arguments) > 0 {
		if doc, err := strictjson.Parse(arguments); err == nil {
			if obj, ok := doc.(*strictjson.Object); ok {
				args = obj
			}
		}
	}
	env := secretrun.Env{Reader: s.opts.Reader, Spawn: s.opts.Spawn, Limits: contract.DefaultLimits(), Now: s.opts.Now}
	rcpt = secretrun.Run(env, args)
	more = audit.Record(secretrun.AuditFields(args))
	more["item_id"] = audit.ItemID(args.Values["item_id"])
	return rcpt, audit.Vaults(args.Values["vault"]), more
}

// decodeArguments is the arguments object of a call that validArguments accepted: empty when absent or null.
func decodeArguments(arguments json.RawMessage) map[string]any {
	args := map[string]any{}
	if len(arguments) == 0 {
		return args
	}
	_ = json.Unmarshal(arguments, &args) // null leaves it empty; an object was checked by validArguments
	return args
}

// validArguments: absent, null or an object.
func validArguments(arguments json.RawMessage) bool {
	if len(arguments) == 0 {
		return true
	}
	doc, err := strictjson.Parse(arguments)
	if err != nil {
		return false
	}
	_, isObject := doc.(*strictjson.Object)
	return doc == nil || isObject
}

// result renders a receipt as the Python server does: json.dumps(receipt, sort_keys=True).
func result(rcpt map[string]any) (*sdk.CallToolResult, error) {
	text, err := pythonDumps(rcpt)
	if err != nil {
		return nil, err
	}
	return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: text}}, IsError: rcpt["outcome"] != "ok"}, nil
}

// pythonDumps is json.dumps(v, sort_keys=True): keys sorted, ", " and ": " separators, ASCII only.
func pythonDumps(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	compact := bytes.TrimRight(buf.Bytes(), "\n")
	out := make([]byte, 0, len(compact)+16)
	inString := false
	for i := 0; i < len(compact); i++ {
		c := compact[i]
		out = append(out, c)
		switch {
		case inString && c == '\\':
			i++
			out = append(out, compact[i])
		case c == '"':
			inString = !inString
		case !inString && (c == ',' || c == ':'):
			out = append(out, ' ')
		}
	}
	return string(strictjson.EscapeNonASCII(out)), nil
}
