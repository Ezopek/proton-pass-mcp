package mcp

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"strconv"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Ezopek/proton-pass-mcp/internal/strictjson"
)

// MaxLine is the largest incoming message in bytes, without its line end.
const MaxLine = 1024 * 1024

// JSON-RPC error codes this server answers with itself.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

// StrictTransport is the stdio transport of the server: one JSON message per line in each
// direction, in front of the SDK. Every incoming line is checked here, before the SDK sees it:
//
//   - a line over MaxLine, or one that is not valid JSON in the strict sense of package
//     strictjson (a repeated object key, NaN, Infinity, invalid UTF-8, a lone surrogate,
//     trailing data, excessive nesting), is answered with an error and never reaches the SDK;
//   - what is not a JSON-RPC 2.0 request or notification object (a batch, a response, a
//     wrong "jsonrpc", an "id" that is not a string or an integer, a "method" that is not a
//     string) is answered "invalid request" with a null id;
//   - a notification is dropped, unexecuted, except notifications/initialized, which the SDK
//     needs to leave its initialization state.
//
// Every outgoing message is ASCII only. In and Out are the process's standard streams.
type StrictTransport struct {
	In      io.Reader
	Out     io.Writer
	MaxLine int // 0 selects MaxLine
}

// Connect implements the SDK's Transport.
func (t *StrictTransport) Connect(context.Context) (sdk.Connection, error) {
	limit := t.MaxLine
	if limit <= 0 {
		limit = MaxLine
	}
	c := &conn{in: bufio.NewReaderSize(t.In, 64*1024), out: t.Out, limit: limit, closed: make(chan struct{}),
		lines: make(chan lineResult)}
	go c.pump()
	return c, nil
}

type lineResult struct {
	msg jsonrpc.Message
	err error
}

type conn struct {
	in    *bufio.Reader
	out   io.Writer
	limit int

	// initState: the SDK refuses every request but ping before initialize, and a second initialize; Python serves them
	// in any order. A first request that is no initialize is therefore preceded by an initialize of our own (its answer
	// is not written), and a repeated initialize is answered by the middleware.
	initialized bool
	queue       []jsonrpc.Message

	pending sync.WaitGroup // the forwarded request that has no response yet

	writeMu   sync.Mutex
	lines     chan lineResult
	closed    chan struct{}
	closeOnce sync.Once
}

// pump reads lines on its own goroutine, so that Close can unblock Read.
func (c *conn) pump() {
	for {
		msg, err := c.next()
		select {
		case c.lines <- lineResult{msg, err}:
		case <-c.closed:
			return
		}
		if err != nil {
			return
		}
	}
}

// next returns the next message for the SDK; lines answered here, and dropped ones, are consumed.
func (c *conn) next() (jsonrpc.Message, error) {
	for {
		// One request at a time, in order, as the Python server serves them: the next line is not
		// taken before the answer to the last request is written, which also means that the end
		// of the input never cuts off an answer still being computed.
		c.pending.Wait()
		if len(c.queue) > 0 {
			msg := c.queue[0]
			c.queue = c.queue[1:]
			c.track(msg)
			return msg, nil
		}
		line, tooLong, err := c.readLine()
		if err != nil {
			return nil, err
		}
		if tooLong {
			c.reply(CodeInvalidRequest, "message too large")
			continue
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		doc, perr := strictjson.Parse(line)
		if perr != nil {
			c.reply(CodeParseError, "parse error")
			continue
		}
		forward, code, message := classify(doc)
		if !forward {
			if code != 0 {
				c.reply(code, message)
			}
			continue
		}
		msg, derr := jsonrpc.DecodeMessage(line)
		if derr != nil {
			c.reply(CodeInvalidRequest, "invalid request")
			continue
		}
		if req, ok := msg.(*jsonrpc.Request); ok && req.IsCall() && !c.initialized && req.Method != "initialize" {
			c.queue = append(c.queue, &jsonrpc.Request{Method: "notifications/initialized"}, msg)
			msg = syntheticInitialize()
		}
		c.track(msg)
		return msg, nil
	}
}

var syntheticID = mustID("proton-pass-mcp/initialize")

func mustID(s string) jsonrpc.ID {
	id, err := jsonrpc.MakeID(s)
	if err != nil {
		panic(err)
	}
	return id
}

func syntheticInitialize() jsonrpc.Message {
	params := []byte(`{"protocolVersion":"` + ProtocolVersions[0] + `","capabilities":{},"clientInfo":{"name":"","version":""}}`)
	return &jsonrpc.Request{ID: syntheticID, Method: "initialize", Params: params}
}

// track records what is handed to the SDK: initialize is seen, and a request awaits its response.
func (c *conn) track(msg jsonrpc.Message) {
	if req, ok := msg.(*jsonrpc.Request); ok {
		if req.Method == "initialize" {
			c.initialized = true
		}
		if req.IsCall() {
			c.pending.Add(1)
		}
	}
}

// readLine returns the next line without its line end. tooLong reports a line over the limit,
// of which the rest has been discarded. The final line need not end in a newline.
func (c *conn) readLine() (line []byte, tooLong bool, err error) {
	for {
		chunk, rerr := c.in.ReadSlice('\n')
		if len(chunk) > 0 && !tooLong {
			line = append(line, chunk...)
			if len(bytes.TrimRight(line, "\n")) > c.limit {
				tooLong, line = true, nil
			}
		}
		switch {
		case rerr == bufio.ErrBufferFull:
			continue
		case rerr == nil:
			return bytes.TrimRight(line, "\n"), tooLong, nil
		case rerr == io.EOF && (len(line) > 0 || tooLong):
			return bytes.TrimRight(line, "\n"), tooLong, nil
		default:
			return nil, false, rerr
		}
	}
}

// classify decides what a syntactically valid document is: forwarded to the SDK, answered with
// an error (code != 0), or dropped.
func classify(doc any) (forward bool, code int, message string) {
	obj, ok := doc.(*strictjson.Object)
	if !ok || obj.Values["jsonrpc"] != "2.0" {
		return false, CodeInvalidRequest, "invalid request"
	}
	id, hasID := obj.Values["id"]
	if !hasID { // a notification, or a stray response: never answered, never executed
		return obj.Values["method"] == "notifications/initialized", 0, ""
	}
	_, isString := id.(string)
	number, isNumber := id.(strictjson.Number)
	if _, method := obj.Values["method"].(string); !method || !(isString || (isNumber && number.IsInt())) {
		return false, CodeInvalidRequest, "invalid request"
	}
	return true, 0, ""
}

// reply writes a JSON-RPC error with a null id: the answer to a line that is no usable request.
func (c *conn) reply(code int, message string) {
	_ = c.writeLine([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":` + strconv.Itoa(code) + `,"message":"` + message + `"}}`))
}

func (c *conn) writeLine(data []byte) error {
	data = append(strictjson.EscapeNonASCII(data), '\n')
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err := c.out.Write(data)
	return err
}

// Read implements sdk.Connection.
func (c *conn) Read(ctx context.Context) (jsonrpc.Message, error) {
	select {
	case r := <-c.lines:
		return r.msg, r.err
	case <-c.closed:
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Write implements sdk.Connection: one compact ASCII line per message.
func (c *conn) Write(ctx context.Context, msg jsonrpc.Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if resp, ok := msg.(*jsonrpc.Response); ok && resp.Error != nil {
		cp := *resp
		cp.Error = sanitize(resp.Error)
		msg = &cp
	}
	if resp, ok := msg.(*jsonrpc.Response); ok && resp.ID == syntheticID {
		c.pending.Done() // the answer to our own initialize
		return nil
	}
	data, err := jsonrpc.EncodeMessage(msg)
	if err != nil {
		return err
	}
	err = c.writeLine(data)
	if _, isResponse := msg.(*jsonrpc.Response); isResponse {
		c.pending.Done()
	}
	return err
}

// Close implements sdk.Connection.
func (c *conn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

// SessionID implements sdk.Connection.
func (c *conn) SessionID() string { return "" }

// fixedMessages are the error texts this server writes itself. Any other error text comes from
// the SDK, which quotes what the client sent (a method name, a parameter object): it is replaced
// by a fixed word for its code, so that an error never repeats the client's text.
var fixedMessages = map[string]bool{
	"parse error": true, "invalid request": true, "message too large": true, "method not found": true,
	"unknown tool": true, "invalid arguments": true, "internal error": true,
}

func sanitize(err error) *jsonrpc.Error {
	var we *jsonrpc.Error
	if !errors.As(err, &we) {
		return &jsonrpc.Error{Code: CodeInternalError, Message: "internal error"}
	}
	if fixedMessages[we.Message] {
		return &jsonrpc.Error{Code: we.Code, Message: we.Message}
	}
	switch we.Code {
	case CodeParseError:
		return &jsonrpc.Error{Code: we.Code, Message: "parse error"}
	case CodeMethodNotFound:
		return &jsonrpc.Error{Code: we.Code, Message: "method not found"}
	case CodeInvalidParams:
		return &jsonrpc.Error{Code: we.Code, Message: "invalid arguments"}
	case CodeInternalError:
		return &jsonrpc.Error{Code: we.Code, Message: "internal error"}
	}
	return &jsonrpc.Error{Code: CodeInvalidRequest, Message: "invalid request"} // includes the SDK's code 0 (lifecycle refusals)
}
