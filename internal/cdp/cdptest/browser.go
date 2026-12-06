package cdptest

import (
	"bufio"
	"bytes"
	"crypto/sha1" // #nosec G505 -- RFC 6455 handshake of the fake endpoint
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	// BrowserPath is the browser WebSocket path the fake names.
	BrowserPath = "/devtools/browser/00000000-0000-4000-8000-000000000000"
)

// ServerFrame is one unmasked server frame.
func ServerFrame(opcode byte, payload []byte, fin bool) []byte {
	size := len(payload)
	first := opcode
	if fin {
		first |= 0x80
	}
	head := []byte{first}
	switch {
	case size < 126:
		head = append(head, byte(size))
	case size < 1<<16:
		head = append(head, 126, byte(size>>8), byte(size)) // #nosec G115 -- size < 1<<16
	default:
		head = append(head, 127)
		head = binary.BigEndian.AppendUint64(head, uint64(size))
	}
	return append(head, payload...)
}

// Tab is one target of the fake browser.
type Tab struct {
	ID   string
	Type string
	Page *Page
	URL  string // empty: derived from the page
}

// Sock is one connection of the client, with what the fake knows of it.
type Sock struct {
	Host    string
	Port    int
	Timeout time.Duration

	browser *Browser
	client  net.Conn
	closed  bool
	mu      sync.Mutex
	pending [][]byte // raw bytes to send before the next reply
}

// Inject queues raw bytes that the client reads before the next reply.
func (s *Sock) Inject(raw []byte) {
	s.mu.Lock()
	s.pending = append(s.pending, raw)
	s.mu.Unlock()
}

type trackedConn struct {
	net.Conn
	sock *Sock
}

func (t *trackedConn) Close() error {
	t.sock.browser.mu.Lock()
	t.sock.closed = true
	t.sock.browser.mu.Unlock()
	return t.Conn.Close()
}

// Browser is a DevTools endpoint: Connect is the cdp.Connector. Tabs are Page models; sessions are a Capture per attach.
type Browser struct {
	mu       sync.Mutex
	Tabs     []*Tab
	Sessions map[string]*Capture
	sockets  []*Sock
	requests []Request
	messages []map[string]any
	frames   []Frame
	// Version is the /json/version document.
	Version map[string]any
	// AcceptWrong answers the handshake with a wrong Sec-WebSocket-Accept.
	AcceptWrong bool
	Status      string // the status line of the upgrade
	HTTPStatus  string // the status line of /json/version
	Hang        bool   // a peer that never answers
	EOF         bool   // a peer that closed
	Events      int    // events sent before each reply
	Pings       int    // pings sent before each reply
	Split       int    // replies are sent as fragments of this many bytes
	Pad         int    // padding bytes in each reply (long frames)
	// RefuseConnect is an error Connect returns.
	RefuseConnect error
	OnAttach      func(sessionID string, c *Capture)
	// Info overrides the target entry of a tab.
	Info        func(*Tab) any
	nextSession int
	// MessageHook may answer a message with raw bytes of its own instead of the usual reply (nil: the usual reply).
	MessageHook func(sock *Sock, message map[string]any) []byte
}

// Request is one HTTP request of the client.
type Request struct {
	Path    string
	Headers map[string]string
}

// Frame is one frame the client sent.
type Frame struct {
	Opcode byte
	Masked bool
}

// NewBrowser is an empty fake endpoint.
func NewBrowser() *Browser {
	return &Browser{Sessions: map[string]*Capture{}, Status: "101 Switching Protocols", HTTPStatus: "200 OK",
		Version: map[string]any{"Browser": "Fake/1", "webSocketDebuggerUrl": "ws://127.0.0.1:9222" + BrowserPath}}
}

// AddTab adds a target; an empty kind is "page".
func (b *Browser) AddTab(page *Page, kind, url string) *Tab {
	if page == nil {
		page = NewPage("")
	}
	if kind == "" {
		kind = "page"
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	tab := &Tab{ID: fmt.Sprintf("TARGET-%d", len(b.Tabs)+1), Type: kind, Page: page, URL: url}
	b.Tabs = append(b.Tabs, tab)
	return tab
}

// Connect is the cdp.Connector.
func (b *Browser) Connect(host string, port int, timeout time.Duration) (net.Conn, error) {
	if b.RefuseConnect != nil {
		return nil, b.RefuseConnect
	}
	client, server := net.Pipe()
	sock := &Sock{Host: host, Port: port, Timeout: timeout, browser: b}
	tracked := &trackedConn{Conn: client, sock: sock}
	sock.client = tracked
	b.mu.Lock()
	b.sockets = append(b.sockets, sock)
	b.mu.Unlock()
	go b.serve(sock, server)
	return tracked, nil
}

// Sockets are the connections so far.
func (b *Browser) Sockets() []*Sock {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]*Sock(nil), b.sockets...)
}

// CloseCount is how many connections the client closed.
func (b *Browser) CloseCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, s := range b.sockets {
		if s.closed {
			n++
		}
	}
	return n
}

// Requests are the HTTP requests of the client, in order.
func (b *Browser) Requests() []Request {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Request(nil), b.requests...)
}

// Messages are the CDP messages the client sent, parsed.
func (b *Browser) Messages() []map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]map[string]any(nil), b.messages...)
}

// ClientFrames are the frames the client sent.
func (b *Browser) ClientFrames() []Frame {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Frame(nil), b.frames...)
}

// SessionScripts are the calls of one kind of script over all sessions.
func (b *Browser) SessionScripts(kind string) []map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []map[string]any
	for _, c := range b.Sessions {
		out = append(out, c.Scripts(kind)...)
	}
	return out
}

func (b *Browser) serve(sock *Sock, conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	// HTTP head
	var head []byte
	for !bytes.HasSuffix(head, []byte("\r\n\r\n")) {
		c, err := r.ReadByte()
		if err != nil {
			return
		}
		head = append(head, c)
	}
	lines := strings.Split(strings.TrimSuffix(string(head), "\r\n\r\n"), "\r\n")
	path := strings.Split(lines[0], " ")[1]
	headers := map[string]string{}
	for _, line := range lines[1:] {
		name, value, _ := strings.Cut(line, ":")
		headers[strings.ToLower(name)] = strings.TrimSpace(value)
	}
	b.mu.Lock()
	b.requests = append(b.requests, Request{path, headers})
	eof, hang := b.EOF, b.Hang
	b.mu.Unlock()
	if eof {
		return
	}
	if hang {
		_, _ = io.Copy(io.Discard, r)
		return
	}
	if path == "/json/version" {
		body, _ := json.Marshal(b.Version)
		_, _ = conn.Write([]byte(fmt.Sprintf("HTTP/1.1 %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", b.HTTPStatus, len(body))))
		_, _ = conn.Write(body)
		return
	}
	sum := sha1.Sum([]byte(headers["sec-websocket-key"] + guid)) // #nosec G401 -- see the import
	accept := base64.StdEncoding.EncodeToString(sum[:])
	if b.AcceptWrong {
		accept = "AAAA"
	}
	_, _ = conn.Write([]byte(fmt.Sprintf("HTTP/1.1 %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", b.Status, accept)))
	for {
		opcode, masked, payload, err := readClientFrame(r)
		if err != nil {
			return
		}
		b.mu.Lock()
		b.frames = append(b.frames, Frame{opcode, masked})
		eof, hang = b.EOF, b.Hang
		b.mu.Unlock()
		switch {
		case opcode == 0x8:
			return
		case opcode != 0x1:
			continue
		}
		if eof {
			return
		}
		var message map[string]any
		if json.Unmarshal(payload, &message) != nil {
			return
		}
		b.mu.Lock()
		b.messages = append(b.messages, message)
		b.mu.Unlock()
		if hang {
			continue
		}
		if !b.respond(sock, conn, message) {
			return
		}
	}
}

func readClientFrame(r *bufio.Reader) (byte, bool, []byte, error) {
	two := make([]byte, 2)
	if _, err := io.ReadFull(r, two); err != nil {
		return 0, false, nil, err
	}
	opcode, masked, size := two[0]&0x0F, two[1]&0x80 != 0, uint64(two[1]&0x7F)
	switch size {
	case 126:
		b := make([]byte, 2)
		if _, err := io.ReadFull(r, b); err != nil {
			return 0, false, nil, err
		}
		size = uint64(binary.BigEndian.Uint16(b))
	case 127:
		b := make([]byte, 8)
		if _, err := io.ReadFull(r, b); err != nil {
			return 0, false, nil, err
		}
		size = binary.BigEndian.Uint64(b)
	}
	key := make([]byte, 4)
	if _, err := io.ReadFull(r, key); err != nil {
		return 0, false, nil, err
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, false, nil, err
	}
	for i := range payload {
		payload[i] ^= key[i%4]
	}
	return opcode, masked, payload, nil
}

func (b *Browser) info(tab *Tab) any {
	if b.Info != nil {
		return b.Info(tab)
	}
	url := tab.URL
	if url == "" {
		url = "about:blank"
		if strings.HasPrefix(tab.Page.Origin, "http") {
			url = tab.Page.Origin + "/login?next=1"
		}
	}
	return map[string]any{"targetId": tab.ID, "type": tab.Type, "title": "Synthetic", "url": url, "attached": false}
}

func (b *Browser) respond(sock *Sock, conn net.Conn, message map[string]any) bool {
	if b.MessageHook != nil {
		if raw := b.MessageHook(sock, message); raw != nil {
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, err := conn.Write(raw)
			return err == nil
		}
	}
	method, _ := message["method"].(string)
	params, _ := message["params"].(map[string]any)
	session, hasSession := message["sessionId"].(string)
	reply := map[string]any{"id": message["id"]}
	func() {
		defer func() {
			if recover() != nil {
				reply = map[string]any{"id": message["id"], "error": map[string]any{"code": -32000, "message": "fake failure"}}
			}
		}()
		b.mu.Lock()
		defer b.mu.Unlock()
		switch {
		case hasSession:
			inner, err := b.Sessions[session].Call(method, params, session, 0)
			if err != nil {
				panic(err)
			}
			reply["result"], reply["sessionId"] = inner["result"], session
		case method == "Target.getTargets":
			infos := []any{}
			for _, tab := range b.Tabs {
				infos = append(infos, b.info(tab))
			}
			reply["result"] = map[string]any{"targetInfos": infos}
		case method == "Target.attachToTarget":
			var tab *Tab
			for _, t := range b.Tabs {
				if t.ID == params["targetId"] {
					tab = t
				}
			}
			b.nextSession++
			sid := fmt.Sprintf("SESSION-%d", b.nextSession)
			capture := NewCapture(tab.Page)
			capture.Session = sid
			b.Sessions[sid] = capture
			if b.OnAttach != nil {
				b.OnAttach(sid, capture)
			}
			reply["result"] = map[string]any{"sessionId": sid}
		default:
			panic(method)
		}
	}()
	var out []byte
	sock.mu.Lock()
	for _, raw := range sock.pending {
		out = append(out, raw...)
	}
	sock.pending = nil
	sock.mu.Unlock()
	for i := 0; i < b.Events; i++ {
		ev, _ := json.Marshal(map[string]any{"method": "Target.targetInfoChanged", "params": map[string]any{"n": i}})
		out = append(out, ServerFrame(0x1, ev, true)...)
	}
	for i := 0; i < b.Pings; i++ {
		out = append(out, ServerFrame(0x9, []byte("ping"), true)...)
	}
	if b.Pad > 0 {
		reply["pad"] = strings.Repeat("x", b.Pad)
	}
	payload, _ := json.Marshal(reply)
	if b.Split > 0 {
		var parts [][]byte
		for i := 0; i < len(payload); i += b.Split {
			end := i + b.Split
			if end > len(payload) {
				end = len(payload)
			}
			parts = append(parts, payload[i:end])
		}
		for i, part := range parts {
			opcode := byte(0x0)
			if i == 0 {
				opcode = 0x1
			}
			out = append(out, ServerFrame(opcode, part, i == len(parts)-1)...)
		}
	} else {
		out = append(out, ServerFrame(0x1, payload, true)...)
	}
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Write(out)
	return err == nil
}
