// Package cdp is the host boundary of the browser login: a minimal Chrome DevTools Protocol client over the standard library.
//
// It connects to the configured DevTools endpoint (host:port, default 127.0.0.1:9222), asks it for the browser WebSocket
// (GET /json/version, taking only the PATH of webSocketDebuggerUrl: the connection always goes to the configured host and port),
// opens that WebSocket without an Origin header, finds the one page whose main document has the requested origin and attaches to
// it with a flat session. The result is the Handle the fill package needs. One handle per call of the tool; Close ends the
// connection, which detaches the session.
//
// Three layers, each small: one HTTP GET, a WebSocket (RFC 6455 text messages over a connection) and the Handle (request ids,
// replies, events skipped). The connection comes from an injected Connector; the tests inject an in-memory endpoint.
// Nothing here is kept between calls and nothing of a reply, an error or a URL is ever put into an error text: callers turn every
// failure into a fixed code.
//
// Port of the Python server's cdp.py.
package cdp

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6455 fixes SHA-1 for the handshake accept key; it is no security use
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Ezopek/proton-pass-mcp/internal/core"
)

// DefaultEndpoint is the DevTools endpoint used when none is configured.
const DefaultEndpoint = "127.0.0.1:9222"

// Limits and timeouts. The variables may be shortened by tests.
var (
	ConnectTimeout  = 3 * time.Second
	ApprovalTimeout = 30 * time.Second // handshake allowance on the DevToolsActivePort path: a person may need to click "Allow" in the browser
	CallTimeout     = 5 * time.Second
	MaxMessage      = 8 * 1024 * 1024 // bytes of one WebSocket message
)

const (
	maxPortFile = 4096      // bytes read of DevToolsActivePort
	maxHTTP     = 64 * 1024 // bytes of the HTTP answer (head and body)
	guid        = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

// The failures. Each carries a fixed text and never one of the peer.
var (
	// ErrCDP is a CDP error reply, a protocol violation or a refused handshake.
	ErrCDP = errors.New("cdp")
	// ErrTimeout is a deadline that passed before the peer answered.
	ErrTimeout = errors.New("cdp: timeout")
	// ErrConnection is a connection the peer closed.
	ErrConnection = errors.New("cdp: connection closed")
	// ErrAmbiguousTab is several tabs with the requested origin.
	ErrAmbiguousTab = errors.New("cdp: ambiguous tab")
	// ErrNoTab is no tab with the requested origin.
	ErrNoTab = errors.New("cdp: no tab")
	// ErrEndpoint is an endpoint that is not host:port.
	ErrEndpoint = errors.New("endpoint")
)

var (
	endpointRe    = regexp.MustCompile(`^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]):([0-9]{1,5})$`)
	pathRe        = regexp.MustCompile(`^/devtools/browser/[A-Za-z0-9-]+$`)
	browserPathRe = regexp.MustCompile(`^wss?://[^/?#]+(/devtools/browser/[A-Za-z0-9-]+)$`)
	portRe        = regexp.MustCompile(`^[0-9]{1,5}$`)
)

// ParseEndpoint splits host:port into (host, port) with an IPv6 host unbracketed.
func ParseEndpoint(text string) (string, int, error) {
	m := endpointRe.FindStringSubmatch(text)
	if m == nil {
		return "", 0, ErrEndpoint
	}
	port, _ := strconv.Atoi(m[2])
	if port <= 0 || port >= 65536 {
		return "", 0, ErrEndpoint
	}
	return strings.Trim(m[1], "[]"), port, nil
}

// A Connector opens a connection to host:port within timeout.
type Connector func(host string, port int, timeout time.Duration) (net.Conn, error)

// Dial is the Connector over TCP.
func Dial(host string, port int, timeout time.Duration) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	return conn, mapErr(err)
}

// mapErr turns a deadline error into ErrTimeout and an end of stream into ErrConnection; anything else is kept.
func mapErr(err error) error {
	var ne net.Error
	switch {
	case err == nil:
		return nil
	case errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return ErrTimeout
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return ErrConnection
	}
	return err
}

// stream is a connection with a buffered reader, so that no byte of a frame is lost to the HTTP head.
type stream struct {
	conn   net.Conn
	r      *bufio.Reader
	broken bool // a write failed, perhaps half way: the outgoing frames are no longer aligned, so every later write fails
}

func newStream(conn net.Conn) *stream { return &stream{conn: conn, r: bufio.NewReader(conn)} }

func (s *stream) readExact(count int, deadline time.Time) ([]byte, error) {
	_ = s.conn.SetReadDeadline(deadline)
	buf := make([]byte, count)
	if _, err := io.ReadFull(s.r, buf); err != nil {
		return nil, mapErr(err)
	}
	return buf, nil
}

// readHead reads the HTTP head up to and including the blank line.
func (s *stream) readHead(deadline time.Time) ([]byte, error) {
	var head []byte
	for !bytes.HasSuffix(head, []byte("\r\n\r\n")) {
		if len(head) >= maxHTTP {
			return nil, ErrCDP
		}
		b, err := s.readExact(1, deadline)
		if err != nil {
			return nil, err
		}
		head = append(head, b...)
	}
	return head, nil
}

func (s *stream) write(data []byte, deadline time.Time) error {
	if s.broken {
		return ErrConnection
	}
	if min := time.Now().Add(time.Millisecond); deadline.Before(min) {
		deadline = min
	}
	_ = s.conn.SetWriteDeadline(deadline)
	_, err := s.conn.Write(data)
	if err != nil {
		s.broken = true
	}
	return mapErr(err)
}

func headers(head []byte) (string, map[string]string) {
	lines := strings.Split(string(head), "\r\n")
	fields := map[string]string{}
	for _, line := range lines[1:] {
		if name, value, ok := strings.Cut(line, ":"); ok {
			fields[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
		}
	}
	return lines[0], fields
}

func statusCode(status string) string {
	parts := strings.Split(status, " ")
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// httpGetJSON is one GET answered 200 with a Content-Length JSON object body: the object, else ErrCDP.
func httpGetJSON(s *stream, hostHeader, path string, deadline time.Time) (map[string]any, error) {
	if err := s.write([]byte(fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, hostHeader)), deadline); err != nil {
		return nil, err
	}
	head, err := s.readHead(deadline)
	if err != nil {
		return nil, err
	}
	status, fields := headers(head)
	length := fields["content-length"]
	if statusCode(status) != "200" || !isDigits(length) {
		return nil, ErrCDP
	}
	n, err := strconv.Atoi(length)
	if err != nil || n > maxHTTP {
		return nil, ErrCDP
	}
	if n == 0 {
		return nil, ErrCDP
	}
	body, err := s.readExact(n, deadline)
	if err != nil {
		return nil, err
	}
	var doc any
	if json.Unmarshal(body, &doc) != nil {
		return nil, ErrCDP
	}
	obj, ok := doc.(map[string]any)
	if !ok {
		return nil, ErrCDP
	}
	return obj, nil
}

// webSocket sends and receives text messages of RFC 6455 as a client: masked frames out, fragments reassembled, ping answered, no
// extensions, no Origin.
type webSocket struct {
	s       *stream
	rx      []byte // bytes read and not yet part of a complete frame
	message []byte // the fragments of a message that is not complete
	started bool
}

func (w *webSocket) handshake(hostHeader, path string, deadline time.Time) error {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	key := base64.StdEncoding.EncodeToString(raw)
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, hostHeader, key)
	if err := w.s.write([]byte(req), deadline); err != nil {
		return err
	}
	head, err := w.s.readHead(deadline)
	if err != nil {
		return err
	}
	status, fields := headers(head)
	sum := sha1.Sum([]byte(key + guid)) // #nosec G401 -- see the import
	accept := base64.StdEncoding.EncodeToString(sum[:])
	if statusCode(status) != "101" || strings.ToLower(fields["upgrade"]) != "websocket" || fields["sec-websocket-accept"] != accept {
		return ErrCDP
	}
	return nil
}

func (w *webSocket) sendFrame(opcode byte, payload []byte, deadline time.Time) error {
	size := len(payload)
	head := []byte{0x80 | opcode}
	switch {
	case size < 126:
		head = append(head, 0x80|byte(size))
	case size < 1<<16:
		head = append(head, 0x80|126, byte(size>>8), byte(size)) // #nosec G115 -- size < 1<<16
	default:
		head = append(head, 0x80|127)
		head = binary.BigEndian.AppendUint64(head, uint64(size))
	}
	key := make([]byte, 4)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	frame := append(head, key...)
	for i, b := range payload {
		frame = append(frame, b^key[i%4])
	}
	return w.s.write(frame, deadline)
}

func (w *webSocket) sendText(text []byte, deadline time.Time) error {
	return w.sendFrame(0x1, text, deadline)
}

// recvText is the next complete text message, ErrTimeout at the deadline, or ErrConnection / ErrCDP. A deadline may pass in the middle
// of a frame or of a fragmented message: the bytes already read stay in w.rx and w.message and the next call resumes there, so a
// timeout never leaves the stream misframed.
func (w *webSocket) recvText(deadline time.Time) ([]byte, error) {
	for {
		frame, err := w.frame(deadline)
		if err != nil {
			return nil, err
		}
		if frame.opcode >= 0x8 { // control frame
			if !frame.fin || len(frame.payload) > 125 {
				return nil, ErrCDP
			}
			if frame.opcode == 0x8 {
				return nil, ErrConnection
			}
			if frame.opcode == 0x9 {
				if err := w.sendFrame(0xA, frame.payload, deadline); err != nil {
					return nil, err
				}
			}
			continue
		}
		if (frame.opcode != 0x0 && frame.opcode != 0x1) || (frame.opcode == 0x0) != w.started {
			return nil, ErrCDP // a binary message, a continuation out of order or a new message inside one
		}
		w.started = true
		w.message = append(w.message, frame.payload...)
		if frame.fin {
			message := w.message
			w.message, w.started = nil, false
			if !utf8.Valid(message) {
				return nil, ErrCDP
			}
			return message, nil
		}
	}
}

type rxFrame struct {
	fin     bool
	opcode  byte
	payload []byte
}

// frame is the next complete frame. Bytes read before the deadline stay in w.rx; a frame is consumed only when all of it is there.
func (w *webSocket) frame(deadline time.Time) (rxFrame, error) {
	for {
		if f, used, err := w.parse(); err != nil {
			return rxFrame{}, err
		} else if used > 0 {
			w.rx = w.rx[used:]
			return f, nil
		}
		_ = w.s.conn.SetReadDeadline(deadline)
		chunk := make([]byte, 4096)
		n, err := w.s.r.Read(chunk)
		w.rx = append(w.rx, chunk[:n]...)
		if err != nil && n == 0 {
			return rxFrame{}, mapErr(err)
		}
	}
}

// parse reads one frame from the start of w.rx; used is 0 while the frame is incomplete.
func (w *webSocket) parse() (rxFrame, int, error) {
	b := w.rx
	if len(b) < 2 {
		return rxFrame{}, 0, nil
	}
	first, second := b[0], b[1]
	fin, opcode, masked, size := first&0x80 != 0, first&0x0F, second&0x80 != 0, uint64(second&0x7F)
	if first&0x70 != 0 || masked {
		return rxFrame{}, 0, ErrCDP // no extension is negotiated; a server never masks
	}
	at := 2
	switch size {
	case 126:
		if len(b) < at+2 {
			return rxFrame{}, 0, nil
		}
		size = uint64(binary.BigEndian.Uint16(b[at:]))
		at += 2
	case 127:
		if len(b) < at+8 {
			return rxFrame{}, 0, nil
		}
		size = binary.BigEndian.Uint64(b[at:])
		at += 8
	}
	if size > uint64(MaxMessage) || uint64(len(w.message))+size > uint64(MaxMessage) { // #nosec G115 -- both are non-negative
		return rxFrame{}, 0, ErrCDP
	}
	if len(b)-at < int(size) { // #nosec G115 -- size <= MaxMessage
		return rxFrame{}, 0, nil
	}
	end := at + int(size) // #nosec G115 -- size <= MaxMessage
	return rxFrame{fin: fin, opcode: opcode, payload: append([]byte(nil), b[at:end]...)}, end, nil
}

func (w *webSocket) close() {
	_ = w.sendFrame(0x8, nil, time.Now().Add(200*time.Millisecond)) // closing is best effort
	_ = w.s.conn.Close()
}

// Handle is the connection to one browser page: the page's session id and the calls to it.
type Handle struct {
	ws            *webSocket
	next          int
	pageSessionID string
	closed        bool
}

// PageSessionID is the flat session attached to the one page of the requested origin.
func (h *Handle) PageSessionID() string { return h.pageSessionID }

// Call sends one command and returns its reply message (a map with "result"). A CDP error reply is ErrCDP, a late reply ErrTimeout.
// Events and replies to other ids are skipped. An empty sessionID sends the command to the browser itself.
func (h *Handle) Call(method string, params map[string]any, sessionID string, timeout time.Duration) (map[string]any, error) {
	deadline := time.Now().Add(timeout)
	h.next++
	if params == nil {
		params = map[string]any{}
	}
	request := map[string]any{"id": h.next, "method": method, "params": params}
	if sessionID != "" {
		request["sessionId"] = sessionID
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(request); err != nil {
		return nil, ErrCDP
	}
	if err := h.ws.sendText(bytes.TrimRight(buf.Bytes(), "\n"), deadline); err != nil {
		return nil, err
	}
	for {
		text, err := h.ws.recvText(deadline)
		if err != nil {
			return nil, err
		}
		var parsed any
		if json.Unmarshal(text, &parsed) != nil {
			return nil, ErrCDP
		}
		reply, ok := parsed.(map[string]any)
		if !ok {
			continue
		}
		if id, ok := reply["id"].(float64); ok && id == float64(h.next) {
			_, failed := reply["error"]
			if _, isMap := reply["result"].(map[string]any); failed || !isMap {
				return nil, ErrCDP
			}
			return reply, nil
		}
	}
}

// Close ends the connection, which detaches the session. A second close does nothing.
func (h *Handle) Close() {
	if !h.closed {
		h.closed = true
		h.ws.close()
	}
}

func attach(ws *webSocket, hostHeader, path string, deadline time.Time, origin string) (h *Handle, err error) {
	defer func() {
		if err != nil {
			ws.close()
		}
	}()
	handle := &Handle{ws: ws}
	if err = ws.handshake(hostHeader, path, deadline); err != nil {
		return nil, err
	}
	reply, err := handle.Call("Target.getTargets", nil, "", CallTimeout)
	if err != nil {
		return nil, err
	}
	infos, ok := reply["result"].(map[string]any)["targetInfos"].([]any)
	if !ok {
		return nil, ErrCDP
	}
	var found []string
	for _, entry := range infos {
		info, ok := entry.(map[string]any)
		if !ok || info["type"] != "page" {
			continue
		}
		id, isStr := info["targetId"].(string)
		url, _ := info["url"].(string)
		if got, isOrigin := core.URLOrigin(url); isStr && isOrigin && got == origin {
			found = append(found, id)
		}
	}
	if len(found) > 1 {
		return nil, ErrAmbiguousTab
	}
	if len(found) == 0 {
		return nil, ErrNoTab
	}
	reply, err = handle.Call("Target.attachToTarget", map[string]any{"targetId": found[0], "flatten": true}, "", CallTimeout)
	if err != nil {
		return nil, err
	}
	session, _ := reply["result"].(map[string]any)["sessionId"].(string)
	if session == "" {
		return nil, ErrCDP
	}
	handle.pageSessionID = session
	return handle, nil
}

func hostHeaderOf(host string, port int) string {
	if strings.Contains(host, ":") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func open(connector Connector, host string, port int, origin string) (*Handle, error) {
	hostHeader := hostHeaderOf(host, port)
	deadline := time.Now().Add(ConnectTimeout)
	conn, err := connector(host, port, ConnectTimeout)
	if err != nil {
		return nil, err
	}
	version, err := func() (map[string]any, error) {
		defer conn.Close()
		return httpGetJSON(newStream(conn), hostHeader, "/json/version", deadline)
	}()
	if err != nil {
		return nil, err
	}
	url, _ := version["webSocketDebuggerUrl"].(string)
	m := browserPathRe.FindStringSubmatch(url)
	if m == nil {
		return nil, ErrCDP
	}
	conn, err = connector(host, port, ConnectTimeout)
	if err != nil {
		return nil, err
	}
	return attach(&webSocket{s: newStream(conn)}, hostHeader, m[1], deadline, origin)
}

// DefaultUserDataDir is the Chrome Stable user-data directory of a system, or "" when it cannot be named (Windows without LOCALAPPDATA).
func DefaultUserDataDir(goos string, getenv func(string) string, home string) string {
	switch {
	case strings.HasPrefix(goos, "windows") || strings.HasPrefix(goos, "win"):
		if base := getenv("LOCALAPPDATA"); base != "" {
			return filepath.Join(base, "Google", "Chrome", "User Data")
		}
		return ""
	case goos == "darwin":
		return filepath.Join(home, "Library", "Application Support", "Google", "Chrome")
	}
	return filepath.Join(home, ".config", "google-chrome")
}

// ReadActivePort is (port, path, true) from DevToolsActivePort at the top level of the directory; false when the file does not exist.
// Any other problem (unreadable, malformed, port out of range, path not /devtools/browser/<id>) is ErrCDP.
func ReadActivePort(userDataDir string) (int, string, bool, error) {
	f, err := os.Open(filepath.Join(userDataDir, "DevToolsActivePort")) // #nosec G304 -- the directory is the operator's setting
	if errors.Is(err, os.ErrNotExist) {
		return 0, "", false, nil
	}
	if err != nil {
		return 0, "", false, ErrCDP
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPortFile+1))
	if err != nil || len(data) > maxPortFile {
		return 0, "", false, ErrCDP
	}
	lines := splitLines(data)
	if len(lines) < 2 || !portRe.MatchString(lines[0]) || !pathRe.MatchString(lines[1]) {
		return 0, "", false, ErrCDP
	}
	port, _ := strconv.Atoi(lines[0])
	if port <= 0 || port >= 65536 {
		return 0, "", false, ErrCDP
	}
	return port, lines[1], true, nil
}

// splitLines splits ASCII text where Python's str.splitlines does (non-ASCII bytes cannot break a line).
func splitLines(data []byte) []string {
	var lines []string
	var cur []byte
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '\r':
			if i+1 < len(data) && data[i+1] == '\n' {
				i++
			}
			fallthrough
		case '\n', '\v', '\f', 0x1c, 0x1d, 0x1e:
			lines = append(lines, string(cur))
			cur = cur[:0]
		default:
			if data[i] >= 0x80 {
				cur = append(cur, 0xff) // stands for the replacement character: no match for any rule
			} else {
				cur = append(cur, data[i])
			}
		}
	}
	if len(cur) > 0 {
		lines = append(lines, string(cur))
	}
	return lines
}

// openFromFile is the browser socket named by DevToolsActivePort: always 127.0.0.1, no /json/version, a long handshake for the approval.
func openFromFile(connector Connector, port int, path, origin string) (*Handle, error) {
	conn, err := connector("127.0.0.1", port, ConnectTimeout)
	if err != nil {
		return nil, err
	}
	return attach(&webSocket{s: newStream(conn)}, fmt.Sprintf("127.0.0.1:%d", port), path, time.Now().Add(ApprovalTimeout), origin)
}

// OpenPage returns the handle on the one tab whose main document has the origin: ErrAmbiguousTab for several such tabs, ErrNoTab for
// none and any other error for no browser or a failed exchange; the caller maps those to fixed codes.
type OpenPage func(origin string) (*Handle, error)

// MakeOpenPage builds the OpenPage of an endpoint (host:port, ErrEndpoint when malformed, at build time). With userDataDir the
// DevToolsActivePort file there is tried first; when it does not exist the endpoint is used, and any other failure on the file path is a
// failure of the call. A nil connector dials TCP.
func MakeOpenPage(endpoint string, connector Connector, userDataDir string) (OpenPage, error) {
	host, port, err := ParseEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	if connector == nil {
		connector = Dial
	}
	return func(origin string) (*Handle, error) {
		if userDataDir != "" {
			filePort, path, found, err := ReadActivePort(userDataDir)
			if err != nil {
				return nil, err
			}
			if found {
				return openFromFile(connector, filePort, path, origin)
			}
		}
		return open(connector, host, port, origin)
	}, nil
}
