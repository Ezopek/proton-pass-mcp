package cdp_test

import (
	"bufio"
	"crypto/sha1" //nolint:gosec // RFC 6455 handshake of the test endpoint
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/cdp"
)

// The CDP client over real loopback sockets, against a tiny WebSocket DevTools endpoint run in a goroutine of this test. The offline
// tests show the client against an in-memory fake; these show the socket path itself (connect, HTTP, upgrade, framing, close).
// Synthetic data only; no browser. Port of process_tests/test_cdp_loopback.py.

const loopPath = "/devtools/browser/11111111-2222-4333-8444-555555555555"

func frame(opcode byte, payload []byte) []byte {
	size := len(payload)
	head := []byte{0x80 | opcode}
	if size < 126 {
		head = append(head, byte(size))
	} else {
		head = append(head, 126, byte(size>>8), byte(size))
	}
	return append(head, payload...)
}

type endpoint struct {
	listener     net.Listener
	urls         []string
	mu           sync.Mutex
	seen         [][2]string // method, sessionId of every command
	originHeader []bool
	closed       chan struct{}
}

func newEndpoint(t *testing.T, urls ...string) *endpoint {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &endpoint{listener: l, urls: urls, closed: make(chan struct{}, 4)}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				e.serve(conn)
			}()
		}
	}()
	return e
}

func (e *endpoint) port() int { return e.listener.Addr().(*net.TCPAddr).Port }

func (e *endpoint) serve(conn net.Conn) {
	r := bufio.NewReader(conn)
	var head []byte
	for !strings.HasSuffix(string(head), "\r\n\r\n") {
		c, err := r.ReadByte()
		if err != nil {
			return
		}
		head = append(head, c)
	}
	lines := strings.Split(string(head), "\r\n")
	headers := map[string]string{}
	for _, line := range lines[1:] {
		if name, value, ok := strings.Cut(line, ":"); ok {
			headers[strings.ToLower(name)] = strings.TrimSpace(value)
		}
	}
	_, has := headers["origin"]
	e.mu.Lock()
	e.originHeader = append(e.originHeader, has)
	e.mu.Unlock()
	if strings.Split(lines[0], " ")[1] == "/json/version" {
		body, _ := json.Marshal(map[string]any{"webSocketDebuggerUrl": fmt.Sprintf("ws://127.0.0.1:%d%s", e.port(), loopPath)})
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		return
	}
	sum := sha1.Sum([]byte(headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) //nolint:gosec // see the import
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		base64.StdEncoding.EncodeToString(sum[:]))
	for {
		two := make([]byte, 2)
		if _, err := io.ReadFull(r, two); err != nil {
			return
		}
		size := int(two[1] & 0x7F)
		if size == 126 {
			b := make([]byte, 2)
			if _, err := io.ReadFull(r, b); err != nil {
				return
			}
			size = int(binary.BigEndian.Uint16(b))
		}
		key := make([]byte, 4)
		payload := make([]byte, size)
		if _, err := io.ReadFull(r, key); err != nil {
			return
		}
		if _, err := io.ReadFull(r, payload); err != nil {
			return
		}
		for i := range payload {
			payload[i] ^= key[i%4]
		}
		if two[0]&0x0F == 0x8 {
			e.closed <- struct{}{}
			return
		}
		var message map[string]any
		_ = json.Unmarshal(payload, &message)
		session, _ := message["sessionId"].(string)
		e.mu.Lock()
		e.seen = append(e.seen, [2]string{message["method"].(string), session})
		e.mu.Unlock()
		params, _ := message["params"].(map[string]any)
		var result any
		switch message["method"] {
		case "Target.getTargets":
			infos := []any{}
			for i, url := range e.urls {
				infos = append(infos, map[string]any{"targetId": fmt.Sprintf("T%d", i), "type": "page", "url": url})
			}
			result = map[string]any{"targetInfos": infos}
		case "Target.attachToTarget":
			result = map[string]any{"sessionId": "S-" + params["targetId"].(string)}
		default:
			result = map[string]any{"echo": params}
		}
		noise, _ := json.Marshal(map[string]any{"method": "Event.noise", "params": map[string]any{}})
		answer, _ := json.Marshal(map[string]any{"id": message["id"], "result": result})
		if message["method"] == "Test.split" { // a reply cut in the middle of its frame, the rest after a pause
			whole := frame(0x1, answer)
			_, _ = conn.Write(whole[:len(whole)/2])
			time.Sleep(400 * time.Millisecond)
			_, _ = conn.Write(whole[len(whole)/2:])
			continue
		}
		_, _ = conn.Write(append(frame(0x1, noise), frame(0x1, answer)...)) // an event before every reply
	}
}

func TestLoopbackTheOneTabWithTheOriginIsAttachedAndACallRoundTripsOverARealSocket(t *testing.T) {
	e := newEndpoint(t, "https://two.example.invalid/", origin+"/login?next=1")
	open, _ := cdp.MakeOpenPage(fmt.Sprintf("127.0.0.1:%d", e.port()), nil, "")
	h, err := open(origin)
	if err != nil {
		t.Fatal(err)
	}
	if h.PageSessionID() != "S-T1" {
		t.Errorf("session %q", h.PageSessionID())
	}
	padding := strings.Repeat("x", 5000) // a 16-bit length frame out
	reply, err := h.Call("Runtime.evaluate", map[string]any{"padding": padding}, h.PageSessionID(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	echo := reply["result"].(map[string]any)["echo"].(map[string]any)
	if echo["padding"] != padding {
		t.Error("the padding did not round-trip")
	}
	e.mu.Lock()
	last := e.seen[len(e.seen)-1]
	headers := append([]bool(nil), e.originHeader...)
	e.mu.Unlock()
	if last != [2]string{"Runtime.evaluate", "S-T1"} {
		t.Errorf("last command %v", last)
	}
	if len(headers) != 2 || headers[0] || headers[1] {
		t.Errorf("no Origin header on either request: %v", headers)
	}
	h.Close()
	select {
	case <-e.closed:
	case <-time.After(2 * time.Second):
		t.Error("the close frame did not reach the endpoint")
	}
}

func TestLoopbackTwoTabsWithTheOriginAreAmbiguousAndNoneIsANoTabError(t *testing.T) {
	e := newEndpoint(t, origin+"/a", origin+"/b")
	open, _ := cdp.MakeOpenPage(fmt.Sprintf("127.0.0.1:%d", e.port()), nil, "")
	if _, err := open(origin); !errors.Is(err, cdp.ErrAmbiguousTab) {
		t.Errorf("%v", err)
	}
	if _, err := open("https://nobody.example.invalid"); !errors.Is(err, cdp.ErrNoTab) {
		t.Errorf("%v", err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range e.seen {
		if s[0] == "Target.attachToTarget" {
			t.Error("attached")
		}
	}
}

func TestLoopbackNoListenerIsAConnectionErrorAndASilentPeerIsATimeout(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0") // accepts the connection (the kernel does) and never answers
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	old := cdp.ConnectTimeout
	cdp.ConnectTimeout = 300 * time.Millisecond
	defer func() { cdp.ConnectTimeout = old }()
	open, _ := cdp.MakeOpenPage(fmt.Sprintf("127.0.0.1:%d", l.Addr().(*net.TCPAddr).Port), nil, "")
	if _, err := open(origin); !errors.Is(err, cdp.ErrTimeout) {
		t.Errorf("a silent peer: %v", err)
	}
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	free := dead.Addr().(*net.TCPAddr).Port
	dead.Close()
	open, _ = cdp.MakeOpenPage(fmt.Sprintf("127.0.0.1:%d", free), nil, "")
	if _, err := open(origin); err == nil || errors.Is(err, cdp.ErrTimeout) {
		t.Errorf("no listener must be a connection error: %v", err)
	}
}

// A deadline that passes in the middle of a frame must not lose the bytes already read: the next call goes on in the same frame.
func TestLoopbackADeadlineInTheMiddleOfAFrameLeavesTheStreamUsable(t *testing.T) {
	e := newEndpoint(t, origin+"/login")
	open, _ := cdp.MakeOpenPage(fmt.Sprintf("127.0.0.1:%d", e.port()), nil, "")
	h, err := open(origin)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if _, err := h.Call("Test.split", map[string]any{"a": 1}, h.PageSessionID(), 150*time.Millisecond); !errors.Is(err, cdp.ErrTimeout) {
		t.Fatalf("want a timeout: %v", err)
	}
	reply, err := h.Call("Test.next", map[string]any{"b": 2}, h.PageSessionID(), 2*time.Second)
	if err != nil {
		t.Fatalf("the stream is unusable after the timeout: %v", err)
	}
	if reply["result"].(map[string]any)["echo"].(map[string]any)["b"] != 2.0 {
		t.Errorf("wrong reply %v", reply)
	}
}
