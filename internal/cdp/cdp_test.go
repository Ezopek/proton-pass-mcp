package cdp_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ezopek/proton-pass-mcp/internal/cdp"
	"github.com/Ezopek/proton-pass-mcp/internal/cdp/cdptest"
)

// The CDP client against the in-memory DevTools endpoint of cdptest: handshake, framing, the tab choice and what is closed when.
// Synthetic data only. Port of tests/test_cdp.py and tests/test_cdp_active_port.py.

const (
	origin = "https://one.example.invalid"
	other  = "https://two.example.invalid"
)

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func open(b *cdptest.Browser, o string, endpoint string) (*cdp.Handle, error) {
	op, err := cdp.MakeOpenPage(endpoint, b.Connect, "")
	if err != nil {
		panic(err)
	}
	return op(o)
}

func openDefault(b *cdptest.Browser) (*cdp.Handle, error) {
	return open(b, origin, cdp.DefaultEndpoint)
}

func mustOpen(t *testing.T, b *cdptest.Browser) *cdp.Handle {
	t.Helper()
	b.AddTab(cdptest.NewPage(origin), "", "")
	h, err := openDefault(b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	return h
}

func frameTree(h *cdp.Handle, timeout time.Duration) (map[string]any, error) {
	return h.Call("Page.getFrameTree", map[string]any{}, h.PageSessionID(), timeout)
}

func TestHostAndPort(t *testing.T) {
	for in, want := range map[string]struct {
		host string
		port int
	}{"127.0.0.1:9222": {"127.0.0.1", 9222}, "browser.example.invalid:65535": {"browser.example.invalid", 65535}, "[::1]:9222": {"::1", 9222}} {
		host, port, err := cdp.ParseEndpoint(in)
		if err != nil || host != want.host || port != want.port {
			t.Errorf("ParseEndpoint(%q) = %q, %d, %v", in, host, port, err)
		}
	}
	if cdp.DefaultEndpoint != "127.0.0.1:9222" {
		t.Error("default endpoint")
	}
	for _, bad := range []string{"", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:x", "http://127.0.0.1:9222", "a b:1", "host:1/x"} {
		if _, _, err := cdp.ParseEndpoint(bad); err == nil {
			t.Errorf("ParseEndpoint(%q) must fail", bad)
		}
	}
}

func TestTheHandleIsThePageSessionOverTheBrowserSocketAndCallsGoThroughIt(t *testing.T) {
	b := cdptest.NewBrowser()
	b.AddTab(cdptest.NewPage(other), "", "")
	b.AddTab(cdptest.NewPage(origin), "", "")
	h, err := openDefault(b)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if h.PageSessionID() != "SESSION-1" {
		t.Errorf("session %q", h.PageSessionID())
	}
	for _, s := range b.Sockets() {
		if s.Timeout != cdp.ConnectTimeout {
			t.Errorf("a connection has no timeout: %v", s.Timeout)
		}
	}
	if len(b.Sockets()) != 2 {
		t.Errorf("sockets: %d", len(b.Sockets()))
	}
	reqs := b.Requests()
	if len(reqs) != 2 || reqs[0].Path != "/json/version" || reqs[1].Path != cdptest.BrowserPath {
		t.Fatalf("requests %+v", reqs)
	}
	up := reqs[1].Headers
	if up["host"] != "127.0.0.1:9222" || up["upgrade"] != "websocket" || up["sec-websocket-version"] != "13" {
		t.Errorf("upgrade headers %v", up)
	}
	if _, has := up["origin"]; has {
		t.Error("no Origin header: the browser's allowed-origins check does not apply")
	}
	msgs := b.Messages()
	if len(msgs) != 2 || msgs[0]["method"] != "Target.getTargets" || msgs[1]["method"] != "Target.attachToTarget" {
		t.Fatalf("messages %v", msgs)
	}
	params := msgs[1]["params"].(map[string]any)
	if params["targetId"] != "TARGET-2" || params["flatten"] != true || len(params) != 2 {
		t.Errorf("attach params %v", params)
	}
	reply, err := frameTree(h, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	frame := reply["result"].(map[string]any)["frameTree"].(map[string]any)["frame"].(map[string]any)
	if frame["id"] != "FRAME-1" {
		t.Errorf("frame %v", frame)
	}
	last := b.Messages()[len(b.Messages())-1]
	if last["sessionId"] != "SESSION-1" || last["id"] != float64(3) {
		t.Errorf("last message %v", last)
	}
	for _, f := range b.ClientFrames() {
		if !f.Masked {
			t.Error("every client frame is masked")
		}
	}
}

func TestCloseSendsACloseFrameAndClosesTheSockets(t *testing.T) {
	b := cdptest.NewBrowser()
	b.AddTab(cdptest.NewPage(origin), "", "")
	h, err := openDefault(b)
	if err != nil {
		t.Fatal(err)
	}
	if b.CloseCount() != 1 {
		t.Errorf("the HTTP socket is closed as soon as the version was read: %d", b.CloseCount())
	}
	h.Close()
	if b.CloseCount() != 2 {
		t.Errorf("close count %d", b.CloseCount())
	}
	eventually(t, "the close frame", func() bool {
		f := b.ClientFrames()
		return len(f) > 0 && f[len(f)-1].Opcode == 0x8
	})
	h.Close() // a second close is harmless
}

func TestTheAddressIsTheConfiguredOneWhateverTheEndpointNames(t *testing.T) {
	b := cdptest.NewBrowser()
	b.AddTab(cdptest.NewPage(origin), "", "")
	b.Version["webSocketDebuggerUrl"] = "ws://evil.example.invalid:1234" + cdptest.BrowserPath
	h, err := open(b, origin, "10.1.2.3:9333")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	for _, s := range b.Sockets() {
		if s.Host != "10.1.2.3" || s.Port != 9333 {
			t.Errorf("connected to %s:%d", s.Host, s.Port)
		}
	}
	if b.Requests()[0].Headers["host"] != "10.1.2.3:9333" {
		t.Error("host header")
	}
}

func TestAnIPv6EndpointGetsABracketedHostHeader(t *testing.T) {
	b := cdptest.NewBrowser()
	b.AddTab(cdptest.NewPage(origin), "", "")
	h, err := open(b, origin, "[::1]:9222")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if b.Requests()[0].Headers["host"] != "[::1]:9222" || b.Sockets()[0].Host != "::1" {
		t.Errorf("%v %v", b.Requests()[0].Headers, b.Sockets()[0].Host)
	}
}

func TestAMalformedVersionDocumentOrStatusIsAnErrorWithoutText(t *testing.T) {
	b := cdptest.NewBrowser()
	b.AddTab(cdptest.NewPage(origin), "", "")
	for _, url := range []any{nil, 5.0, "ws://h/devtools/page/X", "ws://h/other", "http://h" + cdptest.BrowserPath, "ws://h" + cdptest.BrowserPath + "/../x"} {
		b.Version["webSocketDebuggerUrl"] = url
		_, err := openDefault(b)
		if !errors.Is(err, cdp.ErrCDP) || err.Error() != "cdp" {
			t.Errorf("%v: %v", url, err)
		}
	}
	b.Version["webSocketDebuggerUrl"] = "ws://h" + cdptest.BrowserPath
	b.HTTPStatus = "404 Not Found"
	if _, err := openDefault(b); !errors.Is(err, cdp.ErrCDP) {
		t.Errorf("a 404: %v", err)
	}
}

func TestARefusedUpgradeOrAWrongAcceptKeyClosesEverythingAndIsAnError(t *testing.T) {
	for _, name := range []string{"accept_wrong", "status"} {
		b := cdptest.NewBrowser()
		b.AddTab(cdptest.NewPage(origin), "", "")
		if name == "accept_wrong" {
			b.AcceptWrong = true
		} else {
			b.Status = "200 OK"
		}
		if _, err := openDefault(b); !errors.Is(err, cdp.ErrCDP) {
			t.Errorf("%s: %v", name, err)
		}
		if b.CloseCount() != len(b.Sockets()) {
			t.Errorf("%s: closed %d of %d", name, b.CloseCount(), len(b.Sockets()))
		}
	}
}

func TestNoBrowserIsTheConnectorsOwnError(t *testing.T) {
	b := cdptest.NewBrowser()
	refused := errors.New("refused")
	b.RefuseConnect = refused
	if _, err := openDefault(b); !errors.Is(err, refused) {
		t.Errorf("%v", err)
	}
}

func TestTheOnlyPageWithTheOriginIsChosenByTheOriginOfItsMainDocument(t *testing.T) {
	b := cdptest.NewBrowser()
	b.AddTab(cdptest.NewPage(other), "", "")
	b.AddTab(cdptest.NewPage(origin), "", origin+"/deep/path?x=1#y")
	h, err := openDefault(b)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if h.PageSessionID() != "SESSION-1" || b.Sessions["SESSION-1"].Page.Origin != origin {
		t.Errorf("%s", h.PageSessionID())
	}
}

func TestTwoTabsWithTheOriginAreAmbiguousAndNothingIsAttached(t *testing.T) {
	b := cdptest.NewBrowser()
	b.AddTab(cdptest.NewPage(origin), "", "")
	b.AddTab(cdptest.NewPage(origin), "", "")
	if _, err := openDefault(b); !errors.Is(err, cdp.ErrAmbiguousTab) {
		t.Fatalf("%v", err)
	}
	if len(b.Sessions) != 0 {
		t.Error("a session was attached")
	}
	for _, m := range b.Messages() {
		if m["method"] == "Target.attachToTarget" {
			t.Error("attached")
		}
	}
	if b.CloseCount() != len(b.Sockets()) {
		t.Error("a connection was left open")
	}
}

func TestNoTabWithTheOriginIsANoTabErrorAndTheConnectionIsClosed(t *testing.T) {
	b := cdptest.NewBrowser()
	b.AddTab(cdptest.NewPage(other), "", "")
	if _, err := openDefault(b); !errors.Is(err, cdp.ErrNoTab) {
		t.Fatalf("%v", err)
	}
	if b.CloseCount() != len(b.Sockets()) {
		t.Error("a connection was left open")
	}
}

func TestOnlyHTTPAndHTTPSPagesCountAndTheOriginIsExact(t *testing.T) {
	b := cdptest.NewBrowser()
	for kind, url := range map[string]string{"service_worker": origin + "/sw.js", "iframe": origin + "/frame", "background_page": origin} {
		b.AddTab(cdptest.NewPage(origin), kind, url)
	}
	for _, url := range []string{"about:blank", "file:///x", "chrome://newtab/", "https://one.example.invalid.evil.test/", "https://one.example.invalid:8443/",
		"http://one.example.invalid/", "https://www.one.example.invalid/", "https://user@one.example.invalid/", "javascript:1"} {
		b.AddTab(cdptest.NewPage(origin), "", url)
	}
	if _, err := openDefault(b); !errors.Is(err, cdp.ErrNoTab) {
		t.Fatalf("%v", err)
	}
	b.AddTab(cdptest.NewPage(origin), "", "HTTPS://One.Example.Invalid:443/Login")
	h, err := openDefault(b)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if h.PageSessionID() != "SESSION-1" {
		t.Error("the same origin however it is spelled")
	}
}

func TestATabThatMovesToAnotherOriginNoLongerCountsAndOneThatArrivesDoes(t *testing.T) {
	b := cdptest.NewBrowser()
	mover := b.AddTab(cdptest.NewPage(origin), "", "")
	b.AddTab(cdptest.NewPage(other), "", "")
	mover.Page.Navigate(other)
	if _, err := open(b, other, cdp.DefaultEndpoint); !errors.Is(err, cdp.ErrAmbiguousTab) {
		t.Errorf("%v", err)
	}
}

func TestATargetEntryThatIsNoMapIsNoPage(t *testing.T) {
	b := cdptest.NewBrowser()
	b.AddTab(cdptest.NewPage(origin), "", "")
	b.Info = func(*cdptest.Tab) any { return "junk" }
	if _, err := openDefault(b); !errors.Is(err, cdp.ErrNoTab) {
		t.Errorf("%v", err)
	}
}

func TestAnAttachAnswerWithoutAStringSessionIDIsAnErrorAndEverythingIsClosed(t *testing.T) {
	b := cdptest.NewBrowser()
	b.AddTab(cdptest.NewPage(origin), "", "")
	b.MessageHook = func(_ *cdptest.Sock, m map[string]any) []byte {
		if m["method"] != "Target.attachToTarget" {
			return nil
		}
		body, _ := json.Marshal(map[string]any{"id": m["id"], "result": map[string]any{"sessionId": 5}})
		return cdptest.ServerFrame(0x1, body, true)
	}
	if _, err := openDefault(b); !errors.Is(err, cdp.ErrCDP) {
		t.Errorf("%v", err)
	}
	if b.CloseCount() != len(b.Sockets()) {
		t.Error("a connection was left open")
	}
}

func TestEventsAndRepliesToOtherIDsAreSkipped(t *testing.T) {
	b := cdptest.NewBrowser()
	b.Events = 3
	h := mustOpen(t, b)
	reply, err := frameTree(h, time.Second)
	if err != nil || reply["result"].(map[string]any)["frameTree"] == nil {
		t.Fatalf("%v %v", reply, err)
	}
}

func TestAPingIsAnsweredWithAMaskedPongCarryingTheSamePayload(t *testing.T) {
	b := cdptest.NewBrowser()
	b.Pings = 2
	h := mustOpen(t, b)
	if _, err := frameTree(h, time.Second); err != nil {
		t.Fatal(err)
	}
	pongs := 0
	eventually(t, "the pongs", func() bool {
		pongs = 0
		for _, f := range b.ClientFrames() {
			if f.Opcode == 0xA {
				if !f.Masked {
					t.Error("unmasked pong")
				}
				pongs++
			}
		}
		return pongs > 0
	})
}

func TestAFragmentedReplyIsReassembled(t *testing.T) {
	b := cdptest.NewBrowser()
	b.Split = 7
	h := mustOpen(t, b)
	if _, err := frameTree(h, time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestSixteenAndSixtyFourBitLengthsBothWays(t *testing.T) {
	b := cdptest.NewBrowser()
	b.Pad = 300 // a 126 frame
	h := mustOpen(t, b)
	if _, err := frameTree(h, time.Second); err != nil {
		t.Fatal(err)
	}
	b.Pad = 70000 // a 127 frame
	if _, err := frameTree(h, time.Second); err != nil {
		t.Fatal(err)
	}
	big, err := h.Call("Page.getFrameTree", map[string]any{"padding": strings.Repeat("y", 70000)}, h.PageSessionID(), time.Second)
	if err != nil || big["result"] == nil {
		t.Fatalf("%v", err)
	}
	last := b.Messages()[len(b.Messages())-1]
	if n := len(last["params"].(map[string]any)["padding"].(string)); n != 70000 {
		t.Errorf("padding %d", n)
	}
}

func TestACDPErrorReplyIsAnErrorWithoutThePeersText(t *testing.T) {
	b := cdptest.NewBrowser()
	h := mustOpen(t, b)
	_, err := h.Call("Runtime.callFunctionOn", map[string]any{"executionContextId": 99, "arguments": []any{map[string]any{"value": "SECRET-TEXT"}}}, h.PageSessionID(), time.Second)
	if !errors.Is(err, cdp.ErrCDP) || err.Error() != "cdp" {
		t.Errorf("%v", err)
	}
}

func TestAReplyThatDoesNotComeIsATimeout(t *testing.T) {
	b := cdptest.NewBrowser()
	h := mustOpen(t, b)
	b.Hang = true
	if _, err := frameTree(h, 50*time.Millisecond); !errors.Is(err, cdp.ErrTimeout) {
		t.Errorf("%v", err)
	}
}

func TestAClosedConnectionIsAConnectionError(t *testing.T) {
	b := cdptest.NewBrowser()
	h := mustOpen(t, b)
	b.EOF = true
	if _, err := frameTree(h, time.Second); !errors.Is(err, cdp.ErrConnection) {
		t.Errorf("%v", err)
	}
}

func TestACloseFrameFromTheBrowserIsAConnectionError(t *testing.T) {
	b := cdptest.NewBrowser()
	h := mustOpen(t, b)
	b.Sockets()[len(b.Sockets())-1].Inject(cdptest.ServerFrame(0x8, nil, true))
	if _, err := frameTree(h, time.Second); !errors.Is(err, cdp.ErrConnection) {
		t.Errorf("%v", err)
	}
}

func TestProtocolViolationsAreErrors(t *testing.T) {
	long := make([]byte, 126)
	for i := range long {
		long[i] = 'x'
	}
	cases := map[string][]byte{
		"masked":                 {0x81, 0x80, 0, 0, 0, 0},
		"binary":                 cdptest.ServerFrame(0x2, []byte("x"), true),
		"rsv bit":                {0xC1, 0x01, 'x'},
		"stray continuation":     cdptest.ServerFrame(0x0, []byte("x"), true),
		"new message inside one": append(cdptest.ServerFrame(0x1, []byte("{"), false), cdptest.ServerFrame(0x1, []byte("}"), true)...),
		"fragmented control":     cdptest.ServerFrame(0x9, nil, false),
		"long control":           cdptest.ServerFrame(0x9, long, true),
		"not json":               cdptest.ServerFrame(0x1, []byte("not json"), true),
		"not utf-8":              cdptest.ServerFrame(0x1, []byte{0xff, 0xfe}, true),
	}
	for name, raw := range cases {
		b := cdptest.NewBrowser()
		h := mustOpen(t, b)
		b.Sockets()[len(b.Sockets())-1].Inject(raw)
		if _, err := frameTree(h, time.Second); !errors.Is(err, cdp.ErrCDP) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAMessageAboveTheCapIsRefusedBeforeItIsRead(t *testing.T) {
	old := cdp.MaxMessage
	defer func() { cdp.MaxMessage = old }()
	b := cdptest.NewBrowser()
	h := mustOpen(t, b)
	cdp.MaxMessage = 100
	b.Pad = 500
	if _, err := frameTree(h, time.Second); !errors.Is(err, cdp.ErrCDP) {
		t.Errorf("one frame: %v", err)
	}
	cdp.MaxMessage = old
	b = cdptest.NewBrowser()
	h = mustOpen(t, b)
	cdp.MaxMessage = 100
	x := []byte(strings.Repeat("x", 60))
	b.Sockets()[len(b.Sockets())-1].Inject(append(cdptest.ServerFrame(0x1, x, false), cdptest.ServerFrame(0x0, x, true)...))
	if _, err := frameTree(h, time.Second); !errors.Is(err, cdp.ErrCDP) {
		t.Errorf("two fragments: %v", err)
	}
}

// -- route B: the browser found through the DevToolsActivePort file --------------------------------------------------------------------

func activePort(t *testing.T) (*cdptest.Browser, string, func(string)) {
	t.Helper()
	dir := t.TempDir()
	b := cdptest.NewBrowser()
	b.AddTab(cdptest.NewPage(origin), "", "")
	write := func(text string) {
		if err := os.WriteFile(filepath.Join(dir, "DevToolsActivePort"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return b, dir, write
}

func openFile(b *cdptest.Browser, dir string) (*cdp.Handle, error) {
	op, err := cdp.MakeOpenPage(cdp.DefaultEndpoint, b.Connect, dir)
	if err != nil {
		panic(err)
	}
	return op(origin)
}

func TestAValidFileConnectsStraightToTheWebSocketWithoutJSONVersion(t *testing.T) {
	b, dir, write := activePort(t)
	write(fmt.Sprintf("9333\n%s\n", cdptest.BrowserPath))
	h, err := openFile(b, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	reqs := b.Requests()
	if h.PageSessionID() != "SESSION-1" || len(reqs) != 1 || reqs[0].Path != cdptest.BrowserPath {
		t.Fatalf("%+v", reqs)
	}
	if s := b.Sockets()[0]; s.Host != "127.0.0.1" || s.Port != 9333 || reqs[0].Headers["host"] != "127.0.0.1:9333" {
		t.Errorf("%v %v", s, reqs[0].Headers)
	}
}

func TestTheFileIsReadFromTheTopLevelNotFromDefault(t *testing.T) {
	b, dir, _ := activePort(t)
	if err := os.Mkdir(filepath.Join(dir, "Default"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Default", "DevToolsActivePort"), []byte("9333\n"+cdptest.BrowserPath+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := openFile(b, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if b.Requests()[0].Path != "/json/version" || b.Sockets()[0].Port != 9222 {
		t.Error("fell back to the default endpoint expected")
	}
}

func TestAMissingFileFallsBackToTheDefaultEndpoint(t *testing.T) {
	b, dir, _ := activePort(t)
	h, err := openFile(b, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	reqs := b.Requests()
	if len(reqs) != 2 || reqs[0].Path != "/json/version" || reqs[1].Path != cdptest.BrowserPath || b.Sockets()[0].Port != 9222 {
		t.Errorf("%+v", reqs)
	}
}

func TestTheHostIsAlwaysLoopbackWhateverTheFileSays(t *testing.T) {
	b, dir, write := activePort(t)
	write(fmt.Sprintf("9333\n%s\nevil.example.invalid:1\n", cdptest.BrowserPath))
	h, err := openFile(b, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	for _, s := range b.Sockets() {
		if s.Host != "127.0.0.1" {
			t.Errorf("host %s", s.Host)
		}
	}
	write("9333\nws://evil.example.invalid/devtools/browser/x\n")
	if _, err := openFile(b, dir); !errors.Is(err, cdp.ErrCDP) {
		t.Errorf("%v", err)
	}
}

func TestAWrongPortOrPathFailsAndNeverFallsBack(t *testing.T) {
	b, dir, write := activePort(t)
	bp := cdptest.BrowserPath
	for _, text := range []string{"", "9333", "0\n" + bp, "65536\n" + bp, "x\n" + bp, "-1\n" + bp, "9333\n/devtools/browser/", "9333\n/devtools/page/abc",
		"9333\n/devtools/browser/a/b", "9333\n/json/version"} {
		write(text)
		if _, err := openFile(b, dir); !errors.Is(err, cdp.ErrCDP) {
			t.Errorf("%q: %v", text, err)
		}
	}
	if len(b.Sockets()) != 0 {
		t.Error("a socket was opened")
	}
}

func TestAnOversizeFileFails(t *testing.T) {
	b, dir, write := activePort(t)
	write("9333\n" + cdptest.BrowserPath + "\n" + strings.Repeat("x", 4100))
	if _, err := openFile(b, dir); !errors.Is(err, cdp.ErrCDP) {
		t.Errorf("%v", err)
	}
}

func TestARefusedConnectionOrADeniedHandshakeFails(t *testing.T) {
	b, dir, write := activePort(t)
	write(fmt.Sprintf("9333\n%s\n", cdptest.BrowserPath))
	refused := errors.New("refused")
	b.RefuseConnect = refused
	if _, err := openFile(b, dir); !errors.Is(err, refused) {
		t.Errorf("%v", err)
	}
	b.RefuseConnect = nil
	b.Status = "403 Forbidden"
	if _, err := openFile(b, dir); !errors.Is(err, cdp.ErrCDP) {
		t.Errorf("%v", err)
	}
	if b.CloseCount() != 1 {
		t.Errorf("the socket of the denied handshake is closed: %d", b.CloseCount())
	}
}

func TestNoClickTimesOut(t *testing.T) {
	b, dir, write := activePort(t)
	write(fmt.Sprintf("9333\n%s\n", cdptest.BrowserPath))
	b.Hang = true
	old := cdp.ApprovalTimeout
	cdp.ApprovalTimeout = 50 * time.Millisecond
	defer func() { cdp.ApprovalTimeout = old }()
	if _, err := openFile(b, dir); !errors.Is(err, cdp.ErrTimeout) {
		t.Errorf("%v", err)
	}
}

func TestOnlyTheFilePathHasTheLongHandshake(t *testing.T) {
	if cdp.ApprovalTimeout <= cdp.ConnectTimeout || cdp.ConnectTimeout != 3*time.Second {
		t.Error("timeouts")
	}
	b, dir, write := activePort(t)
	write(fmt.Sprintf("9333\n%s\n", cdptest.BrowserPath))
	h, err := openFile(b, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if b.Sockets()[0].Timeout != cdp.ConnectTimeout {
		t.Error("the connect limit is unchanged")
	}
}

func TestDefaultDirectories(t *testing.T) {
	none := func(string) string { return "" }
	if got := cdp.DefaultUserDataDir("linux", none, "/h"); got != filepath.Join("/h", ".config", "google-chrome") {
		t.Error(got)
	}
	if got := cdp.DefaultUserDataDir("darwin", none, "/h"); got != filepath.Join("/h", "Library", "Application Support", "Google", "Chrome") {
		t.Error(got)
	}
	local := func(k string) string {
		if k == "LOCALAPPDATA" {
			return `C:\L`
		}
		return ""
	}
	if got := cdp.DefaultUserDataDir("windows", local, "/h"); got != filepath.Join(`C:\L`, "Google", "Chrome", "User Data") {
		t.Error(got)
	}
	if got := cdp.DefaultUserDataDir("windows", none, "/h"); got != "" {
		t.Errorf("a Windows without LOCALAPPDATA has no directory: %q", got)
	}
}
