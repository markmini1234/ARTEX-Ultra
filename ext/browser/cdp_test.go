package browser

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

type stubCall struct {
	Method string
	Params map[string]any
}

// stubCDP is an in-memory CDP implementation used by driver/module tests.
type stubCDP struct {
	mu       sync.Mutex
	calls    []stubCall
	handlers map[string][]func(json.RawMessage)
	events   chan stubCall
}

func newStubCDP() *stubCDP {
	return &stubCDP{handlers: map[string][]func(json.RawMessage){}, events: make(chan stubCall, 4096)}
}

func (s *stubCDP) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	var pm map[string]any
	if params != nil {
		b, _ := json.Marshal(params)
		_ = json.Unmarshal(b, &pm)
	}
	s.mu.Lock()
	s.calls = append(s.calls, stubCall{Method: method, Params: pm})
	s.mu.Unlock()
	select {
	case s.events <- stubCall{Method: method, Params: pm}:
	default:
	}
	switch method {
	case "Page.navigate":
		return json.RawMessage(`{"frameId":"frame-1"}`), nil
	case "Runtime.evaluate":
		expr, _ := pm["expression"].(string)
		switch {
		case expr == "document.readyState":
			return json.RawMessage(`{"result":{"type":"string","value":"complete"}}`), nil
		case expr == "document.title":
			return json.RawMessage(`{"result":{"type":"string","value":"Example Domain"}}`), nil
		case expr == "location.href":
			url, _ := pm["url"].(string)
			if url == "" {
				url = "https://example.com/"
			}
			b, _ := json.Marshal(map[string]any{"result": map[string]any{"type": "string", "value": url}})
			return b, nil
		case strings.Contains(expr, "(() => ({"):
			return json.RawMessage(`{"result":{"type":"object","value":{"url":"https://example.com/","title":"Example Domain","text":"Hello world","html":"<html><body>Hello world</body></html>"}}}`), nil
		case expr == "1+1":
			return json.RawMessage(`{"result":{"type":"number","value":2}}`), nil
		case expr == "throw":
			return json.RawMessage(`{"exceptionDetails":{"text":"Uncaught","exception":{"description":"Error: boom"}}}`), nil
		default:
			return json.RawMessage(`{"result":{"type":"string","value":"` + expr + `"}}`), nil
		}
	case "Page.captureScreenshot":
		return json.RawMessage(`{"data":"UE5HREFUQQ=="}`), nil // "PNGDATA"
	case "Network.getAllCookies":
		return json.RawMessage(`{"cookies":[{"name":"sid","value":"abc","domain":"example.com","path":"/"}]}`), nil
	default:
		return json.RawMessage(`{}`), nil
	}
}

func (s *stubCDP) OnEvent(method string, fn func(json.RawMessage)) {
	s.mu.Lock()
	s.handlers[method] = append(s.handlers[method], fn)
	s.mu.Unlock()
}

func (s *stubCDP) Emit(method string, params any) {
	b, _ := json.Marshal(params)
	s.mu.Lock()
	hs := append([]func(json.RawMessage){}, s.handlers[method]...)
	s.mu.Unlock()
	for _, h := range hs {
		go h(b)
	}
}

func (s *stubCDP) Close() error { return nil }

func (s *stubCDP) Calls() []stubCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]stubCall(nil), s.calls...)
}

func (s *stubCDP) hasCall(method string) bool {
	for _, c := range s.Calls() {
		if c.Method == method {
			return true
		}
	}
	return false
}

func (s *stubCDP) waitCall(t *testing.T, method string) stubCall {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case c := <-s.events:
			if c.Method == method {
				return c
			}
		case <-deadline:
			t.Fatalf("timed out waiting for CDP call %s", method)
		}
	}
}

func TestConnectCDPWebsocketStub(t *testing.T) {
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	var srv *httptest.Server
	var got sync.Map
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/json/version" {
			wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/devtools/browser/test"
			_ = json.NewEncoder(w).Encode(map[string]any{"webSocketDebuggerUrl": wsURL})
			return
		}
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			var req struct {
				ID     int64           `json:"id"`
				Method string          `json:"method"`
				Params json.RawMessage `json:"params"`
			}
			if err := conn.ReadJSON(&req); err != nil {
				return
			}
			got.Store(req.Method, string(req.Params))
			switch req.Method {
			case "Runtime.evaluate":
				_ = conn.WriteJSON(map[string]any{
					"id": req.ID,
					"result": map[string]any{
						"result": map[string]any{"type": "number", "value": 42},
					},
				})
			case "Trigger.event":
				_ = conn.WriteJSON(map[string]any{"method": "Test.event", "params": map[string]any{"hello": "world"}})
				_ = conn.WriteJSON(map[string]any{"id": req.ID, "result": map[string]any{}})
			case "Fail.method":
				_ = conn.WriteJSON(map[string]any{"id": req.ID, "error": map[string]any{"code": -32601, "message": "nope"}})
			default:
				_ = conn.WriteJSON(map[string]any{"id": req.ID, "result": map[string]any{}})
			}
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cdp, err := ConnectCDP(ctx, srv.URL)
	if err != nil {
		t.Fatalf("ConnectCDP: %v", err)
	}
	defer cdp.Close()

	raw, err := cdp.Call(ctx, "Runtime.evaluate", map[string]any{"expression": "forty-two"})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !strings.Contains(string(raw), `"value":42`) {
		t.Fatalf("unexpected result: %s", raw)
	}
	if _, err := cdp.Call(ctx, "Fail.method", nil); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("expected CDP error, got %v", err)
	}

	evCh := make(chan string, 1)
	cdp.OnEvent("Test.event", func(params json.RawMessage) {
		evCh <- string(params)
	})
	if _, err := cdp.Call(ctx, "Trigger.event", nil); err != nil {
		t.Fatalf("Trigger.event: %v", err)
	}
	select {
	case got := <-evCh:
		if !strings.Contains(got, "world") {
			t.Fatalf("unexpected event params: %s", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for event")
	}
	if _, ok := got.Load("Runtime.evaluate"); !ok {
		t.Fatal("server did not see Runtime.evaluate")
	}
}

func TestCDPCallContextCancel(t *testing.T) {
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/json/version" {
			wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/devtools/browser/test"
			_ = json.NewEncoder(w).Encode(map[string]any{"webSocketDebuggerUrl": wsURL})
			return
		}
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			var req map[string]any
			if err := conn.ReadJSON(&req); err != nil {
				return
			}
			// Never reply, forcing context timeout.
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cdp, err := ConnectCDP(ctx, srv.URL)
	if err != nil {
		t.Fatalf("ConnectCDP: %v", err)
	}
	defer cdp.Close()
	short, cancel2 := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel2()
	start := time.Now()
	if _, err := cdp.Call(short, "Hang.method", nil); err == nil {
		t.Fatal("expected timeout error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("context timeout took too long: %s", time.Since(start))
	}
}
