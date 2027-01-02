package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// CDP is the minimal Chrome DevTools Protocol client used by the driver.
type CDP interface {
	Call(ctx context.Context, method string, params any) (json.RawMessage, error)
	OnEvent(method string, fn func(params json.RawMessage))
	Close() error
}

type cdpMessage struct {
	ID        int64           `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *cdpError       `json:"error,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
}

type cdpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *cdpError) Error() string { return fmt.Sprintf("cdp error %d: %s", e.Code, e.Message) }

// wsCDP speaks CDP over a single browser-level websocket connection.
type wsCDP struct {
	conn   *websocket.Conn
	writeM sync.Mutex
	mu     sync.Mutex
	nextID atomic.Int64
	pend   map[int64]chan cdpMessage
	events map[string][]func(json.RawMessage)
	closed chan struct{}
	once   sync.Once
}

// ConnectCDP resolves the websocket debugger URL from debugBaseURL (which may
// already be a ws:// URL, or an http://host:port debug endpoint) and connects.
func ConnectCDP(ctx context.Context, debugBaseURL string) (*wsCDP, error) {
	wsURL := strings.TrimSpace(debugBaseURL)
	if strings.HasPrefix(wsURL, "http://") || strings.HasPrefix(wsURL, "https://") {
		var err error
		wsURL, err = resolveWSURL(ctx, wsURL)
		if err != nil {
			return nil, err
		}
	}
	if !strings.HasPrefix(wsURL, "ws://") && !strings.HasPrefix(wsURL, "wss://") {
		return nil, fmt.Errorf("browser: invalid CDP endpoint %q", wsURL)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	conn, _, err := dialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("browser: CDP dial %s: %w", wsURL, err)
	}
	c := &wsCDP{
		conn:   conn,
		pend:   map[int64]chan cdpMessage{},
		events: map[string][]func(json.RawMessage){},
		closed: make(chan struct{}),
	}
	go c.readLoop()
	return c, nil
}

func resolveWSURL(ctx context.Context, base string) (string, error) {
	base = strings.TrimRight(base, "/")
	client := &http.Client{Timeout: 3 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/json/version", nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		var v struct {
			WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&v); err == nil && v.WebSocketDebuggerURL != "" {
			return v.WebSocketDebuggerURL, nil
		}
	}
	// Fallback: /json/list and pick a page target.
	req, _ = http.NewRequestWithContext(ctx, http.MethodGet, base+"/json/list", nil)
	resp2, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp2.Body.Close()
	var targets []struct {
		Type                 string `json:"type"`
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if err := json.NewDecoder(resp2.Body).Decode(&targets); err != nil {
		return "", fmt.Errorf("browser: decode CDP targets: %w", err)
	}
	for _, t := range targets {
		if t.WebSocketDebuggerURL != "" && (t.Type == "page" || t.Type == "") {
			return t.WebSocketDebuggerURL, nil
		}
	}
	if len(targets) > 0 && targets[0].WebSocketDebuggerURL != "" {
		return targets[0].WebSocketDebuggerURL, nil
	}
	return "", errors.New("browser: no CDP websocket target found")
}

func (c *wsCDP) readLoop() {
	defer c.failAll()
	for {
		var msg cdpMessage
		if err := c.conn.ReadJSON(&msg); err != nil {
			_ = c.Close()
			return
		}
		if msg.ID != 0 {
			c.mu.Lock()
			ch := c.pend[msg.ID]
			delete(c.pend, msg.ID)
			c.mu.Unlock()
			if ch != nil {
				ch <- msg
			}
			continue
		}
		if msg.Method != "" {
			c.mu.Lock()
			handlers := append([]func(json.RawMessage){}, c.events[msg.Method]...)
			c.mu.Unlock()
			params := msg.Params
			for _, fn := range handlers {
				go fn(params)
			}
		}
	}
}

func (c *wsCDP) failAll() {
	c.mu.Lock()
	for id, ch := range c.pend {
		close(ch)
		delete(c.pend, id)
	}
	c.mu.Unlock()
}

// Call sends a CDP command and waits for its response or context cancellation.
func (c *wsCDP) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	id := c.nextID.Add(1)
	req := map[string]any{"id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	data, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	ch := make(chan cdpMessage, 1)
	c.mu.Lock()
	select {
	case <-c.closed:
		c.mu.Unlock()
		return nil, errors.New("browser: CDP connection closed")
	default:
	}
	c.pend[id] = ch
	c.mu.Unlock()
	c.writeM.Lock()
	err = c.conn.WriteMessage(websocket.TextMessage, data)
	c.writeM.Unlock()
	if err != nil {
		c.mu.Lock()
		delete(c.pend, id)
		c.mu.Unlock()
		return nil, err
	}
	select {
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pend, id)
		c.mu.Unlock()
		return nil, ctx.Err()
	case <-c.closed:
		return nil, errors.New("browser: CDP connection closed")
	case msg, ok := <-ch:
		if !ok {
			return nil, errors.New("browser: CDP connection closed")
		}
		if msg.Error != nil {
			return nil, msg.Error
		}
		return msg.Result, nil
	}
}

// OnEvent registers a handler for a CDP event method.
func (c *wsCDP) OnEvent(method string, fn func(json.RawMessage)) {
	c.mu.Lock()
	c.events[method] = append(c.events[method], fn)
	c.mu.Unlock()
}

// Close tears down the websocket connection.
func (c *wsCDP) Close() error {
	var err error
	c.once.Do(func() {
		close(c.closed)
		err = c.conn.Close()
		c.failAll()
	})
	return err
}
