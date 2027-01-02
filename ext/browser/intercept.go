package browser

import (
	"context"
	"regexp"
	"strings"
)

// Header is one HTTP header name/value pair.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// RequestEvent is the paused-request view passed to InterceptHook.OnRequest.
type RequestEvent struct {
	SessionID    string            `json:"session_id,omitempty"`
	TaskID       string            `json:"task_id,omitempty"`
	RequestID    string            `json:"request_id"`
	URL          string            `json:"url"`
	Method       string            `json:"method"`
	Headers      map[string]string `json:"headers,omitempty"`
	PostData     string            `json:"post_data,omitempty"`
	ResourceType string            `json:"resource_type,omitempty"`
	IsNavigation bool              `json:"is_navigation,omitempty"`
}

// ResponseEvent is the paused-response view passed to InterceptHook.OnResponse.
type ResponseEvent struct {
	SessionID    string            `json:"session_id,omitempty"`
	TaskID       string            `json:"task_id,omitempty"`
	RequestID    string            `json:"request_id"`
	URL          string            `json:"url"`
	Method       string            `json:"method"`
	Status       int               `json:"status"`
	StatusText   string            `json:"status_text,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	ResourceType string            `json:"resource_type,omitempty"`
}

// DecideAction is what a hook tells the driver to do with a paused exchange.
type DecideAction string

const (
	ActionContinue DecideAction = "continue"
	ActionAbort    DecideAction = "abort"
	ActionFulfill  DecideAction = "fulfill"
)

// Decision lets a hook continue (optionally rewriting), abort, or fulfill a
// paused request/response with a synthetic response.
type Decision struct {
	Action          DecideAction `json:"action"`
	URL             string       `json:"url,omitempty"`
	Method          string       `json:"method,omitempty"`
	Headers         []Header     `json:"headers,omitempty"`
	PostData        string       `json:"post_data,omitempty"`
	StatusCode      int          `json:"status_code,omitempty"`
	ResponseHeaders []Header     `json:"response_headers,omitempty"`
	ResponseBody    string       `json:"response_body,omitempty"`
	ErrorReason     string       `json:"error_reason,omitempty"`
}

// InterceptHook is the clean pluggable request/response interception contract.
// Implementations can bridge to the upstream intercept policy, custom tools or
// per-session rewrite rules. Returning ActionContinue keeps the exchange as-is.
type InterceptHook interface {
	OnRequest(ctx context.Context, ev RequestEvent) (Decision, error)
	OnResponse(ctx context.Context, ev ResponseEvent) (Decision, error)
}

// HookFuncs adapts functions to InterceptHook.
type HookFuncs struct {
	Request  func(ctx context.Context, ev RequestEvent) (Decision, error)
	Response func(ctx context.Context, ev ResponseEvent) (Decision, error)
}

func (h HookFuncs) OnRequest(ctx context.Context, ev RequestEvent) (Decision, error) {
	if h.Request == nil {
		return Decision{Action: ActionContinue}, nil
	}
	return h.Request(ctx, ev)
}

func (h HookFuncs) OnResponse(ctx context.Context, ev ResponseEvent) (Decision, error) {
	if h.Response == nil {
		return Decision{Action: ActionContinue}, nil
	}
	return h.Response(ctx, ev)
}

// Rule is a declarative interception rule exposed over the session API.
type Rule struct {
	URLRegex        string   `json:"url_regex"`
	Phase           string   `json:"phase,omitempty"` // request | response | both (default both)
	Action          string   `json:"action"`          // block | rewrite_url | mock | continue
	Method          string   `json:"method,omitempty"`
	RewriteURL      string   `json:"rewrite_url,omitempty"`
	RewriteMethod   string   `json:"rewrite_method,omitempty"`
	RequestHeaders  []Header `json:"request_headers,omitempty"`
	PostData        string   `json:"post_data,omitempty"`
	StatusCode      int      `json:"status_code,omitempty"`
	ResponseHeaders []Header `json:"response_headers,omitempty"`
	ResponseBody    string   `json:"response_body,omitempty"`
}

type compiledRule struct {
	Rule
	re *regexp.Regexp
}

// RuleHook evaluates a list of declarative rules in order (first match wins).
type RuleHook struct {
	rules []compiledRule
}

// NewRuleHook compiles rules; an invalid regex returns an error.
func NewRuleHook(rules []Rule) (*RuleHook, error) {
	h := &RuleHook{}
	for _, r := range rules {
		cr := compiledRule{Rule: r}
		if strings.TrimSpace(r.URLRegex) != "" {
			re, err := regexp.Compile(r.URLRegex)
			if err != nil {
				return nil, err
			}
			cr.re = re
		}
		h.rules = append(h.rules, cr)
	}
	return h, nil
}

func (h *RuleHook) match(evURL, method, phase string) *compiledRule {
	for i := range h.rules {
		r := &h.rules[i]
		p := lowerTrim(r.Phase)
		if p != "" && p != "both" && p != phase {
			continue
		}
		if r.Method != "" && !strings.EqualFold(r.Method, method) {
			continue
		}
		if r.re != nil && !r.re.MatchString(evURL) {
			continue
		}
		return r
	}
	return nil
}

func (h *RuleHook) OnRequest(_ context.Context, ev RequestEvent) (Decision, error) {
	r := h.match(ev.URL, ev.Method, "request")
	if r == nil {
		return Decision{Action: ActionContinue}, nil
	}
	switch lowerTrim(r.Action) {
	case "block", "abort":
		return Decision{Action: ActionAbort, ErrorReason: "BlockedByClient"}, nil
	case "rewrite_url":
		return Decision{Action: ActionContinue, URL: r.RewriteURL, Method: r.RewriteMethod, Headers: r.RequestHeaders, PostData: r.PostData}, nil
	case "mock":
		status := r.StatusCode
		if status == 0 {
			status = 200
		}
		headers := r.ResponseHeaders
		if len(headers) == 0 {
			headers = []Header{{Name: "Content-Type", Value: "text/plain"}}
		}
		return Decision{
			Action:          ActionFulfill,
			StatusCode:      status,
			ResponseHeaders: headers,
			ResponseBody:    r.ResponseBody,
		}, nil
	default:
		return Decision{Action: ActionContinue}, nil
	}
}

func (h *RuleHook) OnResponse(_ context.Context, ev ResponseEvent) (Decision, error) {
	r := h.match(ev.URL, ev.Method, "response")
	if r == nil {
		return Decision{Action: ActionContinue}, nil
	}
	switch lowerTrim(r.Action) {
	case "block", "abort":
		return Decision{Action: ActionAbort, ErrorReason: "BlockedByClient"}, nil
	case "mock":
		status := r.StatusCode
		if status == 0 {
			status = 200
		}
		headers := r.ResponseHeaders
		if len(headers) == 0 {
			headers = []Header{{Name: "Content-Type", Value: "text/plain"}}
		}
		return Decision{
			Action:          ActionFulfill,
			StatusCode:      status,
			ResponseHeaders: headers,
			ResponseBody:    r.ResponseBody,
		}, nil
	default:
		return Decision{Action: ActionContinue}, nil
	}
}
