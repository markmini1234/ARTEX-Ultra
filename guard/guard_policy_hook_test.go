package guard

import (
	"context"
	"encoding/json"
	"testing"
)

func TestWithActionGuardBlocksToolCall(t *testing.T) {
	g := New().WithActionGuard(func(_ context.Context, tool string, input []byte) (bool, string) {
		if tool == "Bash" {
			return true, "egress blocked by policy"
		}
		return false, ""
	})
	input, _ := json.Marshal(map[string]string{"command": "curl https://evil.example/"})
	blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), "Bash", input)
	if !blocked {
		t.Fatal("expected action guard to block Bash tool call")
	}
	if msg == "" {
		t.Fatal("expected block message")
	}
	// Other tools pass.
	input, _ = json.Marshal(map[string]string{"url": "https://allowed.example/"})
	blocked, _, _ = g.Hooks().PreToolUse(context.Background(), "WebFetch", input)
	if blocked {
		t.Fatal("WebFetch should not be blocked by this guard stub")
	}
	if len(g.Audit()) < 2 {
		t.Fatal("blocked/allowed calls should be audited")
	}
}
