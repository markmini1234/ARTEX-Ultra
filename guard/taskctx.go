package guard

import (
	"context"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/intercept"
)

type agentKeyContextKey struct{}

// WithAgentKey binds capability resolution to the exact agent tool registry that
// will dispatch the call. This prevents a same-named row bound to another agent
// from shadowing a built-in alias or host tool in policy only.
func WithAgentKey(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, agentKeyContextKey{}, strings.TrimSpace(key))
}

func agentKeyFromContext(ctx context.Context) string {
	key, _ := ctx.Value(agentKeyContextKey{}).(string)
	return key
}

// AgentKey returns the execution agent identity attached to ctx. Runtime custom
// tool closures use it to reject stale calls after a binding is revoked.
func AgentKey(ctx context.Context) string { return agentKeyFromContext(ctx) }

// taskContext returns the task id and agent name the intercept layer attached to
// ctx. The task id is only used for the audit trail, so an absent value is fine.
func taskContext(ctx context.Context) (taskID, agentName string) {
	return intercept.TaskInfo(ctx)
}

// provenanceScope returns a stable, namespaced key for untrusted-content state.
// Task and conversation ids use separate namespaces so equal numeric ids cannot
// leak taint across those trust domains.
func provenanceScope(ctx context.Context) string {
	if taskID, _ := taskContext(ctx); taskID != "" {
		return "task:" + taskID
	}
	if convID := intercept.ConvIDFromContext(ctx); convID > 0 {
		return "conversation:" + strconv.FormatInt(convID, 10)
	}
	return ""
}
