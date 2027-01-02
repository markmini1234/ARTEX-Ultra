# ext/policy (M4 — hard platform controls)

Feature flag (default OFF): `ext.policy.enabled` in `ext_settings`, or env
`ARTEX_EXT_POLICY_ENABLED=true` (requires `ext.kernel.enabled`).

## Pieces

- **Scope/egress engine** (`scope.go`, `engine.go`): allowlist entries =
  exact host, `.example.com` / `*.example.com` suffix, CIDR, IP, URL, or `*`.
  Deny-by-default. Explicit `deny` rules always win. Most-specific allowlist
  wins for a request (`task` > `company` > `global`), so task/company lists
  narrow the global list.
- **Policy proxy** (`proxy.go`): plain HTTP forward + `CONNECT` proxy that
  enforces scope, caps and per-target rate/concurrency limits before dialing.
  Upstream is validated via `traffic.ValidateProxyURL` (http/https/socks5) and
  can chain to the existing recording proxy (`Deps.ProxyAddr`). Per-task
  isolation = one proxy instance/listener bound with `ProxyOptions{TaskID, CompanyID}`
  or a dedicated listener per task/sandbox.
- **Rate limits** (`rate.go`): per-target token bucket (`rate_per_sec`, `burst`)
  and `max_concurrent`, scoped `global|company|task` and `target:*|host`.
- **Action caps** (`caps.go`): declarative rules over metrics `requests`,
  `requests_per_host`, `destructive_mutations`, `cross_tenant_reads`,
  `monetary_amount`; windows in seconds; inferred from HTTP method/path/query,
  JSON request body, and agent tool args (`amount`, `tenant_id`, destructive
  shell patterns, `-X DELETE`).
- **Audit** (`store.go`, `ext_policy_events`): every block writes a redacted
  row and publishes `policy.violation` on the ext kernel event bus.
- **Redaction** (`redact.go`): `Redact`, `RedactMap`, `RedactString`,
  `RedactJSON` scrub bearer/basic/sk-/gh*_/JWT/AWS/DB-URL/private-key patterns
  and secret-named keys before policy events are stored/published.

## API (authenticated under `/api/ext/...`)

- `GET|POST /api/ext/policy/check` — evaluate scope decision (dry-run, no counters).
- `GET|POST|DELETE /api/ext/policy/rules` — allow/deny rules.
- `GET|POST|DELETE /api/ext/policy/limits` — limits + live counters.
- `GET|POST|DELETE /api/ext/policy/caps` — action caps.
- `GET /api/ext/policy/events?limit=N` — persisted audit events.
- `GET /api/ext/policy/proxy` — proxy listener URL/status.

## Core hooks (`// ARTEX-EXT(policy)`)

1. `cmd/artex/main.go` — registers `extpolicy.NewModule(...)` with the kernel.
2. `server/manager.go` `ProxyAddr()` — returns `extpolicy.EgressProxyURL()`
   when the module is enabled and listening, so agent Bash/WebFetch and
   executor/sandbox proxy selection use the policy proxy (which chains to the
   recording proxy as upstream).
3. `server/manager.go` `guardForTask()` + `guard/guard.go` `WithActionGuard` —
   enforces scope + caps on every tool call at PreToolUse (not prompt-only).
4. `ext/schema.sql` — `ext_policy_rules`, `ext_policy_limits`,
   `ext_policy_caps`, `ext_policy_events`, and the default-off flag.

Listener defaults to `127.0.0.1:8790`; override with `ext.policy.proxy_listen`
setting, `ARTEX_EXT_POLICY_PROXY_LISTEN` env, or `Options.Listen` (`"-"`/`"off"`
disables).
