# ext/redact — hook points

The reusable package implements configurable regex redaction for passwords,
tokens, cookies, API keys and JWTs, with literal/regex allowlist support.

## Integration hook points (documented for core files)

Where content is written or exported, call the helper only when the module flag
`ext.redact.enabled` is true (default off). Suggested core hook points:

- **Transcripts**: `server/task_llm.go` / `norma/transcript.Store` writes
  `data/transcripts/<session>.jsonl`. Wrap each line before writing with
  `(SystemRedactor(settings)).HookTranscriptLine(line)` (redactor enabled only).
- **Finding/evidence exports**: `server/finding_traffic_export.go`
  (`writeFindingsZipEntries`) — redact `report.SingleFindingMarkdown(f, now)`
  and captured `request.http`/`response.http` heads/bodies via
  `HookExport(string)` / `RedactBytes`.
- **Notifications**: `server/notifier.go` / `notify/render.go` — pass rendered
  markdown/HTML through `RedactNotification(body)` before channel delivery.
- **Artifacts / task archive packages**: `server/task_archive_package.go` —
  redact text entries inside the archive.

Example:

```go
cfg := redact.LoadConfig(settings) // ext.redact.* settings
if cfg.Enabled {
    r, _ := redact.New(cfg)
    line = r.HookTranscriptLine(line)
}
```

The module also exposes `POST /api/ext/redact/test`,
`GET/PUT /api/ext/redact/config` and an HTTP `Middleware` that redacts
text/JSON response bodies when enabled.
