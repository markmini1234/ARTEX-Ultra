# pente-sync — ARTEX Ultra -> pente central (manual, via SSH)

Manual-only exporter/importer for the pente central intelligence DB on oci10.
No timer/daemon: run `pente-sync` on the ARTEX host whenever a full sync is wanted.

- `pente_sync_export.py`: streams all ARTEX PostgreSQL records as NDJSON
  (findings, poc, dead_ends, facts/insights, tasks, explorations, graph
  nodes/edges, assets, routes, hints, seed intents, finding evidence,
  evidence validations, traffic snapshots/bindings). Masks Secret HTTP headers
  (`Cookie`, `Authorization`, `Set-Cookie`, ...) to `<REDACTED:ENV>` and leaves
  the rest complete.
- `ingest_artex.py` (`pente ingest-artex --stdin`): idempotent central ingest.
  Stores every payload in `artex_sync_records` and maps findings, PoC,
  dead-ends and facts into the native pente tables (dedup via `client_keys`).
- `pente-sync`: wrapper piping the exporter over SSH stdin into
  `pente ingest-artex --stdin`.
