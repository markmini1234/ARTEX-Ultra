#!/usr/bin/env python3
"""pente ingest-artex — centralized ingestion of ARTEX Ultra intelligence NDJSON.

Reads a stream of JSON records (one per line) produced by the ARTEX pente-sync
exporter over SSH stdin and stores everything idempotently in the central
pente SQLite database:

  * every record -> artex_sync_records (complete payload, hash, type, target)
  * finding     -> findings (native table, uuid artex-finding-<id>)
  * poc         -> poc_evidence (native table, linked to the finding)
  * dead_end    -> dead_ends (native table, uuid artex-deadend-<id>)
  * fact        -> intelligence_insights (native table, marker [artex:fact:<id>])

Runs manually only (`pente ingest-artex`), no timer/daemon.
"""
import argparse
import hashlib
import json
import os
import sqlite3
import sys
import time

DB_PATH = os.environ.get("PENTE_DB_PATH") or "/home/ubuntu/pente/evidence/pente_intelligence.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS artex_sync_records (
  uuid TEXT PRIMARY KEY,
  record_type TEXT NOT NULL,
  target TEXT,
  source_id INTEGER,
  payload TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL,
  first_seen_at TEXT DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
  synced_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_artex_sync_type ON artex_sync_records(record_type);
CREATE INDEX IF NOT EXISTS idx_artex_sync_target ON artex_sync_records(target);
CREATE INDEX IF NOT EXISTS idx_artex_sync_source ON artex_sync_records(source_id);
CREATE TABLE IF NOT EXISTS artex_gate_failures (
  uuid TEXT PRIMARY KEY,
  record_type TEXT,
  target TEXT,
  source_id INTEGER,
  reason TEXT NOT NULL,
  checked_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS artex_sync_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at TEXT DEFAULT CURRENT_TIMESTAMP,
  finished_at TEXT,
  records INTEGER DEFAULT 0,
  findings INTEGER DEFAULT 0,
  pocs INTEGER DEFAULT 0,
  dead_ends INTEGER DEFAULT 0,
  facts INTEGER DEFAULT 0,
  errors INTEGER DEFAULT 0,
  source_host TEXT,
  note TEXT
);
"""

SEV_MAP = {
    "critical": "Critical", "high": "High", "medium": "Medium",
    "low": "Low", "info": "Informational", "informational": "Informational",
}
ST_MAP = {
    "pending": "candidate", "in_progress": "triaged", "confirmed": "verified",
    "resolved": "submitted", "fixed": "submitted", "false_positive": "rejected",
    "ignored": "rejected", "duplicate": "rejected", "risk_accepted": "triaged",
}


FACT_CACHE = {}


def load_fact_cache(c):
    for rid, uuid, desc in c.execute("SELECT id,uuid,description FROM intelligence_insights WHERE description LIKE '[artex:fact:%' OR uuid LIKE 'artex-fact-%'"):
        if uuid:
            FACT_CACHE[f"uuid:{uuid}"] = rid
        if desc and desc.startswith("[artex:fact:"):
            end = desc.find("]")
            if end > 0:
                FACT_CACHE[desc[:end+1]] = rid


def conn():
    c = sqlite3.connect(DB_PATH, timeout=60)
    c.execute("PRAGMA busy_timeout=60000")
    c.executescript(SCHEMA)
    return c


def upsert_native(c, rec):
    rt = rec.get("record_type")
    target = rec.get("target") or ""
    if rt == "finding":
        uuid = rec.get("uuid") or f"artex-finding-{rec.get('source_id')}"
        sev = SEV_MAP.get(str(rec.get("severity") or "").lower(), "Informational")
        st = ST_MAP.get(str(rec.get("status") or "").lower(), "candidate")
        row = c.execute("SELECT id FROM findings WHERE uuid=?", (uuid,)).fetchone()
        vals = (target, rec.get("title") or "artex finding", rec.get("vuln_type") or "unknown",
                rec.get("cvss_score"), sev, st, rec.get("endpoint") or "", rec.get("method") or "GET",
                rec.get("impact_summary") or "", rec.get("prerequisite_gates") or "",
                rec.get("triage_verdict") or "", rec.get("created_at"), rec.get("updated_at"),
                rec.get("gate_class") or "")
        if row:
            c.execute("""UPDATE findings SET target=?,title=?,vuln_type=?,cvss_score=?,severity=?,
                         status=?,endpoint=?,method=?,impact_summary=?,prerequisite_gates=?,
                         triage_verdict=?,created_at=COALESCE(?,created_at),
                         updated_at=COALESCE(?,updated_at),gate_class=? WHERE id=?""", vals + (row[0],))
        else:
            c.execute("""INSERT INTO findings(uuid,target,title,vuln_type,cvss_score,severity,status,
                         endpoint,method,impact_summary,prerequisite_gates,triage_verdict,
                         created_at,updated_at,gate_class) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                      (uuid,) + vals)
        return "finding"
    if rt == "poc":
        uuid = rec.get("uuid") or f"artex-poc-{rec.get('source_id')}"
        f_uuid = rec.get("finding_uuid") or f"artex-finding-{rec.get('finding_id')}"
        fr = c.execute("SELECT id FROM findings WHERE uuid=?", (f_uuid,)).fetchone()
        fid = fr[0] if fr else None
        row = c.execute("SELECT id FROM poc_evidence WHERE uuid=?", (uuid,)).fetchone()
        vals = (fid, rec.get("raw_http_request") or "", rec.get("raw_http_response") or "",
                rec.get("reproduction_steps") or "", rec.get("curl_command") or "",
                rec.get("poc_status") or "pending", rec.get("poc_language") or "",
                rec.get("poc_script") or "", rec.get("poc_output") or "",
                rec.get("poc_control_output") or "", rec.get("poc_exit"),
                rec.get("poc_control_exit"), rec.get("poc_seconds"), rec.get("poc_reason") or "",
                rec.get("created_at"))
        if row:
            c.execute("""UPDATE poc_evidence SET finding_id=?,raw_http_request=?,raw_http_response=?,
                         reproduction_steps=?,curl_command=?,poc_status=?,poc_language=?,poc_script=?,
                         poc_output=?,poc_control_output=?,poc_exit=?,poc_control_exit=?,
                         poc_seconds=?,poc_reason=?,created_at=COALESCE(?,created_at) WHERE id=?""",
                      vals + (row[0],))
        else:
            c.execute("""INSERT INTO poc_evidence(uuid,finding_id,raw_http_request,raw_http_response,
                         reproduction_steps,curl_command,poc_status,poc_language,poc_script,
                         poc_output,poc_control_output,poc_exit,poc_control_exit,poc_seconds,
                         poc_reason,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                      (uuid,) + vals)
        return "poc"
    if rt == "dead_end":
        sid = rec.get("source_id")
        ns = rec.get("namespace") or ""
        uuid = rec.get("uuid") or f"artex-deadend-{sid}"
        ck = f"artex-ultra{':' + ns if ns else ''}:dead-end:node:{sid}"
        native_uuid = uuid
        if sid is not None:
            cr = c.execute("SELECT row_uuid FROM client_keys WHERE client_key=?", (ck,)).fetchone()
            if cr:
                native_uuid = cr[0]
        row = c.execute("SELECT id FROM dead_ends WHERE uuid=?", (native_uuid,)).fetchone()
        vals = (target, rec.get("vector_attempted") or "unknown", rec.get("endpoint") or "",
                rec.get("test_payloads") or "", rec.get("failure_reason") or "failed",
                rec.get("why_killed") or "", rec.get("agent_name") or "artex-ultra",
                rec.get("created_at"))
        if row:
            c.execute("""UPDATE dead_ends SET target=?,vector_attempted=?,endpoint=?,test_payloads=?,
                         failure_reason=?,why_killed=?,agent_name=?,created_at=COALESCE(?,created_at)
                         WHERE id=?""", vals + (row[0],))
        else:
            c.execute("""INSERT INTO dead_ends(uuid,target,vector_attempted,endpoint,test_payloads,
                         failure_reason,why_killed,agent_name,created_at)
                         VALUES (?,?,?,?,?,?,?,?,?)""", (native_uuid,) + vals)
            if sid is not None:
                try:
                    c.execute("""INSERT OR IGNORE INTO client_keys(client_key,agent,table_name,row_uuid)
                                 VALUES (?,?,?,?)""", (ck, "artex-ultra", "dead_ends", native_uuid))
                except Exception:
                    pass
        return "dead_end"
    if rt == "fact":
        sid = rec.get("source_id")
        ns = rec.get("namespace") or ""
        marker = f"[artex:fact:{ns + ':' if ns else ''}{sid}]"
        uuid = rec.get("uuid") or f"artex-fact-{sid}"
        desc = marker + " " + (rec.get("description") or rec.get("text") or "")
        rid = FACT_CACHE.get(marker) or FACT_CACHE.get(f"uuid:{uuid}")
        if rid:
            c.execute("UPDATE intelligence_insights SET description=?,source=?,insight_type=?,raw_evidence=? WHERE id=?",
                      (desc, "artex-ultra", rec.get("insight_type") or "fact",
                       rec.get("raw_evidence") or "", rid))
        else:
            cur = c.execute("""INSERT INTO intelligence_insights(uuid,source,insight_type,description,raw_evidence,created_at)
                         VALUES (?,?,?,?,?,COALESCE(?,CURRENT_TIMESTAMP))""",
                            (uuid, "artex-ultra", rec.get("insight_type") or "fact", desc,
                             rec.get("raw_evidence") or "", rec.get("created_at")))
            rid = cur.lastrowid
        FACT_CACHE[marker] = rid
        FACT_CACHE[f"uuid:{uuid}"] = rid
        return "fact"
    return "other"


def _poc_gate_mod():
    import importlib.util
    gp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "poc_gate.py")
    spec = importlib.util.spec_from_file_location("pente_ingest_poc_gate", gp)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def finding_gate_problems(finding, poc):
    """Mandatory gate: real HTTP traffic evidence + standalone E2E proven PoC."""
    gate = _poc_gate_mod()
    problems = []
    if not poc:
        return ["poc ausente (sem evidência/PoC para o finding)"]
    problems.extend(gate.validate_traffic(poc.get("raw_http_request"),
                                          poc.get("raw_http_response")))
    script = poc.get("poc_script") or ""
    problems.extend(gate.scan_standalone_script(script))
    if str(poc.get("poc_status") or "").strip().lower() != "proven":
        problems.append("poc_status deve ser 'proven' (ataque+controle executados no ARTEX)")
    if not str(poc.get("impact") or finding.get("impact_summary") or "").strip():
        problems.append("impact vazio")
    if not str(finding.get("endpoint") or "").strip():
        problems.append("endpoint vazio")
    if not str(poc.get("curl_command") or "").strip():
        problems.append("curl_command vazio")
    elif gate.bad_value(poc.get("curl_command")):
        problems.append("curl_command com placeholder/valor sintético")
    if not str(poc.get("reproduction_steps") or finding.get("reproduction_steps") or "").strip():
        problems.append("reproduction_steps vazio")
    # de-duplicate, preserve order
    seen, out = set(), []
    for p in problems:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def delete_native_finding(c, uuid):
    fr = c.execute("SELECT id FROM findings WHERE uuid=?", (uuid,)).fetchone()
    if fr:
        c.execute("DELETE FROM poc_evidence WHERE finding_id=?", (fr[0],))
        c.execute("DELETE FROM findings WHERE id=?", (fr[0],))


def main():
    ap = argparse.ArgumentParser(prog="pente ingest-artex")
    ap.add_argument("--stdin", action="store_true", help="read NDJSON from stdin")
    ap.add_argument("--file", default="-", help="NDJSON file or - for stdin")
    ap.add_argument("--db", default=None)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--summary", action="store_true", default=True)
    args = ap.parse_args()
    global DB_PATH
    if args.db:
        DB_PATH = args.db
    src = sys.stdin if args.file == "-" else open(args.file, encoding="utf-8")
    c = conn()
    load_fact_cache(c)
    run = c.execute("INSERT INTO artex_sync_runs(note) VALUES ('manual pente ingest-artex')")
    run_id = run.lastrowid
    counts = {}
    total = 0
    errors = 0
    t0 = time.time()
    batch = 0
    pending_fp = []
    gate_rejected = 0
    gate_passed = 0
    for line in src:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            errors += 1
            continue
        rt = rec.get("record_type") or "unknown"
        uuid = rec.get("uuid") or f"artex-{rt}-{hashlib.sha1(line.encode()).hexdigest()[:24]}"
        payload = line if not args.dry_run else None
        h = hashlib.sha256(line.encode("utf-8", "ignore")).hexdigest()
        if args.dry_run:
            counts[rt] = counts.get(rt, 0) + 1
            total += 1
            continue
        try:
            c.execute("""INSERT INTO artex_sync_records(uuid,record_type,target,source_id,payload,payload_sha256)
                         VALUES (?,?,?,?,?,?)
                         ON CONFLICT(uuid) DO UPDATE SET record_type=excluded.record_type,
                           target=excluded.target, source_id=excluded.source_id,
                           payload=excluded.payload, payload_sha256=excluded.payload_sha256,
                           updated_at=CURRENT_TIMESTAMP, synced_at=CURRENT_TIMESTAMP
                         WHERE artex_sync_records.payload_sha256 <> excluded.payload_sha256""",
                      (uuid, rt, rec.get("target") or "", rec.get("source_id"), payload, h))
            if rt in ("finding", "poc"):
                pending_fp.append(rec)
            else:
                upsert_native(c, rec)
            counts[rt] = counts.get(rt, 0) + 1
            total += 1
        except Exception as e:
            errors += 1
            if errors <= 20:
                sys.stderr.write(f"[ingest-artex] error {rt} {uuid}: {e}\n")
        batch += 1
        if batch >= 500:
            c.commit()
            batch = 0
    if not args.dry_run:
        poc_by_finding = {}
        for rec in pending_fp:
            if rec.get("record_type") == "poc":
                fu = rec.get("finding_uuid") or f"artex-finding-{rec.get('finding_id')}"
                poc_by_finding[fu] = rec
        for rec in pending_fp:
            if rec.get("record_type") != "finding":
                continue
            fu = rec.get("uuid") or f"artex-finding-{rec.get('source_id')}"
            poc = poc_by_finding.get(fu)
            probs = finding_gate_problems(rec, poc)
            if probs:
                gate_rejected += 1
                delete_native_finding(c, fu)
                c.execute("""INSERT INTO artex_gate_failures(uuid,record_type,target,source_id,reason)
                             VALUES (?,?,?,?,?)
                             ON CONFLICT(uuid) DO UPDATE SET reason=excluded.reason,
                               target=excluded.target, source_id=excluded.source_id,
                               checked_at=CURRENT_TIMESTAMP""",
                          (fu, "finding", rec.get("target") or "", rec.get("source_id"),
                           "; ".join(probs)))
            else:
                gate_passed += 1
                c.execute("DELETE FROM artex_gate_failures WHERE uuid=?", (fu,))
                upsert_native(c, rec)
                if poc:
                    upsert_native(c, poc)
        c.execute("""UPDATE artex_sync_runs SET finished_at=CURRENT_TIMESTAMP, records=?,
                     findings=?, pocs=?, dead_ends=?, facts=?, errors=? WHERE id=?""",
                  (total, gate_passed, 0, counts.get("dead_end", 0),
                   counts.get("fact", 0), errors, run_id))
        c.commit()
    c.close()
    out = {
        "ok": True, "records": total, "errors": errors,
        "by_type": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
        "gate": {"findings_passed": gate_passed, "findings_rejected": gate_rejected},
        "seconds": round(time.time() - t0, 1), "dry_run": args.dry_run,
    }
    print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
