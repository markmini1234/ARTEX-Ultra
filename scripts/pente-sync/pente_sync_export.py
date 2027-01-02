#!/usr/bin/env python3
"""ARTEX Ultra -> pente central NDJSON exporter (manual pente-sync via SSH).

Streams all intelligence records from ARTEX PostgreSQL as NDJSON on stdout:
findings, poc, dead_ends, facts, tasks, explorations, exploration_nodes,
exploration_edges, assets, routes, hints, seed_intents, finding_evidence,
evidence_validations, traffic snapshots and finding traffic bindings.

No timer/daemon: run only via `pente-sync` (manual) or `--out file`.
Sensitive HTTP headers (Cookie/Authorization/...) are masked before leaving
the host; every payload stays complete otherwise.
"""
import argparse
import json
import os
import re
import subprocess
import sys

CFG = json.load(open("/opt/artex-ultra/config.json"))["database"]

SECRET_HDR = re.compile(
    r"(?im)^((?:Cookie|Set-Cookie|Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token|X-API-Token)\s*:\s*).*$"
)


def redact_text(s):
    if not isinstance(s, str) or not s:
        return s
    s = SECRET_HDR.sub(r"\1<REDACTED:ENV>", s)
    # JSON-ish header fields in serialized payloads
    s = re.sub(r'(?i)("(?:cookie|set-cookie|authorization|proxy-authorization|x-api-key|password|passwd|secret|api_key|token)"\s*:\s*)"[^"]*"',
               r'\1"<REDACTED:ENV>"', s)
    return s


def redact_obj(v):
    if isinstance(v, str):
        return redact_text(v)
    if isinstance(v, list):
        return [redact_obj(x) for x in v]
    if isinstance(v, dict):
        out = {}
        for k, val in v.items():
            if re.fullmatch(r"(?i)(cookie|set-cookie|authorization|proxy-authorization|x-api-key|password|passwd|secret|api_key|token)", str(k)):
                out[k] = "<REDACTED:ENV>"
            else:
                out[k] = redact_obj(val)
        return out
    return v


def psql_stream(sql, out):
    env = dict(os.environ, PGPASSWORD=CFG["password"])
    import csv
    wrapped = "SELECT row_to_json(q)::text FROM (" + sql + ") q"
    p = subprocess.Popen(
        ["psql", "-h", CFG.get("host", "127.0.0.1"), "-p", str(CFG.get("port", 5432)),
         "-U", CFG.get("user", "artex_ultra"), "-d", CFG.get("dbname", CFG.get("name", "artex_ultra")),
         "-q", "-At", "-c", "COPY (" + wrapped + ") TO STDOUT WITH (FORMAT CSV)"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
    )
    n = 0
    bad = 0
    reader = csv.reader(p.stdout)
    for rowv in reader:
        if not rowv:
            continue
        line = rowv[0].strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except Exception:
            bad += 1
            continue
        out(row)
        n += 1
    if bad:
        sys.stderr.write(f"[pente-sync] skipped {bad} malformed json rows\n")
    err = p.stderr.read()
    rc = p.wait()
    if rc != 0:
        sys.stderr.write(f"[pente-sync] psql rc={rc}: {err[:500]}\n")
    return n


FILTER_TYPES = set()
NAMESPACE = ""


def emit(rec, handle, counts):
    rt = rec.get("record_type")
    if FILTER_TYPES and rt not in FILTER_TYPES:
        return
    if NAMESPACE:
        rec["namespace"] = NAMESPACE
        if isinstance(rec.get("uuid"), str) and rec["uuid"].startswith("artex-"):
            rec["uuid"] = "artex-" + NAMESPACE + "-" + rec["uuid"][len("artex-"):]
        if isinstance(rec.get("finding_uuid"), str) and rec["finding_uuid"].startswith("artex-"):
            rec["finding_uuid"] = "artex-" + NAMESPACE + "-" + rec["finding_uuid"][len("artex-"):]
    rec = redact_obj(rec)
    line = json.dumps(rec, ensure_ascii=False, default=str)
    handle.write(line + "\n")
    handle.flush()
    counts[rt] = counts.get(rt, 0) + 1


def _extract_block(text, start_pat, stop_pat):
    if not text:
        return ""
    m = re.search(start_pat, text, re.I | re.M)
    if not m:
        return ""
    rest = text[m.end():]
    n = re.search(stop_pat, rest, re.I | re.M)
    if n:
        rest = rest[:n.start()]
    return rest.strip()


def parse_evidence(report, evidence):
    """Extract raw HTTP request/response, curl, repro and PoC script from ARTEX
    finding report/evidence text when the structured traffic table is empty."""
    text = "\n".join(x for x in (report or "", evidence or "") if x)
    req = ""
    resp = ""
    # markdown sections: ## Request ... ```http ...```
    for label, dst in (("Request", "req"), ("Response", "resp")):
        sec = _extract_block(text, r"^#{1,3}\s*" + label + r"\s*$", r"^#{1,3}\s+")
        if sec:
            cb = re.search(r"```[a-zA-Z]*\n(.*?)```", sec, re.S)
            val = (cb.group(1) if cb else sec).strip()
            if dst == "req":
                req = req or val
            else:
                resp = resp or val
    # evidence style: Request:\nGET ... \nResponse:\nHTTP/1.1 ...
    if not req:
        req = _extract_block(text, r"^Request:\s*$", r"^Response(?:\s+Headers)?:\s*$|^Control\b|^Impact:")
    if not resp:
        resp = _extract_block(text, r"^Response(?:\s+Headers)?:\s*$", r"^Control\b|^Impact:|^Submission:|^Notes?:")
    # single-line curl request form
    curl = ""
    m = re.search(r"^(?:Request:\s*)?(curl\s+[^\n]+)$", text, re.I | re.M)
    if m:
        curl = m.group(1).strip()
    if not req and curl:
        req = curl
    # only keep things that look like HTTP or curl
    if req and not re.match(r"(?i)^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|curl)\b", req.strip()):
        req = ""
    if resp and not re.match(r"(?i)^HTTP/\d", resp.strip()):
        resp = ""
    repro = _extract_block(text, r"^#{1,3}\s*Steps to reproduce\s*$", r"^#{1,3}\s+")
    if not repro:
        repro = _extract_block(text, r"^(?:Reproduction steps|Steps to reproduce):\s*$", r"^[A-Z][A-Za-z ]+:\s*$")
    # PoC script from report/evidence code blocks labeled python/bash/sh
    script = ""
    sm = re.search(r"^#{1,3}\s*(?:Proof of Concept|PoC|PoC script|Exploit)\s*$", text, re.I | re.M)
    if sm:
        sect = _extract_block(text[sm.start():], r"^#{1,3}\s*(?:Proof of Concept|PoC|PoC script|Exploit)\s*$", r"^#{1,3}\s+")
        cm = re.search(r"```(?:python|py|bash|sh|javascript|js)?\n(.*?)```", sect, re.S)
        if cm:
            script = cm.group(1).strip()
    return req, resp, curl, repro, script


def target_expr(alias="t"):
    return f"COALESCE(NULLIF({alias}.name,''), NULLIF({alias}.description,''), NULLIF({alias}.goal,''), 'artex')"


def export_all(args, handle, counts):
    target_filter = ""
    if args.target:
        t = args.target.replace("'", "''").lower()
        target_filter = f" WHERE lower(COALESCE(t.name,'')||' '||COALESCE(t.description,'')||' '||COALESCE(t.goal,'')) LIKE '%{t}%'"

    # ---- findings (+ task/exploration target) ----
    def on_finding(r):
        fid = r["id"]
        emit({
            "record_type": "finding",
            "uuid": f"artex-finding-{fid}",
            "source_id": fid,
            "target": r.get("target") or args.target or "artex",
            "title": r.get("name") or r.get("vulnclass") or f"finding-{fid}",
            "vuln_type": r.get("vulnclass") or r.get("name") or "unknown",
            "severity": r.get("severity") or "info",
            "status": r.get("status") or "pending",
            "endpoint": r.get("endpoint") or "",
            "method": r.get("method") or "",
            "impact_summary": r.get("summary") or "",
            "reproduction_steps": r.get("repro_steps") or "",
            "poc_uri": r.get("poc_uri") or "",
            "created_at": r.get("created_at"),
            "updated_at": r.get("updated_at") or r.get("created_at"),
            "report": r.get("report") or "",
            "evidence": r.get("evidence") or "",
            "data": r,
        }, handle, counts)
        # poc record derived from evidence table / finding report+evidence
        p_req, p_resp, p_curl, p_repro, p_script = parse_evidence(r.get("report"), r.get("evidence"))
        raw_req = r.get("ev_request") or p_req
        raw_resp = r.get("ev_response") or p_resp
        script = r.get("ev_poc_script") or p_script
        repro = r.get("repro_steps") or p_repro
        curl = r.get("ev_curl") or p_curl
        if not (raw_req or raw_resp or script or r.get("report") or r.get("evidence")):
            return
        poc_status = "proven" if (r.get("ev_poc_attack_runs") or 0) > 0 and (r.get("ev_poc_control_runs") or 0) > 0 else ("legacy_evidence" if (raw_req or raw_resp or script) else "unverified")
        emit({
            "record_type": "poc",
            "uuid": f"artex-poc-{fid}",
            "source_id": fid,
            "finding_id": fid,
            "finding_uuid": f"artex-finding-{fid}",
            "target": r.get("target") or args.target or "artex",
            "raw_http_request": raw_req,
            "raw_http_response": raw_resp,
            "reproduction_steps": repro,
            "curl_command": curl,
            "poc_script": script,
            "poc_status": poc_status,
            "poc_language": r.get("ev_poc_language") or ("python" if script.startswith("#!/usr/bin/env python") else ""),
            "poc_attack": r.get("ev_poc_attack") or "",
            "poc_control": r.get("ev_poc_control") or "",
            "poc_attack_runs": r.get("ev_poc_attack_runs"),
            "poc_control_runs": r.get("ev_poc_control_runs"),
            "impact": r.get("ev_impact") or "",
            "created_at": r.get("created_at"),
            "data": {
                "report": r.get("report") or "",
                "evidence": r.get("evidence") or "",
                "ext_finding_evidence": r.get("ev_row"),
            },
        }, handle, counts)

    sql = f"""
SELECT f.id, f.task_id, f.node_id, f.vulnclass, f.name, f.severity, f.summary, f.evidence,
       f.worker, f.asset_ids, f.status, f.report, f.created_at,
       COALESCE(e.description,'') AS task_desc, COALESCE(e.goal,'') AS task_goal,
       {target_expr('t')} AS target,
       COALESCE(g.raw_http_request,'') AS ev_request,
       COALESCE(g.raw_http_response,'') AS ev_response,
       COALESCE(g.impact,'') AS ev_impact,
       COALESCE(g.poc_attack,'') AS ev_poc_attack,
       COALESCE(g.poc_control,'') AS ev_poc_control,
       g.poc_attack_runs AS ev_poc_attack_runs, g.poc_control_runs AS ev_poc_control_runs,
       COALESCE(g.poc_script,'') AS ev_poc_script,
       COALESCE(g.reproduction_steps,'') AS repro_steps,
       g.updated_at AS ev_updated_at,
       CASE WHEN g.finding_id IS NOT NULL THEN row_to_json(g) END AS ev_row
FROM findings f
LEFT JOIN tasks t ON t.id=f.task_id
LEFT JOIN explorations e ON e.id=t.exploration_id
LEFT JOIN LATERAL (SELECT * FROM ext_graph_finding_evidence x WHERE x.finding_id=f.id LIMIT 1) g ON true
{target_filter if not args.target else ''}
ORDER BY f.id
"""
    if args.target:
        sql = sql.replace("ORDER BY f.id", "WHERE lower(COALESCE(t.name,'')||' '||COALESCE(t.description,'')||' '||COALESCE(t.goal,'')) LIKE '%" + args.target.replace("'", "''").lower() + "%' ORDER BY f.id")
    psql_stream(sql, on_finding)

    # ---- dead_ends (terminal intents) ----
    def on_de(r):
        emit({
            "record_type": "dead_end",
            "uuid": f"artex-deadend-{r['id']}",
            "source_id": r["id"],
            "target": r.get("target") or args.target or "artex",
            "vector_attempted": r.get("vector") or r.get("title") or f"intent-{r['id']}",
            "endpoint": r.get("endpoint") or "",
            "test_payloads": r.get("test_payloads") or "",
            "failure_reason": r.get("failure_reason") or r.get("title") or "intent ended without success",
            "why_killed": r.get("why_killed") or "",
            "agent_name": r.get("owner") or r.get("origin") or "artex-ultra",
            "created_at": r.get("created_at"),
            "data": r,
        }, handle, counts)

    psql_stream(f"""
SELECT n.id, n.exploration_id, n.kind, n.state, n.origin, n.owner, n.blocked_reason, n.delete_reason,
       n.created_at, n.completed_at, n.payload,
       COALESCE(n.payload->>'title', n.payload->>'summary', n.payload->>'text', '') AS title,
       COALESCE(n.payload->>'endpoint', n.payload->>'url', n.payload->>'route', '') AS endpoint,
       COALESCE(n.payload->>'test_payloads', n.payload->>'payloads', '') AS test_payloads,
       COALESCE(n.delete_reason, n.blocked_reason, n.payload->>'failure_reason', n.payload->>'reason', '') AS failure_reason,
       COALESCE(n.payload->>'why_killed', '') AS why_killed,
       COALESCE(n.payload->>'vector', n.payload->>'vector_attempted', '') AS vector,
       {target_expr('t')} AS target
FROM exploration_nodes n
JOIN explorations e ON e.id=n.exploration_id
LEFT JOIN tasks t ON t.exploration_id=e.id
WHERE n.kind='intent' AND n.state IN ('blocked','exhausted','stopped','deleted')
{('AND lower(COALESCE(t.name,\'\')||\' \'||COALESCE(t.description,\'\')||\' \'||COALESCE(t.goal,\'\')) LIKE \'%' + args.target.replace("'", "''").lower() + '%\'') if args.target else ''}
ORDER BY n.id
""", on_de)

    # ---- facts -> intelligence_insights ----
    def on_fact(r):
        desc = r.get("text") or r.get("summary") or r.get("title") or ""
        emit({
            "record_type": "fact",
            "uuid": f"artex-fact-{r['id']}",
            "source_id": r["id"],
            "target": r.get("target") or args.target or "artex",
            "insight_type": "fact",
            "description": desc,
            "raw_evidence": json.dumps(r.get("payload") or {}, ensure_ascii=False),
            "created_at": r.get("created_at"),
            "data": r,
        }, handle, counts)

    psql_stream(f"""
SELECT n.id, n.exploration_id, n.kind, n.state, n.origin, n.owner, n.created_at, n.payload,
       COALESCE(n.payload->>'title', n.payload->>'summary', n.payload->>'text', '') AS title,
       COALESCE(n.payload->>'text', n.payload->>'statement', n.payload->>'fact', n.payload->>'summary', '') AS text,
       COALESCE(n.payload->>'summary', '') AS summary,
       {target_expr('t')} AS target
FROM exploration_nodes n
JOIN explorations e ON e.id=n.exploration_id
LEFT JOIN tasks t ON t.exploration_id=e.id
WHERE n.kind='fact' AND n.state='confirmed'
{('AND lower(COALESCE(t.name,\'\')||\' \'||COALESCE(t.description,\'\')||\' \'||COALESCE(t.goal,\'\')) LIKE \'%' + args.target.replace("'", "''").lower() + '%\'') if args.target else ''}
ORDER BY n.id
""", on_fact)

    # ---- tasks ----
    def on_task(r):
        emit({"record_type": "task", "uuid": f"artex-task-{r['id']}", "source_id": r["id"],
              "target": r.get("target") or "artex", "data": r}, handle, counts)
    psql_stream(f"""
SELECT t.*, {target_expr('t')} AS target,
       COALESCE(e.description,'') AS exploration_description, COALESCE(e.goal,'') AS exploration_goal
FROM tasks t LEFT JOIN explorations e ON e.id=t.exploration_id
{target_filter}
ORDER BY t.id
""", on_task)

    # ---- explorations ----
    def on_exp(r):
        emit({"record_type": "exploration", "uuid": f"artex-exploration-{r['id']}", "source_id": r["id"],
              "target": r.get("target") or "artex", "data": r}, handle, counts)
    psql_stream(f"""
SELECT e.*, {target_expr('t')} AS target
FROM explorations e LEFT JOIN tasks t ON t.exploration_id=e.id
{target_filter}
ORDER BY e.id
""", on_exp)

    # ---- edges ----
    def on_edge(r):
        emit({"record_type": "edge", "uuid": f"artex-edge-{r['exploration_id']}-{r['src_id']}-{r['dst_id']}-{r['rel']}",
              "source_id": r["exploration_id"], "target": args.target or "artex", "data": r}, handle, counts)
    psql_stream(f"""
SELECT ed.exploration_id, ed.src_id, ed.dst_id, ed.rel, ed.created_at,
       {target_expr('t')} AS target
FROM exploration_edges ed
JOIN explorations e ON e.id=ed.exploration_id
LEFT JOIN tasks t ON t.exploration_id=e.id
{target_filter}
ORDER BY ed.exploration_id, ed.src_id, ed.dst_id, ed.rel
""", on_edge)

    # ---- nodes (all kinds; everything after core types) ----
    def on_node(r):
        uuid = f"artex-node-{r['id']}"
        emit({"record_type": "node", "uuid": uuid, "source_id": r["id"],
              "target": r.get("target") or args.target or "artex", "data": r}, handle, counts)
    psql_stream(f"""
SELECT n.*, {target_expr('t')} AS target
FROM exploration_nodes n
JOIN explorations e ON e.id=n.exploration_id
LEFT JOIN tasks t ON t.exploration_id=e.id
{target_filter}
ORDER BY n.id
""", on_node)

    # ---- assets ----
    def on_asset(r):
        emit({"record_type": "asset", "uuid": f"artex-asset-{r['id']}", "source_id": r["id"],
              "target": r.get("root_domain") or r.get("domain") or args.target or "artex", "data": r}, handle, counts)
    psql_stream(f"""
SELECT a.*, COALESCE(a.root_domain, a.domain, 'artex') AS target
FROM assets a
{('WHERE lower(COALESCE(a.root_domain,\'\')||\' \'||COALESCE(a.domain,\'\')||\' \'||COALESCE(a.url,\'\')) LIKE \'%' + args.target.replace("'", "''").lower() + '%\'') if args.target else ''}
ORDER BY a.id
""", on_asset)

    # ---- routes / hints / seed_intents / evidence tables / traffic ----
    def on_route(r):
        emit({"record_type": "route", "uuid": f"artex-route-{r['id']}", "source_id": r["id"],
              "target": r.get("target") or args.target or "artex", "data": r}, handle, counts)
    psql_stream(f"""
SELECT g.*, {target_expr('t')} AS target FROM ext_graph_routes g
JOIN explorations e ON e.id=g.exploration_id LEFT JOIN tasks t ON t.exploration_id=e.id
{target_filter} ORDER BY g.id
""", on_route)

    def on_hint(r):
        emit({"record_type": "hint", "uuid": f"artex-hint-{r['id']}", "source_id": r["id"],
              "target": r.get("target") or args.target or "artex", "data": r}, handle, counts)
    psql_stream(f"""
SELECT g.*, {target_expr('t')} AS target FROM ext_graph_hints g
LEFT JOIN tasks t ON t.exploration_id=g.exploration_id
{target_filter} ORDER BY g.id
""", on_hint)

    def on_seed(r):
        emit({"record_type": "seed_intent", "uuid": f"artex-seed-{r['id']}", "source_id": r["id"],
              "target": r.get("target") or args.target or "artex", "data": r}, handle, counts)
    psql_stream(f"""
SELECT g.*, {target_expr('t')} AS target FROM ext_graph_seed_intents g
JOIN explorations e ON e.id=g.exploration_id LEFT JOIN tasks t ON t.exploration_id=e.id
{target_filter} ORDER BY g.id
""", on_seed)

    def on_fev(r):
        emit({"record_type": "finding_evidence", "uuid": f"artex-fev-{r['finding_id']}", "source_id": r["finding_id"],
              "target": r.get("target") or args.target or "artex", "data": r}, handle, counts)
    psql_stream(f"""
SELECT g.*, {target_expr('t')} AS target FROM ext_graph_finding_evidence g
JOIN findings f ON f.id=g.finding_id LEFT JOIN tasks t ON t.id=f.task_id
{target_filter} ORDER BY g.finding_id
""", on_fev)

    def on_eval(r):
        emit({"record_type": "evidence_validation", "uuid": f"artex-eval-{r['id']}", "source_id": r["id"],
              "target": r.get("target") or args.target or "artex", "data": r}, handle, counts)
    psql_stream(f"""
SELECT v.*, {target_expr('t')} AS target FROM ext_evidence_validations v
JOIN findings f ON f.id=v.finding_id LEFT JOIN tasks t ON t.id=f.task_id
{target_filter} ORDER BY v.id
""", on_eval)

    def on_snap(r):
        emit({"record_type": "traffic_snapshot", "uuid": f"artex-trfsnap-{r['id']}", "source_id": r["id"],
              "target": args.target or "artex", "data": r}, handle, counts)
    psql_stream(f"SELECT s.* FROM traffic_evidence_snapshots s ORDER BY s.id", on_snap)

    def on_bind(r):
        emit({"record_type": "traffic_binding", "uuid": f"artex-trfbind-{r['id']}", "source_id": r["id"],
              "target": args.target or "artex", "data": r}, handle, counts)
    psql_stream(f"SELECT b.* FROM finding_traffic_bindings b ORDER BY b.id", on_bind)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--types", default="", help="comma list filter (client-side)")
    ap.add_argument("--namespace", default="", help="host namespace prefix for uuids/markers (e.g. mag)")
    args = ap.parse_args()
    global FILTER_TYPES, NAMESPACE
    FILTER_TYPES = {x.strip() for x in args.types.split(",") if x.strip()}
    NAMESPACE = args.namespace.strip()
    counts = {}
    out = open(args.out, "w", encoding="utf-8") if args.out else sys.stdout
    try:
        export_all(args, out, counts)
    finally:
        if out is not sys.stdout:
            out.close()
    sys.stderr.write("[pente-sync] exported: " + json.dumps(counts, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
