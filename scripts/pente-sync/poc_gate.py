#!/usr/bin/env python3
"""Mandatory finding gate: real traffic evidence + self-contained E2E PoC.

Policy (operator 2026-01-02):
  * traffic evidence: raw_http_request (real HTTP request line + Host header)
    and raw_http_response (real HTTP status line), no placeholders/synthetics.
  * PoC must be proven end-to-end and run by itself with no extra dependency:
    shebang script, no env/local-secret/file references, attack run exit 0 +
    POC-CONFIRMED, control run exit != 0 without POC-CONFIRMED.
"""
from __future__ import annotations

import re

PLACEHOLDERS = (
    "<unowned-domain>", "<session>", "<id>", "<token>", "<placeholder>",
    "PLACEHOLDER", "REDACTED", "COMECE AQUI",
)
SYNTHETIC = (
    "$SSO_ONLY", "READ_AT_RUNTIME", "RUNTIME-UUID", "SSO_ONLY_COOKIE_PLUS_BRIDGED",
    "<SSO_ONLY_G>", "<SSO_RW_G>", "FAKE-NOT-REAL-COOKIE", "FAKE-NOT-REAL-TOKEN",
    "ZMFRZS1UB3QTCMVHBC1JB29RAWU", "ZMFRZS1UB3QTCMVHBC10B2TLBG",
    "EYJMYWTLLW5VDC1YZWFSLWNVB2TPZSJ9", "EYJMYWTLLW5VDC1YZWFSLXRVA2VUIN0",
    "<MKTA SESSION COOKIE>", "VAULT/MKTA.JAR", "MKTA.JAR",
    "<OWN_CID>", "<UUID>", "<ASSETID>",
    "<REDACTED-SSO-ONLY-NO-SSO-RW>", "<G_SSO_ONLY_NO_RW>", "<SSO_ONLY_NO_SSO_RW>",
    "<OWN_AGENT_ID>", "<NEW_AGENT_UUID>", "<TAG>", "<OWN_SECOND_AGENT_UUID>",
    "<OWN_UPLOAD_ID>", "<PROXYHUB>", "<CANARY-EMAIL>", "<G_OWN_TEAM>",
    "<OWN_GMAIL_CONNECTOR>",
)

REQ_LINE_RE = re.compile(
    r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+\S+\s+HTTP/1\.[01]$"
)
RESP_LINE_RE = re.compile(r"^HTTP/(?:1\.[01]|2(?:\.0)?)\s+[1-5]\d\d(?:\s|$)")

# External dependency / secret-file patterns forbidden inside a standalone PoC.
BANNED_SCRIPT_PATTERNS = [
    (r"\bos\.environ\b", "lê variável de ambiente (os.environ)"),
    (r"\bos\.getenv\b", "lê variável de ambiente (os.getenv)"),
    (r"\bgetenv\s*\(", "lê variável de ambiente (getenv)"),
    (r"\bprocess\.env\b", "lê variável de ambiente (process.env)"),
    (r"\$_ENV\b", "lê variável de ambiente ($_ENV)"),
    (r"\$_SERVER\[", "lê variável de ambiente ($_SERVER)"),
    (r"\$\{?HOME\b", "depende de $HOME"),
    (r"(?<![\w.])~/(?:\.|[A-Za-z0-9_])", "depende de caminho em ~/"),
    (r"/root/", "referencia arquivo em /root/"),
    (r"/home/[A-Za-z0-9_.-]+/", "referencia arquivo em /home/"),
    (r"/opt/artex-ultra/secrets", "referencia segredo local"),
    (r"\.secrets/", "referencia diretório .secrets"),
    (r"huntmail\.env", "referencia huntmail.env"),
    (r"(?<![A-Za-z0-9_])\.env(?![A-Za-z0-9_])", "referencia arquivo .env"),
    (r"jwt\.key", "referencia jwt.key"),
    (r"cookies?\.txt", "referencia cookies.txt"),
    (r"cookie[-_]?jar", "referencia cookie jar externo"),
    (r"storage_state", "referencia storage_state externo"),
    (r"\bauth\.json\b", "referencia auth.json externo"),
    (r"(?i)\b(?:your|insert|replace|put)[_-]?(?:your[_-]?)?(?:token|key|cookie|session|email|password|api[_-]?key|url|host)\b",
     "contém placeholder de instrução (insert/your token)"),
    (r"(?i)\b(?:CHANGEME|REPLACE_ME|READ_AT_RUNTIME|RUNTIME-UUID|TODO|FIXME)\b",
     "contém marcador de placeholder (CHANGEME/TODO/...)"),
]


def bad_value(value) -> bool:
    s = str(value or "")
    if not s.strip():
        return True
    up = s.upper()
    if any(tok in up for tok in (t.upper() for t in PLACEHOLDERS)):
        return True
    if any(tok in up for tok in SYNTHETIC):
        return True
    if re.search(r"([0-9A-F])\1{7,}", up):
        return True
    return False


def validate_traffic(raw_req, raw_resp):
    """Return list of problems with the raw HTTP traffic evidence."""
    problems = []
    req = str(raw_req or "").strip()
    if not req:
        problems.append("raw_http_request vazio (texto HTTP real, sem placeholders)")
    elif bad_value(req):
        problems.append("raw_http_request com placeholder ou valor sintético")
    else:
        first = req.splitlines()[0].strip()
        if not REQ_LINE_RE.match(first):
            problems.append(
                "raw_http_request não é request line HTTP real "
                "(esperado: METHOD /path HTTP/1.1 na primeira linha)")
        elif not (re.search(r"(?im)^host\s*:\s*\S+", req)
                  or re.search(r"(?im)^:authority\s*:\s*\S+", req)):
            problems.append("raw_http_request sem header Host/:authority (tráfego real)")
        elif len(req) < 20:
            problems.append("raw_http_request curto demais para evidência de tráfego")
    resp = str(raw_resp or "").strip()
    if not resp:
        problems.append("raw_http_response vazio (texto HTTP real, sem placeholders)")
    elif bad_value(resp):
        problems.append("raw_http_response com placeholder ou valor sintético")
    else:
        first = resp.splitlines()[0].strip()
        if not RESP_LINE_RE.match(first):
            problems.append(
                "raw_http_response não é status line HTTP real "
                "(esperado: HTTP/1.1 200 ... na primeira linha)")
        elif len(resp) < 12:
            problems.append("raw_http_response curto demais para evidência de tráfego")
    return problems


def scan_standalone_script(script):
    """Return list of problems showing the PoC depends on external state."""
    problems = []
    s = str(script or "")
    if not s.strip():
        problems.append("poc_script vazio")
        return problems
    if not s.lstrip().startswith("#!"):
        problems.append("poc_script sem shebang (#!, ex.: #!/usr/bin/env python3 ou bash)")
    # ignore full-line comments (except shebang)
    code_lines = []
    for idx, line in enumerate(s.splitlines()):
        if idx > 0 and line.lstrip().startswith("#"):
            continue
        code_lines.append(line)
    code = "\n".join(code_lines)
    if bad_value(code):
        problems.append("poc_script contém placeholder/valor sintético")
    for pat, label in BANNED_SCRIPT_PATTERNS:
        if re.search(pat, code):
            problems.append(f"poc_script não é autocontido: {label}")
            break
    return problems


def validate_full(impact, endpoint, curl, raw_req, raw_resp, repro_steps, poc_script,
                  poc_status, poc_output, poc_control_output, poc_exit,
                  poc_control_exit, marker="POC-CONFIRMED"):
    """Full POC-STRICT validation; returns list of problems (empty = compliant)."""
    problems = []
    if not str(impact or "").strip():
        problems.append("impact vazio (impacto demonstrado obrigatório)")
    if not str(endpoint or "").strip():
        problems.append("endpoint vazio")
    problems.extend(validate_traffic(raw_req, raw_resp))
    if not str(curl or "").strip():
        problems.append("curl_command vazio (comando reproduzível)")
    elif bad_value(curl):
        problems.append("curl_command com placeholder ou valor sintético")
    if not str(repro_steps or "").strip():
        problems.append("reproduction_steps vazio (passos reproduzíveis)")
    elif bad_value(repro_steps):
        problems.append("reproduction_steps com placeholder ou valor sintético")
    if str(poc_status or "").strip().lower() != "proven":
        problems.append("poc_status deve ser 'proven'")
    problems.extend(scan_standalone_script(poc_script))
    if str(poc_script or "").strip():
        if marker not in str(poc_output or ""):
            problems.append("poc_output não contém POC-CONFIRMED (ataque não provou o efeito)")
        if marker in str(poc_control_output or ""):
            problems.append("poc_control_output contém POC-CONFIRMED (controle também passou, prova inválida)")
        if poc_exit is None:
            problems.append("poc_exit ausente (exit code do ataque deve ser 0)")
        else:
            try:
                if int(poc_exit) != 0:
                    problems.append(f"poc_exit={poc_exit} (ataque precisa exit 0)")
            except Exception:
                problems.append("poc_exit inválido")
        if poc_control_exit is None:
            problems.append("poc_control_exit ausente (controle deve ter exit != 0)")
        else:
            try:
                if int(poc_control_exit) == 0:
                    problems.append("poc_control_exit=0 (controle precisa exit != 0)")
            except Exception:
                problems.append("poc_control_exit inválido")
    return problems
