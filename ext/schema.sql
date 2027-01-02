-- ARTEX-EXT(kernel) schema. Append-only, idempotent, PostgreSQL.
-- Executed after the upstream db/schema.sql on every boot (see db/db.go hook).
-- Every table is prefixed `ext_` so upstream migrations never collide with it.

CREATE TABLE IF NOT EXISTS ext_settings (
    key        text PRIMARY KEY,
    value      text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ext_events (
    id         bigserial PRIMARY KEY,
    event_type text NOT NULL,
    task_id    text NOT NULL DEFAULT '',
    session_id text NOT NULL DEFAULT '',
    payload    jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ext_events_type_created_idx
    ON ext_events (event_type, created_at DESC);
CREATE INDEX IF NOT EXISTS ext_events_task_created_idx
    ON ext_events (task_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ext_executor_profiles (
    id         bigserial PRIMARY KEY,
    name       text NOT NULL UNIQUE,
    adapter    text NOT NULL,
    enabled    boolean NOT NULL DEFAULT true,
    config     jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ext_executor_runs (
    id          bigserial PRIMARY KEY,
    session_id  text NOT NULL UNIQUE,
    profile_id  bigint,
    profile     text NOT NULL DEFAULT '',
    task_id     text NOT NULL DEFAULT '',
    intent_id   text NOT NULL DEFAULT '',
    adapter     text NOT NULL DEFAULT '',
    status      text NOT NULL DEFAULT 'pending',
    exit_code   integer NOT NULL DEFAULT 0,
    elapsed_ms  bigint NOT NULL DEFAULT 0,
    spec        jsonb NOT NULL DEFAULT '{}'::jsonb,
    result      jsonb NOT NULL DEFAULT '{}'::jsonb,
    error       text NOT NULL DEFAULT '',
    started_at  timestamptz,
    finished_at timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ext_executor_runs_task_idx
    ON ext_executor_runs (task_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ext_executor_runs_profile_idx
    ON ext_executor_runs (profile, created_at DESC);

CREATE TABLE IF NOT EXISTS ext_executor_messages (
    id         bigserial PRIMARY KEY,
    run_id     bigint REFERENCES ext_executor_runs (id) ON DELETE CASCADE,
    session_id text NOT NULL DEFAULT '',
    seq        integer NOT NULL DEFAULT 0,
    role       text NOT NULL DEFAULT '',
    kind       text NOT NULL DEFAULT '',
    content    text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ext_executor_messages_run_idx
    ON ext_executor_messages (run_id, seq);

-- ARTEX-EXT(catalog): curated MCP/tool/skill profiles per agent.
CREATE TABLE IF NOT EXISTS ext_catalog_profiles (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    description text NOT NULL DEFAULT '',
    agent_key   text NOT NULL DEFAULT '',
    tools       jsonb NOT NULL DEFAULT '[]'::jsonb,
    skills      jsonb NOT NULL DEFAULT '[]'::jsonb,
    mcp_servers jsonb NOT NULL DEFAULT '[]'::jsonb,
    enabled     boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ext_catalog_profiles_agent_idx
    ON ext_catalog_profiles (agent_key);

-- ARTEX-EXT(audit): immutable audit export snapshots (optional metadata).
CREATE TABLE IF NOT EXISTS ext_audit_exports (
    id         bigserial PRIMARY KEY,
    kind       text NOT NULL,
    subject_id text NOT NULL DEFAULT '',
    format     text NOT NULL DEFAULT 'json',
    payload    jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ext_audit_exports_subject_idx
    ON ext_audit_exports (kind, subject_id, created_at DESC);

-- Kernel/module flags default OFF; rollback is flipping the flag.
INSERT INTO ext_settings (key, value) VALUES
    ('ext.kernel.enabled', 'false'),
    ('ext.executor.enabled', 'false'),
    ('ext.catalog.enabled', 'false'),
    ('ext.audit.enabled', 'false')
ON CONFLICT (key) DO NOTHING;

-- =====================================================================
-- ARTEX-EXT(graph) schema: hints, verified completion, evidence gate,
-- deterministic seeding (M2). Append-only, idempotent.
-- =====================================================================

CREATE TABLE IF NOT EXISTS ext_graph_hints (
    id             bigserial PRIMARY KEY,
    exploration_id bigint NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    task_id        bigint,
    node_id        bigint REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    text           text NOT NULL,
    asset_ids      jsonb NOT NULL DEFAULT '[]'::jsonb,
    origin         text NOT NULL DEFAULT 'operator',
    author         text NOT NULL DEFAULT '',
    state          text NOT NULL DEFAULT 'active',
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    deleted_at     timestamptz
);
CREATE INDEX IF NOT EXISTS ext_graph_hints_exp_idx
    ON ext_graph_hints (exploration_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ext_graph_hints_task_idx
    ON ext_graph_hints (task_id, created_at DESC) WHERE task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ext_graph_hints_node_idx
    ON ext_graph_hints (node_id);

CREATE TABLE IF NOT EXISTS ext_graph_validations (
    id          bigserial PRIMARY KEY,
    task_id     bigint NOT NULL,
    scope       text NOT NULL DEFAULT 'completion',
    approved    boolean NOT NULL DEFAULT false,
    validator   text NOT NULL DEFAULT '',
    independent boolean NOT NULL DEFAULT true,
    reason      text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ext_graph_validations_task_idx
    ON ext_graph_validations (task_id, scope, created_at DESC);

CREATE TABLE IF NOT EXISTS ext_graph_finding_evidence (
    finding_id       bigint PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
    raw_http_request text NOT NULL DEFAULT '',
    raw_http_response text NOT NULL DEFAULT '',
    impact           text NOT NULL DEFAULT '',
    poc_attack       text NOT NULL DEFAULT '',
    poc_control      text NOT NULL DEFAULT '',
    poc_attack_runs  integer NOT NULL DEFAULT 0,
    poc_control_runs integer NOT NULL DEFAULT 0,
    poc_script       text NOT NULL DEFAULT '',
    reproduction_steps text NOT NULL DEFAULT '',
    updated_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ext_graph_seed_intents (
    id             bigserial PRIMARY KEY,
    exploration_id bigint NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    seed_key       text NOT NULL,
    node_id        bigint REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    family         text NOT NULL DEFAULT '',
    surface_key    text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (exploration_id, seed_key)
);
CREATE INDEX IF NOT EXISTS ext_graph_seed_intents_exp_idx
    ON ext_graph_seed_intents (exploration_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ext_graph_routes (
    id             bigserial PRIMARY KEY,
    exploration_id bigint NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    asset_id       bigint REFERENCES assets(id) ON DELETE SET NULL,
    method         text NOT NULL DEFAULT '',
    path           text NOT NULL DEFAULT '',
    label          text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (exploration_id, method, path)
);

INSERT INTO ext_settings (key, value) VALUES
    ('ext.graph.enabled', 'false'),
    ('ext.graph.verify.enabled', 'false'),
    ('ext.graph.seed.enabled', 'false'),
    ('ext.graph.budget.enabled', 'false')
ON CONFLICT (key) DO NOTHING;

-- =====================================================================
-- M3: evidence gate, curation, intel miner, redaction/tuning settings
-- =====================================================================
CREATE TABLE IF NOT EXISTS ext_evidence_validations (
    id          bigserial PRIMARY KEY,
    finding_id  bigint NOT NULL DEFAULT 0,
    valid       boolean NOT NULL DEFAULT false,
    gate        text NOT NULL DEFAULT 'pending',
    errors      jsonb NOT NULL DEFAULT '[]'::jsonb,
    checks      jsonb NOT NULL DEFAULT '{}'::jsonb,
    result      jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ext_evidence_validations_finding_idx
    ON ext_evidence_validations (finding_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ext_curation_fingerprints (
    finding_id      bigint PRIMARY KEY,
    task_id         bigint NOT NULL DEFAULT 0,
    route           text NOT NULL DEFAULT '',
    method          text NOT NULL DEFAULT '',
    vulnclass       text NOT NULL DEFAULT '',
    params          jsonb NOT NULL DEFAULT '[]'::jsonb,
    auth_context    text NOT NULL DEFAULT '',
    fingerprint     text NOT NULL DEFAULT '',
    merged_into     bigint,
    raw_http_request  text NOT NULL DEFAULT '',
    raw_http_response text NOT NULL DEFAULT '',
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ext_curation_fingerprints_task_idx
    ON ext_curation_fingerprints (task_id, fingerprint);

CREATE TABLE IF NOT EXISTS ext_curation_retests (
    id          bigserial PRIMARY KEY,
    finding_id  bigint NOT NULL,
    status      text NOT NULL DEFAULT 'completed',
    verdict     text NOT NULL DEFAULT '',
    notes       text NOT NULL DEFAULT '',
    run_id      text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ext_curation_retests_finding_idx
    ON ext_curation_retests (finding_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ext_intel_candidates (
    id          bigserial PRIMARY KEY,
    candidate_key text NOT NULL UNIQUE,
    task_id     text NOT NULL DEFAULT '',
    pattern_id  text NOT NULL DEFAULT '',
    category    text NOT NULL DEFAULT '',
    severity    text NOT NULL DEFAULT '',
    signal      text NOT NULL DEFAULT '',
    excerpt     text NOT NULL DEFAULT '',
    source_kind text NOT NULL DEFAULT '',
    source_id   text NOT NULL DEFAULT '',
    "offset"    integer NOT NULL DEFAULT 0,
    suggestion  text NOT NULL DEFAULT '',
    status      text NOT NULL DEFAULT 'candidate',
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ext_intel_candidates_task_idx
    ON ext_intel_candidates (task_id, created_at DESC);

INSERT INTO ext_settings (key, value) VALUES
    ('ext.evidence.enabled', 'false'),
    ('ext.curation.enabled', 'false'),
    ('ext.intel.enabled', 'false'),
    ('ext.redact.enabled', 'false'),
    ('ext.tuning.enabled', 'false')
ON CONFLICT (key) DO NOTHING;

-- =====================================================================
-- ARTEX-EXT(policy): M4 hard platform controls (egress scope, rate limits, action caps, audit).
CREATE TABLE IF NOT EXISTS ext_policy_rules (
    id         bigserial PRIMARY KEY,
    scope      text NOT NULL DEFAULT 'global',
    scope_id   text NOT NULL DEFAULT '',
    kind       text NOT NULL,
    value      text NOT NULL,
    note       text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS ext_policy_rules_uniq
    ON ext_policy_rules (scope, scope_id, kind, value);

CREATE TABLE IF NOT EXISTS ext_policy_limits (
    id             bigserial PRIMARY KEY,
    scope          text NOT NULL DEFAULT 'global',
    scope_id       text NOT NULL DEFAULT '',
    target         text NOT NULL DEFAULT '*',
    rate_per_sec   double precision NOT NULL DEFAULT 0,
    burst          integer NOT NULL DEFAULT 0,
    max_concurrent integer NOT NULL DEFAULT 0,
    window_seconds integer NOT NULL DEFAULT 60,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS ext_policy_limits_uniq
    ON ext_policy_limits (scope, scope_id, target);

CREATE TABLE IF NOT EXISTS ext_policy_caps (
    id             bigserial PRIMARY KEY,
    scope          text NOT NULL DEFAULT 'global',
    scope_id       text NOT NULL DEFAULT '',
    name           text NOT NULL DEFAULT '',
    metric         text NOT NULL,
    threshold      double precision NOT NULL,
    window_seconds integer NOT NULL DEFAULT 60,
    enabled        boolean NOT NULL DEFAULT true,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ext_policy_events (
    id         bigserial PRIMARY KEY,
    event_type text NOT NULL,
    task_id    text NOT NULL DEFAULT '',
    company_id text NOT NULL DEFAULT '',
    target     text NOT NULL DEFAULT '',
    action     text NOT NULL DEFAULT '',
    decision   text NOT NULL,
    reason     text NOT NULL DEFAULT '',
    payload    jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ext_policy_events_created_idx
    ON ext_policy_events (created_at DESC);
CREATE INDEX IF NOT EXISTS ext_policy_events_task_idx
    ON ext_policy_events (task_id, created_at DESC);

INSERT INTO ext_settings (key, value) VALUES
    ('ext.policy.enabled', 'false')
ON CONFLICT (key) DO NOTHING;

-- ARTEX-EXT(recon) M5: durable distributed reactive recon tables.
CREATE TABLE IF NOT EXISTS ext_recon_wordlists (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    kind        text NOT NULL DEFAULT 'dir',
    path        text NOT NULL DEFAULT '',
    url         text NOT NULL DEFAULT '',
    tier        text NOT NULL DEFAULT 'default'
                CHECK (tier IN ('light','default','deep','full')),
    sha256      text NOT NULL DEFAULT '',
    size_bytes  bigint NOT NULL DEFAULT 0,
    description text NOT NULL DEFAULT '',
    enabled     boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ext_recon_profiles (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    description text NOT NULL DEFAULT '',
    tool_set    jsonb NOT NULL DEFAULT '{}'::jsonb,
    tier        text NOT NULL DEFAULT 'default'
                CHECK (tier IN ('light','default','deep','full')),
    concurrency integer NOT NULL DEFAULT 4,
    rate_limit  integer NOT NULL DEFAULT 50,
    max_depth   integer NOT NULL DEFAULT 2,
    wordlist_id bigint REFERENCES ext_recon_wordlists (id) ON DELETE SET NULL,
    config      jsonb NOT NULL DEFAULT '{}'::jsonb,
    enabled     boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ext_recon_proxies (
    id              bigserial PRIMARY KEY,
    label           text NOT NULL DEFAULT '',
    class           text NOT NULL DEFAULT 'server'
                    CHECK (class IN ('residential','server','mobile','direct')),
    endpoint        text NOT NULL DEFAULT '',
    auth_ref        text NOT NULL DEFAULT '',
    region          text NOT NULL DEFAULT '',
    max_concurrency integer NOT NULL DEFAULT 1,
    health_score    double precision NOT NULL DEFAULT 1.0,
    cooldown_until  timestamptz,
    enabled         boolean NOT NULL DEFAULT true,
    last_checked_at timestamptz,
    last_error      text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ext_recon_jobs (
    id              bigserial PRIMARY KEY,
    job_type        text NOT NULL,
    target          text NOT NULL DEFAULT '',
    profile_id      bigint,
    profile         text NOT NULL DEFAULT '',
    task_id         text NOT NULL DEFAULT '',
    company_id      bigint NOT NULL DEFAULT 0,
    state           text NOT NULL DEFAULT 'pending'
                    CHECK (state IN ('pending','queued','running','done','failed','cancelled')),
    priority        integer NOT NULL DEFAULT 0,
    attempts        integer NOT NULL DEFAULT 0,
    max_attempts    integer NOT NULL DEFAULT 3,
    next_run        timestamptz NOT NULL DEFAULT now(),
    dedupe_key      text NOT NULL DEFAULT '',
    params          jsonb NOT NULL DEFAULT '{}'::jsonb,
    checkpoint      jsonb NOT NULL DEFAULT '{}'::jsonb,
    budget_requests integer NOT NULL DEFAULT 0,
    budget_used     integer NOT NULL DEFAULT 0,
    worker          text NOT NULL DEFAULT '',
    lease_until     timestamptz,
    last_error      text NOT NULL DEFAULT '',
    source          text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    started_at      timestamptz,
    finished_at     timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS ext_recon_jobs_dedupe_idx
    ON ext_recon_jobs (dedupe_key) WHERE dedupe_key <> '';
CREATE INDEX IF NOT EXISTS ext_recon_jobs_state_next_idx
    ON ext_recon_jobs (state, next_run);
CREATE INDEX IF NOT EXISTS ext_recon_jobs_task_state_idx
    ON ext_recon_jobs (task_id, state);

CREATE TABLE IF NOT EXISTS ext_recon_runs (
    id          bigserial PRIMARY KEY,
    job_id      bigint NOT NULL REFERENCES ext_recon_jobs (id) ON DELETE CASCADE,
    attempt     integer NOT NULL DEFAULT 1,
    tool        text NOT NULL DEFAULT '',
    state       text NOT NULL DEFAULT 'running',
    exit_code   integer NOT NULL DEFAULT 0,
    elapsed_ms  bigint NOT NULL DEFAULT 0,
    items_count integer NOT NULL DEFAULT 0,
    proxy_id    bigint,
    error       text NOT NULL DEFAULT '',
    output      text NOT NULL DEFAULT '',
    started_at  timestamptz,
    finished_at timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ext_recon_runs_job_idx
    ON ext_recon_runs (job_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ext_recon_results (
    id          bigserial PRIMARY KEY,
    run_id      bigint REFERENCES ext_recon_runs (id) ON DELETE SET NULL,
    job_id      bigint REFERENCES ext_recon_jobs (id) ON DELETE SET NULL,
    task_id     text NOT NULL DEFAULT '',
    company_id  bigint NOT NULL DEFAULT 0,
    result_type text NOT NULL,
    canonical   text NOT NULL,
    target      text NOT NULL DEFAULT '',
    data        jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS ext_recon_results_canonical_idx
    ON ext_recon_results (result_type, canonical, task_id, company_id);
CREATE INDEX IF NOT EXISTS ext_recon_results_job_idx
    ON ext_recon_results (job_id, created_at DESC);

INSERT INTO ext_settings (key, value) VALUES
    ('ext.recon.enabled', 'false'),
    ('ext.recon.max_concurrency', '4'),
    ('ext.recon.upstream.enabled', 'false'),
    ('ext.recon.reactive.enabled', 'true')
ON CONFLICT (key) DO NOTHING;

-- =====================================================================
-- ARTEX-EXT(interop) M9: OpenHack/pente interop mappings and run ledger.
-- Canonical copy lives in ext/interop/schema.sql (applied by module Init).
-- =====================================================================
CREATE TABLE IF NOT EXISTS ext_interop_runs (
    id             bigserial PRIMARY KEY,
    source         text NOT NULL,
    direction      text NOT NULL DEFAULT 'import',
    external_id    text NOT NULL,
    engagement_key text NOT NULL DEFAULT '',
    target         text NOT NULL DEFAULT '',
    status         text NOT NULL DEFAULT 'completed',
    company_id     bigint,
    task_id        bigint,
    exploration_id bigint,
    summary        jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (source, direction, external_id)
);
CREATE INDEX IF NOT EXISTS ext_interop_runs_source_idx
    ON ext_interop_runs (source, created_at DESC);

CREATE TABLE IF NOT EXISTS ext_interop_records (
    id             bigserial PRIMARY KEY,
    run_id         bigint REFERENCES ext_interop_runs (id) ON DELETE SET NULL,
    source         text NOT NULL,
    engagement_key text NOT NULL DEFAULT '',
    record_type    text NOT NULL,
    external_key   text NOT NULL,
    fingerprint    text NOT NULL DEFAULT '',
    target         text NOT NULL DEFAULT '',
    endpoint       text NOT NULL DEFAULT '',
    vulnclass      text NOT NULL DEFAULT '',
    severity       text NOT NULL DEFAULT '',
    status         text NOT NULL DEFAULT '',
    payload        jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (source, engagement_key, record_type, external_key)
);
CREATE INDEX IF NOT EXISTS ext_interop_records_fingerprint_idx
    ON ext_interop_records (fingerprint);
CREATE INDEX IF NOT EXISTS ext_interop_records_eng_idx
    ON ext_interop_records (source, engagement_key, record_type);

CREATE TABLE IF NOT EXISTS ext_interop_findings (
    id                  bigserial PRIMARY KEY,
    run_id              bigint REFERENCES ext_interop_runs (id) ON DELETE SET NULL,
    source              text NOT NULL,
    engagement_key      text NOT NULL,
    fingerprint         text NOT NULL,
    external_key        text NOT NULL DEFAULT '',
    artex_finding_id    bigint REFERENCES findings (id) ON DELETE SET NULL,
    artex_task_id       bigint,
    artex_exploration_id bigint,
    artex_node_id       bigint REFERENCES exploration_nodes (id) ON DELETE SET NULL,
    target              text NOT NULL DEFAULT '',
    endpoint            text NOT NULL DEFAULT '',
    vulnclass           text NOT NULL DEFAULT '',
    severity            text NOT NULL DEFAULT '',
    title               text NOT NULL DEFAULT '',
    triage_status       text NOT NULL DEFAULT '',
    duplicate_count     integer NOT NULL DEFAULT 0,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (source, engagement_key, fingerprint)
);
CREATE INDEX IF NOT EXISTS ext_interop_findings_artex_idx
    ON ext_interop_findings (artex_finding_id) WHERE artex_finding_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ext_interop_findings_status_idx
    ON ext_interop_findings (source, triage_status);

CREATE TABLE IF NOT EXISTS ext_interop_pente_links (
    id           bigserial PRIMARY KEY,
    artex_kind   text NOT NULL DEFAULT 'finding',
    artex_id     bigint NOT NULL,
    pente_db     text NOT NULL DEFAULT '',
    pente_target text NOT NULL DEFAULT '',
    pente_table  text NOT NULL DEFAULT '',
    pente_id     text NOT NULL DEFAULT '',
    direction    text NOT NULL DEFAULT 'export',
    metadata     jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (artex_kind, artex_id, pente_db, pente_table, pente_id)
);
CREATE INDEX IF NOT EXISTS ext_interop_pente_links_target_idx
    ON ext_interop_pente_links (pente_target, direction);

INSERT INTO ext_settings (key, value) VALUES
    ('ext.interop.enabled', 'false'),
    ('ext.interop.openhack.enabled', 'false'),
    ('ext.interop.pente.enabled', 'false'),
    ('ext.interop.pente.db', ''),
    ('ext.interop.openhack.dirs', '')
ON CONFLICT (key) DO NOTHING;
