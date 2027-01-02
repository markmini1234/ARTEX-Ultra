-- ARTEX-EXT(interop) schema (M9). Append-only, idempotent, PostgreSQL.
-- Applied by ext/interop.EnsureSchema during module Init and mirrored in
-- ext/schema.sql so a normal boot creates the tables even while the module is
-- disabled. Every table is prefixed `ext_interop_`.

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
