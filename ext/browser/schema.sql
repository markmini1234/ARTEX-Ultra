-- ARTEX-EXT(browser) schema (M6). Append-only, idempotent, PostgreSQL.
-- Applied by ext/browser.EnsureSchema during module Init (the kernel only
-- initializes this module when ext.kernel.enabled and ext.browser.enabled).
-- Every table is prefixed `ext_browser_` / `ext_` so upstream migrations never
-- collide with it.

CREATE TABLE IF NOT EXISTS ext_browser_profiles (
    id               bigserial PRIMARY KEY,
    name             text NOT NULL UNIQUE,
    binary           text NOT NULL DEFAULT '',
    browser_type     text NOT NULL DEFAULT 'normal',
    user_agent       text NOT NULL DEFAULT '',
    viewport_width   integer NOT NULL DEFAULT 1280,
    viewport_height  integer NOT NULL DEFAULT 800,
    locale           text NOT NULL DEFAULT '',
    timezone         text NOT NULL DEFAULT '',
    proxy_mode       text NOT NULL DEFAULT 'direct',
    proxy_ref        text NOT NULL DEFAULT '',
    stealth_flags    jsonb NOT NULL DEFAULT '[]'::jsonb,
    fingerprint      jsonb NOT NULL DEFAULT '{}'::jsonb,
    storage_dir      text NOT NULL DEFAULT '',
    cookie_dir       text NOT NULL DEFAULT '',
    extra_args       jsonb NOT NULL DEFAULT '[]'::jsonb,
    labels           jsonb NOT NULL DEFAULT '[]'::jsonb,
    enabled          boolean NOT NULL DEFAULT true,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ext_browser_sessions (
    id             text PRIMARY KEY,
    profile_id     bigint,
    profile        text NOT NULL DEFAULT '',
    task_id        text NOT NULL DEFAULT '',
    intent_id      text NOT NULL DEFAULT '',
    status         text NOT NULL DEFAULT 'starting',
    binary         text NOT NULL DEFAULT '',
    debug_port     integer NOT NULL DEFAULT 0,
    user_data_dir  text NOT NULL DEFAULT '',
    url            text NOT NULL DEFAULT '',
    pid            integer NOT NULL DEFAULT 0,
    error          text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_used_at   timestamptz,
    closed_at      timestamptz
);
CREATE INDEX IF NOT EXISTS ext_browser_sessions_task_idx
    ON ext_browser_sessions (task_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ext_browser_sessions_profile_idx
    ON ext_browser_sessions (profile, created_at DESC);

-- Module flags default OFF; rollback is flipping the flag.
INSERT INTO ext_settings (key, value) VALUES
    ('ext.browser.enabled', 'false'),
    ('ext.browser.tools.enabled', 'false')
ON CONFLICT (key) DO NOTHING;
