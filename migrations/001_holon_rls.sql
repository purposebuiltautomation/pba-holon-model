-- SPDX-License-Identifier: Apache-2.0
-- PBA Holon Kernel Tier 1 PostgreSQL 16/17 Migration with FORCE ROW LEVEL SECURITY
-- Proves UPM StateStorePort adapter replacement without changing the .wasm worker.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'holon_app') THEN
        CREATE ROLE holon_app LOGIN PASSWORD 'holon_dev_only_replace_in_prod' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

CREATE SCHEMA IF NOT EXISTS holon;

GRANT USAGE ON SCHEMA holon TO holon_app;

CREATE TABLE IF NOT EXISTS holon.artifacts (
    tenant_id   TEXT NOT NULL CHECK (length(tenant_id) >= 2),
    sha256      TEXT NOT NULL CHECK (length(sha256) = 64),
    media_type  TEXT NOT NULL,
    byte_len    BIGINT NOT NULL CHECK (byte_len >= 0),
    content     BYTEA NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, sha256)
);

CREATE TABLE IF NOT EXISTS holon.invocations (
    invocation_id          TEXT PRIMARY KEY,
    tenant_id              TEXT NOT NULL CHECK (length(tenant_id) >= 2),
    actor_tenant_id        TEXT NOT NULL,
    scope                  TEXT NOT NULL,
    action                 TEXT NOT NULL,
    traceparent            TEXT NOT NULL,
    policy_decision        TEXT NOT NULL,
    policy_reason          TEXT NOT NULL,
    status                 TEXT NOT NULL,
    fuel_budget            BIGINT NOT NULL,
    fuel_consumed          BIGINT NOT NULL,
    draft_id               TEXT,
    receipt_sha256         TEXT NOT NULL,
    created_at             TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS holon.hitl_drafts (
    draft_id               TEXT PRIMARY KEY,
    invocation_id          TEXT NOT NULL,
    tenant_id              TEXT NOT NULL CHECK (length(tenant_id) >= 2),
    scope                  TEXT NOT NULL,
    effect_tier            TEXT NOT NULL,
    status                 TEXT NOT NULL CHECK (status IN ('draft_pending_human', 'committed')),
    classification         TEXT NOT NULL,
    severity               TEXT NOT NULL,
    draft_summary          TEXT NOT NULL,
    draft_artifact_sha256  TEXT NOT NULL CHECK (length(draft_artifact_sha256) = 64),
    redacted_fields_count  INTEGER NOT NULL DEFAULT 0,
    traceparent            TEXT NOT NULL,
    approved_by            TEXT,
    commit_receipt_sha256  TEXT,
    commit_signature_hex   TEXT,
    created_at             TIMESTAMPTZ NOT NULL,
    committed_at           TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS holon.observability_events (
    seq                    BIGSERIAL PRIMARY KEY,
    event_id               TEXT NOT NULL UNIQUE,
    invocation_id          TEXT NOT NULL,
    tenant_id              TEXT NOT NULL CHECK (length(tenant_id) >= 2),
    traceparent            TEXT NOT NULL,
    stage                  TEXT NOT NULL,
    outcome                TEXT NOT NULL,
    policy_decision        TEXT NOT NULL,
    policy_reason          TEXT NOT NULL,
    policy_sha256          TEXT NOT NULL,
    worker_wasm_sha256     TEXT NOT NULL,
    fuel_budget            BIGINT NOT NULL,
    fuel_consumed          BIGINT NOT NULL,
    artifact_sha256        TEXT,
    draft_id               TEXT,
    approved_by            TEXT,
    signer_pubkey_ed25519  TEXT NOT NULL,
    prev_receipt_sha256    TEXT NOT NULL,
    receipt_sha256         TEXT NOT NULL,
    signature_ed25519      TEXT NOT NULL,
    zero_pii_echo          BOOLEAN NOT NULL DEFAULT TRUE CHECK (zero_pii_echo = TRUE),
    created_at             TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_holon_obs_chain_per_tenant UNIQUE (tenant_id, prev_receipt_sha256)
);

CREATE INDEX IF NOT EXISTS idx_holon_invocations_tenant_created
    ON holon.invocations (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_holon_drafts_tenant_created
    ON holon.hitl_drafts (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_holon_obs_tenant_seq
    ON holon.observability_events (tenant_id, seq DESC);

-- Enable and FORCE Row Level Security on every tenant table
ALTER TABLE holon.artifacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE holon.artifacts FORCE ROW LEVEL SECURITY;

ALTER TABLE holon.invocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE holon.invocations FORCE ROW LEVEL SECURITY;

ALTER TABLE holon.hitl_drafts ENABLE ROW LEVEL SECURITY;
ALTER TABLE holon.hitl_drafts FORCE ROW LEVEL SECURITY;

ALTER TABLE holon.observability_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE holon.observability_events FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_artifacts ON holon.artifacts;
CREATE POLICY tenant_isolation_artifacts ON holon.artifacts
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS tenant_isolation_invocations ON holon.invocations;
CREATE POLICY tenant_isolation_invocations ON holon.invocations
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS tenant_isolation_drafts ON holon.hitl_drafts;
CREATE POLICY tenant_isolation_drafts ON holon.hitl_drafts
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

DROP POLICY IF EXISTS tenant_isolation_obs ON holon.observability_events;
CREATE POLICY tenant_isolation_obs ON holon.observability_events
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

-- Least-privilege table grants: System 3* observability_events is strictly append-only
GRANT SELECT, INSERT ON holon.artifacts TO holon_app;
GRANT SELECT, INSERT ON holon.invocations TO holon_app;
GRANT SELECT, INSERT, UPDATE ON holon.hitl_drafts TO holon_app;
GRANT SELECT, INSERT ON holon.observability_events TO holon_app;
GRANT USAGE, SELECT ON SEQUENCE holon.observability_events_seq_seq TO holon_app;
