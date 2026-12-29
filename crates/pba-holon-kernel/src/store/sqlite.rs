// SPDX-License-Identifier: Apache-2.0
//! Tier 0 Embedded SQLite WAL StateStore Adapter (<250 MB RAM, <5s boot).
//! Uses bounded `Semaphore(4)` + `tokio::task::spawn_blocking` (B2/W7),
//! `TransactionBehavior::Immediate` auto-rollback transactions (B4/W6),
//! append-only triggers in normal mode (W1), and bounded WAL/page/artifact
//! epoch rotation with emergency `SQLITE_FULL` recovery in `public_sandbox` mode (B1).

use crate::crypto::{compute_receipt_sha256, ReceiptSigner};
use crate::store::{ObsEventDraft, PersistedArtifact};
use crate::types::{
    HitlDraftRecord, InvocationRecord, ObservabilityEvent, GENESIS_RECEIPT_HASH,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;

const SQLITE_IO_CONCURRENCY: usize = 4;
const SANDBOX_MAX_PAGE_COUNT: i64 = 4096; // 16 MiB at 4 KiB page size
const SANDBOX_JOURNAL_SIZE_LIMIT: i64 = 4_194_304; // 4 MiB WAL cap
const SANDBOX_MAX_ACTIVE_PAGES: i64 = 2800;
const SANDBOX_MAX_TOTAL_ARTIFACT_BYTES: i64 = 8 * 1024 * 1024; // 8 MiB

pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
    public_sandbox: bool,
    max_demo_receipts: Option<usize>,
    io_semaphore: Arc<Semaphore>,
}

impl SqliteStore {
    pub fn open_with_options(
        path: &Path,
        public_sandbox: bool,
        max_demo_receipts: Option<usize>,
    ) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!("failed to create sqlite dir {}: {e}", parent.display())
                })?;
            }
        }
        let conn = Connection::open(path)
            .map_err(|e| format!("failed to open sqlite db {}: {e}", path.display()))?;
        Self::init_connection(conn, public_sandbox, max_demo_receipts)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory()
            .map_err(|e| format!("failed to open in-memory sqlite db: {e}"))?;
        Self::init_connection(conn, false, None)
    }

    #[cfg(test)]
    pub fn open_in_memory_sandbox(max_demo_receipts: usize) -> Result<Self, String> {
        let conn = Connection::open_in_memory()
            .map_err(|e| format!("failed to open in-memory sqlite sandbox db: {e}"))?;
        Self::init_connection(conn, true, Some(max_demo_receipts))
    }

    fn init_connection(
        conn: Connection,
        public_sandbox: bool,
        max_demo_receipts: Option<usize>,
    ) -> Result<Self, String> {
        if public_sandbox {
            let av_mode: i64 = conn
                .query_row("PRAGMA auto_vacuum;", [], |r| r.get(0))
                .map_err(|e| format!("failed to read sqlite auto_vacuum pragma: {e}"))?;
            if av_mode == 0 {
                conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;")
                    .map_err(|e| format!("failed to enable sqlite incremental auto_vacuum: {e}"))?;
            }
            conn.execute_batch(&format!(
                "PRAGMA journal_size_limit = {SANDBOX_JOURNAL_SIZE_LIMIT};
                 PRAGMA max_page_count = {SANDBOX_MAX_PAGE_COUNT};"
            ))
            .map_err(|e| format!("failed to configure sqlite public sandbox pragmas: {e}"))?;
        }

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;

             CREATE TABLE IF NOT EXISTS holon_artifacts (
                 tenant_id   TEXT NOT NULL CHECK (length(tenant_id) >= 2),
                 sha256      TEXT NOT NULL CHECK (length(sha256) = 64),
                 media_type  TEXT NOT NULL,
                 byte_len    INTEGER NOT NULL,
                 content     BLOB NOT NULL,
                 created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
                 PRIMARY KEY (tenant_id, sha256)
             );

             CREATE TABLE IF NOT EXISTS holon_invocations (
                 invocation_id          TEXT PRIMARY KEY,
                 tenant_id              TEXT NOT NULL CHECK (length(tenant_id) >= 2),
                 actor_tenant_id        TEXT NOT NULL,
                 scope                  TEXT NOT NULL,
                 action                 TEXT NOT NULL,
                 traceparent            TEXT NOT NULL,
                 policy_decision        TEXT NOT NULL,
                 policy_reason          TEXT NOT NULL,
                 status                 TEXT NOT NULL,
                 fuel_budget            INTEGER NOT NULL,
                 fuel_consumed          INTEGER NOT NULL,
                 draft_id               TEXT,
                 receipt_sha256         TEXT NOT NULL,
                 created_at             TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS holon_hitl_drafts (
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
                 created_at             TEXT NOT NULL,
                 committed_at           TEXT
             );

             CREATE TABLE IF NOT EXISTS holon_observability_events (
                 seq                    INTEGER PRIMARY KEY AUTOINCREMENT,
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
                 fuel_budget            INTEGER NOT NULL,
                 fuel_consumed          INTEGER NOT NULL,
                 artifact_sha256        TEXT,
                 draft_id               TEXT,
                 approved_by            TEXT,
                 signer_pubkey_ed25519  TEXT NOT NULL,
                 prev_receipt_sha256    TEXT NOT NULL,
                 receipt_sha256         TEXT NOT NULL,
                 signature_ed25519      TEXT NOT NULL,
                 zero_pii_echo          INTEGER NOT NULL CHECK (zero_pii_echo = 1),
                 created_at             TEXT NOT NULL,
                 UNIQUE (tenant_id, prev_receipt_sha256)
             );

             CREATE INDEX IF NOT EXISTS idx_sqlite_drafts_tenant
                 ON holon_hitl_drafts (tenant_id, created_at DESC);
             CREATE INDEX IF NOT EXISTS idx_sqlite_obs_tenant
                 ON holon_observability_events (tenant_id, seq DESC);",
        )
        .map_err(|e| format!("failed to initialize sqlite schema: {e}"))?;

        if !public_sandbox {
            // W1: Enforce database-level append-only immutability on the System 3* ledger in normal mode
            conn.execute_batch(
                "CREATE TRIGGER IF NOT EXISTS trg_holon_obs_no_update
                 BEFORE UPDATE ON holon_observability_events
                 BEGIN
                     SELECT RAISE(ABORT, 'holon_observability_events is append-only');
                 END;
                 CREATE TRIGGER IF NOT EXISTS trg_holon_obs_no_delete
                 BEFORE DELETE ON holon_observability_events
                 BEGIN
                     SELECT RAISE(ABORT, 'holon_observability_events is append-only');
                 END;",
            )
            .map_err(|e| format!("failed to create sqlite append-only triggers: {e}"))?;
        }

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            public_sandbox,
            max_demo_receipts: if public_sandbox {
                max_demo_receipts
            } else {
                None
            },
            io_semaphore: Arc::new(Semaphore::new(SQLITE_IO_CONCURRENCY)),
        })
    }

    async fn run_blocking<T, F>(&self, op: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, String> + Send + 'static,
    {
        let _permit = tokio::time::timeout(
            Duration::from_secs(5),
            self.io_semaphore.clone().acquire_owned(),
        )
        .await
        .map_err(|_| "sqlite io concurrency saturated".to_string())?
        .map_err(|_| "sqlite io semaphore closed".to_string())?;
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().map_err(|_| "sqlite lock poisoned".to_string())?;
            op(&mut guard)
        })
        .await
        .map_err(|_| "sqlite task join error".to_string())?
    }

    /// W1: Fail closed if called when store is not configured in `public_sandbox` mode.
    #[cfg(test)]
    pub async fn enforce_sandbox_cap(&self, max_rows: usize) -> Result<bool, String> {
        if !self.public_sandbox {
            return Err("enforce_sandbox_cap denied: store is not in public_sandbox mode".to_string());
        }
        self.run_blocking(move |conn| check_and_rotate_sandbox(conn, max_rows, false))
            .await
    }

    #[cfg(test)]
    pub async fn execute_raw_sql_for_test(&self, sql: &str) -> Result<(), String> {
        let stmt = sql.to_string();
        self.run_blocking(move |conn| {
            conn.execute_batch(&stmt).map_err(|e| e.to_string())
        })
        .await
    }

    pub async fn get_artifact(
        &self,
        tenant_id: &str,
        sha256: &str,
    ) -> Result<Option<(String, Vec<u8>)>, String> {
        let tenant = tenant_id.to_string();
        let sha = sha256.to_string();
        self.run_blocking(move |conn| {
            conn.query_row(
                "SELECT media_type, content FROM holon_artifacts WHERE tenant_id = ?1 AND sha256 = ?2",
                params![tenant, sha],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
            .map_err(|e| format!("sqlite get_artifact error: {e}"))
        })
        .await
    }

    pub async fn get_draft(
        &self,
        tenant_id: &str,
        draft_id: &str,
    ) -> Result<Option<HitlDraftRecord>, String> {
        let tenant = tenant_id.to_string();
        let did = draft_id.to_string();
        self.run_blocking(move |conn| {
            conn.query_row(
                "SELECT draft_id, invocation_id, tenant_id, scope, effect_tier, status,
                        classification, severity, draft_summary, draft_artifact_sha256,
                        redacted_fields_count, traceparent, approved_by, commit_receipt_sha256,
                        commit_signature_hex, created_at, committed_at
                 FROM holon_hitl_drafts
                 WHERE tenant_id = ?1 AND draft_id = ?2",
                params![tenant, did],
                row_to_draft,
            )
            .optional()
            .map_err(|e| format!("sqlite get_draft error: {e}"))
        })
        .await
    }

    pub async fn list_drafts(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> Result<Vec<HitlDraftRecord>, String> {
        let tenant = tenant_id.to_string();
        self.run_blocking(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT draft_id, invocation_id, tenant_id, scope, effect_tier, status,
                            classification, severity, draft_summary, draft_artifact_sha256,
                            redacted_fields_count, traceparent, approved_by, commit_receipt_sha256,
                            commit_signature_hex, created_at, committed_at
                     FROM holon_hitl_drafts
                     WHERE tenant_id = ?1
                     ORDER BY created_at DESC
                     LIMIT ?2",
                )
                .map_err(|e| format!("sqlite list_drafts prepare error: {e}"))?;

            let rows = stmt
                .query_map(params![tenant, limit as i64], row_to_draft)
                .map_err(|e| format!("sqlite list_drafts query error: {e}"))?;

            let mut out = Vec::new();
            for item in rows {
                out.push(item.map_err(|e| format!("sqlite list_drafts row error: {e}"))?);
            }
            Ok(out)
        })
        .await
    }

    /// Atomically checks public-sandbox bounds (B1), persists artifacts, HITL draft,
    /// hash-chained System 3* receipt, and invocation record in a single IMMEDIATE transaction (W1/W6),
    /// with emergency `SQLITE_FULL` rotate-and-retry strictly in `public_sandbox` mode.
    pub async fn commit_allowed_draft_atomic(
        &self,
        artifacts: Vec<PersistedArtifact>,
        draft: HitlDraftRecord,
        obs_draft: ObsEventDraft,
        inv_template: InvocationRecord,
        signer: Arc<ReceiptSigner>,
    ) -> Result<ObservabilityEvent, String> {
        let public_sandbox = self.public_sandbox;
        let max_demo = self.max_demo_receipts;

        self.run_blocking(move |conn| {
            let attempts = if public_sandbox { 2 } else { 1 };
            for attempt in 0..attempts {
                if public_sandbox {
                    if let Some(cap) = max_demo {
                        check_and_rotate_sandbox(conn, cap, attempt > 0)?;
                    }
                }
                let res = write_allowed_draft_tx(
                    conn,
                    &artifacts,
                    &draft,
                    &obs_draft,
                    &inv_template,
                    &signer,
                );
                match res {
                    Ok(evt) => return Ok(evt),
                    Err(e) if public_sandbox && attempt == 0 && is_sqlite_full(&e) => {
                        let cap = max_demo.unwrap_or(500);
                        check_and_rotate_sandbox(conn, cap, true)?;
                        continue;
                    }
                    Err(e) => return Err(format!("sqlite commit_allowed_draft error: {e}")),
                }
            }
            Err("sqlite commit_allowed_draft exhausted retries".to_string())
        })
        .await
    }

    /// Atomically checks public-sandbox bounds (B1), appends a policy-deny or fuel-exhausted
    /// System 3* receipt, and inserts the invocation record in one IMMEDIATE transaction (W1/W6).
    pub async fn record_event_and_invocation_atomic(
        &self,
        obs_draft: ObsEventDraft,
        inv_template: InvocationRecord,
        signer: Arc<ReceiptSigner>,
    ) -> Result<ObservabilityEvent, String> {
        let public_sandbox = self.public_sandbox;
        let max_demo = self.max_demo_receipts;

        self.run_blocking(move |conn| {
            let attempts = if public_sandbox { 2 } else { 1 };
            for attempt in 0..attempts {
                if public_sandbox {
                    if let Some(cap) = max_demo {
                        check_and_rotate_sandbox(conn, cap, attempt > 0)?;
                    }
                }
                let res = write_event_and_invocation_tx(conn, &obs_draft, &inv_template, &signer);
                match res {
                    Ok(evt) => return Ok(evt),
                    Err(e) if public_sandbox && attempt == 0 && is_sqlite_full(&e) => {
                        let cap = max_demo.unwrap_or(500);
                        check_and_rotate_sandbox(conn, cap, true)?;
                        continue;
                    }
                    Err(e) => return Err(format!("sqlite record_event error: {e}")),
                }
            }
            Err("sqlite record_event exhausted retries".to_string())
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn approve_draft_atomic(
        &self,
        tenant_id: &str,
        draft_id: &str,
        approved_by: &str,
        event_id: &str,
        policy_sha256: &str,
        worker_wasm_sha256: &str,
        committed_at: &str,
        signer: Arc<ReceiptSigner>,
    ) -> Result<(HitlDraftRecord, ObservabilityEvent), (u16, String)> {
        let tenant = tenant_id.to_string();
        let did = draft_id.to_string();
        let approver = approved_by.to_string();
        let eid = event_id.to_string();
        let pol_sha = policy_sha256.to_string();
        let wasm_sha = worker_wasm_sha256.to_string();
        let ts = committed_at.to_string();
        let public_sandbox = self.public_sandbox;

        let _permit = tokio::time::timeout(
            Duration::from_secs(5),
            self.io_semaphore.clone().acquire_owned(),
        )
        .await
        .map_err(|_| (503u16, "sqlite io concurrency saturated".to_string()))?
        .map_err(|_| (500u16, "sqlite io semaphore closed".to_string()))?;

        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|_| (500u16, "sqlite lock poisoned".to_string()))?;

            let attempts = if public_sandbox { 2 } else { 1 };
            for attempt in 0..attempts {
                if public_sandbox {
                    // W1/B1: Reclaim space from non-target artifacts/invocations/drafts when near page ceiling,
                    // without ever deleting the target draft or breaking the observability hash chain.
                    let force_trim = attempt > 0;
                    trim_sandbox_for_approval(&mut guard, &tenant, &did, force_trim)
                        .map_err(|e| (500u16, e))?;
                }
                match approve_draft_tx(
                    &mut guard,
                    &tenant,
                    &did,
                    &approver,
                    &eid,
                    &pol_sha,
                    &wasm_sha,
                    &ts,
                    &signer,
                ) {
                    Ok(pair) => return Ok(pair),
                    Err(ApproveTxErr::Http(code, msg)) => return Err((code, msg)),
                    Err(ApproveTxErr::Sqlite(e))
                        if public_sandbox && attempt == 0 && is_sqlite_full(&e) =>
                    {
                        continue;
                    }
                    Err(ApproveTxErr::Sqlite(e)) => {
                        return Err((500u16, format!("sqlite approve error: {e}")))
                    }
                }
            }
            Err((500u16, "sqlite approve exhausted retries".to_string()))
        })
        .await
        .map_err(|_| (500u16, "sqlite task join error".to_string()))?
    }

    pub async fn list_obs_events(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> Result<Vec<ObservabilityEvent>, String> {
        let tenant = tenant_id.to_string();
        self.run_blocking(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT event_id, invocation_id, tenant_id, traceparent, stage, outcome,
                            policy_decision, policy_reason, policy_sha256, worker_wasm_sha256,
                            fuel_budget, fuel_consumed, artifact_sha256, draft_id, approved_by,
                            signer_pubkey_ed25519, prev_receipt_sha256, receipt_sha256,
                            signature_ed25519, zero_pii_echo, created_at
                     FROM holon_observability_events
                     WHERE tenant_id = ?1
                     ORDER BY seq DESC
                     LIMIT ?2",
                )
                .map_err(|e| format!("sqlite list_obs_events prepare error: {e}"))?;

            let rows = stmt
                .query_map(params![tenant, limit as i64], |row| {
                    Ok(ObservabilityEvent {
                        event_id: row.get(0)?,
                        invocation_id: row.get(1)?,
                        tenant_id: row.get(2)?,
                        traceparent: row.get(3)?,
                        stage: row.get(4)?,
                        outcome: row.get(5)?,
                        policy_decision: row.get(6)?,
                        policy_reason: row.get(7)?,
                        policy_sha256: row.get(8)?,
                        worker_wasm_sha256: row.get(9)?,
                        fuel_budget: row.get::<_, i64>(10)? as u64,
                        fuel_consumed: row.get::<_, i64>(11)? as u64,
                        artifact_sha256: row.get(12)?,
                        draft_id: row.get(13)?,
                        approved_by: row.get(14)?,
                        signer_pubkey_ed25519: row.get(15)?,
                        prev_receipt_sha256: row.get(16)?,
                        receipt_sha256: row.get(17)?,
                        signature_ed25519: row.get(18)?,
                        zero_pii_echo: row.get::<_, i64>(19)? == 1,
                        created_at: row.get(20)?,
                    })
                })
                .map_err(|e| format!("sqlite list_obs_events query error: {e}"))?;

            let mut out = Vec::new();
            for item in rows {
                out.push(item.map_err(|e| format!("sqlite list_obs_events row error: {e}"))?);
            }
            Ok(out)
        })
        .await
    }
}

fn is_sqlite_full(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(inner, _)
            if inner.code == rusqlite::ErrorCode::DiskFull || inner.extended_code == 13
    ) || err
        .to_string()
        .to_ascii_lowercase()
        .contains("database or disk is full")
}

fn active_page_count(conn: &Connection) -> Result<i64, rusqlite::Error> {
    let pages: i64 = conn.query_row("PRAGMA page_count;", [], |r| r.get(0))?;
    let freelist: i64 = conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
    Ok(pages.saturating_sub(freelist))
}

fn check_and_rotate_sandbox(
    conn: &mut Connection,
    max_rows: usize,
    force: bool,
) -> Result<bool, String> {
    let cap = max_rows.max(1) as i64;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("sqlite sandbox cap begin error: {e}"))?;

    let needs_rotate = if force {
        true
    } else {
        let obs_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM holon_observability_events",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("sqlite count obs error: {e}"))?;
        let draft_count: i64 = tx
            .query_row("SELECT COUNT(*) FROM holon_hitl_drafts", [], |r| r.get(0))
            .map_err(|e| format!("sqlite count drafts error: {e}"))?;
        let inv_count: i64 = tx
            .query_row("SELECT COUNT(*) FROM holon_invocations", [], |r| r.get(0))
            .map_err(|e| format!("sqlite count invocations error: {e}"))?;
        let art_count: i64 = tx
            .query_row("SELECT COUNT(*) FROM holon_artifacts", [], |r| r.get(0))
            .map_err(|e| format!("sqlite count artifacts error: {e}"))?;
        let total_art_bytes: i64 = tx
            .query_row(
                "SELECT COALESCE(SUM(byte_len), 0) FROM holon_artifacts",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("sqlite sum artifact bytes error: {e}"))?;
        let active_pages = active_page_count(&tx)
            .map_err(|e| format!("sqlite page_count pragma error: {e}"))?;

        obs_count >= cap
            || draft_count >= cap
            || inv_count >= cap
            || art_count >= cap
            || active_pages >= SANDBOX_MAX_ACTIVE_PAGES
            || total_art_bytes >= SANDBOX_MAX_TOTAL_ARTIFACT_BYTES
    };

    if needs_rotate {
        tx.execute_batch(
            "DELETE FROM holon_observability_events;
             DELETE FROM holon_hitl_drafts;
             DELETE FROM holon_invocations;
             DELETE FROM holon_artifacts;",
        )
        .map_err(|e| format!("sqlite sandbox epoch reset error: {e}"))?;
    }

    tx.commit()
        .map_err(|e| format!("sqlite sandbox cap commit error: {e}"))?;

    if needs_rotate {
        let _ = conn.execute_batch("PRAGMA incremental_vacuum; PRAGMA wal_checkpoint(TRUNCATE);");
    }
    Ok(needs_rotate)
}

fn trim_sandbox_for_approval(
    conn: &mut Connection,
    tenant_id: &str,
    target_draft_id: &str,
    force: bool,
) -> Result<(), String> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("sqlite approve trim begin error: {e}"))?;
    let active_pages = active_page_count(&tx)
        .map_err(|e| format!("sqlite approve trim page_count error: {e}"))?;
    let total_art_bytes: i64 = tx
        .query_row(
            "SELECT COALESCE(SUM(byte_len), 0) FROM holon_artifacts",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("sqlite approve trim artifact sum error: {e}"))?;

    let should_trim = force
        || active_pages >= SANDBOX_MAX_ACTIVE_PAGES
        || total_art_bytes >= SANDBOX_MAX_TOTAL_ARTIFACT_BYTES;

    if should_trim {
        let target_art_sha: Option<String> = tx
            .query_row(
                "SELECT draft_artifact_sha256 FROM holon_hitl_drafts
                 WHERE tenant_id = ?1 AND draft_id = ?2",
                params![tenant_id, target_draft_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("sqlite approve trim target lookup error: {e}"))?;

        if let Some(sha) = target_art_sha {
            tx.execute(
                "DELETE FROM holon_artifacts WHERE NOT (tenant_id = ?1 AND sha256 = ?2)",
                params![tenant_id, sha],
            )
            .map_err(|e| format!("sqlite approve trim artifacts error: {e}"))?;
        }
        tx.execute(
            "DELETE FROM holon_hitl_drafts WHERE NOT (tenant_id = ?1 AND draft_id = ?2)",
            params![tenant_id, target_draft_id],
        )
        .map_err(|e| format!("sqlite approve trim drafts error: {e}"))?;
        tx.execute(
            "DELETE FROM holon_invocations WHERE NOT (tenant_id = ?1 AND draft_id = ?2)",
            params![tenant_id, target_draft_id],
        )
        .map_err(|e| format!("sqlite approve trim invocations error: {e}"))?;
    }

    tx.commit()
        .map_err(|e| format!("sqlite approve trim commit error: {e}"))?;
    if should_trim {
        let _ = conn.execute_batch("PRAGMA incremental_vacuum; PRAGMA wal_checkpoint(TRUNCATE);");
    }
    Ok(())
}

fn write_allowed_draft_tx(
    conn: &mut Connection,
    artifacts: &[PersistedArtifact],
    draft: &HitlDraftRecord,
    obs_draft: &ObsEventDraft,
    inv_template: &InvocationRecord,
    signer: &ReceiptSigner,
) -> Result<ObservabilityEvent, rusqlite::Error> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for art in artifacts {
        tx.execute(
            "INSERT OR IGNORE INTO holon_artifacts (tenant_id, sha256, media_type, byte_len, content)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                draft.tenant_id,
                art.sha256,
                art.media_type,
                art.content.len() as i64,
                art.content
            ],
        )?;
    }

    tx.execute(
        "INSERT INTO holon_hitl_drafts (
            draft_id, invocation_id, tenant_id, scope, effect_tier, status,
            classification, severity, draft_summary, draft_artifact_sha256,
            redacted_fields_count, traceparent, approved_by, commit_receipt_sha256,
            commit_signature_hex, created_at, committed_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            draft.draft_id,
            draft.invocation_id,
            draft.tenant_id,
            draft.scope,
            draft.effect_tier,
            draft.status,
            draft.classification,
            draft.severity,
            draft.draft_summary,
            draft.draft_artifact_sha256,
            draft.redacted_fields_count as i64,
            draft.traceparent,
            draft.approved_by,
            draft.commit_receipt_sha256,
            draft.commit_signature_hex,
            draft.created_at,
            draft.committed_at,
        ],
    )?;

    let evt = build_and_insert_obs_row(&tx, obs_draft, signer)?;
    insert_invocation_row(&tx, inv_template, &evt.receipt_sha256)?;
    tx.commit()?;
    Ok(evt)
}

fn write_event_and_invocation_tx(
    conn: &mut Connection,
    obs_draft: &ObsEventDraft,
    inv_template: &InvocationRecord,
    signer: &ReceiptSigner,
) -> Result<ObservabilityEvent, rusqlite::Error> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let evt = build_and_insert_obs_row(&tx, obs_draft, signer)?;
    insert_invocation_row(&tx, inv_template, &evt.receipt_sha256)?;
    tx.commit()?;
    Ok(evt)
}

enum ApproveTxErr {
    Http(u16, String),
    Sqlite(rusqlite::Error),
}

#[allow(clippy::too_many_arguments)]
fn approve_draft_tx(
    conn: &mut Connection,
    tenant: &str,
    did: &str,
    approver: &str,
    eid: &str,
    pol_sha: &str,
    wasm_sha: &str,
    ts: &str,
    signer: &ReceiptSigner,
) -> Result<(HitlDraftRecord, ObservabilityEvent), ApproveTxErr> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(ApproveTxErr::Sqlite)?;

    let existing: Option<HitlDraftRecord> = tx
        .query_row(
            "SELECT draft_id, invocation_id, tenant_id, scope, effect_tier, status,
                    classification, severity, draft_summary, draft_artifact_sha256,
                    redacted_fields_count, traceparent, approved_by, commit_receipt_sha256,
                    commit_signature_hex, created_at, committed_at
             FROM holon_hitl_drafts
             WHERE tenant_id = ?1 AND draft_id = ?2",
            params![tenant, did],
            row_to_draft,
        )
        .optional()
        .map_err(ApproveTxErr::Sqlite)?;

    let Some(existing) = existing else {
        return Err(ApproveTxErr::Http(404, "draft not found".to_string()));
    };
    if existing.status != "draft_pending_human" {
        return Err(ApproveTxErr::Http(409, "draft already committed".to_string()));
    }

    let changed = tx
        .execute(
            "UPDATE holon_hitl_drafts
             SET status = 'committed',
                 approved_by = ?3,
                 committed_at = ?4
             WHERE tenant_id = ?1 AND draft_id = ?2 AND status = 'draft_pending_human'",
            params![tenant, did, approver, ts],
        )
        .map_err(ApproveTxErr::Sqlite)?;

    if changed != 1 {
        return Err(ApproveTxErr::Http(409, "draft already committed".to_string()));
    }

    let obs_draft = ObsEventDraft {
        event_id: eid.to_string(),
        invocation_id: existing.invocation_id.clone(),
        tenant_id: tenant.to_string(),
        traceparent: existing.traceparent.clone(),
        stage: "hitl_commit".to_string(),
        outcome: "committed".to_string(),
        policy_decision: "ALLOW".to_string(),
        policy_reason: "HUMAN_CONFIRMED_T3_COMMIT".to_string(),
        policy_sha256: pol_sha.to_string(),
        worker_wasm_sha256: wasm_sha.to_string(),
        fuel_budget: 0,
        fuel_consumed: 0,
        artifact_sha256: Some(existing.draft_artifact_sha256.clone()),
        draft_id: Some(did.to_string()),
        approved_by: Some(approver.to_string()),
        created_at: ts.to_string(),
    };
    let evt = build_and_insert_obs_row(&tx, &obs_draft, signer).map_err(ApproveTxErr::Sqlite)?;

    tx.execute(
        "UPDATE holon_hitl_drafts
         SET commit_receipt_sha256 = ?3,
             commit_signature_hex = ?4
         WHERE tenant_id = ?1 AND draft_id = ?2",
        params![tenant, did, evt.receipt_sha256, evt.signature_ed25519],
    )
    .map_err(ApproveTxErr::Sqlite)?;

    let updated = tx
        .query_row(
            "SELECT draft_id, invocation_id, tenant_id, scope, effect_tier, status,
                    classification, severity, draft_summary, draft_artifact_sha256,
                    redacted_fields_count, traceparent, approved_by, commit_receipt_sha256,
                    commit_signature_hex, created_at, committed_at
             FROM holon_hitl_drafts
             WHERE tenant_id = ?1 AND draft_id = ?2",
            params![tenant, did],
            row_to_draft,
        )
        .map_err(ApproveTxErr::Sqlite)?;

    tx.commit().map_err(ApproveTxErr::Sqlite)?;
    Ok((updated, evt))
}

fn select_latest_receipt(conn: &Connection, tenant_id: &str) -> Result<String, rusqlite::Error> {
    let latest: Option<String> = conn
        .query_row(
            "SELECT receipt_sha256 FROM holon_observability_events
             WHERE tenant_id = ?1
             ORDER BY seq DESC
             LIMIT 1",
            params![tenant_id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(latest.unwrap_or_else(|| GENESIS_RECEIPT_HASH.to_string()))
}

fn build_and_insert_obs_row(
    conn: &Connection,
    draft: &ObsEventDraft,
    signer: &ReceiptSigner,
) -> Result<ObservabilityEvent, rusqlite::Error> {
    let prev_receipt = select_latest_receipt(conn, &draft.tenant_id)?;
    let pubkey = signer.public_key_hex();
    let receipt_sha256 = compute_receipt_sha256(
        &draft.event_id,
        &draft.invocation_id,
        &draft.tenant_id,
        &draft.traceparent,
        &draft.stage,
        &draft.outcome,
        &draft.policy_decision,
        &draft.policy_reason,
        &draft.policy_sha256,
        &draft.worker_wasm_sha256,
        draft.fuel_budget,
        draft.fuel_consumed,
        draft.artifact_sha256.as_deref(),
        draft.draft_id.as_deref(),
        draft.approved_by.as_deref(),
        &pubkey,
        &prev_receipt,
        &draft.created_at,
    );
    let signature_ed25519 = signer.sign_receipt_hex(&receipt_sha256);
    let evt = ObservabilityEvent {
        event_id: draft.event_id.clone(),
        invocation_id: draft.invocation_id.clone(),
        tenant_id: draft.tenant_id.clone(),
        traceparent: draft.traceparent.clone(),
        stage: draft.stage.clone(),
        outcome: draft.outcome.clone(),
        policy_decision: draft.policy_decision.clone(),
        policy_reason: draft.policy_reason.clone(),
        policy_sha256: draft.policy_sha256.clone(),
        worker_wasm_sha256: draft.worker_wasm_sha256.clone(),
        fuel_budget: draft.fuel_budget,
        fuel_consumed: draft.fuel_consumed,
        artifact_sha256: draft.artifact_sha256.clone(),
        draft_id: draft.draft_id.clone(),
        approved_by: draft.approved_by.clone(),
        signer_pubkey_ed25519: pubkey,
        prev_receipt_sha256: prev_receipt,
        receipt_sha256,
        signature_ed25519,
        zero_pii_echo: true,
        created_at: draft.created_at.clone(),
    };
    insert_obs_row(conn, &evt)?;
    Ok(evt)
}

fn insert_invocation_row(
    conn: &Connection,
    rec: &InvocationRecord,
    receipt_sha256: &str,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO holon_invocations (
            invocation_id, tenant_id, actor_tenant_id, scope, action, traceparent,
            policy_decision, policy_reason, status, fuel_budget, fuel_consumed,
            draft_id, receipt_sha256, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            rec.invocation_id,
            rec.tenant_id,
            rec.actor_tenant_id,
            rec.scope,
            rec.action,
            rec.traceparent,
            rec.policy_decision,
            rec.policy_reason,
            rec.status,
            rec.fuel_budget as i64,
            rec.fuel_consumed as i64,
            rec.draft_id,
            receipt_sha256,
            rec.created_at
        ],
    )?;
    Ok(())
}

fn insert_obs_row(conn: &Connection, evt: &ObservabilityEvent) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO holon_observability_events (
            event_id, invocation_id, tenant_id, traceparent, stage, outcome,
            policy_decision, policy_reason, policy_sha256, worker_wasm_sha256,
            fuel_budget, fuel_consumed, artifact_sha256, draft_id, approved_by,
            signer_pubkey_ed25519, prev_receipt_sha256, receipt_sha256,
            signature_ed25519, zero_pii_echo, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
        params![
            evt.event_id,
            evt.invocation_id,
            evt.tenant_id,
            evt.traceparent,
            evt.stage,
            evt.outcome,
            evt.policy_decision,
            evt.policy_reason,
            evt.policy_sha256,
            evt.worker_wasm_sha256,
            evt.fuel_budget as i64,
            evt.fuel_consumed as i64,
            evt.artifact_sha256,
            evt.draft_id,
            evt.approved_by,
            evt.signer_pubkey_ed25519,
            evt.prev_receipt_sha256,
            evt.receipt_sha256,
            evt.signature_ed25519,
            if evt.zero_pii_echo { 1i64 } else { 0i64 },
            evt.created_at
        ],
    )?;
    Ok(())
}

fn row_to_draft(row: &rusqlite::Row<'_>) -> rusqlite::Result<HitlDraftRecord> {
    Ok(HitlDraftRecord {
        draft_id: row.get(0)?,
        invocation_id: row.get(1)?,
        tenant_id: row.get(2)?,
        scope: row.get(3)?,
        effect_tier: row.get(4)?,
        status: row.get(5)?,
        classification: row.get(6)?,
        severity: row.get(7)?,
        draft_summary: row.get(8)?,
        draft_artifact_sha256: row.get(9)?,
        redacted_fields_count: row.get::<_, i64>(10)? as u32,
        traceparent: row.get(11)?,
        approved_by: row.get(12)?,
        commit_receipt_sha256: row.get(13)?,
        commit_signature_hex: row.get(14)?,
        created_at: row.get(15)?,
        committed_at: row.get(16)?,
    })
}
