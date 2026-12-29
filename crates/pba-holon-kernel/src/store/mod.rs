// SPDX-License-Identifier: Apache-2.0
//! UPM Persistence Port (`StateStorePort`) and Tier 0 (SQLite WAL) / Tier 1 (PostgreSQL FORCE RLS) factory.

pub mod postgres;
pub mod sqlite;

use crate::crypto::ReceiptSigner;
use crate::types::{HitlDraftRecord, InvocationRecord, ObservabilityEvent};
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct PersistedArtifact {
    pub sha256: String,
    pub media_type: String,
    pub content: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ObsEventDraft {
    pub event_id: String,
    pub invocation_id: String,
    pub tenant_id: String,
    pub traceparent: String,
    pub stage: String,
    pub outcome: String,
    pub policy_decision: String,
    pub policy_reason: String,
    pub policy_sha256: String,
    pub worker_wasm_sha256: String,
    pub fuel_budget: u64,
    pub fuel_consumed: u64,
    pub artifact_sha256: Option<String>,
    pub draft_id: Option<String>,
    pub approved_by: Option<String>,
    pub created_at: String,
}

pub enum StateStore {
    Sqlite(sqlite::SqliteStore),
    Postgres(postgres::PostgresStore),
}

impl StateStore {
    pub async fn from_env_with_options(
        public_sandbox: bool,
        max_demo_receipts: Option<usize>,
    ) -> Result<Self, String> {
        let backend = std::env::var("PBA_STORE_BACKEND")
            .unwrap_or_else(|_| "sqlite".to_string())
            .to_ascii_lowercase();

        match backend.as_str() {
            "sqlite" => {
                let path = std::env::var("PBA_SQLITE_PATH")
                    .unwrap_or_else(|_| "/data/holon.db".to_string());
                let store = sqlite::SqliteStore::open_with_options(
                    Path::new(&path),
                    public_sandbox,
                    max_demo_receipts,
                )?;
                Ok(Self::Sqlite(store))
            }
            "postgres" | "postgresql" => {
                if public_sandbox {
                    return Err(
                        "PBA_PUBLIC_SANDBOX=true is only supported with PBA_STORE_BACKEND=sqlite"
                            .to_string(),
                    );
                }
                let dsn = std::env::var("PBA_DATABASE_URL").map_err(|_| {
                    "PBA_STORE_BACKEND=postgres requires PBA_DATABASE_URL".to_string()
                })?;
                let store = postgres::PostgresStore::connect(&dsn).await?;
                Ok(Self::Postgres(store))
            }
            other => Err(format!(
                "unsupported PBA_STORE_BACKEND '{other}' (expected 'sqlite' or 'postgres')"
            )),
        }
    }

    #[cfg(test)]
    pub fn in_memory_sqlite() -> Result<Self, String> {
        Ok(Self::Sqlite(sqlite::SqliteStore::open_in_memory()?))
    }

    #[cfg(test)]
    pub fn in_memory_sqlite_sandbox(max_demo_receipts: usize) -> Result<Self, String> {
        Ok(Self::Sqlite(sqlite::SqliteStore::open_in_memory_sandbox(
            max_demo_receipts,
        )?))
    }

    #[cfg(test)]
    pub async fn enforce_sandbox_cap(&self, max_rows: usize) -> Result<bool, String> {
        match self {
            Self::Sqlite(s) => s.enforce_sandbox_cap(max_rows).await,
            Self::Postgres(_) => Err("enforce_sandbox_cap unsupported on postgres".to_string()),
        }
    }

    #[cfg(test)]
    pub async fn execute_raw_sql_for_test(&self, sql: &str) -> Result<(), String> {
        match self {
            Self::Sqlite(s) => s.execute_raw_sql_for_test(sql).await,
            Self::Postgres(_) => Err("raw sql test helper only for sqlite".to_string()),
        }
    }

    pub fn backend_name(&self) -> &'static str {
        match self {
            Self::Sqlite(_) => "sqlite",
            Self::Postgres(_) => "postgres",
        }
    }

    pub fn rls_enforced(&self) -> bool {
        match self {
            Self::Sqlite(_) => false,
            Self::Postgres(_) => true,
        }
    }

    pub async fn get_artifact(
        &self,
        tenant_id: &str,
        sha256: &str,
    ) -> Result<Option<(String, Vec<u8>)>, String> {
        match self {
            Self::Sqlite(s) => s.get_artifact(tenant_id, sha256).await,
            Self::Postgres(p) => p.get_artifact(tenant_id, sha256).await,
        }
    }

    pub async fn get_draft(
        &self,
        tenant_id: &str,
        draft_id: &str,
    ) -> Result<Option<HitlDraftRecord>, String> {
        match self {
            Self::Sqlite(s) => s.get_draft(tenant_id, draft_id).await,
            Self::Postgres(p) => p.get_draft(tenant_id, draft_id).await,
        }
    }

    pub async fn list_drafts(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> Result<Vec<HitlDraftRecord>, String> {
        match self {
            Self::Sqlite(s) => s.list_drafts(tenant_id, limit).await,
            Self::Postgres(p) => p.list_drafts(tenant_id, limit).await,
        }
    }

    pub async fn commit_allowed_draft_atomic(
        &self,
        artifacts: Vec<PersistedArtifact>,
        draft: HitlDraftRecord,
        obs_draft: ObsEventDraft,
        inv_template: InvocationRecord,
        signer: Arc<ReceiptSigner>,
    ) -> Result<ObservabilityEvent, String> {
        match self {
            Self::Sqlite(s) => {
                s.commit_allowed_draft_atomic(artifacts, draft, obs_draft, inv_template, signer)
                    .await
            }
            Self::Postgres(p) => {
                p.commit_allowed_draft_atomic(artifacts, draft, obs_draft, inv_template, signer)
                    .await
            }
        }
    }

    pub async fn record_event_and_invocation_atomic(
        &self,
        obs_draft: ObsEventDraft,
        inv_template: InvocationRecord,
        signer: Arc<ReceiptSigner>,
    ) -> Result<ObservabilityEvent, String> {
        match self {
            Self::Sqlite(s) => {
                s.record_event_and_invocation_atomic(obs_draft, inv_template, signer)
                    .await
            }
            Self::Postgres(p) => {
                p.record_event_and_invocation_atomic(obs_draft, inv_template, signer)
                    .await
            }
        }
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
        match self {
            Self::Sqlite(s) => {
                s.approve_draft_atomic(
                    tenant_id,
                    draft_id,
                    approved_by,
                    event_id,
                    policy_sha256,
                    worker_wasm_sha256,
                    committed_at,
                    signer,
                )
                .await
            }
            Self::Postgres(p) => {
                p.approve_draft_atomic(
                    tenant_id,
                    draft_id,
                    approved_by,
                    event_id,
                    policy_sha256,
                    worker_wasm_sha256,
                    committed_at,
                    signer,
                )
                .await
            }
        }
    }

    pub async fn list_obs_events(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> Result<Vec<ObservabilityEvent>, String> {
        match self {
            Self::Sqlite(s) => s.list_obs_events(tenant_id, limit).await,
            Self::Postgres(p) => p.list_obs_events(tenant_id, limit).await,
        }
    }
}
