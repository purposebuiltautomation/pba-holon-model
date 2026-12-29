// SPDX-License-Identifier: Apache-2.0
//! Tier 1 PostgreSQL 16/17 FORCE ROW LEVEL SECURITY StateStore Adapter (B4, B5).
//!
//! Enforces at connect time that `current_user` has `rolsuper = false` AND `rolbypassrls = false`,
//! sets transaction-local tenant scope via `set_config('app.tenant_id', $1, true)`, acquires
//! per-tenant advisory lock `pg_advisory_xact_lock(hashtext($1))` for atomic ledger/approval chains,
//! and includes defense-in-depth `AND tenant_id = $...` predicates on every query.

use crate::crypto::{compute_receipt_sha256, ReceiptSigner};
use crate::store::{ObsEventDraft, PersistedArtifact};
use crate::types::{
    HitlDraftRecord, InvocationRecord, ObservabilityEvent, GENESIS_RECEIPT_HASH,
};
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio_postgres::{Client, NoTls, Row};

pub struct PostgresStore {
    client: Mutex<Client>,
}

impl PostgresStore {
    pub async fn connect(dsn: &str) -> Result<Self, String> {
        let (client, connection) = tokio_postgres::connect(dsn, NoTls)
            .await
            .map_err(|e| format!("postgres connect error: {e}"))?;

        tokio::spawn(async move {
            if let Err(err) = connection.await {
                eprintln!("postgres connection background error: {err}");
            }
        });

        // B5: Fail closed if connected Postgres role can bypass FORCE ROW LEVEL SECURITY
        let role_row = client
            .query_one(
                "SELECT current_user::text, r.rolsuper, r.rolbypassrls
                 FROM pg_roles r
                 WHERE r.rolname = current_user",
                &[],
            )
            .await
            .map_err(|e| format!("postgres role verification failed: {e}"))?;
        let role_name: String = role_row.get(0);
        let rolsuper: bool = role_row.get(1);
        let rolbypassrls: bool = role_row.get(2);
        if rolsuper || rolbypassrls {
            return Err(format!(
                "postgres role '{role_name}' violates least-privilege RLS requirement \
                 (rolsuper={rolsuper}, rolbypassrls={rolbypassrls}); connect as NOBYPASSRLS role"
            ));
        }

        // Verify FORCE ROW LEVEL SECURITY is active on all 4 holon tables
        let rows = client
            .query(
                "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                 FROM pg_class c
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = 'holon'
                   AND c.relname IN ('artifacts', 'invocations', 'hitl_drafts', 'observability_events')",
                &[],
            )
            .await
            .map_err(|e| format!("postgres RLS verification query failed: {e}"))?;

        if rows.len() != 4 {
            return Err(format!(
                "postgres schema incomplete: expected 4 holon tables with RLS, found {}",
                rows.len()
            ));
        }

        for row in rows {
            let name: String = row.get(0);
            let rls: bool = row.get(1);
            let force_rls: bool = row.get(2);
            if !rls || !force_rls {
                return Err(format!(
                    "postgres table holon.{name} missing FORCE ROW LEVEL SECURITY (rls={rls}, force={force_rls})"
                ));
            }
        }

        Ok(Self {
            client: Mutex::new(client),
        })
    }

    pub async fn commit_allowed_draft_atomic(
        &self,
        artifacts: Vec<PersistedArtifact>,
        draft: HitlDraftRecord,
        obs_draft: ObsEventDraft,
        inv_template: InvocationRecord,
        signer: Arc<ReceiptSigner>,
    ) -> Result<ObservabilityEvent, String> {
        let mut client = self.client.lock().await;
        let tx = client
            .transaction()
            .await
            .map_err(|e| format!("pg tx error: {e}"))?;
        tx.execute(
            "SELECT set_config('app.tenant_id', $1, true)",
            &[&draft.tenant_id],
        )
        .await
        .map_err(|e| format!("pg set_config error: {e}"))?;
        tx.execute(
            "SELECT pg_advisory_xact_lock(hashtext($1))",
            &[&draft.tenant_id],
        )
        .await
        .map_err(|e| format!("pg advisory lock error: {e}"))?;

        for art in &artifacts {
            let byte_len = art.content.len() as i64;
            let content_slice = art.content.as_slice();
            tx.execute(
                "INSERT INTO holon.artifacts (tenant_id, sha256, media_type, byte_len, content)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (tenant_id, sha256) DO NOTHING",
                &[
                    &draft.tenant_id,
                    &art.sha256,
                    &art.media_type,
                    &byte_len,
                    &content_slice,
                ],
            )
            .await
            .map_err(|e| format!("pg put_artifact error: {e}"))?;
        }

        let redacted = draft.redacted_fields_count as i32;
        tx.execute(
            "INSERT INTO holon.hitl_drafts (
                draft_id, invocation_id, tenant_id, scope, effect_tier, status,
                classification, severity, draft_summary, draft_artifact_sha256,
                redacted_fields_count, traceparent, approved_by, commit_receipt_sha256,
                commit_signature_hex, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16::text::timestamptz)",
            &[
                &draft.draft_id,
                &draft.invocation_id,
                &draft.tenant_id,
                &draft.scope,
                &draft.effect_tier,
                &draft.status,
                &draft.classification,
                &draft.severity,
                &draft.draft_summary,
                &draft.draft_artifact_sha256,
                &redacted,
                &draft.traceparent,
                &draft.approved_by,
                &draft.commit_receipt_sha256,
                &draft.commit_signature_hex,
                &draft.created_at,
            ],
        )
        .await
        .map_err(|e| format!("pg insert_draft error: {e}"))?;

        let evt = pg_insert_obs_in_tx(&tx, &obs_draft, &signer).await?;
        pg_insert_invocation_in_tx(&tx, &inv_template, &evt.receipt_sha256).await?;
        tx.commit().await.map_err(|e| format!("pg commit error: {e}"))?;
        Ok(evt)
    }

    pub async fn record_event_and_invocation_atomic(
        &self,
        obs_draft: ObsEventDraft,
        inv_template: InvocationRecord,
        signer: Arc<ReceiptSigner>,
    ) -> Result<ObservabilityEvent, String> {
        let mut client = self.client.lock().await;
        let tx = client
            .transaction()
            .await
            .map_err(|e| format!("pg tx error: {e}"))?;
        tx.execute(
            "SELECT set_config('app.tenant_id', $1, true)",
            &[&obs_draft.tenant_id],
        )
        .await
        .map_err(|e| format!("pg set_config error: {e}"))?;
        tx.execute(
            "SELECT pg_advisory_xact_lock(hashtext($1))",
            &[&obs_draft.tenant_id],
        )
        .await
        .map_err(|e| format!("pg advisory lock error: {e}"))?;

        let evt = pg_insert_obs_in_tx(&tx, &obs_draft, &signer).await?;
        pg_insert_invocation_in_tx(&tx, &inv_template, &evt.receipt_sha256).await?;
        tx.commit().await.map_err(|e| format!("pg commit error: {e}"))?;
        Ok(evt)
    }

    pub async fn get_artifact(
        &self,
        tenant_id: &str,
        sha256: &str,
    ) -> Result<Option<(String, Vec<u8>)>, String> {
        let mut client = self.client.lock().await;
        let tx = client
            .transaction()
            .await
            .map_err(|e| format!("pg tx error: {e}"))?;
        tx.execute("SELECT set_config('app.tenant_id', $1, true)", &[&tenant_id])
            .await
            .map_err(|e| format!("pg set_config error: {e}"))?;
        let row = tx
            .query_opt(
                "SELECT media_type, content FROM holon.artifacts
                 WHERE tenant_id = $1 AND sha256 = $2",
                &[&tenant_id, &sha256],
            )
            .await
            .map_err(|e| format!("pg get_artifact error: {e}"))?;
        tx.commit().await.map_err(|e| format!("pg commit error: {e}"))?;
        Ok(row.map(|r| (r.get::<_, String>(0), r.get::<_, Vec<u8>>(1))))
    }

    pub async fn get_draft(
        &self,
        tenant_id: &str,
        draft_id: &str,
    ) -> Result<Option<HitlDraftRecord>, String> {
        let mut client = self.client.lock().await;
        let tx = client
            .transaction()
            .await
            .map_err(|e| format!("pg tx error: {e}"))?;
        tx.execute("SELECT set_config('app.tenant_id', $1, true)", &[&tenant_id])
            .await
            .map_err(|e| format!("pg set_config error: {e}"))?;
        let row = tx
            .query_opt(
                "SELECT draft_id, invocation_id, tenant_id, scope, effect_tier, status,
                        classification, severity, draft_summary, draft_artifact_sha256,
                        redacted_fields_count, traceparent, approved_by, commit_receipt_sha256,
                        commit_signature_hex,
                        to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
                        to_char(committed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
                 FROM holon.hitl_drafts
                 WHERE tenant_id = $1 AND draft_id = $2",
                &[&tenant_id, &draft_id],
            )
            .await
            .map_err(|e| format!("pg get_draft error: {e}"))?;
        tx.commit().await.map_err(|e| format!("pg commit error: {e}"))?;
        Ok(row.map(|r| pg_row_to_draft(&r)))
    }

    pub async fn list_drafts(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> Result<Vec<HitlDraftRecord>, String> {
        let mut client = self.client.lock().await;
        let tx = client
            .transaction()
            .await
            .map_err(|e| format!("pg tx error: {e}"))?;
        tx.execute("SELECT set_config('app.tenant_id', $1, true)", &[&tenant_id])
            .await
            .map_err(|e| format!("pg set_config error: {e}"))?;
        let lim = limit as i64;
        // Defense-in-depth tenant_id predicate alongside Postgres FORCE RLS
        let rows = tx
            .query(
                "SELECT draft_id, invocation_id, tenant_id, scope, effect_tier, status,
                        classification, severity, draft_summary, draft_artifact_sha256,
                        redacted_fields_count, traceparent, approved_by, commit_receipt_sha256,
                        commit_signature_hex,
                        to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
                        to_char(committed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
                 FROM holon.hitl_drafts
                 WHERE tenant_id = $1
                 ORDER BY created_at DESC
                 LIMIT $2",
                &[&tenant_id, &lim],
            )
            .await
            .map_err(|e| format!("pg list_drafts error: {e}"))?;
        tx.commit().await.map_err(|e| format!("pg commit error: {e}"))?;
        Ok(rows.iter().map(pg_row_to_draft).collect())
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
        let mut client = self.client.lock().await;
        let tx = client
            .transaction()
            .await
            .map_err(|e| (500u16, format!("pg tx error: {e}")))?;
        tx.execute("SELECT set_config('app.tenant_id', $1, true)", &[&tenant_id])
            .await
            .map_err(|e| (500u16, format!("pg set_config error: {e}")))?;
        tx.execute("SELECT pg_advisory_xact_lock(hashtext($1))", &[&tenant_id])
            .await
            .map_err(|e| (500u16, format!("pg advisory lock error: {e}")))?;

        let existing_row = tx
            .query_opt(
                "SELECT draft_id, invocation_id, tenant_id, scope, effect_tier, status,
                        classification, severity, draft_summary, draft_artifact_sha256,
                        redacted_fields_count, traceparent, approved_by, commit_receipt_sha256,
                        commit_signature_hex,
                        to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
                        to_char(committed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
                 FROM holon.hitl_drafts
                 WHERE tenant_id = $1 AND draft_id = $2
                 FOR UPDATE",
                &[&tenant_id, &draft_id],
            )
            .await
            .map_err(|e| (500u16, format!("pg select draft error: {e}")))?;

        let Some(existing_row) = existing_row else {
            return Err((404, "draft not found".to_string()));
        };
        let existing = pg_row_to_draft(&existing_row);
        if existing.status != "draft_pending_human" {
            return Err((409, "draft already committed".to_string()));
        }

        let changed = tx
            .execute(
                "UPDATE holon.hitl_drafts
                 SET status = 'committed',
                     approved_by = $3,
                     committed_at = $4::text::timestamptz
                 WHERE tenant_id = $1 AND draft_id = $2 AND status = 'draft_pending_human'",
                &[&tenant_id, &draft_id, &approved_by, &committed_at],
            )
            .await
            .map_err(|e| (500u16, format!("pg approve update error: {e}")))?;

        if changed != 1 {
            return Err((409, "draft already committed".to_string()));
        }

        let prev_row = tx
            .query_opt(
                "SELECT receipt_sha256 FROM holon.observability_events
                 WHERE tenant_id = $1
                 ORDER BY seq DESC
                 LIMIT 1",
                &[&tenant_id],
            )
            .await
            .map_err(|e| (500u16, format!("pg latest_receipt error: {e}")))?;
        let prev_receipt = prev_row
            .map(|r| r.get::<_, String>(0))
            .unwrap_or_else(|| GENESIS_RECEIPT_HASH.to_string());

        let pubkey = signer.public_key_hex();
        let receipt_sha256 = compute_receipt_sha256(
            event_id,
            &existing.invocation_id,
            tenant_id,
            &existing.traceparent,
            "hitl_commit",
            "committed",
            "ALLOW",
            "HUMAN_CONFIRMED_T3_COMMIT",
            policy_sha256,
            worker_wasm_sha256,
            0,
            0,
            Some(&existing.draft_artifact_sha256),
            Some(draft_id),
            Some(approved_by),
            &pubkey,
            &prev_receipt,
            committed_at,
        );
        let signature_ed25519 = signer.sign_receipt_hex(&receipt_sha256);

        let evt = ObservabilityEvent {
            event_id: event_id.to_string(),
            invocation_id: existing.invocation_id.clone(),
            tenant_id: tenant_id.to_string(),
            traceparent: existing.traceparent.clone(),
            stage: "hitl_commit".to_string(),
            outcome: "committed".to_string(),
            policy_decision: "ALLOW".to_string(),
            policy_reason: "HUMAN_CONFIRMED_T3_COMMIT".to_string(),
            policy_sha256: policy_sha256.to_string(),
            worker_wasm_sha256: worker_wasm_sha256.to_string(),
            fuel_budget: 0,
            fuel_consumed: 0,
            artifact_sha256: Some(existing.draft_artifact_sha256.clone()),
            draft_id: Some(draft_id.to_string()),
            approved_by: Some(approved_by.to_string()),
            signer_pubkey_ed25519: pubkey,
            prev_receipt_sha256: prev_receipt,
            receipt_sha256: receipt_sha256.clone(),
            signature_ed25519: signature_ed25519.clone(),
            zero_pii_echo: true,
            created_at: committed_at.to_string(),
        };

        let zero_i64: i64 = 0;
        tx.execute(
            "INSERT INTO holon.observability_events (
                event_id, invocation_id, tenant_id, traceparent, stage, outcome,
                policy_decision, policy_reason, policy_sha256, worker_wasm_sha256,
                fuel_budget, fuel_consumed, artifact_sha256, draft_id, approved_by,
                signer_pubkey_ed25519, prev_receipt_sha256, receipt_sha256,
                signature_ed25519, zero_pii_echo, created_at
             ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10,
                $11, $12, $13, $14, $15,
                $16, $17, $18,
                $19, $20, $21::text::timestamptz
             )",
            &[
                &evt.event_id,
                &evt.invocation_id,
                &evt.tenant_id,
                &evt.traceparent,
                &evt.stage,
                &evt.outcome,
                &evt.policy_decision,
                &evt.policy_reason,
                &evt.policy_sha256,
                &evt.worker_wasm_sha256,
                &zero_i64,
                &zero_i64,
                &evt.artifact_sha256,
                &evt.draft_id,
                &evt.approved_by,
                &evt.signer_pubkey_ed25519,
                &evt.prev_receipt_sha256,
                &evt.receipt_sha256,
                &evt.signature_ed25519,
                &evt.zero_pii_echo,
                &evt.created_at,
            ],
        )
        .await
        .map_err(|e| (500u16, format!("pg commit obs insert error: {e}")))?;

        let updated_row = tx
            .query_one(
                "UPDATE holon.hitl_drafts
                 SET commit_receipt_sha256 = $3,
                     commit_signature_hex = $4
                 WHERE tenant_id = $1 AND draft_id = $2
                 RETURNING draft_id, invocation_id, tenant_id, scope, effect_tier, status,
                           classification, severity, draft_summary, draft_artifact_sha256,
                           redacted_fields_count, traceparent, approved_by, commit_receipt_sha256,
                           commit_signature_hex,
                           to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
                           to_char(committed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",
                &[&tenant_id, &draft_id, &receipt_sha256, &signature_ed25519],
            )
            .await
            .map_err(|e| (500u16, format!("pg draft receipt link error: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| (500u16, format!("pg commit error: {e}")))?;

        Ok((pg_row_to_draft(&updated_row), evt))
    }

    pub async fn list_obs_events(
        &self,
        tenant_id: &str,
        limit: usize,
    ) -> Result<Vec<ObservabilityEvent>, String> {
        let mut client = self.client.lock().await;
        let tx = client
            .transaction()
            .await
            .map_err(|e| format!("pg tx error: {e}"))?;
        tx.execute("SELECT set_config('app.tenant_id', $1, true)", &[&tenant_id])
            .await
            .map_err(|e| format!("pg set_config error: {e}"))?;
        let lim = limit as i64;
        let rows = tx
            .query(
                "SELECT event_id, invocation_id, tenant_id, traceparent, stage, outcome,
                        policy_decision, policy_reason, policy_sha256, worker_wasm_sha256,
                        fuel_budget, fuel_consumed, artifact_sha256, draft_id, approved_by,
                        signer_pubkey_ed25519, prev_receipt_sha256, receipt_sha256,
                        signature_ed25519, zero_pii_echo,
                        to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
                 FROM holon.observability_events
                 WHERE tenant_id = $1
                 ORDER BY seq DESC
                 LIMIT $2",
                &[&tenant_id, &lim],
            )
            .await
            .map_err(|e| format!("pg list_obs_events error: {e}"))?;
        tx.commit().await.map_err(|e| format!("pg commit error: {e}"))?;
        Ok(rows
            .iter()
            .map(|r| ObservabilityEvent {
                event_id: r.get(0),
                invocation_id: r.get(1),
                tenant_id: r.get(2),
                traceparent: r.get(3),
                stage: r.get(4),
                outcome: r.get(5),
                policy_decision: r.get(6),
                policy_reason: r.get(7),
                policy_sha256: r.get(8),
                worker_wasm_sha256: r.get(9),
                fuel_budget: r.get::<_, i64>(10) as u64,
                fuel_consumed: r.get::<_, i64>(11) as u64,
                artifact_sha256: r.get(12),
                draft_id: r.get(13),
                approved_by: r.get(14),
                signer_pubkey_ed25519: r.get(15),
                prev_receipt_sha256: r.get(16),
                receipt_sha256: r.get(17),
                signature_ed25519: r.get(18),
                zero_pii_echo: r.get(19),
                created_at: r.get(20),
            })
            .collect())
    }
}

fn pg_row_to_draft(r: &Row) -> HitlDraftRecord {
    HitlDraftRecord {
        draft_id: r.get(0),
        invocation_id: r.get(1),
        tenant_id: r.get(2),
        scope: r.get(3),
        effect_tier: r.get(4),
        status: r.get(5),
        classification: r.get(6),
        severity: r.get(7),
        draft_summary: r.get(8),
        draft_artifact_sha256: r.get(9),
        redacted_fields_count: r.get::<_, i32>(10) as u32,
        traceparent: r.get(11),
        approved_by: r.get(12),
        commit_receipt_sha256: r.get(13),
        commit_signature_hex: r.get(14),
        created_at: r.get(15),
        committed_at: r.get(16),
    }
}

async fn pg_insert_obs_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    draft: &ObsEventDraft,
    signer: &ReceiptSigner,
) -> Result<ObservabilityEvent, String> {
    let prev_row = tx
        .query_opt(
            "SELECT receipt_sha256 FROM holon.observability_events
             WHERE tenant_id = $1
             ORDER BY seq DESC
             LIMIT 1",
            &[&draft.tenant_id],
        )
        .await
        .map_err(|e| format!("pg latest_receipt error: {e}"))?;
    let prev_receipt = prev_row
        .map(|r| r.get::<_, String>(0))
        .unwrap_or_else(|| GENESIS_RECEIPT_HASH.to_string());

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

    let fuel_budget = evt.fuel_budget as i64;
    let fuel_consumed = evt.fuel_consumed as i64;
    tx.execute(
        "INSERT INTO holon.observability_events (
            event_id, invocation_id, tenant_id, traceparent, stage, outcome,
            policy_decision, policy_reason, policy_sha256, worker_wasm_sha256,
            fuel_budget, fuel_consumed, artifact_sha256, draft_id, approved_by,
            signer_pubkey_ed25519, prev_receipt_sha256, receipt_sha256,
            signature_ed25519, zero_pii_echo, created_at
         ) VALUES (
            $1, $2, $3, $4, $5, $6,
            $7, $8, $9, $10,
            $11, $12, $13, $14, $15,
            $16, $17, $18,
            $19, $20, $21::text::timestamptz
         )",
        &[
            &evt.event_id,
            &evt.invocation_id,
            &evt.tenant_id,
            &evt.traceparent,
            &evt.stage,
            &evt.outcome,
            &evt.policy_decision,
            &evt.policy_reason,
            &evt.policy_sha256,
            &evt.worker_wasm_sha256,
            &fuel_budget,
            &fuel_consumed,
            &evt.artifact_sha256,
            &evt.draft_id,
            &evt.approved_by,
            &evt.signer_pubkey_ed25519,
            &evt.prev_receipt_sha256,
            &evt.receipt_sha256,
            &evt.signature_ed25519,
            &evt.zero_pii_echo,
            &evt.created_at,
        ],
    )
    .await
    .map_err(|e| format!("pg insert_obs_event error: {e}"))?;

    Ok(evt)
}

async fn pg_insert_invocation_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    rec: &InvocationRecord,
    receipt_sha256: &str,
) -> Result<(), String> {
    let fuel_budget = rec.fuel_budget as i64;
    let fuel_consumed = rec.fuel_consumed as i64;
    tx.execute(
        "INSERT INTO holon.invocations (
            invocation_id, tenant_id, actor_tenant_id, scope, action, traceparent,
            policy_decision, policy_reason, status, fuel_budget, fuel_consumed,
            draft_id, receipt_sha256, created_at
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::text::timestamptz)",
        &[
            &rec.invocation_id,
            &rec.tenant_id,
            &rec.actor_tenant_id,
            &rec.scope,
            &rec.action,
            &rec.traceparent,
            &rec.policy_decision,
            &rec.policy_reason,
            &rec.status,
            &fuel_budget,
            &fuel_consumed,
            &rec.draft_id,
            &receipt_sha256,
            &rec.created_at,
        ],
    )
    .await
    .map_err(|e| format!("pg insert_invocation error: {e}"))?;
    Ok(())
}
