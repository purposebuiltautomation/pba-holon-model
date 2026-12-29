// SPDX-License-Identifier: Apache-2.0
//! Holon Kernel Controller: Orchestrates the 5-step Diagram 02 Execution Path
//! (Invocation -> OPA Policy Gate -> Wasmtime Sandbox -> HITL Draft->Confirm -> System 3* Receipt)
//! with B1 concurrency bounds, B2 fail-closed tenant checks, B3 host zero-PII enforcement,
//! and B4 atomic ledger chaining & approval commits.

use crate::crypto::{
    compute_receipt_sha256, sha256_hex, CsrfTokenIssuer, ReceiptSigner, DEFAULT_CSRF_TTL_SECS,
};
use crate::policy::{evaluate_policy, policy_sha256, PolicyInput};
use crate::redact::{contains_sensitive_material, redact_sensitive_text};
use crate::sandbox::{SandboxOutcome, WasmSandbox};
use crate::store::{ObsEventDraft, PersistedArtifact, StateStore};
use crate::types::{
    is_valid_sha256_hex, is_valid_tenant_id, normalize_traceparent, AmbientCapabilities,
    CapabilityGrant, GuestWorkerInvocation, HealthResponse, HitlDraftRecord, InvocationRecord,
    InvokeRequest, InvokeResponse, ObservabilityEvent, DEFAULT_FUEL_BUDGET, GENESIS_RECEIPT_HASH,
    MAX_BODY_BYTES, MAX_SANDBOX_ARTIFACT_BYTES, MAX_SANDBOX_BODY_BYTES,
    MAX_SANDBOX_FUEL_PROBE_BUDGET, MAX_SUBJECT_BYTES,
};
use chrono::Utc;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use uuid::Uuid;

const MAX_CONCURRENT_WASM_EXECS: usize = 4;
const SANDBOX_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);

pub struct HolonKernel {
    pub store: StateStore,
    pub sandbox: Arc<WasmSandbox>,
    pub signer: Arc<ReceiptSigner>,
    pub started_at: Instant,
    pub default_fuel_budget: u64,
    pub allow_fuel_probe: bool,
    pub require_tenant_header: bool,
    pub require_csrf_token: bool,
    pub public_sandbox: bool,
    pub max_demo_receipts: Option<usize>,
    pub base_path: String,
    csrf_issuer: CsrfTokenIssuer,
    exec_semaphore: Arc<Semaphore>,
}

#[derive(Debug)]
pub enum InvokeOutcome {
    AllowedDraft(InvokeResponse),
    PolicyDenied(InvokeResponse),
    FuelExhausted(InvokeResponse),
    BadRequest(String),
    Saturated,
    InternalError(String),
}

impl HolonKernel {
    pub fn new(
        store: StateStore,
        sandbox: WasmSandbox,
        signer: ReceiptSigner,
        default_fuel_budget: u64,
        allow_fuel_probe: bool,
        require_tenant_header: bool,
        require_csrf_token: bool,
    ) -> Self {
        Self {
            store,
            sandbox: Arc::new(sandbox),
            signer: Arc::new(signer),
            started_at: Instant::now(),
            default_fuel_budget,
            allow_fuel_probe,
            require_tenant_header,
            require_csrf_token,
            public_sandbox: false,
            max_demo_receipts: None,
            base_path: String::new(),
            csrf_issuer: CsrfTokenIssuer::generate_ephemeral(DEFAULT_CSRF_TTL_SECS),
            exec_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_WASM_EXECS)),
        }
    }

    pub fn with_public_sandbox(
        mut self,
        public_sandbox: bool,
        max_demo_receipts: Option<usize>,
        base_path: String,
    ) -> Self {
        self.public_sandbox = public_sandbox;
        self.max_demo_receipts = if public_sandbox {
            max_demo_receipts
        } else {
            None
        };
        if public_sandbox {
            // Public internet sandbox always enforces CSRF token validation on approvals
            self.require_csrf_token = true;
        }
        self.base_path = base_path;
        self
    }

    pub fn issue_csrf_token(&self) -> String {
        self.csrf_issuer.issue()
    }

    pub fn verify_csrf_token(&self, token: &str) -> bool {
        self.csrf_issuer.verify(token)
    }

    #[cfg(test)]
    pub fn exec_semaphore_for_test(&self) -> Arc<Semaphore> {
        Arc::clone(&self.exec_semaphore)
    }

    pub fn health(&self) -> HealthResponse {
        HealthResponse {
            status: "ok".to_string(),
            service: "pba-holon-kernel".to_string(),
            version: "0.1.0-alpha".to_string(),
            store_backend: self.store.backend_name().to_string(),
            rls_enforced: self.store.rls_enforced(),
            fuel_probe_enabled: self.allow_fuel_probe,
            require_tenant_header: self.require_tenant_header,
            public_sandbox: self.public_sandbox,
            max_demo_receipts: self.max_demo_receipts,
            base_path: self.base_path.clone(),
            worker_wasm_sha256: self.sandbox.wasm_sha256().to_string(),
            worker_imports: self.sandbox.declared_imports().to_vec(),
            ambient_capabilities: AmbientCapabilities {
                filesystem: false,
                network: false,
                env_vars: false,
                clock: false,
            },
            policy_sha256: policy_sha256(),
            kernel_pubkey_ed25519: self.signer.public_key_hex(),
            default_fuel_budget: self.default_fuel_budget,
            uptime_ms: self.started_at.elapsed().as_millis() as u64,
        }
    }

    pub async fn invoke(&self, req: InvokeRequest) -> InvokeOutcome {
        // B1: Explicit input size bounds before policy/sandbox processing
        if req.subject.len() > MAX_SUBJECT_BYTES {
            return InvokeOutcome::BadRequest("subject exceeds 512 bytes".to_string());
        }
        let max_body = if self.public_sandbox {
            MAX_SANDBOX_BODY_BYTES
        } else {
            MAX_BODY_BYTES
        };
        if req.body.len() > max_body {
            return InvokeOutcome::BadRequest(format!("body exceeds {max_body} bytes"));
        }

        let invocation_id = format!("inv-{}", Uuid::new_v4());
        let traceparent = normalize_traceparent(req.traceparent.as_deref());

        // B1 + W6: Callers may only lower fuel below effective_max_fuel, never raise it;
        // floor clamp respects effective_max_fuel when default_fuel_budget < 50_000.
        let effective_max_fuel = if self.public_sandbox && req.action == "attempt_runaway_loop" {
            self.default_fuel_budget.min(MAX_SANDBOX_FUEL_PROBE_BUDGET)
        } else {
            self.default_fuel_budget
        };
        let min_fuel_floor = effective_max_fuel.min(50_000);
        let fuel_budget = req
            .fuel_budget
            .map(|f| f.min(effective_max_fuel))
            .unwrap_or(effective_max_fuel)
            .max(min_fuel_floor);
        let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();

        // B2: Pass raw tenant_id and actor_tenant_id WITHOUT lowercasing or copying
        // so Rust evaluation preserves 100% exact-case parity with policy/core.rego.
        let pol_input = PolicyInput {
            tenant_id: req.tenant_id.clone(),
            actor_tenant_id: req.actor_tenant_id.clone(),
            scope: req.scope.clone(),
            action: req.action.clone(),
            requested_commit_mode: req.requested_commit_mode.clone(),
            bypass_hitl: req.bypass_hitl,
            allow_fuel_probe: self.allow_fuel_probe,
        };
        let decision = evaluate_policy(&pol_input);

        if !decision.allow {
            let receipt = if is_valid_tenant_id(&req.tenant_id) {
                let obs_draft = ObsEventDraft {
                    event_id: format!("obs-{}", Uuid::new_v4()),
                    invocation_id: invocation_id.clone(),
                    tenant_id: req.tenant_id.clone(),
                    traceparent: traceparent.clone(),
                    stage: "policy_gate".to_string(),
                    outcome: "deny".to_string(),
                    policy_decision: "DENY".to_string(),
                    policy_reason: decision.reason.clone(),
                    policy_sha256: policy_sha256(),
                    worker_wasm_sha256: self.sandbox.wasm_sha256().to_string(),
                    fuel_budget,
                    fuel_consumed: 0,
                    artifact_sha256: None,
                    draft_id: None,
                    approved_by: None,
                    created_at: now.clone(),
                };
                let inv_rec = InvocationRecord {
                    invocation_id: invocation_id.clone(),
                    tenant_id: req.tenant_id.clone(),
                    actor_tenant_id: req.actor_tenant_id.clone(),
                    scope: req.scope,
                    action: req.action,
                    traceparent: traceparent.clone(),
                    policy_decision: "DENY".to_string(),
                    policy_reason: decision.reason.clone(),
                    status: "policy_denied".to_string(),
                    fuel_budget,
                    fuel_consumed: 0,
                    draft_id: None,
                    receipt_sha256: String::new(),
                    created_at: now,
                };
                match self
                    .store
                    .record_event_and_invocation_atomic(obs_draft, inv_rec, Arc::clone(&self.signer))
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("record_event_and_invocation (deny) error: {e}");
                        return InvokeOutcome::InternalError(
                            "LEDGER_PERSISTENCE_ERROR".to_string(),
                        );
                    }
                }
            } else {
                // Invalid/empty tenant_id cannot enter tenant-scoped RLS storage;
                // emit signed ephemeral denial receipt with zero DB side effects.
                self.build_ephemeral_deny_receipt(
                    &invocation_id,
                    &req.tenant_id,
                    &traceparent,
                    &decision.reason,
                    fuel_budget,
                    &now,
                )
            };

            return InvokeOutcome::PolicyDenied(InvokeResponse {
                invocation_id,
                tenant_id: req.tenant_id,
                traceparent,
                step_outcome: "policy_denied".to_string(),
                policy_decision: "DENY".to_string(),
                policy_reason: decision.reason,
                deny_reasons: decision.deny_reasons,
                fuel_budget,
                fuel_consumed: 0,
                zero_pii_echo: true,
                draft: None,
                receipt,
            });
        }

        // B2: Enforce canonical lowercase valid tenant_id before touching sandbox or storage
        let tenant_id = req.tenant_id.clone();
        let actor_tenant_id = req.actor_tenant_id.clone();
        if !is_valid_tenant_id(&tenant_id) || !is_valid_tenant_id(&actor_tenant_id) {
            return InvokeOutcome::BadRequest(
                "invalid tenant_id (expected canonical lowercase 2-64 chars [a-z0-9._-])"
                    .to_string(),
            );
        }

        // Step 3: Bounded Wasmtime Sandbox Execution on spawn_blocking + timed Semaphore (B1/B2)
        let guest_inv = GuestWorkerInvocation {
            invocation_id: invocation_id.clone(),
            tenant_id: tenant_id.clone(),
            actor_tenant_id: actor_tenant_id.clone(),
            scope: req.scope.clone(),
            action: req.action.clone(),
            subject: if req.subject.is_empty() {
                "Synthetic compliance review request".to_string()
            } else {
                req.subject.clone()
            },
            body: if req.body.is_empty() {
                "Customer alice.doe@northstar.example submitted GDPR inquiry for ACCT-998877 (SSN 000-11-2222).".to_string()
            } else {
                req.body.clone()
            },
            traceparent: traceparent.clone(),
            grant: CapabilityGrant {
                grant_id: format!("grant-{}", Uuid::new_v4()),
                tenant_id: tenant_id.clone(),
                scope: req.scope.clone(),
                effect_tier: decision.effect_tier.clone(),
                fuel_budget,
                policy_sha256: decision.policy_sha256.clone(),
            },
        };

        let _permit = match tokio::time::timeout(
            SANDBOX_ACQUIRE_TIMEOUT,
            self.exec_semaphore.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(p)) => p,
            Ok(Err(_)) => return InvokeOutcome::InternalError("SANDBOX_CONCURRENCY_CLOSED".to_string()),
            Err(_) => return InvokeOutcome::Saturated,
        };

        let sandbox_ref = Arc::clone(&self.sandbox);
        let sandbox_res = match tokio::task::spawn_blocking(move || {
            sandbox_ref.execute(&guest_inv, fuel_budget)
        })
        .await
        {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(e)) => {
                eprintln!("sandbox execute error: {e}");
                return InvokeOutcome::InternalError("SANDBOX_EXECUTION_ERROR".to_string());
            }
            Err(e) => {
                eprintln!("sandbox join error: {e}");
                return InvokeOutcome::InternalError("SANDBOX_EXECUTION_ERROR".to_string());
            }
        };
        drop(_permit);

        match sandbox_res {
            SandboxOutcome::FuelExhausted {
                fuel_budget,
                fuel_consumed,
            } => {
                let obs_draft = ObsEventDraft {
                    event_id: format!("obs-{}", Uuid::new_v4()),
                    invocation_id: invocation_id.clone(),
                    tenant_id: tenant_id.clone(),
                    traceparent: traceparent.clone(),
                    stage: "wasm_sandbox".to_string(),
                    outcome: "fuel_exhausted".to_string(),
                    policy_decision: "ALLOW".to_string(),
                    policy_reason: "SANDBOX_OUT_OF_FUEL".to_string(),
                    policy_sha256: policy_sha256(),
                    worker_wasm_sha256: self.sandbox.wasm_sha256().to_string(),
                    fuel_budget,
                    fuel_consumed,
                    artifact_sha256: None,
                    draft_id: None,
                    approved_by: None,
                    created_at: now.clone(),
                };
                let inv_rec = InvocationRecord {
                    invocation_id: invocation_id.clone(),
                    tenant_id: tenant_id.clone(),
                    actor_tenant_id,
                    scope: req.scope,
                    action: req.action,
                    traceparent: traceparent.clone(),
                    policy_decision: "ALLOW".to_string(),
                    policy_reason: "SANDBOX_OUT_OF_FUEL".to_string(),
                    status: "fuel_exhausted".to_string(),
                    fuel_budget,
                    fuel_consumed,
                    draft_id: None,
                    receipt_sha256: String::new(),
                    created_at: now,
                };
                let receipt = match self
                    .store
                    .record_event_and_invocation_atomic(obs_draft, inv_rec, Arc::clone(&self.signer))
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("record_event_and_invocation (fuel) error: {e}");
                        return InvokeOutcome::InternalError(
                            "LEDGER_PERSISTENCE_ERROR".to_string(),
                        );
                    }
                };

                InvokeOutcome::FuelExhausted(InvokeResponse {
                    invocation_id,
                    tenant_id,
                    traceparent,
                    step_outcome: "fuel_exhausted".to_string(),
                    policy_decision: "ALLOW".to_string(),
                    policy_reason: "SANDBOX_OUT_OF_FUEL".to_string(),
                    deny_reasons: vec!["WASMTIME_TRAP_OUT_OF_FUEL".to_string()],
                    fuel_budget,
                    fuel_consumed,
                    zero_pii_echo: true,
                    draft: None,
                    receipt,
                })
            }
            SandboxOutcome::Completed {
                result,
                fuel_consumed,
                artifacts,
                guest_obs,
            } => {
                // B3: Enforce non-empty guest_obs AND strict zero_pii_echo flags
                if guest_obs.is_empty()
                    || !result.zero_pii_echo
                    || guest_obs.iter().any(|e| !e.zero_pii_echo)
                {
                    eprintln!("guest violated zero_pii_echo or omitted obs_emit telemetry");
                    return InvokeOutcome::InternalError(
                        "ZERO_PII_TELEMETRY_VIOLATION".to_string(),
                    );
                }

                // B3: Pin primary artifact strictly to host-computed StagedArtifact.sha256
                let Some(first_host_art) = artifacts.first() else {
                    eprintln!("guest completed without staging any host artifact");
                    return InvokeOutcome::InternalError("MISSING_STAGED_ARTIFACT".to_string());
                };
                if !is_valid_sha256_hex(&first_host_art.sha256) {
                    return InvokeOutcome::InternalError("INVALID_ARTIFACT_DIGEST".to_string());
                }
                if let Some(guest_art) = result.draft_artifact.as_ref() {
                    if guest_art.sha256 != first_host_art.sha256 {
                        eprintln!("guest reported artifact digest differing from host staged artifact");
                        return InvokeOutcome::InternalError(
                            "ARTIFACT_DIGEST_MISMATCH".to_string(),
                        );
                    }
                }

                // B3 + B1: Host-side zero-PII enforcement + public-sandbox artifact byte bound
                let mut host_redactions: u32 = 0;
                let mut primary_artifact_sha = first_host_art.sha256.clone();
                let mut persisted_artifacts = Vec::with_capacity(artifacts.len());
                for (idx, art) in artifacts.iter().enumerate() {
                    let raw_text = String::from_utf8_lossy(&art.content);
                    let (sanitized_text, n_redacted) = redact_sensitive_text(&raw_text);
                    if contains_sensitive_material(&sanitized_text) {
                        eprintln!("host zero-PII post-check failed on artifact");
                        return InvokeOutcome::InternalError("ZERO_PII_VIOLATION".to_string());
                    }
                    let final_bytes = if n_redacted > 0 {
                        host_redactions = host_redactions.saturating_add(n_redacted);
                        sanitized_text.into_bytes()
                    } else {
                        art.content.clone()
                    };
                    if self.public_sandbox && final_bytes.len() > MAX_SANDBOX_ARTIFACT_BYTES {
                        return InvokeOutcome::BadRequest(format!(
                            "artifact exceeds {MAX_SANDBOX_ARTIFACT_BYTES} bytes in public sandbox mode"
                        ));
                    }
                    let verified_sha = sha256_hex(&final_bytes);
                    if idx == 0 {
                        primary_artifact_sha = verified_sha.clone();
                    }
                    persisted_artifacts.push(PersistedArtifact {
                        sha256: verified_sha,
                        media_type: art.media_type.clone(),
                        content: final_bytes,
                    });
                }

                let (clean_summary, summary_redactions) = redact_sensitive_text(&result.draft_summary);
                if contains_sensitive_material(&clean_summary) {
                    eprintln!("host zero-PII post-check failed on draft_summary");
                    return InvokeOutcome::InternalError("ZERO_PII_VIOLATION".to_string());
                }
                let total_redacted = result
                    .redacted_fields_count
                    .saturating_add(host_redactions)
                    .saturating_add(summary_redactions);

                // Step 4 & Step 5: Atomic Controller HITL Gate + System 3* Receipt (W1)
                let draft_id = format!("draft-{}", Uuid::new_v4());
                let draft = HitlDraftRecord {
                    draft_id: draft_id.clone(),
                    invocation_id: invocation_id.clone(),
                    tenant_id: tenant_id.clone(),
                    scope: req.scope.clone(),
                    effect_tier: decision.effect_tier.clone(),
                    status: "draft_pending_human".to_string(),
                    classification: result.classification.clone(),
                    severity: result.severity.clone(),
                    draft_summary: clean_summary,
                    draft_artifact_sha256: primary_artifact_sha.clone(),
                    redacted_fields_count: total_redacted,
                    traceparent: traceparent.clone(),
                    approved_by: None,
                    commit_receipt_sha256: None,
                    commit_signature_hex: None,
                    created_at: now.clone(),
                    committed_at: None,
                };

                let obs_draft = ObsEventDraft {
                    event_id: format!("obs-{}", Uuid::new_v4()),
                    invocation_id: invocation_id.clone(),
                    tenant_id: tenant_id.clone(),
                    traceparent: traceparent.clone(),
                    stage: "hitl_draft".to_string(),
                    outcome: "draft_pending_human".to_string(),
                    policy_decision: "ALLOW".to_string(),
                    policy_reason: decision.reason.clone(),
                    policy_sha256: policy_sha256(),
                    worker_wasm_sha256: self.sandbox.wasm_sha256().to_string(),
                    fuel_budget,
                    fuel_consumed,
                    artifact_sha256: Some(primary_artifact_sha),
                    draft_id: Some(draft_id.clone()),
                    approved_by: None,
                    created_at: now.clone(),
                };

                let inv_rec = InvocationRecord {
                    invocation_id: invocation_id.clone(),
                    tenant_id: tenant_id.clone(),
                    actor_tenant_id,
                    scope: req.scope,
                    action: req.action,
                    traceparent: traceparent.clone(),
                    policy_decision: "ALLOW".to_string(),
                    policy_reason: decision.reason.clone(),
                    status: "draft_pending_human".to_string(),
                    fuel_budget,
                    fuel_consumed,
                    draft_id: Some(draft_id),
                    receipt_sha256: String::new(),
                    created_at: now,
                };

                let receipt = match self
                    .store
                    .commit_allowed_draft_atomic(
                        persisted_artifacts,
                        draft.clone(),
                        obs_draft,
                        inv_rec,
                        Arc::clone(&self.signer),
                    )
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("commit_allowed_draft_atomic error: {e}");
                        return InvokeOutcome::InternalError("DRAFT_PERSISTENCE_ERROR".to_string());
                    }
                };

                InvokeOutcome::AllowedDraft(InvokeResponse {
                    invocation_id,
                    tenant_id,
                    traceparent,
                    step_outcome: "draft_pending_human".to_string(),
                    policy_decision: "ALLOW".to_string(),
                    policy_reason: decision.reason,
                    deny_reasons: Vec::new(),
                    fuel_budget,
                    fuel_consumed,
                    zero_pii_echo: true,
                    draft: Some(draft),
                    receipt,
                })
            }
        }
    }

    pub async fn approve_draft(
        &self,
        tenant_id: &str,
        draft_id: &str,
        approver: &str,
    ) -> Result<(HitlDraftRecord, ObservabilityEvent), (u16, String)> {
        if !is_valid_tenant_id(tenant_id) {
            return Err((400, "invalid tenant_id".to_string()));
        }
        let clean_approver = approver.trim();
        if clean_approver.is_empty() || clean_approver.len() > 120 {
            return Err((400, "invalid approver identity".to_string()));
        }

        let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let event_id = format!("obs-{}", Uuid::new_v4());
        self.store
            .approve_draft_atomic(
                tenant_id,
                draft_id,
                clean_approver,
                &event_id,
                &policy_sha256(),
                self.sandbox.wasm_sha256(),
                &now,
                Arc::clone(&self.signer),
            )
            .await
            .map_err(|(code, msg)| {
                if code >= 500 {
                    eprintln!("approve_draft_atomic internal error: {msg}");
                    (500, "COMMIT_PERSISTENCE_ERROR".to_string())
                } else {
                    (code, msg)
                }
            })
    }

    fn build_ephemeral_deny_receipt(
        &self,
        invocation_id: &str,
        tenant_id: &str,
        traceparent: &str,
        policy_reason: &str,
        fuel_budget: u64,
        created_at: &str,
    ) -> ObservabilityEvent {
        let event_id = format!("obs-{}", Uuid::new_v4());
        let pol_sha = policy_sha256();
        let wasm_sha = self.sandbox.wasm_sha256().to_string();
        let pubkey = self.signer.public_key_hex();
        let receipt_sha256 = compute_receipt_sha256(
            &event_id,
            invocation_id,
            tenant_id,
            traceparent,
            "policy_gate",
            "deny",
            "DENY",
            policy_reason,
            &pol_sha,
            &wasm_sha,
            fuel_budget,
            0,
            None,
            None,
            None,
            &pubkey,
            GENESIS_RECEIPT_HASH,
            created_at,
        );
        let signature_ed25519 = self.signer.sign_receipt_hex(&receipt_sha256);
        ObservabilityEvent {
            event_id,
            invocation_id: invocation_id.to_string(),
            tenant_id: tenant_id.to_string(),
            traceparent: traceparent.to_string(),
            stage: "policy_gate".to_string(),
            outcome: "deny".to_string(),
            policy_decision: "DENY".to_string(),
            policy_reason: policy_reason.to_string(),
            policy_sha256: pol_sha,
            worker_wasm_sha256: wasm_sha,
            fuel_budget,
            fuel_consumed: 0,
            artifact_sha256: None,
            draft_id: None,
            approved_by: None,
            signer_pubkey_ed25519: pubkey,
            prev_receipt_sha256: GENESIS_RECEIPT_HASH.to_string(),
            receipt_sha256,
            signature_ed25519,
            zero_pii_echo: true,
            created_at: created_at.to_string(),
        }
    }

    pub fn default_budget() -> u64 {
        std::env::var("PBA_FUEL_BUDGET")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(DEFAULT_FUEL_BUDGET)
    }

    pub fn env_flag(name: &str) -> bool {
        std::env::var(name)
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false)
    }

    pub fn env_usize(name: &str, default: usize, min: usize, max: usize) -> usize {
        std::env::var(name)
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map(|v| v.clamp(min, max))
            .unwrap_or(default)
    }
}
