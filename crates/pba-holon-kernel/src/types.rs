// SPDX-License-Identifier: Apache-2.0
//! Canonical UPM / Molecular Worker types for the PBA Holon Kernel.

use rand::RngCore;
use serde::{Deserialize, Serialize};

pub const DEFAULT_FUEL_BUDGET: u64 = 5_000_000;
pub const MAX_SANDBOX_FUEL_PROBE_BUDGET: u64 = 100_000;
pub const DEFAULT_MAX_DEMO_RECEIPTS: usize = 500;
pub const DEFAULT_RATE_LIMIT_PER_MIN: u32 = 20;
pub const DEFAULT_SANDBOX_GLOBAL_RATE_LIMIT_PER_MIN: u32 = 120;
pub const DEFAULT_GLOBAL_RATE_LIMIT_PER_MIN: u32 = 600;
pub const MAX_SUBJECT_BYTES: usize = 512;
pub const MAX_BODY_BYTES: usize = 65_536;
pub const MAX_SANDBOX_BODY_BYTES: usize = 4_096;
pub const MAX_SANDBOX_ARTIFACT_BYTES: usize = 16 * 1024;
pub const GENESIS_RECEIPT_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityGrant {
    pub grant_id: String,
    pub tenant_id: String,
    pub scope: String,
    pub effect_tier: String,
    pub fuel_budget: u64,
    pub policy_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestWorkerInvocation {
    pub invocation_id: String,
    pub tenant_id: String,
    pub actor_tenant_id: String,
    pub scope: String,
    pub action: String,
    pub subject: String,
    pub body: String,
    pub traceparent: String,
    pub grant: CapabilityGrant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRef {
    pub sha256: String,
    pub media_type: String,
    pub byte_len: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestObsEvent {
    pub event_kind: String,
    pub outcome: String,
    pub traceparent: String,
    pub classification: String,
    pub redacted_fields_count: u32,
    pub zero_pii_echo: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestWorkerResult {
    pub invocation_id: String,
    pub status: String,
    pub effect_tier: String,
    pub classification: String,
    pub severity: String,
    pub draft_summary: String,
    pub draft_artifact: Option<ArtifactRef>,
    pub redacted_fields_count: u32,
    pub requires_human_approval: bool,
    pub zero_pii_echo: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InvokeRequest {
    /// Fail-closed: no default tenant_id; empty/omitted triggers DENY_EMPTY_TENANT.
    #[serde(default)]
    pub tenant_id: String,
    /// Fail-closed: no default actor_tenant_id; empty/omitted triggers DENY_EMPTY_TENANT.
    #[serde(default)]
    pub actor_tenant_id: String,
    #[serde(default = "default_scope")]
    pub scope: String,
    #[serde(default = "default_action")]
    pub action: String,
    #[serde(default = "default_commit_mode")]
    pub requested_commit_mode: String,
    #[serde(default)]
    pub bypass_hitl: bool,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub traceparent: Option<String>,
    #[serde(default)]
    pub fuel_budget: Option<u64>,
}

fn default_scope() -> String {
    "triage.draft".to_string()
}

fn default_action() -> String {
    "triage.classify_and_draft".to_string()
}

fn default_commit_mode() -> String {
    "draft_only".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApproveDraftRequest {
    /// Fail-closed: must explicitly provide valid tenant_id.
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub approver: String,
    #[serde(default)]
    pub human_confirmed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvocationRecord {
    pub invocation_id: String,
    pub tenant_id: String,
    pub actor_tenant_id: String,
    pub scope: String,
    pub action: String,
    pub traceparent: String,
    pub policy_decision: String,
    pub policy_reason: String,
    pub status: String,
    pub fuel_budget: u64,
    pub fuel_consumed: u64,
    pub draft_id: Option<String>,
    pub receipt_sha256: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlDraftRecord {
    pub draft_id: String,
    pub invocation_id: String,
    pub tenant_id: String,
    pub scope: String,
    pub effect_tier: String,
    pub status: String,
    pub classification: String,
    pub severity: String,
    pub draft_summary: String,
    pub draft_artifact_sha256: String,
    pub redacted_fields_count: u32,
    pub traceparent: String,
    pub approved_by: Option<String>,
    pub commit_receipt_sha256: Option<String>,
    pub commit_signature_hex: Option<String>,
    pub created_at: String,
    pub committed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservabilityEvent {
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
    pub signer_pubkey_ed25519: String,
    pub prev_receipt_sha256: String,
    pub receipt_sha256: String,
    pub signature_ed25519: String,
    pub zero_pii_echo: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvokeResponse {
    pub invocation_id: String,
    pub tenant_id: String,
    pub traceparent: String,
    pub step_outcome: String,
    pub policy_decision: String,
    pub policy_reason: String,
    pub deny_reasons: Vec<String>,
    pub fuel_budget: u64,
    pub fuel_consumed: u64,
    pub zero_pii_echo: bool,
    pub draft: Option<HitlDraftRecord>,
    pub receipt: ObservabilityEvent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub service: String,
    pub version: String,
    pub store_backend: String,
    pub rls_enforced: bool,
    pub fuel_probe_enabled: bool,
    pub require_tenant_header: bool,
    pub public_sandbox: bool,
    pub max_demo_receipts: Option<usize>,
    pub base_path: String,
    pub worker_wasm_sha256: String,
    pub worker_imports: Vec<String>,
    pub ambient_capabilities: AmbientCapabilities,
    pub policy_sha256: String,
    pub kernel_pubkey_ed25519: String,
    pub default_fuel_budget: u64,
    pub uptime_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AmbientCapabilities {
    pub filesystem: bool,
    pub network: bool,
    pub env_vars: bool,
    pub clock: bool,
}

pub fn generate_traceparent() -> String {
    let mut trace_id = [0u8; 16];
    let mut span_id = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut trace_id);
    rand::thread_rng().fill_bytes(&mut span_id);
    if trace_id.iter().all(|&b| b == 0) {
        trace_id[15] = 1;
    }
    if span_id.iter().all(|&b| b == 0) {
        span_id[7] = 1;
    }
    format!("00-{}-{}-01", hex::encode(trace_id), hex::encode(span_id))
}

pub fn normalize_traceparent(input: Option<&str>) -> String {
    if let Some(raw) = input {
        let trimmed = raw.trim();
        let parts: Vec<&str> = trimmed.split('-').collect();
        if parts.len() == 4
            && parts[0] == "00"
            && parts[1].len() == 32
            && parts[2].len() == 16
            && parts[3].len() == 2
            && parts[1].bytes().all(|b| b.is_ascii_hexdigit())
            && parts[2].bytes().all(|b| b.is_ascii_hexdigit())
            && parts[3].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return trimmed.to_ascii_lowercase();
        }
    }
    generate_traceparent()
}

/// Strictly canonical lowercase tenant identifier (no leading/trailing whitespace, 2..=64 chars).
pub fn is_valid_tenant_id(tenant_id: &str) -> bool {
    if tenant_id.len() < 2 || tenant_id.len() > 64 {
        return false;
    }
    if tenant_id.trim() != tenant_id {
        return false;
    }
    tenant_id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_'))
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
