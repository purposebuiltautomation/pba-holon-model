// SPDX-License-Identifier: Apache-2.0
//! In-Process OPA Rego Policy Gate (Exact 1:1 Parity with `policy/core.rego`)
//!
//! Pins the canonical `policy/core.rego` source digest at compile time and
//! proves 100% mechanical parity against `policy/parity_vectors.json` (shared with `opa eval`).

use crate::crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

pub const CORE_REGO_SOURCE: &str = include_str!("../../../policy/core.rego");
static POLICY_SHA256_CACHE: OnceLock<String> = OnceLock::new();

const ALLOWED_SCOPES: &[&str] = &["triage.draft", "triage.classify"];
const ALLOWED_ACTIONS: &[&str] = &["triage.classify_and_draft", "attempt_runaway_loop"];
const FORBIDDEN_SCOPE_PREFIXES: &[&str] = &["egress.", "net.", "admin.", "secret."];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyInput {
    pub tenant_id: String,
    pub actor_tenant_id: String,
    pub scope: String,
    pub action: String,
    pub requested_commit_mode: String,
    pub bypass_hitl: bool,
    pub allow_fuel_probe: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyDecision {
    pub allow: bool,
    pub effect_tier: String,
    pub requires_human_approval: bool,
    pub reason: String,
    pub deny_reasons: Vec<String>,
    pub policy_sha256: String,
}

pub fn policy_sha256() -> String {
    POLICY_SHA256_CACHE
        .get_or_init(|| sha256_hex(CORE_REGO_SOURCE.as_bytes()))
        .clone()
}

fn is_forbidden_scope(scope: &str) -> bool {
    FORBIDDEN_SCOPE_PREFIXES
        .iter()
        .any(|prefix| scope.starts_with(prefix))
}

pub fn evaluate_policy(input: &PolicyInput) -> PolicyDecision {
    let mut deny_reasons: Vec<String> = Vec::new();
    let tenant = input.tenant_id.trim();
    let actor_tenant = input.actor_tenant_id.trim();

    if tenant.is_empty() || actor_tenant.is_empty() {
        deny_reasons.push("DENY_EMPTY_TENANT".to_string());
    } else if tenant != actor_tenant {
        deny_reasons.push("DENY_TENANT_MISMATCH".to_string());
    }

    if is_forbidden_scope(&input.scope) {
        deny_reasons.push("DENY_FORBIDDEN_EGRESS".to_string());
    } else if !ALLOWED_SCOPES.contains(&input.scope.as_str()) {
        deny_reasons.push("DENY_SCOPE_NOT_GRANTED".to_string());
    }

    if input.requested_commit_mode != "draft_only" || input.bypass_hitl {
        deny_reasons.push("DENY_T3_DIRECT_COMMIT_FORBIDDEN".to_string());
    }

    if !ALLOWED_ACTIONS.contains(&input.action.as_str()) {
        deny_reasons.push("DENY_ACTION_NOT_PERMITTED".to_string());
    }

    if input.action == "attempt_runaway_loop" && !input.allow_fuel_probe {
        deny_reasons.push("DENY_FUEL_PROBE_DISABLED".to_string());
    }

    deny_reasons.sort();
    deny_reasons.dedup();

    let allow = deny_reasons.is_empty();
    let reason = if allow {
        match input.scope.as_str() {
            "triage.draft" => "ALLOW_TRIAGE_DRAFT".to_string(),
            "triage.classify" => "ALLOW_TRIAGE_CLASSIFY".to_string(),
            _ => "DENY_DEFAULT".to_string(),
        }
    } else {
        deny_reasons
            .first()
            .cloned()
            .unwrap_or_else(|| "DENY_DEFAULT".to_string())
    };

    PolicyDecision {
        allow,
        effect_tier: "T3".to_string(),
        requires_human_approval: true,
        reason,
        deny_reasons,
        policy_sha256: policy_sha256(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARITY_VECTORS_JSON: &str = include_str!("../../../policy/parity_vectors.json");

    #[derive(Debug, Deserialize)]
    struct ParityFile {
        vectors: Vec<ParityVector>,
    }

    #[derive(Debug, Deserialize)]
    struct ParityVector {
        name: String,
        input: PolicyInput,
        expected: ExpectedDecision,
    }

    #[derive(Debug, Deserialize)]
    struct ExpectedDecision {
        allow: bool,
        effect_tier: String,
        requires_human_approval: bool,
        reason: String,
        deny_reasons: Vec<String>,
    }

    #[test]
    fn rust_policy_matches_shared_opa_parity_vectors_100_percent() {
        let parsed: ParityFile =
            serde_json::from_str(PARITY_VECTORS_JSON).expect("valid parity_vectors.json");
        assert!(parsed.vectors.len() >= 10);
        for vec in parsed.vectors {
            let actual = evaluate_policy(&vec.input);
            assert_eq!(actual.allow, vec.expected.allow, "vector {}", vec.name);
            assert_eq!(
                actual.effect_tier, vec.expected.effect_tier,
                "vector {}",
                vec.name
            );
            assert_eq!(
                actual.requires_human_approval, vec.expected.requires_human_approval,
                "vector {}",
                vec.name
            );
            assert_eq!(actual.reason, vec.expected.reason, "vector {}", vec.name);
            assert_eq!(
                actual.deny_reasons, vec.expected.deny_reasons,
                "vector {}",
                vec.name
            );
            assert_eq!(actual.policy_sha256.len(), 64, "vector {}", vec.name);
        }
    }
}
