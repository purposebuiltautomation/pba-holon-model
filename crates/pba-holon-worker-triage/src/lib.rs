// SPDX-License-Identifier: Apache-2.0
//! PBA Molecular Triage Worker (Guest .wasm Module)
//!
//! Implements `wit/pba-molecular-v1/world.wit` (`world pba-worker`) compiled to
//! `wasm32-unknown-unknown` with ZERO ambient filesystem, network, clock, or env
//! imports. Only the two declared capability ports (`pba_artifact_put` and
//! `pba_obs_emit`) are imported from module `"pba_ports"`.

use serde::{Deserialize, Serialize};
use std::alloc::{alloc, Layout};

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
pub struct WorkerInvocation {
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
pub struct WorkerResult {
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

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "pba_ports")]
extern "C" {
    fn pba_artifact_put(
        media_ptr: i32,
        media_len: i32,
        data_ptr: i32,
        data_len: i32,
        out_hash_ptr: i32,
        out_hash_cap: i32,
    ) -> i32;

    fn pba_obs_emit(json_ptr: i32, json_len: i32) -> i32;
}

#[cfg(target_arch = "wasm32")]
fn host_put_artifact(media_type: &str, payload: &[u8]) -> Result<ArtifactRef, String> {
    let mut hash_buf = [0u8; 64];
    let rc = unsafe {
        pba_artifact_put(
            media_type.as_ptr() as i32,
            media_type.len() as i32,
            payload.as_ptr() as i32,
            payload.len() as i32,
            hash_buf.as_mut_ptr() as i32,
            hash_buf.len() as i32,
        )
    };
    if rc != 64 {
        return Err(format!("artifact_store port error: rc={rc}"));
    }
    let sha256 = String::from_utf8(hash_buf.to_vec())
        .map_err(|_| "invalid utf8 digest from host".to_string())?;
    Ok(ArtifactRef {
        sha256,
        media_type: media_type.to_string(),
        byte_len: payload.len() as u64,
    })
}

#[cfg(target_arch = "wasm32")]
fn host_emit_obs(evt: &GuestObsEvent) -> Result<(), String> {
    let bytes = serde_json::to_vec(evt).map_err(|e| format!("obs encode error: {e}"))?;
    let rc = unsafe { pba_obs_emit(bytes.as_ptr() as i32, bytes.len() as i32) };
    if rc != 0 {
        return Err(format!("obs_emit port error: rc={rc}"));
    }
    Ok(())
}

/// Character-span sensitive-data redactor catching embedded PII and secrets
/// regardless of surrounding punctuation (`SSN:000-11-2222`, `000-11-2222,ACCT-998877`,
/// `#ACCT-998877`, `<alice@northstar.example>`, `Bearer ...`, JWTs, API keys, PEM blocks).
pub fn redact_sensitive_tokens(text: &str) -> (String, u32) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut count: u32 = 0;

    while i < len {
        // 1. PEM private key blocks
        if let Some(end) = match_pem_block(text, i) {
            out.push_str("[REDACTED_PEM]");
            count += 1;
            i = end;
            continue;
        }

        // 2. Bearer tokens (case-insensitive "bearer <token>")
        if let Some((prefix_end, end)) = match_bearer_token(bytes, i) {
            out.push_str(&text[i..prefix_end]);
            out.push_str("[REDACTED_TOKEN]");
            count += 1;
            i = end;
            continue;
        }

        // 3. JWT (eyJ<b64>.<b64>.<b64>)
        if let Some(end) = match_jwt(bytes, i) {
            out.push_str("[REDACTED_JWT]");
            count += 1;
            i = end;
            continue;
        }

        // 4. Secret prefixes (sk_live_, sk_test_, rk_live_, sk-ant-, sk-proj-, ghp_, github_pat_, hvs., AKIA..., xox...)
        if let Some(end) = match_secret_prefix(bytes, i) {
            out.push_str("[REDACTED_SECRET]");
            count += 1;
            i = end;
            continue;
        }

        // 5. SSN (DDD-DD-DDDD) bounded by non-digits
        if let Some(end) = match_ssn(bytes, i) {
            out.push_str("[REDACTED_SSN]");
            count += 1;
            i = end;
            continue;
        }

        // 6. Account tokens (ACCT-xxxx) bounded on left by non-alnum
        if let Some(end) = match_account(bytes, i) {
            out.push_str("[REDACTED_ACCOUNT]");
            count += 1;
            i = end;
            continue;
        }

        // 7. Email addresses embedded in punctuation or text
        if let Some(end) = match_email(bytes, i) {
            out.push_str("[REDACTED_EMAIL]");
            count += 1;
            i = end;
            continue;
        }

        // Advance one UTF-8 char
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, count)
}

fn match_pem_block(text: &str, i: usize) -> Option<usize> {
    let rest = &text[i..];
    if !rest.starts_with("-----BEGIN ") {
        return None;
    }
    let header_end = rest.find("-----")? + 5;
    let after_prefix = &rest[header_end..];
    let close_hdr = after_prefix.find("-----")?;
    let label = &after_prefix[..close_hdr];
    if !label.contains("PRIVATE KEY") {
        return None;
    }
    let body_start = header_end + close_hdr + 5;
    if let Some(end_marker) = rest[body_start..].find("-----END ") {
        let tail_start = body_start + end_marker + 9;
        if let Some(tail_end) = rest[tail_start..].find("-----") {
            return Some(i + tail_start + tail_end + 5);
        }
    }
    Some(i + body_start)
}

fn match_bearer_token(b: &[u8], i: usize) -> Option<usize_pair> {
    if i > 0 && b[i - 1].is_ascii_alphanumeric() {
        return None;
    }
    if i + 7 >= b.len() {
        return None;
    }
    if !b[i..i + 6].eq_ignore_ascii_case(b"bearer") {
        return None;
    }
    if !matches!(b[i + 6], b' ' | b'\t') {
        return None;
    }
    let mut p = i + 6;
    while p < b.len() && matches!(b[p], b' ' | b'\t') {
        p += 1;
    }
    let mut end = p;
    while end < b.len() && is_token_char(b[end]) {
        end += 1;
    }
    if end - p >= 6 {
        Some((p, end))
    } else {
        None
    }
}

type usize_pair = (usize, usize);

fn is_b64url(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'=')
}

fn is_token_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~' | b'+' | b'/' | b'=')
}

fn match_jwt(b: &[u8], i: usize) -> Option<usize> {
    if i > 0 && is_b64url(b[i - 1]) {
        return None;
    }
    if i + 20 > b.len() || &b[i..i + 3] != b"eyJ" {
        return None;
    }
    let mut p = i;
    while p < b.len() && is_b64url(b[p]) {
        p += 1;
    }
    if p - i < 6 || p >= b.len() || b[p] != b'.' {
        return None;
    }
    let dot1 = p;
    p += 1;
    while p < b.len() && is_b64url(b[p]) {
        p += 1;
    }
    if p - (dot1 + 1) < 6 || p >= b.len() || b[p] != b'.' {
        return None;
    }
    let dot2 = p;
    p += 1;
    while p < b.len() && is_b64url(b[p]) {
        p += 1;
    }
    if p - (dot2 + 1) < 6 {
        return None;
    }
    Some(p)
}

fn match_secret_prefix(b: &[u8], i: usize) -> Option<usize> {
    if i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_') {
        return None;
    }
    let rest = &b[i..];
    const PREFIXES: &[&[u8]] = &[
        b"sk_live_",
        b"sk_test_",
        b"rk_live_",
        b"sk-ant-",
        b"sk-proj-",
        b"ghp_",
        b"github_pat_",
        b"hvs.",
        b"xoxb-",
        b"xoxp-",
        b"xoxa-",
        b"xoxr-",
        b"xoxs-",
    ];
    for pref in PREFIXES {
        if rest.starts_with(pref) {
            let mut end = i + pref.len();
            while end < b.len() && (b[end].is_ascii_alphanumeric() || matches!(b[end], b'_' | b'-' | b'.')) {
                end += 1;
            }
            if end - (i + pref.len()) >= 6 {
                return Some(end);
            }
        }
    }
    if rest.len() >= 20
        && rest.starts_with(b"AKIA")
        && rest[4..20]
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        if i + 20 == b.len() || !b[i + 20].is_ascii_alphanumeric() {
            return Some(i + 20);
        }
    }
    None
}

fn match_ssn(b: &[u8], i: usize) -> Option<usize> {
    if i + 11 > b.len() {
        return None;
    }
    if i > 0 && b[i - 1].is_ascii_digit() {
        return None;
    }
    if i + 11 < b.len() && b[i + 11].is_ascii_digit() {
        return None;
    }
    let s = &b[i..i + 11];
    if s[3] == b'-'
        && s[6] == b'-'
        && s[0..3].iter().all(|c| c.is_ascii_digit())
        && s[4..6].iter().all(|c| c.is_ascii_digit())
        && s[7..11].iter().all(|c| c.is_ascii_digit())
    {
        Some(i + 11)
    } else {
        None
    }
}

fn match_account(b: &[u8], i: usize) -> Option<usize> {
    if i + 9 > b.len() {
        return None;
    }
    if i > 0 && b[i - 1].is_ascii_alphanumeric() {
        return None;
    }
    if !b[i..i + 5].eq_ignore_ascii_case(b"acct-") {
        return None;
    }
    let mut end = i + 5;
    while end < b.len() && (b[end].is_ascii_alphanumeric() || b[end] == b'-') {
        end += 1;
    }
    while end > i + 5 && b[end - 1] == b'-' {
        end -= 1;
    }
    if end - (i + 5) >= 4 {
        Some(end)
    } else {
        None
    }
}

fn is_email_local_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-')
}

fn match_email(b: &[u8], i: usize) -> Option<usize> {
    if !b[i].is_ascii_alphanumeric() {
        return None;
    }
    if i > 0 && is_email_local_char(b[i - 1]) {
        return None;
    }
    let mut p = i;
    while p < b.len() && is_email_local_char(b[p]) {
        p += 1;
    }
    if p == i || p >= b.len() || b[p] != b'@' {
        return None;
    }
    let domain_start = p + 1;
    let mut q = domain_start;
    while q < b.len() && is_email_domain_char(b[q]) {
        q += 1;
    }
    while q > domain_start && matches!(b[q - 1], b'.' | b'-') {
        q -= 1;
    }
    let domain = &b[domain_start..q];
    if domain.len() < 4 || !domain.contains(&b'.') || domain[0] == b'.' || domain[0] == b'-' {
        return None;
    }
    let last_dot = domain.iter().rposition(|&c| c == b'.')?;
    let tld = &domain[last_dot + 1..];
    if tld.len() >= 2 && tld.iter().all(|c| c.is_ascii_alphabetic()) {
        Some(q)
    } else {
        None
    }
}

pub fn classify_text(subject: &str, body: &str) -> (&'static str, &'static str) {
    let combined = format!("{} {}", subject, body).to_ascii_lowercase();
    if combined.contains("compliance")
        || combined.contains("audit")
        || combined.contains("cve")
        || combined.contains("breach")
        || combined.contains("gdpr")
        || combined.contains("hipaa")
        || combined.contains("urgent")
        || combined.contains("policy")
    {
        ("compliance_review", "high")
    } else if combined.contains("access")
        || combined.contains("entitlement")
        || combined.contains("permission")
        || combined.contains("role")
    {
        ("access_request", "medium")
    } else {
        ("general_triage", "low")
    }
}

/// Core domain handler accepting explicit capability port closures.
pub fn handle_invocation<FA, FO>(
    req: &WorkerInvocation,
    mut artifact_put: FA,
    mut obs_emit: FO,
) -> Result<WorkerResult, String>
where
    FA: FnMut(&str, &[u8]) -> Result<ArtifactRef, String>,
    FO: FnMut(&GuestObsEvent) -> Result<(), String>,
{
    if req.action == "attempt_runaway_loop" {
        // Adversarial CPU exhaustion probe: deterministically burns all Wasmtime fuel.
        let mut acc: u64 = 1;
        loop {
            acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
            core::hint::black_box(acc);
        }
    }

    let (classification, severity) = classify_text(&req.subject, &req.body);
    let (redacted_subject, subj_count) = redact_sensitive_tokens(&req.subject);
    let (redacted_body, body_count) = redact_sensitive_tokens(&req.body);
    let total_redacted = subj_count + body_count;

    let draft_markdown = format!(
        "# Governed Triage Proposal (Pending Human Approval)\n\
         - Tenant: {}\n\
         - Scope: {}\n\
         - Classification: {}\n\
         - Severity: {}\n\
         - Effect Tier: T3 (HITL Draft -> Confirm Required)\n\
         - Redacted Sensitive Tokens: {}\n\n\
         ## Sanitized Subject\n{}\n\n\
         ## Proposed Response\n\
         Acknowledged synthetic triage item under governed policy {}. \
         Sanitized summary recorded for operator review prior to any external commitment.\n\n\
         ## Sanitized Excerpt\n{}\n",
        req.tenant_id,
        req.scope,
        classification,
        severity,
        total_redacted,
        redacted_subject,
        &req.grant.policy_sha256[..req.grant.policy_sha256.len().min(12)],
        redacted_body,
    );

    let artifact = artifact_put("text/markdown", draft_markdown.as_bytes())?;

    let obs = GuestObsEvent {
        event_kind: "worker.triage.completed".to_string(),
        outcome: "draft_pending_human".to_string(),
        traceparent: req.traceparent.clone(),
        classification: classification.to_string(),
        redacted_fields_count: total_redacted,
        zero_pii_echo: true,
    };
    obs_emit(&obs)?;

    let draft_summary = format!(
        "Classification={} | Severity={} | RedactedTokens={} | Artifact={}.. | Awaiting Human Approval",
        classification,
        severity,
        total_redacted,
        &artifact.sha256[..artifact.sha256.len().min(12)]
    );

    Ok(WorkerResult {
        invocation_id: req.invocation_id.clone(),
        status: "draft_pending_human".to_string(),
        effect_tier: "T3".to_string(),
        classification: classification.to_string(),
        severity: severity.to_string(),
        draft_summary,
        draft_artifact: Some(artifact),
        redacted_fields_count: total_redacted,
        requires_human_approval: true,
        zero_pii_echo: true,
    })
}

/// Guest memory allocator exported for host input injection.
#[no_mangle]
pub extern "C" fn pba_alloc(len: i32) -> i32 {
    if len <= 0 {
        return 0;
    }
    let Ok(layout) = Layout::from_size_align(len as usize, 8) else {
        return 0;
    };
    unsafe { alloc(layout) as i32 }
}

/// Canonical WebAssembly guest entrypoint matching `world pba-worker::execute`.
/// Returns packed `(out_ptr << 32) | out_len` pointing to UTF-8 JSON `WorkerResult`.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn pba_execute(in_ptr: i32, in_len: i32) -> i64 {
    let input_slice = unsafe { core::slice::from_raw_parts(in_ptr as *const u8, in_len as usize) };
    let output_bytes = match serde_json::from_slice::<WorkerInvocation>(input_slice) {
        Ok(req) => match handle_invocation(&req, host_put_artifact, host_emit_obs) {
            Ok(res) => serde_json::to_vec(&res).unwrap_or_else(|_| b"{}".to_vec()),
            Err(err) => serde_json::json!({ "error": err }).to_string().into_bytes(),
        },
        Err(err) => serde_json::json!({ "error": format!("invalid invocation json: {err}") })
            .to_string()
            .into_bytes(),
    };

    let out_len = output_bytes.len() as i32;
    let out_ptr = pba_alloc(out_len);
    if out_ptr == 0 {
        return 0;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(output_bytes.as_ptr(), out_ptr as *mut u8, output_bytes.len());
    }
    ((out_ptr as u64) << 32 | (out_len as u64)) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_embedded_pii_and_secret_formats() {
        let jwt = format!(
            "{}.{}.{}",
            "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9",
            "eyJzdWIiOiIxMjM0NSJ9",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
        );
        let pem = format!(
            "{}PRIVATE KEY{}\nMIIEvQIBADANBgkqhkiG9w0\n{}PRIVATE KEY{}",
            "-----BEGIN ", "-----", "-----END ", "-----"
        );
        let bearer = format!("{}{}", "Bear", "er tok_abc123456");
        let synthetic_tok = format!("{}{}", "sk_test_", "1234567890abcdef");
        let input = format!(
            "SSN:000-11-2222 ssn=000-11-2222 000-11-2222,ACCT-998877 #ACCT-112233 \
             <alice.doe@northstar.example> email=bob@acme.example; {bearer} \
             {jwt} {synthetic_tok} {pem}"
        );
        let (clean, count) = redact_sensitive_tokens(&input);
        assert!(count >= 10, "expected >= 10 redactions, got {count}: {clean}");
        for leaked in [
            "000-11-2222",
            "ACCT-998877",
            "ACCT-112233",
            "alice.doe@northstar.example",
            "bob@acme.example",
            "tok_abc123456",
            "eyJ0eXAi",
            &synthetic_tok,
            "MIIEvQIBADAN",
        ] {
            assert!(!clean.contains(leaked), "leaked {leaked} in: {clean}");
        }
        assert!(clean.contains("[REDACTED_SSN]"));
        assert!(clean.contains("[REDACTED_ACCOUNT]"));
        assert!(clean.contains("[REDACTED_EMAIL]"));
        assert!(clean.contains("[REDACTED_TOKEN]"));
        assert!(clean.contains("[REDACTED_JWT]"));
        assert!(clean.contains("[REDACTED_SECRET]"));
        assert!(clean.contains("[REDACTED_PEM]"));
    }

    #[test]
    fn handle_invocation_produces_zero_pii_draft_result() {
        let req = WorkerInvocation {
            invocation_id: "inv-001".to_string(),
            tenant_id: "northstar.example".to_string(),
            actor_tenant_id: "northstar.example".to_string(),
            scope: "triage.draft".to_string(),
            action: "triage.classify_and_draft".to_string(),
            subject: "Urgent compliance inquiry from <bob@northstar.example>".to_string(),
            body: "Review SSN:000-11-2222,#ACCT-445566.".to_string(),
            traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
            grant: CapabilityGrant {
                grant_id: "grant-001".to_string(),
                tenant_id: "northstar.example".to_string(),
                scope: "triage.draft".to_string(),
                effect_tier: "T3".to_string(),
                fuel_budget: 5_000_000,
                policy_sha256: "abcdef0123456789".to_string(),
            },
        };

        let mut stored_payload = Vec::new();
        let mut emitted = Vec::new();

        let res = handle_invocation(
            &req,
            |media, bytes| {
                stored_payload = bytes.to_vec();
                Ok(ArtifactRef {
                    sha256: "a".repeat(64),
                    media_type: media.to_string(),
                    byte_len: bytes.len() as u64,
                })
            },
            |evt| {
                emitted.push(evt.clone());
                Ok(())
            },
        )
        .expect("invocation succeeds");

        assert_eq!(res.status, "draft_pending_human");
        assert_eq!(res.classification, "compliance_review");
        assert_eq!(res.severity, "high");
        assert_eq!(res.redacted_fields_count, 3);
        assert!(res.requires_human_approval);
        assert!(res.zero_pii_echo);
        assert_eq!(emitted.len(), 1);
        assert!(emitted[0].zero_pii_echo);

        let stored_text = String::from_utf8(stored_payload).unwrap();
        assert!(!stored_text.contains("bob@northstar.example"));
        assert!(!stored_text.contains("000-11-2222"));
        assert!(!stored_text.contains("ACCT-445566"));
        assert!(!res.draft_summary.contains("bob@northstar.example"));
        let serialized = serde_json::to_string(&res).expect("serializes worker result");
        assert!(serialized.contains("draft_pending_human"));
    }
}
