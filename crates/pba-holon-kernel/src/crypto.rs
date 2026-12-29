// SPDX-License-Identifier: Apache-2.0
//! Cryptographic canonical JSON receipt hashing (SHA-256 hash chain), Ed25519 signing,
//! optional persistent `PBA_SIGNING_KEY_PATH` (mode 0600 enforced), and constant-time comparison.

use ed25519_dalek::{Signature, Signer, SigningKey};
#[cfg(test)]
use ed25519_dalek::{Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

pub const DEFAULT_CSRF_TTL_SECS: u64 = 1800; // 30 minutes

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Non-optimizable constant-time byte slice equality via `subtle::ConstantTimeEq` (W2).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// RFC 2104 HMAC-SHA256 with a 256-bit key.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let mut hasher = Sha256::new();
        hasher.update(key);
        let digest = hasher.finalize();
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Stateless, zero-cookie per-response HMAC-SHA256 CSRF token issuer with bounded TTL (W2).
/// Token wire format: `<issued_unix>.<32-hex-nonce>.<64-hex-hmac-sha256>`.
pub struct CsrfTokenIssuer {
    key: [u8; 32],
    ttl_secs: u64,
}

impl CsrfTokenIssuer {
    pub fn generate_ephemeral(ttl_secs: u64) -> Self {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        Self {
            key,
            ttl_secs: ttl_secs.max(60),
        }
    }

    fn current_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn issue(&self) -> String {
        self.issue_at(Self::current_unix_secs())
    }

    pub fn issue_at(&self, issued_unix: u64) -> String {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let payload = format!("{issued_unix}.{}", hex::encode(nonce));
        let mac = hmac_sha256(&self.key, payload.as_bytes());
        format!("{payload}.{}", hex::encode(mac))
    }

    pub fn verify(&self, token: &str) -> bool {
        self.verify_at(token, Self::current_unix_secs())
    }

    pub fn verify_at(&self, token: &str, now_unix: u64) -> bool {
        let mut parts = token.split('.');
        let (Some(ts_str), Some(nonce_hex), Some(sig_hex), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        if nonce_hex.len() != 32
            || sig_hex.len() != 64
            || !nonce_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || !sig_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return false;
        }
        let Ok(issued_unix) = ts_str.parse::<u64>() else {
            return false;
        };
        if issued_unix > now_unix.saturating_add(5) {
            return false;
        }
        if now_unix.saturating_sub(issued_unix) > self.ttl_secs {
            return false;
        }
        let payload = format!("{ts_str}.{nonce_hex}");
        let expected_sig = hex::encode(hmac_sha256(&self.key, payload.as_bytes()));
        constant_time_eq(sig_hex.as_bytes(), expected_sig.as_bytes())
    }
}

pub struct ReceiptSigner {
    signing_key: SigningKey,
}

impl ReceiptSigner {
    pub fn from_env_or_ephemeral() -> Result<Self, String> {
        if let Ok(path_str) = std::env::var("PBA_SIGNING_KEY_PATH") {
            let trimmed = path_str.trim();
            if !trimmed.is_empty() {
                return Self::from_seed_file(Path::new(trimmed));
            }
        }
        Ok(Self::generate_ephemeral())
    }

    pub fn from_seed_file(path: &Path) -> Result<Self, String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(path)
                .map_err(|_| "PBA_SIGNING_KEY_PATH cannot be stat'd".to_string())?;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(format!(
                    "PBA_SIGNING_KEY_PATH has insecure permissions {:04o} (require 0600 or stricter)",
                    mode
                ));
            }
        }
        let raw = std::fs::read(path)
            .map_err(|_| "failed to read PBA_SIGNING_KEY_PATH".to_string())?;
        let seed: [u8; 32] = if raw.len() == 32 {
            raw.try_into().expect("32 bytes")
        } else {
            let text = std::str::from_utf8(&raw)
                .map_err(|_| "PBA_SIGNING_KEY_PATH must be 32 raw bytes or 64-char hex".to_string())?
                .trim();
            let decoded = hex::decode(text)
                .map_err(|_| "PBA_SIGNING_KEY_PATH invalid hex encoding".to_string())?;
            decoded
                .try_into()
                .map_err(|_| "PBA_SIGNING_KEY_PATH hex seed must decode to 32 bytes".to_string())?
        };
        Ok(Self {
            signing_key: SigningKey::from_bytes(&seed),
        })
    }

    pub fn generate_ephemeral() -> Self {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        Self { signing_key }
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    pub fn sign_receipt_hex(&self, receipt_sha256: &str) -> String {
        let sig: Signature = self.signing_key.sign(receipt_sha256.as_bytes());
        hex::encode(sig.to_bytes())
    }

    #[cfg(test)]
    pub fn verify_receipt_hex(pubkey_hex: &str, receipt_sha256: &str, sig_hex: &str) -> bool {
        let Ok(pk_bytes) = hex::decode(pubkey_hex) else {
            return false;
        };
        let Ok(sig_bytes) = hex::decode(sig_hex) else {
            return false;
        };
        let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
            return false;
        };
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify(receipt_sha256.as_bytes(), &sig).is_ok()
    }
}

/// Canonical JSON preimage for SHA-256 tamper-evident System 3* receipts (W1 + W2).
#[derive(Serialize)]
struct ReceiptPreimage<'a> {
    schema_version: &'static str,
    event_id: &'a str,
    invocation_id: &'a str,
    tenant_id: &'a str,
    traceparent: &'a str,
    stage: &'a str,
    outcome: &'a str,
    policy_decision: &'a str,
    policy_reason: &'a str,
    policy_sha256: &'a str,
    worker_wasm_sha256: &'a str,
    fuel_budget: u64,
    fuel_consumed: u64,
    artifact_sha256: Option<&'a str>,
    draft_id: Option<&'a str>,
    approved_by: Option<&'a str>,
    signer_pubkey_ed25519: &'a str,
    prev_receipt_sha256: &'a str,
    created_at: &'a str,
    zero_pii_echo: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn compute_receipt_sha256(
    event_id: &str,
    invocation_id: &str,
    tenant_id: &str,
    traceparent: &str,
    stage: &str,
    outcome: &str,
    policy_decision: &str,
    policy_reason: &str,
    policy_sha256: &str,
    worker_wasm_sha256: &str,
    fuel_budget: u64,
    fuel_consumed: u64,
    artifact_sha256: Option<&str>,
    draft_id: Option<&str>,
    approved_by: Option<&str>,
    signer_pubkey_ed25519: &str,
    prev_receipt_sha256: &str,
    created_at: &str,
) -> String {
    let preimage = ReceiptPreimage {
        schema_version: "pba.receipt.v1",
        event_id,
        invocation_id,
        tenant_id,
        traceparent,
        stage,
        outcome,
        policy_decision,
        policy_reason,
        policy_sha256,
        worker_wasm_sha256,
        fuel_budget,
        fuel_consumed,
        artifact_sha256,
        draft_id,
        approved_by,
        signer_pubkey_ed25519,
        prev_receipt_sha256,
        created_at,
        zero_pii_echo: true,
    };
    let canonical = serde_json::to_vec(&preimage).expect("canonical receipt serialization");
    sha256_hex(&canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_sign_and_verify_canonical_receipt() {
        let signer = ReceiptSigner::generate_ephemeral();
        let pubkey = signer.public_key_hex();
        let receipt = compute_receipt_sha256(
            "evt-1",
            "inv-1",
            "northstar.example",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "hitl_commit",
            "committed",
            "ALLOW",
            "HUMAN_CONFIRMED_T3_COMMIT",
            "polhash",
            "wasmhash",
            0,
            0,
            Some("artifhash"),
            Some("draft-1"),
            Some("operator@northstar.example"),
            &pubkey,
            "0000",
            "2026-12-28T00:00:00Z",
        );
        let sig = signer.sign_receipt_hex(&receipt);
        assert!(ReceiptSigner::verify_receipt_hex(&pubkey, &receipt, &sig));
        assert!(!ReceiptSigner::verify_receipt_hex(&pubkey, "tampered", &sig));
    }

    #[test]
    fn receipt_binds_draft_id_and_approver() {
        let r1 = compute_receipt_sha256(
            "evt-1",
            "inv-1",
            "northstar.example",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "hitl_commit",
            "committed",
            "ALLOW",
            "HUMAN_CONFIRMED_T3_COMMIT",
            "polhash",
            "wasmhash",
            0,
            0,
            Some("artifhash"),
            Some("draft-1"),
            Some("alice@northstar.example"),
            "pubkey",
            "0000",
            "2026-12-28T00:00:00Z",
        );
        let r2 = compute_receipt_sha256(
            "evt-1",
            "inv-1",
            "northstar.example",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "hitl_commit",
            "committed",
            "ALLOW",
            "HUMAN_CONFIRMED_T3_COMMIT",
            "polhash",
            "wasmhash",
            0,
            0,
            Some("artifhash"),
            Some("draft-1"),
            Some("bob@northstar.example"),
            "pubkey",
            "0000",
            "2026-12-28T00:00:00Z",
        );
        assert_ne!(r1, r2);
    }

    #[test]
    fn rfc4231_hmac_sha256_and_time_bounded_csrf_tokens() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let issuer = CsrfTokenIssuer::generate_ephemeral(1800);
        let t1 = issuer.issue_at(1_700_000_000);
        let t2 = issuer.issue_at(1_700_000_000);
        assert_ne!(t1, t2, "each response must receive a unique CSRF token");
        assert!(issuer.verify_at(&t1, 1_700_000_000));
        assert!(issuer.verify_at(&t1, 1_700_001_800));
        // Expired by 1 second -> rejected
        assert!(!issuer.verify_at(&t1, 1_700_001_801));
        // Far future -> rejected
        assert!(!issuer.verify_at(&t1, 1_699_999_000));
        // Tampered signature -> rejected
        let mut tampered = t1.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == '0' { '1' } else { '0' });
        assert!(!issuer.verify_at(&tampered, 1_700_000_000));
        // Different issuer key -> rejected
        let other = CsrfTokenIssuer::generate_ephemeral(1800);
        assert!(!other.verify_at(&t1, 1_700_000_000));
    }
}
