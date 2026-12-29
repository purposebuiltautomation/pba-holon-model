// SPDX-License-Identifier: Apache-2.0
//! Host-side zero-PII-echo scanner and character-span redactor (B3).
//! Enforced by the controller on every draft summary and staged artifact
//! regardless of guest worker behavior.

pub fn redact_sensitive_text(text: &str) -> (String, u32) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut count: u32 = 0;

    while i < len {
        if let Some(end) = match_pem_block(text, i) {
            out.push_str("[REDACTED_PEM]");
            count += 1;
            i = end;
            continue;
        }
        if let Some((prefix_end, end)) = match_bearer_token(bytes, i) {
            out.push_str(&text[i..prefix_end]);
            out.push_str("[REDACTED_TOKEN]");
            count += 1;
            i = end;
            continue;
        }
        if let Some(end) = match_jwt(bytes, i) {
            out.push_str("[REDACTED_JWT]");
            count += 1;
            i = end;
            continue;
        }
        if let Some(end) = match_secret_prefix(bytes, i) {
            out.push_str("[REDACTED_SECRET]");
            count += 1;
            i = end;
            continue;
        }
        if let Some(end) = match_ssn(bytes, i) {
            out.push_str("[REDACTED_SSN]");
            count += 1;
            i = end;
            continue;
        }
        if let Some(end) = match_account(bytes, i) {
            out.push_str("[REDACTED_ACCOUNT]");
            count += 1;
            i = end;
            continue;
        }
        if let Some(end) = match_email(bytes, i) {
            out.push_str("[REDACTED_EMAIL]");
            count += 1;
            i = end;
            continue;
        }

        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, count)
}

pub fn contains_sensitive_material(text: &str) -> bool {
    redact_sensitive_text(text).1 > 0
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

fn match_bearer_token(b: &[u8], i: usize) -> Option<(usize, usize)> {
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
            while end < b.len()
                && (b[end].is_ascii_alphanumeric() || matches!(b[end], b'_' | b'-' | b'.'))
            {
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
        && (i + 20 == b.len() || !b[i + 20].is_ascii_alphanumeric())
    {
        return Some(i + 20);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_scanner_catches_all_embedded_sensitive_patterns() {
        let jwt = format!(
            "{}.{}.{}",
            "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9",
            "eyJzdWIiOiIxMjM0NSJ9",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
        );
        let pem = format!(
            "{}ENCRYPTED PRIVATE KEY{}\nMIIEowIBAAKCAQE\n{}ENCRYPTED PRIVATE KEY{}",
            "-----BEGIN ", "-----", "-----END ", "-----"
        );
        let bearer = format!("{}{}", "Bear", "er secretToken999");
        let ant_key = format!("{}{}", "sk-ant-", "api03-abcdef123456");
        let hvs_tok = format!("{}{}", "hvs.", "CAESIG1234567890");
        let sample = format!(
            "SSN:000-11-2222;ssn=000-11-2222,000-11-2222,ACCT-998877 #ACCT-556677 \
             (alice@northstar.example) {bearer} {jwt} {ant_key} {hvs_tok} {pem}"
        );
        assert!(contains_sensitive_material(&sample));
        let (clean, n) = redact_sensitive_text(&sample);
        assert!(n >= 10, "expected >= 10 redactions, got {n}");
        assert!(!contains_sensitive_material(&clean), "still sensitive: {clean}");
    }
}
