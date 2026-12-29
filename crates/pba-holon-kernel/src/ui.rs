// SPDX-License-Identifier: Apache-2.0
//! Strict-CSP (per-request nonce, zero innerHTML) Mobile-First Zero-Overflow Workbench UI.
//! Complies strictly with the PBA Zero-Overflow Mobile-First UI Engineering Standard.

use crate::types::HealthResponse;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use rand::RngCore;

fn generate_csp_nonce() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[derive(Debug, Clone, Default)]
pub struct UiConfig {
    pub base_path: String,
    pub umami_script_url: Option<String>,
    pub umami_website_id: Option<String>,
}

impl UiConfig {
    pub fn from_env() -> Result<Self, String> {
        let raw_base = std::env::var("PBA_BASE_PATH").unwrap_or_default();
        let base_path = parse_base_path(&raw_base)?;
        let script_url = std::env::var("PBA_UMAMI_SCRIPT_URL").ok();
        let website_id = std::env::var("PBA_UMAMI_WEBSITE_ID").ok();
        let (umami_script_url, umami_website_id) =
            parse_umami_config(script_url.as_deref(), website_id.as_deref())?;
        let cfg = Self {
            base_path,
            umami_script_url,
            umami_website_id,
        };
        // W4: Validate exact CSP header syntax at startup so misconfiguration fails closed.
        let sample_csp = cfg.build_csp("00000000000000000000000000000000");
        HeaderValue::from_str(&sample_csp)
            .map_err(|_| "invalid CSP header derived from UiConfig".to_string())?;
        Ok(cfg)
    }

    pub fn build_csp(&self, nonce: &str) -> String {
        let connect_extra = self
            .umami_script_url
            .as_deref()
            .and_then(umami_csp_origin)
            .map(|origin| format!(" {origin}"))
            .unwrap_or_default();
        // W4: Nonce-only script-src (no 'self' wildcard gadget exposure; Umami script tag carries nonce).
        format!(
            "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'{connect_extra}; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
    }
}

pub fn parse_base_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return Ok(String::new());
    }
    if !trimmed.starts_with('/') {
        return Err(format!(
            "invalid PBA_BASE_PATH '{trimmed}': must start with '/'"
        ));
    }
    let normalized = trimmed.trim_end_matches('/');
    if normalized.is_empty() {
        return Ok(String::new());
    }
    if normalized.len() > 64 || normalized.contains("..") || normalized.contains("//") {
        return Err(format!("invalid PBA_BASE_PATH '{trimmed}'"));
    }
    if !normalized
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_'))
    {
        return Err(format!(
            "invalid PBA_BASE_PATH '{trimmed}': disallowed characters"
        ));
    }
    Ok(normalized.to_string())
}

pub fn parse_umami_config(
    script_url: Option<&str>,
    website_id: Option<&str>,
) -> Result<(Option<String>, Option<String>), String> {
    let url = script_url.map(str::trim).filter(|s| !s.is_empty());
    let id = website_id.map(str::trim).filter(|s| !s.is_empty());
    match (url, id) {
        (None, None) => Ok((None, None)),
        (Some(_), None) | (None, Some(_)) => Err(
            "PBA_UMAMI_SCRIPT_URL and PBA_UMAMI_WEBSITE_ID must either both be set or both be empty"
                .to_string(),
        ),
        (Some(u), Some(wid)) => {
            if wid.len() < 8
                || wid.len() > 64
                || !wid
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err("invalid PBA_UMAMI_WEBSITE_ID format".to_string());
            }
            if u.len() > 256
                || u.contains("..")
                || !u.bytes().all(|b| (0x21..=0x7E).contains(&b))
                || u.bytes().any(|b| {
                    matches!(
                        b,
                        b'"' | b'\'' | b'<' | b'>' | b'\\' | b'*' | b'@' | b';' | b',' | b'`'
                    )
                })
            {
                return Err("invalid PBA_UMAMI_SCRIPT_URL characters".to_string());
            }
            if u.starts_with('/') {
                if u.starts_with("//") {
                    return Err(
                        "invalid PBA_UMAMI_SCRIPT_URL: protocol-relative '//' is forbidden"
                            .to_string(),
                    );
                }
            } else if let Some(rest) = u.strip_prefix("https://") {
                let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
                if !is_valid_https_authority(authority) {
                    return Err("invalid PBA_UMAMI_SCRIPT_URL authority".to_string());
                }
            } else {
                return Err(
                    "invalid PBA_UMAMI_SCRIPT_URL: must be a same-origin '/...' path or 'https://...' URL"
                        .to_string(),
                );
            }
            Ok((Some(u.to_string()), Some(wid.to_string())))
        }
    }
}

fn is_valid_https_authority(authority: &str) -> bool {
    if authority.is_empty() || authority.len() > 253 {
        return false;
    }
    let (host, port_opt) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port_opt {
        if p.is_empty() || p.len() > 5 || p.parse::<u16>().ok().filter(|&n| n > 0).is_none() {
            return false;
        }
    }
    if host.is_empty() || !host.contains('.') || host.contains(':') {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn umami_csp_origin(script_url: &str) -> Option<String> {
    let rest = script_url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if is_valid_https_authority(authority) {
        Some(format!("https://{}", authority.to_ascii_lowercase()))
    } else {
        None
    }
}

pub fn render_workbench(
    health: &HealthResponse,
    csrf_token: &str,
    ui_cfg: &UiConfig,
) -> Response {
    let nonce = generate_csp_nonce();
    let backend_upper = escape_html(&health.store_backend.to_ascii_uppercase());
    let rls_label = if health.rls_enforced {
        "FORCE RLS"
    } else {
        "TENANT-SCOPED WAL"
    };
    let probe_label = escape_html(if health.fuel_probe_enabled && health.public_sandbox {
        "BOUNDED SANDBOX (<=100K)"
    } else if health.fuel_probe_enabled {
        "ENABLED (DEMO)"
    } else {
        "DISABLED (PROD)"
    });
    let sandbox_badge = if health.public_sandbox {
        "\n        <span class=\"badge b-info\">PUBLIC SANDBOX</span>"
    } else {
        ""
    };
    let fuel_probe_subtext = if health.fuel_probe_enabled && health.public_sandbox {
        "Executes attempt_runaway_loop -&gt; deterministic OutOfFuel trap HTTP 422 (capped &lt;=100k fuel)"
    } else if health.fuel_probe_enabled {
        "Executes attempt_runaway_loop -&gt; deterministic OutOfFuel trap HTTP 422"
    } else {
        "Production fail-closed mode (PBA_ALLOW_FUEL_PROBE=false) -&gt; blocked HTTP 403 DENY_FUEL_PROBE_DISABLED"
    };
    let proof_fuel_budget: u64 = if health.public_sandbox {
        100_000
    } else {
        250_000
    };
    let wasm_short = escape_html(&health.worker_wasm_sha256[..health.worker_wasm_sha256.len().min(16)]);
    let policy_short = escape_html(&health.policy_sha256[..health.policy_sha256.len().min(16)]);
    let pubkey_short = escape_html(
        &health.kernel_pubkey_ed25519[..health.kernel_pubkey_ed25519.len().min(16)],
    );
    let fuel_budget = health.default_fuel_budget;
    let csrf_escaped = escape_html(csrf_token);
    let base_path_escaped = escape_html(&ui_cfg.base_path);
    let mcp_display = if ui_cfg.base_path.is_empty() {
        "./mcp".to_string()
    } else {
        format!("{}/mcp", base_path_escaped)
    };
    let umami_tag = match (
        ui_cfg.umami_script_url.as_deref(),
        ui_cfg.umami_website_id.as_deref(),
    ) {
        (Some(url), Some(wid)) => format!(
            "\n<script defer nonce=\"{nonce}\" src=\"{}\" data-website-id=\"{}\" data-do-not-track=\"true\"></script>",
            escape_html(url),
            escape_html(wid)
        ),
        _ => String::new(),
    };

    let html = format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="pba-confirm-token" content="{csrf_escaped}">
<meta name="pba-base-path" content="{base_path_escaped}">{umami_tag}
<title>PBA Holon Kernel MVP v0.1-alpha ("The Bag")</title>
<style nonce="{nonce}">
:root {{
  --bg: #0b1220;
  --surface: #111a2e;
  --surface-2: #17233b;
  --border: #273654;
  --text: #e6edf7;
  --muted: #9fb0cc;
  --accent: #38bdf8;
  --green: #34d399;
  --amber: #fbbf24;
  --red: #f87171;
  --purple: #c084fc;
}}
*, *::before, *::after {{ box-sizing: border-box; }}
html, body {{
  margin: 0;
  padding: 0;
  max-width: 100%;
  overflow-x: clip;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  line-height: 1.45;
  -webkit-font-smoothing: antialiased;
}}
main, header, section, div, article, aside, footer, form {{
  min-width: 0;
  max-width: 100%;
  overflow-wrap: break-word;
}}
.shell {{
  width: 100%;
  max-width: 1180px;
  margin: 0 auto;
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}}
.hero {{
  background: linear-gradient(135deg, #13213c 0%, #0f172a 100%);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 18px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}}
.hero-top {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}}
h1 {{
  margin: 0;
  font-size: 1.28rem;
  line-height: 1.25;
  letter-spacing: -0.01em;
}}
h2 {{
  margin: 0 0 10px 0;
  font-size: 1.02rem;
  line-height: 1.3;
}}
.sub {{
  margin: 0;
  color: var(--muted);
  font-size: 0.9rem;
}}
.badge-row {{
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}}
.badge {{
  display: inline-block;
  white-space: nowrap;
  font-size: 0.72rem;
  font-weight: 700;
  letter-spacing: 0.03em;
  padding: 3px 8px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--text);
}}
.b-ok {{ border-color: rgba(52, 211, 153, 0.45); color: var(--green); }}
.b-info {{ border-color: rgba(56, 189, 248, 0.45); color: var(--accent); }}
.b-warn {{ border-color: rgba(251, 191, 36, 0.45); color: var(--amber); }}
.b-err {{ border-color: rgba(248, 113, 113, 0.45); color: var(--red); }}
.b-purp {{ border-color: rgba(192, 132, 252, 0.45); color: var(--purple); }}

.pipeline-strip {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 175px), 1fr));
  gap: 8px;
}}
.step-pill {{
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 10px;
  display: flex;
  flex-direction: column;
  gap: 3px;
}}
.step-num {{
  font-size: 0.72rem;
  color: var(--accent);
  font-weight: 700;
  text-transform: uppercase;
}}
.step-name {{
  font-size: 0.88rem;
  font-weight: 600;
}}
.step-desc {{
  font-size: 0.76rem;
  color: var(--muted);
}}

.card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 16px;
}}
.kv-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr));
  gap: 10px;
}}
.kv-box {{
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 10px 12px;
}}
.kv-label {{
  font-size: 0.72rem;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
  margin-bottom: 4px;
}}
.mono, code {{
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.80rem;
  overflow-wrap: anywhere;
  word-break: break-word;
}}

.proof-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 230px), 1fr));
  gap: 10px;
  margin-top: 10px;
}}
.btn {{
  appearance: none;
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px 14px;
  background: var(--surface-2);
  color: var(--text);
  font: inherit;
  font-size: 0.88rem;
  font-weight: 600;
  line-height: 1.3;
  text-align: left;
  cursor: pointer;
  white-space: normal;
  overflow-wrap: break-word;
  width: 100%;
  transition: border-color 0.15s ease, background 0.15s ease;
}}
.btn:hover {{
  border-color: var(--accent);
  background: #1d2d4a;
}}
.btn:disabled {{
  opacity: 0.55;
  cursor: not-allowed;
}}
.btn-allow {{ border-color: rgba(52, 211, 153, 0.5); }}
.btn-deny {{ border-color: rgba(248, 113, 113, 0.5); }}
.btn-fuel {{ border-color: rgba(251, 191, 36, 0.5); }}
.btn-approve {{ border-color: rgba(56, 189, 248, 0.6); }}
.btn-sm {{
  padding: 6px 10px;
  font-size: 0.78rem;
  width: auto;
  display: inline-block;
  text-align: center;
}}
.btn-sub {{
  display: block;
  margin-top: 4px;
  font-size: 0.75rem;
  font-weight: 400;
  color: var(--muted);
}}

.status-banner {{
  margin-top: 12px;
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  font-size: 0.86rem;
}}
pre.inspector {{
  margin: 10px 0 0 0;
  padding: 12px;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: #080e1a;
  color: #cbd5e1;
  font-size: 0.76rem;
  line-height: 1.4;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  word-break: break-word;
  max-height: 300px;
  overflow-y: auto;
  overflow-x: auto;
}}

.table-wrap {{
  width: 100%;
  max-width: 100%;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
}}
.responsive-table {{
  width: 100%;
  border-collapse: collapse;
  table-layout: fixed;
  font-size: 0.82rem;
}}
.responsive-table th,
.responsive-table td {{
  padding: 9px 10px;
  border-bottom: 1px solid var(--border);
  text-align: left;
  vertical-align: top;
  overflow-wrap: anywhere;
  word-break: break-word;
}}
.responsive-table th {{
  color: var(--muted);
  font-size: 0.73rem;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  background: var(--surface-2);
}}
.empty-msg {{
  color: var(--muted);
  font-size: 0.86rem;
  padding: 10px 0;
}}
.footer-note {{
  color: var(--muted);
  font-size: 0.78rem;
  text-align: center;
  padding: 4px 0 12px 0;
}}

@media (max-width: 760px) {{
  .shell {{ padding: 12px; gap: 12px; }}
  .hero, .card {{ padding: 14px; }}
  .kv-grid {{ grid-template-columns: 1fr; }}
  .responsive-table {{ table-layout: auto; }}
  .responsive-table,
  .responsive-table tbody,
  .responsive-table tr,
  .responsive-table td {{
    display: block;
    width: 100%;
    max-width: 100%;
    min-width: 0;
  }}
  .responsive-table thead {{
    display: none;
  }}
  .responsive-table tr {{
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 10px 12px;
    margin-bottom: 10px;
    background: var(--surface-2);
  }}
  .responsive-table td {{
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 6px 0;
    border-bottom: 1px solid rgba(148, 163, 184, 0.14);
  }}
  .responsive-table td:last-child {{
    border-bottom: none;
  }}
  .responsive-table td::before {{
    content: attr(data-label);
    font-size: 0.70rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    font-weight: 700;
  }}
}}
</style>
</head>
<body>
<main class="shell">
  <header class="hero">
    <div class="hero-top">
      <div>
        <h1>PBA Holon Kernel MVP v0.1-alpha ("The Bag")</h1>
        <p class="sub">Single-container sovereign execution kernel: OPA Policy Gate + Wasmtime Sandbox + HITL Draft-&gt;Confirm + System 3* SHA-256 Ledger</p>
      </div>
      <div class="badge-row">
        <span class="badge b-ok">OK</span>
        <span class="badge b-info">{backend_upper}</span>
        <span class="badge b-purp">{rls_label}</span>{sandbox_badge}
        <span class="badge b-ok">NO-PII</span>
        <span class="badge b-warn">T3 HITL</span>
      </div>
    </div>

    <div class="pipeline-strip" aria-label="Diagram 02 Governed Execution Path">
      <div class="step-pill">
        <span class="step-num">Step 1</span>
        <span class="step-name">Invocation</span>
        <span class="step-desc">Typed WorkerInvocation + W3C traceparent</span>
      </div>
      <div class="step-pill">
        <span class="step-num">Step 2</span>
        <span class="step-name">OPA Policy Gate</span>
        <span class="step-desc">Deny-by-default Rego parity</span>
      </div>
      <div class="step-pill">
        <span class="step-num">Step 3</span>
        <span class="step-name">Wasmtime Sandbox</span>
        <span class="step-desc">Zero ambient caps + CPU fuel</span>
      </div>
      <div class="step-pill">
        <span class="step-num">Step 4</span>
        <span class="step-name">HITL Gate</span>
        <span class="step-desc">Draft -&gt; Human Confirm</span>
      </div>
      <div class="step-pill">
        <span class="step-num">Step 5</span>
        <span class="step-name">System 3* Receipt</span>
        <span class="step-desc">SHA-256 chain + Ed25519</span>
      </div>
    </div>
  </header>

  <section class="card" aria-label="Kernel Attestation">
    <h2>Kernel Attestation &amp; Zero-Ambient Sandbox Posture</h2>
    <div class="kv-grid">
      <div class="kv-box">
        <div class="kv-label">Tenant Scope</div>
        <div class="mono" id="kv-tenant">northstar.example</div>
      </div>
      <div class="kv-box">
        <div class="kv-label">Worker .wasm SHA-256</div>
        <div class="mono">{wasm_short}..</div>
      </div>
      <div class="kv-box">
        <div class="kv-label">OPA core.rego SHA-256</div>
        <div class="mono">{policy_short}..</div>
      </div>
      <div class="kv-box">
        <div class="kv-label">Ed25519 Receipt PubKey</div>
        <div class="mono">{pubkey_short}..</div>
      </div>
      <div class="kv-box">
        <div class="kv-label">Ambient Host Caps</div>
        <div class="mono">fs=false net=false env=false clock=false</div>
      </div>
      <div class="kv-box">
        <div class="kv-label">Wasmtime Fuel &amp; Probe</div>
        <div class="mono">{fuel_budget} units | Probe: {probe_label}</div>
      </div>
    </div>
  </section>

  <section class="card" aria-label="Interactive Falsifiable Proofs">
    <h2>1-Click Falsifiable Architecture Proofs</h2>
    <p class="sub">Exercise every Diagram 02 boundary live against the compiled WebAssembly worker, policy gate, HITL controller, and System 3* evidence ledger.</p>
    <div class="proof-grid">
      <button type="button" id="btn-proof-allow" class="btn btn-allow">
        1. Run Governed Triage (ALLOW -&gt; HITL Draft)
        <span class="btn-sub">Redacts synthetic PII inside Wasmtime, stages T3 draft pending human review</span>
      </button>
      <button type="button" id="btn-proof-deny" class="btn btn-deny">
        2. Run Unauthorized Scope Counterexample (OPA DENY)
        <span class="btn-sub">Requests egress.external + cross-tenant mismatch -&gt; blocked HTTP 403</span>
      </button>
      <button type="button" id="btn-proof-fuel" class="btn btn-fuel">
        3. Run CPU Fuel Exhaustion Test (Wasmtime Fuel Kill)
        <span class="btn-sub">{fuel_probe_subtext}</span>
      </button>
      <button type="button" id="btn-proof-approve" class="btn btn-approve">
        4. Human Approve Pending Draft (Draft -&gt; Committed)
        <span class="btn-sub">Explicit X-PBA-Human-Confirm + CSRF token -&gt; signed SHA-256 receipt</span>
      </button>
    </div>
    <div id="status-banner" class="status-banner" role="status" aria-live="polite">
      Ready. Click any proof button above to execute a live governed invocation.
    </div>
    <pre id="inspector" class="inspector">No execution yet. Run proof #1, #2, #3, or #4 to inspect the live response and cryptographic receipt.</pre>
  </section>

  <section class="card" aria-label="HITL Draft Queue">
    <h2>Controller HITL Gate: Draft -&gt; Confirm Queue</h2>
    <p class="sub">AI workers and MCP tools stop strictly at <code>draft_pending_human</code>. Only human confirmation commits Tier 3 actions.</p>
    <div class="table-wrap">
      <table class="responsive-table" id="drafts-table">
        <thead>
          <tr>
            <th>Draft ID</th>
            <th>Status</th>
            <th>Classification</th>
            <th>Summary &amp; Artifact</th>
            <th>Human Action</th>
          </tr>
        </thead>
        <tbody id="drafts-tbody"></tbody>
      </table>
      <div id="drafts-empty" class="empty-msg">No HITL drafts queued yet. Run Proof #1 to stage a governed triage proposal.</div>
    </div>
  </section>

  <section class="card" aria-label="System 3 Star Evidence Ledger">
    <h2>System 3* Tamper-Evident Evidence Ledger (Zero PII Echo)</h2>
    <p class="sub">Hash-chained, Ed25519-signed metadata-only <code>ObservabilityEvent</code> receipts with W3C <code>traceparent</code> and Wasmtime fuel telemetry.</p>
    <div class="table-wrap">
      <table class="responsive-table" id="ledger-table">
        <thead>
          <tr>
            <th>Stage &amp; Outcome</th>
            <th>Policy</th>
            <th>Fuel Used</th>
            <th>W3C Traceparent</th>
            <th>Receipt SHA-256</th>
          </tr>
        </thead>
        <tbody id="ledger-tbody"></tbody>
      </table>
      <div id="ledger-empty" class="empty-msg">Ledger empty. Execute any proof above to append a signed receipt.</div>
    </div>
  </section>

  <footer class="footer-note">
    Apache-2.0 Clean-Room Reference Model | Synthetic RFC 2606 .example Fixtures Only | MCP Endpoint: <code>POST {mcp_display}</code>
  </footer>
</main>

<script nonce="{nonce}">
(function () {{
  "use strict";
  const TENANT = "northstar.example";
  const csrfMeta = document.querySelector('meta[name="pba-confirm-token"]');
  const CONFIRM_TOKEN = csrfMeta ? (csrfMeta.getAttribute("content") || "") : "";
  const basePathMeta = document.querySelector('meta[name="pba-base-path"]');
  const CONFIG_BASE = basePathMeta ? (basePathMeta.getAttribute("content") || "") : "";
  const PROOF_FUEL_BUDGET = {proof_fuel_budget};
  const banner = document.getElementById("status-banner");
  const inspector = document.getElementById("inspector");
  const draftsTbody = document.getElementById("drafts-tbody");
  const draftsEmpty = document.getElementById("drafts-empty");
  const ledgerTbody = document.getElementById("ledger-tbody");
  const ledgerEmpty = document.getElementById("ledger-empty");

  let latestPendingDraftId = null;

  function apiUrl(suffix) {{
    if (
      CONFIG_BASE &&
      (window.location.pathname === CONFIG_BASE ||
        window.location.pathname.startsWith(CONFIG_BASE + "/"))
    ) {{
      return CONFIG_BASE + "/" + suffix;
    }}
    return "./" + suffix;
  }}

  function setStatus(msg) {{
    banner.textContent = msg;
  }}

  function showJson(httpStatus, payload) {{
    inspector.textContent = "HTTP " + httpStatus + "\n" + JSON.stringify(payload, null, 2);
  }}

  function makeBadge(label, cls) {{
    const span = document.createElement("span");
    span.className = "badge " + cls;
    span.textContent = label;
    return span;
  }}

  function makeTd(label) {{
    const td = document.createElement("td");
    td.setAttribute("data-label", label);
    return td;
  }}

  function shortHex(s, n) {{
    if (!s) return "-";
    return s.length > n ? s.slice(0, n) + ".." : s;
  }}

  async function refreshAll() {{
    try {{
      const hdrs = {{ "X-PBA-Tenant": TENANT }};
      const [dRes, lRes] = await Promise.all([
        fetch(apiUrl("api/drafts?tenant_id=" + encodeURIComponent(TENANT)), {{ headers: hdrs }}),
        fetch(apiUrl("api/ledger?tenant_id=" + encodeURIComponent(TENANT)), {{ headers: hdrs }})
      ]);
      const drafts = await dRes.json();
      const ledger = await lRes.json();
      renderDrafts(Array.isArray(drafts) ? drafts : []);
      renderLedger(Array.isArray(ledger) ? ledger : []);
    }} catch (err) {{
      setStatus("Refresh failed: " + String(err));
    }}
  }}

  function renderDrafts(items) {{
    draftsTbody.replaceChildren();
    latestPendingDraftId = null;
    if (items.length === 0) {{
      draftsEmpty.style.display = "block";
      return;
    }}
    draftsEmpty.style.display = "none";

    for (const d of items) {{
      if (!latestPendingDraftId && d.status === "draft_pending_human") {{
        latestPendingDraftId = d.draft_id;
      }}
      const tr = document.createElement("tr");

      const tdId = makeTd("Draft ID");
      const idSpan = document.createElement("span");
      idSpan.className = "mono";
      idSpan.textContent = shortHex(d.draft_id, 18);
      tdId.appendChild(idSpan);
      tr.appendChild(tdId);

      const tdStatus = makeTd("Status");
      if (d.status === "committed") {{
        tdStatus.appendChild(makeBadge("COMMITTED", "b-ok"));
      }} else {{
        tdStatus.appendChild(makeBadge("DRAFT", "b-warn"));
      }}
      tr.appendChild(tdStatus);

      const tdClass = makeTd("Classification");
      const classLine = document.createElement("div");
      classLine.textContent = d.classification + " (" + d.severity + ")";
      const redactLine = document.createElement("div");
      redactLine.className = "mono";
      redactLine.textContent = "redacted=" + d.redacted_fields_count + " tier=" + d.effect_tier;
      tdClass.appendChild(classLine);
      tdClass.appendChild(redactLine);
      tr.appendChild(tdClass);

      const tdSum = makeTd("Summary & Artifact");
      const sumDiv = document.createElement("div");
      sumDiv.textContent = d.draft_summary;
      const artDiv = document.createElement("div");
      artDiv.className = "mono";
      artDiv.textContent = "artifact:" + shortHex(d.draft_artifact_sha256, 16);
      tdSum.appendChild(sumDiv);
      tdSum.appendChild(artDiv);
      tr.appendChild(tdSum);

      const tdAct = makeTd("Human Action");
      if (d.status === "draft_pending_human") {{
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn btn-sm btn-approve";
        btn.textContent = "Approve & Commit";
        btn.addEventListener("click", function () {{
          approveDraftById(d.draft_id);
        }});
        tdAct.appendChild(btn);
      }} else {{
        const byDiv = document.createElement("div");
        byDiv.className = "mono";
        byDiv.textContent = "by " + (d.approved_by || "operator");
        const rcptDiv = document.createElement("div");
        rcptDiv.className = "mono";
        rcptDiv.textContent = "rcpt:" + shortHex(d.commit_receipt_sha256, 14);
        tdAct.appendChild(byDiv);
        tdAct.appendChild(rcptDiv);
      }}
      tr.appendChild(tdAct);

      draftsTbody.appendChild(tr);
    }}
  }}

  function renderLedger(items) {{
    ledgerTbody.replaceChildren();
    if (items.length === 0) {{
      ledgerEmpty.style.display = "block";
      return;
    }}
    ledgerEmpty.style.display = "none";

    for (const ev of items) {{
      const tr = document.createElement("tr");

      const tdStage = makeTd("Stage & Outcome");
      const badgeCls =
        ev.outcome === "committed" || ev.outcome === "draft_pending_human"
          ? "b-ok"
          : ev.outcome === "fuel_exhausted"
          ? "b-warn"
          : "b-err";
      const badgeLabel =
        ev.outcome === "draft_pending_human"
          ? "DRAFT"
          : ev.outcome === "fuel_exhausted"
          ? "FUEL_KILL"
          : ev.outcome.toUpperCase();
      tdStage.appendChild(makeBadge(badgeLabel, badgeCls));
      const stDiv = document.createElement("div");
      stDiv.className = "mono";
      stDiv.textContent = ev.stage + " | no_pii=" + String(ev.zero_pii_echo);
      tdStage.appendChild(stDiv);
      tr.appendChild(tdStage);

      const tdPol = makeTd("Policy");
      tdPol.appendChild(
        makeBadge(ev.policy_decision, ev.policy_decision === "ALLOW" ? "b-ok" : "b-err")
      );
      const rDiv = document.createElement("div");
      rDiv.className = "mono";
      rDiv.textContent = ev.policy_reason;
      tdPol.appendChild(rDiv);
      tr.appendChild(tdPol);

      const tdFuel = makeTd("Fuel Used");
      const fDiv = document.createElement("div");
      fDiv.className = "mono";
      fDiv.textContent = String(ev.fuel_consumed) + " / " + String(ev.fuel_budget);
      tdFuel.appendChild(fDiv);
      tr.appendChild(tdFuel);

      const tdTp = makeTd("W3C Traceparent");
      const tpDiv = document.createElement("div");
      tpDiv.className = "mono";
      tpDiv.textContent = ev.traceparent;
      tdTp.appendChild(tpDiv);
      tr.appendChild(tdTp);

      const tdRcpt = makeTd("Receipt SHA-256");
      const rcDiv = document.createElement("div");
      rcDiv.className = "mono";
      rcDiv.textContent = shortHex(ev.receipt_sha256, 20);
      const sigDiv = document.createElement("div");
      sigDiv.className = "mono";
      sigDiv.textContent = "ed25519:" + shortHex(ev.signature_ed25519, 14);
      tdRcpt.appendChild(rcDiv);
      tdRcpt.appendChild(sigDiv);
      tr.appendChild(tdRcpt);

      ledgerTbody.appendChild(tr);
    }}
  }}

  async function postInvoke(label, payload, includeTenantHeader) {{
    setStatus("Running: " + label + " ...");
    try {{
      const hdrs = {{ "Content-Type": "application/json" }};
      if (includeTenantHeader) {{
        hdrs["X-PBA-Tenant"] = TENANT;
      }}
      const res = await fetch(apiUrl("api/invoke"), {{
        method: "POST",
        headers: hdrs,
        body: JSON.stringify(payload)
      }});
      const data = await res.json();
      showJson(res.status, data);
      if (res.status === 429) {{
        setStatus("Rate limit reached (HTTP 429). Retry after " + (data.retry_after_seconds || 3) + "s.");
      }} else if (res.status === 503) {{
        setStatus("Sandbox busy (HTTP 503). Retry after " + (data.retry_after_seconds || 2) + "s.");
      }} else if (res.status === 403 && data.policy_reason === "DENY_FUEL_PROBE_DISABLED") {{
        setStatus(label + " -> HTTP 403 (DENY_FUEL_PROBE_DISABLED: fail-closed production posture; zero Wasm fuel spent)");
      }} else if (res.status === 422 && data.step_outcome === "fuel_exhausted") {{
        setStatus(label + " -> HTTP 422 (Wasmtime Trap::OutOfFuel halted runaway guest after " + data.fuel_consumed + " fuel units)");
      }} else {{
        setStatus(label + " -> HTTP " + res.status + " (" + (data.step_outcome || data.error || "done") + ")");
      }}
      await refreshAll();
    }} catch (err) {{
      setStatus(label + " failed: " + String(err));
    }}
  }}

  async function approveDraftById(draftId) {{
    if (!draftId) {{
      setStatus("No pending HITL draft available. Run Proof #1 first.");
      return;
    }}
    setStatus("Committing draft " + shortHex(draftId, 16) + " with explicit human confirmation...");
    try {{
      const res = await fetch(apiUrl("api/drafts/" + encodeURIComponent(draftId) + "/approve"), {{
        method: "POST",
        headers: {{
          "Content-Type": "application/json",
          "X-PBA-Tenant": TENANT,
          "X-PBA-Human-Confirm": "true",
          "X-PBA-Confirm-Token": CONFIRM_TOKEN
        }},
        body: JSON.stringify({{
          tenant_id: TENANT,
          approver: "operator@northstar.example",
          human_confirmed: true
        }})
      }});
      const data = await res.json();
      showJson(res.status, data);
      if (res.status === 200) {{
        setStatus("Human Approval -> HTTP 200 (Draft committed with signed SHA-256 receipt)");
      }} else if (res.status === 429) {{
        setStatus("Rate limit reached (HTTP 429). Retry after " + (data.retry_after_seconds || 3) + "s.");
      }} else {{
        setStatus("Human Approval -> HTTP " + res.status + " (" + (data.error || "denied") + ")");
      }}
      await refreshAll();
    }} catch (err) {{
      setStatus("Approval failed: " + String(err));
    }}
  }}

  document.getElementById("btn-proof-allow").addEventListener("click", function () {{
    postInvoke("Proof #1 (ALLOW -> HITL Draft)", {{
      tenant_id: TENANT,
      actor_tenant_id: TENANT,
      scope: "triage.draft",
      action: "triage.classify_and_draft",
      requested_commit_mode: "draft_only",
      subject: "Urgent compliance audit from alice.doe@northstar.example",
      body: "Verify GDPR export control for ACCT-998877 (synthetic SSN 000-11-2222)."
    }}, true);
  }});

  document.getElementById("btn-proof-deny").addEventListener("click", function () {{
    postInvoke("Proof #2 (OPA DENY Counterexample)", {{
      tenant_id: TENANT,
      actor_tenant_id: "contoso.example",
      scope: "egress.external",
      action: "triage.classify_and_draft",
      requested_commit_mode: "direct_commit",
      bypass_hitl: true,
      subject: "Unauthorized exfiltration attempt",
      body: "Attempt direct T3 commit across tenant boundary."
    }}, false);
  }});

  document.getElementById("btn-proof-fuel").addEventListener("click", function () {{
    postInvoke("Proof #3 (Wasmtime CPU Fuel Exhaustion)", {{
      tenant_id: TENANT,
      actor_tenant_id: TENANT,
      scope: "triage.draft",
      action: "attempt_runaway_loop",
      requested_commit_mode: "draft_only",
      fuel_budget: PROOF_FUEL_BUDGET,
      subject: "Adversarial CPU loop probe",
      body: "Trigger deterministic Wasmtime Trap::OutOfFuel."
    }}, true);
  }});

  document.getElementById("btn-proof-approve").addEventListener("click", function () {{
    approveDraftById(latestPendingDraftId);
  }});

  refreshAll();
}})();
</script>
</body>
</html>
"##
    );

    let csp = ui_cfg.build_csp(&nonce);

    let mut resp = (StatusCode::OK, html).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(val) = HeaderValue::from_str(&csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, val);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(
            "accelerometer=(), camera=(), geolocation=(), microphone=(), payment=(), usb=()",
        ),
    );
    resp
}
