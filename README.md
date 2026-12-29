<!-- SPDX-License-Identifier: Apache-2.0 -->

# PBA Holon Kernel MVP v0.1-alpha ("The Bag")

A portable, take-anywhere, single-container sovereign automation kernel built in Rust and WebAssembly. Run the complete 5-step governed execution path on any laptop, air-gapped server, or cluster in under 5 seconds.

## 5-Second Quickstart (Tier 0: Single Container + SQLite WAL)

```bash
# Build the <100 MB non-root single container (compiles guest .wasm + Rust host kernel)
podman build -t localhost/pba-holon-model:v0.1-alpha holon-reference/

# Boot The Bag locally (<5s startup, <250 MB RAM, zero external dependencies)
# Note: PBA_ALLOW_FUEL_PROBE defaults to false in production; enable for interactive Proof #3 demo
podman run --rm -p 127.0.0.1:8080:8080 -e PBA_ALLOW_FUEL_PROBE=true localhost/pba-holon-model:v0.1-alpha
```

Open `http://127.0.0.1:8080/` in your browser (desktop or mobile) to exercise all 4 interactive 1-click falsifiable proofs, or run the Tier 1 PostgreSQL `FORCE ROW LEVEL SECURITY` profile:

```bash
podman compose -f holon-reference/compose.yaml --profile postgres up --build
```

## Diagram 02: The 5-Step Governed Execution Path

Every consequential operation flows through one invariant molecular path:

```text
[1. Invocation] -> [2. OPA Policy Gate] -> [3. Wasmtime Sandbox] -> [4. Controller / HITL Gate] -> [5. System 3* SHA-256 Receipt]
```

1. **Invocation (`WorkerInvocation`):** Typed request carrying `tenant_id`, `actor_tenant_id`, `scope`, `action`, `requested_commit_mode`, and W3C `traceparent` via HTTP UI (`POST /api/invoke`) or JSON-RPC 2.0 MCP (`POST /mcp`).
2. **OPA Policy Gate (`policy/core.rego`):** Deny-by-default rules evaluated deterministically in-process with exact Rego parity and pinned `policy_sha256`. Blocks unauthorized scopes (`egress.external`), cross-tenant mismatches, and unapproved `T3` direct commits (`HTTP 403`).
3. **Wasmtime Sandbox (`pba-holon-worker-triage.wasm`):** Compiled WebAssembly guest with **zero ambient filesystem, network, clock, or environment imports**. Executes with deterministic CPU fuel metering (`consume_fuel(true)`) and strict memory caps (`16 MiB`). An adversarial `attempt_runaway_loop` action deterministically triggers `Trap::OutOfFuel` (`HTTP 422`).
4. **Controller / HITL Gate (`Draft -> Confirm`):** Tier 3 (`T3`) worker proposals persist in `draft_pending_human` state. AI agents and MCP tools can propose and inspect, but NEVER commit externally. Only explicit human confirmation (`POST /api/drafts/:id/approve` with `X-PBA-Human-Confirm: true`) transitions a draft to `committed`.
5. **Metadata-Only System 3\* Receipt:** Every step appends a hash-chained, Ed25519-signed `ObservabilityEvent` (`traceparent`, `fuel_consumed`, `policy_decision`, `receipt_sha256`, `zero_pii_echo: true`) while redacting and excluding all raw payloads and PII.

## RFD-001 Architecture Matrix: VSM Systems 1-5 x UPM x WASI 0.2/WIT x HITL

| VSM Layer | Role in The Holon Kernel | UPM Primitives | WASI 0.2 / WIT & Runtime Binding |
| --- | --- | --- | --- |
| **System 1 (Operations)** | Sandboxed `.wasm` molecular workers (`pba-holon-worker-triage`) performing bounded domain classification & proposal drafting | `Capability`, `Artifact` | `wit/pba-molecular-v1/world.wit` (`world pba-worker`), Wasmtime linear memory + `consume_fuel(true)` |
| **System 2 (Coordination)** | Typed ingress, W3C `traceparent` propagation, idempotent attempt identity, JSON-RPC 2.0 MCP & responsive UI projections | `Entity`, `Scope`, `Relationship` | `pba:molecular/types@1.0.0` (`worker-invocation`, `worker-result`), `POST /mcp`, `GET /` |
| **System 3 (Control)** | Host kernel controller owning policy admission, fuel/memory budgets, `StateStorePort` persistence, and HITL `Draft -> Confirm` commitment | `Policy`, `Event` | `policy/core.rego`, `StateStorePort` (SQLite WAL <-> Postgres 16/17 `FORCE RLS`) |
| **System 3\* (Audit)** | Append-only, tamper-evident metadata-only evidence ledger with SHA-256 hash chain, Ed25519 signatures, and strict zero-PII-echo invariant | `Observation`, `Artifact` | `pba:molecular/ports@1.0.0` (`obs-emit`, `artifact-store`), `holon_observability_events` |
| **System 4 (Adaptation)** | Clean-room Copier tool scaffold (`templates/pba-tool-copier/`) and swappable adapters validated by the UPM Replacement Test | `Capability`, `Relationship` | `copier.yml` starter `.wasm` + Rego bundle; `PBA_STORE_BACKEND=sqlite\|postgres` |
| **System 5 (Identity & Ethos)** | Non-delegable human authority over `T3` external commitments and strict clean-room Apache-2.0 sovereignty boundary | `Policy`, `Entity` | `DENY_T3_DIRECT_COMMIT_FORBIDDEN`, `X-PBA-Human-Confirm`, `scripts/export_clean_room.py` |

## UPM Adapter Replacement Test (`SQLite -> PostgreSQL FORCE RLS`)

The exact same `.wasm` worker binary and host kernel execute unchanged across persistence tiers:

| Tier | Env Configuration | Isolation Mechanism | Footprint |
| --- | --- | --- | --- |
| **Tier 0 (Portable Bag)** | `PBA_STORE_BACKEND=sqlite` (default) | Embedded SQLite WAL + tenant-scoped queries | Single container, `<100 MB` image, `<5s` boot, `<250 MB` RAM |
| **Tier 1 (Multi-Tenant Cluster)** | `PBA_STORE_BACKEND=postgres` + `PBA_DATABASE_URL` | PostgreSQL 16/17 `FORCE ROW LEVEL SECURITY` + `NOBYPASSRLS` role + transaction-local `set_config('app.tenant_id', $1, true)` | Kernel + `postgres:17-alpine` (`migrations/001_holon_rls.sql`) |

## HTTP & MCP Endpoints

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/` | `GET` | Strict-CSP (per-request nonce, zero `innerHTML`) mobile-first zero-overflow Workbench UI |
| `/healthz` | `GET` | Kernel health, store backend, RLS flag, Wasm & Policy SHA-256 digests, Ed25519 pubkey |
| `/api/invoke` | `POST` | Execute full Diagram 02 pipeline (`200` draft created, `403` OPA deny, `422` Wasmtime fuel kill) |
| `/api/drafts` | `GET` | List tenant HITL drafts (`?tenant_id=northstar.example`) |
| `/api/drafts/{id}/approve` | `POST` | Human-only `Draft -> Confirm` commitment (requires `X-PBA-Human-Confirm: true`) |
| `/api/ledger` | `GET` | List tamper-evident metadata-only System 3* `ObservabilityEvent` receipts |
| `/mcp` | `POST` | JSON-RPC 2.0 MCP server (`initialize`, `tools/list`, `tools/call`; read & propose only) |

## Reverse-Proxy Subpath & Public Sandbox Hardening

The workbench uses subpath-safe relative API URLs (`./api/...`) and optional `PBA_BASE_PATH` mounting so the exact same container serves identically at `http://127.0.0.1:8080/` and behind a reverse proxy subpath such as `https://sandbox.example/holon/` (with or without `stripPrefix`).

| Variable | Default | Purpose |
| --- | --- | --- |
| `PBA_BASE_PATH` | `""` | Optional mounted URL prefix (e.g. `/holon`); redirects `GET /holon` to `/holon/` and serves both `/` and `/holon/*` |
| `PBA_PUBLIC_ORIGIN` | `""` | Exact public origin (e.g. `https://sandbox.example`); wildcards `*` are rejected fail-closed |
| `PBA_ALLOWED_HOSTS` | loopback only | Comma-separated additional allowed `Host` headers (wildcards `*` forbidden) |
| `PBA_TRUSTED_PROXIES` | `""` (trust none) | Comma-separated proxy IPs/CIDRs (e.g. `127.0.0.1,192.0.2.0/24`); gates `X-Forwarded-For` and `X-Forwarded-Proto` (wildcards `0.0.0.0/0` and `::/0` forbidden) |
| `PBA_TRUST_CF_CONNECTING_IP` | `false` | Explicit opt-in to honor single `CF-Connecting-IP` header from a verified `PBA_TRUSTED_PROXIES` peer |
| `PBA_RATE_LIMIT_PER_MIN` | `20` | Bounded per-IP/per-IPv6-`/64` token bucket for mutation `POST` endpoints (`429` + `Retry-After`, max 4096 tracked buckets) |
| `PBA_GLOBAL_RATE_LIMIT_PER_MIN` | `120` (sandbox) / `600` | Global aggregate mutation `POST` rate limit across all clients |
| `PBA_PUBLIC_SANDBOX` | `false` | SQLite-only bounded public demo mode: 16 MiB `max_page_count`, 4 MiB WAL cap, 4 KiB body / 16 KiB artifact cap, atomic epoch rotation + `wal_checkpoint(TRUNCATE)`, forced time-bounded HMAC CSRF, and `<=100,000` fuel cap on `attempt_runaway_loop` |
| `PBA_MAX_DEMO_RECEIPTS` | `500` | Row ceiling for atomic epoch rotation when `PBA_PUBLIC_SANDBOX=true` (preserves unbroken GENESIS hash chain) |
| `PBA_ALLOW_FUEL_PROBE` | `false` | Fail-closed production default (`403 DENY_FUEL_PROBE_DISABLED`); set `true` only for interactive demo/sandbox instances |
| `PBA_UMAMI_SCRIPT_URL` / `PBA_UMAMI_WEBSITE_ID` | unset | Optional privacy-respecting Umami analytics tag (disabled by default; nonce-authenticated CSP when both are set) |

## Verification & Clean-Room Linter

```bash
# Run OPA policy tests
opa test holon-reference/policy/

# Run Rust host + Wasmtime integration tests
cargo test --manifest-path holon-reference/Cargo.toml

# Verify clean-room Apache-2.0 boundary (0 secrets, 0 personal domains, 0 em-dashes, 100% SPDX)
python3 holon-reference/scripts/export_clean_room.py --verify
```
