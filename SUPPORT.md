<!-- SPDX-License-Identifier: Apache-2.0 -->

# Support & Security Posture

## Scope of This Reference Model

`holon-reference/` is the open-source, clean-room **PBA Holon Kernel MVP v0.1-alpha ("The Bag")** licensed under Apache-2.0. It provides a self-contained, single-container demonstration of:

- Canonical Molecular Worker contract (`wit/pba-molecular-v1/world.wit`)
- Deny-by-default OPA Rego policy governance (`policy/core.rego`)
- Wasmtime sandbox execution with strict CPU fuel metering and zero ambient host capabilities
- Human-in-the-loop (HITL) `Draft -> Confirm` commitment state machine for Tier 3 (`T3`) effects
- Tamper-evident System 3* metadata-only evidence ledger (SHA-256 hash chain + Ed25519 receipts + zero PII echo)
- Swappable UPM `StateStorePort` adapters (Tier 0 SQLite WAL and Tier 1 PostgreSQL 16/17 `FORCE ROW LEVEL SECURITY`)

## Clean-Room & Synthetic Data Guarantee

All fixtures, domains, actors, and sample payloads in this reference model are synthetic and use RFC 2606 `.example` domains (such as `northstar.example` and `acme.example`). Do not submit real regulated PII, PHI, financial credentials, or production secrets into an unhardened local demo container.

## Production Hardening Checklist

Before operating a derivative deployment in production:

1. Terminate TLS/mTLS at your ingress boundary and bind operator identity (OIDC/mTLS) to the human approval endpoint (`POST /api/drafts/:id/approve`).
2. Supply a persistent, KMS/Vault-backed Ed25519 signing key via your secret manager instead of an ephemeral container startup key.
3. Run PostgreSQL 16+ over TLS with `FORCE ROW LEVEL SECURITY` using the `NOBYPASSRLS` application role (`holon_app`).
4. Pin immutable OCI image digests and verify SBOM/provenance attestations before promotion.

## Reporting Security Issues

Report suspected security vulnerabilities in the Holon Kernel reference model via the security contact published at `https://purposebuiltautomation.com` or open a private security advisory on the upstream repository. Never publish live credentials or exploit proofs against third-party systems.
