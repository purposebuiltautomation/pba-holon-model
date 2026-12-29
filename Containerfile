# SPDX-License-Identifier: Apache-2.0
# Multi-stage single-container build for PBA Holon Kernel MVP v0.1-alpha ("The Bag")
# Compiles BOTH guest .wasm worker and Rust host kernel into <100 MB non-root image
# using locked dependencies (`--locked`, W4).

FROM docker.io/library/rust:1-bookworm AS builder

WORKDIR /src

RUN rustup target add wasm32-unknown-unknown

COPY Cargo.toml Cargo.lock ./
COPY wit ./wit
COPY policy ./policy
COPY migrations ./migrations
COPY crates ./crates

# 1. Build sandboxed WebAssembly guest worker (zero ambient WASI imports)
RUN cargo build --locked --release --target wasm32-unknown-unknown -p pba-holon-worker-triage

# 2. Run full Rust unit + Wasmtime + security regression tests against compiled .wasm module
RUN cargo test --locked --workspace

# 3. Build stripped release host kernel binary
RUN cargo build --locked --release -p pba-holon-kernel

# 4. Prepare writable non-root SQLite WAL directory (UID/GID 65532)
RUN mkdir -p /tmp/holon-data && chown 65532:65532 /tmp/holon-data

FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

LABEL org.opencontainers.image.title="PBA Holon Kernel MVP (The Bag)" \
      org.opencontainers.image.version="0.1.0-alpha" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Single-container sovereign automation kernel with Wasmtime sandbox, OPA policy gate, HITL Draft->Confirm, and System 3* SHA-256 ledger."

WORKDIR /app

COPY --from=builder /src/target/release/pba-holon-kernel /app/pba-holon-kernel
COPY --from=builder /src/target/wasm32-unknown-unknown/release/pba_holon_worker_triage.wasm /app/pba_holon_worker_triage.wasm
COPY --from=builder /src/policy/core.rego /app/policy/core.rego
COPY --from=builder /src/migrations/001_holon_rls.sql /app/migrations/001_holon_rls.sql
COPY --from=builder --chown=65532:65532 /tmp/holon-data /data

USER 65532:65532

ENV PBA_BIND_ADDR=0.0.0.0 \
    PBA_PORT=8080 \
    PBA_STORE_BACKEND=sqlite \
    PBA_SQLITE_PATH=/data/holon.db \
    PBA_WORKER_WASM_PATH=/app/pba_holon_worker_triage.wasm \
    PBA_FUEL_BUDGET=5000000 \
    PBA_ALLOW_FUEL_PROBE=false \
    PBA_PUBLIC_SANDBOX=false \
    PBA_TRUST_CF_CONNECTING_IP=false \
    PBA_RATE_LIMIT_PER_MIN=20 \
    PBA_MAX_DEMO_RECEIPTS=500

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=3s --retries=3 \
    CMD ["/app/pba-holon-kernel", "--healthcheck"]

ENTRYPOINT ["/app/pba-holon-kernel"]
