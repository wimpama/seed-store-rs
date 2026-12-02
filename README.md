# `seed-store-rs`

**Deterministic, capability-governed data, provenance, and retrieval-chain execution kernel for verifiable AI Agents in Rust.**

> *确定性、基于能力句柄治理的 AI Agent 事实存储、溯源与自动取数执行内核（4-Crate Rust 工作区 · 201 项离线测试全通过）。*

[![Rust CI](https://github.com/wimpama/seed-store-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/wimpama/seed-store-rs/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## Why `seed-store-rs`?

Most AI Agent frameworks store state as mutable JSON blobs and wrap tool calls in untrusted prompt strings. **`seed-store-rs`** takes a systems-engineering approach:

1. **Zero-I/O Pure Core (`seed-core`)**: Content-addressed canonical JSON (`content_hash`), three-way concurrent evolution merge (`three_way_merge`), `ContextTaint` tracking, and `AuthScope` / `EffectEnvelope` trust primitives—strictly forbidden from touching clocks, files, or sockets.
2. **Capability-Governed Append-Only Store (`seed-store`)**: Authority lives in unforgeable `WriteCap` handles minted once by `Minter` (not prompt conventions). Supports `as-of` temporal fact queries, `Exclusive` decision transitions guarded by freshness preconditions (`Expect`), chained hash heads (`Head`), and recoverable value-plane erasure.
3. **Automatic Retrieval-Chain Planner (`seed-exec`)**: `Atlas` derives multi-hop data-retrieval plans backwards from requested semantic facets over declared access patterns and foreign-key joins, returning structured `Observation` receipts alongside results.
4. **AST-Allow-Listed Drivers & Secret Vault (`seed-drivers`)**:
   - **SQLite Driver**: Uses `sqlparser` AST allow-listing (rejecting unrecognized SQL) and SQLite authorizer hooks to harvest parameterized queries into read-only, column-minimal access patterns.
   - **Secret Vault**: Guarantees by Rust types (`Secret` / `Vault` / `TrustedInput`) that credentials never leak into LLM contexts, fact planes, or audit logs.
   - **Root-Confined FS Driver**: Read-only traversal strictly bounded within the configured root directory.

---

## Workspace Architecture

```text
+-------------------------------------------------------------------+
|  seed-drivers   (rusqlite + sqlparser AST allowlist + Vault + FS) |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  seed-exec      (Atlas route planner + Executor + ValueTrace)     |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  seed-store     (Minter / WriteCap + As-Of Fact Log + MemBody)    |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  seed-core      (Pure data, SHA-256 canonical JSON, 3-way merge)  |
+-------------------------------------------------------------------+
```

| Crate | Responsibility | Key Primitives |
|---|---|---|
| [`crates/seed-core`](crates/seed-core) | Pure data layer (no I/O, no clock) | `Contract`, `PlanTemplate`, `three_way_merge`, `ContextTaint`, `AuthScope`, `ValueTrace` |
| [`crates/seed-store`](crates/seed-store) | Capability-gated append-only body & value plane | `Minter`, `WriteCap`, `MemBody`, `Asserted`, `Head`, `STORE_AGENT` |
| [`crates/seed-exec`](crates/seed-exec) | Retrieval-chain routing & deterministic executor | `Atlas`, `AccessPattern`, `FacetRef`, `Executor`, `Registry` |
| [`crates/seed-drivers`](crates/seed-drivers) | Hardened SQLite, FS & secret-isolated onboarding | `sqlparser` allow-list, `Vault`, `FsRoot`, `onboard::introspect` |

---

## Quick Start & Verification

```bash
git clone https://github.com/wimpama/seed-store-rs.git
cd seed-store-rs
cargo test --workspace
```

All **201 unit & integration tests** across the 4 crates run completely offline with zero external API keys or Docker dependencies.

---

## Author

Built by **Zixuan Tang (唐子轩)** — Senior AI Systems Architect · Founding AI Engineer (Rust + TypeScript)  
Portfolio: <https://wimpama.github.io> · GitHub: <https://github.com/wimpama> · Email: `radwimpama@gmail.com`
