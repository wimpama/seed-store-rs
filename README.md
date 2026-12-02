# `seed-store-rs`

**Deterministic, capability-governed data, provenance, and retrieval-chain execution kernel for verifiable AI Agents in Rust.**

> *确定性、基于能力句柄治理的 AI Agent 事实存储、三态回执、编译热路径与证据门禁内核（4-Crate Rust 工作区 · 205 项离线测试全通过）。*

[![Rust CI](https://github.com/wimpama/seed-store-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/wimpama/seed-store-rs/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## Why `seed-store-rs`?

Most AI Agent frameworks store state as mutable JSON blobs, paste API keys into environment variables reachable by tool runners, treat network timeouts as simple `Err` retries, and rely on system prompts to defend against prompt injection. **`seed-store-rs`** replaces prompt conventions with kernel-enforced Rust invariants across four core runtime problems:

1. **Capabilities & Information-Flow Guard (Object-Capability / CaMeL-style Defense)**
   - Authority lives in unforgeable `WriteCap` handles minted once by `Minter`—never in prompt text.
   - `Vault` + `TrustedInput::from_human` ensures secrets can only enter via human capability handles and are replaced by opaque `SecretId` references everywhere else (`Debug` redacts to `<redacted>`).
   - `ContextTaint` (`Clean < Data < Control`) blocks untrusted external content from steering control-flow mutations, while `AuthScope` binds execution to exact resource revisions, coarse-grained input features, and effect envelopes (`allow_irreversible`, `allow_visible_to_others`).
   - `SqliteSource` parses SQL through a strict `sqlparser` AST allow-list (`SELECT` with whitelisted predicates only) and hardens connections via SQLite read-only flags and authorizer hooks.

2. **Unified Tri-State Outcomes, OCC Preconditions & Crash Replay**
   - Unify results into `Outcome::{Succeeded, Failed, Unconfirmed}`: when a non-observable mutating call times out during execution, it is recorded as `Unconfirmed`, blocking dangerous blind retries; fact-plane projection strips raw error strings so echoed user data never leaks.
   - `Exclusive` decisions require `Expect` optimistic concurrency preconditions and declared `Transition` rules, rejecting stale writers (`ExpectationFailed`) and illegal state jumps (`TransitionDenied`), while `(agent, activity)` keys enforce exactly-once idempotency (`DuplicateActivity`) with full `as-of` historical replay and 3-stage recoverable value-plane erasure.

3. **AI as Compiler, Not Interpreter (Compiled Deterministic Hotpaths)**
   - `Atlas` compiles declarative parameterized data sources (`SqliteSource::harvest`, `FsRoot`) and foreign-key joins into content-addressed `PlanTemplate` DAGs persisted in `MemBody`.
   - Repeated requests resolve the verified plan by its SHA-256 `Hash` and run deterministically through `Executor::run_reads` with zero LLM calls and structured `Receipt` provenance.

4. **Independent Verifiers & Scoped Evidence Invalidation**
   - `Version` & `Consistency` checks refuse to lie: equal weak versions (`mtime+size`) or `Consistency::Eventual` reads return `Check::Recheck` instead of `Check::Holds`, and manifests inherit the weakest entry.
   - `CommitIntent::still_valid` + `Receipt::may_invalidate` expire approvals whenever underlying read sets drift or deadlines pass; `HumanSignal::may_relax_gates` restricts privilege relaxation strictly to explicit human confirmation, and `MemBody` rejects forged observations pointing at another agent's execution (`EvidenceNotOwned`).

---

## Run the 4 End-to-End Demos (Zero API Keys, 100% Offline)

Every pillar ships as a self-contained runnable example using zero external LLM keys or network services:

```bash
# 1. Vault redaction, Control/Data taint isolation, AuthScope & CommitIntent checks, SQLite AST allow-list
cargo run -p seed-drivers --example 01_capability_taint_guard

# 2. Tri-state Outcome::Unconfirmed + redaction, Exclusive OCC preconditions, DuplicateActivity, as-of replay & erasure
cargo run -p seed-drivers --example 02_tristate_receipt_replay

# 3. Cold-path Atlas multi-hop planning -> SHA-256 content-addressed PlanTemplate -> zero-LLM hotpath reuse
cargo run -p seed-drivers --example 03_compiled_hotpath

# 4. Honest Version::Weak / Eventual checks, Receipt drift invalidation, explicit-only gate relaxation & EvidenceNotOwned
cargo run -p seed-drivers --example 04_scoped_evidence_gate
```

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
| [`crates/seed-core`](crates/seed-core) | Pure data layer (no I/O, no clock) | `Contract`, `PlanTemplate`, `Outcome`, `Receipt`, `three_way_merge`, `ContextTaint`, `AuthScope`, `CommitIntent`, `ValueTrace` |
| [`crates/seed-store`](crates/seed-store) | Capability-gated append-only body & value plane | `Minter`, `WriteCap`, `MemBody`, `Asserted`, `Head`, `STORE_AGENT` |
| [`crates/seed-exec`](crates/seed-exec) | Retrieval-chain routing & deterministic executor | `Atlas`, `AccessPattern`, `FacetRef`, `Executor`, `Registry` |
| [`crates/seed-drivers`](crates/seed-drivers) | Hardened SQLite, FS & secret-isolated onboarding | `sqlparser` allow-list, `Vault`, `TrustedInput`, `FsRoot`, `onboard::introspect` |

---

## Quick Start & Verification

```bash
git clone https://github.com/wimpama/seed-store-rs.git
cd seed-store-rs
cargo test --workspace
```

All **205 unit & integration tests** and all runnable examples across the 4 crates execute completely offline with zero external API keys or Docker dependencies.

---

## Author

Built by **Zixuan Tang (唐子轩)** — Senior AI Systems Architect · Founding AI Engineer (Rust + TypeScript)  
Portfolio: <https://wimpama.github.io> · GitHub: <https://github.com/wimpama> · Email: `radwimpama@gmail.com`
