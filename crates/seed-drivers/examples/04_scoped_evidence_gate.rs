//! Run: cargo run -p seed-drivers --example 04_scoped_evidence_gate
//!
//! Pillar 4: Independent Verifiers, Scoped Evidence Invalidation & Mechanical Gates.
//!
//! Demonstrates how to stop agents from grading their own homework with stale proofs:
//! 1. Honest `Version` & `Consistency` checks: weak metadata (mtime+size) or `Eventual` reads
//!    never claim `Check::Holds`; a manifest inherits the weakest version among its entries.
//! 2. Scoped read-sets (`CommitIntent::still_valid` + `Receipt::may_invalidate`):
//!    when a subsequent write changes the observed version, prior approval evidence expires.
//! 3. Explicit-only gate relaxation (`HumanSignal::may_relax_gates`) & anti-forged provenance
//!    (`TransactError::EvidenceNotOwned`): silent acceptance never relaxes security gates, and
//!    models cannot claim `Evidence::Observed` over another runtime's execution stream.

use seed_core::*;
use seed_store::{Body, MemBody, TransactError};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

fn main() {
    let key = TraceKey::new([19; 32]);
    let digest = |s: &str| locator_digest(s, &key);

    println!("=== 1. Honest Version Strength & Consistency ===");
    let strong_v1 = Version::Strong(digest("etag=v1"));
    let strong_v2 = Version::Strong(digest("etag=v2"));
    let weak_same = Version::Weak(digest("mtime=100,size=512"));

    assert_eq!(strong_v1.check(&strong_v1), Check::Holds);
    assert_eq!(strong_v1.check(&strong_v2), Check::Changed);
    // Weak versions (e.g. mtime+size) can suffer same-second writes; equal != Holds.
    assert_eq!(weak_same.check(&weak_same), Check::Recheck);

    // Manifest composes strength conservatively: 1 Strong + 1 Weak => Weak.
    let manifest = BTreeMap::from([
        (digest("schema.sql"), strong_v1.clone()),
        (digest("notes.txt"), weak_same.clone()),
    ]);
    let composed = Version::compose(&manifest, &key);
    assert!(matches!(composed, Version::Weak(_)));

    // Reading via an eventually consistent replica downgrades Holds -> Recheck.
    let obs_strong = Observation {
        slot: "ledger".into(),
        target: Target::Item {
            item: digest("acct-42"),
            version: strong_v1.clone(),
        },
        consistency: Consistency::Strong,
    };
    let obs_eventual = Observation {
        consistency: Consistency::Eventual,
        ..obs_strong.clone()
    };
    assert_eq!(obs_strong.check(&obs_strong), Check::Holds);
    assert_eq!(obs_strong.check(&obs_eventual), Check::Recheck);
    println!("  [PASS]    Strong/Strong -> Holds; Weak/Weak -> Recheck; Eventual -> Recheck");
    println!("  [PASS]    Mixed manifest downgraded to weak version -> {composed:?}");

    println!("\n=== 2. Scoped Evidence Invalidation on Drift ===");
    let intent = CommitIntent {
        commit: Hash::sha256(b"ledger.apply_batch"),
        implementation: Hash::sha256(b"apply_batch_v1"),
        bindings: Bindings::default(),
        draft: digest("batch-001"),
        reads: BTreeMap::from([("acct".to_string(), obs_strong.clone())]),
        goal: EntityId::name("goal.reconcile").unwrap(),
        not_after: Instant(2_000),
    };

    let current_before = BTreeMap::from([("acct".to_string(), obs_strong.clone())]);
    assert!(intent.still_valid(&current_before, Instant(1_500)));

    // Another transaction mutates acct-42 to strong_v2 and emits a Receipt.
    let mutation_receipt = Receipt {
        observed: vec![],
        changed: BTreeMap::from([(
            "ledger".to_string(),
            Changes::Known(BTreeMap::from([(digest("acct-42"), strong_v2.clone())])),
        )]),
    };
    assert!(mutation_receipt.may_invalidate(&obs_strong));

    let obs_drifted = Observation {
        slot: "ledger".into(),
        target: Target::Item {
            item: digest("acct-42"),
            version: strong_v2,
        },
        consistency: Consistency::Strong,
    };
    let current_after = BTreeMap::from([("acct".to_string(), obs_drifted)]);
    assert!(!intent.still_valid(&current_after, Instant(1_500)));
    assert!(!intent.still_valid(&current_before, Instant(2_500)));
    println!("  [BLOCKED] Mutation Receipt invalidated prior read-set -> still_valid = false");
    println!("  [BLOCKED] Expired deadline invalidated CommitIntent      -> still_valid = false");

    println!("\n=== 3. Explicit-Only Gate Relaxation & Anti-Forged Observation ===");
    assert!(!HumanSignal::Accepted.may_relax_gates());
    assert!(!HumanSignal::Ignored.may_relax_gates());
    assert!(HumanSignal::Verified.may_relax_gates());
    assert!(HumanSignal::AuditPassed.may_relax_gates());
    println!(
        "  [PASS]    Implicit Accepted/Ignored may_relax_gates=false; Explicit Verified/AuditPassed=true"
    );

    let tick = AtomicU64::new(10_000);
    let (body, minter) = MemBody::new(NodeId::new("verifier-node").unwrap(), move || {
        Instant(tick.fetch_add(1, Ordering::SeqCst))
    });
    let gov = minter
        .governor(EntityId::agent("program/verifier").unwrap())
        .unwrap();
    let runtime_cap = minter
        .writer(EntityId::agent("program/executor").unwrap())
        .unwrap();
    let model_cap = minter
        .writer(EntityId::agent("model/self-grader").unwrap())
        .unwrap();

    let status_attr = AttrId::new("verify/status").unwrap();
    let def = AttrDef {
        ident: status_attr.clone(),
        value_type: ValueType::Str,
        cardinality: Cardinality::One,
        writable_by: WritePolicy::Anyone,
        doc: "Verification status".into(),
        transitions: None,
    };
    let h = body.put_content(&gov, &def).unwrap();
    let mut def_tx = TxDraft {
        bundles: vec![Bundle {
            evidence: Evidence::Declared,
            claims: vec![Claim::assert(
                status_attr.entity(),
                AttrId::new(seed_store::attrs::DEF).unwrap(),
                Value::Hash(h),
            )],
        }],
        ..TxDraft::default()
    };
    def_tx.expect = vec![Expect {
        e: status_attr.entity(),
        a: AttrId::new(seed_store::attrs::DEF).unwrap(),
        value: None,
    }];
    body.transact(&gov, def_tx).unwrap();

    // Executor owns exec_stream; self-grading model tries to cite Evidence::Observed { execution: exec_stream }.
    let exec_stream = body.open_stream(&runtime_cap).unwrap();
    let forged_observation = TxDraft {
        bundles: vec![Bundle {
            evidence: Evidence::Observed {
                execution: exec_stream.clone(),
            },
            claims: vec![Claim::assert(
                EntityId::name("task.42").unwrap(),
                status_attr.clone(),
                Value::Str("passed".into()),
            )],
        }],
        ..TxDraft::default()
    };
    let err = body.transact(&model_cap, forged_observation).unwrap_err();
    assert_eq!(err, TransactError::EvidenceNotOwned(exec_stream));
    println!("  [BLOCKED] Model claiming Observed evidence over executor stream -> EvidenceNotOwned");
}
