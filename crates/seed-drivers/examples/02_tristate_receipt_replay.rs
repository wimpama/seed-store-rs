//! Run: cargo run -p seed-drivers --example 02_tristate_receipt_replay
//!
//! Pillar 2: Unified Receipts, Tri-State Outcomes, OCC Decisions, and Temporal Replay.
//!
//! Demonstrates how to prevent silent double-writes and state corruption when an agent executes
//! long-running or failure-prone tool calls:
//! 1. `Outcome::{Succeeded, Failed, Unconfirmed}`: network timeouts on mutating contracts with
//!    `failure_observable = false` classify as `Unconfirmed` (never blind `Failed`), and projecting
//!    to the fact plane strips raw handler error text so echoed user data cannot leak.
//! 2. `Exclusive` state machine + `Expect` OCC preconditions + `DuplicateActivity` idempotency:
//!    missing preconditions, stale concurrent writers, illegal transitions, and crash-recovery
//!    replays are caught structurally by the append-only log.
//! 3. `as-of` deterministic historical queries and 3-stage value-plane erasure (`erase_begin` /
//!    `erase_finish`).

use seed_core::*;
use seed_store::{Body, MemBody, TransactError, ValueRead};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

fn main() {
    let tick = AtomicU64::new(1_763_400_100_000);
    let (body, minter) = MemBody::new(NodeId::new("exec-node").unwrap(), move || {
        Instant(tick.fetch_add(1, Ordering::SeqCst))
    });

    let human = EntityId::agent("human/operator").unwrap();
    let worker = EntityId::agent("program/payment-worker").unwrap();
    let stale_worker = EntityId::agent("program/stale-worker").unwrap();

    let gov = minter.governor(worker.clone()).unwrap();
    let worker_cap = minter.writer(worker.clone()).unwrap();
    let stale_cap = minter.writer(stale_worker.clone()).unwrap();
    let human_cap = minter.writer(human).unwrap();

    println!("=== 1. Tri-State Outcome & Fact-Plane Redaction ===");
    let charge_contract = Contract {
        protocol: ProtocolId::new("billing.charge_card").unwrap(),
        interface: Interface {
            inputs: vec![Field::required("order_id", TypeShape::String)],
            outputs: vec![],
        },
        needs: vec![ResourceNeed {
            slot: "gateway".into(),
            kind: "net.http".into(),
            access: Access::Mutate,
        }],
        idempotency: Idempotency::Keyed { ttl_secs: Some(3600) },
        // Network timeout on an HTTP POST means side-effect state is unobservable.
        failure_observable: false,
        errors: vec![ErrorDecl {
            code: "rate_limited".into(),
            phase: Phase::Process,
        }],
        reversibility: Reversibility::Irreversible,
        visible_to_others: true,
    };

    // Timeout during Phase::Process with raw error echoing sensitive user email + undeclared code.
    let raw_failure = Failure {
        phase: Phase::Process,
        code: "gateway_timeout_504".into(),
        message: "upstream timeout while charging alice@corp.com token=tok_secret".into(),
    };
    let outcome: Outcome<serde_json::Value> =
        Outcome::from_failure(&charge_contract, raw_failure, false);
    assert_eq!(outcome.kind(), OutcomeKind::Unconfirmed);
    assert!(matches!(
        outcome,
        Outcome::Unconfirmed {
            cause: UnconfirmedCause::UnobservableFailure,
            ..
        }
    ));

    // Project to the fact plane: raw error text is stripped, undeclared error code becomes Undeclared.
    let fact_projection = outcome.summarize(&charge_contract, |_| Hash::sha256(b"unused"));
    let fact_json = serde_json::to_string(&fact_projection).unwrap();
    assert!(!fact_json.contains("alice@corp.com"));
    assert!(!fact_json.contains("tok_secret"));
    assert!(matches!(
        fact_projection,
        Outcome::Unconfirmed {
            cause: UnconfirmedCause::UnobservableFailure,
            detail: Some(FailureSummary {
                phase: Phase::Process,
                code: ErrorCode::Undeclared,
            }),
        }
    ));
    println!("  [PASS]    HTTP write timeout -> Outcome::Unconfirmed(UnobservableFailure)");
    println!("  [PASS]    Fact-plane projection redacted raw message -> {fact_json}");

    println!("\n=== 2. Exclusive State Machine, Expect OCC & Activity Idempotency ===");
    let order_state = AttrId::new("order/state").unwrap();
    let pending = Value::Kw(Keyword::new("pending").unwrap());
    let charged = Value::Kw(Keyword::new("charged").unwrap());
    let refunded = Value::Kw(Keyword::new("refunded").unwrap());

    let state_def = AttrDef {
        ident: order_state.clone(),
        value_type: ValueType::Kw,
        cardinality: Cardinality::Exclusive,
        writable_by: WritePolicy::Kinds(BTreeSet::from([AgentKind::Human, AgentKind::Program])),
        doc: "Exclusive payment lifecycle".into(),
        transitions: Some(vec![
            Transition {
                from: Pattern::Absent,
                to: Pattern::Is(pending.clone()),
                by: WritePolicy::Anyone,
            },
            Transition {
                from: Pattern::Is(pending.clone()),
                to: Pattern::Is(charged.clone()),
                by: WritePolicy::Anyone,
            },
            Transition {
                from: Pattern::Is(charged.clone()),
                to: Pattern::Is(refunded.clone()),
                by: WritePolicy::Kinds(BTreeSet::from([AgentKind::Human])),
            },
        ]),
    };

    let def_hash = body.put_content(&gov, &state_def).unwrap();
    let mut def_tx = TxDraft {
        bundles: vec![Bundle {
            evidence: Evidence::Declared,
            claims: vec![Claim::assert(
                order_state.entity(),
                AttrId::new(seed_store::attrs::DEF).unwrap(),
                Value::Hash(def_hash),
            )],
        }],
        ..TxDraft::default()
    };
    def_tx.expect = vec![Expect {
        e: order_state.entity(),
        a: AttrId::new(seed_store::attrs::DEF).unwrap(),
        value: None,
    }];
    body.transact(&gov, def_tx).unwrap();

    let order_entity = EntityId::name("order.8842").unwrap();
    let act_stream = body.open_stream(&worker_cap).unwrap();
    let activity_key = match &act_stream {
        EntityId::Minted(m) => EntityId::Minted(m.child("charge-step").unwrap()),
        _ => unreachable!(),
    };

    // Guard A: Writing an Exclusive attribute without Expect is rejected.
    let no_expect = TxDraft {
        bundles: vec![Bundle {
            evidence: Evidence::Declared,
            claims: vec![Claim::assert(
                order_entity.clone(),
                order_state.clone(),
                pending.clone(),
            )],
        }],
        ..TxDraft::default()
    };
    assert_eq!(
        body.transact(&worker_cap, no_expect),
        Err(TransactError::ExclusiveWithoutExpect {
            e: order_entity.clone(),
            a: order_state.clone(),
        })
    );
    println!("  [BLOCKED] Exclusive write without Expect -> ExclusiveWithoutExpect");

    // Step 1: Absent -> pending
    let tx_pending = body
        .transact(
            &worker_cap,
            TxDraft {
                expect: vec![Expect {
                    e: order_entity.clone(),
                    a: order_state.clone(),
                    value: None,
                }],
                bundles: vec![Bundle {
                    evidence: Evidence::Declared,
                    claims: vec![Claim::assert(
                        order_entity.clone(),
                        order_state.clone(),
                        pending.clone(),
                    )],
                }],
                ..TxDraft::default()
            },
        )
        .unwrap();

    // Guard B: Illegal transition jump (pending -> refunded) rejected even for human.
    let illegal_jump = body.transact(
        &human_cap,
        TxDraft {
            expect: vec![Expect {
                e: order_entity.clone(),
                a: order_state.clone(),
                value: Some(pending.clone()),
            }],
            bundles: vec![Bundle {
                evidence: Evidence::Declared,
                claims: vec![Claim::assert(
                    order_entity.clone(),
                    order_state.clone(),
                    refunded.clone(),
                )],
            }],
            ..TxDraft::default()
        },
    );
    assert!(matches!(
        illegal_jump,
        Err(TransactError::TransitionDenied { .. })
    ));
    println!("  [BLOCKED] Illegal state jump pending -> refunded -> TransitionDenied");

    // Step 2: pending -> charged with idempotency key (`activity_key`).
    let charge_draft = TxDraft {
        activity: Some(activity_key.clone()),
        expect: vec![Expect {
            e: order_entity.clone(),
            a: order_state.clone(),
            value: Some(pending.clone()),
        }],
        bundles: vec![Bundle {
            evidence: Evidence::Declared,
            claims: vec![Claim::assert(
                order_entity.clone(),
                order_state.clone(),
                charged.clone(),
            )],
        }],
        ..TxDraft::default()
    };
    let tx_charged = body.transact(&worker_cap, charge_draft.clone()).unwrap();

    // Guard C: Crash-recovery replay of the same `(agent, activity)` returns DuplicateActivity.
    let replay_err = body.transact(&worker_cap, charge_draft).unwrap_err();
    assert_eq!(
        replay_err,
        TransactError::DuplicateActivity {
            existing: tx_charged.id
        }
    );
    println!(
        "  [BLOCKED] Crash-recovery replay with same activity key -> DuplicateActivity({:?})",
        tx_charged.id
    );

    // Guard D: Concurrent stale writer holding old Expect(pending) gets ExpectationFailed with current value.
    let stale_err = body
        .transact(
            &stale_cap,
            TxDraft {
                expect: vec![Expect {
                    e: order_entity.clone(),
                    a: order_state.clone(),
                    value: Some(pending.clone()),
                }],
                bundles: vec![Bundle {
                    evidence: Evidence::Declared,
                    claims: vec![Claim::assert(
                        order_entity.clone(),
                        order_state.clone(),
                        charged.clone(),
                    )],
                }],
                ..TxDraft::default()
            },
        )
        .unwrap_err();
    assert_eq!(
        stale_err,
        TransactError::ExpectationFailed {
            e: order_entity.clone(),
            a: order_state.clone(),
            current: Some(charged.clone()),
        }
    );
    println!("  [BLOCKED] Concurrent stale writer -> ExpectationFailed(current=charged)");

    println!("\n=== 3. As-Of Temporal Replay & 3-Stage Value-Plane Erasure ===");
    let at_pending = body
        .exclusive(tx_pending.id, &order_entity, &order_state)
        .unwrap()
        .unwrap();
    let at_charged = body
        .exclusive(tx_charged.id, &order_entity, &order_state)
        .unwrap()
        .unwrap();
    assert_eq!(at_pending.value, pending);
    assert_eq!(at_charged.value, charged);
    println!(
        "  [PASS]    As-of query: {:?} = {:?}, {:?} = {:?}",
        tx_pending.id, at_pending.value, tx_charged.id, at_charged.value
    );

    body.append_value(
        &worker_cap,
        &act_stream,
        0,
        serde_json::json!({ "raw_gateway_response": "customer=alice@corp.com status=200" }),
    )
    .unwrap();
    body.erase_begin(&human_cap, &act_stream).unwrap();
    assert_eq!(body.read_values(&act_stream, 0).unwrap(), ValueRead::Erased);
    body.erase_finish(&act_stream).unwrap();
    assert!(body.verify().is_ok());
    println!("  [PASS]    Value-plane stream erased immediately on erase_begin; hash chain verified OK");
}
