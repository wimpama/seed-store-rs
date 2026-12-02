//! End-to-end integration tests for the 4 AI Agent Systems pillars:
//! 1. Capability Handles, Vault Isolation, Taint Tracking, and SQL AST Allow-Listing
//! 2. Unified Tri-State Outcomes, Fact-Plane Redaction, OCC Preconditions, and Activity Idempotency
//! 3. Compiled Hotpaths (`Atlas` route -> content-addressed `PlanTemplate` -> zero-LLM execution)
//! 4. Honest Version/Consistency Checks, Scoped Evidence Invalidation, and Anti-Forged Provenance

use rusqlite::Connection;
use seed_core::*;
use seed_drivers::{InputError, SqliteSource, TrustedInput, Vault};
use seed_exec::{Atlas, Executor, FacetRef, Registry};
use seed_store::{Body, MemBody, TransactError, ValueRead};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

#[test]
fn pillar_1_capability_vault_taint_and_sql_allowlist() {
    let tick = AtomicU64::new(100);
    let (body, minter) = MemBody::new(NodeId::new("test-p1").unwrap(), move || {
        Instant(tick.fetch_add(1, Ordering::SeqCst))
    });
    let human = minter.writer(EntityId::agent("human/alice").unwrap()).unwrap();
    let model = minter.writer(EntityId::agent("model/agent").unwrap()).unwrap();
    let key = TraceKey::new([1; 32]);

    assert_eq!(
        TrustedInput::from_human(&model, [("k".into(), "secret".into())]).unwrap_err(),
        InputError::NotHuman
    );

    let vault = Vault::new();
    let sid = vault.put(TrustedInput::from_human(&human, [("k".into(), "sk-999".into())]).unwrap());
    assert!(!format!("{vault:?}").contains("sk-999"));

    let tainted = ContextTaint::Clean.join(ContextTaint::Data).join(ContextTaint::Control);
    assert!(tainted.blocks_auto_mutation());
    assert!(!SubscriptionKind::Own.writable_by(GoalActor::Program));
    assert!(!GoalState::Proposed.can_transition(GoalState::Open, GoalActor::Program));

    let staging = ResourceDescriptor {
        kind: "db.postgres".into(),
        locator: locator_digest("pg://staging", &key),
        secret: Some(sid.clone()),
        host: None,
        operator: Operator::Own,
    };
    let prod = ResourceDescriptor {
        kind: "db.postgres".into(),
        locator: locator_digest("pg://prod", &key),
        secret: Some(sid),
        host: None,
        operator: Operator::Other,
    };
    let h_staging = body.put_content(&human, &staging).unwrap();
    let h_prod = body.put_content(&human, &prod).unwrap();

    let c = Contract {
        protocol: ProtocolId::new("ledger.write").unwrap(),
        interface: Interface {
            inputs: vec![Field::required("to", TypeShape::String).with_feature(Normalizer::EmailDomain)],
            outputs: vec![],
        },
        needs: vec![ResourceNeed {
            slot: "db".into(),
            kind: "db.postgres".into(),
            access: Access::Mutate,
        }],
        idempotency: Idempotency::Keyed { ttl_secs: Some(60) },
        failure_observable: false,
        errors: vec![],
        reversibility: Reversibility::Undoable {
            undo: Hash::sha256(b"ledger.undo"),
            window_secs: Some(60),
        },
        visible_to_others: false,
    };
    let feat = feature_digests(&json!({ "to": "a@corp.com" }), &c.interface.inputs, &key);
    let b_staging = Bindings::default().bind("db", h_staging);
    let b_prod = Bindings::default().bind("db", h_prod);
    let scope = AuthScope::exactly_this_run(c.content_hash(), &c, &feat, &b_staging);

    assert!(scope.check(&c.content_hash(), &c, &feat, &b_staging, Instant(0), 0).is_empty());
    assert_eq!(
        scope.check(&c.content_hash(), &c, &feat, &b_prod, Instant(0), 0),
        vec![Violation::ResourceInstanceNew { slot: "db".into() }]
    );

    let tmp = std::env::temp_dir().join(format!("seed-sota-p1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let db = tmp.join("t.db");
    Connection::open(&db)
        .unwrap()
        .execute_batch("CREATE TABLE items (id TEXT PRIMARY KEY, name TEXT);")
        .unwrap();
    let src = SqliteSource::open_read_only(&db, "items_db", key).unwrap();
    assert!(src.harvest("ok", "SELECT name FROM items WHERE id = :id").is_ok());
    use seed_drivers::HarvestError;
    assert!(!matches!(
        src.harvest("drop_stmt", "SELECT name FROM items WHERE id = :id; DROP TABLE items").err().unwrap(),
        HarvestError::BadName(_)
    ));
    assert!(!matches!(
        src.harvest("union_exfil", "SELECT name FROM items WHERE id = :id UNION SELECT name FROM items").err().unwrap(),
        HarvestError::BadName(_)
    ));
    assert!(!matches!(
        src.harvest("or_param", "SELECT name FROM items WHERE id = :id OR name = :other").err().unwrap(),
        HarvestError::BadName(_)
    ));
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn pillar_2_tristate_outcome_redaction_and_occ_replay() {
    let tick = AtomicU64::new(200);
    let (body, minter) = MemBody::new(NodeId::new("test-p2").unwrap(), move || {
        Instant(tick.fetch_add(1, Ordering::SeqCst))
    });
    let gov = minter.governor(EntityId::agent("program/gov").unwrap()).unwrap();
    let w1 = minter.writer(EntityId::agent("program/w1").unwrap()).unwrap();
    let w2 = minter.writer(EntityId::agent("program/w2").unwrap()).unwrap();
    let human = minter.writer(EntityId::agent("human/op").unwrap()).unwrap();

    let contract = Contract {
        protocol: ProtocolId::new("http.post").unwrap(),
        interface: Interface { inputs: vec![], outputs: vec![] },
        needs: vec![ResourceNeed { slot: "api".into(), kind: "net.http".into(), access: Access::Mutate }],
        idempotency: Idempotency::NonIdempotent,
        failure_observable: false,
        errors: vec![],
        reversibility: Reversibility::Irreversible,
        visible_to_others: true,
    };
    let out: Outcome<serde_json::Value> = Outcome::from_failure(
        &contract,
        Failure {
            phase: Phase::Process,
            code: "timeout".into(),
            message: "sensitive-payload@example.com".into(),
        },
        false,
    );
    assert_eq!(out.kind(), OutcomeKind::Unconfirmed);
    let proj = out.summarize(&contract, |_| Hash::sha256(b"ok"));
    assert!(!serde_json::to_string(&proj).unwrap().contains("sensitive-payload"));

    let state = AttrId::new("job/state").unwrap();
    let init = Value::Kw(Keyword::new("init").unwrap());
    let done = Value::Kw(Keyword::new("done").unwrap());
    let def = AttrDef {
        ident: state.clone(),
        value_type: ValueType::Kw,
        cardinality: Cardinality::Exclusive,
        writable_by: WritePolicy::Kinds(BTreeSet::from([AgentKind::Program, AgentKind::Human])),
        doc: "state".into(),
        transitions: None,
    };
    let h = body.put_content(&gov, &def).unwrap();
    let mut def_tx = TxDraft {
        bundles: vec![Bundle {
            evidence: Evidence::Declared,
            claims: vec![Claim::assert(
                state.entity(),
                AttrId::new(seed_store::attrs::DEF).unwrap(),
                Value::Hash(h),
            )],
        }],
        ..TxDraft::default()
    };
    def_tx.expect = vec![Expect {
        e: state.entity(),
        a: AttrId::new(seed_store::attrs::DEF).unwrap(),
        value: None,
    }];
    body.transact(&gov, def_tx).unwrap();

    let entity = EntityId::name("job.1").unwrap();
    let stream = body.open_stream(&w1).unwrap();
    let act = match &stream {
        EntityId::Minted(m) => EntityId::Minted(m.child("step").unwrap()),
        _ => unreachable!(),
    };
    let tx1 = body
        .transact(
            &w1,
            TxDraft {
                activity: Some(act.clone()),
                expect: vec![Expect { e: entity.clone(), a: state.clone(), value: None }],
                bundles: vec![Bundle {
                    evidence: Evidence::Declared,
                    claims: vec![Claim::assert(entity.clone(), state.clone(), init.clone())],
                }],
                ..TxDraft::default()
            },
        )
        .unwrap();
    assert_eq!(
        body.transact(
            &w1,
            TxDraft {
                activity: Some(act),
                expect: vec![Expect { e: entity.clone(), a: state.clone(), value: Some(init.clone()) }],
                bundles: vec![Bundle {
                    evidence: Evidence::Declared,
                    claims: vec![Claim::assert(entity.clone(), state.clone(), done.clone())],
                }],
                ..TxDraft::default()
            }
        ),
        Err(TransactError::DuplicateActivity { existing: tx1.id })
    );
    assert_eq!(
        body.transact(
            &w2,
            TxDraft {
                expect: vec![Expect { e: entity.clone(), a: state.clone(), value: None }],
                bundles: vec![Bundle {
                    evidence: Evidence::Declared,
                    claims: vec![Claim::assert(entity.clone(), state.clone(), done)],
                }],
                ..TxDraft::default()
            }
        ),
        Err(TransactError::ExpectationFailed {
            e: entity.clone(),
            a: state.clone(),
            current: Some(init),
        })
    );

    body.append_value(&w1, &stream, 0, json!({"ok": true})).unwrap();
    body.erase(&human, &stream).unwrap();
    assert_eq!(body.read_values(&stream, 0).unwrap(), ValueRead::Erased);
}

#[test]
fn pillar_3_compiled_hotpath_reuses_plan_by_hash() {
    let tmp = std::env::temp_dir().join(format!("seed-sota-p3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let db = tmp.join("p3.db");
    Connection::open(&db)
        .unwrap()
        .execute_batch(
            "CREATE TABLE users (id TEXT PRIMARY KEY, role TEXT);
             CREATE TABLE tasks (id TEXT PRIMARY KEY, user_id TEXT REFERENCES users(id));
             INSERT INTO users VALUES ('u1', 'admin');
             INSERT INTO tasks VALUES ('t1', 'u1');",
        )
        .unwrap();

    let src = SqliteSource::open_read_only(&db, "p3_db", TraceKey::new([2; 32])).unwrap();
    let mut atlas = Atlas::new();
    let mut reg = Registry::new();
    for (n, s) in [
        ("task_user", "SELECT user_id FROM tasks WHERE id = :tid"),
        ("user_role", "SELECT role FROM users WHERE id = :uid"),
    ] {
        let h = src.harvest(n, s).unwrap();
        atlas.declare(&h.contract, h.pattern);
        reg.register(h.contract, h.handler);
    }
    for (a, b) in src.joins().unwrap() {
        atlas.join(a, b);
    }
    let plan = atlas
        .route(
            &FacetRef::new("users", "role"),
            &BTreeMap::from([("task".into(), FacetRef::new("tasks", "id"))]),
        )
        .unwrap()
        .plan;

    let tick = AtomicU64::new(300);
    let (body, minter) = MemBody::new(NodeId::new("test-p3").unwrap(), move || {
        Instant(tick.fetch_add(1, Ordering::SeqCst))
    });
    let cap = minter.writer(EntityId::agent("program/exec").unwrap()).unwrap();
    let hash = body.put_content(&cap, &plan).unwrap();
    let loaded: PlanTemplate = body.get_content(&hash).unwrap().unwrap();
    let run = Executor { body: &body, cap: &cap, registry: &reg }
        .run_reads(&loaded, [("task".into(), json!("t1"))].into_iter().collect(), 2)
        .unwrap();
    assert_eq!(run.outputs["result"], json!(["admin"]));
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn pillar_4_scoped_evidence_and_explicit_signals() {
    let key = TraceKey::new([3; 32]);
    let d = |s: &str| locator_digest(s, &key);
    assert_eq!(Version::Weak(d("m1")).check(&Version::Weak(d("m1"))), Check::Recheck);

    let obs = Observation {
        slot: "db".into(),
        target: Target::Item {
            item: d("row"),
            version: Version::Strong(d("v1")),
        },
        consistency: Consistency::Strong,
    };
    let receipt = Receipt {
        observed: vec![],
        changed: BTreeMap::from([(
            "db".into(),
            Changes::Known(BTreeMap::from([(d("row"), Version::Strong(d("v2")))])),
        )]),
    };
    assert!(receipt.may_invalidate(&obs));
    assert!(!HumanSignal::Accepted.may_relax_gates());
    assert!(HumanSignal::Verified.may_relax_gates());
}
