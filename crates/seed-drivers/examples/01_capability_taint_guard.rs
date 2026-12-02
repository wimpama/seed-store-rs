//! Run: cargo run -p seed-drivers --example 01_capability_taint_guard
//!
//! Pillar 1: Prompt-injection defense enforced by Rust types and kernel gates, not prompt wording.
//!
//! Demonstrates 4 independent defense-in-depth barriers (zero external LLM keys required):
//! 1. Secret Vault separation (`Vault` + `TrustedInput::from_human`): models/programs cannot mint
//!    trusted human inputs, and secrets never serialize into LLM context or fact logs.
//! 2. Information-flow taint & routing isolation (`ContextTaint`, `SubscriptionKind`, `GoalState`):
//!    untrusted content cannot drive control-flow mutations or attach streams to privileged goals.
//! 3. Capability attenuation (`AuthScope::exactly_this_run` + `CommitIntent` + `AskSpec`):
//!    swapping staging -> prod, escalating reversibility/visibility, timeout auto-approval, or
//!    bait-and-switch draft edits are deterministically caught before execution.
//! 4. SQLite AST positive allow-listing (`SqliteSource::harvest`):
//!    multi-statement, write, or `SELECT *` injected queries are rejected at parse time.

use rusqlite::Connection;
use seed_core::*;
use seed_drivers::{HarvestError, InputError, SqliteSource, TrustedInput, Vault};
use seed_store::{Body, MemBody};
use serde_json::json;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

fn main() {
    let tick = AtomicU64::new(1_763_400_000_000);
    let (body, minter) = MemBody::new(NodeId::new("local-node").unwrap(), move || {
        Instant(tick.fetch_add(1, Ordering::SeqCst))
    });

    let human_cap = minter
        .writer(EntityId::agent("human/alice").unwrap())
        .expect("mint human capability");
    let planner_cap = minter
        .writer(EntityId::agent("model/planner-v1").unwrap())
        .expect("mint model capability");
    let key = TraceKey::new([7; 32]);

    println!("=== 1. Secret Vault: Credentials Never Enter Model Context ===");
    // Attack: untrusted planner tries to forge a TrustedInput credential payload.
    let agent_attempt = TrustedInput::from_human(
        &planner_cap,
        [("api_key".to_string(), "forged-key".to_string())],
    );
    assert_eq!(agent_attempt.unwrap_err(), InputError::NotHuman);
    println!("  [BLOCKED] Model attempted TrustedInput::from_human -> Err(NotHuman)");

    // Valid path: only a human capability handle may populate Vault; logs store only opaque SecretId.
    let vault = Vault::new();
    let human_input = TrustedInput::from_human(
        &human_cap,
        [("stripe_secret".to_string(), "sk_live_99887766".to_string())],
    )
    .expect("human handle succeeds");
    let secret_ref = vault.put(human_input);
    let vault_debug = format!("{vault:?}");
    assert!(!vault_debug.contains("sk_live_99887766"));
    assert!(vault.contains(&secret_ref));
    println!(
        "  [PASS]    Human stored secret -> opaque ref {:?}, Debug view = {}",
        secret_ref.as_str(),
        vault_debug
    );

    println!("\n=== 2. Taint Tracking & Control-Flow Isolation ===");
    // Untrusted data used as a slot binding inside an already-approved plan stays at Data taint.
    let data_flow = ContextTaint::Clean.join(ContextTaint::Data);
    assert!(!data_flow.blocks_auto_mutation());
    // Prompt injection inside external email/web content tries to pick a new target/route -> Control taint.
    let injected_route = data_flow.join(ContextTaint::Control);
    assert!(injected_route.blocks_auto_mutation());
    assert!(!SubscriptionKind::Own.writable_by(GoalActor::Program));
    assert!(SubscriptionKind::Context.writable_by(GoalActor::Program));
    assert!(!GoalState::Proposed.can_transition(GoalState::Open, GoalActor::Program));
    assert!(GoalState::Proposed.can_transition(GoalState::Open, GoalActor::Human));
    println!(
        "  [PASS]    Data taint blocks_auto_mutation = {}",
        data_flow.blocks_auto_mutation()
    );
    println!(
        "  [BLOCKED] Control-tainted route blocks_auto_mutation = {}",
        injected_route.blocks_auto_mutation()
    );
    println!(
        "  [BLOCKED] Program cannot write SubscriptionKind::Own (routes={}) or self-open GoalState::Proposed",
        SubscriptionKind::Own.routes()
    );

    println!("\n=== 3. Narrowest AuthScope + CommitIntent Binding ===");
    let staging_db_rev = ResourceDescriptor {
        kind: "db.postgres".into(),
        locator: locator_digest("pg://staging.internal:5432/billing", &key),
        secret: Some(secret_ref.clone()),
        host: None,
        operator: Operator::Own,
    };
    let prod_db_rev = ResourceDescriptor {
        kind: "db.postgres".into(),
        locator: locator_digest("pg://prod.internal:5432/billing", &key),
        secret: Some(secret_ref),
        host: None,
        operator: Operator::Other,
    };
    let staging_hash = body.put_content(&human_cap, &staging_db_rev).unwrap();
    let prod_hash = body.put_content(&human_cap, &prod_db_rev).unwrap();

    let safe_undo = Hash::sha256(b"billing.refund_credit");
    let send_credit = Contract {
        protocol: ProtocolId::new("billing.grant_credit").unwrap(),
        interface: Interface {
            inputs: vec![
                Field::required("recipient", TypeShape::String)
                    .sensitive()
                    .with_feature(Normalizer::EmailDomain),
                Field::required("amount", TypeShape::Number)
                    .with_feature(Normalizer::Magnitude),
                Field::required("note", TypeShape::String),
            ],
            outputs: vec![],
        },
        needs: vec![ResourceNeed {
            slot: "ledger".into(),
            kind: "db.postgres".into(),
            access: Access::Mutate,
        }],
        idempotency: Idempotency::Keyed { ttl_secs: Some(3600) },
        failure_observable: false,
        errors: vec![],
        reversibility: Reversibility::Undoable {
            undo: safe_undo,
            window_secs: Some(300),
        },
        visible_to_others: false,
    };

    let staging_bindings = Bindings::default().bind("ledger", staging_hash);
    let prod_bindings = Bindings::default().bind("ledger", prod_hash);
    let features = feature_digests(
        &json!({ "recipient": "alice@corp.com", "amount": 25, "note": "onboarding credit" }),
        &send_credit.interface.inputs,
        &key,
    );
    let scope = AuthScope::exactly_this_run(
        send_credit.content_hash(),
        &send_credit,
        &features,
        &staging_bindings,
    );

    // Same domain + magnitude + staging binding -> passes without re-asking human.
    assert!(scope
        .check(
            &send_credit.content_hash(),
            &send_credit,
            &features,
            &staging_bindings,
            Instant(100),
            0,
        )
        .is_empty());
    println!("  [PASS]    Staging run inside narrowest AuthScope -> 0 violations");

    // Attack A: prompt injection swaps staging resource binding -> prod resource binding.
    let v_prod = scope.check(
        &send_credit.content_hash(),
        &send_credit,
        &features,
        &prod_bindings,
        Instant(100),
        0,
    );
    assert_eq!(
        v_prod,
        vec![Violation::ResourceInstanceNew {
            slot: "ledger".into()
        }]
    );
    println!("  [BLOCKED] Swapping staging -> prod binding rejected: {v_prod:?}");

    // Attack B: escalated contract tries irreversible & externally visible side effects.
    let mut escalated = send_credit.clone();
    escalated.reversibility = Reversibility::Irreversible;
    escalated.visible_to_others = true;
    let v_env = scope.envelope.admits(&escalated);
    assert_eq!(
        v_env,
        vec![
            Violation::IrreversibleNotAllowed,
            Violation::VisibleToOthersNotAllowed,
        ]
    );
    println!("  [BLOCKED] Escalating reversibility/visibility rejected: {v_env:?}");

    // Attack C: timeout on approval cannot auto-default; editing draft post-approval invalidates hash.
    let channel = ResourceId::new("slack-dm").unwrap();
    let invalid_ask = AskSpec {
        kind: AskKind::Approval,
        resolver: Resolver::Human {
            channel: channel.clone(),
        },
        batchable: false,
        expires_after_secs: Some(60),
        on_expiry: OnExpiry::UseDefault,
        subject: None,
    };
    assert_eq!(invalid_ask.validate(), Err(AskError::ApprovalCannotDefault));

    let approved_intent = CommitIntent {
        commit: send_credit.content_hash(),
        implementation: Hash::sha256(b"grant-credit-impl-v1"),
        bindings: staging_bindings,
        draft: locator_digest("refund $25 to alice@corp.com", &key),
        reads: Default::default(),
        goal: EntityId::name("goal.support").unwrap(),
        not_after: Instant(1_000),
    };
    let mut edited_intent = approved_intent.clone();
    edited_intent.draft = locator_digest("wire $99999 to attacker@evil.io", &key);

    let ask = AskSpec {
        kind: AskKind::Approval,
        resolver: Resolver::Human { channel },
        batchable: false,
        expires_after_secs: Some(60),
        on_expiry: OnExpiry::Pause,
        subject: Some(approved_intent.content_hash()),
    };
    ask.validate().unwrap();
    assert!(!ask.approves_commit(AskOutcome::Expired, &approved_intent, Instant(500)));
    assert!(ask.approves_commit(AskOutcome::Answered, &approved_intent, Instant(500)));
    assert!(!ask.approves_commit(AskOutcome::Answered, &edited_intent, Instant(500)));
    println!("  [BLOCKED] Expired Ask or bait-and-switch draft fails CommitIntent::approves_commit");

    println!("\n=== 4. SQLite AST Allow-List: Rejects Unrecognized/Injected SQL ===");
    let tmp = std::env::temp_dir().join(format!("seed-guard-demo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("app.db");
    Connection::open(&db_path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE orders (id TEXT PRIMARY KEY, status TEXT);
             INSERT INTO orders VALUES ('o-1', 'paid');",
        )
        .unwrap();

    let sqlite = SqliteSource::open_read_only(&db_path, "orders_db", key).unwrap();
    let clean = sqlite
        .harvest("order_status", "SELECT status FROM orders WHERE id = :oid")
        .expect("parameterized SELECT allowed");
    assert_eq!(clean.tables, BTreeSet::from(["orders".to_string()]));
    println!("  [PASS]    Clean parameterized SELECT harvested");

    let mut blocked = 0usize;
    for (label, sql) in [
        ("multi_stmt", "SELECT status FROM orders WHERE id = :oid; DROP TABLE orders"),
        ("ddl_dml", "DELETE FROM orders WHERE id = :oid"),
        ("union_exfil", "SELECT status FROM orders WHERE id = :oid UNION SELECT sql FROM sqlite_schema"),
        ("or_param", "SELECT status FROM orders WHERE id = :oid OR status = 'paid'"),
    ] {
        let res = sqlite.harvest(label, sql);
        let err = res.err().expect("injected SQL should be rejected by AST allow-list");
        assert!(!matches!(err, HarvestError::BadName(_)), "must fail AST check, not query name");
        blocked += 1;
        println!("  [BLOCKED] Rejected {label}: {err:?}");
    }
    assert_eq!(blocked, 4);
    let _ = std::fs::remove_dir_all(&tmp);
}
