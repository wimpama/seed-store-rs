//! Run: cargo run -p seed-drivers --example 03_compiled_hotpath
//!
//! Pillar 3: AI as Compiler, Not Interpreter.
//!
//! Instead of asking an LLM planner to re-reason over database schemas on every request:
//! - Cold path: `Atlas` compiles declarative parameterized SQL queries + foreign keys into a
//!   content-addressed `PlanTemplate` and stores it in `MemBody`.
//! - Hot path: Subsequent requests load the verified plan by its `Hash` and execute directly on
//!   the deterministic runtime (`Executor::run_reads`), with zero LLM calls and full `Receipt`s.

use rusqlite::Connection;
use seed_core::*;
use seed_drivers::SqliteSource;
use seed_exec::{Atlas, Executor, FacetRef, Registry};
use seed_store::{Body, MemBody, ValueRead};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

fn main() {
    let tmp = std::env::temp_dir().join(format!("seed-hotpath-demo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let db_path = tmp.join("commerce.db");

    Connection::open(&db_path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE customers (id TEXT PRIMARY KEY, tier TEXT);
             CREATE TABLE orders    (id TEXT PRIMARY KEY, customer_id TEXT REFERENCES customers(id));
             CREATE TABLE invoices  (order_id TEXT REFERENCES orders(id), total_cents INTEGER);
             INSERT INTO customers VALUES ('c-1', 'enterprise'), ('c-2', 'pro');
             INSERT INTO orders    VALUES ('o-100', 'c-1'), ('o-200', 'c-2');
             INSERT INTO invoices  VALUES ('o-100', 48000), ('o-200', 1200);",
        )
        .unwrap();

    let key = TraceKey::new([11; 32]);
    let sqlite = SqliteSource::open_read_only(&db_path, "commerce_db", key).unwrap();

    let mut atlas = Atlas::new();
    let mut registry = Registry::new();

    for (name, sql) in [
        ("order_customer", "SELECT customer_id FROM orders WHERE id = :oid"),
        ("customer_tier", "SELECT tier FROM customers WHERE id = :cid"),
    ] {
        let h = sqlite.harvest(name, sql).unwrap();
        atlas.declare(&h.contract, h.pattern);
        registry.register(h.contract, h.handler);
    }
    for (a, b) in sqlite.joins().unwrap() {
        atlas.join(a, b);
    }

    println!("=== 1. Cold Path: Derive & Persist Content-Addressed PlanTemplate ===");
    let have = BTreeMap::from([("order_id".to_string(), FacetRef::new("orders", "id"))]);
    let compiled_plan = atlas
        .route(&FacetRef::new("customers", "tier"), &have)
        .expect("Atlas resolves multi-hop path orders.id -> customers.id -> customers.tier")
        .plan;

    let tick = AtomicU64::new(1_763_400_200_000);
    let (body, minter) = MemBody::new(NodeId::new("hotpath-node").unwrap(), move || {
        Instant(tick.fetch_add(1, Ordering::SeqCst))
    });
    let runtime_cap = minter
        .writer(EntityId::agent("program/executor").unwrap())
        .unwrap();

    // Persist compiled artifact into content-addressed store.
    let plan_hash = body.put_content(&runtime_cap, &compiled_plan).unwrap();
    println!("  [COMPILED] Steps: {} -> stored under Hash {plan_hash}", compiled_plan.steps.len());

    println!("\n=== 2. Hot Path: Load by Content Hash & Execute Twice Without LLM ===");
    let hot_plan: PlanTemplate = body
        .get_content(&plan_hash)
        .unwrap()
        .expect("compiled plan retrieved from content store");
    assert_eq!(hot_plan.content_hash(), plan_hash);

    let executor = Executor {
        body: &body,
        cap: &runtime_cap,
        registry: &registry,
    };

    for (order_id, expected_tier) in [("o-100", "enterprise"), ("o-200", "pro")] {
        let inputs = [("order_id".to_string(), json!(order_id))]
            .into_iter()
            .collect();
        let run = executor.run_reads(&hot_plan, inputs, 2).unwrap();
        assert_eq!(run.outputs["result"], json!([expected_tier]));
        let journal_len = match body.read_values(&run.journal, 0).unwrap() {
            ValueRead::Present { entries, .. } => entries.len(),
            _ => 0,
        };
        println!(
            "  [HOT RUN]  {order_id} -> result={}, receipts={}, journal_entries={journal_len}",
            run.outputs["result"],
            run.receipts.len()
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
