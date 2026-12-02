//! 运行：cargo run -p seed-drivers --example mall
//!
//! 商城：开发者已有四条 SQL 和一个"退款了返回什么"的业务函数。扫包之后，一句"给我这个订单的前端视图"，
//! 链条由地图推出来：订单 → 商品、支付状态、退款状态 → 商品图路径 → 本地读图 → 业务规则 → 视图。

use rusqlite::Connection;
use seed_core::*;
use seed_drivers::*;
use seed_exec::{AccessPattern, Answer, Atlas, Executor, FacetRef, Handler, Registry, Scope};
use seed_store::MemBody;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

const QUERIES: [(&str, &str); 4] = [
    (
        "order_product",
        "SELECT product_id FROM orders WHERE id = :order_id",
    ),
    (
        "payment_status",
        "SELECT p.status FROM payments AS p WHERE p.order_id = :order_id",
    ),
    (
        "refund_state",
        "SELECT state FROM refunds WHERE :oid = order_id",
    ),
    (
        "product_image",
        "SELECT image_path FROM products WHERE id IN (:pid)",
    ),
];

struct PresentOrder;

fn present_contract() -> Contract {
    Contract {
        protocol: ProtocolId::new("shop.present_order").unwrap(),
        interface: Interface {
            inputs: vec![
                Field::required("status", TypeShape::Any),
                Field::required("refund", TypeShape::Any),
                Field::required("image", TypeShape::Any),
            ],
            outputs: vec![Field::required("view", TypeShape::Any)],
        },
        needs: vec![],
        idempotency: Idempotency::Idempotent,
        failure_observable: true,
        errors: vec![],
        reversibility: Reversibility::default(),
        visible_to_others: false,
    }
}

impl Handler for PresentOrder {
    fn call(&self, i: &Map<String, Value>, _scope: &Scope) -> Result<Answer, Failure> {
        let has = |p: &str, v: &str| {
            i.get(p)
                .and_then(Value::as_array)
                .map_or(false, |a| a.iter().any(|x| x == v))
        };
        let view = if has("refund", "refunded") {
            json!({ "status": "refunded", "message": "该订单已退款", "image": null })
        } else if has("status", "paid") {
            json!({ "status": "paid", "message": "支付成功", "image": i["image"][0] })
        } else {
            json!({ "status": "pending", "message": "等待支付", "image": null })
        };
        Ok(Answer {
            outputs: [("view".to_string(), view)].into_iter().collect(),
            receipt: Receipt::default(),
        })
    }
}

fn main() {
    let dir = std::env::temp_dir().join(format!("seed-mall-example-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("files/img")).unwrap();
    std::fs::write(dir.join("files/img/p1.png"), b"\x89PNG fake image bytes").unwrap();
    Connection::open(dir.join("shop.db"))
        .unwrap()
        .execute_batch(
            "CREATE TABLE products (id TEXT PRIMARY KEY, image_path TEXT);
             CREATE TABLE orders   (id TEXT PRIMARY KEY, product_id TEXT REFERENCES products(id));
             CREATE TABLE payments (order_id TEXT REFERENCES orders(id), status TEXT);
             CREATE TABLE refunds  (order_id TEXT REFERENCES orders(id), state TEXT);
             INSERT INTO products VALUES ('p1', 'img/p1.png');
             INSERT INTO orders   VALUES ('o-100', 'p1'), ('o-200', 'p1');
             INSERT INTO payments VALUES ('o-100', 'paid'), ('o-200', 'paid');
             INSERT INTO refunds  VALUES ('o-200', 'refunded');",
        )
        .unwrap();

    let key = TraceKey::new([3; 32]);
    let src = SqliteSource::open_read_only(&dir.join("shop.db"), "shop_db", key.clone()).unwrap();

    println!("== 扫包：开发者已有的 SQL → 访问模式 ==");
    let mut atlas = Atlas::new();
    let mut reg = Registry::new();
    let mut names = BTreeMap::new();
    for (name, sql) in QUERIES {
        let h = src.harvest(name, sql).unwrap();
        let show = |m: &BTreeMap<String, FacetRef>| {
            m.values()
                .map(|f| format!("{}.{}", f.thing, f.facet))
                .collect::<Vec<_>>()
                .join(", ")
        };
        println!(
            "  {name:<15} 给我 {:<18} 还你 {}",
            show(&h.pattern.needs),
            show(&h.pattern.gives)
        );
        names.insert(h.contract.content_hash(), name.to_string());
        atlas.declare(&h.contract, h.pattern.clone());
        reg.register(h.contract, h.handler);
    }
    println!(
        "
== 可连接：外键（结构给的）+ 一句标注（人给的） =="
    );
    let mut joins = src.joins().unwrap();
    // 供给方声明：image_path 这一列与文件路径是同一个值域。SQL 本身说不出这一点。
    joins.push((
        FacetRef::new("products", "image_path"),
        FacetRef::new("file", "path"),
    ));
    for (a, b) in joins {
        println!("  {}.{} ~ {}.{}", a.thing, a.facet, b.thing, b.facet);
        atlas.join(a, b);
    }
    println!();
    let fs = FsRoot::new(&dir.join("files"), "shop_files", key).unwrap();
    println!(
        "  {:<15} 给我 {:<18} 还你 file.content_hash, file.size",
        "fs.read_file", "file.path"
    );
    names.insert(fs.contract().content_hash(), "fs.read_file".into());
    atlas.declare(&fs.contract(), fs.pattern());
    reg.register(fs.contract(), fs);
    println!(
        "  {:<15} 给我 {:<18} 还你 orders.view   （开发者的业务函数，整体吞进来）",
        "present_order", "状态、退款、图片"
    );
    names.insert(present_contract().content_hash(), "present_order".into());
    atlas.declare(
        &present_contract(),
        AccessPattern {
            contract: present_contract().content_hash(),
            needs: [
                ("status".to_string(), FacetRef::new("payments", "status")),
                ("refund".to_string(), FacetRef::new("refunds", "state")),
                ("image".to_string(), FacetRef::new("file", "content_hash")),
            ]
            .into_iter()
            .collect(),
            gives: [("view".to_string(), FacetRef::new("orders", "view"))]
                .into_iter()
                .collect(),
            many: false,
        },
    );
    reg.register(present_contract(), PresentOrder);

    let have: BTreeMap<_, _> = [("order".to_string(), FacetRef::new("orders", "id"))]
        .into_iter()
        .collect();
    let plan = atlas
        .route(&FacetRef::new("orders", "view"), &have)
        .unwrap()
        .plan;
    println!("\n== 一句话：给我这个订单的前端视图。地图推出的链条 ==");
    for (i, s) in plan.topo_order().unwrap().iter().enumerate() {
        let from: Vec<String> = s
            .args
            .iter()
            .map(|(port, src)| match src {
                Source::Input { .. } => format!("{port} ← 订单 id"),
                Source::Step { step, path } => {
                    format!("{port} ← {}.{}", step.as_str(), path.join("."))
                }
                Source::Const(v) => format!("{port} ← {v}"),
            })
            .collect();
        println!(
            "  {}. [{}] {:<15} {}",
            i + 1,
            s.id.as_str(),
            names[&s.call],
            from.join("，")
        );
    }

    let t = AtomicU64::new(1_763_400_000_000);
    let (body, minter) = MemBody::new(NodeId::new("shop").unwrap(), move || {
        Instant(t.fetch_add(1, Ordering::SeqCst))
    });
    let cap = minter
        .writer(EntityId::agent("program/seed-exec").unwrap())
        .unwrap();
    let exec = Executor {
        body: &body,
        cap: &cap,
        registry: &reg,
    };
    println!("\n== 结果 ==");
    for order in ["o-100", "o-200"] {
        let run = exec
            .run_reads(
                &plan,
                [("order".to_string(), json!(order))].into_iter().collect(),
                3,
            )
            .unwrap();
        println!("  {order}: {}", run.outputs["result"]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
