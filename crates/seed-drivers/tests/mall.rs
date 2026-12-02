//! D46 → D48：用户的商城场景。订单 id → 订单表 → 收付状态表 → 退款表 → 商品表 → 本地商品图 → 业务规则 → 前端视图。
//!
//! 开发者已有的是四条参数化 SQL（传统开发里散落在接口代码里的那些）和一个"退款了返回什么"的业务函数。
//! 扫包把 SQL 收成访问模式，业务函数整体吞成一个合同；"给我这个订单的前端视图"一句话，链条由地图推出来。

use rusqlite::Connection;
use seed_core::*;
use seed_drivers::*;
use seed_exec::{
    consistency, AccessPattern, Answer, Atlas, ExecError, Executor, FacetRef, Handler, Registry,
    Scope,
};
use seed_store::{Body, MemBody};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

fn key() -> TraceKey {
    TraceKey::new([3; 32])
}

fn facet(t: &str, f: &str) -> FacetRef {
    FacetRef::new(t, f)
}

/// 一个临时的商城：SQLite 库 + 放商品图的文件夹。
struct Mall {
    dir: PathBuf,
}

impl Mall {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("seed-mall-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("files/img")).unwrap();
        std::fs::write(dir.join("files/img/p1.png"), b"\x89PNG fake image bytes").unwrap();
        std::fs::write(dir.join("secret.txt"), b"root password").unwrap();
        let c = Connection::open(dir.join("shop.db")).unwrap();
        // WAL：读者与写者可以同时进行，这正是"两次读之间有人写"能真实发生的模式。
        c.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE products (id TEXT PRIMARY KEY, image_path TEXT);
             CREATE TABLE orders   (id TEXT PRIMARY KEY, product_id TEXT REFERENCES products(id));
             CREATE TABLE payments (order_id TEXT REFERENCES orders(id), status TEXT);
             CREATE TABLE refunds  (order_id TEXT REFERENCES orders(id), state TEXT);
             INSERT INTO products VALUES ('p1', 'img/p1.png'), ('p2', '../secret.txt');
             INSERT INTO orders   VALUES ('o-100', 'p1'), ('o-200', 'p1'), ('o-300', 'p2');
             INSERT INTO payments VALUES ('o-100', 'paid'), ('o-200', 'paid'), ('o-300', 'paid');
             INSERT INTO refunds  VALUES ('o-200', 'refunded');",
        )
        .unwrap();
        Mall { dir }
    }

    fn db(&self) -> PathBuf {
        self.dir.join("shop.db")
    }

    fn source(&self) -> SqliteSource {
        SqliteSource::open_read_only(&self.db(), "shop_db", key()).unwrap()
    }

    fn write(&self, sql: &str) {
        Connection::open(self.db())
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }
}

impl Drop for Mall {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// 开发者代码里已有的四条 SQL。写法各不相同：有别名、有限定名、参数名也不统一。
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

/// 开发者已有的业务函数："如果退款，前端返回什么；如果成功，带上商品图"。整体吞成一个合同（D34）。
struct PresentOrder;

fn present_contract() -> Contract {
    let any = || TypeShape::Array(Box::new(TypeShape::Any));
    Contract {
        protocol: ProtocolId::new("shop.present_order").unwrap(),
        interface: Interface {
            inputs: vec![
                Field::required("status", any()),
                Field::required("refund", any()),
                Field::required("image", any()),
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
    fn call(&self, inputs: &Map<String, Value>, _scope: &Scope) -> Result<Answer, Failure> {
        let has = |port: &str, v: &str| {
            inputs
                .get(port)
                .and_then(Value::as_array)
                .map_or(false, |a| a.iter().any(|x| x == v))
        };
        let view = if has("refund", "refunded") {
            json!({ "status": "refunded", "message": "该订单已退款", "image": null })
        } else if has("status", "paid") {
            json!({ "status": "paid", "message": "支付成功", "image": inputs["image"][0] })
        } else {
            json!({ "status": "pending", "message": "等待支付", "image": null })
        };
        Ok(Answer {
            outputs: [("view".to_string(), view)].into_iter().collect(),
            receipt: Receipt::default(),
        })
    }
}

fn present_pattern() -> AccessPattern {
    AccessPattern {
        contract: present_contract().content_hash(),
        needs: [
            ("status".to_string(), facet("payments", "status")),
            ("refund".to_string(), facet("refunds", "state")),
            ("image".to_string(), facet("file", "content_hash")),
        ]
        .into_iter()
        .collect(),
        gives: [("view".to_string(), facet("orders", "view"))]
            .into_iter()
            .collect(),
        many: false,
    }
}

/// 扫包：SQL → 访问模式；外键 → 可连接；文件夹 → 访问模式；业务函数 → 访问模式。全部进地图。
fn assemble(mall: &Mall) -> (Atlas, Registry) {
    let src = mall.source();
    let mut atlas = Atlas::new();
    let mut reg = Registry::new();
    for (name, sql) in QUERIES {
        let h = src
            .harvest(name, sql)
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        atlas.declare(&h.contract, h.pattern.clone());
        reg.register(h.contract, h.handler);
    }
    for (a, b) in src.joins().unwrap() {
        atlas.join(a, b);
    }
    // 供给方声明：image_path 这一列与文件路径是同一个值域。SQL 本身说不出这一点。
    atlas.join(facet("products", "image_path"), facet("file", "path"));
    let fs = FsRoot::new(&mall.dir.join("files"), "shop_files", key()).unwrap();
    atlas.declare(&fs.contract(), fs.pattern());
    reg.register(fs.contract(), fs);
    atlas.declare(&present_contract(), present_pattern());
    reg.register(present_contract(), PresentOrder);
    (atlas, reg)
}

fn body() -> (MemBody, seed_store::WriteCap) {
    let t = AtomicU64::new(1_000);
    let (b, m) = MemBody::new(NodeId::new("shop").unwrap(), move || {
        Instant(t.fetch_add(1, Ordering::SeqCst))
    });
    let cap = m
        .writer(EntityId::agent("program/seed-exec").unwrap())
        .unwrap();
    (b, cap)
}

fn plan(atlas: &Atlas) -> PlanTemplate {
    let have: BTreeMap<_, _> = [("order".to_string(), facet("orders", "id"))]
        .into_iter()
        .collect();
    atlas
        .route(&facet("orders", "view"), &have)
        .expect("地图推得出来")
        .plan
}

fn view_of(atlas: &Atlas, reg: &Registry, order: &str) -> Result<Value, ExecError> {
    let (b, cap) = body();
    let inputs = [("order".to_string(), json!(order))].into_iter().collect();
    Executor {
        body: &b,
        cap: &cap,
        registry: reg,
    }
    .run_reads(&plan(atlas), inputs, 3)
    .map(|r| r.outputs["result"].clone())
}

fn call(h: &SqliteQuery, inputs: Value) -> Result<Answer, Failure> {
    h.call(inputs.as_object().unwrap(), &Scope::default())
}

// ---------- 收进来 ----------

#[test]
fn existing_sql_is_harvested_into_role_preserving_access_patterns() {
    let mall = Mall::new("harvest");
    let src = mall.source();
    // 参数 = 要什么。方面保留角色：是 payments.order_id，不是被外键改写成的 orders.id（评审 R1）。别名 p 被解析回 payments。
    let h = src.harvest("payment_status", QUERIES[1].1).unwrap();
    assert_eq!(h.pattern.needs["order_id"], facet("payments", "order_id"));
    assert_eq!(h.pattern.gives["status"], facet("payments", "status"));
    assert!(h.pattern.many, "按非主键查：可能多行");
    // 按主键查：至多一行。参数写在等号左边也认得；IN (:p) 也认得。
    let h = src.harvest("order_product", QUERIES[0].1).unwrap();
    assert_eq!(h.pattern.gives["product_id"], facet("orders", "product_id"));
    assert!(!h.pattern.many);
    assert_eq!(
        src.harvest("refund_state", QUERIES[2].1)
            .unwrap()
            .pattern
            .needs["oid"],
        facet("refunds", "order_id")
    );
    assert_eq!(
        src.harvest("product_image", QUERIES[3].1)
            .unwrap()
            .pattern
            .needs["pid"],
        facet("products", "id")
    );
    // 外键是"可连接"，另外报出来。
    let joins = src.joins().unwrap();
    assert!(joins.contains(&(facet("payments", "order_id"), facet("orders", "id"))));
    assert!(joins.contains(&(facet("orders", "product_id"), facet("products", "id"))));
}

#[test]
fn identifiers_are_resolved_to_their_declared_names() {
    // 评审 M1：SQLite 的标识不分大小写。写成 PAYMENTS.Order_ID 也必须是同一个方面，否则地图里多出一个孤岛。
    let mall = Mall::new("case");
    let h = mall
        .source()
        .harvest("shouty", "SELECT STATUS FROM PAYMENTS WHERE Order_ID = :o")
        .unwrap();
    assert_eq!(h.pattern.needs["o"], facet("payments", "order_id"));
    assert_eq!(
        h.pattern.gives.values().collect::<Vec<_>>(),
        vec![&facet("payments", "status")]
    );
}

#[test]
fn the_mall_view_is_one_sentence_and_the_chain_is_derived() {
    let mall = Mall::new("view");
    let (atlas, _) = assemble(&mall);
    let plan = plan(&atlas);
    // 订单→商品、支付状态、退款状态、商品→图片路径、读文件、业务规则：6 步，每个来源只查一次。
    let src = mall.source();
    let protocols: Vec<String> = plan
        .topo_order()
        .unwrap()
        .iter()
        .map(|s| {
            QUERIES
                .iter()
                .find(|(n, q)| src.harvest(n, q).unwrap().contract.content_hash() == s.call)
                .map(|(n, _)| n.to_string())
                .unwrap_or_else(|| {
                    if s.call == present_contract().content_hash() {
                        "present".into()
                    } else {
                        "fs.read".into()
                    }
                })
        })
        .collect();
    assert_eq!(protocols.len(), 6, "{protocols:?}");
    for name in [
        "order_product",
        "payment_status",
        "refund_state",
        "product_image",
        "fs.read",
        "present",
    ] {
        assert_eq!(
            protocols.iter().filter(|p| *p == name).count(),
            1,
            "{name} 恰好出现一次"
        );
    }
    assert_eq!(
        protocols.last().unwrap(),
        "present",
        "业务规则在所有取数之后"
    );
}

#[test]
fn paid_order_returns_the_local_image_and_refunded_order_returns_the_refund_message() {
    let mall = Mall::new("cases");
    let (atlas, reg) = assemble(&mall);
    let paid = view_of(&atlas, &reg, "o-100").unwrap();
    assert_eq!(paid["status"], "paid");
    let expected = Hash::sha256(b"\x89PNG fake image bytes").to_string();
    assert_eq!(
        paid["image"],
        json!(expected),
        "成功的订单带上本地商品图（按引用：内容哈希）"
    );
    let refunded = view_of(&atlas, &reg, "o-200").unwrap();
    assert_eq!(refunded["status"], "refunded");
    assert_eq!(refunded["message"], "该订单已退款");
}

#[test]
fn a_path_from_the_database_cannot_escape_the_root() {
    // 反例：库里的图片路径是 ../secret.txt（被注入，或者只是写错了）。路径是不可信内容（I19）。
    let mall = Mall::new("escape");
    let (atlas, reg) = assemble(&mall);
    let err = view_of(&atlas, &reg, "o-300").unwrap_err();
    assert!(matches!(err, ExecError::StepFailed { failure, .. } if failure.code == "outside_root"));
}

// ---------- 认不出就拒收（评审 R5） ----------

#[test]
fn writes_and_side_doors_are_not_harvested() {
    // 扫包只收读取。写入走"存"，要明确调用（N10 §4），绝不会被一句"看看订单"顺带执行。
    let mall = Mall::new("writes");
    let src = mall.source();
    for sql in [
        "UPDATE payments SET status = 'paid' WHERE order_id = :order_id",
        "ATTACH DATABASE 'other.db' AS other",
        "PRAGMA writable_schema = 1",
        "SELECT 1; DROP TABLE orders",
    ] {
        assert_eq!(
            src.harvest("w", sql).err(),
            Some(HarvestError::NotSelect),
            "{sql}"
        );
    }
    // 读的外形，干的是别的事：加载扩展、读文件。授权器在准备时就拒绝。
    for sql in ["SELECT load_extension('evil') FROM orders WHERE id = :id"] {
        assert!(
            matches!(src.harvest("f", sql), Err(HarvestError::Prepare(_))),
            "{sql}"
        );
    }
    // 表函数作来源（pragma_table_info 之类）：不在白名单里。
    assert!(matches!(
        src.harvest("t", "SELECT name FROM pragma_table_info('orders')"),
        Err(HarvestError::Unsupported(_))
    ));
}

#[test]
fn parameters_outside_the_whitelisted_positions_are_reported_not_guessed() {
    let mall = Mall::new("unresolved");
    let src = mall.source();
    let unresolved = |sql: &str| match src.harvest("q", sql) {
        Err(HarvestError::UnresolvedParam(p)) => p,
        other => panic!("{sql} 应当拒收，得到 {:?}", other.map(|h| h.pattern)),
    };
    // 和表达式比较：认不出是哪个方面。
    assert_eq!(
        unresolved("SELECT status FROM payments WHERE substr(order_id, 1, 3) = :prefix"),
        ":prefix"
    );
    // 在 OR 里、NOT 里：语义不是"按它查"。
    assert_eq!(
        unresolved("SELECT status FROM payments WHERE order_id = :a OR order_id = :b"),
        ":a"
    );
    assert_eq!(
        unresolved("SELECT status FROM payments WHERE NOT (order_id = :a)"),
        ":a"
    );
    // LIMIT 里的参数不是方面。
    assert_eq!(
        unresolved("SELECT status FROM payments WHERE order_id = :a LIMIT :n"),
        ":n"
    );
    // 同一个参数和两处比较（评审 P06）。
    assert_eq!(
        unresolved("SELECT status FROM payments WHERE order_id = :id AND status = :id"),
        ":id"
    );
    // 反反例：注释里的"参数"不是参数，解析器不会被骗。
    let h = src
        .harvest(
            "c",
            "SELECT status FROM payments WHERE order_id = :id -- AND status = :ghost",
        )
        .unwrap();
    assert_eq!(h.pattern.needs.keys().collect::<Vec<_>>(), vec!["id"]);
    // 位置参数没有名字，无法成为端口。
    assert_eq!(
        src.harvest("p", "SELECT status FROM payments WHERE order_id = ?")
            .err(),
        Some(HarvestError::PositionalParam)
    );
    // 白名单之外的写法。
    assert!(matches!(
        src.harvest(
            "cte",
            "WITH x AS (SELECT * FROM orders) SELECT id FROM x WHERE id = :id"
        ),
        Err(HarvestError::Unsupported(_))
    ));
    assert!(matches!(
        src.harvest("left", "SELECT o.id, r.state FROM orders o LEFT JOIN refunds r ON r.order_id = o.id WHERE o.id = :id"),
        Err(HarvestError::Unsupported(_))
    ));
    assert_eq!(
        src.harvest("dup", "SELECT id, id FROM orders WHERE id = :id")
            .err(),
        Some(HarvestError::DuplicateColumn("id".into()))
    );
}

#[test]
fn an_inner_join_is_harvested_with_each_side_keeping_its_role() {
    let mall = Mall::new("join");
    let h = mall
        .source()
        .harvest("paid_orders", "SELECT o.product_id, p.status FROM orders o JOIN payments p ON p.order_id = o.id WHERE o.id = :id")
        .unwrap();
    assert_eq!(h.pattern.needs["id"], facet("orders", "id"));
    assert_eq!(h.pattern.gives["product_id"], facet("orders", "product_id"));
    assert_eq!(h.pattern.gives["status"], facet("payments", "status"));
    assert!(h.pattern.many, "多表连接：不能断定至多一行");
    assert_eq!(
        h.tables.iter().map(String::as_str).collect::<Vec<_>>(),
        vec!["orders", "payments"]
    );
}

// ---------- 只读由引擎强制（评审 R6） ----------

#[test]
fn a_writable_connection_is_refused_and_a_hardened_one_cannot_write_or_attach() {
    let mall = Mall::new("harden");
    assert!(
        harden(Connection::open(mall.db()).unwrap(), &None).is_err(),
        "可写方式打开的连接不收"
    );
    let c = harden(open_file(&mall.db()).unwrap(), &None).unwrap();
    for sql in [
        "INSERT INTO refunds VALUES ('o-1', 'x')",
        "ATTACH DATABASE ':memory:' AS m",
        "PRAGMA query_only = 0",
        "CREATE TEMP TABLE t (x)",
    ] {
        assert!(c.execute_batch(sql).is_err(), "{sql} 应当被拒绝");
    }
    // 结构类 PRAGMA 与普通读取照常。
    assert!(c
        .query_row("PRAGMA data_version", [], |r| r.get::<_, i64>(0))
        .is_ok());
    assert!(c
        .query_row("SELECT count(*) FROM orders", [], |r| r.get::<_, i64>(0))
        .is_ok());
}

// ---------- 值的往返与漂移 ----------

#[test]
fn blob_keys_round_trip_through_a_chain() {
    // 评审 I3：BLOB 曾被编成 null，链条"成功但为空"。现在编成 {"$blob": hex}，绑定时还原。
    let mall = Mall::new("blob");
    mall.write("CREATE TABLE tokens (k BLOB PRIMARY KEY, label TEXT); INSERT INTO tokens VALUES (x'00ff10', 'first');");
    let src = mall.source();
    let by_label = src
        .harvest("k_by_label", "SELECT k FROM tokens WHERE label = :label")
        .unwrap();
    let k = call(&by_label.handler, json!({ "label": "first" }))
        .unwrap()
        .outputs["k"]
        .clone();
    assert_eq!(k, json!([{ "$blob": "00ff10" }]));
    let by_k = src
        .harvest("label_by_k", "SELECT label FROM tokens WHERE k = :k")
        .unwrap();
    assert_eq!(
        call(&by_k.handler, json!({ "k": k })).unwrap().outputs["label"],
        json!(["first"])
    );
}

#[test]
fn a_reshaped_table_is_reported_as_drift_not_silently_misaligned() {
    // 评审 I4：`SELECT *` 收进来之后表被改了，列的个数与顺序都变了。报漂移，绝不错位。
    let mall = Mall::new("star");
    let src = mall.source();
    let h = src
        .harvest("order_star", "SELECT * FROM orders WHERE id = :id")
        .unwrap();
    assert_eq!(
        call(&h.handler, json!({ "id": "o-100" })).unwrap().outputs["product_id"],
        json!(["p1"])
    );
    mall.write("ALTER TABLE orders ADD COLUMN note TEXT;");
    assert_eq!(
        call(&h.handler, json!({ "id": "o-100" }))
            .err()
            .map(|f| f.code),
        Some("schema_drift".into())
    );
}

// ---------- 同一来源一个快照（评审 R3） ----------

/// 在第一次被调用之后，从另一个连接写进一笔退款：模拟"两次查询之间，数据被改了"。
struct WriteAfterFirstCall {
    inner: SqliteQuery,
    db: PathBuf,
    fired: AtomicBool,
}

impl Handler for WriteAfterFirstCall {
    fn call(&self, inputs: &Map<String, Value>, scope: &Scope) -> Result<Answer, Failure> {
        let answer = self.inner.call(inputs, scope)?;
        if !self.fired.swap(true, Ordering::SeqCst) {
            Connection::open(&self.db)
                .unwrap()
                .execute("INSERT INTO refunds VALUES ('o-100', 'refunded')", [])
                .unwrap();
        }
        Ok(answer)
    }
}

#[test]
fn reads_from_one_source_share_one_snapshot_even_if_a_write_lands_between_them() {
    // 反例：读完订单之后、读退款之前，正好写进一笔退款。旧版靠水位发现、整条重跑；
    // 现在这个来源的各步都在同一个读事务里：根本读不到"从未同时成立过"的状态，也不需要重跑。
    let mall = Mall::new("snapshot");
    let (atlas, mut reg) = assemble(&mall);
    let h = mall
        .source()
        .harvest("order_product", QUERIES[0].1)
        .unwrap();
    reg.register(
        h.contract.clone(),
        WriteAfterFirstCall {
            inner: h.handler,
            db: mall.db(),
            fired: AtomicBool::new(false),
        },
    );
    let (b, cap) = body();
    let exec = Executor {
        body: &b,
        cap: &cap,
        registry: &reg,
    };
    let inputs: Map<String, Value> = [("order".to_string(), json!("o-100"))]
        .into_iter()
        .collect();

    let run = exec.run_reads(&plan(&atlas), inputs.clone(), 3).unwrap();
    assert_eq!(
        run.outputs["result"]["status"], "paid",
        "整条链读的是写入之前的同一个快照"
    );
    assert_eq!(b.streams().unwrap().len(), 1, "没有重跑");
    assert_eq!(
        consistency(&run.receipts),
        (vec![], vec![]),
        "同一来源各步的水位相同"
    );
    // 下一次执行是新的快照：写入可见。
    assert_eq!(
        exec.run_reads(&plan(&atlas), inputs, 3).unwrap().outputs["result"]["status"],
        "refunded"
    );
}
