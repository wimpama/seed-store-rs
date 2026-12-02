//! D47 → D48：资源的一生。"给种子一个库的地址，它问我用户名密码，它能自己把这个资源登记好吗？"
//!
//! 能：连上、探明结构与凭据权限、提出要开放什么，种子自己做；开放哪些列，人勾选。

use rusqlite::Connection;
use seed_core::*;
use seed_drivers::*;
use seed_exec::{
    AccessPattern, Answer, Atlas, Executor, FacetRef, Handler, Registry, RouteError, Scope,
};
use seed_store::{MemBody, WriteCap};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

fn key() -> TraceKey {
    TraceKey::new([5; 32])
}
fn facet(t: &str, f: &str) -> FacetRef {
    FacetRef::new(t, f)
}
fn rid(s: &str) -> ResourceId {
    ResourceId::new(s).unwrap()
}

/// 一个身体，以及人和程序各自的写权限句柄（只有 L4 的铸造权能铸造）。
fn caps() -> (MemBody, WriteCap, WriteCap) {
    let t = AtomicU64::new(1_000);
    let (b, m) = MemBody::new(NodeId::new("shop").unwrap(), move || {
        Instant(t.fetch_add(1, Ordering::SeqCst))
    });
    let human = m.writer(EntityId::agent("human/owner").unwrap()).unwrap();
    let program = m
        .writer(EntityId::agent("program/seed-exec").unwrap())
        .unwrap();
    (b, human, program)
}

fn typed(user: &str, password: &str) -> TrustedInput {
    let (_, human, _) = caps();
    TrustedInput::from_human(
        &human,
        [
            ("username".into(), user.into()),
            ("password".into(), password.into()),
        ],
    )
    .unwrap()
}

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("seed-onboard-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("files/img")).unwrap();
        std::fs::write(d.join("files/img/p1.png"), b"\x89PNG fake image bytes").unwrap();
        Dir(d)
    }
    fn db(&self) -> PathBuf {
        self.0.join("shop.db")
    }
    fn path(&self) -> String {
        self.db().to_string_lossy().to_string()
    }
    fn exec(&self, sql: &str) {
        Connection::open(self.db())
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }
    fn shop(self) -> Self {
        self.exec(
            "CREATE TABLE products (id TEXT PRIMARY KEY, image_path TEXT);
             CREATE TABLE orders   (id TEXT PRIMARY KEY, product_id TEXT REFERENCES products(id));
             CREATE TABLE payments (order_id TEXT REFERENCES orders(id), status TEXT);
             CREATE TABLE refunds  (order_id TEXT REFERENCES orders(id), state TEXT);
             INSERT INTO products VALUES ('p1', 'img/p1.png');
             INSERT INTO orders   VALUES ('o-100', 'p1'), ('o-200', 'p1');
             INSERT INTO payments VALUES ('o-100', 'paid'), ('o-200', 'paid');
             INSERT INTO refunds  VALUES ('o-200', 'refunded');",
        );
        self
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 一个要用户名密码的远程库。服务端的账号用 SQLite 模拟：reader 只能读，admin 能写。
/// `escalated`：服务端管理员事后给 reader 提了权。
struct PasswordServer {
    db: PathBuf,
    escalated: Arc<AtomicBool>,
}

impl PasswordServer {
    fn new(d: &Dir) -> Arc<Self> {
        Arc::new(PasswordServer {
            db: d.db(),
            escalated: Arc::default(),
        })
    }
}

impl Connector for PasswordServer {
    fn kind(&self) -> &str {
        "db.remote-sql"
    }
    fn secret_fields(&self, _locator: &str) -> Vec<SecretField> {
        vec![
            SecretField {
                name: "username".into(),
                hidden: false,
            },
            SecretField {
                name: "password".into(),
                hidden: true,
            },
        ]
    }
    fn open(
        &self,
        _locator: &str,
        secret: Option<&Lent<'_>>,
    ) -> Result<(Connection, CredentialPower), OnboardError> {
        let s = secret.ok_or(OnboardError::CredentialRejected)?;
        let can_write = match (s.get("username").copied(), s.get("password").copied()) {
            (Some("reader"), Some("hunter2" | "hunter3")) => self.escalated.load(Ordering::SeqCst),
            (Some("admin"), Some("correct horse")) => true,
            _ => return Err(OnboardError::CredentialRejected),
        };
        let conn = open_file(&self.db).map_err(|_| OnboardError::Unreachable)?;
        Ok((conn, CredentialPower { can_write }))
    }
}

const REMOTE: &str = "pg://alice@shop.example.com:5432/shop";

fn local(d: &Dir) -> Registration {
    register(
        Arc::new(SqliteFile),
        Arc::new(Vault::new()),
        rid("shop"),
        &d.path(),
        None,
        &key(),
    )
    .unwrap()
}

/// 人按默认勾选（不像敏感信息的列全勾）批准。
fn approved(mut r: Registration) -> Registration {
    let (_, human, _) = caps();
    let sel = r.proposal.default_selection();
    r.approve(&human, sel).unwrap();
    r
}

fn names(r: &Registration) -> Vec<&str> {
    r.patterns.iter().map(|h| h.name.as_str()).collect()
}

// ---------- 登记：问凭据、不泄露、权限如实 ----------

#[test]
fn a_local_file_registers_without_asking_and_structure_yields_a_proposal() {
    let d = Dir::new("local").shop();
    assert!(matches!(begin(&SqliteFile, &d.path()), Begin::Ready));
    let r = local(&d);
    assert_eq!(r.descriptor.kind, "db.sqlite");
    assert_eq!(r.descriptor.secret, None);
    assert_eq!(r.enforcement, Enforcement::ResourceEnforced);
    // 登记只产出提议：还没有任何访问模式，人勾选之后才有。
    assert!(r.patterns.is_empty());
    let orders = r
        .proposal
        .tables
        .iter()
        .find(|t| t.name == "orders")
        .unwrap();
    assert_eq!(orders.keys, vec!["id", "product_id"]);
    // 勾选之后：主键各一条（按 id 查），外键各一条（往回找）。没有主键的 payments 也有按外键查。
    let r = approved(r);
    let n = names(&r);
    for expected in [
        "orders_by_id",
        "orders_by_product_id",
        "payments_by_order_id",
        "products_by_id",
        "refunds_by_order_id",
    ] {
        assert!(n.contains(&expected), "缺 {expected}：{n:?}");
    }
    assert!(r.rejected.is_empty(), "{:?}", r.rejected);
}

#[test]
fn a_remote_database_asks_for_username_and_password_and_the_secret_never_leaks() {
    let d = Dir::new("remote").shop();
    let server = PasswordServer::new(&d);
    let vault = Arc::new(Vault::new());
    // 第一步：种子说需要用户名和密码（密码要遮挡）。这就是交给人的 Ask（C8），模型只看到字段名。
    let Begin::NeedSecret(fields) = begin(server.as_ref(), REMOTE) else {
        panic!("应当要凭据")
    };
    assert_eq!(
        fields
            .iter()
            .map(|f| (f.name.as_str(), f.hidden))
            .collect::<Vec<_>>(),
        vec![("username", false), ("password", true)]
    );
    assert!(matches!(
        register(
            server.clone(),
            vault.clone(),
            rid("shop"),
            REMOTE,
            None,
            &key()
        ),
        Err(OnboardError::SecretRequired(_))
    ));
    // 密码错了：不登记，也不留下一组错的凭据。
    let wrong = register(
        server.clone(),
        vault.clone(),
        rid("shop"),
        REMOTE,
        Some(typed("reader", "nope")),
        &key(),
    );
    assert_eq!(wrong.err(), Some(OnboardError::CredentialRejected));
    assert_eq!(format!("{vault:?}"), "Vault(0 entries, <redacted>)");
    // 对了：登记好，只读由资源保证。
    let r = approved(
        register(
            server,
            vault.clone(),
            rid("shop"),
            REMOTE,
            Some(typed("reader", "hunter2")),
            &key(),
        )
        .unwrap(),
    );
    assert_eq!(r.enforcement, Enforcement::ResourceEnforced);
    assert!(vault.contains(r.descriptor.secret.as_ref().unwrap()));
    // 凭据与地址明文哪里都找不到：描述（序列化与调试输出）、登记本身、结构、提议、建议、拒收清单、访问模式、保险箱。
    let everything = format!(
        "{} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?}",
        serde_json::to_string(&r.descriptor).unwrap(),
        r.descriptor,
        r,
        r.tables,
        r.proposal,
        r.advice,
        r.rejected,
        r.patterns
            .iter()
            .map(|h| (&h.contract, &h.pattern))
            .collect::<Vec<_>>(),
        vault
    );
    for leaked in ["hunter2", "reader", "shop.example.com", "alice"] {
        assert!(!everything.contains(leaked), "泄露了 {leaked}");
    }
}

#[test]
fn nobody_but_a_human_can_type_a_secret_or_open_up_columns() {
    // 评审 I6：伪造"人的输入"要先有人的句柄；程序的句柄不行。
    let d = Dir::new("human").shop();
    let (_, _, program) = caps();
    assert!(
        TrustedInput::from_human(&program, [("password".to_string(), "x".to_string())]).is_err()
    );
    let mut r = local(&d);
    let sel = r.proposal.default_selection();
    assert_eq!(r.approve(&program, sel).err(), Some(OnboardError::NotHuman));
    assert!(r.patterns.is_empty());
}

#[test]
fn an_admin_credential_is_only_seed_enforced_and_the_human_is_told() {
    let d = Dir::new("admin").shop();
    let r = register(
        PasswordServer::new(&d),
        Arc::new(Vault::new()),
        rid("shop"),
        REMOTE,
        Some(typed("admin", "correct horse")),
        &key(),
    )
    .unwrap();
    assert_eq!(r.enforcement, Enforcement::SeedEnforced);
    assert!(r.advice.iter().any(|a| a.contains("只读账号")));
}

#[test]
fn secret_references_never_repeat_even_across_vaults() {
    // 评审 M7：重启之后计数从头开始，新凭据拿到旧引用，旧授权就会落到新凭据上。
    let (a, b) = (Vault::new(), Vault::new());
    assert_ne!(
        a.put(typed("reader", "hunter2")),
        b.put(typed("reader", "hunter2"))
    );
}

// ---------- 轮换与提权（评审 I7） ----------

#[test]
fn rotating_a_password_keeps_the_revision_and_reprobes_the_power() {
    let d = Dir::new("rotate").shop();
    let mut r = approved(
        register(
            PasswordServer::new(&d),
            Arc::new(Vault::new()),
            rid("shop"),
            REMOTE,
            Some(typed("reader", "hunter2")),
            &key(),
        )
        .unwrap(),
    );
    let before = r.descriptor.content_hash();
    let lookup = |r: &Registration| {
        r.source()
            .harvest("o", "SELECT product_id FROM orders WHERE id = :id")
            .map(|_| ())
    };
    // 换成新密码：引用不变，修订不变，授权不失效。
    r.rotate(typed("reader", "hunter3")).unwrap();
    assert_eq!(
        r.descriptor.content_hash(),
        before,
        "轮换不改变修订：授权不失效（resource.rs）"
    );
    assert!(lookup(&r).is_ok());
    // 新密码是错的：拒绝，旧凭据还在，照常能用。
    assert_eq!(
        r.rotate(typed("reader", "wrong")).err(),
        Some(OnboardError::CredentialRejected)
    );
    assert!(lookup(&r).is_ok());
    // 反例：借"换密码"之名换成管理员账号。权限变大，拒绝；仍然是资源强制的只读。
    assert_eq!(
        r.rotate(typed("admin", "correct horse")).err(),
        Some(OnboardError::PowerIncreased)
    );
    assert_eq!(r.enforcement, Enforcement::ResourceEnforced);
    assert!(lookup(&r).is_ok());
}

#[test]
fn a_credential_escalated_on_the_server_stops_working_until_a_human_reauthorises() {
    let d = Dir::new("escalate").shop();
    let server = PasswordServer::new(&d);
    let r = approved(
        register(
            server.clone(),
            Arc::new(Vault::new()),
            rid("shop"),
            REMOTE,
            Some(typed("reader", "hunter2")),
            &key(),
        )
        .unwrap(),
    );
    let h = r
        .patterns
        .iter()
        .find(|h| h.name == "orders_by_id")
        .unwrap();
    let inputs = json!({ "id": "o-100" });
    assert!(h
        .handler
        .call(inputs.as_object().unwrap(), &Scope::default())
        .is_ok());
    // 服务端管理员给 reader 提了权：登记时承诺的"资源强制只读"不再成立。每次打开连接都会发现。
    server.escalated.store(true, Ordering::SeqCst);
    let err = h
        .handler
        .call(inputs.as_object().unwrap(), &Scope::default())
        .err()
        .unwrap();
    assert_eq!(err.code, "connect");
    assert!(!err.message.contains("shop.example.com"));
}

// ---------- 最小权限：人勾选的列之外，一列也读不到（评审设计 5） ----------

fn users(d: &Dir) {
    d.exec(
        "CREATE TABLE users  (id TEXT PRIMARY KEY, name TEXT, password_hash TEXT, phone TEXT);
         CREATE TABLE orders (id TEXT PRIMARY KEY, created_by TEXT REFERENCES users(id), approved_by TEXT REFERENCES users(id));
         INSERT INTO users  VALUES ('u1', '小王', 'pbkdf2$...', '13800000000'), ('u2', '老李', 'pbkdf2$...', '13900000000');
         INSERT INTO orders VALUES ('o-1', 'u1', 'u2');",
    );
}

#[test]
fn before_approval_nothing_can_be_read_and_after_it_only_the_ticked_columns() {
    let d = Dir::new("least");
    users(&d);
    let r = local(&d);
    let any_read = |r: &Registration| {
        r.source()
            .harvest("n", "SELECT name FROM users WHERE id = :id")
            .map(|_| ())
    };
    assert!(
        matches!(any_read(&r), Err(HarvestError::Prepare(_))),
        "勾选之前读不到任何一行"
    );
    // 提议把像敏感信息的列标出来，默认不勾。
    let u = r
        .proposal
        .tables
        .iter()
        .find(|t| t.name == "users")
        .unwrap();
    let flagged: Vec<&str> = u
        .columns
        .iter()
        .filter(|c| c.sensitive)
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(flagged, vec!["password_hash", "phone"]);
    let r = approved(r);
    assert!(any_read(&r).is_ok());
    // 没勾的列：生成的模式不投影它，手写的查询也读不到——是引擎拒绝，不是约定。
    let by_id = r.patterns.iter().find(|h| h.name == "users_by_id").unwrap();
    assert_eq!(
        by_id.pattern.gives.keys().collect::<Vec<_>>(),
        vec!["id", "name"]
    );
    for sql in [
        "SELECT password_hash FROM users WHERE id = :id",
        "SELECT * FROM users WHERE id = :id",
        "SELECT count(phone) AS n FROM users WHERE id = :id",
    ] {
        assert!(
            matches!(
                r.source().harvest("leak", sql),
                Err(HarvestError::Prepare(_))
            ),
            "{sql}"
        );
    }
    // 勾选里有不存在的列：如实报错。
    let (_, human, _) = caps();
    let mut r = r;
    let bad: Selection = [(
        "users".to_string(),
        ["nope".to_string()].into_iter().collect(),
    )]
    .into_iter()
    .collect();
    assert_eq!(
        r.approve(&human, bad).err(),
        Some(OnboardError::UnknownColumn {
            table: "users".into(),
            column: "nope".into()
        })
    );
}

#[test]
fn two_foreign_keys_to_the_same_table_are_two_roles_and_the_ambiguity_goes_to_a_human() {
    // 评审 R1：created_by 与 approved_by 都引用 users.id。旧版把两者都改写成 users.id，
    // "这个订单的用户名字"会被静默地按字母序选一个。现在报歧义；人说了"创建者"，才走那一条。
    let d = Dir::new("roles");
    users(&d);
    let r = approved(local(&d));
    let mut atlas = Atlas::new();
    let mut reg = Registry::new();
    r.install(&mut atlas, &mut reg);
    let have: BTreeMap<_, _> = [("x".to_string(), facet("orders", "id"))]
        .into_iter()
        .collect();
    let want = facet("users", "name");
    match atlas.route(&want, &have) {
        Err(RouteError::Ambiguous { via, .. }) => assert_eq!(
            via,
            vec![
                facet("orders", "approved_by"),
                facet("orders", "created_by")
            ]
        ),
        other => panic!("应当报歧义：{:?}", other.map(|r| r.plan)),
    }
    let routed = atlas
        .route_preferring(&want, &have, &[facet("orders", "created_by")])
        .unwrap();
    let (b, cap, _) = caps();
    let run = Executor {
        body: &b,
        cap: &cap,
        registry: &reg,
    }
    .run_reads(
        &routed.plan,
        [("x".to_string(), json!("o-1"))].into_iter().collect(),
        3,
    )
    .unwrap();
    assert_eq!(run.outputs["result"], json!(["小王"]));
}

// ---------- 光看结构就能推出商城视图：开发者一条 SQL 都没写 ----------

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
            json!({ "status": "refunded", "image": null })
        } else if has("status", "paid") {
            json!({ "status": "paid", "image": i["image"][0] })
        } else {
            json!({ "status": "pending", "image": null })
        };
        Ok(Answer {
            outputs: [("view".to_string(), view)].into_iter().collect(),
            receipt: Receipt::default(),
        })
    }
}

fn run(atlas: &Atlas, reg: &Registry, want: FacetRef, have: FacetRef, value: Value) -> Value {
    let have_map: BTreeMap<_, _> = [("x".to_string(), have)].into_iter().collect();
    let plan = atlas.route(&want, &have_map).unwrap().plan;
    let (b, cap, _) = caps();
    let r = Executor {
        body: &b,
        cap: &cap,
        registry: reg,
    }
    .run_reads(&plan, [("x".to_string(), value)].into_iter().collect(), 3)
    .unwrap();
    r.outputs["result"].clone()
}

#[test]
fn structure_alone_is_enough_to_derive_the_whole_mall_chain() {
    let d = Dir::new("structure").shop();
    let mut r = local(&d);
    // 唯一需要人（或开发者）补的一句：这一列与文件路径是同一个值域。SQL 结构本身说不出这一点。
    r.annotate("products", "image_path", facet("file", "path"));
    let r = approved(r);
    let mut atlas = Atlas::new();
    let mut reg = Registry::new();
    r.install(&mut atlas, &mut reg);
    let fs = FsRoot::new(&d.0.join("files"), "files", key()).unwrap();
    atlas.declare(&fs.contract(), fs.pattern());
    reg.register(fs.contract(), fs);
    let present = AccessPattern {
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
    };
    atlas.declare(&present_contract(), present);
    reg.register(present_contract(), PresentOrder);

    let paid = run(
        &atlas,
        &reg,
        facet("orders", "view"),
        facet("orders", "id"),
        json!("o-100"),
    );
    assert_eq!(paid["status"], "paid");
    assert_eq!(
        paid["image"],
        json!(Hash::sha256(b"\x89PNG fake image bytes").to_string())
    );
    assert_eq!(
        run(
            &atlas,
            &reg,
            facet("orders", "view"),
            facet("orders", "id"),
            json!("o-200")
        )["status"],
        "refunded"
    );
    // 往回找：这个商品的所有订单（外键反向），同样是结构给的。
    assert_eq!(
        run(
            &atlas,
            &reg,
            facet("orders", "id"),
            facet("products", "id"),
            json!("p1")
        ),
        json!(["o-100", "o-200"])
    );
}

// ---------- 漂移与命名 ----------

#[test]
fn structural_drift_is_detected_per_table_including_indexes() {
    let d = Dir::new("drift").shop();
    let r = approved(local(&d));
    assert!(r.drift(&key()).unwrap().is_empty());
    d.exec("ALTER TABLE payments ADD COLUMN paid_at TEXT; CREATE TABLE coupons (code TEXT PRIMARY KEY); DROP TABLE refunds; CREATE INDEX ix ON orders(product_id);");
    let drift = r.drift(&key()).unwrap();
    assert_eq!(
        drift.altered,
        vec!["orders".to_string(), "payments".to_string()],
        "加一个索引也算漂移"
    );
    assert_eq!(drift.added, vec!["coupons".to_string()]);
    assert_eq!(drift.removed, vec!["refunds".to_string()]);
    // 变了的表，读它的访问模式要失效：按依赖集合，不按名字前缀。
    assert_eq!(
        r.patterns_touching("payments"),
        vec!["payments_by_order_id"]
    );
}

#[test]
fn awkward_names_composite_keys_and_lookalike_tables_are_reported_not_hidden() {
    let d = Dir::new("names");
    d.exec(
        r#"CREATE TABLE "Order Items" (id TEXT PRIMARY KEY, qty INTEGER);
           CREATE TABLE "a-b" (id TEXT PRIMARY KEY);
           CREATE TABLE "a_b" (id TEXT PRIMARY KEY);
           CREATE TABLE lines (order_id TEXT, n INTEGER, PRIMARY KEY (order_id, n));
           CREATE TABLE sqliteXnotes (id TEXT PRIMARY KEY);"#,
    );
    let r = approved(local(&d));
    assert!(names(&r).contains(&"order_items_by_id"));
    // LIKE 里的 `_` 是通配符：不转义的话，sqliteXnotes 会被当成内部表漏掉。
    assert!(r.tables.iter().any(|t| t.name == "sqliteXnotes"));
    // a-b 与 a_b 规范化后撞名：如实列出，不静默覆盖。复合主键：一列代表不了一行，如实拒收（评审 R2）。
    let reasons: Vec<&HarvestError> = r.rejected.iter().map(|(_, e)| e).collect();
    assert_eq!(reasons.len(), 2, "{:?}", r.rejected);
    assert!(reasons
        .iter()
        .any(|e| matches!(e, HarvestError::BadName(m) if m.contains("撞名"))));
    assert!(reasons
        .iter()
        .any(|e| matches!(e, HarvestError::CompositeKey(t) if t == "lines")));
}

#[test]
fn an_unreachable_address_is_reported_without_echoing_it() {
    let r = register(
        Arc::new(SqliteFile),
        Arc::new(Vault::new()),
        rid("shop"),
        "/no/such/shop.db",
        None,
        &key(),
    );
    let e = r.err().unwrap();
    assert_eq!(e, OnboardError::Unreachable);
    assert!(!format!("{e:?}").contains("shop.db"));
}

#[test]
fn generated_contracts_need_exactly_the_kind_of_resource_that_was_registered() {
    // 自审反例：远程库的描述符是 db.remote-sql，生成的合同却写着 db.sqlite，授权检查时两者对不上（A11）。
    let d = Dir::new("kind").shop();
    let r = approved(
        register(
            PasswordServer::new(&d),
            Arc::new(Vault::new()),
            rid("shop"),
            REMOTE,
            Some(typed("reader", "hunter2")),
            &key(),
        )
        .unwrap(),
    );
    assert!(!r.patterns.is_empty());
    for h in &r.patterns {
        assert_eq!(h.contract.needs.len(), 1);
        assert_eq!(
            h.contract.needs[0].kind, r.descriptor.kind,
            "{} 的资源种类",
            h.name
        );
        assert_eq!(h.contract.needs[0].slot, r.resource.as_str());
    }
}

#[test]
fn watermarks_from_two_sessions_never_compare_as_unchanged() {
    // 自审反例：data_version 只在同一个连接上可比。两次执行是两个连接，计数可能碰巧相等，
    // 那样就会把"不知道"说成"没变"。水位带上会话身份：跨会话一律判"变了"，宁可多判。
    let d = Dir::new("sessions").shop();
    let r = approved(local(&d));
    let h = r
        .patterns
        .iter()
        .find(|h| h.name == "orders_by_id")
        .unwrap();
    let inputs = json!({ "id": "o-100" });
    let watermark = |scope: &Scope| match &h
        .handler
        .call(inputs.as_object().unwrap(), scope)
        .unwrap()
        .receipt
        .observed[0]
        .target
    {
        Target::Predicate { watermark, .. } => watermark.clone(),
        _ => unreachable!(),
    };
    let one = Scope::default();
    assert_eq!(
        watermark(&one).check(&watermark(&one)),
        Check::Holds,
        "同一个会话里可比"
    );
    assert_eq!(
        watermark(&Scope::default()).check(&watermark(&Scope::default())),
        Check::Changed
    );
}
