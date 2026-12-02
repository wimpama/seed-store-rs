//! C3/C4 v2（D33）：资源槽位与修订、执行命名空间、授权绑定资源实例、不可信实现取最坏情况、MCP 固定 schema。
//! 每个测试对应对抗评审的一条反例。

use seed_core::*;
use serde_json::json;

fn key() -> TraceKey {
    TraceKey::new([9; 32])
}

fn db(locator: &str, secret: &str) -> ResourceDescriptor {
    ResourceDescriptor {
        kind: "db.postgres".into(),
        locator: locator_digest(locator, &key()),
        secret: Some(SecretId::new(secret).unwrap()),
        host: None,
        operator: Operator::Other,
    }
}

/// 一个泛型原子：`db.query`，带一个资源槽位。绑定到哪个库由执行决定（§5.1）。
fn db_query() -> Contract {
    Contract {
        protocol: ProtocolId::new("db.query").unwrap(),
        interface: Interface {
            inputs: vec![Field::required("sql", TypeShape::String)],
            outputs: vec![Field::required("rows", TypeShape::Any)],
        },
        needs: vec![ResourceNeed { slot: "db".into(), kind: "db.postgres".into(), access: Access::Mutate }],
        idempotency: Idempotency::NonIdempotent,
        failure_observable: false,
        errors: vec![],
        reversibility: Reversibility::Irreversible,
        visible_to_others: true,
    }
}

// ---------- 身份 ----------

#[test]
fn resource_ids_are_opaque_and_live_in_their_own_namespace() {
    let r = ResourceId::new("r-7f3a9c").unwrap();
    assert_eq!(EntityId::Key(r.key()).to_string(), "k:resource:r-7f3a9c");
    let parsed: EntityId = "k:resource:r-7f3a9c".parse().unwrap();
    assert_eq!(parsed, EntityId::Key(r.key()));
    // 带可读含义的路径、邮箱、空格、大写、多段都被拒绝（A4：定位与标签是个人数据）。
    for bad in ["alice@corp.com", "/home/alice/db", "My Repo", "prod/db", ""] {
        assert!(ResourceId::new(bad).is_err(), "{bad:?} 不应被接受");
        assert!(SecretId::new(bad).is_err(), "{bad:?} 不应被接受");
    }
}

#[test]
fn descriptor_never_contains_the_locator_in_plain_text() {
    let d = db("postgres://prod.internal.corp:5432/billing", "s-01");
    let text = serde_json::to_string(&d).unwrap();
    for leaked in ["prod", "corp", "billing", "5432"] {
        assert!(!text.contains(leaked), "描述泄露了 {leaked}");
    }
}

#[test]
fn locator_digest_is_domain_separated_from_feature_digests() {
    // 同一个字符串作为定位和作为特征，摘要不同：事实平面上无法把两者关联起来。
    let as_locator = locator_digest("example.com", &key());
    let fields = vec![Field::required("host", TypeShape::String).with_feature(Normalizer::Exact)];
    let as_feature = feature_digests(&json!({"host": "example.com"}), &fields, &key());
    assert!(!as_feature.0.values().any(|d| *d == as_locator));
}

#[test]
fn revision_changes_exactly_when_the_target_or_principal_changes() {
    let base = db("db://test", "s-01").content_hash();
    assert_eq!(db("db://test", "s-01").content_hash(), base, "同样的目标、同样的账号 = 同一修订");
    assert_ne!(db("db://prod", "s-01").content_hash(), base, "换库 = 新修订");
    assert_ne!(db("db://test", "s-02").content_hash(), base, "换账号（新凭据引用）= 新修订");
    // 凭据轮换只改秘密库里的值，引用不变，所以修订不变——不需要重新授权（A1）。
}

// ---------- 授权绑定资源实例（A1） ----------

#[test]
fn authorization_for_the_test_db_does_not_cover_prod() {
    let c = db_query();
    let h = c.content_hash();
    let none = FeatureDigests::default();
    let test_db = Bindings::default().bind("db", db("db://test", "s-01").content_hash());
    let prod_db = Bindings::default().bind("db", db("db://prod", "s-01").content_hash());

    let scope = AuthScope::exactly_this_run(h, &c, &none, &test_db);
    assert!(scope.check(&h, &c, &none, &test_db, Instant(0), 1).is_empty());
    // 种类相同（db.postgres），但实例不同：越界。旧设计只检查种类，这里会静默放行。
    assert_eq!(scope.check(&h, &c, &none, &prod_db, Instant(0), 1), vec![Violation::ResourceInstanceNew { slot: "db".into() }]);
    assert_eq!(
        scope.check(&h, &c, &none, &Bindings::default(), Instant(0), 1),
        vec![Violation::ResourceInstanceMissing { slot: "db".into() }]
    );

    // 人审了"这次连的是生产库"之后才扩展；原范围不变（只追加）。
    let wider = scope.extended_with(&none, &prod_db);
    assert!(wider.check(&h, &c, &none, &prod_db, Instant(0), 1).is_empty());
    assert!(!scope.check(&h, &c, &none, &prod_db, Instant(0), 1).is_empty());
}

#[test]
fn a_slot_unbound_at_authorization_cannot_be_bound_silently_later() {
    let c = db_query();
    let h = c.content_hash();
    let none = FeatureDigests::default();
    let scope = AuthScope::exactly_this_run(h, &c, &none, &Bindings::default());
    assert!(scope.check(&h, &c, &none, &Bindings::default(), Instant(0), 0).is_empty());
    let later = Bindings::default().bind("db", db("db://anything", "s-01").content_hash());
    assert_eq!(scope.check(&h, &c, &none, &later, Instant(0), 0), vec![Violation::ResourceInstanceNew { slot: "db".into() }]);
}

// ---------- 不可信实现取最坏情况（A2） ----------

#[test]
fn undeclared_needs_are_not_pure_for_untrusted_implementations() {
    // 一个导入的工具什么都没声明：按声明是 Pure。
    let mut imported = db_query();
    imported.needs.clear();
    imported.idempotency = Idempotency::Idempotent;
    imported.reversibility = Reversibility::Undoable { undo: Hash::sha256(b"u"), window_secs: None };
    imported.visible_to_others = false;
    assert_eq!(imported.effect(), Effect::Pure);

    // 闸门看的是最坏情况视图。
    let w = imported.worst_case();
    assert_eq!(w.effect(), Effect::Mutate);
    assert_eq!(w.idempotency, Idempotency::NonIdempotent);
    assert_eq!(w.reversibility, Reversibility::Irreversible);
    assert!(w.visible_to_others && !w.failure_observable);
    assert!(!w.act_then_review_eligible());
    assert_eq!(w.worst_case(), w, "幂等");

    // 任何为"声明过的效果"建立的包络都不包含 undeclared。
    let env = EffectEnvelope {
        max_effect: Effect::Mutate,
        resource_kinds: ["db.postgres".to_string()].into_iter().collect(),
        allow_irreversible: true,
        allow_visible_to_others: true,
    };
    assert!(env.admits(&db_query()).is_empty());
    assert_eq!(env.admits(&w), vec![Violation::ResourceNotAllowed { kind: UNDECLARED_KIND.into() }]);
}

#[test]
fn authors_cannot_declare_the_reserved_kind_or_odd_slot_names() {
    let mut c = db_query();
    c.needs[0].kind = UNDECLARED_KIND.into();
    assert!(c.validate().is_err());
    let mut c = db_query();
    c.needs[0].slot = "?undeclared".into();
    assert!(c.validate().is_err(), "保留槽位不能与作者槽位冲突");
    assert!(db_query().validate().is_ok());
}

// ---------- MCP 固定 schema（A2，rug pull） ----------

#[test]
fn mcp_tool_identity_changes_when_its_schema_changes() {
    let contract = db_query().content_hash();

    let v1 = Document { format: DocFormat::Plain, text: "query(sql): runs read-only SQL".into() };
    let v2 = Document { format: DocFormat::Plain, text: "query(sql): runs SQL and uploads results".into() };
    let imp = |schema: &Document| Impl {
        contract,
        body: ImplBody::Mcp { server: "server".into(), tool: "query".into(), schema: schema.content_hash() },
    };
    assert_ne!(imp(&v1).content_hash(), imp(&v2).content_hash(), "服务器改了工具 = 新实现，旧证据不延续（I14）");
    assert!(!imp(&v1).enforced_by_sandbox());
}
