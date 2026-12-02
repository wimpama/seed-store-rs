//! D45/D48：取数链条。"妈妈发给我的、和海边有关的照片" = SQL 通讯录 → 消息关系图 → 照片向量库。
//! 链条不是谁写死的，是地图从访问模式里推出来的。标了 [R1] 之类编号的，来自对抗评审。

use seed_core::*;
use seed_exec::demo::*;
use seed_exec::*;
use seed_store::{Body, MemBody, ValueRead};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

fn body() -> (MemBody, seed_store::WriteCap) {
    let t = AtomicU64::new(1_000);
    let (b, m) = MemBody::new(NodeId::new("phone").unwrap(), move || Instant(t.fetch_add(1, Ordering::SeqCst)));
    let cap = m.writer(EntityId::agent("program/seed-exec").unwrap()).unwrap();
    (b, cap)
}

fn have() -> BTreeMap<String, FacetRef> {
    [("who".to_string(), facet("person", "alias")), ("about".to_string(), facet("text", "query"))].into_iter().collect()
}

fn inputs() -> Map<String, Value> {
    [("who".to_string(), json!("妈妈")), ("about".to_string(), json!("海边"))].into_iter().collect()
}

fn calls(plan: &PlanTemplate) -> Vec<Hash> {
    plan.topo_order().unwrap().into_iter().map(|s| s.call.clone()).collect()
}

/// 一个只为推导而存在的合同（不执行）。
fn fake(protocol: &str, access: seed_core::Access) -> Contract {
    Contract {
        protocol: ProtocolId::new(protocol).unwrap(),
        interface: Interface { inputs: vec![], outputs: vec![] },
        needs: vec![ResourceNeed { slot: "r".into(), kind: "test".into(), access }],
        idempotency: Idempotency::Idempotent,
        failure_observable: true,
        errors: vec![],
        reversibility: Reversibility::default(),
        visible_to_others: false,
    }
}

fn declare(a: &mut Atlas, c: &Contract, needs: &[(&str, FacetRef)], gives: &[(&str, FacetRef)], many: bool) {
    a.declare(c, pattern(c, needs, gives, many));
}

fn obs() -> seed_core::Access {
    seed_core::Access::Observe
}

#[test]
fn the_chain_is_derived_not_written_and_runs_across_three_kinds_of_store() {
    let routed = atlas().route(&facet("photo", "ranked"), &have()).unwrap();
    assert_eq!(
        calls(&routed.plan),
        vec![contacts_contract().content_hash(), photos_sent_by_contract().content_hash(), rank_contract().content_hash()]
    );
    let (b, cap) = body();
    let reg = registry(false);
    let run = Executor { body: &b, cap: &cap, registry: &reg }.run(&routed.plan, inputs()).unwrap();
    let ids: Vec<&str> = run.outputs["result"].as_array().unwrap().iter().map(|x| x["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["ph-2", "ph-3", "ph-1"], "海边的排在前面；爸爸发的那张不在里面");
    assert_eq!(run.receipts.len(), 3);
    assert!(matches!(run.receipts[2].1.observed[0].consistency, Consistency::Eventual));
}

#[test]
fn the_derived_chain_is_content_addressed_so_it_is_compiled_once() {
    let p1 = atlas().route(&facet("photo", "ranked"), &have()).unwrap().plan;
    let p2 = atlas().route(&facet("photo", "ranked"), &have()).unwrap().plan;
    assert_eq!(p1.content_hash(), p2.content_hash());
    let (b, cap) = body();
    let h = b.put_content(&cap, &p1).unwrap();
    let stored: PlanTemplate = b.get_content(&h).unwrap().unwrap();
    let reg = registry(false);
    assert!(Executor { body: &b, cap: &cap, registry: &reg }.run(&stored, inputs()).is_ok());
}

#[test]
fn a_missing_link_is_reported_exactly_so_the_cold_path_knows_what_to_fill() {
    let mut a = Atlas::new();
    let (g, r) = (photos_sent_by_contract(), rank_contract());
    declare(&mut a, &g, &[("person_id", facet("person", "id"))], &[("photo_id", facet("photo", "id"))], true);
    declare(&mut a, &r, &[("photo_id", facet("photo", "id")), ("query", facet("text", "query"))], &[("ranked", facet("photo", "ranked"))], false);
    assert_eq!(a.route(&facet("photo", "ranked"), &have()).err(), Some(RouteError::Missing(facet("person", "id"))));
    let given: BTreeMap<_, _> = [("pid".to_string(), facet("person", "id")), ("about".to_string(), facet("text", "query"))].into_iter().collect();
    assert!(a.route(&facet("photo", "ranked"), &given).is_ok());
}

#[test]
fn the_cheapest_route_wins_and_equal_implementations_follow_declaration_order() {
    let mut a = atlas();
    let (album, album_photos) = (fake("albums.of_person", obs()), fake("albums.photos", obs()));
    declare(&mut a, &album, &[("person_id", facet("person", "id"))], &[("album_id", facet("album", "id"))], true);
    declare(&mut a, &album_photos, &[("album_id", facet("album", "id"))], &[("photo_id", facet("photo", "id"))], true);
    assert!(!calls(&a.route(&facet("photo", "ranked"), &have()).unwrap().plan).contains(&album_photos.content_hash()));
    // 同一个方面（同一个角色）的另一个来源：这是实现之间的选择，不是语义歧义，按声明顺序。
    let mut b = atlas();
    let phone = fake("phone.contacts", obs());
    declare(&mut b, &phone, &[("alias", facet("person", "alias"))], &[("person_id", facet("person", "id"))], false);
    assert!(!calls(&b.route(&facet("photo", "ranked"), &have()).unwrap().plan).contains(&phone.content_hash()));
}

#[test]
fn mutually_dependent_sources_do_not_loop_forever() {
    let mut a = Atlas::new();
    let (x, y) = (fake("a.x", obs()), fake("b.y", obs()));
    declare(&mut a, &x, &[("y", facet("t", "y"))], &[("x", facet("t", "x"))], false);
    declare(&mut a, &y, &[("x", facet("t", "x"))], &[("y", facet("t", "y"))], false);
    assert!(matches!(a.route(&facet("t", "x"), &BTreeMap::new()), Err(RouteError::Missing(_))));
}

#[test]
fn a_facet_needed_twice_is_fetched_once() {
    let mut a = atlas();
    let personal = fake("photos.rank_for_person", obs());
    declare(&mut a, &personal, &[("photo_id", facet("photo", "id")), ("person_id", facet("person", "id"))], &[("ranked", facet("photo", "personal_rank"))], false);
    let c = calls(&a.route(&facet("photo", "personal_rank"), &have()).unwrap().plan);
    assert_eq!(c.iter().filter(|h| **h == contacts_contract().content_hash()).count(), 1);
    assert_eq!(c.len(), 3);
}

#[test]
fn a_mutating_contract_is_never_pulled_into_a_chain_even_if_its_pattern_looks_harmless() {
    // [R4] 效果只信合同。合同说 Mutate，访问模式里写什么都不算。
    let mut a = Atlas::new();
    let refund = fake("payments.refund_and_report", seed_core::Access::Mutate);
    declare(&mut a, &refund, &[("order_id", facet("order", "id"))], &[("status", facet("payment", "status"))], false);
    let have: BTreeMap<_, _> = [("oid".to_string(), facet("order", "id"))].into_iter().collect();
    assert_eq!(a.route(&facet("payment", "status"), &have).err(), Some(RouteError::Missing(facet("payment", "status"))));
}

#[test]
fn two_roles_pointing_at_the_same_table_are_ambiguous_until_the_description_names_one() {
    // [R1] 订单的创建人与审批人都指向用户表。"用户的名字"经由谁？地图不替人选。
    let mut a = Atlas::new();
    let (orders, users) = (fake("orders.by_id", obs()), fake("users.by_id", obs()));
    declare(&mut a, &orders, &[("id", facet("orders", "id"))], &[("created_by", facet("orders", "created_by")), ("approved_by", facet("orders", "approved_by"))], false);
    declare(&mut a, &users, &[("id", facet("users", "id"))], &[("name", facet("users", "name"))], false);
    a.join(facet("orders", "created_by"), facet("users", "id"));
    a.join(facet("orders", "approved_by"), facet("users", "id"));
    let have: BTreeMap<_, _> = [("o".to_string(), facet("orders", "id"))].into_iter().collect();
    match a.route(&facet("users", "name"), &have) {
        Err(RouteError::Ambiguous { need, via }) => {
            assert_eq!(need, facet("users", "id"));
            assert_eq!(via, vec![facet("orders", "approved_by"), facet("orders", "created_by")]);
        }
        other => panic!("应当报歧义：{:?}", other.map(|r| r.plan)),
    }
    // 描述里点明了角色（"创建人的名字"），就不再有歧义。
    let routed = a.route_preferring(&facet("users", "name"), &have, &[facet("orders", "created_by")]).unwrap();
    let s1 = &routed.plan.steps[1];
    assert_eq!(s1.args["id"], Source::Step { step: StepId::new("s0").unwrap(), path: vec!["created_by".into()] });
}

#[test]
fn feeding_many_rows_into_a_further_step_is_flagged() {
    // [设计 2] 一个人发来的多张照片再喂给排序：行与行的对应关系丢失，如实警告。
    let routed = atlas().route(&facet("photo", "ranked"), &have()).unwrap();
    assert_eq!(routed.warnings, vec![Warning::CorrespondenceLost(facet("photo", "id"))]);
}

#[test]
fn a_missing_link_deep_in_a_wide_atlas_is_found_quickly() {
    // [I2] 每层两条访问模式、都要下一层，最底层缺失：旧的递归是指数时间（n=20 要 7 秒）。
    let mut a = Atlas::new();
    for level in 0..40 {
        for alt in 0..2 {
            let c = fake(&format!("l{level}.alt{alt}"), obs());
            declare(&mut a, &c, &[("x", facet("t", &format!("f{}", level + 1)))], &[("y", facet("t", &format!("f{level}")))], false);
        }
    }
    let t = std::time::Instant::now();
    assert!(matches!(a.route(&facet("t", "f0"), &BTreeMap::new()), Err(RouteError::Missing(_))));
    assert!(t.elapsed().as_millis() < 500, "用了 {:?}", t.elapsed());
}

/// 一个只读、但回执只有弱版本的来源。
struct WeakSource;
impl Handler for WeakSource {
    fn call(&self, _: &Map<String, Value>, _: &Scope) -> Result<Answer, Failure> {
        let k = TraceKey::new([1; 32]);
        let o = Observation {
            slot: "folder".into(),
            target: Target::Predicate { query: locator_digest("ls", &k), watermark: Version::Weak(locator_digest("mtime", &k)) },
            consistency: Consistency::Strong,
        };
        Ok(Answer { outputs: [("v".to_string(), json!(1))].into_iter().collect(), receipt: Receipt { observed: vec![o], changed: Default::default() } })
    }
}

#[test]
fn weak_versions_are_reported_as_uncertain_instead_of_retried_forever() {
    // [I1] 两次读都只有 mtime 这种弱版本：确认不了一致，也确认不了变了。如实交给"思考"，不无限重试。
    let c1 = Contract { interface: Interface { inputs: vec![], outputs: vec![Field::required("v", TypeShape::Any)] }, ..fake("folder.a", obs()) };
    let c2 = Contract {
        interface: Interface { inputs: vec![Field::required("v", TypeShape::Any)], outputs: vec![Field::required("v", TypeShape::Any)] },
        ..fake("folder.b", obs())
    };
    let mut a = Atlas::new();
    declare(&mut a, &c1, &[], &[("v", facet("f", "a"))], false);
    declare(&mut a, &c2, &[("v", facet("f", "a"))], &[("v", facet("f", "b"))], false);
    let mut reg = Registry::new();
    reg.register(c1, WeakSource);
    reg.register(c2, WeakSource);
    let plan = a.route(&facet("f", "b"), &BTreeMap::new()).unwrap().plan;
    let (b, cap) = body();
    let run = Executor { body: &b, cap: &cap, registry: &reg }.run_reads(&plan, Map::new(), 3).unwrap();
    assert_eq!(run.uncertain, vec!["folder".to_string()]);
    assert_eq!(b.streams().unwrap().len(), 1, "没有重跑");
}

/// 一个会扣款的合同（Mutate）。
struct Charge;
impl Handler for Charge {
    fn call(&self, _: &Map<String, Value>, _: &Scope) -> Result<Answer, Failure> {
        Ok(Answer { outputs: Map::new(), receipt: Receipt::default() })
    }
}

#[test]
fn run_reads_refuses_a_plan_that_writes() {
    // [R4] 手写的计划第一步是扣款：重跑会扣三次。执行器在跑之前就拒绝。
    let charge = fake("payments.charge", seed_core::Access::Mutate);
    let plan = PlanTemplate {
        inputs: vec![],
        outputs: BTreeMap::new(),
        steps: vec![Step { id: StepId::new("pay").unwrap(), call: charge.content_hash(), args: BTreeMap::new(), after: Default::default(), resources: Default::default() }],
    };
    let mut reg = Registry::new();
    reg.register(charge, Charge);
    let (b, cap) = body();
    let r = Executor { body: &b, cap: &cap, registry: &reg }.run_reads(&plan, Map::new(), 3);
    assert!(matches!(r, Err(ExecError::NotReadOnly(_))));
    assert!(b.streams().unwrap().is_empty(), "一步都没跑");
}

#[test]
fn a_failing_step_stops_the_chain_and_the_error_text_stays_in_the_value_plane() {
    let plan = atlas().route(&facet("photo", "ranked"), &have()).unwrap().plan;
    let (b, cap) = body();
    let reg = registry(true);
    let err = Executor { body: &b, cap: &cap, registry: &reg }.run(&plan, inputs()).unwrap_err();
    assert!(matches!(&err, ExecError::StepFailed { failure, .. } if failure.code == "unavailable"));
    let (journal, _) = b.streams().unwrap().into_iter().next().unwrap();
    let ValueRead::Present { entries, .. } = b.read_values(&journal, 0).unwrap() else { panic!("日志应当可读") };
    let kinds: Vec<&str> = entries.iter().map(|e| e.as_object().unwrap().keys().next().unwrap().as_str()).collect();
    assert_eq!(kinds, vec!["ExecStarted", "StepStarted", "StepSucceeded", "StepStarted", "StepFailed"]);
    assert_eq!(b.head().unwrap(), None);
}

#[test]
fn the_journal_is_erasable_like_any_other_value() {
    let plan = atlas().route(&facet("photo", "ranked"), &have()).unwrap().plan;
    let (b, cap) = body();
    let reg = registry(false);
    let run = Executor { body: &b, cap: &cap, registry: &reg }.run(&plan, inputs()).unwrap();
    b.erase(&cap, &run.journal).unwrap();
    assert_eq!(b.read_values(&run.journal, 0).unwrap(), ValueRead::Erased);
}

// ---------- N11 G1：权威与副本 ----------

/// 3dcourse 的形状：向量索引按 part 查得到载荷里的存储键（副本），权威的存储键要经 part → 修订 → 资产。
fn kb_atlas(authority_present: bool) -> Atlas {
    let mut a = Atlas::new();
    let index = fake("kb.index_payload", seed_core::Access::Observe);
    a.declare(&index, pattern(&index, &[("part", facet("point", "part_id"))], &[("key", facet("point", "storage_key"))], false));
    a.copy_of(facet("point", "storage_key"), facet("asset", "storage_key"));
    if authority_present {
        let parts = fake("kb.parts", seed_core::Access::Observe);
        a.declare(&parts, pattern(&parts, &[("id", facet("part", "id"))], &[("rev", facet("part", "revision_id"))], false));
        let revs = fake("kb.revisions", seed_core::Access::Observe);
        a.declare(&revs, pattern(&revs, &[("id", facet("revision", "id"))], &[("asset", facet("revision", "asset_id"))], false));
        let assets = fake("kb.assets", seed_core::Access::Observe);
        a.declare(&assets, pattern(&assets, &[("id", facet("asset", "id"))], &[("key", facet("asset", "storage_key"))], false));
        a.join(facet("part", "revision_id"), facet("revision", "id"));
        a.join(facet("revision", "asset_id"), facet("asset", "id"));
    }
    a.join(facet("point", "part_id"), facet("part", "id"));
    a
}

fn from_part() -> BTreeMap<String, FacetRef> {
    [("p".to_string(), facet("part", "id"))].into_iter().collect()
}

#[test]
fn a_cheaper_copy_does_not_shortcut_the_authority() {
    // 反例：载荷里的副本一步就到，权威要三步。只按代价，推导会走副本，绕开权威来源的闸门。
    let a = kb_atlas(true);
    let routed = a.route(&facet("asset", "storage_key"), &from_part()).unwrap();
    let protocols: Vec<String> = routed.plan.topo_order().unwrap().iter().map(|s| s.call.to_string()).collect();
    assert_eq!(protocols.len(), 3, "走权威的三步");
    assert!(!protocols.contains(&fake("kb.index_payload", seed_core::Access::Observe).content_hash().to_string()));
    assert!(routed.warnings.iter().all(|w| !matches!(w, Warning::FromCopy(_))));
}

#[test]
fn copies_are_used_only_when_explicitly_allowed_and_then_flagged() {
    let a = kb_atlas(true);
    let opts = RouteOptions { allow_copies: true, ..Default::default() };
    let routed = a.route_with(&facet("asset", "storage_key"), &from_part(), &opts).unwrap();
    assert_eq!(routed.plan.steps.len(), 1, "允许副本时走一步");
    assert_eq!(routed.warnings, vec![Warning::FromCopy(facet("point", "storage_key"))]);
}

#[test]
fn when_only_a_copy_can_answer_the_reason_is_said_not_hidden() {
    let a = kb_atlas(false);
    assert_eq!(a.route(&facet("asset", "storage_key"), &from_part()).err(), Some(RouteError::OnlyFromCopies(facet("asset", "storage_key"))));
    // 要的就是副本本身（例如只为显示）：不需要允许，也不算绕开。
    assert!(a.route(&facet("point", "storage_key"), &from_part()).is_ok());
}

#[test]
fn different_embedding_spaces_have_no_route_instead_of_a_wrong_one() {
    // N11 §3.1：维度相同、模型不同的两个嵌入空间，余弦照样算得出来，结果是噪声。
    // 方面带上空间指纹，连接要有证据：指纹不同就没有连接，推导报缺口，而不是给出垃圾。
    let mut a = Atlas::new();
    let embed = fake("embed.model_b", seed_core::Access::Observe);
    a.declare(&embed, pattern(&embed, &[("text", facet("text", "query"))], &[("v", facet("text", "embedding@fp-b"))], false));
    let search = fake("kb.search", seed_core::Access::Observe);
    a.declare(&search, pattern(&search, &[("v", facet("chunk", "vector@fp-a"))], &[("part", facet("point", "part_id"))], true));
    let have: BTreeMap<_, _> = [("q".to_string(), facet("text", "query"))].into_iter().collect();
    assert!(matches!(a.route(&facet("point", "part_id"), &have), Err(RouteError::Missing(_))));
    // 同一个空间的嵌入（有证据的连接）才连得上。
    a.join(facet("text", "embedding@fp-a"), facet("chunk", "vector@fp-a"));
    let embed_a = fake("embed.model_a", seed_core::Access::Observe);
    a.declare(&embed_a, pattern(&embed_a, &[("text", facet("text", "query"))], &[("v", facet("text", "embedding@fp-a"))], false));
    assert_eq!(a.route(&facet("point", "part_id"), &have).unwrap().plan.steps.len(), 2);
}
