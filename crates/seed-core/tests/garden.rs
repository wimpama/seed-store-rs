//! C11 v2（D37）：花园要求底座现在就做对的事。每个测试对应对抗评审的一条反例。

use seed_core::*;
use serde_json::json;

fn key() -> TraceKey {
    TraceKey::new([3; 32])
}

fn res(kind: &str, locator: &str, operator: Operator) -> ResourceDescriptor {
    ResourceDescriptor { kind: kind.into(), locator: locator_digest(locator, &key()), secret: None, host: None, operator }
}

/// 一个 Pure 合同：剧情构思。纯函数，本身不碰任何资源。
fn plot() -> Contract {
    Contract {
        protocol: ProtocolId::new("story.plot").unwrap(),
        interface: Interface {
            inputs: vec![Field::required("premise", TypeShape::String).sensitive()],
            outputs: vec![Field::required("outline", TypeShape::String)],
        },
        needs: vec![],
        idempotency: Idempotency::Idempotent,
        failure_observable: true,
        errors: vec![],
        reversibility: Reversibility::Irreversible,
        visible_to_others: false,
    }
}

// ---------- R4：披露由绑定的资源决定，不由实现种类决定 ----------

#[test]
fn a_pure_contract_run_on_someone_elses_seed_is_not_speculable() {
    // 反例：合同是 Pure，speculable() 为真；但实现是另一颗种子，投机就是在人决定之前把输入发出去。
    let c = plot();
    assert!(c.speculable());
    let remote = Impl { contract: c.content_hash(), body: ImplBody::Remote { peer: "peer".into() } };
    let novelist = res("peer.seed", "seed://novelist", Operator::Other);
    let b = Bindings::default().bind("peer", novelist.content_hash());
    let lookup = |h: &Hash| (h == &novelist.content_hash()).then(|| novelist.clone());
    assert_eq!(b.foreign_slots(lookup), vec!["peer".to_string()]);
    assert!(!remote.speculable_run(&c, &b, lookup));
}

#[test]
fn a_local_model_discloses_nothing_but_a_cloud_model_does() {
    let c = plot();
    let spec = Document { format: DocFormat::Markdown, text: "构思三幕剧情".into() };
    let prompted = Impl { contract: c.content_hash(), body: ImplBody::Prompted { spec: spec.content_hash(), model: "model".into() } };
    let local = res("model.chat", "local://llama", Operator::Own);
    let cloud = res("model.chat", "https://api.provider", Operator::Other);
    let lookup = |h: &Hash| [local.clone(), cloud.clone()].into_iter().find(|d| &d.content_hash() == h);
    assert!(prompted.speculable_run(&c, &Bindings::default().bind("model", local.content_hash()), lookup));
    assert!(!prompted.speculable_run(&c, &Bindings::default().bind("model", cloud.content_hash()), lookup));
    // 通道没挂载，不能跑，更不能投机。
    assert!(!prompted.speculable_run(&c, &Bindings::default(), lookup));
}

#[test]
fn unknown_or_undeclared_operators_count_as_someone_else() {
    let mine = res("fs", "file:///home", Operator::Own);
    let b = Bindings::default().bind("fs", mine.content_hash()).bind("x", Hash::sha256(b"unknown revision"));
    let lookup = |h: &Hash| (h == &mine.content_hash()).then(|| mine.clone());
    assert_eq!(b.foreign_slots(lookup), vec!["x".to_string()], "查不到描述 = 最坏情况");
    // 缺省反序列化：未声明运营者 = 别人。
    let mut v = serde_json::to_value(&mine).unwrap();
    v.as_object_mut().unwrap().remove("operator");
    let d: ResourceDescriptor = serde_json::from_value(v).unwrap();
    assert_eq!(d.operator, Operator::Other);
    assert_ne!(d.content_hash(), mine.content_hash(), "运营者进入修订哈希");
}

#[test]
fn swapping_in_a_remote_implementation_needs_a_new_authorization() {
    // 反例：授权绑定"合同 + 包络"，C6 把实现从本机换成另一颗种子，多出 peer 通道，输入流向新的主体。
    let c = plot();
    let h = c.content_hash();
    let none = FeatureDigests::default();
    let scope = AuthScope::exactly_this_run(h, &c, &none, &Bindings::default());
    assert!(scope.check(&h, &c, &none, &Bindings::default(), Instant(0), 0).is_empty());
    let peer = Bindings::default().bind("peer", res("peer.seed", "seed://x", Operator::Other).content_hash());
    assert_eq!(scope.check(&h, &c, &none, &peer, Instant(0), 0), vec![Violation::ResourceInstanceNew { slot: "peer".into() }]);
}

// ---------- R10：可发布的内容里不能写死本地资源 id ----------

#[test]
fn published_implementations_are_identical_across_seeds() {
    // 同一个 MCP 实现，在两颗种子上分别绑定到各自的服务器：实现哈希相同，才能被复用和比较证据。
    let c = plot();
    let schema = Document { format: DocFormat::Plain, text: "plot(premise)".into() };
    let imp = Impl { contract: c.content_hash(), body: ImplBody::Mcp { server: "server".into(), tool: "plot".into(), schema: schema.content_hash() } };
    let text = serde_json::to_string(&imp).unwrap();
    assert!(!text.contains("r-"), "实现里没有本地资源 id");
    let mine = Bindings::default().bind("server", res("mcp.server", "http://a", Operator::Other).content_hash());
    let yours = Bindings::default().bind("server", res("mcp.server", "http://b", Operator::Other).content_hash());
    assert_ne!(mine, yours, "绑定各不相同，属于执行记录");
    assert_eq!(imp.slots(&c), vec!["server"]);
}

#[test]
fn conduit_slots_must_be_identifiers_and_must_not_shadow_contract_slots() {
    let mut c = plot();
    c.needs.push(ResourceNeed { slot: "model".into(), kind: "fs".into(), access: Access::Observe });
    let spec = Hash::sha256(b"spec");
    let clash = Impl { contract: c.content_hash(), body: ImplBody::Prompted { spec, model: "model".into() } };
    assert!(clash.validate_against(&c).is_err());
    let bad = Impl { contract: c.content_hash(), body: ImplBody::Remote { peer: "Peer Seed".into() } };
    assert!(bad.validate_against(&c).is_err());
    let ok = Impl { contract: c.content_hash(), body: ImplBody::Remote { peer: "peer".into() } };
    assert!(ok.validate_against(&c).is_ok());
}

// ---------- R2：细腰的字节形态与语言无关 ----------

#[test]
fn contract_hash_is_stable_under_jcs() {
    // 固定一个合同的规范字节：其他语言的实现必须得到逐字节相同的结果。
    // 若这里失败，说明细腰的字节形态变了——这是 I20 意义上的变更，必须走细腰的变更流程。
    let bytes = canonical::canonical_string(&json!({"b": 1, "a": [true, null, 0.5, "x\n"]})).unwrap();
    assert_eq!(bytes, r#"{"a":[true,null,0.5,"x\n"],"b":1}"#);
}
