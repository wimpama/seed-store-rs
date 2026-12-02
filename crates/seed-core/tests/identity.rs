//! 身份层：哈希、规范 JSON、实体 id、受控命名空间。

use seed_core::canonical::canonical_bytes;
use seed_core::{content_hash, EntityId, Hash, Key, KeyNs, Minted, NodeId};
use serde_json::json;

#[test]
fn canonical_bytes_ignore_key_insertion_order() {
    // 同一份内容、不同的键插入顺序，必须得到同一串字节（不信任 Map 的迭代顺序）。
    let mut a = serde_json::Map::new();
    a.insert("z".into(), json!(1));
    a.insert("a".into(), json!({"y": [1, 2], "b": null}));
    let mut b = serde_json::Map::new();
    b.insert("a".into(), json!({"b": null, "y": [1, 2]}));
    b.insert("z".into(), json!(1));
    assert_eq!(canonical_bytes(&a).unwrap(), canonical_bytes(&b).unwrap());
    assert_eq!(
        String::from_utf8(canonical_bytes(&a).unwrap()).unwrap(),
        r#"{"a":{"b":null,"y":[1,2]},"z":1}"#
    );
}

#[test]
fn content_hash_is_domain_separated_by_kind_and_schema() {
    let v = json!({"x": 1});
    let plan_v1 = content_hash("plan", 1, &v).unwrap();
    assert_ne!(plan_v1, content_hash("contract", 1, &v).unwrap(), "种类不同，身份必须不同");
    assert_ne!(plan_v1, content_hash("plan", 2, &v).unwrap(), "schema 版本不同，身份必须不同（I10）");
    assert_eq!(plan_v1, content_hash("plan", 1, &json!({"x": 1})).unwrap(), "相同内容，相同身份");
}

#[test]
fn hash_text_round_trips_and_rejects_unknown_forms() {
    let h = Hash::sha256(b"seed");
    let text = h.to_string();
    assert!(text.starts_with("sha256:"));
    assert_eq!(text.parse::<Hash>().unwrap(), h);
    assert!("md5:abcd".parse::<Hash>().is_err(), "不认识的算法必须拒绝，不猜测");
    assert!("sha256:abcd".parse::<Hash>().is_err(), "长度不对必须拒绝");
    assert!("abcd".parse::<Hash>().is_err(), "缺前缀必须拒绝");
}

#[test]
fn entity_ids_round_trip_through_text_for_all_three_kinds() {
    let h = Hash::sha256(b"contract");
    let node = NodeId::new("node-a").unwrap();
    let ids = vec![
        EntityId::Content(h),
        // 代码路径含 "::" 和空格（impl 块名）
        EntityId::Key(Key::new(KeyNs::Code, "seed_core::plan::impl Content for PlanTemplate").unwrap()),
        EntityId::name("codec.url.encode").unwrap(),
        EntityId::agent("model/anthropic/claude-opus-5-5").unwrap(),
        // 成员路径里嵌着带冒号的哈希
        EntityId::Key(Key::new(KeyNs::Member, format!("{h}/err/timeout")).unwrap()),
        EntityId::attr("exec/outcome").unwrap(),
        EntityId::Minted(Minted::root(node.clone(), 42).child("s0").unwrap().child("s1").unwrap()),
    ];
    for id in ids {
        let text = id.to_string();
        assert_eq!(text.parse::<EntityId>().unwrap(), id, "往返失败: {text}");
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(serde_json::from_str::<EntityId>(&json).unwrap(), id);
    }
}

#[test]
fn key_namespaces_are_controlled() {
    // F1：handler 不能借实体 id 把业务数据写进不可擦除的事实库。
    assert!("k:contact:alice@x.com".parse::<EntityId>().is_err(), "未知命名空间必须拒绝");
    assert!(EntityId::agent("human/alice@x.com").is_err(), "人的 id 必须是不透明账号 id，不能像邮箱");
    assert!(EntityId::agent("human/u-7f3a").is_ok());
    assert!(EntityId::agent("robot/x").is_err(), "担责者种类只能是 human/model/program");
    assert!(EntityId::name("Codec.Encode").is_err(), "名字只允许小写");
    assert!(Key::new(KeyNs::Member, "not-a-hash/in/x").is_err());
    assert!(EntityId::attr("exec").is_err(), "属性必须是 ns/name");
}

#[test]
fn minted_children_are_deterministic() {
    // S4：子执行 id 由 (父, 步骤) 派生，恢复时同一个子执行拿到同一个 id，幂等键随之不变。
    let root = Minted::root(NodeId::new("n1").unwrap(), 7);
    assert_eq!(root.child("s2").unwrap(), root.child("s2").unwrap());
    assert_ne!(root.child("s2").unwrap(), root.child("s3").unwrap());
    assert!(root.child("a/b").is_err(), "派生段不能含 /，否则文本形式有歧义");
    assert!(root.child("").is_err());
}

#[test]
fn agent_kind_is_read_from_the_key() {
    use seed_core::AgentKind;
    assert_eq!(EntityId::agent("human/u1").unwrap().agent_kind(), Some(AgentKind::Human));
    assert_eq!(EntityId::agent("program/projector").unwrap().agent_kind(), Some(AgentKind::Program));
    assert_eq!(EntityId::name("x").unwrap().agent_kind(), None);
}
