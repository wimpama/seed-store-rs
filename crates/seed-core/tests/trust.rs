//! C8 v2 的信任语义：特征规范化、特征摘要、授权范围（合同 + 包络 + 特征）、可逆性、人类信号（I17）。

use seed_core::*;
use serde_json::json;

fn key() -> TraceKey {
    TraceKey::new([7; 32])
}

fn send_mail(reversibility: Reversibility, visible: bool) -> Contract {
    Contract {
        protocol: ProtocolId::new("mail.send").unwrap(),
        interface: Interface {
            inputs: vec![
                // 收件人是敏感的，但作者声明了粗粒度特征：域名
                Field::required("to", TypeShape::String).sensitive().with_feature(Normalizer::EmailDomain),
                Field::required("amount", TypeShape::Number).with_feature(Normalizer::Magnitude),
                // 正文是高变动字段：不声明特征，不参与差异判断
                Field::required("body", TypeShape::String),
            ],
            outputs: vec![],
        },
        needs: vec![ResourceNeed { slot: "smtp".into(), kind: "net.smtp".into(), access: Access::Mutate }],
        idempotency: Idempotency::NonIdempotent,
        failure_observable: false,
        errors: vec![],
        reversibility,
        visible_to_others: visible,
    }
}

// ---------- 规范化器 ----------

#[test]
fn normalizers_keep_only_the_coarse_feature() {
    assert_eq!(Normalizer::EmailDomain.apply(&json!("Alice@Example.COM")), Some(json!("example.com")));
    assert_eq!(Normalizer::UrlHost.apply(&json!("https://u:p@API.example.com:8443/x?q=1")), Some(json!("api.example.com")));
    assert_eq!(Normalizer::Magnitude.apply(&json!(0)), Some(json!(0)));
    assert_eq!(Normalizer::Magnitude.apply(&json!(0.5)), Some(json!(0)));
    assert_eq!(Normalizer::Magnitude.apply(&json!(5)), Some(json!(1)));
    assert_eq!(Normalizer::Magnitude.apply(&json!(42)), Some(json!(2)));
    assert_eq!(Normalizer::Magnitude.apply(&json!(-300)), Some(json!(-3)));
    assert_eq!(Normalizer::EmailDomain.apply(&json!(42)), None, "不适用时返回 None，而不是猜");
    assert_eq!(Normalizer::UrlHost.apply(&json!("not a url")), None);
}

#[test]
fn feature_digests_cover_only_declared_features_and_never_raw_values() {
    let c = send_mail(Reversibility::Irreversible, true);
    let a = feature_digests(&json!({"to": "alice@corp.com", "amount": 120, "body": "合同草稿"}), &c.interface.inputs, &key());
    let b = feature_digests(&json!({"to": "bob@corp.com", "amount": 450, "body": "完全不同的正文"}), &c.interface.inputs, &key());
    assert_eq!(a, b, "同域名、同量级 → 特征相同：每次都不同的原值不会造成'每次都是新的'");
    assert_eq!(a.0.len(), 2, "正文没有声明特征，不参与");
    let text = serde_json::to_string(&a).unwrap();
    for leaked in ["alice", "corp.com", "120", "合同"] {
        assert!(!text.contains(leaked), "特征摘要泄露了 {leaked}");
    }
}

// ---------- 授权范围 ----------

#[test]
fn narrowest_scope_is_exactly_this_run_and_grows_by_instances() {
    let c = send_mail(Reversibility::Irreversible, true);
    let h = c.content_hash();
    let first = feature_digests(&json!({"to": "alice@corp.com", "amount": 120, "body": "x"}), &c.interface.inputs, &key());
    let scope = AuthScope::exactly_this_run(h, &c, &first, &Bindings::default());

    // 同域名、同量级：在范围内，不再打扰人（信任复利）
    let same = feature_digests(&json!({"to": "carol@corp.com", "amount": 300, "body": "y"}), &c.interface.inputs, &key());
    assert!(scope.check(&h, &c, &same, &Bindings::default(), Instant(0), 1).is_empty());

    // 新域名：越界，并且原因是结构化的、可以展示的、不含原值
    let new_domain = feature_digests(&json!({"to": "eve@evil.io", "amount": 120, "body": "z"}), &c.interface.inputs, &key());
    let v = scope.check(&h, &c, &new_domain, &Bindings::default(), Instant(0), 1);
    assert_eq!(v, vec![Violation::FeatureNew { feature: "to/email-domain".into() }]);

    // 人审了一个具体的增量后扩展；原范围不变（新内容、新哈希，只追加）
    let wider = scope.extended_with(&new_domain, &Bindings::default());
    assert!(wider.check(&h, &c, &new_domain, &Bindings::default(), Instant(0), 1).is_empty());
    assert!(!scope.check(&h, &c, &new_domain, &Bindings::default(), Instant(0), 1).is_empty());
    assert_ne!(scope.content_hash(), wider.content_hash());
}

#[test]
fn missing_constrained_feature_is_out_of_scope() {
    let c = send_mail(Reversibility::Irreversible, true);
    let h = c.content_hash();
    let first = feature_digests(&json!({"to": "alice@corp.com", "amount": 120, "body": "x"}), &c.interface.inputs, &key());
    let scope = AuthScope::exactly_this_run(h, &c, &first, &Bindings::default());
    let weird = feature_digests(&json!({"to": "no-at-sign", "amount": 120, "body": "x"}), &c.interface.inputs, &key());
    assert!(scope
        .check(&h, &c, &weird, &Bindings::default(), Instant(0), 0)
        .contains(&Violation::FeatureMissing { feature: "to/email-domain".into() }));
}

#[test]
fn expiry_and_run_limits_are_enforced() {
    let c = send_mail(Reversibility::Irreversible, true);
    let h = c.content_hash();
    let obs = feature_digests(&json!({"to": "a@corp.com", "amount": 1, "body": ""}), &c.interface.inputs, &key());
    let mut scope = AuthScope::exactly_this_run(h, &c, &obs, &Bindings::default());
    scope.expires_at = Some(Instant(1000));
    scope.max_runs = Some(3);
    assert!(scope.check(&h, &c, &obs, &Bindings::default(), Instant(999), 2).is_empty());
    assert!(scope.check(&h, &c, &obs, &Bindings::default(), Instant(1000), 2).contains(&Violation::Expired));
    assert!(scope.check(&h, &c, &obs, &Bindings::default(), Instant(0), 3).contains(&Violation::RunLimitReached));
}

#[test]
fn envelope_lets_implementations_evolve_but_never_widen() {
    // V1：授权绑定"合同 + 包络"。实现可以演化，但效果只能在包络之内。
    let undoable = Reversibility::Undoable { undo: Hash::sha256(b"mail.recall"), window_secs: Some(60) };
    let narrow = send_mail(undoable, false);
    let env = EffectEnvelope {
        max_effect: Effect::Mutate,
        resource_kinds: ["net.smtp".to_string()].into_iter().collect(),
        allow_irreversible: false,
        allow_visible_to_others: false,
    };
    assert!(env.admits(&narrow).is_empty());
    let irreversible = send_mail(Reversibility::Irreversible, false);
    assert_eq!(env.admits(&irreversible), vec![Violation::IrreversibleNotAllowed]);
    let mut extra_resource = narrow.clone();
    extra_resource.needs.push(ResourceNeed { slot: "fs".into(), kind: "fs".into(), access: Access::Mutate });
    assert_eq!(env.admits(&extra_resource), vec![Violation::ResourceNotAllowed { kind: "fs".into() }]);
    assert_eq!(env.admits(&send_mail(undoable, true)), vec![Violation::VisibleToOthersNotAllowed]);
}

#[test]
fn scope_is_bound_to_its_contract() {
    let c = send_mail(Reversibility::Irreversible, true);
    let obs = FeatureDigests::default();
    let scope = AuthScope::exactly_this_run(c.content_hash(), &c, &obs, &Bindings::default());
    assert!(scope.check(&Hash::sha256(b"other"), &c, &obs, &Bindings::default(), Instant(0), 0).contains(&Violation::WrongContract));
}

// ---------- 可逆性 ----------

#[test]
fn act_then_review_requires_undoable_and_invisible_mutation() {
    let undoable = Reversibility::Undoable { undo: Hash::sha256(b"undo"), window_secs: Some(300) };
    assert!(send_mail(undoable, false).act_then_review_eligible());
    assert!(!send_mail(undoable, true).act_then_review_eligible(), "对他人可见 = 一暴露就不可逆（V4）");
    assert!(!send_mail(Reversibility::Irreversible, false).act_then_review_eligible());
    let mut read = send_mail(undoable, false);
    read.needs[0].access = Access::Observe;
    assert!(!read.act_then_review_eligible(), "不是 Mutate，就没有可撤销的东西");
}

#[test]
fn undeclared_reversibility_defaults_to_the_most_conservative() {
    // V3：缺少声明 = 不可逆、对他人可见。
    let mut v = serde_json::to_value(send_mail(Reversibility::Irreversible, false)).unwrap();
    let obj = v.as_object_mut().unwrap();
    obj.remove("reversibility");
    obj.remove("visible_to_others");
    let c: Contract = serde_json::from_value(v).unwrap();
    assert_eq!(c.reversibility, Reversibility::Irreversible);
    assert!(c.visible_to_others);
}

#[test]
fn plans_with_mutations_are_irreversible_until_sagas_exist() {
    let undoable = Reversibility::Undoable { undo: Hash::sha256(b"undo"), window_secs: None };
    let step_c = send_mail(undoable, false);
    let contracts = vec![step_c.clone()];
    let plan = PlanTemplate {
        inputs: vec![
            Field::required("to", TypeShape::String),
            Field::required("amount", TypeShape::Number),
            Field::required("body", TypeShape::String),
        ],
        outputs: Default::default(),
        steps: vec![Step {
            id: StepId::new("send").unwrap(),
            call: step_c.content_hash(),
            args: [
                ("to".to_string(), Source::Input { name: "to".into() }),
                ("amount".to_string(), Source::Input { name: "amount".into() }),
                ("body".to_string(), Source::Input { name: "body".into() }),
            ]
            .into_iter()
            .collect(),
            after: Default::default(),
            resources: Default::default(),
        }],
    };
    let lookup = |h: &Hash| contracts.iter().find(|c| &c.content_hash() == h).cloned();
    let derived = plan.derive_contract(ProtocolId::new("mail.notify").unwrap(), &lookup).unwrap();
    assert_eq!(derived.reversibility, Reversibility::Irreversible, "组合的撤销是 saga 问题，推迟之前保守处理");
    assert!(!derived.visible_to_others);
    assert!(derived.interface.input("to").unwrap().sensitive, "流向敏感端口 → 敏感（污点）");
}

// ---------- 人类信号（I17） ----------

#[test]
fn implicit_signals_never_relax_gates() {
    // I17：放宽闸门只能由显式的人类信号驱动。"没看""没反对""超时"永远不是理由。
    for s in [HumanSignal::Accepted, HumanSignal::Ignored, HumanSignal::Abandoned, HumanSignal::Edited] {
        assert!(!s.may_relax_gates(), "{s:?} 不能放宽闸门");
        assert!(!s.is_explicit());
    }
    for s in [HumanSignal::Verified, HumanSignal::Authorized, HumanSignal::AuditPassed] {
        assert!(s.may_relax_gates());
        assert!(s.is_explicit());
    }
    assert!(!HumanSignal::Refuted.may_relax_gates());
    assert!(HumanSignal::Refuted.may_tighten_gates());
    assert!(HumanSignal::Redone.may_tighten_gates(), "收紧是保守方向，隐式负信号也可以触发");
    assert!(!HumanSignal::Abandoned.may_tighten_gates(), "'放弃'有歧义（满意/放弃/被打断），默认不计为负信号（V7）");
}
