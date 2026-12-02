//! 合同、形状、计划：身份、效果推导、α-规范化、连线检查、合同推导。

use seed_core::*;
use serde_json::json;
use std::collections::BTreeMap;

// ---------- 构造辅助 ----------

fn pure_contract(protocol: &str, input: (&str, TypeShape), output: (&str, TypeShape)) -> Contract {
    Contract {
        protocol: ProtocolId::new(protocol).unwrap(),
        interface: Interface {
            inputs: vec![Field::required(input.0, input.1)],
            outputs: vec![Field::required(output.0, output.1)],
        },
        needs: vec![],
        idempotency: Idempotency::Idempotent,
        failure_observable: true,
        errors: vec![],
        reversibility: Reversibility::Irreversible,
        visible_to_others: true,
    }
}

fn mutate_contract(protocol: &str, idempotency: Idempotency, failure_observable: bool) -> Contract {
    Contract {
        protocol: ProtocolId::new(protocol).unwrap(),
        interface: Interface {
            inputs: vec![Field::required("payload", TypeShape::String)],
            outputs: vec![Field::required("id", TypeShape::String)],
        },
        needs: vec![ResourceNeed { slot: "db".into(), kind: "store.kv".into(), access: Access::Mutate }],
        idempotency,
        failure_observable,
        errors: vec![ErrorDecl { code: "conflict".into(), phase: Phase::Process }],
        reversibility: Reversibility::Irreversible,
        visible_to_others: true,
    }
}

fn step(id: &str, call: Hash, args: Vec<(&str, Source)>, after: Vec<&str>) -> Step {
    Step {
        id: StepId::new(id).unwrap(),
        call,
        args: args.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
        after: after.into_iter().map(|a| StepId::new(a).unwrap()).collect(),
        resources: Default::default(),
    }
}

fn input(name: &str) -> Source {
    Source::Input { name: name.into() }
}

fn out(step: &str, port: &str) -> Source {
    Source::Step { step: StepId::new(step).unwrap(), path: vec![port.into()] }
}

fn lookup(contracts: &[Contract]) -> impl Fn(&Hash) -> Option<Contract> + '_ {
    move |h| contracts.iter().find(|c| &c.content_hash() == h).cloned()
}

// ---------- 合同身份 ----------

#[test]
fn encode_and_decode_with_identical_signatures_have_different_identities() {
    // D24 的反例：只用接口+副作用做身份时，这两个合同会撞成同一个。协议 id 进身份后不会。
    let enc = pure_contract("codec.url.encode", ("text", TypeShape::String), ("text", TypeShape::String));
    let dec = pure_contract("codec.url.decode", ("text", TypeShape::String), ("text", TypeShape::String));
    assert_ne!(enc.content_hash(), dec.content_hash());
}

#[test]
fn effect_is_derived_from_resource_needs() {
    let mut c = pure_contract("x.y", ("a", TypeShape::Any), ("b", TypeShape::Any));
    assert_eq!(c.effect(), Effect::Pure, "无资源需求 = Pure");
    // S5：读时钟也是资源——否则"读时间"的函数会被误判为 Pure、被错误地记忆化。
    c.needs.push(ResourceNeed { slot: "now".into(), kind: "clock".into(), access: Access::Observe });
    assert_eq!(c.effect(), Effect::Observe);
    c.needs.push(ResourceNeed { slot: "q".into(), kind: "queue".into(), access: Access::Mutate });
    assert_eq!(c.effect(), Effect::Mutate, "取最大值");
}

#[test]
fn failure_confirmation_follows_the_four_step_contract() {
    let net_write = mutate_contract("net.http.post", Idempotency::NonIdempotent, false);
    // Judge 阶段（校验输入）失败：按定义没有副作用 → 确认失败，即使合同说 Process 失败不可观测。
    assert!(net_write.failure_confirmed(Phase::Judge, false));
    assert!(net_write.failure_confirmed(Phase::Acquire, false));
    // Process 阶段、Mutate、不可观测 → 无法确认。
    assert!(!net_write.failure_confirmed(Phase::Process, false));
    // Observe 级合同的 Process 失败不可能改变外部状态 → 确认。
    let mut read = pure_contract("net.http.get", ("url", TypeShape::String), ("body", TypeShape::String));
    read.needs.push(ResourceNeed { slot: "net".into(), kind: "net.http".into(), access: Access::Observe });
    read.failure_observable = false;
    assert!(read.failure_confirmed(Phase::Process, false));
    // handler 自称不确定：只能让结论更不确定，永远不能更确定。
    assert!(!read.failure_confirmed(Phase::Judge, true));
}

#[test]
fn rerun_safety_depends_on_effect_and_idempotency() {
    let pure = pure_contract("a.b", ("x", TypeShape::Any), ("y", TypeShape::Any));
    assert_eq!(pure.rerun_safety(), RerunSafety::Always);
    assert_eq!(
        mutate_contract("a.c", Idempotency::Keyed { ttl_secs: Some(86400) }, true).rerun_safety(),
        RerunSafety::WithKey { ttl_secs: Some(86400) }
    );
    assert_eq!(mutate_contract("a.d", Idempotency::NonIdempotent, true).rerun_safety(), RerunSafety::Never);
}

#[test]
fn contract_validation_rejects_ambiguity() {
    let mut c = pure_contract("a.b", ("x", TypeShape::Any), ("y", TypeShape::Any));
    c.interface.inputs.push(Field::optional("x", TypeShape::String));
    assert!(c.validate().is_err(), "输入端口重名");
    let keyed0 = mutate_contract("a.c", Idempotency::Keyed { ttl_secs: Some(0) }, true);
    assert!(keyed0.validate().is_err(), "ttl=0 等于不支持幂等键");
    assert!(ProtocolId::new("Codec.Encode").is_err());
    assert!(ProtocolId::new("codec..encode").is_err());
}

// ---------- 形状 ----------

#[test]
fn shape_compatibility_has_precise_three_state_semantics() {
    use TypeShape::*;
    assert!(Integer.feeds(&Number).is_compatible());
    assert!(matches!(Number.feeds(&Integer), Compat::Unchecked(_)), "部分值可行 = Unchecked，不是 Incompatible");
    assert!(matches!(Any.feeds(&String), Compat::Unchecked(_)), "来源未知不能当作兼容（I8）");
    assert!(String.feeds(&Any).is_compatible());
    assert!(matches!(String.feeds(&Integer), Compat::Incompatible(_)));
    let ab = Enum(vec!["a".into(), "b".into()]);
    let abc = Enum(vec!["a".into(), "b".into(), "c".into()]);
    let xy = Enum(vec!["x".into(), "y".into()]);
    assert!(ab.feeds(&abc).is_compatible());
    assert!(matches!(abc.feeds(&ab), Compat::Unchecked(_)));
    assert!(matches!(ab.feeds(&xy), Compat::Incompatible(_)));
    assert!(matches!(
        Handle { kind: "secret".into() }.feeds(&Handle { kind: "net.http".into() }),
        Compat::Incompatible(_)
    ));
}

#[test]
fn object_compatibility_checks_required_fields() {
    let src = TypeShape::Object(vec![Field::required("a", TypeShape::String), Field::optional("b", TypeShape::Integer)]);
    let needs_c = TypeShape::Object(vec![Field::required("c", TypeShape::String)]);
    assert!(matches!(src.feeds(&needs_c), Compat::Incompatible(_)), "缺必需字段");
    let needs_b = TypeShape::Object(vec![Field::required("b", TypeShape::Number)]);
    assert!(matches!(src.feeds(&needs_b), Compat::Unchecked(_)), "来源可缺省、目标要求必需");
    let needs_a = TypeShape::Object(vec![Field::required("a", TypeShape::String)]);
    assert!(src.feeds(&needs_a).is_compatible(), "多余字段允许（宽度子类型）");
}

// ---------- 计划：结构 ----------

#[test]
fn plan_validation_rejects_bad_structure() {
    let c = pure_contract("t.a", ("x", TypeShape::Any), ("y", TypeShape::Any)).content_hash();
    let base = |steps: Vec<Step>| PlanTemplate {
        inputs: vec![Field::required("in", TypeShape::Any)],
        outputs: BTreeMap::new(),
        steps,
    };
    assert!(base(vec![step("a", c, vec![], vec![]), step("a", c, vec![], vec![])]).validate().is_err(), "重复 id");
    assert!(base(vec![step("a", c, vec![("x", out("ghost", "y"))], vec![])]).validate().is_err(), "引用不存在的步骤");
    assert!(base(vec![step("a", c, vec![("x", out("a", "y"))], vec![])]).validate().is_err(), "引用自己");
    assert!(base(vec![step("a", c, vec![("x", input("nope"))], vec![])]).validate().is_err(), "引用不存在的输入");
    let cyclic = base(vec![step("a", c, vec![("x", out("b", "y"))], vec![]), step("b", c, vec![("x", out("a", "y"))], vec![])]);
    assert_eq!(cyclic.validate(), Err(PlanError::Cycle));
    assert!(StepId::new("a/b").is_err(), "步骤 id 会成为子执行 id 的派生段，不能含 /");
}

// ---------- 计划：α-规范化 ----------

fn diamond(names: [&str; 4], order: [usize; 4], redundant_after: bool) -> PlanTemplate {
    // fetch → (left, right) → join
    let f = pure_contract("t.fetch", ("url", TypeShape::String), ("body", TypeShape::String)).content_hash();
    let l = pure_contract("t.left", ("x", TypeShape::String), ("y", TypeShape::String)).content_hash();
    let r = pure_contract("t.right", ("x", TypeShape::String), ("y", TypeShape::String)).content_hash();
    let j = pure_contract("t.join", ("x", TypeShape::String), ("y", TypeShape::String)).content_hash();
    let [nf, nl, nr, nj] = names;
    let mut join_after = vec![nr];
    if redundant_after {
        join_after.push(nf); // 已被 left/right 的数据依赖蕴含
    }
    let steps = vec![
        step(nf, f, vec![("url", input("url"))], vec![]),
        step(nl, l, vec![("x", out(nf, "body"))], vec![]),
        step(nr, r, vec![("x", out(nf, "body"))], vec![]),
        step(nj, j, vec![("x", out(nl, "y"))], join_after),
    ];
    PlanTemplate {
        inputs: vec![Field::required("url", TypeShape::String)],
        outputs: [("result".to_string(), out(nj, "y"))].into_iter().collect(),
        steps: order.iter().map(|&i| steps[i].clone()).collect(),
    }
}

#[test]
fn alpha_equivalent_plans_share_one_identity() {
    let a = diamond(["fetch", "left", "right", "join"], [0, 1, 2, 3], false);
    let b = diamond(["s_get", "x1", "x2", "merge"], [2, 0, 3, 1], false);
    assert_eq!(a.content_hash(), b.content_hash(), "改名 + 换序不改变身份");
    let c = diamond(["f", "l", "r", "j"], [0, 1, 2, 3], true);
    assert_eq!(a.content_hash(), c.content_hash(), "冗余 after 边被传递约简");
}

#[test]
fn structurally_different_plans_have_different_identities() {
    let a = diamond(["f", "l", "r", "j"], [0, 1, 2, 3], false);
    let mut b = a.clone();
    // 去掉 join 对 right 的顺序依赖：结构真的变了
    b.steps[3].after.clear();
    assert_ne!(a.content_hash(), b.content_hash());
}

#[test]
fn normalized_plan_uses_canonical_step_names_everywhere() {
    let n = diamond(["fetch", "left", "right", "join"], [3, 2, 1, 0], false).normalize().unwrap();
    let ids: Vec<&str> = n.steps.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, vec!["s0", "s1", "s2", "s3"]);
    // 输出与参数里的引用也都改了名
    let refs_ok = n.steps.iter().all(|s| {
        s.args.values().chain(n.outputs.values()).all(|src| match src {
            Source::Step { step, .. } => step.as_str().starts_with('s') && step.as_str()[1..].parse::<u32>().is_ok(),
            _ => true,
        })
    });
    assert!(refs_ok);
    assert_eq!(n.normalize().unwrap(), n, "规范化是幂等的");
}

// ---------- 计划：连线检查 ----------

#[test]
fn wiring_check_reports_every_problem_with_three_states() {
    let enc = pure_contract("t.enc", ("text", TypeShape::String), ("out", TypeShape::String));
    let num = pure_contract("t.num", ("n", TypeShape::Integer), ("out", TypeShape::Integer));
    let contracts = vec![enc.clone(), num.clone()];
    let plan = PlanTemplate {
        inputs: vec![Field::required("anything", TypeShape::Any)],
        outputs: BTreeMap::new(),
        steps: vec![
            step("a", enc.content_hash(), vec![("text", input("anything"))], vec![]),
            step("b", num.content_hash(), vec![("n", out("a", "out"))], vec![]),
            step("c", enc.content_hash(), vec![("bogus", Source::Const(json!(1)))], vec![]),
        ],
    };
    let issues = plan.check_wiring(&lookup(&contracts));
    let find = |s: &str, p: &str| issues.iter().find(|i| i.step.as_str() == s && i.port.as_deref() == Some(p));
    assert!(matches!(find("a", "text").unwrap().compat, Compat::Unchecked(_)), "Any 来源 = 无法证明");
    assert!(matches!(find("b", "n").unwrap().compat, Compat::Incompatible(_)), "String → Integer");
    assert!(matches!(find("c", "bogus").unwrap().compat, Compat::Incompatible(_)), "不存在的端口");
    assert!(matches!(find("c", "text").unwrap().compat, Compat::Incompatible(_)), "缺必需参数");
}

// ---------- 计划：合同推导 ----------

#[test]
fn plan_idempotency_is_not_the_and_of_step_idempotency() {
    // D23-5 的反例：s1「a:=b」、s2「b:=5」各自幂等，组合跑两遍状态不同。
    // 所以含 Mutate 步骤、且不全是 Keyed 的计划，必须推导为 NonIdempotent。
    let set_a = mutate_contract("t.set_a", Idempotency::Idempotent, true);
    let set_b = mutate_contract("t.set_b", Idempotency::Idempotent, true);
    let contracts = vec![set_a.clone(), set_b.clone()];
    let plan = PlanTemplate {
        inputs: vec![Field::required("p", TypeShape::String)],
        outputs: BTreeMap::new(),
        steps: vec![
            step("s1", set_a.content_hash(), vec![("payload", input("p"))], vec![]),
            step("s2", set_b.content_hash(), vec![("payload", input("p"))], vec!["s1"]),
        ],
    };
    let c = plan.derive_contract(ProtocolId::new("t.both").unwrap(), &lookup(&contracts)).unwrap();
    assert_eq!(c.idempotency, Idempotency::NonIdempotent);
    assert_eq!(c.effect(), Effect::Mutate);
    assert!(!c.failure_observable, "含 Mutate 步骤的组合可能部分已执行");
}

#[test]
fn keyed_idempotency_composes_with_the_minimum_ttl() {
    // Keyed 封闭：同键重跑由提供方去重，任何写都不会被重新施加。
    let a = mutate_contract("t.pay", Idempotency::Keyed { ttl_secs: Some(86400) }, true);
    let b = mutate_contract("t.ship", Idempotency::Keyed { ttl_secs: None }, true);
    let read = {
        let mut r = pure_contract("t.read", ("payload", TypeShape::String), ("id", TypeShape::String));
        r.needs.push(ResourceNeed { slot: "net".into(), kind: "net.http".into(), access: Access::Observe });
        r
    };
    let contracts = vec![a.clone(), b.clone(), read.clone()];
    let plan = PlanTemplate {
        inputs: vec![Field::required("p", TypeShape::String)],
        outputs: [("id".to_string(), out("ship", "id"))].into_iter().collect(),
        steps: vec![
            step("look", read.content_hash(), vec![("payload", input("p"))], vec![]),
            step("pay", a.content_hash(), vec![("payload", out("look", "id"))], vec![]),
            step("ship", b.content_hash(), vec![("payload", out("pay", "id"))], vec![]),
        ],
    };
    let c = plan.derive_contract(ProtocolId::new("t.order").unwrap(), &lookup(&contracts)).unwrap();
    assert_eq!(c.idempotency, Idempotency::Keyed { ttl_secs: Some(86400) });
    // D39：派生合同只暴露计划层资源槽位。同名 = 同一个资源：pay 与 ship 都写 "db"，合成一个 Mutate 槽位。
    let slots: Vec<(&str, &str, Access)> = c.needs.iter().map(|n| (n.slot.as_str(), n.kind.as_str(), n.access)).collect();
    assert_eq!(slots, vec![("db", "store.kv", Access::Mutate), ("net", "net.http", Access::Observe)]);
    assert_eq!(c.interface.output("id").unwrap().shape, TypeShape::String, "输出形状来自步骤合同");

    // 内部增加一个不碰资源的步骤，外部合同的资源需求不变（旧做法会整体平移槽位名）。
    let mut bigger = plan.clone();
    bigger.steps.push(step("note", read.content_hash(), vec![("payload", input("p"))], vec![]));
    let c2 = bigger.derive_contract(ProtocolId::new("t.order").unwrap(), &lookup(&contracts)).unwrap();
    assert_eq!(c2.needs, c.needs);
}

#[test]
fn one_plan_slot_cannot_mean_two_kinds_of_resource() {
    let a = mutate_contract("t.pay", Idempotency::NonIdempotent, true);
    let mut other = mutate_contract("t.log", Idempotency::NonIdempotent, true);
    other.needs[0].kind = "fs".into(); // 同叫 "db"，却是另一种资源
    let contracts = vec![a.clone(), other.clone()];
    let mut plan = PlanTemplate {
        inputs: vec![Field::required("p", TypeShape::String)],
        outputs: Default::default(),
        steps: vec![
            step("pay", a.content_hash(), vec![("payload", input("p"))], vec![]),
            step("log", other.content_hash(), vec![("payload", input("p"))], vec![]),
        ],
    };
    assert!(plan.derive_contract(ProtocolId::new("t.x").unwrap(), &lookup(&contracts)).is_err());
    // 显式连到另一个计划槽位就成立：两个资源，两个槽位。
    plan.steps[1].resources.insert("db".into(), "logfs".into());
    let c = plan.derive_contract(ProtocolId::new("t.x").unwrap(), &lookup(&contracts)).unwrap();
    let slots: Vec<&str> = c.needs.iter().map(|n| n.slot.as_str()).collect();
    assert_eq!(slots, vec!["db", "logfs"]);
}

#[test]
fn observe_only_plans_are_idempotent_and_failure_observable() {
    let mut get = pure_contract("t.get", ("url", TypeShape::String), ("body", TypeShape::String));
    get.needs.push(ResourceNeed { slot: "net".into(), kind: "net.http".into(), access: Access::Observe });
    let contracts = vec![get.clone()];
    let plan = PlanTemplate {
        inputs: vec![Field::required("url", TypeShape::String)],
        outputs: [("body".to_string(), out("g", "body"))].into_iter().collect(),
        steps: vec![step("g", get.content_hash(), vec![("url", input("url"))], vec![])],
    };
    let c = plan.derive_contract(ProtocolId::new("t.fetch").unwrap(), &lookup(&contracts)).unwrap();
    assert_eq!(c.idempotency, Idempotency::Idempotent);
    assert!(c.failure_observable);
    assert_eq!(c.effect(), Effect::Observe);
}

#[test]
fn sensitivity_propagates_as_taint() {
    // S8：流向敏感端口的计划输入被推导为敏感；被污染步骤的输出也是敏感的。
    let login = Contract {
        protocol: ProtocolId::new("auth.login").unwrap(),
        interface: Interface {
            inputs: vec![Field::required("user", TypeShape::String), Field::required("password", TypeShape::String).sensitive()],
            outputs: vec![Field::required("session", TypeShape::String)],
        },
        needs: vec![ResourceNeed { slot: "net".into(), kind: "net.http".into(), access: Access::Observe }],
        idempotency: Idempotency::Idempotent,
        failure_observable: true,
        errors: vec![],
        reversibility: Reversibility::Irreversible,
        visible_to_others: true,
    };
    let contracts = vec![login.clone()];
    let plan = PlanTemplate {
        inputs: vec![Field::required("u", TypeShape::String), Field::required("pw", TypeShape::String)],
        outputs: [("s".to_string(), out("l", "session"))].into_iter().collect(),
        steps: vec![step("l", login.content_hash(), vec![("user", input("u")), ("password", input("pw"))], vec![])],
    };
    let c = plan.derive_contract(ProtocolId::new("auth.session").unwrap(), &lookup(&contracts)).unwrap();
    assert!(c.interface.input("pw").unwrap().sensitive, "流向敏感端口 → 敏感");
    assert!(!c.interface.input("u").unwrap().sensitive);
    assert!(c.interface.output("s").unwrap().sensitive, "由敏感输入算出的输出 → 敏感（保守）");
}

#[test]
fn derived_contract_is_stable_across_alpha_renaming() {
    let contracts: Vec<Contract> = ["t.fetch", "t.left", "t.right", "t.join"]
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let input_name = if i == 0 { "url" } else { "x" };
            let output_name = if i == 0 { "body" } else { "y" };
            pure_contract(p, (input_name, TypeShape::String), (output_name, TypeShape::String))
        })
        .collect();
    let a = diamond(["fetch", "left", "right", "join"], [0, 1, 2, 3], false);
    let b = diamond(["q", "w", "e", "r"], [1, 3, 0, 2], true);
    let p = ProtocolId::new("t.diamond").unwrap();
    let ca = a.derive_contract(p.clone(), &lookup(&contracts)).unwrap();
    let cb = b.derive_contract(p, &lookup(&contracts)).unwrap();
    assert_eq!(ca.content_hash(), cb.content_hash());
}

#[test]
fn missing_step_contract_is_an_error_not_a_guess() {
    let ghost = Hash::sha256(b"nonexistent");
    let plan = PlanTemplate {
        inputs: vec![],
        outputs: BTreeMap::new(),
        steps: vec![step("a", ghost, vec![], vec![])],
    };
    assert_eq!(
        plan.derive_contract(ProtocolId::new("t.x").unwrap(), &|_: &Hash| None),
        Err(PlanError::MissingContract(ghost))
    );
}
