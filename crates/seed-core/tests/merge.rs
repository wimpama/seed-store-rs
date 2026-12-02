//! D38：并发演化的三方合并。场景来自用户：同时下发"给妈妈打电话"和"给爸爸发消息"，
//! 两个任务都可能改到同一条链（同一个原子或组合能力），并且不一定冲突。

use seed_core::*;

fn h(s: &str) -> Hash {
    Hash::sha256(s.as_bytes())
}

fn id(s: &str) -> StepId {
    StepId::new(s).unwrap()
}

fn step(name: &str, call: &str, args: &[(&str, Source)], after: &[&str]) -> Step {
    Step {
        id: id(name),
        call: h(call),
        args: args.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
        after: after.iter().map(|a| id(a)).collect(),
        resources: Default::default(),
    }
}

fn input(n: &str) -> Source {
    Source::Input { name: n.into() }
}

fn out(s: &str) -> Source {
    Source::Step { step: id(s), path: vec![] }
}

/// 基础修订 r0：查联系人 → 撰写 → 发送。
fn base() -> PlanTemplate {
    PlanTemplate {
        inputs: vec![Field::required("who", TypeShape::String), Field::required("what", TypeShape::String)],
        outputs: [("receipt".to_string(), out("send"))].into_iter().collect(),
        steps: vec![
            step("lookup", "contacts.lookup", &[("name", input("who"))], &[]),
            step("compose", "text.compose", &[("to", out("lookup")), ("body", input("what"))], &[]),
            step("send", "phone.send", &[("msg", out("compose"))], &[]),
        ],
    }
}

/// "给妈妈打电话"那条任务发现：查联系人时要先把称呼（"妈妈"）解析成通讯录里的名字。它改的是 lookup。
fn call_mom_fix() -> PlanTemplate {
    let mut p = base();
    p.steps.push(step("alias", "contacts.resolve_alias", &[("name", input("who"))], &[]));
    p.steps[0] = step("lookup", "contacts.lookup", &[("name", out("alias"))], &[]);
    p
}

/// "给爸爸发消息"那条任务发现：发送前要按对方手机的格式规整正文。它改的是 compose 之后、send 之前。
fn message_dad_fix() -> PlanTemplate {
    let mut p = base();
    p.steps.push(step("format", "text.fit_sms", &[("msg", out("compose"))], &[]));
    p.steps[2] = step("send", "phone.send", &[("msg", out("format"))], &[]);
    p
}

#[test]
fn independent_fixes_to_the_same_chain_merge_into_a_candidate_with_both() {
    let merged = match three_way_merge(&base(), &call_mom_fix(), &message_dad_fix()) {
        MergeOutcome::Independent(p) => p,
        other => panic!("应当是独立修改: {other:?}"),
    };
    let ids: Vec<&str> = merged.steps.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, vec!["lookup", "compose", "send", "alias", "format"], "两边的修改都在，按 ours 的顺序，再接上 theirs 新增的");
    assert!(merged.validate().is_ok());
    // 合并结果是一个新的修订：与两个父修订都不同。
    let id_of = |p: &PlanTemplate| p.content_hash();
    assert_ne!(id_of(&merged), id_of(&call_mom_fix()));
    assert_ne!(id_of(&merged), id_of(&message_dad_fix()));
    // 与谁是 ours、谁是 theirs 无关：列表顺序可以不同，身份（规范形式的哈希）必须相同。
    match three_way_merge(&base(), &message_dad_fix(), &call_mom_fix()) {
        MergeOutcome::Independent(p) => assert_eq!(p.content_hash(), merged.content_hash()),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_same_fix_found_twice_is_redundant_not_a_merge() {
    assert_eq!(three_way_merge(&base(), &call_mom_fix(), &call_mom_fix()), MergeOutcome::Redundant);
}

#[test]
fn different_fixes_to_the_same_step_conflict_and_both_survive_as_candidates() {
    // 两条任务都觉得 lookup 有问题，并且改的是同一处：一个换成 v2 接口，一个换成模糊搜索。
    let mut v2 = base();
    v2.steps[0] = step("lookup", "contacts.lookup_v2", &[("name", input("who"))], &[]);
    let mut fuzzy = base();
    fuzzy.steps[0] = step("lookup", "contacts.fuzzy_lookup", &[("name", input("who"))], &[]);
    match three_way_merge(&base(), &v2, &fuzzy) {
        MergeOutcome::Conflicting(c) => assert_eq!(c, vec![MergeConflict::Step(id("lookup"))]),
        other => panic!("应当冲突: {other:?}"),
    }
    // 冲突不阻塞任何任务：两个修订都是合法的计划，各自继续服务自己的任务，由证据决定谁胜出。
    assert!(v2.validate().is_ok() && fuzzy.validate().is_ok());

    // 对照：一边改了 lookup 的参数（称呼解析），另一边改了它调用的合同（模糊搜索）——字段不同，结构上能合，
    // 得到"模糊搜索 + 称呼解析"。它在语义上对不对，结构合并回答不了：这正是 SafeMerge 说的语义冲突，
    // 所以合并结果只是候选，必须过证据闸门。
    assert!(matches!(three_way_merge(&base(), &call_mom_fix(), &fuzzy), MergeOutcome::Independent(_)));
}

#[test]
fn clean_per_item_merges_can_still_be_structurally_invalid() {
    // 一边删掉了 compose（改成直接发原文），另一边新增的 format 步骤却引用了 compose。
    let mut drop_compose = base();
    drop_compose.steps.retain(|s| s.id.as_str() != "compose");
    drop_compose.steps[1] = step("send", "phone.send", &[("msg", input("what"))], &[]);
    let mut only_add = base();
    only_add.steps.push(step("archive", "notes.append", &[("text", out("compose"))], &[]));
    match three_way_merge(&base(), &drop_compose, &only_add) {
        MergeOutcome::Conflicting(c) => assert!(matches!(c.as_slice(), [MergeConflict::Invalid(_)])),
        other => panic!("逐项都干净，但合起来引用了已删除的步骤: {other:?}"),
    }
}

#[test]
fn input_changes_merge_too() {
    let mut add_lang = base();
    add_lang.inputs.push(Field::required("lang", TypeShape::String));
    let mut add_urgency = base();
    add_urgency.inputs.push(Field::required("urgent", TypeShape::Bool));
    match three_way_merge(&base(), &add_lang, &add_urgency) {
        MergeOutcome::Independent(p) => {
            let names: Vec<&str> = p.inputs.iter().map(|f| f.name.as_str()).collect();
            assert_eq!(names, vec!["who", "what", "lang", "urgent"]);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn merging_normalized_forms_would_misalign_steps() {
    // 规范形式按放置顺序命名 s0, s1, ...。拿规范形式去合并：两边插入的步骤会让同一个名字指向不同的步骤，
    // 合并结果要么报出虚假的冲突，要么悄悄改错。所以合并必须用作者形式。
    let (b, o, t) = (base().normalize().unwrap(), call_mom_fix().normalize().unwrap(), message_dad_fix().normalize().unwrap());
    assert!(
        !matches!(three_way_merge(&b, &o, &t), MergeOutcome::Independent(_)),
        "规范形式上的合并不能得到正确的独立合并"
    );
    assert!(matches!(three_way_merge(&base(), &call_mom_fix(), &message_dad_fix()), MergeOutcome::Independent(_)));
}

#[test]
fn a_trivial_merge_returns_ours_exactly() {
    // 评审实测：旧实现按名字重排输入端口，平凡合并的结果与 ours 不同，生态位悄悄漂移。
    let mut ours = base();
    ours.inputs.insert(0, Field::required("zz_first", TypeShape::String));
    match three_way_merge(&base(), &ours, &base()) {
        MergeOutcome::Independent(p) => {
            assert_eq!(p, ours);
            assert_eq!(p.content_hash(), ours.content_hash());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_same_step_added_twice_under_different_ids_runs_once() {
    // 评审实测：两边各自用不同 id 加了同一个"写日记"步骤，旧实现会让它执行两次。若它是 Mutate，就是发两次消息。
    let mut a = call_mom_fix();
    a.steps.push(step("log_a", "diary.append", &[("text", out("send"))], &[]));
    let mut b = message_dad_fix();
    b.steps.push(step("log_b", "diary.append", &[("text", out("send"))], &[]));
    match three_way_merge(&base(), &a, &b) {
        MergeOutcome::Independent(p) => {
            let diary = p.steps.iter().filter(|s| s.call == h("diary.append")).count();
            assert_eq!(diary, 1);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn one_side_changing_args_and_the_other_adding_order_is_not_a_conflict() {
    let mut a = base();
    a.steps[1].args.insert("tone".into(), Source::Const(serde_json::json!("warm")));
    let mut b = base();
    b.steps[1].after.insert(id("lookup"));
    match three_way_merge(&base(), &a, &b) {
        MergeOutcome::Independent(p) => {
            let compose = p.steps.iter().find(|s| s.id.as_str() == "compose").unwrap();
            assert!(compose.args.contains_key("tone") && compose.after.contains(&id("lookup")));
        }
        other => panic!("字段级合并应当干净: {other:?}"),
    }
}

#[test]
fn deleting_a_step_that_the_other_side_modified_is_a_conflict() {
    let mut del = base();
    del.steps.retain(|s| s.id.as_str() != "compose");
    del.steps[1] = step("send", "phone.send", &[("msg", input("what"))], &[]);
    let mut modify = base();
    modify.steps[1].args.insert("tone".into(), Source::Const(serde_json::json!("warm")));
    assert!(matches!(three_way_merge(&base(), &del, &modify), MergeOutcome::Conflicting(_)), "不能替任何一边做决定");
}

#[test]
fn adding_required_inputs_leaves_the_niche() {
    // 两边各加一个必填输入：结构上能合，但合同变了，那是新的生态位，不是合并（反 5）。
    let mut add_lang = base();
    add_lang.inputs.push(Field::required("lang", TypeShape::String));
    let mut add_urgency = base();
    add_urgency.inputs.push(Field::required("urgent", TypeShape::Bool));
    // 生态位 = 基础修订兑现的合同。步骤合同都是不碰资源的占位合同。
    let stub = |name: &str| Contract {
        protocol: ProtocolId::new(name).unwrap(),
        interface: Interface { inputs: vec![], outputs: vec![] },
        needs: vec![],
        idempotency: Idempotency::Idempotent,
        failure_observable: true,
        errors: vec![],
        reversibility: Reversibility::Irreversible,
        visible_to_others: false,
    };
    let lookup = |_: &Hash| Some(stub("x.step"));
    let niche = base().derive_contract(ProtocolId::new("family.notify").unwrap(), &lookup).unwrap();
    assert!(conforms_to(&base(), &niche, &lookup).is_ok());
    assert!(matches!(three_way_merge_in_niche(&base(), &add_lang, &add_urgency, &niche, &lookup), MergeOutcome::LeavesNiche(_)));
    // 不改接口的修改留在生态位内。
    assert!(matches!(
        three_way_merge_in_niche(&base(), &call_mom_fix(), &message_dad_fix(), &niche, &lookup),
        MergeOutcome::Independent(_)
    ));
}
