//! C6 v2 的演化词汇：生命周期迁移、选择方式、有效深度、规程实现。

use seed_core::*;

#[test]
fn lifecycle_cannot_skip_incubation() {
    // 证据门槛：候选不能直接上线，退休后复活必须重新孵化。
    assert!(!Lifecycle::Candidate.can_transition_to(Lifecycle::Active));
    assert!(!Lifecycle::Candidate.can_transition_to(Lifecycle::Stable));
    assert!(!Lifecycle::Retired.can_transition_to(Lifecycle::Active), "不能借退休绕过证据门槛");
    assert!(Lifecycle::Retired.can_transition_to(Lifecycle::Incubating), "退休可以复活，但要重新积累证据");
    assert!(Lifecycle::Candidate.can_transition_to(Lifecycle::Incubating));
    assert!(Lifecycle::Incubating.can_transition_to(Lifecycle::Active));
}

#[test]
fn stable_assets_can_be_demoted_by_audit() {
    // R4：越往右越难观察，稳定资产在审计失败后必须能降级。
    assert!(Lifecycle::Stable.can_transition_to(Lifecycle::Active));
    assert!(Lifecycle::Deprecated.can_transition_to(Lifecycle::Active), "环境变化后可以恢复");
}

#[test]
fn unproven_assets_never_reach_the_user_except_by_explicit_pin() {
    // R1：评估在用户看不见的地方进行（重放 / 影子执行），信任不被"为了实验"伤害。
    for mode in [SelectionMode::Exploit, SelectionMode::Explore] {
        assert!(!Lifecycle::Candidate.selectable_by(mode), "候选不能以 {mode:?} 交给用户");
    }
    assert!(!Lifecycle::Incubating.selectable_by(SelectionMode::Exploit));
    assert!(Lifecycle::Candidate.selectable_by(SelectionMode::Replay));
    assert!(Lifecycle::Candidate.selectable_by(SelectionMode::Shadow));
    assert!(!SelectionMode::Replay.delivered_to_user());
    assert!(!SelectionMode::Shadow.delivered_to_user());
    assert!(SelectionMode::Exploit.delivered_to_user());
}

#[test]
fn retired_and_deprecated_run_only_when_pinned() {
    assert!(!Lifecycle::Retired.selectable_by(SelectionMode::Exploit));
    assert!(!Lifecycle::Retired.selectable_by(SelectionMode::Replay), "退休资产不再消耗评估预算");
    assert!(Lifecycle::Retired.selectable_by(SelectionMode::Pin), "固定的旧计划仍可复现");
    assert!(!Lifecycle::Deprecated.selectable_by(SelectionMode::Exploit));
    assert!(Lifecycle::Deprecated.selectable_by(SelectionMode::Pin));
}

#[test]
fn effective_depth_is_the_max_over_consumers() {
    // R2：被评估器（L4）消费的提示词模板，其有效深度就是 L4，改它就是改评判标准。
    let template = Depth::L2Scaffold;
    assert_eq!(Depth::effective(template, [Depth::L2Scaffold, Depth::L4Criterion]), Depth::L4Criterion);
    assert_eq!(Depth::effective(template, []), Depth::L2Scaffold);
    assert!(Depth::L2Scaffold.allows_auto_promotion());
    assert!(!Depth::effective(template, [Depth::L3Improver]).allows_auto_promotion());
    assert!(Depth::L4Criterion.requires_hash_pinned_dependencies(), "评判的地基要固定，不得经过可改指向的名字");
    assert!(!Depth::L2Scaffold.requires_hash_pinned_dependencies());
}

#[test]
fn prompted_impl_identity_is_the_spec_not_the_model() {
    // 模型是可替换的齿轮，不进入身份；改动规程的一个字，就是另一个实现。
    let contract = Hash::sha256(b"contract");
    let spec_a = Document { format: DocFormat::Markdown, text: "核对不在场证明的一致性".into() };
    let spec_b = Document { format: DocFormat::Markdown, text: "核对不在场证明的一致性。".into() };
    let a = Impl { contract, body: ImplBody::Prompted { spec: spec_a.content_hash(), model: "model".into() } };
    let a2 = Impl { contract, body: ImplBody::Prompted { spec: spec_a.content_hash(), model: "model".into() } };
    let b = Impl { contract, body: ImplBody::Prompted { spec: spec_b.content_hash(), model: "model".into() } };
    assert_eq!(a.content_hash(), a2.content_hash());
    assert_ne!(a.content_hash(), b.content_hash());
    assert!(!a.enforced_by_sandbox());
}

#[test]
fn evolution_keywords_are_stable() {
    // 这些关键字会进入只追加的事实库，改名就会破坏历史。
    assert_eq!(Lifecycle::Incubating.keyword(), "incubating");
    assert_eq!(Depth::L4Criterion.keyword(), "l4-criterion");
    assert_eq!(SelectionMode::Shadow.keyword(), "shadow");
}
