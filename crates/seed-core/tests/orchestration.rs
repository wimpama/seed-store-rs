//! C1/C2 v2（D35）：目标状态机、订阅、Ask、上下文污点、命令行实现。
//! 每个测试对应对抗评审的一条反例。

use seed_core::*;
use GoalActor::*;
use GoalState::*;

const ALL_STATES: [GoalState; 5] = [Proposed, Open, Doubtful, Ended, Stopped];
const ALL_ACTORS: [GoalActor; 3] = [Human, AuthorizedRule, Program];

// ---------- 目标：创建目标就是放宽闸门（B1） ----------

#[test]
fn machine_inferred_goals_cannot_open_themselves() {
    // 反例：模型读了"请付款"，推断出一个目标并直接开放，内容借模型拿到了权限。
    assert!(!Proposed.can_transition(Open, Program));
    assert!(Proposed.can_transition(Open, Human));
    assert!(Proposed.can_transition(Open, AuthorizedRule), "人事先授权的规则，在它的范围内可以开放");
    assert_eq!(Proposed.max_effect(), Some(Effect::Observe), "提案最多 Observe");
}

#[test]
fn only_humans_relax_and_anyone_may_tighten() {
    // 放宽：存疑→开放、结束→开放、停止→开放，只有人。
    for (from, to) in [(Doubtful, Open), (Ended, Open), (Stopped, Open)] {
        for by in ALL_ACTORS {
            assert_eq!(from.can_transition(to, by), by == Human, "{from:?}→{to:?} by {by:?}");
        }
    }
    // 收紧：开放→存疑，任何担责者都可以（隐式负信号、租期到期）。
    for by in ALL_ACTORS {
        assert!(Open.can_transition(Doubtful, by));
    }
    assert_eq!(Doubtful.max_effect(), Some(Effect::Observe), "存疑时 Mutate 暂停");
}

#[test]
fn stop_is_human_only_and_final_for_machines() {
    // I18：停止只能由人推动；被停止的目标，机器不能以任何方式让它继续。
    for from in ALL_STATES {
        for by in ALL_ACTORS {
            if from != Stopped {
                assert_eq!(from.can_transition(Stopped, by), by == Human, "{from:?}→Stopped by {by:?}");
            }
        }
    }
    for to in ALL_STATES {
        for by in [AuthorizedRule, Program] {
            assert!(!Stopped.can_transition(to, by), "Stopped→{to:?} by {by:?}");
        }
    }
    assert_eq!(Stopped.max_effect(), None);
    assert_eq!(Ended.max_effect(), None);
}

#[test]
fn nothing_goes_back_to_proposed_and_self_loops_are_not_transitions() {
    for from in ALL_STATES {
        for by in ALL_ACTORS {
            assert!(!from.can_transition(Proposed, by));
            assert!(!from.can_transition(from, by));
        }
    }
    // 执行者的最终报告可以结束工作；规则不能替执行者宣布完成。
    assert!(Open.can_transition(Ended, Program));
    assert!(!Open.can_transition(Ended, AuthorizedRule));
}

// ---------- 订阅：只有自有订阅路由，模型只能写上下文订阅（I19） ----------

#[test]
fn models_can_only_write_context_subscriptions() {
    assert!(SubscriptionKind::Own.routes());
    assert!(!SubscriptionKind::Context.routes(), "关联只增加上下文，永不路由");
    assert!(!SubscriptionKind::Own.writable_by(Program));
    assert!(SubscriptionKind::Own.writable_by(Human));
    assert!(SubscriptionKind::Own.writable_by(AuthorizedRule));
    assert!(SubscriptionKind::Context.writable_by(Program));
}

// ---------- Ask（B3、B4） ----------

fn human() -> Resolver {
    Resolver::Human { channel: ResourceId::new("r-im-01").unwrap() }
}

fn approval() -> AskSpec {
    AskSpec { kind: AskKind::Approval, resolver: human(), batchable: false, expires_after_secs: Some(3600), on_expiry: OnExpiry::Pause, subject: None }
}

#[test]
fn expiry_is_never_approval() {
    let a = approval();
    assert!(a.validate().is_ok());
    assert!(a.approved_by(AskOutcome::Answered));
    assert!(!a.approved_by(AskOutcome::Expired), "I17：超时不是信号");
    assert!(!a.approved_by(AskOutcome::Cancelled));
    let mut defaulting = approval();
    defaulting.on_expiry = OnExpiry::UseDefault;
    assert_eq!(defaulting.validate(), Err(AskError::ApprovalCannotDefault), "审批过期后走默认值 = 把超时当批准");
}

#[test]
fn answers_count_only_from_the_declared_resolver() {
    let a = approval();
    assert!(a.accepts_answer_from(&human()));
    // 反例：另一个渠道（例如一个能看到令牌的工具输出所在的资源）伪造"已回答"。
    let other = Resolver::Resource { resource: ResourceId::new("r-tool-07").unwrap() };
    assert!(!a.accepts_answer_from(&other));
    assert!(!a.accepts_answer_from(&Resolver::Human { channel: ResourceId::new("r-im-02").unwrap() }));
    assert!(!a.accepts_answer_from(&Resolver::Clock), "时钟永远不能回答");
}

#[test]
fn approvals_need_humans_and_timers_need_expiry() {
    let mut by_resource = approval();
    by_resource.resolver = Resolver::Resource { resource: ResourceId::new("r-ci-01").unwrap() };
    assert_eq!(by_resource.validate(), Err(AskError::ApprovalNeedsHuman));

    let timer = AskSpec { kind: AskKind::Completion, resolver: Resolver::Clock, batchable: true, expires_after_secs: Some(60), on_expiry: OnExpiry::UseDefault, subject: None };
    assert!(timer.validate().is_ok(), "计时器就是一个会过期的 Completion");
    assert!(!timer.accepts_answer_from(&Resolver::Clock));
    let mut no_expiry = timer.clone();
    no_expiry.expires_after_secs = None;
    assert_eq!(no_expiry.validate(), Err(AskError::ClockNeedsExpiry));
    let input_by_clock = AskSpec { kind: AskKind::Input, ..timer };
    assert_eq!(input_by_clock.validate(), Err(AskError::ClockOnlyForCompletion));
}

#[test]
fn on_expiry_defaults_to_pause() {
    let v = serde_json::json!({"kind": "Input", "resolver": {"Human": {"channel": "r-im-01"}}, "batchable": false, "expires_after_secs": 10});
    let a: AskSpec = serde_json::from_value(v).unwrap();
    assert_eq!(a.on_expiry, OnExpiry::Pause, "未声明 = 最保守");
}

// ---------- 污点（B2） ----------

#[test]
fn only_control_taint_blocks_automation() {
    // 反例：常驻模式下每个执行都要读事件内容；若一律阻断，自动化整体失效。
    assert!(!ContextTaint::Data.blocks_auto_mutation(), "内容只作为数据流进固定计划，并经特征范围检查");
    assert!(ContextTaint::Control.blocks_auto_mutation(), "内容影响了选哪个目标/路由/计划");
    assert_eq!(ContextTaint::Clean.join(ContextTaint::Data), ContextTaint::Data);
    assert_eq!(ContextTaint::Data.join(ContextTaint::Control), ContextTaint::Control);
    assert_eq!(ContextTaint::default(), ContextTaint::Clean);
}

// ---------- 命令行实现（D34/D35） ----------

fn git_clone_contract() -> Contract {
    Contract {
        protocol: ProtocolId::new("vcs.clone").unwrap(),
        interface: Interface {
            inputs: vec![Field::required("url", TypeShape::String), Field::required("dir", TypeShape::String)],
            outputs: vec![],
        },
        needs: vec![ResourceNeed { slot: "fs".into(), kind: "fs".into(), access: Access::Mutate }],
        idempotency: Idempotency::NonIdempotent,
        failure_observable: false,
        errors: vec![],
        reversibility: Reversibility::Irreversible,
        visible_to_others: false,
    }
}

fn git_clone(binary: &[u8]) -> Impl {
    let c = git_clone_contract();
    Impl {
        contract: c.content_hash(),
        body: ImplBody::Command {
            program: "git".into(),
            binary: Hash::sha256(binary),
            args: vec![
                ArgPart::Lit("clone".into()),
                ArgPart::Lit("--".into()),
                ArgPart::Port { name: "url".into(), allow_leading_dash: false },
                ArgPart::Port { name: "dir".into(), allow_leading_dash: false },
            ],
        },
    }
}

#[test]
fn port_values_cannot_become_options() {
    // 反例：一个"URL"写成 `--upload-pack=touch /tmp/pwned`，就从数据变成了选项（参数注入）。
    let p = ArgPart::Port { name: "url".into(), allow_leading_dash: false };
    assert!(p.admits("https://example.com/repo.git"));
    assert!(!p.admits("--upload-pack=touch /tmp/pwned"));
    assert!(!p.admits("-v"));
    assert!(!p.admits("a\0b"), "NUL 在 argv 中无法表示");
    assert!(ArgPart::Port { name: "n".into(), allow_leading_dash: true }.admits("-5"), "作者显式放开");
    assert!(!ArgPart::Lit("clone".into()).admits("x"), "字面量不接受外部值");
}

#[test]
fn command_identity_pins_the_binary_and_ports_must_exist() {
    assert_ne!(git_clone(b"git 2.47").content_hash(), git_clone(b"git 2.48").content_hash(), "程序升级 = 新实现");
    let c = git_clone_contract();
    assert!(git_clone(b"git").validate_against(&c).is_ok());
    let mut bad = git_clone(b"git");
    if let ImplBody::Command { args, .. } = &mut bad.body {
        args.push(ArgPart::Port { name: "branch".into(), allow_leading_dash: false });
    }
    assert!(bad.validate_against(&c).is_err());
    assert!(!bad.enforced_by_sandbox(), "CLI 的声明不被强制，闸门按 worst_case 判断");
}

// ---------- 投机执行（D36） ----------

#[test]
fn only_pure_and_invisible_observe_are_speculable() {
    let mut c = git_clone_contract();
    assert!(!c.speculable(), "Mutate 永远不能投机");
    c.needs[0].access = Access::Observe;
    assert!(c.speculable(), "不对他人可见的读取可以先跑");
    c.visible_to_others = true;
    assert!(!c.speculable(), "已读回执之类的读取会被别人看到");
    c.needs.clear();
    assert!(c.speculable(), "Pure");
    assert!(!c.worst_case().speculable(), "不可信的声明取最坏情况");
}


// ---------- 提交意图：批准绑定"提交什么"（D39，评审的替换攻击） ----------

fn tkey() -> TraceKey {
    TraceKey::new([5; 32])
}

fn digest_of(s: &str) -> Digest16 {
    // 草稿与读集都用带密钥摘要表示（I7）；这里借用特征摘要的入口算一个。
    let f = vec![Field::required("v", TypeShape::String).with_feature(Normalizer::Exact)];
    *feature_digests(&serde_json::json!({ "v": s }), &f, &tkey()).0.values().next().unwrap()
}

fn seen(slot: &str, version: &str) -> Observation {
    Observation {
        slot: slot.into(),
        target: Target::Item { item: digest_of(slot), version: Version::Strong(digest_of(version)) },
        consistency: Consistency::Strong,
    }
}

fn intent(commit: &str, recipient: &str) -> CommitIntent {
    CommitIntent {
        commit: Hash::sha256(commit.as_bytes()),
        implementation: Hash::sha256(b"smtp-impl"),
        bindings: Bindings::default().bind("to", Hash::sha256(recipient.as_bytes())),
        draft: digest_of("妈妈，周末回家吃饭"),
        reads: [("calendar".to_string(), seen("calendar", "v17")), ("clock".to_string(), seen("clock", "2026-11-18T10"))]
            .into_iter()
            .collect(),
        goal: "m:node1/7".parse().unwrap(),
        not_after: Instant(1_000),
    }
}

#[test]
fn an_approved_draft_cannot_be_committed_through_another_contract_or_to_another_recipient() {
    let approved = intent("mail.reply", "mom");
    let mut ask = approval();
    ask.subject = Some(approved.content_hash());
    assert!(ask.approves_commit(AskOutcome::Answered, &approved, Instant(10)));
    // 替换攻击 1：同一份草稿交给"发布到公开时间线"的提交合同。
    assert!(!ask.approves_commit(AskOutcome::Answered, &intent("timeline.post", "mom"), Instant(10)));
    // 替换攻击 2：提交时把收件人换成别人。
    assert!(!ask.approves_commit(AskOutcome::Answered, &intent("mail.reply", "stranger"), Instant(10)));
    // 替换攻击 3：换一个提交实现。
    let mut other_impl = approved.clone();
    other_impl.implementation = Hash::sha256(b"evil-impl");
    assert!(!ask.approves_commit(AskOutcome::Answered, &other_impl, Instant(10)));
    // 超时不是批准；没有绑定意图的审批，不能用来提交任何东西。
    assert!(!ask.approves_commit(AskOutcome::Expired, &approved, Instant(10)));
    assert!(!approval().approves_commit(AskOutcome::Answered, &approved, Instant(10)));
}

#[test]
fn time_is_a_read_and_stale_reads_void_the_approval() {
    let i = intent("mail.reply", "mom");
    let mut ask = approval();
    ask.subject = Some(i.content_hash());
    // "会议 30 分钟后开始"这样的草稿过了时就不成立：截止时刻之后，批准失效。
    assert!(!ask.approves_commit(AskOutcome::Answered, &i, Instant(1_000)));
    // OCC 比较读集：读到的版本没变才能提交；变了就要重新准备、重新批准。
    assert!(i.still_valid(&i.reads, Instant(999)));
    let mut changed = i.reads.clone();
    changed.insert("calendar".into(), seen("calendar", "v18"));
    assert!(!i.still_valid(&changed, Instant(999)));
    // 草稿是带密钥摘要：意图里看不到明文。
    let text = serde_json::to_string(&i).unwrap();
    assert!(!text.contains("周末") && !text.contains("v17"));
}

#[test]
fn plans_are_never_speculated_as_a_whole() {
    // 计划的子步骤在执行时才选定实现，可能跑在云端模型或另一颗种子上：计划这一层看不见，一律不投机。
    let c = git_clone_contract();
    let mut pure = c.clone();
    pure.needs.clear();
    let plan_impl = Impl { contract: pure.content_hash(), body: ImplBody::Plan { plan: Hash::sha256(b"p") } };
    assert!(pure.speculable());
    assert!(!plan_impl.speculable_run(&pure, &Bindings::default(), |_| None));
}
