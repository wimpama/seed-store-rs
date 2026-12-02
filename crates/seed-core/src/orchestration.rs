//! 常驻与编排的词汇（C1/C2 v2，D35）：目标的状态机、订阅、Ask、上下文污点。
//!
//! 引擎、inbox、调度器属于执行层与存储层（未落地）。这里只固定**判断规则**：
//! 谁可以推动什么变化，什么可以路由，什么样的结局才算批准。
//!
//! ## 实体（C1-C2 §5.3、[B5]）
//!
//! - 事件：不可变；负载在值平面，元数据在事实平面。
//! - 故事线：按时间排列的事件序列，边界由来源定义。
//! - **目的**：类级的意图 + 验收判据。C6 的目标绑定绑在目的上。
//! - **目标**：实例级的、被授权的一项工作，服务于某个目的。
//! - 执行：为某个目标运行的计划或实现。**没有目标的执行不存在**：子调用继承调用方的目标。

use crate::claim::Instant;
use crate::contract::Effect;
use crate::id::EntityId;
use crate::resource::Bindings;
use crate::trace::Digest16;
use crate::observation::{Check, Observation};
use std::collections::BTreeMap;
use crate::hash::{Content, Hash};
use crate::resource::ResourceId;
use serde::{Deserialize, Serialize};

/// 谁在推动目标的状态变化。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GoalActor {
    /// 人：经由固定的内核通道（I18），或者可信渠道的结构化字段（I17）。**绝不从自由文本推断。**
    Human,
    /// 人事先授权的确定性规则，即一份带范围的常设授权。
    /// 它的权威来自那一次人的授权，不来自规则本身。规则只能在它被授权的范围内开放目标。
    AuthorizedRule,
    /// 机器：执行者、路由器、看门狗、主动发起工作的故事线。
    Program,
}

/// 意图是怎么确定的。与"谁开放了目标"是两个独立的维度（[B1]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GoalStrength {
    /// 人明说的。
    Explicit,
    /// 机器推断的（从事件内容、从习惯）。即使由规则开放，也只能在规则的范围内行动。
    Inferred,
}

/// 目标的状态（[B1][B5]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GoalState {
    /// 提案：机器推断出、尚未被授权的目标（super-agent 的 "would accept"）。最多 Observe。
    Proposed,
    /// 开放：被授权，可以在授权范围内行动。
    Open,
    /// 存疑：收到隐式负信号，或者长期目标的租期到期未续约。Mutate 暂停，需要人重新确认。
    Doubtful,
    /// 结束：工作完成（执行者的最终报告），或者提案被撤回。
    Ended,
    /// 被人停止。只有人能写入，也只有人能恢复。
    Stopped,
}

impl GoalState {
    /// 状态迁移规则。返回 false = 这个担责者无权推动这个变化。
    ///
    /// 方向性是关键（I17）：
    /// - **放宽**（提案→开放、存疑→开放、结束→开放、停止→开放）只能由人推动；
    ///   提案→开放还允许人事先授权的规则。
    /// - **收紧**（开放→存疑）任何担责者都可以推动：隐式负信号与租期到期都是合法的理由。
    /// - **停止**只能由人推动，走固定的内核通道（I18）。
    pub fn can_transition(self, to: GoalState, by: GoalActor) -> bool {
        use GoalActor::*;
        use GoalState::*;
        match (self, to) {
            // 原地不动不是迁移。
            (Proposed, Proposed) | (Open, Open) | (Doubtful, Doubtful) | (Ended, Ended) | (Stopped, Stopped) => false,
            (_, Stopped) => by == Human,
            (_, Proposed) => false,
            (Stopped, Open) => by == Human,
            (Stopped, _) => false,
            (Proposed, Open) => matches!(by, Human | AuthorizedRule),
            (Proposed, Ended) => true,
            (Proposed, Doubtful) => false,
            (Open, Doubtful) => true,
            (Doubtful, Open) => by == Human,
            (Open | Doubtful, Ended) => matches!(by, Human | Program),
            // 结束之后由人重新开放（super-agent："a person's message resumes an ended Ticket"），
            // 恢复前必须重新校验授权范围。
            (Ended, Open) => by == Human,
            (Ended, Doubtful) => false,
        }
    }

    /// 处于这个状态的目标，下属执行最多能产生什么效果。None = 不能运行任何执行。
    ///
    /// 这只是状态给出的上限；实际还要经过授权范围（AuthScope）与污点（`ContextTaint`）的检查。
    pub fn max_effect(self) -> Option<Effect> {
        match self {
            GoalState::Proposed | GoalState::Doubtful => Some(Effect::Observe),
            GoalState::Open => Some(Effect::Mutate),
            GoalState::Ended | GoalState::Stopped => None,
        }
    }
}

/// 订阅：目标与故事线之间的关系（[B1]，I19）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SubscriptionKind {
    /// 自有：故事线上的事件路由到这个目标。
    Own,
    /// 上下文：只提供上下文，**不路由、不赋权、不恢复目标**
    /// （super-agent："Correlation adds context; never routes"）。
    Context,
}

impl SubscriptionKind {
    pub fn routes(self) -> bool {
        self == SubscriptionKind::Own
    }

    /// 谁可以写入这种订阅。模型写入的路由一律只能是上下文订阅：
    /// 否则内容可以借着模型的手，把事件挂到一个带权限的目标上（I19）。
    pub fn writable_by(self, by: GoalActor) -> bool {
        match self {
            SubscriptionKind::Own => matches!(by, GoalActor::Human | GoalActor::AuthorizedRule),
            SubscriptionKind::Context => true,
        }
    }
}

/// Ask 在问什么（[B3][B4]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AskKind {
    /// 审批：只能由人回答，过期永远不等于批准。
    Approval,
    /// 向人要一项输入（澄清、补充）。
    Input,
    /// 等一件事完成：外部任务、计时器。
    Completion,
}

/// 声明的解决方。解决事件必须**同时**满足"一次性令牌匹配"与"来自这里声明的解决方"（[B3]）。
///
/// 令牌是一项能力，放在值平面，只经声明的渠道发出，不进入模型上下文与工具输出，所以不在这里。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Resolver {
    /// 经由某个已认证渠道（一个资源）回答的人。渠道上的身份是否就是授权给这个目标的那个人，
    /// 由存储层核对（C8 授权渠道完整性）。
    Human { channel: ResourceId },
    /// 一个资源：外部任务完成时由它的认证渠道回调。
    Resource { resource: ResourceId },
    /// 时钟：只能产生"已过期"。
    Clock,
}

/// Ask 过期之后怎么办。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OnExpiry {
    /// 暂停，等人处理（默认，最保守）。
    Pause,
    /// 放弃这一步（按 I4 / I16 处理结果）。
    Abort,
    /// 采用合同声明的默认值继续。**审批不允许**。
    UseDefault,
}

impl Default for OnExpiry {
    fn default() -> Self {
        OnExpiry::Pause
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskSpec {
    pub kind: AskKind,
    pub resolver: Resolver,
    /// 能否和别的 Ask 一起被一次回答解决。涉及不可逆效果的审批不能批量（C8），由调用方结合合同检查。
    pub batchable: bool,
    /// 多久之后过期。None = 不过期（只能被回答或撤销）。
    pub expires_after_secs: Option<u64>,
    #[serde(default)]
    pub on_expiry: OnExpiry,
    /// 审批针对的**提交意图**（`CommitIntent`）的内容哈希（D36、D39）。
    ///
    /// 人批准的是"把**这份**草稿、经**这个**提交合同和实现、交给**这些**资源（收件人）、
    /// 在**这些**读取仍然成立、并且**这个时刻之前**提交"，而不只是一份草稿。只绑定草稿的话，
    /// 同一份被批准的回复可以被拿去"发布到公开时间线"，或者在提交时换掉收件人（评审发现）。
    /// None = 审批一个抽象的请求（例如开放一个目标）。执行层对 Mutate 的提交必须用 `approves_commit`。
    #[serde(default)]
    pub subject: Option<Hash>,
}

/// Ask 的三种结局。日志里**先写入的那个生效**；迟到的回答要回执给人，并转成新提案（[B4]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AskOutcome {
    /// 由声明的解决方回答。
    Answered,
    /// 只能由时钟产生。**过期永远不等于批准**（I17）。
    Expired,
    /// 目标被停止或执行被放弃时，由引擎撤销。同时撤回已经发给人的卡片。
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskError {
    /// 审批过期后不能走默认值：那等于把超时当作批准。
    ApprovalCannotDefault,
    /// 审批只能由人回答。
    ApprovalNeedsHuman,
    /// 时钟作为解决方时必须声明过期时间（计时器就是一个会过期的 Ask）。
    ClockNeedsExpiry,
    /// 时钟只能等待完成，不能回答审批或输入。
    ClockOnlyForCompletion,
}

impl AskSpec {
    pub fn validate(&self) -> Result<(), AskError> {
        match (&self.kind, &self.resolver) {
            (AskKind::Approval, r) if !matches!(r, Resolver::Human { .. }) => return Err(AskError::ApprovalNeedsHuman),
            (AskKind::Approval | AskKind::Input, Resolver::Clock) => return Err(AskError::ClockOnlyForCompletion),
            _ => {}
        }
        if self.kind == AskKind::Approval && self.on_expiry == OnExpiry::UseDefault {
            return Err(AskError::ApprovalCannotDefault);
        }
        if self.resolver == Resolver::Clock && self.expires_after_secs.is_none() {
            return Err(AskError::ClockNeedsExpiry);
        }
        Ok(())
    }

    /// 一个"已回答"事件是否来自声明的解决方。令牌匹配由值平面检查，这里只检查来源。
    /// 时钟永远不能"回答"。
    pub fn accepts_answer_from(&self, from: &Resolver) -> bool {
        self.resolver != Resolver::Clock && from == &self.resolver
    }

    /// 这个结局是否构成批准。只有"人回答了一个审批"才是。
    pub fn approved_by(&self, outcome: AskOutcome) -> bool {
        self.kind == AskKind::Approval && outcome == AskOutcome::Answered
    }

    /// 这个结局是否批准了**这一次提交**：意图哈希一致，并且还没过意图的截止时刻。
    /// 读集是否仍然成立由 `CommitIntent::still_valid` 另行检查（OCC 校验）。
    pub fn approves_commit(&self, outcome: AskOutcome, intent: &CommitIntent, now: Instant) -> bool {
        self.approved_by(outcome) && self.subject == Some(intent.content_hash()) && now < intent.not_after
    }
}

/// 上下文污点（[B2]，I19）。`Ord`：Clean < Data < Control，合并取最大值。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub enum ContextTaint {
    #[default]
    Clean,
    /// 不可信内容只作为 binding 流进一个**已固定的计划**，并经过特征范围检查。不阻断自动运行。
    Data,
    /// 不可信内容影响了**选哪个目标、哪条路由、哪个计划**。阻断 Mutate 的自动复用。
    Control,
}

impl ContextTaint {
    pub fn join(self, other: ContextTaint) -> ContextTaint {
        self.max(other)
    }

    pub fn blocks_auto_mutation(self) -> bool {
        self == ContextTaint::Control
    }
}

/// 提交意图：人批准的对象（C1-C2 §10，D39）。
///
/// ## 为什么要绑定这么多东西
///
/// - `commit` + `implementation`：防止同一份草稿被别的提交合同消费（"发回复"变成"发公开动态"）。
///   准备与提交的配对写在这里，而不是一条谁都能写的断言里。
/// - `bindings`：收件人、账号这些资源在批准时就固定下来，提交时不能换。
/// - `draft`：草稿内容的**带密钥摘要**，而不是明文哈希。"好的"这种低熵草稿用明文哈希可以被暴力反推（I7）。
/// - `reads`：**读集**，即准备时读到的每样东西的版本（带密钥摘要）。OCC 比较的是读集，不是草稿：
///   用 Prompted 重新准备一遍，哪怕什么都没变，草稿也会不同；读集没变就直接提交被批准的那一份。
/// - `not_after`：**时钟也是一次读取**。"会议 30 分钟后开始"这样的草稿过了时就不再成立。
///   Ask 的过期时间不得晚于它，由执行层检查。
/// - `goal`：批准属于哪个目标；目标被停止时，意图随之失效。
///
/// ## 诚实的残余
///
/// 校验读集与真正提交之间仍有间隙（TOCTOU）。只有提交合同把前提条件交给外部系统强制执行
/// （例如 HTTP 的 If-Match），才能消除它；否则只能缩小窗口，不能杜绝。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitIntent {
    pub commit: Hash,
    pub implementation: Hash,
    pub bindings: Bindings,
    pub draft: Digest16,
    /// 读集：名字 → 证词（D42）。证词带着版本强度与一致性，弱版本的"没变"不再被当成"没变"。
    pub reads: BTreeMap<String, Observation>,
    pub goal: EntityId,
    pub not_after: Instant,
}

impl Content for CommitIntent {
    const KIND: &'static str = "commit-intent";
    /// 2：读集从"名字 → 摘要"改为"名字 → 证词"（D42，评审 F7）。
    const SCHEMA: u32 = 2;
}

impl CommitIntent {
    /// 逐项重读之后的读集校验。漏读的项算作需要复核。
    pub fn check_reads(&self, current: &BTreeMap<String, Observation>) -> Check {
        self.reads.iter().fold(Check::Holds, |acc, (name, then)| {
            acc.and(match current.get(name) {
                Some(now) => then.check(now),
                None => Check::Recheck,
            })
        })
    }

    /// OCC 校验：没有过时，并且读集**确认**没有变化。需要复核的读集不算成立。
    pub fn still_valid(&self, current: &BTreeMap<String, Observation>, now: Instant) -> bool {
        now < self.not_after && self.check_reads(current) == Check::Holds
    }
}
