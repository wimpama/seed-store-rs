//! 合同：可调用的承诺（架构 §2.1、§3）。
//!
//! ## 什么进哈希（身份），什么不进
//!
//! 进：协议 id、端口（名字/形状/必需/敏感）、资源需求、幂等性、failure_observable、静态错误声明。
//! 这些是**规范性**的——改变它们就是改变承诺，调用方的连线和执行器的决策都依赖它们。
//!
//! 不进：说明文字、端口含义文字、错误提示、示例。它们是断言（挂在合同或 `member:` 成员上，多方可写、可修订）。
//! 反例（D24）：只用接口+副作用做身份，encode 与 decode（都是 String→String 纯函数）会撞成同一个合同；
//! 所以协议 id 必须进身份。反例的反例（D25/S2）：把说明文字也放进身份，改个错别字身份就变，
//! 证据碎片化、计划全部失效；所以散文不进。
//!
//! ## 副作用从资源需求推导（I15）
//!
//! 第一性原理：副作用 = 对外部状态的权限。不需要任何资源 = Pure（确定、可记忆化、重放必然一致）。
//! 时钟、随机数、环境变量也是资源（D25/S5）——否则"读时间"的函数会被误判为 Pure。
//! `Observe` = 观察但**不改变**外部状态；消费型读取（出队、一次性授权码兑换）是 `Mutate`。

use crate::hash::Content;
use crate::id::is_ident;
use crate::shape::Field;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// 协议 id：合同的语义锚点，例如 `codec.url_component.encode`。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProtocolId(String);

impl ProtocolId {
    /// 点分的小写标识符段，至少一段。
    pub fn new(s: impl Into<String>) -> Result<Self, ContractError> {
        let s = s.into();
        if !s.is_empty() && s.split('.').all(is_ident) {
            Ok(ProtocolId(s))
        } else {
            Err(ContractError::BadProtocol(s))
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ProtocolId {
    type Error = ContractError;
    fn try_from(s: String) -> Result<Self, ContractError> {
        ProtocolId::new(s)
    }
}

impl From<ProtocolId> for String {
    fn from(p: ProtocolId) -> String {
        p.0
    }
}

/// 对资源的访问级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Access {
    /// 观察，不改变外部状态。重跑安全，但结果不确定。
    Observe,
    /// 改变外部状态（含消费型读取）。
    Mutate,
}

/// 一项资源需求：执行时由执行器按槽位传入句柄（对象能力：没有环境权限）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceNeed {
    /// 槽位名，在本合同内唯一；计划/执行按槽位绑定具体资源。
    pub slot: String,
    /// 资源种类，例如 `net.http`、`fs`、`secret`、`clock`、`random`、`store.facts`。
    pub kind: String,
    pub access: Access,
}

/// 由资源需求推导出的效果级别。`Ord`：Pure < Observe < Mutate，组合取最大值。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Effect {
    Pure,
    Observe,
    Mutate,
}

/// 最坏情况视图里"未声明的效果"的资源种类（`Contract::worst_case`）。
pub const UNDECLARED_KIND: &str = "undeclared";
/// 对应的槽位名。带 `?` 前缀，不是合法的作者槽位名，避免与真实槽位冲突。
const UNDECLARED_SLOT: &str = "?undeclared";

/// 幂等性声明。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Idempotency {
    /// 重复执行与执行一次效果相同。
    Idempotent,
    /// 带上执行器给的确定性幂等键时幂等（Stripe 式）。`ttl_secs`：提供方保留键的时长，
    /// 超时后再重试按非幂等处理（D25/S4）。None = 提供方承诺永久保留。
    Keyed { ttl_secs: Option<u64> },
    NonIdempotent,
}

/// 失败发生在四步合同的哪一步（D23-7）。
///
/// - `Acquire`：取得输入与资源句柄。**按定义不得改变外部状态**。
/// - `Judge`：校验与决策。不得改变外部状态。
/// - `Process`：真正做事。这里的失败才可能"做了一半"。
///
/// Record 不在此列：记录是框架的职责（日志 + 投影器），不是 handler 的阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Phase {
    Acquire,
    Judge,
    Process,
}

/// 静态声明的错误。只有这里声明过的错误码会进入事实库（D25/F1）——
/// handler 运行时给出的错误原文只留在值库，因为它常常回显输入数据。
///
/// 可操作的提示文字（S1：错误要可操作）**不在这里**：它是散文，作为断言挂在
/// `member:<合同哈希>/err/<code>` 上。若放进合同，改一个字合同身份就变（与 §2.1 的原则自相矛盾，
/// 这是写代码时自查出来的）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorDecl {
    /// 错误码，小写标识符。
    pub code: String,
    pub phase: Phase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    pub inputs: Vec<Field>,
    pub outputs: Vec<Field>,
}

impl Interface {
    pub fn input(&self, name: &str) -> Option<&Field> {
        self.inputs.iter().find(|f| f.name == name)
    }
    pub fn output(&self, name: &str) -> Option<&Field> {
        self.outputs.iter().find(|f| f.name == name)
    }
}

/// 合同（内容）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contract {
    pub protocol: ProtocolId,
    pub interface: Interface,
    /// 空 = 不需要任何资源 = Pure。注意：这与旧设计"side_effects 不能为空"相反——
    /// 旧设计把"无副作用"也编码成一个值（Read），新设计里"无需求"本身就有精确含义。
    pub needs: Vec<ResourceNeed>,
    pub idempotency: Idempotency,
    /// Process 阶段失败时，能否确认"什么都没发生"。false 的典型：网络写调用超时。
    pub failure_observable: bool,
    pub errors: Vec<ErrorDecl>,
    /// 效果能否撤销（C8 v2 §4.3）。只对 Mutate 合同有意义。**缺省 = 不可逆**：
    /// 没有声明，就按最保守的方式处理（V3）。
    #[serde(default)]
    pub reversibility: Reversibility,
    /// 效果是否会被他人看到（发通知、发消息、触发下游 CI 或部署）。一旦暴露就不可逆，
    /// 无论有没有撤销合同（V4）。缺省 = true（保守）。
    #[serde(default = "default_true")]
    pub visible_to_others: bool,
}

fn default_true() -> bool {
    true
}

/// 可逆性。
///
/// 注意"**事后可审查**"不在这里：可以审查但撤销不了（例如已经推送并触发了部署），在路由上等同于不可逆（V4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Reversibility {
    #[default]
    Irreversible,
    /// 存在撤销合同 `undo`；`window_secs` 是撤销窗口（None = 没有时限）。过了窗口就不可逆。
    Undoable { undo: crate::hash::Hash, window_secs: Option<u64> },
}

impl Content for Contract {
    const KIND: &'static str = "contract";
    const SCHEMA: u32 = 1;
}

/// 中断后能否重跑（不涉及信任：信任由执行器按溯源另行裁决，架构 §6）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RerunSafety {
    /// 任何时候都安全（Pure / Observe / Idempotent）。
    Always,
    /// 带同一个幂等键、且在 ttl 内安全。
    WithKey { ttl_secs: Option<u64> },
    Never,
}

impl Contract {
    /// 效果级别 = 资源访问级别的最大值；无需求 = Pure。
    pub fn effect(&self) -> Effect {
        self.needs
            .iter()
            .map(|n| match n.access {
                Access::Observe => Effect::Observe,
                Access::Mutate => Effect::Mutate,
            })
            .max()
            .unwrap_or(Effect::Pure)
    }

    pub fn rerun_safety(&self) -> RerunSafety {
        if self.effect() <= Effect::Observe {
            return RerunSafety::Always;
        }
        match self.idempotency {
            Idempotency::Idempotent => RerunSafety::Always,
            Idempotency::Keyed { ttl_secs } => RerunSafety::WithKey { ttl_secs },
            Idempotency::NonIdempotent => RerunSafety::Never,
        }
    }

    /// 某阶段的失败能否确认"没有副作用"。
    ///
    /// - Acquire/Judge 按定义不改变状态 → 确认。
    /// - Process：效果 ≤ Observe 的合同不可能改变外部状态 → 确认；Mutate 合同由 failure_observable 决定。
    /// - handler 自报"不确定"只能让结论**更不确定**（取较不确定者）；它无法让结论更确定。
    pub fn failure_confirmed(&self, phase: Phase, handler_says_uncertain: bool) -> bool {
        if handler_says_uncertain {
            return false;
        }
        match phase {
            Phase::Acquire | Phase::Judge => true,
            Phase::Process => self.effect() <= Effect::Observe || self.failure_observable,
        }
    }

    /// 能否"先做后审"（C8 v2 §4.3）：Mutate、可撤销、不对他人可见。
    /// 这只是合同层面的必要条件；执行器还要检查"声明来源可信"和"还在撤销窗口内"。
    pub fn act_then_review_eligible(&self) -> bool {
        self.effect() == Effect::Mutate
            && matches!(self.reversibility, Reversibility::Undoable { .. })
            && !self.visible_to_others
    }

    /// 能否投机执行：在人做决定之前先跑（C1-C2 §10，D36）。
    ///
    /// 只有 Pure，以及**不对他人可见**的 Observe（已读回执之类的读取会被别人看到）。
    /// Mutate 永远不能投机：实现内部的阶段无法中途暂停。要参与投机，就拆成
    /// "准备（Pure/Observe，产出草稿产物）+ 提交（Mutate，只接受被批准的那份产物）"两个合同，
    /// 也就是 CPU 的 store buffer、Terraform 的 plan/apply。
    ///
    /// 这只是合同层面的必要条件。对不可信的声明先取 `worst_case()`，结果一定是 false。
    pub fn speculable(&self) -> bool {
        match self.effect() {
            Effect::Pure => true,
            Effect::Observe => !self.visible_to_others,
            Effect::Mutate => false,
        }
    }

    /// 闸门视图：声明**不可信且未被强制**时，按最坏情况判断（D33/A2，I3、I15）。
    ///
    /// "需求未知"不等于"需求为空"：否则一个导入的工具只要不声明需求就得到 Pure，
    /// 成功一次即可被自动复用。这里追加一个种类为 [`UNDECLARED_KIND`] 的 Mutate 需求，
    /// 并取不可逆、对他人可见、非幂等、失败不可观察。
    ///
    /// - 没有任何包络会包含 `undeclared`，除非人显式授权了"效果未经证实的工具"，界面上如实展示。
    /// - 这是判断用的视图，**不注册、不进事实库**；它的哈希没有意义。
    /// - 幂等：对已经是最坏情况的合同再取一次，结果不变。
    pub fn worst_case(&self) -> Contract {
        let mut c = self.clone();
        if !c.needs.iter().any(|n| n.kind == UNDECLARED_KIND) {
            c.needs.push(ResourceNeed { slot: UNDECLARED_SLOT.into(), kind: UNDECLARED_KIND.into(), access: Access::Mutate });
        }
        c.idempotency = Idempotency::NonIdempotent;
        c.failure_observable = false;
        c.reversibility = Reversibility::Irreversible;
        c.visible_to_others = true;
        c
    }

    /// 只有静态声明过的错误码才能进入事实库；其余一律记为 `undeclared`。
    pub fn declared_error(&self, code: &str) -> Option<&ErrorDecl> {
        self.errors.iter().find(|e| e.code == code)
    }

    /// 结构校验。存储在注册合同时必须调用（反序列化会绕过任何构造函数）。
    pub fn validate(&self) -> Result<(), ContractError> {
        unique(self.interface.inputs.iter().map(|f| f.name.as_str()), "输入端口")?;
        unique(self.interface.outputs.iter().map(|f| f.name.as_str()), "输出端口")?;
        unique(self.needs.iter().map(|n| n.slot.as_str()), "资源槽位")?;
        unique(self.errors.iter().map(|e| e.code.as_str()), "错误码")?;
        for f in self.interface.inputs.iter().chain(&self.interface.outputs) {
            if f.name.is_empty() {
                return Err(ContractError::Invalid("端口名为空".into()));
            }
        }
        for n in &self.needs {
            // 槽位名是小写标识符：既让 `Bindings` 的键可读，也保证 `worst_case` 的保留槽位不与作者槽位冲突。
            if !is_ident(&n.slot) {
                return Err(ContractError::Invalid(format!("资源槽位 {} 不是小写标识符", n.slot)));
            }
            // `undeclared` 是闸门视图的保留种类，作者不能声明它（否则"未知效果"与"声明过的效果"无法区分）。
            if n.kind == UNDECLARED_KIND {
                return Err(ContractError::Invalid("资源种类 undeclared 是保留字".into()));
            }
        }
        for e in &self.errors {
            if !is_ident(&e.code) {
                return Err(ContractError::Invalid(format!("错误码 {} 不是小写标识符", e.code)));
            }
        }
        if let Idempotency::Keyed { ttl_secs: Some(0) } = self.idempotency {
            return Err(ContractError::Invalid("Keyed 的 ttl 为 0 等于不支持幂等键".into()));
        }
        Ok(())
    }
}

fn unique<'a>(names: impl Iterator<Item = &'a str>, what: &str) -> Result<(), ContractError> {
    let mut seen = BTreeSet::new();
    for n in names {
        if !seen.insert(n) {
            return Err(ContractError::Invalid(format!("{what}重复: {n}")));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractError {
    BadProtocol(String),
    Invalid(String),
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContractError::BadProtocol(s) => write!(f, "协议 id 非法（应为点分小写标识符）: {s}"),
            ContractError::Invalid(s) => write!(f, "合同非法: {s}"),
        }
    }
}

impl std::error::Error for ContractError {}
