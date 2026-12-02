//! 断言与事务（架构 §4）。
//!
//! ## 关键决策
//!
//! - **"谁"永远取自 Tx 溯源，绝不取自断言值**（D25/S1）。`Tx.agent` 由存储根据调用方持有的权限句柄填写，
//!   `TxDraft` 里根本没有 agent 字段——调用方无从伪造。因此也不存在 `verify/by` 这类属性。
//! - **一个 Tx 多个 Bundle**：一次逻辑提交里，不同证据类型的断言各成一个 bundle，原子提交；
//!   as-of 读取永远看不到"半注册"的状态（D25/minor）。
//! - **Value 里没有 JSON**：复杂结构一律进内容，断言里只放哈希（架构 §4）。
//! - **模式即数据，但受治理**：属性定义（AttrDef）本身也是数据；写权限由 `writable_by` 在 transact 时强制。

use crate::hash::Hash;
use crate::id::{is_ident, AgentKind, EntityId, IdError, Key, KeyNs};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// 属性标识 `ns/name`。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AttrId(String);

impl AttrId {
    pub fn new(s: impl Into<String>) -> Result<Self, ClaimError> {
        let s = s.into();
        match s.split_once('/') {
            Some((a, b)) if is_ident(a) && is_ident(b) => Ok(AttrId(s)),
            _ => Err(ClaimError::BadAttr(s)),
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// 命名空间部分（`exec/outcome` → `exec`）。
    pub fn namespace(&self) -> &str {
        self.0.split_once('/').map(|(a, _)| a).unwrap_or(&self.0)
    }
    /// 属性作为实体（模式即数据）。
    pub fn entity(&self) -> EntityId {
        EntityId::Key(Key::new(KeyNs::Attr, self.0.clone()).expect("AttrId 已校验，必为合法 attr Key"))
    }
}

impl TryFrom<String> for AttrId {
    type Error = ClaimError;
    fn try_from(s: String) -> Result<Self, ClaimError> {
        AttrId::new(s)
    }
}

impl From<AttrId> for String {
    fn from(a: AttrId) -> String {
        a.0
    }
}

/// 受控词汇中的关键字值（例如结果种类 `succeeded`）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Keyword(String);

impl Keyword {
    pub fn new(s: impl Into<String>) -> Result<Self, ClaimError> {
        let s = s.into();
        if !s.is_empty()
            && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | '.' | '/'))
        {
            Ok(Keyword(s))
        } else {
            Err(ClaimError::BadKeyword(s))
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Keyword {
    type Error = ClaimError;
    fn try_from(s: String) -> Result<Self, ClaimError> {
        Keyword::new(s)
    }
}

impl From<Keyword> for String {
    fn from(k: Keyword) -> String {
        k.0
    }
}

/// 时刻：Unix 纪元以来的毫秒。核心层不读时钟（读时钟是环境权限），由存储提供。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Instant(pub u64);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Value {
    Ref(EntityId),
    /// 文本。I7 无法靠类型守住字符串——这是如实的局限；守卫在值库隔离、投影器关卡与规划校验器（架构 §4）。
    Str(String),
    Int(i64),
    Bool(bool),
    Hash(Hash),
    Kw(Keyword),
    Instant(Instant),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ValueType {
    Ref,
    Str,
    Int,
    Bool,
    Hash,
    Kw,
    Instant,
}

impl Value {
    pub fn value_type(&self) -> ValueType {
        match self {
            Value::Ref(_) => ValueType::Ref,
            Value::Str(_) => ValueType::Str,
            Value::Int(_) => ValueType::Int,
            Value::Bool(_) => ValueType::Bool,
            Value::Hash(_) => ValueType::Hash,
            Value::Kw(_) => ValueType::Kw,
            Value::Instant(_) => ValueType::Instant,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Op {
    Assert,
    Retract,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub e: EntityId,
    pub a: AttrId,
    pub v: Value,
    pub op: Op,
}

impl Claim {
    pub fn assert(e: EntityId, a: AttrId, v: Value) -> Self {
        Claim { e, a, v, op: Op::Assert }
    }
    pub fn retract(e: EntityId, a: AttrId, v: Value) -> Self {
        Claim { e, a, v, op: Op::Retract }
    }
}

/// 证据类型：断言**凭什么**成立。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Evidence {
    /// 担责者直接声明（作者、人）。
    Declared,
    /// 由程序从其它事实/源码确定性推导。`complete=false` 表示推导不完整（例如未求值 cfg、未展开宏），
    /// `reason` 写明缺口（I8）。推导的可信度随"程序可信 ∧ 输入可信"传播（架构 §6）。
    Derived { complete: bool, reason: Option<String> },
    /// 运行时观测，指向那次执行。
    Observed { execution: EntityId },
    /// 模型推断。信任策略中属于不可信来源。
    Inferred,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundle {
    pub evidence: Evidence,
    pub claims: Vec<Claim>,
}

/// 事务序号：节点内单调递增。跨节点的全序推迟设计（架构 §10）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TxId(pub u64);

/// 前提（D43）：提交时 (e, a) 的当前值必须恰好是 `value`（`None` = 尚不存在），否则整个事务被拒绝。
///
/// 只能用于 `Exclusive` 属性；写 `Exclusive` 属性又**必须**带上它。于是"先写入者胜出"是结构上的，
/// 不靠写入方自觉：后到的写入方读到的旧值对不上，只能重读、重新判断。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expect {
    pub e: EntityId,
    pub a: AttrId,
    pub value: Option<Value>,
}

/// 调用方提交的事务草稿。**没有 agent 字段**：担责者由存储按权限句柄填写（D25/S1）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TxDraft {
    /// 产生这批断言的活动（规划、执行、扫描……）。对执行中写事实库的步骤，它就是幂等键（架构 §5.2）。
    /// 一个活动至多对应一个事务：恢复时"这个活动的事务在不在"必须有唯一答案。
    pub activity: Option<EntityId>,
    /// 写入方做决定时看到的图（as-of）。
    pub basis: Option<TxId>,
    /// 前提（D43）。空时不序列化：加这个字段之前写下的事务，规范字节不变（I20 加性演化）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expect: Vec<Expect>,
    pub bundles: Vec<Bundle>,
}

/// 已提交的事务。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tx {
    pub id: TxId,
    pub at: Instant,
    pub agent: EntityId,
    pub activity: Option<EntityId>,
    pub basis: Option<TxId>,
    /// 提交时成立的前提，留作审计：这个决定是在"看到了什么"的情况下做出的。空时不序列化。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expect: Vec<Expect>,
    pub bundles: Vec<Bundle>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Cardinality {
    /// 每个担责者各有一个当前值（按 (e, a, agent) 计算，D25/S1），读取时由信任策略裁决采信谁。
    One,
    Many,
    /// 决定（D35、D38、D43）：全局只有一个当前值，不分担责者；写入必须带前提 `Expect`。
    /// 目标状态、Ask 的结局、属性定义本身都是决定。历史照样只追加、可 as-of 查询。
    Exclusive,
}

/// 写权限。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WritePolicy {
    Anyone,
    Kinds(BTreeSet<AgentKind>),
    Agents(BTreeSet<EntityId>),
}

impl WritePolicy {
    /// 这个策略允许的担责者，是否都被 `old` 允许（即它是不是一次收紧或不变）。
    /// 判不出来的组合按"不是收紧"处理：放宽要人来做（I17），宁可多问。
    pub fn within(&self, old: &WritePolicy) -> bool {
        match (self, old) {
            (_, WritePolicy::Anyone) => true,
            (WritePolicy::Anyone, _) => false,
            (WritePolicy::Kinds(n), WritePolicy::Kinds(o)) => n.is_subset(o),
            (WritePolicy::Agents(n), WritePolicy::Agents(o)) => n.is_subset(o),
            (WritePolicy::Agents(n), WritePolicy::Kinds(o)) => n.iter().all(|a| a.agent_kind().map_or(false, |k| o.contains(&k))),
            (WritePolicy::Kinds(n), WritePolicy::Agents(_)) => n.is_empty(),
        }
    }

    pub fn permits(&self, agent: &EntityId) -> bool {
        match self {
            WritePolicy::Anyone => true,
            WritePolicy::Kinds(kinds) => agent.agent_kind().map_or(false, |k| kinds.contains(&k)),
            WritePolicy::Agents(ids) => ids.contains(agent),
        }
    }
}

/// 迁移的一端：任意值、不存在、某个确定的值。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Pattern {
    Any,
    Absent,
    Is(Value),
}

impl Pattern {
    pub fn matches(&self, v: Option<&Value>) -> bool {
        match self {
            Pattern::Any => true,
            Pattern::Absent => v.is_none(),
            Pattern::Is(x) => v == Some(x),
        }
    }
}

/// 决定的一条迁移规则：从 `from` 到 `to`，由 `by` 允许的担责者来做（D43 v2）。
///
/// 这是 `writable_by` 的推广：从"谁能写这个属性"细化到"谁能做这一步变化"。
/// 例如目标状态：打开（放宽）只能由人或已授权的规则做，标存疑（收紧）谁都可以（I17）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transition {
    pub from: Pattern,
    pub to: Pattern,
    pub by: WritePolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttrDef {
    pub ident: AttrId,
    pub value_type: ValueType,
    pub cardinality: Cardinality,
    pub writable_by: WritePolicy,
    pub doc: String,
    /// 只对 `Exclusive` 有意义。`None` = 任何被 `writable_by` 允许的担责者可以做任何变化；
    /// `Some` = 每一次变化（含撤回，`to = Absent`）都必须匹配其中一条规则。
    /// 值是哈希的决定（名字指针）无法枚举迁移，就不声明。空时不序列化，旧定义的哈希不变。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transitions: Option<Vec<Transition>>,
}

/// 属性定义按内容寻址：`attr/def` 断言指向它的哈希（模式即数据，D43）。
impl crate::hash::Content for AttrDef {
    const KIND: &'static str = "attr-def";
    const SCHEMA: u32 = 1;
}

impl AttrDef {
    pub fn permits(&self, agent: &EntityId) -> bool {
        self.writable_by.permits(agent)
    }

    /// 这一步变化（`from` → `to`）是否被迁移规则允许。没有声明规则时一律允许（由 `permits` 把关）。
    pub fn allows_transition(&self, from: Option<&Value>, to: Option<&Value>, agent: &EntityId) -> bool {
        match &self.transitions {
            None => true,
            Some(rules) => rules.iter().any(|r| r.from.matches(from) && r.to.matches(to) && r.by.permits(agent)),
        }
    }

    pub fn accepts(&self, v: &Value) -> bool {
        v.value_type() == self.value_type
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimError {
    BadAttr(String),
    BadKeyword(String),
    Id(IdError),
}

impl From<IdError> for ClaimError {
    fn from(e: IdError) -> Self {
        ClaimError::Id(e)
    }
}

impl fmt::Display for ClaimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClaimError::BadAttr(s) => write!(f, "属性标识非法（应为 ns/name）: {s}"),
            ClaimError::BadKeyword(s) => write!(f, "关键字非法: {s}"),
            ClaimError::Id(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ClaimError {}
