//! seed-store：身体（N9 §5.8，D43；v2 处置了对抗评审 A1–C8）。
//!
//! ## 范围：只写一条最细的端到端回路要用到的部分（D43 的战略取舍）
//!
//! 旧 seed_basement 先写了两万行记录层才去找消费者，结果半途而废。这里反过来：
//! 回路是"执行 → 日志进值平面 → 投影成事实 → as-of 读取 → 崩溃后恢复"，它用到什么就写什么。
//! - 现在有：内容库（含作者形式）、断言日志（唯一写入口、as-of、属性治理、决定与迁移规则、活动幂等、
//!   链式摘要）、值平面（有主人的日志流、三段式擦除与恢复）。
//! - 推迟：计量、私有内容的加密与加密销毁（T7）、SQLite 实现与故障注入、索引、打开门禁、Opaque 变体。
//!
//! ## 权威在句柄里，不在约定里（评审 A1、反驳 4）
//!
//! - 身体可以交给别人读；**铸造权**是另一个对象 `Minter`，只在创建身体时给出一次，归 L4 内核。
//! - 句柄分两种：普通句柄，以及**治理句柄**（可以首次定义属性、收紧写权限）。人天然是治理者。
//! - 身体自己的担责者不能被铸造：擦除确认这类"身体自己说的话"只走内部路径。
//!
//! ## 四种写入，三种机制（D38 → D43）
//!
//! - **事实**：只追加的断言，按 (e, a, 担责者) 各自成立。
//! - **决定**：`Exclusive` 属性上的断言，**必须**带前提 `Expect`（新鲜度），并且每一步变化要匹配属性声明的
//!   **迁移规则**（权威，评审 A5）。仍然只追加，历史可 as-of 查询。这推翻了 N9 [S8] "决定放在单独的可变表"。
//! - **资产**：内容库（不可变）+ 作者形式。
//! - **计量**：推迟。
//!
//! ## 治理的方向（评审反驳 2）
//!
//! I17 管的是**放宽**。所以：首次定义属性、收紧写权限 → 治理者；放宽写权限、改迁移规则、改说明文字 → 只有人。
//! 说明文字会进入模型的上下文，改它等于改提示词（评审 B8，I19）。

use seed_core::{AttrDef, AttrId, Cardinality, Content, EntityId, Hash, Tx, TxDraft, TxId, Value, ValueType, WritePolicy};

pub mod mem;
pub use mem::MemBody;

/// 身体自己的担责者：只用于擦除确认这类由身体自己完成的动作。不能被铸造。
pub const STORE_AGENT: &str = "program/seed-store";

/// 写权限句柄。字段私有，只能由 `Minter` 铸造。
#[derive(Debug, Clone)]
pub struct WriteCap {
    body: u64,
    agent: EntityId,
    governor: bool,
}

impl WriteCap {
    pub fn agent(&self) -> &EntityId {
        &self.agent
    }
    /// 是否可以做治理动作：治理句柄，或者人。
    pub fn governs(&self) -> bool {
        self.governor || self.agent.agent_kind() == Some(seed_core::AgentKind::Human)
    }
}

/// 铸造权。不可克隆，只在创建身体时给出一次。
#[derive(Debug)]
pub struct Minter {
    body: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MintError {
    /// 只能为担责者（`agent:` 键）铸造句柄。
    NotAnAgent(EntityId),
    /// 身体自己的担责者不能被铸造。
    StoreAgent,
}

impl Minter {
    pub fn writer(&self, agent: EntityId) -> Result<WriteCap, MintError> {
        self.mint(agent, false)
    }
    pub fn governor(&self, agent: EntityId) -> Result<WriteCap, MintError> {
        self.mint(agent, true)
    }
    fn mint(&self, agent: EntityId, governor: bool) -> Result<WriteCap, MintError> {
        if agent.agent_kind().is_none() {
            return Err(MintError::NotAnAgent(agent));
        }
        if agent == store_agent() {
            return Err(MintError::StoreAgent);
        }
        Ok(WriteCap { body: self.body, agent, governor })
    }
}

/// 一个当前值：谁断言的、什么值、从哪个事务起成立（`since`）、最近一次被确认是哪个事务（`last`）。
/// 读取方顺着 `last` 能看到最新的证据（评审 B2：同一个值从"推断"升级为"观测"）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asserted {
    pub agent: EntityId,
    pub value: Value,
    pub since: TxId,
    pub last: TxId,
}

/// 日志头：最新事务与链式前缀摘要。两颗种子比对头，就知道日志是否一致、是否被改过。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub tx: TxId,
    pub chain: Hash,
}

/// 读值平面的结果。擦除一旦**被请求**就读不到了，不必等到删除完成。
#[derive(Debug, Clone, PartialEq)]
pub enum ValueRead {
    Missing,
    /// 从 `from` 开始的条目。
    Present { from: u64, entries: Vec<serde_json::Value> },
    Erased,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// as-of 不能读未来：同一个 basis 两次读取必须得到同样的结果（I2，评审 B1）。
    BasisInFuture { basis: TxId, head: TxId },
    /// 在非 `Exclusive` 属性上读"唯一的当前值"，会静默挑出某个担责者的值（评审 B9）。
    NotExclusive(AttrId),
    /// 物理存储的错误。参照实现不会产生；SQLite 实现必须报出来，而不是 panic 或者撒谎。
    Storage(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransactError {
    ForeignCap,
    Empty,
    EmptyBundle,
    BasisInFuture { basis: TxId, head: TxId },
    /// 这个担责者的这个活动已经有事务了（架构 §5.2）。键是（担责者，活动）：别人抢先用了同一个活动键，
    /// 不会让运行时误以为"效果已经发生"（评审 A3）。
    DuplicateActivity { existing: TxId },
    UnknownAttr(AttrId),
    WrongType { attr: AttrId },
    NotPermitted { attr: AttrId, agent: EntityId },
    /// `value/` 下的属性只能经由身体的内部路径写（评审 A1、B5）。
    Reserved(AttrId),
    /// 值超出规范字节（RFC 8785）能精确表示的范围：|整数| > 2^53。
    NotCanonical { attr: AttrId },
    ExpectOnNonExclusive(AttrId),
    DuplicateExpect { e: EntityId, a: AttrId },
    ExclusiveWithoutExpect { e: EntityId, a: AttrId },
    /// 前提不成立：先写入者已经胜出。附上当前值，写入方据此重读、重新判断。
    ExpectationFailed { e: EntityId, a: AttrId, current: Option<Value> },
    /// 一个事务里同一个决定至多变一次：决定是一步，不是一串。
    MultipleDecisions { e: EntityId, a: AttrId },
    /// 决定没有变化。没有变化的决定不是决定，还会悄悄换掉"是谁做的决定"（评审 A5）。
    NoChange { e: EntityId, a: AttrId },
    /// 这一步变化不被属性的迁移规则允许（评审 A5，I17）。
    TransitionDenied { e: EntityId, a: AttrId },
    /// 只能撤回自己断言过、并且当前仍成立的值：谁也撤不掉别人的证词。
    RetractNotHeld { e: EntityId, a: AttrId },
    /// 证据声称"观测自某次执行"，那次执行必须是这个担责者自己的（评审 C3）。
    EvidenceNotOwned(EntityId),
    ContentMissing(Hash),
    BadAttrDef(String),
    /// 属性的值类型与基数一经定义就不能改；要改就定义新属性。
    AttrDefImmutable(AttrId),
    /// 首次定义、收紧写权限：需要治理者（评审 A4）。
    NeedsGovernance(AttrId),
    /// 放宽写权限、改迁移规则、改说明文字：只有人能做（I17，评审 B8）。
    NeedsHuman(AttrId),
    /// 时钟给出的时刻超出规范字节能表示的范围（例如误把纳秒当毫秒）。
    ClockOutOfRange(seed_core::Instant),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentError {
    ForeignCap,
    /// 内容里有规范字节表示不了的数（例如用 `Instant(u64::MAX)` 表示"永不过期"，评审 B3）。
    NotCanonical,
    /// 按这个哈希存的是另一种内容。
    KindMismatch { kind: String, schema: u32 },
    /// 字节与哈希对不上：存储被改过或者坏了。
    Corrupt(Hash),
    Decode(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueError {
    ForeignCap,
    UnknownStream(EntityId),
    /// 只有流的主人能追加（评审 A2）。
    NotOwner,
    /// 只有人或流的主人能请求擦除（评审 A2）。
    NotPermitted,
    /// 追加时的期望序号不对：并发的写入方交错了。
    IndexMismatch { expected: u64, actual: u64 },
    /// 这个流已被请求擦除，不能再写。
    Erased,
    /// 没有擦除请求，不能执行擦除的后两段。
    NotRequested,
    Transact(TransactError),
    Read(ReadError),
}

impl From<TransactError> for ValueError {
    fn from(e: TransactError) -> Self {
        ValueError::Transact(e)
    }
}

impl From<ReadError> for ValueError {
    fn from(e: ReadError) -> Self {
        ValueError::Read(e)
    }
}

/// 身体。内存实现是参照语义；SQLite 实现将跑同一套合同测试，并与参照逐步比对（N9 [S9]）。
///
/// **必须逐字节一致的输出**：事务（含 `at`）、链头、`current` 的顺序（按 `since`，再按担责者与值的规范字节）、
/// `streams` 的顺序（铸造顺序）、`recover` 写确认的顺序（按请求的事务顺序）。其余只需集合相等（评审反驳 5）。
pub trait Body {
    // ---------- 内容 ----------

    /// 存入内容，返回规范形式的哈希。作者形式与规范形式不同时（例如计划模板的 α-规范化），
    /// 作者形式也被保留：合并在作者形式上做，身份取规范形式（D39）。
    /// 需要写权限：往身体里放东西本身就是一种权力。私有内容的加密与回收推迟（T7，评审 B7）。
    fn put_content<T: Content>(&self, cap: &WriteCap, value: &T) -> Result<Hash, ContentError>;
    /// 取回规范形式。读取时校验哈希。
    fn get_content<T: Content>(&self, h: &Hash) -> Result<Option<T>, ContentError>;
    fn author_forms<T: Content>(&self, h: &Hash) -> Result<Vec<T>, ContentError>;

    // ---------- 断言 ----------

    /// 唯一写入口（I1）。全有或全无：任何一条断言不合格，整个事务都不留痕迹，也不读时钟。
    fn transact(&self, cap: &WriteCap, draft: TxDraft) -> Result<Tx, TransactError>;
    fn head(&self) -> Result<Option<Head>, ReadError>;
    fn tx(&self, id: TxId) -> Result<Option<Tx>, ReadError>;
    /// as-of 读取：在 `basis` 时刻 (e, a) 的全部当前值。
    fn current(&self, basis: TxId, e: &EntityId, a: &AttrId) -> Result<Vec<Asserted>, ReadError>;
    /// `Exclusive` 属性的当前值。用在别的基数上是错误。
    fn exclusive(&self, basis: TxId, e: &EntityId, a: &AttrId) -> Result<Option<Asserted>, ReadError>;
    fn attr_def(&self, basis: TxId, a: &AttrId) -> Result<Option<AttrDef>, ReadError>;
    fn tx_by_activity(&self, agent: &EntityId, activity: &EntityId) -> Result<Option<TxId>, ReadError>;

    // ---------- 值平面 ----------

    /// 铸造一个新的日志流，主人是句柄的担责者。流 id 由身体铸造，不能带任意文本（评审 B6）。
    fn open_stream(&self, cap: &WriteCap) -> Result<EntityId, ValueError>;
    /// 尚未被请求擦除的流及其主人，按铸造顺序。恢复时用它找"所有未完成的执行"。
    fn streams(&self) -> Result<Vec<(EntityId, EntityId)>, ReadError>;
    /// 追加一条。`expected_index` 是这一条应得的序号（追加的 CAS）。**持久化之后才返回**：
    /// "StepStarted 先落盘"靠的就是这一点（I5）。
    fn append_value(&self, cap: &WriteCap, stream: &EntityId, expected_index: u64, entry: serde_json::Value) -> Result<u64, ValueError>;
    fn read_values(&self, stream: &EntityId, from: u64) -> Result<ValueRead, ReadError>;
    /// 擦除第一段：在事实平面记下意图（`Tx.agent` 是请求者）。从这一刻起，流不可读也不可写。
    fn erase_begin(&self, cap: &WriteCap, stream: &EntityId) -> Result<(), ValueError>;
    /// 擦除第二、三段：删除字节（无论如何都删），再记下确认。重复调用是安全的。
    fn erase_finish(&self, stream: &EntityId) -> Result<(), ValueError>;
    /// 打开时续跑：完成所有只走完第一段的擦除，按请求顺序。返回完成了几个。
    fn recover(&self) -> Result<usize, ValueError>;
    fn erase(&self, cap: &WriteCap, stream: &EntityId) -> Result<(), ValueError> {
        self.erase_begin(cap, stream)?;
        self.erase_finish(stream)
    }

    /// 重算链式摘要、每份内容的哈希、每份作者形式的哈希。
    fn verify(&self) -> Result<(), String>;
}

// ---------- 内置属性：引导模式即数据所需的最小集合 ----------

pub mod attrs {
    /// 属性定义：属性实体 → AttrDef 内容的哈希。它本身是一个决定（Exclusive）。
    pub const DEF: &str = "attr/def";
    /// 擦除意图（`Tx.agent` 是请求者，时刻是 `Tx.at`）。只经由 `erase_begin` 写入。
    pub const ERASE_REQUESTED: &str = "value/erase-requested";
    /// 擦除确认（`Tx.agent` 是身体自己）。只经由 `erase_finish` 写入。
    pub const ERASED: &str = "value/erased";
}

/// 只有内置属性可以住在这些命名空间里；`value/` 连写入都只走内部路径。
pub const RESERVED_NAMESPACES: [&str; 2] = ["attr", "value"];

pub(crate) fn attr(s: &str) -> AttrId {
    AttrId::new(s).expect("内置属性标识合法")
}

pub(crate) fn store_agent() -> EntityId {
    EntityId::agent(STORE_AGENT).expect("内置担责者合法")
}

/// 内置属性的定义写在代码里，不可重定义。
pub(crate) fn builtin(a: &AttrId) -> Option<AttrDef> {
    use seed_core::AgentKind::{Human, Program};
    let def = |value_type, cardinality, writable_by, doc: &str| AttrDef {
        ident: a.clone(),
        value_type,
        cardinality,
        writable_by,
        doc: doc.into(),
        transitions: None,
    };
    let internal_only = || WritePolicy::Agents(Default::default());
    match a.as_str() {
        attrs::DEF => Some(def(
            ValueType::Hash,
            Cardinality::Exclusive,
            WritePolicy::Kinds([Human, Program].into_iter().collect()),
            "属性定义（内容哈希）",
        )),
        attrs::ERASE_REQUESTED => Some(def(ValueType::Bool, Cardinality::One, internal_only(), "值平面流的擦除意图")),
        attrs::ERASED => Some(def(ValueType::Bool, Cardinality::One, internal_only(), "值平面流的擦除确认")),
        _ => None,
    }
}

/// 规范字节能精确表示的整数范围（RFC 8785 / I-JSON）。
pub(crate) fn canonical_value(v: &Value) -> bool {
    const MAX: u64 = 1 << 53;
    match v {
        Value::Int(i) => i.unsigned_abs() <= MAX,
        Value::Instant(t) => t.0 <= MAX,
        _ => true,
    }
}
