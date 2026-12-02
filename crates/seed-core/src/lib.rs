//! seed-core：新架构（docs/architecture.md v2.1）的纯数据层。
//!
//! 只有数据与纯函数：不读时钟、不碰文件、不联网。读时钟本身就是一种环境权限（I15），
//! 所以时刻由存储层提供。
//!
//! 模块与架构文档章节的对应：
//! - `hash` / `canonical`：内容寻址与规范 JSON（§2，I14）
//! - `id`：三种实体身份与受控 Key 命名空间（§2）
//! - `shape`：可判定的形状核心与三态连线兼容（D23-8）
//! - `contract` / `implementation` / `plan`：合同、实现、计划模板（§3）
//! - `outcome`：三态结果与两个平面的形态（§5，D23-7）
//! - `trace`：值 → 事实平面的唯一形态（§5.3，D23-9）
//! - `document`：按内容寻址的文字（规程、知识、界面内容）
//! - `evolution`：生命周期、演化深度、选择方式（C6 v2）
//! - `merge`：并发演化的三方合并：独立 / 冗余 / 冲突（D38）
//! - `observation`：证词与回执，统一"交互留下了什么"；版本强度与读集校验（N9a v2，D42）
//! - `orchestration`：目标状态机、订阅、Ask、上下文污点（C1/C2 v2，D35，I17–I19）
//! - `resource`：资源槽位、资源修订（只放"连到哪里"）、执行命名空间（C3/C4 v2，D33）
//! - `trust`：授权范围（合同 + 包络 + 特征）与人类信号（C8 v2，I17）
//! - `claim`：断言、bundle、事务、属性定义（§4）

pub mod canonical;
pub mod claim;
pub mod contract;
pub mod document;
pub mod evolution;
pub mod hash;
pub mod id;
pub mod implementation;
pub mod merge;
pub mod observation;
pub mod orchestration;
pub mod outcome;
pub mod plan;
pub mod resource;
pub mod shape;
pub mod trace;
pub mod trust;

pub use claim::{
    AttrDef, AttrId, Bundle, Cardinality, Claim, ClaimError, Evidence, Expect, Instant, Keyword, Op, Pattern, Transition, Tx, TxDraft, TxId,
    Value, ValueType, WritePolicy,
};
pub use contract::{
    Access, Contract, ContractError, Effect, ErrorDecl, Idempotency, Interface, Phase, ProtocolId, RerunSafety, Reversibility,
    ResourceNeed, UNDECLARED_KIND,
};
pub use document::{DocFormat, Document};
pub use evolution::{Depth, Lifecycle, SelectionMode};
pub use hash::{content_hash, Content, Hash, HashParseError};
pub use id::{AgentKind, EntityId, IdError, Key, KeyNs, Minted, NodeId};
pub use implementation::{ArgPart, Impl, ImplBody};
pub use merge::{conforms_to, three_way_merge, three_way_merge_in_niche, MergeConflict, MergeOutcome, MergeRecord};
pub use observation::{Changes, Check, Consistency, Observation, Receipt, Target, Version};
pub use orchestration::{AskError, CommitIntent, AskKind, AskOutcome, AskSpec, ContextTaint, GoalActor, GoalState, GoalStrength, OnExpiry, Resolver, SubscriptionKind};
pub use outcome::{ErrorCode, Failure, FailureSummary, Outcome, OutcomeKind, RerunBlock, UnconfirmedCause};
pub use plan::{PlanError, PlanTemplate, Source, Step, StepId, WiringIssue};
pub use resource::{Bindings, Operator, ResourceDescriptor, ResourceId, SecretId};
pub use shape::{Compat, Field, Normalizer, TypeShape};
pub use trace::{feature_digests, locator_digest, trace, trace_ports, Digest16, FeatureDigests, JsonKind, TraceKey, ValueTrace};
pub use trust::{AuthScope, EffectEnvelope, HumanSignal, Violation};
