//! 演化词汇：生命周期、演化深度、实现的选择方式（C6 v2，D29）。
//!
//! 本模块只定义**词汇与不变规则**。数值阈值（晋升需要的后验概率、容差、成本权重）属于 L4 策略，
//! 由人设定，不写进代码（C6 §4.1）。

use serde::{Deserialize, Serialize};

/// 资产（实现、计划、规程……）的生命周期。
///
/// 没有"移除"状态：评审（R7）指出 v1 中的 removed 含义不明。**退休 = 不再被选中，可以复活，不删除。**
/// 擦除是另一个问题（值库可擦除；事实库只能撤回，必要时切除，交给 C10 处理）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Lifecycle {
    /// 刚由归纳、固化或融合产生，还没有任何评估证据。
    Candidate,
    /// 受保护的孵化期：只在重放、影子或低风险探索中运行，积累证据。
    Incubating,
    /// 可以被常规选中（exploit）。
    Active,
    /// 证据充分的长期资产。**仍然持续抽样审计**（C6 R4：越往右越难观察）。
    Stable,
    /// 不再推荐；只有显式指定（pin）时才会运行，以保证旧计划可复现。
    Deprecated,
    /// 退休：默认不选。可以复活，但必须重新走一遍孵化。
    Retired,
}

impl Lifecycle {
    pub fn keyword(&self) -> &'static str {
        match self {
            Lifecycle::Candidate => "candidate",
            Lifecycle::Incubating => "incubating",
            Lifecycle::Active => "active",
            Lifecycle::Stable => "stable",
            Lifecycle::Deprecated => "deprecated",
            Lifecycle::Retired => "retired",
        }
    }

    /// 合法的状态迁移。规则背后的理由：
    /// - 不能跳过孵化直接上线（证据门槛）；
    /// - 稳定的资产审计失败可以降回活跃（R4）；
    /// - 弃用的资产可以恢复为活跃（例如环境变化让它重新变好）；
    /// - 退休后复活必须**从孵化重新开始**，不能借退休绕过证据门槛。
    pub fn can_transition_to(&self, to: Lifecycle) -> bool {
        use Lifecycle::*;
        matches!(
            (self, to),
            (Candidate, Incubating)
                | (Candidate, Retired)
                | (Incubating, Active)
                | (Incubating, Retired)
                | (Active, Stable)
                | (Active, Deprecated)
                | (Active, Retired)
                | (Stable, Active)
                | (Stable, Deprecated)
                | (Stable, Retired)
                | (Deprecated, Active)
                | (Deprecated, Retired)
                | (Retired, Incubating)
        )
    }

    /// 处于该状态的资产，能否以某种选择方式运行。
    pub fn selectable_by(&self, mode: SelectionMode) -> bool {
        use Lifecycle::*;
        use SelectionMode::*;
        match (self, mode) {
            // 显式指定：为了可复现，任何状态都允许（指定者对此负责，选择方式会被记录）。
            (_, Pin) => true,
            // 重放和影子执行的结果不交给用户，可以安全地评估任何未退休的资产。
            (Retired, Replay | Shadow) => false,
            (_, Replay | Shadow) => true,
            (Incubating, Explore) => true,
            (Active | Stable, Exploit | Explore) => true,
            _ => false,
        }
    }
}

/// 演化深度（参照 2026 年可靠自演化综述的 L2–L4；L0 输出、L1 模型权重不属于资产）。
/// `Ord`：L2 < L3 < L4，有效深度取最大值。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Depth {
    /// 脚手架：链、计划、规程、提示词模板、过滤规则、界面、知识条目。
    L2Scaffold,
    /// 改进器：决定未来如何归纳、整理、规划、选择的那些资产。
    L3Improver,
    /// 评判标准：评估器、信任策略、授权规则、写权限、记录与投影策略、偏好权重。
    L4Criterion,
}

impl Depth {
    pub fn keyword(&self) -> &'static str {
        match self {
            Depth::L2Scaffold => "l2-scaffold",
            Depth::L3Improver => "l3-improver",
            Depth::L4Criterion => "l4-criterion",
        }
    }

    /// 有效深度 = 自身深度与所有传递消费者深度的最大值（R2）。
    /// 消费者既包括静态引用，也包括运行时把它读进上下文的执行；闭包由存储层计算，这里只定义合并规则。
    pub fn effective(own: Depth, consumers: impl IntoIterator<Item = Depth>) -> Depth {
        consumers.into_iter().fold(own, Depth::max)
    }

    /// 能否只凭证据自动晋升。只有 L2 可以。
    pub fn allows_auto_promotion(&self) -> bool {
        *self == Depth::L2Scaffold
    }

    /// 依赖是否必须按哈希固定（不得经过可被改指向的名字）。评判的地基要小、要固定（R2）。
    pub fn requires_hash_pinned_dependencies(&self) -> bool {
        *self >= Depth::L3Improver
    }
}

/// 一次执行中，实现是怎样被选中的。**每次执行都必须记录**：
/// 没有这一位，事后无法区分相关与因果，也无法知道哪些结果用户看到过（C6 §4.2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SelectionMode {
    /// 按证据选当前最优。
    Exploit,
    /// 线上随机探索（兜底手段，只用于低风险且已经通过重放的候选）。
    Explore,
    /// 影子执行：与现任实现并行运行，结果不交给用户。
    Shadow,
    /// 离线重放历史输入。
    Replay,
    /// 由人或固定的计划显式指定。
    Pin,
}

impl SelectionMode {
    pub fn keyword(&self) -> &'static str {
        match self {
            SelectionMode::Exploit => "exploit",
            SelectionMode::Explore => "explore",
            SelectionMode::Shadow => "shadow",
            SelectionMode::Replay => "replay",
            SelectionMode::Pin => "pin",
        }
    }

    /// 结果是否交付给用户。影子执行和重放的结果不交付，所以评估它们不会伤害信任。
    pub fn delivered_to_user(&self) -> bool {
        !matches!(self, SelectionMode::Shadow | SelectionMode::Replay)
    }

    /// 该方式能否运行可能产生副作用的实现。重放和影子执行只适用于 Pure/Observe，
    /// 或者支持模拟的实现（由执行器结合合同效果判断）。这里只给出保守的默认值。
    pub fn may_mutate(&self) -> bool {
        !matches!(self, SelectionMode::Shadow | SelectionMode::Replay)
    }
}
