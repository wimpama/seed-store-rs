//! 信任：授权范围与人类信号（C8 v2，D31）。
//!
//! ## 授权 = 合同 + 效果包络 + 特征范围 + 期限与上限（V1）
//!
//! 授权不绑定实现的哈希。如果绑定哈希，C6 的每一次改进都会让授权失效，又要重新问人。
//! 授权也不只绑定合同本身，否则未经评估的新实现可以直接沿用旧授权。
//! 正确的做法是绑定"合同 + 包络"：只要实现被可信地证明在包络之内，就可以继承授权。
//! 至于"Mutate 新实现首次运行要问一次"，由执行层负责。
//!
//! ## 范围检查在事实平面完成，不接触原值（V6）
//!
//! 特征范围是允许的特征摘要集合。把当前调用的特征摘要和集合做比对，就完成了检查。
//! 关系型范围（"我的团队"）需要原值，由执行器在值平面检查，不在本模块。
//!
//! **谁的声明可信由调用方决定**：对不可信且未被强制的实现，传入 `Contract::worst_case()` 的视图（D33/A2）。
//! 授权还绑定资源实例（`resources`，A1）：同种类的另一个库、另一台主机、另一个账号都越界。
//!
//! 授权断言只能由人写入（I12）。"谁授权的"取自 Tx 的溯源，不写在这里（I13）。

use crate::claim::Instant;
use crate::contract::{Contract, Effect, Reversibility};
use crate::hash::{Content, Hash};
use crate::resource::Bindings;
use crate::trace::{Digest16, FeatureDigests};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// 效果包络：授权允许的最大范围。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectEnvelope {
    pub max_effect: Effect,
    /// 允许的资源种类（如 `net.smtp`）。不在其中的资源需求一律越界。
    pub resource_kinds: BTreeSet<String>,
    /// 是否允许不可逆的效果。默认的最窄授权不允许不可逆效果。
    pub allow_irreversible: bool,
    /// 是否允许对他人可见的效果。
    pub allow_visible_to_others: bool,
}

impl EffectEnvelope {
    /// 一个合同（或实现推导出的合同性质）是否落在包络之内。
    /// 调用方负责保证：传进来的合同性质**来源可信**。不可信的声明不能用来证明自己在包络内（V3）。
    pub fn admits(&self, c: &Contract) -> Vec<Violation> {
        let mut v = Vec::new();
        if c.effect() > self.max_effect {
            v.push(Violation::EffectExceeds { allowed: self.max_effect, actual: c.effect() });
        }
        for need in &c.needs {
            if !self.resource_kinds.contains(&need.kind) {
                v.push(Violation::ResourceNotAllowed { kind: need.kind.clone() });
            }
        }
        if c.effect() == Effect::Mutate {
            if !self.allow_irreversible && matches!(c.reversibility, Reversibility::Irreversible) {
                v.push(Violation::IrreversibleNotAllowed);
            }
            if !self.allow_visible_to_others && c.visible_to_others {
                v.push(Violation::VisibleToOthersNotAllowed);
            }
        }
        v
    }
}

/// 授权范围（内容）。由人写入的授权断言引用它的哈希；撤销即撤回该断言。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthScope {
    pub contract: Hash,
    pub envelope: EffectEnvelope,
    /// 特征范围：键出现即受约束，值是允许的摘要集合。键不出现 = 该特征不受约束。
    pub features: BTreeMap<String, BTreeSet<Digest16>>,
    /// 资源实例范围（D33/A1）：槽位 → 允许的资源修订哈希。只约束种类不够：
    /// 对测试库的授权不能覆盖生产库；换了主机或账号（新修订）就要重新问人。
    pub resources: BTreeMap<String, BTreeSet<Hash>>,
    pub max_runs: Option<u32>,
    pub expires_at: Option<Instant>,
}

impl Content for AuthScope {
    const KIND: &'static str = "authz-scope";
    const SCHEMA: u32 = 2; // v2：加入资源实例范围（D33）
}

/// 越界的原因。只写结构化的事实，不写原值，可以直接展示给人看（"这次的收件域名是新的"）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Violation {
    WrongContract,
    /// 这个槽位挂载了授权之外的资源修订（另一个库、另一台主机、另一个账号）。
    ResourceInstanceNew { slot: String },
    /// 授权时这个槽位挂载过资源，这次却没有挂载。
    ResourceInstanceMissing { slot: String },
    EffectExceeds { allowed: Effect, actual: Effect },
    ResourceNotAllowed { kind: String },
    IrreversibleNotAllowed,
    VisibleToOthersNotAllowed,
    /// 这个特征的值不在已授权的集合中（"这一次是新的"）。
    FeatureNew { feature: String },
    /// 受约束的特征在本次调用中缺失或无法规范化，按越界处理（保守）。
    FeatureMissing { feature: String },
    Expired,
    RunLimitReached,
}

impl AuthScope {
    /// **默认最窄范围**（V6）：就是这一次实际做的事，包括这次的特征摘要、这个合同所需的资源种类和可逆性。
    /// 不设期限、不设上限，是因为那属于 L4 策略，由调用方按策略填写；这里只给出"恰好这一次"的形状。
    /// 最窄的默认范围：这一次运行。合同的**每个**资源槽位都被约束到本次挂载的修订；
    /// 本次没有挂载的槽位得到空集合，以后一旦挂载任何修订就越界（保守）。
    pub fn exactly_this_run(contract_hash: Hash, contract: &Contract, observed: &FeatureDigests, bindings: &Bindings) -> Self {
        AuthScope {
            contract: contract_hash,
            envelope: EffectEnvelope {
                max_effect: contract.effect(),
                resource_kinds: contract.needs.iter().map(|n| n.kind.clone()).collect(),
                allow_irreversible: matches!(contract.reversibility, Reversibility::Irreversible),
                allow_visible_to_others: contract.visible_to_others,
            },
            features: observed.0.iter().map(|(k, d)| (k.clone(), BTreeSet::from([*d]))).collect(),
            // 合同的每个槽位 + 本次实际挂载的通道槽位（实现自带的 MCP 服务器、模型、对端……，D37）。
            resources: contract
                .needs
                .iter()
                .map(|n| n.slot.clone())
                .chain(bindings.0.keys().cloned())
                .map(|slot| {
                    let allowed = bindings.0.get(&slot).into_iter().copied().collect();
                    (slot, allowed)
                })
                .collect(),
            max_runs: None,
            expires_at: None,
        }
    }

    /// 检查一次调用是否在范围内。返回空 = 在范围内。
    pub fn check(
        &self,
        contract_hash: &Hash,
        contract: &Contract,
        observed: &FeatureDigests,
        bindings: &Bindings,
        now: Instant,
        runs_so_far: u32,
    ) -> Vec<Violation> {
        let mut v = Vec::new();
        if contract_hash != &self.contract {
            v.push(Violation::WrongContract);
        }
        v.extend(self.envelope.admits(contract));
        for (feature, allowed) in &self.features {
            match observed.0.get(feature) {
                None => v.push(Violation::FeatureMissing { feature: feature.clone() }),
                Some(d) if !allowed.contains(d) => v.push(Violation::FeatureNew { feature: feature.clone() }),
                Some(_) => {}
            }
        }
        for (slot, allowed) in &self.resources {
            match bindings.0.get(slot) {
                // 仍未挂载：与授权时一致（例如 `clock` 这类不挂载的槽位）。
                None if allowed.is_empty() => {}
                None => v.push(Violation::ResourceInstanceMissing { slot: slot.clone() }),
                Some(rev) if !allowed.contains(rev) => v.push(Violation::ResourceInstanceNew { slot: slot.clone() }),
                Some(_) => {}
            }
        }
        // 授权时没有出现过的槽位被挂载了（D37/R4）：例如 C6 把实现从 Native 换成 Remote，
        // 多出一个 `peer` 通道，输入将流向新的主体。必须重新问人。
        for slot in bindings.0.keys() {
            if !self.resources.contains_key(slot) {
                v.push(Violation::ResourceInstanceNew { slot: slot.clone() });
            }
        }
        if matches!(self.expires_at, Some(t) if now >= t) {
            v.push(Violation::Expired);
        }
        if matches!(self.max_runs, Some(m) if runs_so_far >= m) {
            v.push(Violation::RunLimitReached);
        }
        v
    }

    /// 按实例扩展（V6）：把这次观察到的特征并入允许集合，得到一份**新的**范围内容。
    /// 人每次审的是一个具体的增量，原范围不变，属于只追加。
    /// 资源实例同理：人审了"这次连的是另一个库"，才把该修订并入。
    pub fn extended_with(&self, observed: &FeatureDigests, bindings: &Bindings) -> AuthScope {
        let mut next = self.clone();
        for (slot, allowed) in next.resources.iter_mut() {
            if let Some(rev) = bindings.0.get(slot) {
                allowed.insert(*rev);
            }
        }
        for (feature, allowed) in next.features.iter_mut() {
            if let Some(d) = observed.0.get(feature) {
                allowed.insert(*d);
            }
        }
        next
    }
}

/// 人的信号（C8 §4.7、§4.0）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HumanSignal {
    // —— 隐式 ——
    Accepted,
    Edited,
    Rejected,
    Redone,
    Abandoned,
    Ignored,
    // —— 显式 ——
    Verified,
    Refuted,
    Authorized,
    AuditPassed,
    AuditFailed,
}

impl HumanSignal {
    pub fn keyword(&self) -> &'static str {
        match self {
            HumanSignal::Accepted => "accepted",
            HumanSignal::Edited => "edited",
            HumanSignal::Rejected => "rejected",
            HumanSignal::Redone => "redone",
            HumanSignal::Abandoned => "abandoned",
            HumanSignal::Ignored => "ignored",
            HumanSignal::Verified => "verified",
            HumanSignal::Refuted => "refuted",
            HumanSignal::Authorized => "authorized",
            HumanSignal::AuditPassed => "audit-passed",
            HumanSignal::AuditFailed => "audit-failed",
        }
    }

    pub fn is_explicit(&self) -> bool {
        matches!(
            self,
            HumanSignal::Verified
                | HumanSignal::Refuted
                | HumanSignal::Authorized
                | HumanSignal::AuditPassed
                | HumanSignal::AuditFailed
        )
    }

    /// **I17**：能否用来**放宽**闸门（少问、自动运行、晋升 Mutate 资产）。只有显式的正向人类信号可以。
    /// 隐式信号最多用于在已授权的选项之间排序；"没看""没反对""超时"永远不是放宽的理由。
    pub fn may_relax_gates(&self) -> bool {
        matches!(self, HumanSignal::Verified | HumanSignal::Authorized | HumanSignal::AuditPassed)
    }

    /// 能否用来**收紧**闸门。收紧不需要同样高的门槛：任何负向信号都可以触发更多的询问（保守方向）。
    pub fn may_tighten_gates(&self) -> bool {
        matches!(
            self,
            HumanSignal::Rejected
                | HumanSignal::Redone
                | HumanSignal::Edited
                | HumanSignal::Refuted
                | HumanSignal::AuditFailed
        )
    }
}
