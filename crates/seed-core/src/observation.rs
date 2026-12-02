//! 证词与回执：统一"交互留下了什么"，不统一"怎么请求"（N9a v2 §3，D42）。
//!
//! ## 为什么细腰放的是回执，不是动词
//!
//! REST、OpenDAL、JDBC 统一的都是**请求一侧**，它们默认消费者是人写的、按需取数的程序。
//! 我们的消费者是一台机器：它要知道自己知道什么、知道得多可靠，要校验读集（D39 的 OCC），
//! 要让缓存与镜像失效，还要把证据留给演化（C6）。这些全都只看交互的**结果**：
//! 读到了哪一项、版本多强、一致性如何、改了什么。
//!
//! 后果由"操作 + 载荷"决定，不由动词决定（评审 F1）：一条 SQL 可以让 `query` 带写。
//! 所以后果归合同与强制阶梯管（`contract.rs` 已有正交的效果与幂等字段），请求的形状留给驱动的方言。
//! 本机驱动、远端种子（C11 的签名回执）、我们自己的身体，产出的都是同一种回执。
//!
//! ## 版本强度是每一项的属性，等于它最弱的依据（评审 F7）
//!
//! 清单把弱介质包装成强版本时，只要有一项靠 mtime + size，整份清单就只是弱版本。
//! 弱版本"变了"一定变了，"没变"却不能证明没变，所以校验结果是"需要复核"而不是"成立"。

use crate::trace::{keyed_digest, Digest16, TraceKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// 一次读取看到的版本。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Version {
    /// 全序强版本：提交哈希、偏移量、LSN、ETag、行版本、本地重算的内容摘要。
    Strong(Digest16),
    /// 弱版本：mtime + size 之类。相等不能证明内容没变（racy-git、时钟回拨、同秒写入）。
    Weak(Digest16),
    /// 偏序版本：CRDT 或向量时钟的"头"集合。头集合相同 = 状态相同；
    /// 但源端会合并并发写，而不是拒绝，所以它**不能交给源端当作 CAS 前提**（评审 F3）。
    Frontier(BTreeSet<Digest16>),
    /// 不可版本化：排名、"现在"、读过就没了的实时流。
    Unversioned,
}

/// 读集校验的结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Check {
    /// 可以确认没有变化。
    Holds,
    /// 依据不足以确认：要用更强的依据重读一次（例如当场重算内容摘要）。
    Recheck,
    /// 永远无法确认：读到的东西本身不可版本化。
    Unverifiable,
    /// 确认已经变化。
    Changed,
}

impl Check {
    /// 多项校验的合取：已变化压过一切；其次是永远无法确认；再次是需要复核。
    pub fn and(self, other: Check) -> Check {
        self.max(other)
    }
}

impl Version {
    /// 准备时读到 `self`，现在读到 `now`：两者能说明什么。
    pub fn check(&self, now: &Version) -> Check {
        use Version::*;
        match (self, now) {
            (Unversioned, _) | (_, Unversioned) => Check::Unverifiable,
            (Strong(a), Strong(b)) => if a == b { Check::Holds } else { Check::Changed },
            (Frontier(a), Frontier(b)) => if a == b { Check::Holds } else { Check::Changed },
            // 弱版本变了一定变了；没变只能说明"需要复核"。
            (Weak(a), Weak(b)) => if a == b { Check::Recheck } else { Check::Changed },
            // 依据的种类变了（例如清单被丢弃、退回了 mtime），两次读取不可比，只能复核。
            _ => Check::Recheck,
        }
    }

    /// 组合版本（清单、目录、多项结果）：强度等于最弱的一项。
    ///
    /// 摘要带密钥（I7）：私有小文件的明文哈希可以被字典确认，清单的根也一样。
    pub fn compose(entries: &BTreeMap<Digest16, Version>, key: &TraceKey) -> Version {
        if entries.values().any(|v| matches!(v, Version::Unversioned)) {
            return Version::Unversioned;
        }
        let body = serde_json::to_value(entries).expect("版本表的序列化不会失败");
        let d = keyed_digest(&Value::Array(vec![Value::from("version-compose"), body]), key);
        if entries.values().any(|v| matches!(v, Version::Weak(_))) {
            Version::Weak(d)
        } else {
            Version::Strong(d)
        }
    }
}

/// 读取所走路径的一致性（评审 F11）。最终一致的副本上读到的"没变"，可能只是还没同步过来。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Consistency {
    Strong,
    ReadYourWrites,
    Eventual,
}

/// 读到的是什么。项与谓词都只以带密钥摘要出现：路径、文件名、查询文本本身就可能是个人数据（评审 F7）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Target {
    /// 槽位里的一项，带它的版本。
    Item { item: Digest16, version: Version },
    /// 一个谓词（查询），以命名空间的水位作为版本。
    Predicate { query: Digest16, watermark: Version },
    /// 近似检索、排名结果：排名本身不可重复，所以记下**返回了哪些项及各自的版本**，
    /// 下游依赖的就是这些项，相当于退化成一组 `get`（评审 F10）。
    Results(BTreeMap<Digest16, Version>),
}

/// 一条证词：在某个资源槽位上，读到了什么。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    /// 计划层的资源槽位（`Step.resources` 接线后的名字）。
    pub slot: String,
    pub target: Target,
    pub consistency: Consistency,
}

impl Observation {
    /// 同一个读取重做一遍（`now`）之后，原来的证词还成不成立。
    ///
    /// 换了槽位或换了读取形态，两次读取不可比。现在这次如果走的是最终一致的路径，
    /// 它说的"没变"不算数，最多是"需要复核"。
    pub fn check(&self, now: &Observation) -> Check {
        if self.slot != now.slot {
            return Check::Recheck;
        }
        let c = match (&self.target, &now.target) {
            (Target::Item { item: a, version: va }, Target::Item { item: b, version: vb }) if a == b => va.check(vb),
            (Target::Predicate { query: a, watermark: va }, Target::Predicate { query: b, watermark: vb }) if a == b => {
                va.check(vb)
            }
            (Target::Results(a), Target::Results(b)) => {
                // 只关心当初返回的项：它们一项不少、版本都没变。新冒出来的项不影响下游已经用过的东西。
                a.iter().fold(Check::Holds, |acc, (item, va)| {
                    acc.and(match b.get(item) {
                        Some(vb) => va.check(vb),
                        None => Check::Changed,
                    })
                })
            }
            _ => Check::Recheck,
        };
        if c == Check::Holds && now.consistency == Consistency::Eventual {
            Check::Recheck
        } else {
            c
        }
    }
}

/// 一个槽位上发生了哪些变化。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Changes {
    /// 确认什么都没改。
    None,
    /// 改了这些项，以及各自改完之后的版本。
    Known(BTreeMap<Digest16, Version>),
    /// 改了，但不知道改了哪些：按最坏情况，整个槽位都可能变了（A2）。
    Unknown,
}

/// 回执：一次交互留下的全部可校验痕迹。本机驱动、远端种子、身体产出的都是它。
///
/// 成本与签名在 C11 的调用协议里补充（G6），届时提升 SCHEMA。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Receipt {
    pub observed: Vec<Observation>,
    pub changed: BTreeMap<String, Changes>,
}

impl Receipt {
    /// 这次交互是否可能让某条证词失效：缓存、镜像、待提交意图的读集都靠它判断。
    ///
    /// 谓词与检索结果覆盖的项事先不知道，所以同一槽位上的任何变化都算作可能失效。
    pub fn may_invalidate(&self, obs: &Observation) -> bool {
        match self.changed.get(&obs.slot) {
            None | Some(Changes::None) => false,
            Some(Changes::Unknown) => true,
            Some(Changes::Known(items)) => match &obs.target {
                Target::Item { item, .. } => items.contains_key(item),
                // 没被返回的项变了，也可能改变谓词的结果或排名。
                Target::Predicate { .. } | Target::Results(_) => !items.is_empty(),
            },
        }
    }
}
