//! 并发演化的三方合并（D38、D39）。
//!
//! ## 问题（用户提出）
//!
//! 后台同时推进多条链：给妈妈打电话、给爸爸发消息。它们可能用到同一个原子能力，
//! 并且**同时**发现它的不足、同时改它。两处修改常常并不冲突，就像 git 里两个开发者改了同一个文件的不同地方。
//! 正确的做法是：各自在自己的修订上先把链往下走，之后再由专门的角色来合并。
//!
//! ## 四类写入，四种并发规则（v2）
//!
//! | 写入什么 | 规则 | 理由 |
//! |---|---|---|
//! | 事实与事件（断言、日志） | **只追加**，存储上永不冲突；语义上的矛盾在读取时按信任裁决 | 两条观察可以同时被记录 |
//! | 决定（Ask 结局、目标状态、名字指针、授权范围的扩展） | **先写入者胜出 / CAS**，败者拿到回执、重新判断；**永不合并** | 一件事只能被决定一次；人的两次授权的并集没有被任何人批准过 |
//! | 计量（预算、租约、计数器） | **原子扣减**，由拥有者唯一写入 | 既不是可以合并的资产，也不是一次性的决定 |
//! | 资产（计划、规程、实现的修订） | **分支 + 合并 / 竞争**，永不覆盖 | 按内容寻址，每次修改都是新的修订 |
//!
//! 资产的并发本来就安全：每次执行在 StepStarted 时固定了所用修订的哈希，别人的演化影响不到正在跑的任务
//! （相当于快照隔离）。需要协调的只有两件事：**哪个修订成为默认**（名字指针，走 CAS），
//! 以及**两个修订能否合成一个**（本模块）。
//!
//! ## 比 git 多出的一种结局：并存竞争
//!
//! git 的一个分支只能有一个头，所以冲突必须马上解决。我们的合同是生态位、实现是物种，
//! 同一个生态位上**可以并存多个修订**，由证据决定谁胜出。所以冲突**不阻塞**任何任务，只阻塞"合成一个"。
//! 结局有四种：独立（合成一个新候选）、冗余（取其一）、冲突（并存竞争）、离开生态位（那是改接口，不是合并）。
//!
//! ## 结构上干净 ≠ 语义上正确
//!
//! 结构上互不重叠的两处修改，合在一起仍可能出错（SafeMerge，OOPSLA 2018：语义冲突，"goto fail"）。
//! 所以合并结果只是一个**候选**修订，晋升之前要拿两个分支各自记录下来的输入来验证，并与旧任务交错回归（C6 §9）。
//! **对 Mutate 步骤只能做影子执行**：不能为了验证真的再给妈妈打一次电话。这一点如实声明。
//!
//! ## 必须在作者形式上合并
//!
//! α-规范化按放置顺序把步骤重命名为 s0, s1, …，插入一个步骤会让后面的名字整体平移。
//! 在规范形式上按 id 合并会对错步骤。所以：**身份取规范形式的哈希，合并在作者形式上做**
//! （演化者保留未改动步骤的 id，新步骤取新 id）。存储层因此要保留每个修订的作者形式。
//! 执行则一律按**规范形式**的顺序进行，这样同一个哈希永远对应同一个执行顺序。
//!
//! ## v2（评审后，D39）
//!
//! - **保持作者顺序**：一边没动就原样取另一边；否则按 ours 的顺序，再接上 theirs 新增的项。
//!   平凡合并 `merge(base, ours, base)` 必须**原样**得到 ours，否则接口端口的顺序会变，生态位就悄悄漂移了（评审实测）。
//! - **字段级合并**：同一个步骤，一边改了参数、另一边加了 after，不算冲突。
//! - **步骤级去重**：两边各自用不同的 id 加了同一个步骤，只保留一份。否则一个 Mutate 步骤会被执行两次（评审实测）。
//! - **生态位检查**：`three_way_merge_in_niche` 要求合并结果仍然兑现同一个合同。
//! - **谱系**：`MergeRecord` 由存储层作为断言写入，不进入计划内容本身。

use crate::contract::Contract;
use crate::hash::Hash;
use crate::plan::{PlanTemplate, Source, Step, StepId};
use crate::shape::Field;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// 两个并发修订之间的关系。
#[derive(Debug, Clone, PartialEq)]
pub enum MergeOutcome {
    /// 两边做了同样的修改（规范形式相同）。取其一，不产生新修订。
    Redundant,
    /// 结构上互不干扰：合并出的新修订（作者形式）。它只是候选，晋升前要用两边记录下来的输入验证。
    Independent(PlanTemplate),
    /// 两边以不同方式改了同一处，或者合并结果结构上不成立。两个修订并存竞争，由证据或人裁决。
    Conflicting(Vec<MergeConflict>),
    /// 合并结果不再兑现原来的合同（改了接口，或者效果越出了合同）。这是新的生态位，不是合并。
    LeavesNiche(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeConflict {
    Step(StepId),
    Input(String),
    Output(String),
    /// 逐项合并都干净，合在一起却结构不成立。例如一边删掉了某个步骤，另一边新增的步骤引用了它。
    Invalid(String),
}

/// 一次合并的谱系，由存储层作为断言写入（不进入计划内容）。存储层还要核对 base 确实是两者的公共祖先。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeRecord {
    pub base: Hash,
    pub ours: Hash,
    pub theirs: Hash,
    pub result: Hash,
}

/// 单值的三方合并规则：两边相同就取它（包括两边都删除）；只有一边改了就取改了的那一边；
/// 两边改得不同就是冲突（返回 Err）。删除对修改同样是冲突：一边删、一边改，不能替任何一边做决定。
fn pick<'a, V: PartialEq>(b: Option<&'a V>, o: Option<&'a V>, t: Option<&'a V>) -> Result<Option<&'a V>, ()> {
    if o == t {
        Ok(o)
    } else if o == b {
        Ok(t)
    } else if t == b {
        Ok(o)
    } else {
        Err(())
    }
}

/// 按作者顺序列出键：ours 的顺序，然后 theirs 新增的（base 中的键若还留在结果里，必然也在 ours 或 theirs 里）。
///
/// 结果的列表顺序因此依赖于谁是 ours。这不影响身份：步骤的列表顺序不进入规范形式，执行按规范形式的顺序进行；
/// 输入端口的顺序虽然进入接口，但改动了输入的合并必然离开生态位（`conforms_to`），生态位内的合并不改输入。
fn ordered_keys<K: Ord + Clone>(base: &[K], ours: &[K], theirs: &[K]) -> Vec<K> {
    let mut seen = BTreeSet::new();
    base.iter().chain(ours).chain(theirs).filter(|k| seen.insert((*k).clone())).cloned().collect()
}

/// 有序的三方合并：返回按作者顺序排列的结果与冲突的键。
/// `both_changed`：三边都在、两边都改了时，尝试更细粒度的合并；返回 None 表示真冲突。
fn merge_ordered<K: Ord + Clone, V: PartialEq + Clone>(
    base: &[(K, V)],
    ours: &[(K, V)],
    theirs: &[(K, V)],
    both_changed: impl Fn(&V, &V, &V) -> Option<V>,
) -> (Vec<(K, V)>, Vec<K>) {
    let map = |xs: &[(K, V)]| -> BTreeMap<K, V> { xs.iter().cloned().collect() };
    let keys = |xs: &[(K, V)]| -> Vec<K> { xs.iter().map(|(k, _)| k.clone()).collect() };
    let (bm, om, tm) = (map(base), map(ours), map(theirs));
    let mut out = Vec::new();
    let mut conflicts = Vec::new();
    for k in ordered_keys(&keys(ours), &keys(theirs), &keys(base)) {
        let (b, o, t) = (bm.get(&k), om.get(&k), tm.get(&k));
        match pick(b, o, t) {
            Ok(Some(v)) => out.push((k, v.clone())),
            Ok(None) => {}
            Err(()) => match (b, o, t) {
                (Some(b), Some(o), Some(t)) => match both_changed(b, o, t) {
                    Some(v) => out.push((k, v)),
                    None => conflicts.push(k),
                },
                _ => conflicts.push(k),
            },
        }
    }
    (out, conflicts)
}

fn no_finer<V>(_: &V, _: &V, _: &V) -> Option<V> {
    None
}

/// 同一个步骤两边都改了：按字段（调用、参数、after、资源连线）分别合并。
fn merge_step_fields(b: &Step, o: &Step, t: &Step) -> Option<Step> {
    let call = *pick(Some(&b.call), Some(&o.call), Some(&t.call)).ok()??;
    let kv = |m: &BTreeMap<String, Source>| -> Vec<(String, Source)> { m.iter().map(|(k, v)| (k.clone(), v.clone())).collect() };
    let (args, ac) = merge_ordered(&kv(&b.args), &kv(&o.args), &kv(&t.args), no_finer);
    let set = |s: &BTreeSet<StepId>| -> Vec<(StepId, ())> { s.iter().map(|k| (k.clone(), ())).collect() };
    let (after, fc) = merge_ordered(&set(&b.after), &set(&o.after), &set(&t.after), no_finer);
    let rv = |m: &BTreeMap<String, String>| -> Vec<(String, String)> { m.iter().map(|(k, v)| (k.clone(), v.clone())).collect() };
    let (resources, rc) = merge_ordered(&rv(&b.resources), &rv(&o.resources), &rv(&t.resources), no_finer);
    if !(ac.is_empty() && fc.is_empty() && rc.is_empty()) {
        return None;
    }
    Some(Step {
        id: b.id.clone(),
        call,
        args: args.into_iter().collect(),
        after: after.into_iter().map(|(k, _)| k).collect(),
        resources: resources.into_iter().collect(),
    })
}

/// 两边各自新增、内容相同、只是 id 不同的步骤：保留 ours 的那一份，把对 theirs 那一份的引用改指过来。
/// 返回需要改名的映射（theirs id → ours id）。
fn duplicate_additions(base: &PlanTemplate, ours: &PlanTemplate, theirs: &PlanTemplate) -> BTreeMap<StepId, StepId> {
    let in_base: BTreeSet<&StepId> = base.steps.iter().map(|s| &s.id).collect();
    let body = |s: &Step| (s.call, s.args.clone(), s.after.clone(), s.resources.clone());
    let ours_added: Vec<&Step> = ours.steps.iter().filter(|s| !in_base.contains(&s.id)).collect();
    let mut rename = BTreeMap::new();
    for t in theirs.steps.iter().filter(|s| !in_base.contains(&s.id)) {
        if ours.steps.iter().any(|o| o.id == t.id) {
            continue; // 同 id：由逐项合并处理
        }
        if let Some(o) = ours_added.iter().find(|o| body(o) == body(t)) {
            rename.insert(t.id.clone(), o.id.clone());
        }
    }
    rename
}

fn rename_refs(p: &PlanTemplate, rename: &BTreeMap<StepId, StepId>) -> PlanTemplate {
    let fix_src = |s: &Source| match s {
        Source::Step { step, path } if rename.contains_key(step) => Source::Step { step: rename[step].clone(), path: path.clone() },
        other => other.clone(),
    };
    PlanTemplate {
        inputs: p.inputs.clone(),
        outputs: p.outputs.iter().map(|(k, v)| (k.clone(), fix_src(v))).collect(),
        steps: p
            .steps
            .iter()
            .filter(|s| !rename.contains_key(&s.id))
            .map(|s| Step {
                id: s.id.clone(),
                call: s.call,
                args: s.args.iter().map(|(k, v)| (k.clone(), fix_src(v))).collect(),
                after: s.after.iter().map(|a| rename.get(a).cloned().unwrap_or_else(|| a.clone())).collect(),
                resources: s.resources.clone(),
            })
            .collect(),
    }
}

/// 对两个从同一个基础修订派生出来的计划做三方合并。三者都必须是**作者形式**。
pub fn three_way_merge(base: &PlanTemplate, ours: &PlanTemplate, theirs: &PlanTemplate) -> MergeOutcome {
    // 一边没动：原样取另一边。平凡合并必须得到原样的结果（评审实测：否则端口顺序变化，生态位漂移）。
    if theirs == base {
        return MergeOutcome::Independent(ours.clone());
    }
    if ours == base {
        return MergeOutcome::Independent(theirs.clone());
    }
    if let (Ok(a), Ok(b)) = (ours.normalize(), theirs.normalize()) {
        if a == b {
            return MergeOutcome::Redundant;
        }
    }
    let theirs = rename_refs(theirs, &duplicate_additions(base, ours, theirs));

    let steps = |p: &PlanTemplate| -> Vec<(StepId, Step)> { p.steps.iter().map(|s| (s.id.clone(), s.clone())).collect() };
    let inputs = |p: &PlanTemplate| -> Vec<(String, Field)> { p.inputs.iter().map(|f| (f.name.clone(), f.clone())).collect() };
    let outputs = |p: &PlanTemplate| -> Vec<(String, Source)> { p.outputs.iter().map(|(k, v)| (k.clone(), v.clone())).collect() };

    let (s, sc) = merge_ordered(&steps(base), &steps(ours), &steps(&theirs), merge_step_fields);
    let (i, ic) = merge_ordered(&inputs(base), &inputs(ours), &inputs(&theirs), no_finer);
    let (o, oc) = merge_ordered(&outputs(base), &outputs(ours), &outputs(&theirs), no_finer);

    let mut conflicts: Vec<MergeConflict> = sc.into_iter().map(MergeConflict::Step).collect();
    conflicts.extend(ic.into_iter().map(MergeConflict::Input));
    conflicts.extend(oc.into_iter().map(MergeConflict::Output));
    if !conflicts.is_empty() {
        return MergeOutcome::Conflicting(conflicts);
    }
    let merged = PlanTemplate {
        inputs: i.into_iter().map(|(_, f)| f).collect(),
        outputs: o.into_iter().collect(),
        steps: s.into_iter().map(|(_, st)| st).collect(),
    };
    match merged.validate() {
        Ok(()) => MergeOutcome::Independent(merged),
        Err(e) => MergeOutcome::Conflicting(vec![MergeConflict::Invalid(e.to_string())]),
    }
}

/// 合并，并要求结果仍然兑现同一个合同（生态位）。否则判为 `LeavesNiche`：那是新的生态位，不是合并。
pub fn three_way_merge_in_niche(
    base: &PlanTemplate,
    ours: &PlanTemplate,
    theirs: &PlanTemplate,
    niche: &Contract,
    lookup: &dyn Fn(&Hash) -> Option<Contract>,
) -> MergeOutcome {
    match three_way_merge(base, ours, theirs) {
        MergeOutcome::Independent(p) => match conforms_to(&p, niche, lookup) {
            Ok(()) => MergeOutcome::Independent(p),
            Err(why) => MergeOutcome::LeavesNiche(why),
        },
        other => other,
    }
}

/// 一个计划是否兑现某个合同：端口（名字、顺序、是否必填）完全相同，效果不越出合同，
/// 资源需求都在合同的声明之内。
pub fn conforms_to(p: &PlanTemplate, niche: &Contract, lookup: &dyn Fn(&Hash) -> Option<Contract>) -> Result<(), String> {
    let derived = p.derive_contract(niche.protocol.clone(), lookup).map_err(|e| e.to_string())?;
    let names = |fs: &[Field]| -> Vec<(String, bool)> { fs.iter().map(|f| (f.name.clone(), f.required)).collect() };
    if names(&derived.interface.inputs) != names(&niche.interface.inputs) {
        return Err("输入端口与合同不同".into());
    }
    if names(&derived.interface.outputs) != names(&niche.interface.outputs) {
        return Err("输出端口与合同不同".into());
    }
    if derived.effect() > niche.effect() {
        return Err("效果越出了合同".into());
    }
    for n in &derived.needs {
        match niche.needs.iter().find(|m| m.slot == n.slot && m.kind == n.kind) {
            Some(m) if m.access >= n.access => {}
            _ => return Err(format!("资源需求 {} 不在合同声明之内", n.slot)),
        }
    }
    Ok(())
}
