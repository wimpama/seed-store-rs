//! 计划模板：由合同组成的 DAG（架构 §3、§10）。
//!
//! 计划是合同的一种实现（`ImplBody::Plan`）。模板里**没有用户数据**：本次的具体值是 bindings，
//! 只进值库（D24-8 / 架构 §7）。
//!
//! ## 身份 = α-规范化后的内容哈希
//!
//! 同一个结构的计划，不管规划者给步骤起什么名字、按什么顺序列出、写了多少冗余的 after，
//! 都应该是同一个计划——否则 System 1 的去重和证据聚合都会碎片化。规范化分两步：
//! 1. after 传递约简：已被数据依赖或其它路径蕴含的 after 边删除；
//! 2. 按拓扑序逐个命名为 s0, s1, …；每轮在可选步骤中取"结构键"字典序最小者，
//!    结构键 = 规范 JSON(调用哈希, 已改名的参数, 已改名并排序的 after)，相同时按原列表位置。
//!
//! 已知局限（如实记录，不掩盖）：存在**完全相同**的重复步骤时，同构计划可能得到不同哈希
//! （一般意义上的图规范化与图同构同难）。这只影响去重，不影响正确性。
//!
//! ## Source::Step 的 path 语义
//!
//! `path[0]` 是被引用步骤合同的输出端口名，其后逐级进入对象字段；`path` 为空 = 整个输出对象。

use crate::canonical::canonical_string;
use crate::contract::{Contract, Effect, Idempotency, Interface, ProtocolId, ResourceNeed};
use crate::hash::{Content, Hash};
use crate::shape::{Compat, Field, TypeShape};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// 计划内的步骤 id。会成为子执行 id 的派生段（id.rs `Minted::child`），所以禁止 `/` 与空白。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct StepId(String);

impl StepId {
    pub fn new(s: impl Into<String>) -> Result<Self, PlanError> {
        let s = s.into();
        if s.is_empty() || s.contains('/') || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(PlanError::BadStepId(s));
        }
        Ok(StepId(s))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for StepId {
    type Error = PlanError;
    fn try_from(s: String) -> Result<Self, PlanError> {
        StepId::new(s)
    }
}

impl From<StepId> for String {
    fn from(s: StepId) -> String {
        s.0
    }
}

/// 参数来源。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Source {
    /// 计划输入端口。
    Input { name: String },
    /// 前序步骤的输出（path 语义见模块文档）。
    Step { step: StepId, path: Vec<String> },
    /// 规划者选择的常量。校验器保证它不含本次 bindings 的值（架构 §7）。
    Const(serde_json::Value),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Step {
    pub id: StepId,
    /// 被调用的**合同**哈希（不是实现，架构 §3）。
    pub call: Hash,
    pub args: BTreeMap<String, Source>,
    /// 无数据流的顺序依赖。
    pub after: BTreeSet<StepId>,
    /// 资源连线（D39）：本步骤合同的资源槽位 → 计划层的资源槽位。缺省 = 同名。
    ///
    /// 资源像数据一样连线：同名的计划槽位表示"同一个资源"（两步都写同一个库），
    /// 要用两个不同的库，就显式连到两个不同的计划槽位。计划派生出的合同只暴露**计划层槽位**，
    /// 所以内部增删步骤不会改变它的外部合同。旧做法以"规范化后的步骤名.槽位"命名，
    /// 插入一个步骤就整体平移，计划的生态位随内部修改而漂移（评审实测发现）。
    #[serde(default)]
    pub resources: BTreeMap<String, String>,
}

impl Step {
    /// 数据依赖：参数里引用到的前序步骤。
    pub fn data_deps(&self) -> BTreeSet<&StepId> {
        self.args
            .values()
            .filter_map(|s| match s {
                Source::Step { step, .. } => Some(step),
                _ => None,
            })
            .collect()
    }

    /// 全部依赖 = 数据依赖 ∪ after。
    pub fn deps(&self) -> BTreeSet<&StepId> {
        let mut d = self.data_deps();
        d.extend(self.after.iter());
        d
    }
}

/// 计划模板（内容）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanTemplate {
    pub inputs: Vec<Field>,
    pub outputs: BTreeMap<String, Source>,
    pub steps: Vec<Step>,
}

impl Content for PlanTemplate {
    const KIND: &'static str = "plan";
    const SCHEMA: u32 = 1;

    fn normalized(&self) -> Self {
        // 不合法的计划没有规范形式；原样返回，存储层会用 validate 拒绝它。
        self.normalize().unwrap_or_else(|_| self.clone())
    }
}

/// 连线问题。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WiringIssue {
    pub step: StepId,
    /// 目标输入端口名；None = 步骤整体问题（例如合同找不到）。
    pub port: Option<String>,
    pub compat: Compat,
}

impl PlanTemplate {
    // ---------------- 结构校验 ----------------

    /// 结构校验（不需要查合同）：唯一性、引用存在、无环。
    pub fn validate(&self) -> Result<(), PlanError> {
        let mut input_names = BTreeSet::new();
        for f in &self.inputs {
            if f.name.is_empty() || !input_names.insert(f.name.as_str()) {
                return Err(PlanError::Invalid(format!("输入端口名为空或重复: {}", f.name)));
            }
        }
        let mut ids = BTreeSet::new();
        for s in &self.steps {
            if !ids.insert(&s.id) {
                return Err(PlanError::Invalid(format!("步骤 id 重复: {}", s.id.as_str())));
            }
        }
        let check_source = |src: &Source, owner: Option<&StepId>| -> Result<(), PlanError> {
            match src {
                Source::Input { name } if !input_names.contains(name.as_str()) => {
                    Err(PlanError::Invalid(format!("引用了不存在的输入 {name}")))
                }
                Source::Step { step, .. } if !ids.contains(step) => {
                    Err(PlanError::Invalid(format!("引用了不存在的步骤 {}", step.as_str())))
                }
                Source::Step { step, .. } if Some(step) == owner => {
                    Err(PlanError::Invalid(format!("步骤 {} 引用了自己", step.as_str())))
                }
                _ => Ok(()),
            }
        };
        for s in &self.steps {
            for src in s.args.values() {
                check_source(src, Some(&s.id))?;
            }
            for a in &s.after {
                if a == &s.id {
                    return Err(PlanError::Invalid(format!("步骤 {} 的 after 指向自己", a.as_str())));
                }
                if !ids.contains(a) {
                    return Err(PlanError::Invalid(format!("after 引用了不存在的步骤 {}", a.as_str())));
                }
            }
        }
        for src in self.outputs.values() {
            check_source(src, None)?;
        }
        self.topo_order().map(|_| ())
    }

    /// 拓扑序（Kahn；同时可选时按原列表位置，保证确定）。有环则报错。
    ///
    /// **执行必须使用规范形式的顺序**（D39）：作者形式的列表顺序不进入身份，
    /// 只有规范形式能保证同一个哈希永远对应同一个执行顺序（两个互不依赖的 Mutate 步骤谁先谁后，不能随作者形式而变）。
    pub fn topo_order(&self) -> Result<Vec<&Step>, PlanError> {
        let index: BTreeMap<&StepId, usize> = self.steps.iter().enumerate().map(|(i, s)| (&s.id, i)).collect();
        let mut done = vec![false; self.steps.len()];
        let mut order = Vec::with_capacity(self.steps.len());
        while order.len() < self.steps.len() {
            let next = self.steps.iter().enumerate().find(|(i, s)| {
                !done[*i] && s.deps().iter().all(|d| index.get(d).map_or(true, |&j| done[j]))
            });
            match next {
                Some((i, s)) => {
                    done[i] = true;
                    order.push(s);
                }
                None => return Err(PlanError::Cycle),
            }
        }
        Ok(order)
    }

    // ---------------- α-规范化 ----------------

    /// 规范形式（见模块文档）。计划必须先通过结构校验。
    pub fn normalize(&self) -> Result<PlanTemplate, PlanError> {
        self.validate()?;
        let reduced = self.reduce_after();
        reduced.canonical_rename()
    }

    /// after 传递约简：after 边 a→s 若满足以下任一条件则删除——
    /// a 已是 s 的数据依赖；或 a 是 s 的另一个直接依赖 d 的祖先。
    /// （DAG 中一条边属于传递约简，当且仅当不存在另一条从 a 到 s 的路径。）
    fn reduce_after(&self) -> PlanTemplate {
        let by_id: BTreeMap<&StepId, &Step> = self.steps.iter().map(|s| (&s.id, s)).collect();
        // 祖先集合（沿全部依赖）。计划已校验无环，递归必终止。
        fn ancestors<'a>(
            id: &'a StepId,
            by_id: &BTreeMap<&'a StepId, &'a Step>,
            memo: &mut BTreeMap<&'a StepId, BTreeSet<&'a StepId>>,
        ) -> BTreeSet<&'a StepId> {
            if let Some(a) = memo.get(id) {
                return a.clone();
            }
            let mut out = BTreeSet::new();
            if let Some(step) = by_id.get(id) {
                for d in step.deps() {
                    out.insert(d);
                    out.extend(ancestors(d, by_id, memo));
                }
            }
            memo.insert(id, out.clone());
            out
        }
        let mut memo = BTreeMap::new();
        let mut steps = self.steps.clone();
        for (orig, step) in self.steps.iter().zip(steps.iter_mut()) {
            let data = orig.data_deps();
            let all = orig.deps();
            step.after.retain(|a| {
                if data.contains(a) {
                    return false;
                }
                let implied = all
                    .iter()
                    .copied()
                    .filter(|d| *d != a)
                    .any(|d| ancestors(d, &by_id, &mut memo).contains(a));
                !implied
            });
        }
        PlanTemplate { inputs: self.inputs.clone(), outputs: self.outputs.clone(), steps }
    }

    fn canonical_rename(&self) -> Result<PlanTemplate, PlanError> {
        let mut names: BTreeMap<StepId, StepId> = BTreeMap::new();
        let mut placed = vec![false; self.steps.len()];
        let mut out_steps = Vec::with_capacity(self.steps.len());

        while out_steps.len() < self.steps.len() {
            let mut best: Option<(String, usize)> = None;
            for (i, s) in self.steps.iter().enumerate() {
                if placed[i] || !s.deps().iter().all(|d| names.contains_key(*d)) {
                    continue;
                }
                let key = structural_key(s, &names)?;
                if best.as_ref().map_or(true, |(k, _)| &key < k) {
                    best = Some((key, i));
                }
            }
            let (_, i) = best.ok_or(PlanError::Cycle)?;
            placed[i] = true;
            let s = &self.steps[i];
            let new_id = StepId(format!("s{}", out_steps.len()));
            names.insert(s.id.clone(), new_id.clone());
            out_steps.push(Step {
                id: new_id,
                call: s.call,
                args: s.args.iter().map(|(k, v)| (k.clone(), rename_source(v, &names))).collect(),
                after: s.after.iter().map(|a| names[a].clone()).collect(),
                resources: s.resources.clone(),
            });
        }
        let outputs = self.outputs.iter().map(|(k, v)| (k.clone(), rename_source(v, &names))).collect();
        Ok(PlanTemplate { inputs: self.inputs.clone(), outputs, steps: out_steps })
    }

    // ---------------- 需要合同的分析 ----------------

    /// 连线检查：每个步骤的参数与其合同输入端口逐一比对（三态，I8）。
    /// 返回所有非 Compatible 的问题；空 = 全部可证明兼容。
    pub fn check_wiring(&self, lookup: &dyn Fn(&Hash) -> Option<Contract>) -> Vec<WiringIssue> {
        let mut issues = Vec::new();
        let contracts: BTreeMap<&StepId, Option<Contract>> =
            self.steps.iter().map(|s| (&s.id, lookup(&s.call))).collect();
        for s in &self.steps {
            let Some(c) = &contracts[&s.id] else {
                issues.push(WiringIssue {
                    step: s.id.clone(),
                    port: None,
                    compat: Compat::Incompatible(format!("合同 {} 不存在", s.call.short())),
                });
                continue;
            };
            for field in &c.interface.inputs {
                if field.required && !s.args.contains_key(&field.name) {
                    issues.push(WiringIssue {
                        step: s.id.clone(),
                        port: Some(field.name.clone()),
                        compat: Compat::Incompatible("缺少必需参数".into()),
                    });
                }
            }
            for (port, src) in &s.args {
                let compat = match c.interface.input(port) {
                    None => Compat::Incompatible(format!("合同没有输入端口 {port}")),
                    Some(field) => self.source_shape(src, &contracts).feeds(&field.shape),
                };
                if !compat.is_compatible() {
                    issues.push(WiringIssue { step: s.id.clone(), port: Some(port.clone()), compat });
                }
            }
        }
        issues
    }

    /// 一个来源的形状。找不到信息时给 Any（未知），由 feeds 转成 Unchecked。
    /// 来源是否持有即可用：计划输入本身是；步骤的端口是；取整个输出对象时，任一端口是就算是。
    /// 合同未知（`None`）时按最坏情况：算是（I15）。
    fn source_bearer(&self, src: &Source, contracts: &BTreeMap<&StepId, Option<Contract>>) -> bool {
        match src {
            Source::Input { name } => self.inputs.iter().any(|f| &f.name == name && f.bearer),
            Source::Const(_) => false,
            Source::Step { step, path } => match contracts.get(step).and_then(|c| c.as_ref()) {
                None => true,
                Some(c) => match path.first() {
                    None => c.interface.outputs.iter().any(|f| f.bearer),
                    Some(port) => c.interface.output(port).map_or(true, |f| f.bearer),
                },
            },
        }
    }

    fn source_shape(&self, src: &Source, contracts: &BTreeMap<&StepId, Option<Contract>>) -> TypeShape {
        match src {
            Source::Input { name } => self
                .inputs
                .iter()
                .find(|f| &f.name == name)
                .map(|f| f.shape.clone())
                .unwrap_or(TypeShape::Any),
            Source::Const(v) => TypeShape::of_const(v),
            Source::Step { step, path } => match contracts.get(step).and_then(|c| c.as_ref()) {
                None => TypeShape::Any,
                Some(c) => match path.split_first() {
                    None => TypeShape::Object(c.interface.outputs.clone()),
                    Some((port, rest)) => match c.interface.output(port) {
                        None => TypeShape::Any,
                        Some(f) => f.shape.at_path(rest),
                    },
                },
            },
        }
    }

    /// 推导计划作为实现时所兑现的合同（架构 §3「计划的合同性质」）。
    ///
    /// - 先规范化：资源槽位按规范步骤名加前缀（`s0.http`），保证同构计划推出同一合同。
    /// - 效果 = 各步骤效果最大值；资源需求 = 并集。
    /// - 幂等性（D23-5 的自我纠错）：幂等对顺序组合**不封闭**（s1「a:=b」s2「b:=5」各自幂等，组合跑两遍状态不同），
    ///   但 Keyed **封闭**——同键重跑由提供方去重，任何写都不会被重新施加。所以：
    ///   无 Mutate 步骤 → Idempotent；Mutate 步骤全部 Keyed → Keyed(ttl 取最小)；否则 NonIdempotent。
    /// - failure_observable：效果 ≤ Observe 时为 true；有 Mutate 步骤时可能"部分已执行"，保守为 false
    ///   （运行时知道更多：失败发生在任何 Mutate 完成之前时，执行器仍会报 Failed）。
    /// - 敏感性按污点传播（架构 §5.4），见 `taint`。
    pub fn derive_contract(
        &self,
        protocol: ProtocolId,
        lookup: &dyn Fn(&Hash) -> Option<Contract>,
    ) -> Result<Contract, PlanError> {
        let plan = self.normalize()?;
        let contracts: BTreeMap<&StepId, Option<Contract>> =
            plan.steps.iter().map(|s| (&s.id, lookup(&s.call))).collect();
        for s in &plan.steps {
            if contracts[&s.id].is_none() {
                return Err(PlanError::MissingContract(s.call));
            }
        }
        // 计划层资源槽位 → (种类, 最大访问级别)。同名 = 同一个资源，所以种类必须一致（D39）。
        let mut plan_slots: BTreeMap<String, (String, crate::contract::Access)> = BTreeMap::new();
        let mut effect = Effect::Pure;
        let mut all_mutate_keyed = true;
        // ttl 的最小值；None 表示"无限"（提供方永久保留键），min(∞, t) = t。
        let mut min_ttl: Option<u64> = None;
        for s in &plan.steps {
            let sc = contracts[&s.id].as_ref().expect("上面已检查存在");
            effect = effect.max(sc.effect());
            for n in &sc.needs {
                let ps = s.resources.get(&n.slot).cloned().unwrap_or_else(|| n.slot.clone());
                match plan_slots.get_mut(&ps) {
                    Some((kind, access)) => {
                        if *kind != n.kind {
                            return Err(PlanError::Invalid(format!(
                                "计划资源槽位 {ps} 被连到了不同种类的资源（{kind} 与 {}）；要用两个资源，请连到两个槽位",
                                n.kind
                            )));
                        }
                        *access = (*access).max(n.access);
                    }
                    None => {
                        plan_slots.insert(ps, (n.kind.clone(), n.access));
                    }
                }
            }
            if sc.effect() == Effect::Mutate {
                match sc.idempotency {
                    Idempotency::Keyed { ttl_secs } => {
                        min_ttl = match (min_ttl, ttl_secs) {
                            (None, t) => t,
                            (Some(a), None) => Some(a),
                            (Some(a), Some(b)) => Some(a.min(b)),
                        };
                    }
                    _ => all_mutate_keyed = false,
                }
            }
        }
        let idempotency = if effect <= Effect::Observe {
            Idempotency::Idempotent
        } else if all_mutate_keyed {
            Idempotency::Keyed { ttl_secs: min_ttl }
        } else {
            Idempotency::NonIdempotent
        };

        let taint = plan.taint(&contracts);
        let inputs = plan
            .inputs
            .iter()
            .map(|f| Field { sensitive: f.sensitive || taint.inputs.contains(f.name.as_str()), ..f.clone() })
            .collect();
        let outputs = plan
            .outputs
            .iter()
            .map(|(name, src)| Field {
                name: name.clone(),
                shape: plan.source_shape(src, &contracts),
                required: true,
                sensitive: taint.source_tainted(src),
                // 计划输出的特征不做推导：特征是作者的规范性声明，不能由程序猜。
                features: Vec::new(),
                // 直接取自持有即可用的端口（或计划输入）：它也是凭据，否则凭据会经由计划的输出漏出去。
                bearer: plan.source_bearer(src, &contracts),
            })
            .collect();

        // 可逆性：组合的撤销是 saga 问题（推迟设计），所以凡含 Mutate 步骤的计划一律不可逆（保守）。
        // 对他人可见：任一步骤可见，则计划可见。
        let visible_to_others = plan
            .steps
            .iter()
            .any(|s| contracts[&s.id].as_ref().map_or(true, |c| c.effect() == Effect::Mutate && c.visible_to_others));
        Ok(Contract {
            protocol,
            interface: Interface { inputs, outputs },
            needs: plan_slots.into_iter().map(|(slot, (kind, access))| ResourceNeed { slot, kind, access }).collect(),
            idempotency,
            failure_observable: effect <= Effect::Observe,
            errors: Vec::new(),
            reversibility: crate::contract::Reversibility::Irreversible,
            visible_to_others,
        })
    }

    /// 污点分析：
    /// - 输入被污染：声明为敏感，或被直接传给某个步骤的敏感输入端口；
    /// - 步骤被污染：任一参数来源被污染（保守：输出全部视为敏感，除非将来引入经信任的"脱敏"声明）；
    /// - 来源被污染：引用被污染的输入/步骤，或引用了合同声明为敏感的输出端口。
    fn taint<'a>(&'a self, contracts: &BTreeMap<&StepId, Option<Contract>>) -> Taint<'a> {
        let mut t = Taint { inputs: BTreeSet::new(), steps: BTreeSet::new(), sensitive_outputs: BTreeMap::new() };
        for f in &self.inputs {
            if f.sensitive {
                t.inputs.insert(f.name.as_str());
            }
        }
        for s in &self.steps {
            if let Some(c) = contracts.get(&s.id).and_then(|c| c.as_ref()) {
                for (port, src) in &s.args {
                    if let (Source::Input { name }, Some(field)) = (src, c.interface.input(port)) {
                        if field.sensitive {
                            t.inputs.insert(name.as_str());
                        }
                    }
                }
                let sens: BTreeSet<String> =
                    c.interface.outputs.iter().filter(|f| f.sensitive).map(|f| f.name.clone()).collect();
                t.sensitive_outputs.insert(&s.id, sens);
            }
        }
        // 按拓扑序传播（计划已规范化，必无环）。
        if let Ok(order) = self.topo_order() {
            for s in order {
                if s.args.values().any(|src| t.source_tainted(src)) {
                    t.steps.insert(&s.id);
                }
            }
        }
        t
    }
}

struct Taint<'a> {
    inputs: BTreeSet<&'a str>,
    steps: BTreeSet<&'a StepId>,
    sensitive_outputs: BTreeMap<&'a StepId, BTreeSet<String>>,
}

impl Taint<'_> {
    fn source_tainted(&self, src: &Source) -> bool {
        match src {
            Source::Input { name } => self.inputs.contains(name.as_str()),
            Source::Const(_) => false,
            Source::Step { step, path } => {
                if self.steps.contains(step) {
                    return true;
                }
                let sens = self.sensitive_outputs.get(step);
                match (sens, path.first()) {
                    (Some(s), Some(port)) => s.contains(port),
                    (Some(s), None) => !s.is_empty(),
                    (None, _) => false,
                }
            }
        }
    }
}

fn rename_source(src: &Source, names: &BTreeMap<StepId, StepId>) -> Source {
    match src {
        Source::Step { step, path } => Source::Step { step: names[step].clone(), path: path.clone() },
        other => other.clone(),
    }
}

fn structural_key(s: &Step, names: &BTreeMap<StepId, StepId>) -> Result<String, PlanError> {
    let args: BTreeMap<&String, Source> = s.args.iter().map(|(k, v)| (k, rename_source(v, names))).collect();
    let mut after: Vec<&str> = s.after.iter().map(|a| names[a].as_str()).collect();
    after.sort();
    canonical_string(&(s.call, args, after, &s.resources)).map_err(|e| PlanError::Invalid(e.to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    BadStepId(String),
    Invalid(String),
    Cycle,
    MissingContract(Hash),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlanError::BadStepId(s) => write!(f, "步骤 id 非法: {s}"),
            PlanError::Invalid(s) => write!(f, "计划非法: {s}"),
            PlanError::Cycle => write!(f, "计划存在环"),
            PlanError::MissingContract(h) => write!(f, "计划引用的合同不存在: {h}"),
        }
    }
}

impl std::error::Error for PlanError {}
