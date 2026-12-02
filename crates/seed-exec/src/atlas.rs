//! 地图的结构层：访问模式、可连接关系与取数链条的推导（N10 §6；D45 → D48 v2 → N11）。
//!
//! ## 取数往往是一串，而不是一次
//!
//! "妈妈发给我的、和海边有关的照片"：先查通讯录拿到妈妈的 id，再用 id 去图里找她发来的照片，
//! 最后用"海边"在向量库里排序。每一步都要上一步的某个值。
//!
//! ## 三样东西
//!
//! - **方面**（`FacetRef`）**保留角色**：`(orders, created_by)` 与 `(orders, approved_by)` 是两个方面，
//!   哪怕它们都指向用户表（D48，评审 R1）。
//! - **访问模式**：调用一个合同，给它这些方面，它还你那些方面。**效果只信合同**（评审 R4）：
//!   地图只会把 Pure 与 Observe 的合同自动串进链条，"看看订单状态"绝不会因为推导而触发一次退款。
//! - **可连接**（`join`）：两个方面的**值是同一个值域**，一方的值可以直接拿去当另一方用。
//!   外键（`orders.created_by` ~ `users.id`）是它，人的标注（`products.image_path` ~ `file.path`）也是它。
//!   外键只能证明"值能对上"，不能证明"角色相同"（评审的设计 1）。
//!   值域不只是类型：嵌入空间、货币、ID 命名空间（开发桶与生产桶）不同，就不能连接（N11 §3.1）。
//!
//! ## 推导：确定，但不替人选语义
//!
//! - 代价 = 步骤数（按树计，是上界；同一个方面只求一次，实际步骤可能更少）。用不动点迭代求，
//!   多项式时间（评审 I2：旧的递归在缺环时是指数时间）。
//! - 同一个方面有几个来源一样便宜：那是**实现之间的选择**（合同是生态位，实现是物种），按声明顺序取，日后由证据挑（C6）。
//! - **经由不同角色**才连得上、而且一样便宜（"用户的名字"可以经由创建人，也可以经由审批人）：那是**语义的选择**，
//!   报 `Ambiguous`，交给人或由描述里的角色指定（`prefer`），**不按名字顺序裁决**（评审 R1）。
//!
//! ## 权威与副本（N11 G1）
//!
//! 向量库的载荷里常常存着别处字段的**副本**（`revision_id`、存储键）。副本可能过期，也不受原处闸门的约束
//! （用户项目的注释："Qdrant 永远不是授权库"）。只按代价推导，副本就是一条更便宜的捷径，会绕开权威来源。
//! 所以可以声明"这个方面是那个方面的副本"（`copy_of`）：**默认不经由副本推导**；调用方显式允许时才用，
//! 并给出 `FromCopy` 警告。只有副本能给出答案时，报 `OnlyFromCopies`，不把原因藏进 `Missing`。
//! 权威不是方面的属性，而是来源与方面的关系：同一个 `revision_id`，在 SQLite 里是权威，在载荷里是副本。
//!
//! ## 对应关系（如实）
//!
//! 端口按集合进出。一步"往回找"会给出多行（一个订单的多条支付记录）；这些行再喂给下一步时，
//! 行与行之间的对应关系就丢了（评审的设计 2）。推导出的链条里出现这种情况时，返回 `CorrespondenceLost` 警告。
//! 真正的解法是让同一来源的多步合并成一次连接查询（下推），跨来源的需要关系型的执行器，都在推迟项里。

use seed_core::{Contract, Effect, Field, Hash, PlanTemplate, Source, Step, StepId, TypeShape};
use std::collections::{BTreeMap, BTreeSet};

/// 一个方面：东西的类型 + 方面名（保留角色）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FacetRef {
    pub thing: String,
    pub facet: String,
}

impl FacetRef {
    pub fn new(thing: &str, facet: &str) -> Self {
        FacetRef { thing: thing.into(), facet: facet.into() }
    }
}

/// 访问模式：调用 `contract`，在这些输入端口给它这些方面，它在那些输出端口还你那些方面。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessPattern {
    pub contract: Hash,
    pub needs: BTreeMap<String, FacetRef>,
    pub gives: BTreeMap<String, FacetRef>,
    /// 一次输入是否可能给出多行（"往回找"）。
    pub many: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteError {
    /// 地图里没有任何来源能给出这个方面：冷路径要补的正是这一环。
    Missing(FacetRef),
    /// 有几条一样便宜、但经由不同角色的路：要人（或描述里的角色）来定。
    Ambiguous { need: FacetRef, via: Vec<FacetRef> },
    /// 只有副本能给出这个方面，权威来源连不上。要么补上权威的一环，要么显式允许副本（`RouteOptions::allow_copies`）。
    OnlyFromCopies(FacetRef),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// 多行的结果被喂给了下一步，行与行的对应关系丢失。
    CorrespondenceLost(FacetRef),
    /// 用到了副本（只在显式允许时发生）：值可能过期，也没有经过权威来源的闸门。
    FromCopy(FacetRef),
}

/// 推导的选项。
#[derive(Debug, Clone, Default)]
pub struct RouteOptions {
    /// 描述里点明的角色（"创建人" → `(orders, created_by)`），用来消解语义上的歧义。
    pub prefer: Vec<FacetRef>,
    /// 是否允许经由副本推导。缺省不允许。
    pub allow_copies: bool,
}

/// 推导结果。
#[derive(Debug, Clone)]
pub struct Routed {
    pub plan: PlanTemplate,
    pub warnings: Vec<Warning>,
}

struct Entry {
    pattern: AccessPattern,
    effect: Effect,
}

/// 地图的结构层（参照实现：内存中；持久化为身体里的断言，见推迟项）。
#[derive(Default)]
pub struct Atlas {
    entries: Vec<Entry>,
    /// 可连接关系的并查集父指针。
    parent: BTreeMap<FacetRef, FacetRef>,
    /// 副本 → 它所复制的权威方面。
    copies: BTreeMap<FacetRef, FacetRef>,
}

/// 求得一个方面的做法。
#[derive(Clone, Debug)]
enum Way {
    Given(String),
    Call { entry: usize, port: String },
}

impl Atlas {
    pub fn new() -> Self {
        Self::default()
    }

    /// 声明一个访问模式。效果取自合同本身，访问模式自己不说（评审 R4）。
    /// 调用方负责：不可信的合同先换成 `Contract::worst_case()` 的视图再交进来（I15）。
    pub fn declare(&mut self, contract: &Contract, pattern: AccessPattern) {
        assert_eq!(pattern.contract, seed_core::Content::content_hash(contract), "访问模式与合同不符");
        self.entries.push(Entry { effect: contract.effect(), pattern });
    }

    /// 声明两个方面的值是同一个值域（外键、人的标注）。
    pub fn join(&mut self, a: FacetRef, b: FacetRef) {
        let (ra, rb) = (self.root(&a), self.root(&b));
        // 较大的根挂到较小的根下面：结果与声明顺序无关，确定。
        match ra.cmp(&rb) {
            std::cmp::Ordering::Greater => {
                self.parent.insert(ra, rb);
            }
            std::cmp::Ordering::Less => {
                self.parent.insert(rb, ra);
            }
            std::cmp::Ordering::Equal => {}
        }
        // 两个方面都要进入宇宙，哪怕它们自己就是根。
        self.parent.entry(a.clone()).or_insert(a);
        self.parent.entry(b.clone()).or_insert(b);
    }

    /// 声明 `copy` 是 `truth` 的副本：值域相同（可连接），但不是权威，可能过期。
    pub fn copy_of(&mut self, copy: FacetRef, truth: FacetRef) {
        self.copies.insert(copy.clone(), truth.clone());
        self.join(copy, truth);
    }

    fn root(&self, f: &FacetRef) -> FacetRef {
        let mut x = f.clone();
        while let Some(p) = self.parent.get(&x) {
            if *p == x {
                break;
            }
            x = p.clone();
        }
        x
    }

    /// 与 `f` 可连接的全部方面（含自己），按顺序。
    fn class(&self, f: &FacetRef, universe: &BTreeSet<FacetRef>) -> Vec<FacetRef> {
        let r = self.root(f);
        universe.iter().filter(|g| self.root(g) == r).cloned().collect()
    }

    pub fn route(&self, want: &FacetRef, have: &BTreeMap<String, FacetRef>) -> Result<Routed, RouteError> {
        self.route_with(want, have, &RouteOptions::default())
    }

    /// `prefer`：描述里点明的角色（"创建人" → `(orders, created_by)`），用来消解语义上的歧义。
    pub fn route_preferring(&self, want: &FacetRef, have: &BTreeMap<String, FacetRef>, prefer: &[FacetRef]) -> Result<Routed, RouteError> {
        self.route_with(want, have, &RouteOptions { prefer: prefer.to_vec(), allow_copies: false })
    }

    pub fn route_with(&self, want: &FacetRef, have: &BTreeMap<String, FacetRef>, opts: &RouteOptions) -> Result<Routed, RouteError> {
        match self.route_once(want, have, opts) {
            // 只有副本才走得通：如实说出来，不藏进 Missing。
            Err(RouteError::Missing(_)) if !opts.allow_copies && self.route_once(want, have, &RouteOptions { allow_copies: true, ..opts.clone() }).is_ok() => {
                Err(RouteError::OnlyFromCopies(want.clone()))
            }
            other => other,
        }
    }

    fn route_once(&self, want: &FacetRef, have: &BTreeMap<String, FacetRef>, opts: &RouteOptions) -> Result<Routed, RouteError> {
        // 不允许副本时，副本方面不能由任何访问模式"给出"——除非要的就是这个副本本身。
        let barred = |g: &FacetRef| !opts.allow_copies && g != want && self.copies.contains_key(g);

        // 宇宙：所有出现过的方面。
        let mut universe: BTreeSet<FacetRef> = have.values().cloned().collect();
        universe.insert(want.clone());
        for e in &self.entries {
            universe.extend(e.pattern.needs.values().cloned());
            universe.extend(e.pattern.gives.values().cloned());
        }
        universe.extend(self.parent.keys().cloned());

        // 不动点迭代：直接求得的代价（不经连接）。
        let mut cost: BTreeMap<FacetRef, (usize, Way)> = BTreeMap::new();
        for (name, f) in have {
            cost.entry(f.clone()).or_insert((0, Way::Given(name.clone())));
        }
        let usable: Vec<usize> = (0..self.entries.len()).filter(|i| self.entries[*i].effect != Effect::Mutate).collect();
        loop {
            let mut changed = false;
            for &i in &usable {
                let p = &self.entries[i].pattern;
                let mut c = 1usize;
                let mut ok = true;
                for need in p.needs.values() {
                    match self.best_in_class(need, &cost, &universe) {
                        Some((nc, _)) => c += nc,
                        None => {
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok {
                    continue;
                }
                for (port, g) in &p.gives {
                    if barred(g) {
                        continue;
                    }
                    let better = cost.get(g).map_or(true, |(old, _)| c < *old);
                    if better {
                        cost.insert(g.clone(), (c, Way::Call { entry: i, port: port.clone() }));
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }

        // 生成步骤，沿途检查语义歧义。
        let mut b = Builder { atlas: self, cost: &cost, universe: &universe, prefer: &opts.prefer, steps: Vec::new(), step_of: BTreeMap::new(), warnings: Vec::new() };
        let result = b.source_for(want, false)?;
        let inputs = have.keys().map(|n| Field::required(n, TypeShape::Any)).collect();
        let plan = PlanTemplate { inputs, outputs: [("result".to_string(), result)].into_iter().collect(), steps: b.steps };
        Ok(Routed { plan, warnings: b.warnings })
    }

    /// 一个方面经由可连接关系能拿到的最便宜做法：（代价，用的是哪个方面）。
    fn best_in_class(&self, f: &FacetRef, cost: &BTreeMap<FacetRef, (usize, Way)>, universe: &BTreeSet<FacetRef>) -> Option<(usize, FacetRef)> {
        self.class(f, universe).into_iter().filter_map(|g| cost.get(&g).map(|(c, _)| (*c, g))).min()
    }
}

struct Builder<'a> {
    atlas: &'a Atlas,
    cost: &'a BTreeMap<FacetRef, (usize, Way)>,
    universe: &'a BTreeSet<FacetRef>,
    prefer: &'a [FacetRef],
    steps: Vec<Step>,
    step_of: BTreeMap<usize, StepId>,
    warnings: Vec<Warning>,
}

impl Builder<'_> {
    /// `f` 的来源。`f` 可以经由可连接关系，用同一值域的另一个方面顶上。
    fn source_for(&mut self, f: &FacetRef, consumed: bool) -> Result<Source, RouteError> {
        let class = self.atlas.class(f, self.universe);
        let reachable: Vec<(usize, FacetRef)> = class.iter().filter_map(|g| self.cost.get(g).map(|(c, _)| (*c, g.clone()))).collect();
        let Some(min) = reachable.iter().map(|(c, _)| *c).min() else {
            return Err(self.first_gap(f));
        };
        let mut best: Vec<FacetRef> = reachable.into_iter().filter(|(c, _)| *c == min).map(|(_, g)| g).collect();
        // 自己就在最便宜的那一组里：不需要经由别的角色。
        if best.contains(f) {
            best = vec![f.clone()];
        }
        if best.len() > 1 {
            let preferred: Vec<FacetRef> = best.iter().filter(|g| self.prefer.contains(g)).cloned().collect();
            if preferred.len() == 1 {
                best = preferred;
            } else {
                return Err(RouteError::Ambiguous { need: f.clone(), via: best });
            }
        }
        let g = best.remove(0);
        match &self.cost[&g].1 {
            Way::Given(name) => Ok(Source::Input { name: name.clone() }),
            Way::Call { entry, port } => {
                let (entry, port) = (*entry, port.clone());
                let id = match self.step_of.get(&entry) {
                    Some(id) => id.clone(),
                    None => {
                        let p = &self.atlas.entries[entry].pattern;
                        let mut args = BTreeMap::new();
                        for (port_in, need) in p.needs.clone() {
                            args.insert(port_in, self.source_for(&need, true)?);
                        }
                        let id = StepId::new(format!("s{}", self.steps.len())).expect("合法的步骤 id");
                        self.steps.push(Step { id: id.clone(), call: p.contract.clone(), args, after: Default::default(), resources: Default::default() });
                        self.step_of.insert(entry, id.clone());
                        id
                    }
                };
                if self.atlas.copies.contains_key(&g) {
                    self.warnings.push(Warning::FromCopy(g.clone()));
                }
                if consumed && self.atlas.entries[entry].pattern.many {
                    self.warnings.push(Warning::CorrespondenceLost(g.clone()));
                }
                Ok(Source::Step { step: id, path: vec![port] })
            }
        }
    }

    /// 找出最靠前的缺口：一个没有任何来源能给、使用者也没给的方面（含可连接的方面）。
    fn first_gap(&self, want: &FacetRef) -> RouteError {
        let mut seen = BTreeSet::new();
        let mut stack = vec![want.clone()];
        while let Some(f) = stack.pop() {
            if !seen.insert(f.clone()) {
                continue;
            }
            let class = self.atlas.class(&f, self.universe);
            if class.iter().any(|g| self.cost.contains_key(g)) {
                continue;
            }
            let givers: Vec<&AccessPattern> = self
                .atlas
                .entries
                .iter()
                .filter(|e| e.effect != Effect::Mutate && e.pattern.gives.values().any(|g| class.contains(g)))
                .map(|e| &e.pattern)
                .collect();
            if givers.is_empty() {
                return RouteError::Missing(f);
            }
            for p in givers {
                stack.extend(p.needs.values().cloned());
            }
        }
        RouteError::Missing(want.clone())
    }
}
