//! 执行器（D45 → D48 v2）：按计划逐步调用合同，日志写进值平面，收集每一步的回执。
//!
//! 一件事 = 获取资源 → 思考 → 处理。执行器负责把计划跑起来，把结果**连同回执**交给"思考"的那一方。
//!
//! ## 同一来源的一致性：防住，而不是检测再重跑（评审 R3）
//!
//! 每次执行有一个**会话范围**（`Scope`）。驱动在范围里为自己的来源开一个会话：
//! SQLite 驱动在第一次被调用时开一个读事务，同一次执行里这个来源的后续各步都在**同一个快照**上读；
//! 执行结束，范围释放，事务随之结束。"先查支付、再查退款，中间写进一笔退款"就不会读到从未同时成立过的状态。
//!
//! 跨来源没有共同的快照。`run_reads` 仍然检查回执：确认变了的重跑；弱版本、不可版本化的
//! **如实标为不确定**交给"思考"的一方，不无限重试（评审 I1）。
//!
//! ## 重跑只对只读安全，这一点由执行器强制（评审 R4）
//!
//! 注册表同时保存合同。`run_reads` 先检查计划里的每一步：合同的效果必须是 Pure 或 Observe，而且幂等；
//! 否则直接拒绝，不跑。
//!
//! ## 这一版没有什么（如实）
//!
//! 闸门（授权检查）、投影成事实、崩溃恢复、Unconfirmed 的出路（I16）、多实现挑选（C6）、map-over 与条件。
//! 日志写失败时，若这一步已经产生效果，按 I4 应当是 Unconfirmed；目前只读链条才会走到这里，所以记为错误返回。

use seed_core::{Check, Contract, Effect, Hash, Idempotency, PlanTemplate, Receipt, Source, StepId, Target};
use seed_store::{Body, ValueError, WriteCap};
use serde_json::{json, Map, Value};
use std::any::Any;
use std::cell::RefCell;
use std::collections::BTreeMap;

/// 一次调用的结果：输出端口 → 值，以及回执。
pub struct Answer {
    pub outputs: Map<String, Value>,
    pub receipt: Receipt,
}

/// 实现失败时的报告：复用三态结果模型里的 `Failure`（I4），不另起一个同名概念。
/// `message` 只进值平面（错误原文常常回显输入数据，D25/F1）。读取资源时的失败记为 `Phase::Acquire`。
pub use seed_core::Failure;

/// 一次执行的会话范围：驱动在这里为自己的来源保存会话（例如一个开着读事务的连接）。
/// 执行结束时整个范围被释放。
#[derive(Default)]
pub struct Scope {
    sessions: RefCell<BTreeMap<String, Box<dyn Any>>>,
}

impl Scope {
    /// 取出（必要时先打开）键为 `key` 的会话，在 `use_it` 里使用它。
    pub fn with<T: 'static, R>(
        &self,
        key: &str,
        open: impl FnOnce() -> Result<T, Failure>,
        use_it: impl FnOnce(&mut T) -> Result<R, Failure>,
    ) -> Result<R, Failure> {
        if !self.sessions.borrow().contains_key(key) {
            let s = open()?;
            self.sessions.borrow_mut().insert(key.to_string(), Box::new(s));
        }
        let mut map = self.sessions.borrow_mut();
        let s = map.get_mut(key).and_then(|b| b.downcast_mut::<T>()).expect("同一个键只存一种会话");
        use_it(s)
    }
}

/// 持有即可用的值的封存处（N11 §3.2）：签名链接、票据。
///
/// - 合同里标了 `bearer` 的输出端口，值进这里，输出与日志里只剩引用 `{"$sealed": n}`；
/// - 后续步骤的输入在执行器内部解封（用链接下载文件），日志里记的仍是引用；
/// - 纵深防御：处理器把明文回显进错误信息或别的端口时，执行器把明文替换成引用。
///   这只能挡住**已知的**明文；标注本身是合同，不可信的实现按最坏情况看待（I15）；
/// - 明文只能凭**人的句柄**取出（人机通道交给人）。没有 `Debug` 明文、没有序列化。
#[derive(Default)]
pub struct Sealed {
    values: Vec<Value>,
}

impl std::fmt::Debug for Sealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Sealed({} values, <redacted>)", self.values.len())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevealError {
    /// 只有人能取出持有即可用的值。
    NotHuman,
    /// 不是一个封存引用，或者引用不存在。
    NotSealed,
}

impl Sealed {
    fn seal(&mut self, v: Value) -> Value {
        // 集合按元素封存：下游按元素连线时，每个元素仍是一个引用。
        match v {
            Value::Array(items) => Value::Array(items.into_iter().map(|x| self.seal(x)).collect()),
            Value::Null => Value::Null,
            other => {
                self.values.push(other);
                json!({ "$sealed": self.values.len() - 1 })
            }
        }
    }

    fn index(v: &Value) -> Option<usize> {
        let o = v.as_object()?;
        if o.len() != 1 {
            return None;
        }
        o.get("$sealed")?.as_u64().map(|n| n as usize)
    }

    /// 把引用换回明文（只在执行器内部、交给处理器之前）。
    fn unseal(&self, v: &Value) -> Value {
        if let Some(i) = Self::index(v) {
            if let Some(x) = self.values.get(i) {
                return x.clone();
            }
        }
        match v {
            Value::Array(a) => Value::Array(a.iter().map(|x| self.unseal(x)).collect()),
            Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), self.unseal(x))).collect()),
            other => other.clone(),
        }
    }

    /// 把回显出来的明文换成引用（纵深防御）。
    fn scrub_str(&self, s: &str) -> String {
        let mut out = s.to_string();
        for (i, v) in self.values.iter().enumerate() {
            let plain = match v {
                Value::String(p) => p.clone(),
                other => other.to_string(),
            };
            if plain.len() >= 4 && out.contains(&plain) {
                out = out.replace(&plain, &format!("<sealed:{i}>"));
            }
        }
        out
    }

    fn scrub(&self, v: Value) -> Value {
        if Self::index(&v).is_some() {
            return v;
        }
        match v {
            Value::String(s) => match self.values.iter().position(|x| x.as_str() == Some(s.as_str())) {
                Some(i) => json!({ "$sealed": i }),
                None => Value::String(self.scrub_str(&s)),
            },
            Value::Array(a) => Value::Array(a.into_iter().map(|x| self.scrub(x)).collect()),
            Value::Object(o) => Value::Object(o.into_iter().map(|(k, x)| (k, self.scrub(x))).collect()),
            other => other,
        }
    }

    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// 凭人的句柄取出明文。`reference` 可以是一个引用，也可以是一组引用。
    pub fn reveal(&self, cap: &WriteCap, reference: &Value) -> Result<Value, RevealError> {
        if cap.agent().agent_kind() != Some(seed_core::AgentKind::Human) {
            return Err(RevealError::NotHuman);
        }
        match reference {
            Value::Array(a) => a.iter().map(|r| self.reveal(cap, r)).collect::<Result<Vec<_>, _>>().map(Value::Array),
            r => Self::index(r).and_then(|i| self.values.get(i).cloned()).ok_or(RevealError::NotSealed),
        }
    }
}

/// 原生实现：驱动就是这些合同的实现。
pub trait Handler: Send + Sync {
    fn call(&self, inputs: &Map<String, Value>, scope: &Scope) -> Result<Answer, Failure>;
}

/// 合同哈希 → （合同，实现）。这一版每个合同只有一个实现。
#[derive(Default)]
pub struct Registry {
    entries: BTreeMap<Hash, (Contract, Box<dyn Handler>)>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn register(&mut self, contract: Contract, handler: impl Handler + 'static) {
        self.entries.insert(seed_core::Content::content_hash(&contract), (contract, Box::new(handler)));
    }
    pub fn contract(&self, h: &Hash) -> Option<&Contract> {
        self.entries.get(h).map(|(c, _)| c)
    }
}

#[derive(Debug)]
pub enum ExecError {
    Plan(String),
    /// 计划调用了一个没有实现的合同。
    NoImplementation(Hash),
    /// 某一步失败了，执行在这里停下。日志里有完整记录。
    StepFailed { step: StepId, failure: Failure },
    /// 连线取不到值：上一步的输出里没有这个端口或字段。
    Wiring { step: StepId, port: String },
    /// `run_reads` 只跑只读、幂等的计划；这一步不是（评审 R4）。
    NotReadOnly(StepId),
    /// 重试了 `attempts` 次，读取仍然确认变了。
    Inconsistent { slot: String, attempts: u32 },
    Value(ValueError),
}

impl From<ValueError> for ExecError {
    fn from(e: ValueError) -> Self {
        ExecError::Value(e)
    }
}

/// 一次执行的结果。
#[derive(Debug)]
pub struct Run {
    pub outputs: Map<String, Value>,
    /// 每一步的回执，按执行顺序。交给"思考"的那一方，也是血缘的原料（N10 §9）。
    pub receipts: Vec<(StepId, Receipt)>,
    /// 无法确认彼此一致的来源（弱版本、不可版本化、最终一致）。如实交给"思考"的那一方。
    pub uncertain: Vec<String>,
    /// 这次执行封存的持有即可用的值。`outputs` 里只有引用；交给模型的是 `outputs`，这个只给人机通道。
    pub sealed: Sealed,
    /// 这次执行在值平面的日志流，同时也是执行的身份。
    pub journal: seed_core::EntityId,
}

/// 同一次执行里，同一个来源的几次读取能否确认一致。
/// 返回（确认变了的来源，无法确认的来源）。比较用 `Observation::check`，与读集校验是同一套规则（D42）。
pub fn consistency(receipts: &[(StepId, Receipt)]) -> (Vec<String>, Vec<String>) {
    let mut first: BTreeMap<&str, &seed_core::Version> = BTreeMap::new();
    let (mut changed, mut uncertain) = (Vec::new(), Vec::new());
    for (_, r) in receipts {
        for o in &r.observed {
            let Target::Predicate { watermark, .. } = &o.target else { continue };
            let push = |v: &mut Vec<String>| {
                if !v.contains(&o.slot) {
                    v.push(o.slot.clone());
                }
            };
            if o.consistency == seed_core::Consistency::Eventual {
                push(&mut uncertain);
            }
            match first.get(o.slot.as_str()) {
                None => {
                    first.insert(o.slot.as_str(), watermark);
                }
                Some(prev) => match prev.check(watermark) {
                    Check::Holds => {}
                    Check::Changed => push(&mut changed),
                    Check::Recheck | Check::Unverifiable => push(&mut uncertain),
                },
            }
        }
    }
    uncertain.retain(|s| !changed.contains(s));
    (changed, uncertain)
}

pub struct Executor<'a, B: Body> {
    pub body: &'a B,
    pub cap: &'a WriteCap,
    pub registry: &'a Registry,
}

impl<'a, B: Body> Executor<'a, B> {
    /// 只读链条的执行：确认变了就整条重跑，最多 `max_attempts` 次。
    /// 先检查计划里每一步的合同：必须是 Pure 或 Observe，并且幂等，否则拒绝（评审 R4）。
    pub fn run_reads(&self, plan: &PlanTemplate, inputs: Map<String, Value>, max_attempts: u32) -> Result<Run, ExecError> {
        for step in &plan.steps {
            let c = self.registry.contract(&step.call).ok_or_else(|| ExecError::NoImplementation(step.call.clone()))?;
            if c.effect() == Effect::Mutate || c.idempotency != Idempotency::Idempotent {
                return Err(ExecError::NotReadOnly(step.id.clone()));
            }
        }
        let mut last = String::new();
        for _ in 0..max_attempts.max(1) {
            let mut run = self.run(plan, inputs.clone())?;
            let (changed, uncertain) = consistency(&run.receipts);
            if changed.is_empty() {
                run.uncertain = uncertain;
                return Ok(run);
            }
            self.log_to(&run.journal, json!({ "Superseded": { "reason": "inconsistent_snapshot", "slots": changed } }))?;
            last = changed[0].clone();
        }
        Err(ExecError::Inconsistent { slot: last, attempts: max_attempts.max(1) })
    }

    fn log_to(&self, stream: &seed_core::EntityId, entry: Value) -> Result<(), ValueError> {
        let next = match self.body.read_values(stream, 0) {
            Ok(seed_store::ValueRead::Present { entries, .. }) => entries.len() as u64,
            // 读不到就不写：宁可少一条附注，也不在错误的序号上追加（评审 M4）。
            _ => return Ok(()),
        };
        self.body.append_value(self.cap, stream, next, entry).map(|_| ())
    }

    pub fn run(&self, plan: &PlanTemplate, inputs: Map<String, Value>) -> Result<Run, ExecError> {
        // 执行用规范形式的顺序：同一个哈希永远对应同一个执行顺序（D39）。
        let plan = plan.normalize().map_err(|e| ExecError::Plan(format!("{e:?}")))?;
        let journal = self.body.open_stream(self.cap)?;
        let mut log = Log { body: self.body, cap: self.cap, stream: &journal, next: 0 };
        // 计划输入里标了持有即可用的，一进来就封存：日志里只有引用。
        let mut sealed = Sealed::default();
        let inputs: Map<String, Value> = inputs
            .into_iter()
            .map(|(k, v)| {
                let bearer = plan.inputs.iter().any(|f| f.name == k && f.bearer);
                let v = if bearer { sealed.seal(v) } else { v };
                (k, v)
            })
            .collect();
        log.write(json!({ "ExecStarted": { "plan": seed_core::Content::content_hash(&plan).to_string(), "inputs": inputs } }))?;

        let scope = Scope::default();
        // 各步的输出：持有即可用的端口里只有引用。
        let mut outputs: BTreeMap<StepId, Map<String, Value>> = BTreeMap::new();
        let mut receipts = Vec::new();
        for step in plan.topo_order().map_err(|e| ExecError::Plan(format!("{e:?}")))? {
            let (contract, handler) = self.registry.entries.get(&step.call).ok_or_else(|| ExecError::NoImplementation(step.call.clone()))?;
            let mut args = Map::new();
            for (port, src) in &step.args {
                let v = resolve(src, &inputs, &outputs).ok_or_else(|| ExecError::Wiring { step: step.id.clone(), port: port.clone() })?;
                args.insert(port.clone(), v);
            }
            // 日志记引用；处理器拿到明文（例如用链接下载文件）。
            log.write(json!({ "StepStarted": { "step": step.id.as_str(), "args": args } }))?;
            let real_args: Map<String, Value> = args.iter().map(|(k, v)| (k.clone(), sealed.unseal(v))).collect();
            match handler.call(&real_args, &scope) {
                Ok(answer) => {
                    let mut out = Map::new();
                    for (port, v) in answer.outputs {
                        let bearer = contract.interface.output(&port).is_some_and(|f| f.bearer);
                        // 标了的端口封存；没标的端口若回显了已知明文，也换成引用（纵深防御）。
                        let v = if bearer { sealed.seal(v) } else { sealed.scrub(v) };
                        out.insert(port, v);
                    }
                    log.write(json!({ "StepSucceeded": { "step": step.id.as_str(), "outputs": out } }))?;
                    outputs.insert(step.id.clone(), out);
                    receipts.push((step.id.clone(), answer.receipt));
                }
                Err(mut failure) => {
                    // 错误原文常常回显输入（"下载 https://…?signature=… 失败"）：明文换成引用。
                    failure.message = sealed.scrub_str(&failure.message);
                    log.write(json!({ "StepFailed": { "step": step.id.as_str(), "phase": failure.phase, "code": failure.code, "message": failure.message } }))?;
                    return Err(ExecError::StepFailed { step: step.id.clone(), failure });
                }
            }
        }
        drop(scope);

        let mut result = Map::new();
        for (port, src) in &plan.outputs {
            let v = resolve(src, &inputs, &outputs).ok_or_else(|| ExecError::Wiring { step: StepId::new("output").unwrap(), port: port.clone() })?;
            result.insert(port.clone(), v);
        }
        log.write(json!({ "ExecFinished": { "outputs": result } }))?;
        Ok(Run { outputs: result, receipts, uncertain: vec![], journal, sealed })
    }
}

/// 按端口连线取值。`path[0]` 是上一步的输出端口名，其后逐级进入对象字段（plan.rs 的 path 语义）。
fn resolve(src: &Source, inputs: &Map<String, Value>, outputs: &BTreeMap<StepId, Map<String, Value>>) -> Option<Value> {
    match src {
        Source::Input { name } => inputs.get(name).cloned(),
        Source::Const(v) => Some(v.clone()),
        Source::Step { step, path } => {
            let out = outputs.get(step)?;
            let (first, rest) = path.split_first()?;
            let mut v = out.get(first)?;
            for key in rest {
                v = v.get(key)?;
            }
            Some(v.clone())
        }
    }
}

struct Log<'b, B: Body> {
    body: &'b B,
    cap: &'b WriteCap,
    stream: &'b seed_core::EntityId,
    next: u64,
}

impl<B: Body> Log<'_, B> {
    fn write(&mut self, entry: Value) -> Result<(), ValueError> {
        self.body.append_value(self.cap, self.stream, self.next, entry)?;
        self.next += 1;
        Ok(())
    }
}
