//! 内存参照实现。
//!
//! **参照实现追求一眼可见的正确，不追求快**：每次读取都从头重放事务到 `basis`。
//! 它的用途是给 SQLite 实现当差分对照的"神谕"（N9 [S9]），神谕里的优化就是神谕里的 bug。
//! 代价是追加日志是 O(n²)（评审 C7）：对参照实现可以接受，SQLite 实现要用索引。

use crate::*;
use seed_core::canonical::canonical_bytes;
use seed_core::{content_hash, AgentKind, Bundle, Claim, Evidence, Instant, Minted, NodeId, Op};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static NEXT_BODY: AtomicU64 = AtomicU64::new(1);

type Clock = Box<dyn Fn() -> Instant + Send + Sync>;

pub struct MemBody {
    id: u64,
    node: NodeId,
    clock: Clock,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    content: BTreeMap<Hash, Stored>,
    /// 规范哈希 → （作者形式字节的哈希 → 作者形式字节）。
    authors: BTreeMap<Hash, BTreeMap<Hash, Vec<u8>>>,
    txs: Vec<Tx>,
    /// 与 `txs` 一一对应的链式前缀摘要。
    chain: Vec<Hash>,
    /// 值平面，按铸造顺序。物理上与事实分开（I7）；SQLite 实现里它是另一个文件。
    streams: Vec<Stream>,
}

struct Stored {
    kind: String,
    schema: u32,
    body: Vec<u8>,
}

struct Stream {
    id: EntityId,
    owner: EntityId,
    /// `None` = 字节已删除。
    entries: Option<Vec<serde_json::Value>>,
}

/// 谁在写：外部句柄，或者身体自己的内部路径。
struct Actor {
    agent: EntityId,
    governs: bool,
    internal: bool,
}

#[derive(Clone, Copy)]
struct Span {
    since: TxId,
    last: TxId,
}

/// 重放得到的状态。
#[derive(Clone, Default)]
struct State {
    per_agent: BTreeMap<(EntityId, AttrId), BTreeMap<EntityId, BTreeMap<Value, Span>>>,
    exclusive: BTreeMap<(EntityId, AttrId), Asserted>,
    defs: BTreeMap<AttrId, AttrDef>,
    /// 流 → 第一次请求擦除的事务。
    erase_requested: BTreeMap<EntityId, TxId>,
    erased: BTreeSet<EntityId>,
}

impl State {
    fn def(&self, a: &AttrId) -> Option<AttrDef> {
        builtin(a).or_else(|| self.defs.get(a).cloned())
    }

    fn excl(&self, e: &EntityId, a: &AttrId) -> Option<&Value> {
        self.exclusive.get(&(e.clone(), a.clone())).map(|x| &x.value)
    }

    fn holds(&self, agent: &EntityId, c: &Claim) -> bool {
        self.per_agent
            .get(&(c.e.clone(), c.a.clone()))
            .and_then(|m| m.get(agent))
            .map_or(false, |vs| vs.contains_key(&c.v))
    }

    fn apply(&mut self, agent: &EntityId, c: &Claim, card: Cardinality, tx: TxId) {
        let key = (c.e.clone(), c.a.clone());
        match (card, c.op) {
            (Cardinality::Exclusive, Op::Assert) => {
                self.exclusive.insert(key, Asserted { agent: agent.clone(), value: c.v.clone(), since: tx, last: tx });
            }
            (Cardinality::Exclusive, Op::Retract) => {
                self.exclusive.remove(&key);
            }
            (Cardinality::One, Op::Assert) => {
                let vs = self.per_agent.entry(key).or_default().entry(agent.clone()).or_default();
                let since = vs.get(&c.v).map_or(tx, |s| s.since);
                vs.clear();
                vs.insert(c.v.clone(), Span { since, last: tx });
            }
            (Cardinality::Many, Op::Assert) => {
                let vs = self.per_agent.entry(key).or_default().entry(agent.clone()).or_default();
                let since = vs.get(&c.v).map_or(tx, |s| s.since);
                vs.insert(c.v.clone(), Span { since, last: tx });
            }
            (_, Op::Retract) => {
                if let Some(vs) = self.per_agent.get_mut(&key).and_then(|m| m.get_mut(agent)) {
                    vs.remove(&c.v);
                }
            }
        }
        if c.op == Op::Assert {
            match c.a.as_str() {
                attrs::ERASE_REQUESTED => {
                    self.erase_requested.entry(c.e.clone()).or_insert(tx);
                }
                attrs::ERASED => {
                    self.erased.insert(c.e.clone());
                }
                _ => {}
            }
        }
    }
}

impl MemBody {
    /// 创建身体，同时给出唯一的铸造权。`node` 用来铸造流 id。
    pub fn new(node: NodeId, clock: impl Fn() -> Instant + Send + Sync + 'static) -> (Self, Minter) {
        let id = NEXT_BODY.fetch_add(1, Ordering::Relaxed);
        (MemBody { id, node, clock: Box::new(clock), inner: Mutex::new(Inner::default()) }, Minter { body: id })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // 参照实现的写入要么在校验阶段返回错误、要么一次性提交，所以即使锁中毒，内部状态仍然一致。
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn head_id(inner: &Inner) -> TxId {
        TxId(inner.txs.len() as u64)
    }

    fn check_basis(inner: &Inner, basis: TxId) -> Result<(), ReadError> {
        let head = Self::head_id(inner);
        if basis > head {
            return Err(ReadError::BasisInFuture { basis, head });
        }
        Ok(())
    }

    fn state_at(inner: &Inner, basis: TxId) -> State {
        let mut s = State::default();
        for tx in inner.txs.iter().take_while(|t| t.id <= basis) {
            for c in tx.bundles.iter().flat_map(|b| &b.claims) {
                // 提交时已经校验过属性存在；参照实现的内容库不可删除，所以这里不会失败。
                // SQLite 实现在存储损坏时必须返回 ReadError::Storage，而不是 panic（评审 C6）。
                let card = s.def(&c.a).expect("已提交的断言，其属性在提交时已定义").cardinality;
                s.apply(&tx.agent, c, card, tx.id);
                if c.a.as_str() == attrs::DEF && c.op == Op::Assert {
                    if let Value::Hash(h) = &c.v {
                        if let Ok(Some(def)) = Self::get_locked::<AttrDef>(inner, h) {
                            s.defs.insert(def.ident.clone(), def);
                        }
                    }
                }
            }
        }
        s
    }

    fn get_locked<T: Content>(inner: &Inner, h: &Hash) -> Result<Option<T>, ContentError> {
        let Some(s) = inner.content.get(h) else { return Ok(None) };
        if s.kind != T::KIND || s.schema != T::SCHEMA {
            return Err(ContentError::KindMismatch { kind: s.kind.clone(), schema: s.schema });
        }
        verify_stored(h, s)?;
        serde_json::from_slice(&s.body).map(Some).map_err(|e| ContentError::Decode(e.to_string()))
    }

    fn stream<'a>(inner: &'a Inner, id: &EntityId) -> Option<&'a Stream> {
        inner.streams.iter().find(|s| &s.id == id)
    }

    /// 观测证据必须指向这个担责者自己的执行（流本身，或者由它派生的子执行）。
    fn owns_execution(inner: &Inner, agent: &EntityId, execution: &EntityId) -> bool {
        let root = match execution {
            EntityId::Minted(m) => EntityId::Minted(Minted::root(m.node().clone(), m.seq())),
            _ => return false,
        };
        Self::stream(inner, &root).map_or(false, |s| &s.owner == agent)
    }

    /// 校验一份属性定义断言。`state` 是事务开始前的状态：同一个事务里新定义的属性不能马上使用。
    fn check_def(inner: &Inner, state: &State, actor: &Actor, c: &Claim) -> Result<(), TransactError> {
        if c.op == Op::Retract {
            return Err(TransactError::BadAttrDef("属性定义不能撤回：用过它的断言会失去解释".into()));
        }
        let Value::Hash(h) = &c.v else { return Err(TransactError::WrongType { attr: c.a.clone() }) };
        let def = match Self::get_locked::<AttrDef>(inner, h) {
            Ok(Some(d)) => d,
            Ok(None) => return Err(TransactError::ContentMissing(h.clone())),
            Err(e) => return Err(TransactError::BadAttrDef(format!("{e:?}"))),
        };
        if def.ident.entity() != c.e {
            return Err(TransactError::BadAttrDef("定义里的属性标识与断言的实体不符".into()));
        }
        if builtin(&def.ident).is_some() || RESERVED_NAMESPACES.contains(&def.ident.namespace()) {
            return Err(TransactError::BadAttrDef(format!("命名空间 {} 保留给身体", def.ident.namespace())));
        }
        if def.transitions.is_some() && def.cardinality != Cardinality::Exclusive {
            return Err(TransactError::BadAttrDef("迁移规则只对决定（Exclusive）有意义".into()));
        }
        let human = actor.agent.agent_kind() == Some(AgentKind::Human);
        match state.defs.get(&def.ident) {
            // 首次定义是闸门最大的时刻：谁定义，谁就决定了以后谁能写（评审 A4）。
            None if !actor.governs => Err(TransactError::NeedsGovernance(def.ident)),
            None => Ok(()),
            Some(old) if old.value_type != def.value_type || old.cardinality != def.cardinality => {
                Err(TransactError::AttrDefImmutable(def.ident))
            }
            Some(old) => {
                let only_tightened = AttrDef { writable_by: old.writable_by.clone(), ..def.clone() } == *old
                    && def.writable_by.within(&old.writable_by);
                if only_tightened && actor.governs || human {
                    Ok(())
                } else if only_tightened {
                    Err(TransactError::NeedsGovernance(def.ident))
                } else {
                    Err(TransactError::NeedsHuman(def.ident))
                }
            }
        }
    }

    fn transact_locked(&self, inner: &mut Inner, actor: &Actor, draft: TxDraft) -> Result<Tx, TransactError> {
        if draft.bundles.is_empty() {
            return Err(TransactError::Empty);
        }
        if draft.bundles.iter().any(|b| b.claims.is_empty()) {
            return Err(TransactError::EmptyBundle);
        }
        let head = Self::head_id(inner);
        if let Some(b) = draft.basis {
            if b > head {
                return Err(TransactError::BasisInFuture { basis: b, head });
            }
        }
        if let Some(act) = &draft.activity {
            if let Some(existing) = inner.txs.iter().find(|t| t.activity.as_ref() == Some(act) && t.agent == actor.agent) {
                return Err(TransactError::DuplicateActivity { existing: existing.id });
            }
        }
        let state = Self::state_at(inner, head);

        // 前提：对照事务开始前的状态检查。
        let mut covered = BTreeSet::new();
        for x in &draft.expect {
            let def = state.def(&x.a).ok_or_else(|| TransactError::UnknownAttr(x.a.clone()))?;
            if def.cardinality != Cardinality::Exclusive {
                return Err(TransactError::ExpectOnNonExclusive(x.a.clone()));
            }
            if let Some(v) = &x.value {
                if !def.accepts(v) {
                    return Err(TransactError::WrongType { attr: x.a.clone() });
                }
                if !canonical_value(v) {
                    return Err(TransactError::NotCanonical { attr: x.a.clone() });
                }
            }
            if !covered.insert((x.e.clone(), x.a.clone())) {
                return Err(TransactError::DuplicateExpect { e: x.e.clone(), a: x.a.clone() });
            }
            let current = state.excl(&x.e, &x.a).cloned();
            if current != x.value {
                return Err(TransactError::ExpectationFailed { e: x.e.clone(), a: x.a.clone(), current });
            }
        }

        // 断言：按顺序在工作副本上应用，于是"撤回旧值 + 断言新值"可以写在同一个事务里。
        let id = TxId(head.0 + 1);
        let mut work = state.clone();
        let mut decided = BTreeSet::new();
        for bundle in &draft.bundles {
            if let Evidence::Observed { execution } = &bundle.evidence {
                if !Self::owns_execution(inner, &actor.agent, execution) {
                    return Err(TransactError::EvidenceNotOwned(execution.clone()));
                }
            }
            for c in &bundle.claims {
                let def = state.def(&c.a).ok_or_else(|| TransactError::UnknownAttr(c.a.clone()))?;
                if !actor.internal && c.a.namespace() == "value" {
                    return Err(TransactError::Reserved(c.a.clone()));
                }
                if !def.accepts(&c.v) {
                    return Err(TransactError::WrongType { attr: c.a.clone() });
                }
                if !canonical_value(&c.v) {
                    return Err(TransactError::NotCanonical { attr: c.a.clone() });
                }
                if !actor.internal && !def.permits(&actor.agent) {
                    return Err(TransactError::NotPermitted { attr: c.a.clone(), agent: actor.agent.clone() });
                }
                if def.cardinality == Cardinality::Exclusive {
                    let key = (c.e.clone(), c.a.clone());
                    if !covered.contains(&key) {
                        return Err(TransactError::ExclusiveWithoutExpect { e: c.e.clone(), a: c.a.clone() });
                    }
                    if !decided.insert(key) {
                        return Err(TransactError::MultipleDecisions { e: c.e.clone(), a: c.a.clone() });
                    }
                    let from = work.excl(&c.e, &c.a).cloned();
                    let to = match c.op {
                        Op::Assert if from.as_ref() == Some(&c.v) => {
                            return Err(TransactError::NoChange { e: c.e.clone(), a: c.a.clone() })
                        }
                        Op::Assert => Some(c.v.clone()),
                        Op::Retract if from.as_ref() != Some(&c.v) => {
                            return Err(TransactError::RetractNotHeld { e: c.e.clone(), a: c.a.clone() })
                        }
                        Op::Retract => None,
                    };
                    if !def.allows_transition(from.as_ref(), to.as_ref(), &actor.agent) {
                        return Err(TransactError::TransitionDenied { e: c.e.clone(), a: c.a.clone() });
                    }
                } else if c.op == Op::Retract && !work.holds(&actor.agent, c) {
                    return Err(TransactError::RetractNotHeld { e: c.e.clone(), a: c.a.clone() });
                }
                if c.a.as_str() == attrs::DEF {
                    Self::check_def(inner, &state, actor, c)?;
                }
                work.apply(&actor.agent, c, def.cardinality, id);
            }
        }

        // 时钟只在全部校验通过之后读一次，并且不倒退（评审 B4）：被拒绝的写入不影响链头。
        let prev = inner.txs.last().map_or(Instant(0), |t| t.at);
        let at = (self.clock)().max(prev);
        if !canonical_value(&Value::Instant(at)) {
            return Err(TransactError::ClockOutOfRange(at));
        }
        let tx = Tx {
            id,
            at,
            agent: actor.agent.clone(),
            activity: draft.activity,
            basis: draft.basis,
            expect: draft.expect,
            bundles: draft.bundles,
        };
        let link = chain_next(inner.chain.last(), &tx);
        inner.txs.push(tx.clone());
        inner.chain.push(link);
        Ok(tx)
    }

    fn finish_locked(&self, inner: &mut Inner, stream: &EntityId) -> Result<bool, ValueError> {
        let Some(i) = inner.streams.iter().position(|s| &s.id == stream) else {
            return Err(ValueError::UnknownStream(stream.clone()));
        };
        let state = Self::state_at(inner, Self::head_id(inner));
        if !state.erase_requested.contains_key(stream) {
            return Err(ValueError::NotRequested);
        }
        // 无论确认是否已经存在，都先删字节：删除本身幂等，不需要短路（评审 A1）。
        inner.streams[i].entries = None;
        if state.erased.contains(stream) {
            return Ok(false);
        }
        let me = Actor { agent: store_agent(), governs: false, internal: true };
        self.transact_locked(inner, &me, one_claim(Claim::assert(stream.clone(), attr(attrs::ERASED), Value::Bool(true))))?;
        Ok(true)
    }
}

fn one_claim(c: Claim) -> TxDraft {
    TxDraft { bundles: vec![Bundle { evidence: Evidence::Declared, claims: vec![c] }], ..TxDraft::default() }
}

fn verify_stored(h: &Hash, s: &Stored) -> Result<(), ContentError> {
    let parsed: serde_json::Value = serde_json::from_slice(&s.body).map_err(|_| ContentError::Corrupt(h.clone()))?;
    match content_hash(&s.kind, s.schema, &parsed) {
        Ok(recomputed) if &recomputed == h => Ok(()),
        _ => Err(ContentError::Corrupt(h.clone())),
    }
}

/// 链式前缀摘要：chain(n) = H("seed-chain/v1" ‖ chain(n-1) ‖ 规范字节(tx n))。前缀带格式版本（评审 B10）。
fn chain_next(prev: Option<&Hash>, tx: &Tx) -> Hash {
    let mut buf = b"seed-chain/v1\0".to_vec();
    if let Some(p) = prev {
        buf.extend_from_slice(p.to_string().as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&canonical_bytes(tx).expect("transact 已拒绝规范字节表示不了的值"));
    Hash::sha256(&buf)
}

/// `current` 的规定顺序：按 `since`，再按担责者与值的规范字节（评审 B9）。
fn order_key(x: &Asserted) -> (TxId, Vec<u8>, Vec<u8>) {
    (x.since, canonical_bytes(&x.agent).unwrap_or_default(), canonical_bytes(&x.value).unwrap_or_default())
}

impl Body for MemBody {
    fn put_content<T: Content>(&self, cap: &WriteCap, value: &T) -> Result<Hash, ContentError> {
        if cap.body != self.id {
            return Err(ContentError::ForeignCap);
        }
        let h = value.try_content_hash().map_err(|_| ContentError::NotCanonical)?;
        let body = canonical_bytes(&value.normalized()).map_err(|_| ContentError::NotCanonical)?;
        let author = canonical_bytes(value).map_err(|_| ContentError::NotCanonical)?;
        let mut inner = self.lock();
        inner.content.entry(h.clone()).or_insert(Stored { kind: T::KIND.into(), schema: T::SCHEMA, body: body.clone() });
        if author != body {
            inner.authors.entry(h.clone()).or_default().insert(Hash::sha256(&author), author);
        }
        Ok(h)
    }

    fn get_content<T: Content>(&self, h: &Hash) -> Result<Option<T>, ContentError> {
        Self::get_locked(&self.lock(), h)
    }

    fn author_forms<T: Content>(&self, h: &Hash) -> Result<Vec<T>, ContentError> {
        let inner = self.lock();
        if Self::get_locked::<T>(&inner, h)?.is_none() {
            return Ok(vec![]);
        }
        let Some(forms) = inner.authors.get(h) else { return Ok(vec![]) };
        let mut out = Vec::new();
        for (key, bytes) in forms {
            if &Hash::sha256(bytes) != key {
                return Err(ContentError::Corrupt(h.clone()));
            }
            let v: T = serde_json::from_slice(bytes).map_err(|e| ContentError::Decode(e.to_string()))?;
            if v.try_content_hash().ok().as_ref() != Some(h) {
                return Err(ContentError::Corrupt(h.clone()));
            }
            out.push(v);
        }
        Ok(out)
    }

    fn transact(&self, cap: &WriteCap, draft: TxDraft) -> Result<Tx, TransactError> {
        if cap.body != self.id {
            return Err(TransactError::ForeignCap);
        }
        let actor = Actor { agent: cap.agent.clone(), governs: cap.governs(), internal: false };
        let mut inner = self.lock();
        self.transact_locked(&mut inner, &actor, draft)
    }

    fn head(&self) -> Result<Option<Head>, ReadError> {
        let inner = self.lock();
        Ok(inner.txs.last().map(|t| Head { tx: t.id, chain: inner.chain.last().expect("与 txs 等长").clone() }))
    }

    fn tx(&self, id: TxId) -> Result<Option<Tx>, ReadError> {
        let inner = self.lock();
        Ok(id.0.checked_sub(1).and_then(|i| inner.txs.get(i as usize)).cloned())
    }

    fn current(&self, basis: TxId, e: &EntityId, a: &AttrId) -> Result<Vec<Asserted>, ReadError> {
        let inner = self.lock();
        Self::check_basis(&inner, basis)?;
        let s = Self::state_at(&inner, basis);
        let key = (e.clone(), a.clone());
        if let Some(x) = s.exclusive.get(&key) {
            return Ok(vec![x.clone()]);
        }
        let mut out: Vec<Asserted> = s
            .per_agent
            .get(&key)
            .into_iter()
            .flat_map(|m| m.iter())
            .flat_map(|(agent, vs)| {
                vs.iter().map(move |(v, sp)| Asserted { agent: agent.clone(), value: v.clone(), since: sp.since, last: sp.last })
            })
            .collect();
        out.sort_by_key(order_key);
        Ok(out)
    }

    fn exclusive(&self, basis: TxId, e: &EntityId, a: &AttrId) -> Result<Option<Asserted>, ReadError> {
        let card = self.attr_def(basis, a)?.map(|d| d.cardinality);
        if card != Some(Cardinality::Exclusive) {
            return Err(ReadError::NotExclusive(a.clone()));
        }
        Ok(self.current(basis, e, a)?.into_iter().next())
    }

    fn attr_def(&self, basis: TxId, a: &AttrId) -> Result<Option<AttrDef>, ReadError> {
        let inner = self.lock();
        Self::check_basis(&inner, basis)?;
        Ok(Self::state_at(&inner, basis).def(a))
    }

    fn tx_by_activity(&self, agent: &EntityId, activity: &EntityId) -> Result<Option<TxId>, ReadError> {
        Ok(self.lock().txs.iter().find(|t| t.activity.as_ref() == Some(activity) && &t.agent == agent).map(|t| t.id))
    }

    fn open_stream(&self, cap: &WriteCap) -> Result<EntityId, ValueError> {
        if cap.body != self.id {
            return Err(ValueError::ForeignCap);
        }
        let mut inner = self.lock();
        let id = EntityId::Minted(Minted::root(self.node.clone(), inner.streams.len() as u64 + 1));
        inner.streams.push(Stream { id: id.clone(), owner: cap.agent.clone(), entries: Some(vec![]) });
        Ok(id)
    }

    fn streams(&self) -> Result<Vec<(EntityId, EntityId)>, ReadError> {
        let inner = self.lock();
        let s = Self::state_at(&inner, Self::head_id(&inner));
        Ok(inner
            .streams
            .iter()
            .filter(|x| !s.erase_requested.contains_key(&x.id))
            .map(|x| (x.id.clone(), x.owner.clone()))
            .collect())
    }

    fn append_value(&self, cap: &WriteCap, stream: &EntityId, expected_index: u64, entry: serde_json::Value) -> Result<u64, ValueError> {
        if cap.body != self.id {
            return Err(ValueError::ForeignCap);
        }
        let mut inner = self.lock();
        let requested = Self::state_at(&inner, Self::head_id(&inner)).erase_requested.contains_key(stream);
        let Some(s) = inner.streams.iter_mut().find(|s| &s.id == stream) else {
            return Err(ValueError::UnknownStream(stream.clone()));
        };
        if s.owner != cap.agent {
            return Err(ValueError::NotOwner);
        }
        let Some(entries) = s.entries.as_mut().filter(|_| !requested) else { return Err(ValueError::Erased) };
        let actual = entries.len() as u64;
        if actual != expected_index {
            return Err(ValueError::IndexMismatch { expected: expected_index, actual });
        }
        entries.push(entry);
        Ok(actual)
    }

    fn read_values(&self, stream: &EntityId, from: u64) -> Result<ValueRead, ReadError> {
        let inner = self.lock();
        let Some(s) = Self::stream(&inner, stream) else { return Ok(ValueRead::Missing) };
        let requested = Self::state_at(&inner, Self::head_id(&inner)).erase_requested.contains_key(stream);
        match &s.entries {
            Some(v) if !requested => {
                Ok(ValueRead::Present { from, entries: v.iter().skip(from as usize).cloned().collect() })
            }
            _ => Ok(ValueRead::Erased),
        }
    }

    fn erase_begin(&self, cap: &WriteCap, stream: &EntityId) -> Result<(), ValueError> {
        if cap.body != self.id {
            return Err(ValueError::ForeignCap);
        }
        let mut inner = self.lock();
        let Some(s) = Self::stream(&inner, stream) else { return Err(ValueError::UnknownStream(stream.clone())) };
        // 先查权限，再做幂等短路（评审 A2）。
        if s.owner != cap.agent && cap.agent.agent_kind() != Some(AgentKind::Human) {
            return Err(ValueError::NotPermitted);
        }
        if Self::state_at(&inner, Self::head_id(&inner)).erase_requested.contains_key(stream) {
            return Ok(());
        }
        let actor = Actor { agent: cap.agent.clone(), governs: false, internal: true };
        let draft = one_claim(Claim::assert(stream.clone(), attr(attrs::ERASE_REQUESTED), Value::Bool(true)));
        self.transact_locked(&mut inner, &actor, draft)?;
        Ok(())
    }

    fn erase_finish(&self, stream: &EntityId) -> Result<(), ValueError> {
        let mut inner = self.lock();
        self.finish_locked(&mut inner, stream).map(|_| ())
    }

    fn recover(&self) -> Result<usize, ValueError> {
        let mut inner = self.lock();
        let s = Self::state_at(&inner, Self::head_id(&inner));
        let mut pending: Vec<(TxId, EntityId)> =
            s.erase_requested.iter().filter(|(e, _)| !s.erased.contains(*e)).map(|(e, t)| (*t, e.clone())).collect();
        pending.sort();
        let mut done = 0;
        for (_, e) in &pending {
            if self.finish_locked(&mut inner, e)? {
                done += 1;
            }
        }
        Ok(done)
    }

    fn verify(&self) -> Result<(), String> {
        let inner = self.lock();
        let mut prev: Option<Hash> = None;
        for (i, tx) in inner.txs.iter().enumerate() {
            if tx.id != TxId(i as u64 + 1) {
                return Err(format!("事务序号不连续：第 {} 个是 {:?}", i + 1, tx.id));
            }
            if i > 0 && tx.at < inner.txs[i - 1].at {
                return Err(format!("时间在 {:?} 处倒退", tx.id));
            }
            let link = chain_next(prev.as_ref(), tx);
            if inner.chain.get(i) != Some(&link) {
                return Err(format!("链式摘要在 {:?} 处断开", tx.id));
            }
            prev = Some(link);
        }
        for (h, s) in &inner.content {
            verify_stored(h, s).map_err(|e| format!("{e:?}"))?;
        }
        for (h, forms) in &inner.authors {
            for (key, bytes) in forms {
                if &Hash::sha256(bytes) != key {
                    return Err(format!("作者形式被改过：{h}"));
                }
            }
        }
        Ok(())
    }
}
