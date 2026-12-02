//! 资源的一生：登记 → 探明 → **提议** → 人勾选 → 生出访问模式 → 使用 → 漂移（D47 → D48）。
//!
//! 用户的问题："给种子一个库的地址，它问了我用户名密码，它能自己把这个资源登记好吗？"
//! 能。但"登记好"分两半：**连上并看清结构**，种子自己做；**开放哪些数据**，由人勾选（I17：放宽只能人来）。
//!
//! ## 共性在哪里
//!
//! 不论是 SQL、图、向量还是文件夹，每个资源都走同一条路：
//! 1. **登记**：地址 + 凭据 → 资源修订（`ResourceDescriptor`）。凭据只进保险箱，描述里只有引用；
//!    地址明文只交给连接器，描述里只有带密钥的摘要；错误信息里也不带地址（I7、A4，评审 I6）。
//! 2. **探明**：连得上吗？结构是什么？**这个凭据实际能做什么**（只读还是能写）？
//! 3. **提议**：每张表、每一列、哪些列像敏感信息（密码、手机号……）、哪些键能生成"按它查"。
//!    这时一行数据都读不到：查询连接的列白名单是空的。
//! 4. **人勾选**（`approve`，要人的句柄）：勾了哪些列，查询连接就只能读哪些列——由 SQLite 授权器强制，
//!    不是约定（评审设计 5：最小权限）。访问模式只从勾选的列生成，读的时候也只投影这些列。
//! 5. **漂移**：结构指纹按表计算（含索引与触发器）；变了的表，依赖它的访问模式失效（T5）。
//!
//! ## 方面保留角色，外键是"可连接"（评审 R1）
//!
//! `payments.order_id` 与 `orders.id` 是**两个**方面：外键只证明值能对上，不证明角色相同
//! （`orders.created_by` 与 `orders.approved_by` 都引用 `users.id`，却是两个人）。外键与人的标注一起
//! 交给地图作为连接；同一个值域里有两条路时，地图报歧义交给人，而不是替人选一条。
//!
//! ## 强制阶梯（N9 [S5]）
//!
//! - 凭据本身只读 → **资源强制**，最强。
//! - 凭据能写，但种子用只读方式打开连接 → **种子强制**：种子自己不会写，但凭据一旦泄露就能写。
//!   如实记下，并建议给一个只读账号。
//! - 换密码（`rotate`）时重新探明权限：**权限变大就拒绝**，要人重新登记（评审 I7）。
//!   每次打开连接也会检查：服务端把只读账号偷偷提了权，连接直接失败。
//!
//! ## 这一版的边界（如实）
//!
//! 连接器有两个实现：本机 SQLite 文件，以及测试里一个要用户名密码的远程库（服务端账号用 SQLite 模拟）。
//! Postgres / MySQL 是这个接口的下一批实现；结构探查目前只按 SQLite 的 PRAGMA 写。
//! 复合主键、复合外键如实拒收（评审 R2）：一列代表不了那个东西，等端口支持元组再收。

use crate::sqlite::{harden, Allow, HarvestError, Harvested, Opener, SqliteSource};
use crate::vault::{Lent, SecretField, TrustedInput, Vault};
use rusqlite::Connection;
use seed_core::*;
use seed_exec::{Atlas, FacetRef, Registry};
use seed_store::WriteCap;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// 连接器：知道怎样连上一种资源。
pub trait Connector: Send + Sync {
    /// 资源的精确种类（A11），例如 `db.sqlite`。
    fn kind(&self) -> &str;
    /// 要人填写哪些字段。空 = 不需要凭据。
    fn secret_fields(&self, locator: &str) -> Vec<SecretField>;
    /// 连接，并**以只读方式**打开会话；同时报告凭据实际能做什么。
    fn open(
        &self,
        locator: &str,
        secret: Option<&Lent<'_>>,
    ) -> Result<(Connection, CredentialPower), OnboardError>;
}

/// 凭据实际能做什么（探明，不是声明）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialPower {
    pub can_write: bool,
}

/// 只读是谁保证的。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enforcement {
    /// 凭据本身就只能读。
    ResourceEnforced,
    /// 凭据能写，种子用只读连接约束自己。凭据泄露就能写。
    SeedEnforced,
}

/// 登记中的错误。**不带任何自由文本**：引擎的错误原文常常回显地址或文件路径（评审 I6）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnboardError {
    /// 连不上（地址错、文件不存在、服务没开）。
    Unreachable,
    /// 凭据被拒绝。保险箱里那组凭据已经删掉，可以让人重填。
    CredentialRejected,
    /// 需要凭据，但没有提供。
    SecretRequired(Vec<SecretField>),
    /// 连上了，但读不出结构（或连接没能以只读方式加固）。
    Introspect,
    /// 这一步要人的句柄（勾选开放的列）。
    NotHuman,
    /// 新凭据的权限比登记时大：要人重新登记、重新授权。
    PowerIncreased,
    /// 勾选里有不存在的表或列。表名列名属于结构，不是秘密。
    UnknownColumn { table: String, column: String },
    /// 这个资源没有凭据可以轮换。
    NoSecret,
}

/// 登记的第一步：要么直接可以登记，要么需要人填写凭据（经由 C8 的 Ask，解决方是人，渠道可信）。
#[derive(Debug)]
pub enum Begin {
    /// 不需要凭据。
    Ready,
    /// 需要人填写这些字段。模型看到的只有字段名。
    NeedSecret(Vec<SecretField>),
}

/// 一张表的结构。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    pub name: String,
    pub columns: Vec<Column>,
    pub foreign_keys: Vec<ForeignKey>,
    /// 这张表以及它的索引、触发器的定义原文。指纹由它算出：加一个索引、改一个触发器也算漂移。
    pub definition: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    pub decl_type: String,
    pub primary_key: bool,
}

/// 一个外键。复合外键有多列。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignKey {
    pub columns: Vec<String>,
    pub table: String,
    pub to: Vec<String>,
}

impl Table {
    pub fn primary_key(&self) -> Vec<&str> {
        self.columns
            .iter()
            .filter(|c| c.primary_key)
            .map(|c| c.name.as_str())
            .collect()
    }
}

/// 交给人勾选的提议。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub tables: Vec<ProposedTable>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposedTable {
    pub name: String,
    pub columns: Vec<ProposedColumn>,
    /// 能生成"按它查"的键（单列主键、单列外键）。
    pub keys: Vec<String>,
    /// 收不了的键，以及原因（复合键）。
    pub refused: Vec<(String, HarvestError)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposedColumn {
    pub name: String,
    pub decl_type: String,
    /// 列名像敏感信息：默认不勾。只是提示，人说了算。
    pub sensitive: bool,
}

/// 人的勾选：表 → 开放的列。
pub type Selection = BTreeMap<String, BTreeSet<String>>;

impl Proposal {
    /// 默认勾选：所有不像敏感信息的列。
    pub fn default_selection(&self) -> Selection {
        self.tables
            .iter()
            .map(|t| {
                (
                    t.name.clone(),
                    t.columns
                        .iter()
                        .filter(|c| !c.sensitive)
                        .map(|c| c.name.clone())
                        .collect(),
                )
            })
            .collect()
    }
}

/// 登记的结果。
pub struct Registration {
    pub resource: ResourceId,
    pub descriptor: ResourceDescriptor,
    pub enforcement: Enforcement,
    pub tables: Vec<Table>,
    /// 每张表的结构指纹（带密钥摘要）。漂移按表判断。
    pub fingerprints: BTreeMap<String, Digest16>,
    /// 交给人勾选的提议。
    pub proposal: Proposal,
    /// 人勾选之后生成、并通过验证的访问模式。勾选之前是空的。
    pub patterns: Vec<Harvested>,
    /// 没有收录的，以及原因。不静默丢掉。
    pub rejected: Vec<(String, HarvestError)>,
    /// 给人的建议（例如换一个只读账号）。
    pub advice: Vec<String>,
    connector: Arc<dyn Connector>,
    vault: Arc<Vault>,
    /// 地址明文：只交给连接器，不出现在任何对外的结构里。
    locator: String,
    power: CredentialPower,
    key: TraceKey,
    opener: Opener,
    source: SqliteSource,
    /// 人或开发者声明的"可连接"（N10 §6）。
    annotations: Vec<(FacetRef, FacetRef)>,
}

impl std::fmt::Debug for Registration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registration")
            .field("resource", &self.resource)
            .field("descriptor", &self.descriptor)
            .field("enforcement", &self.enforcement)
            .finish_non_exhaustive()
    }
}

/// 结构漂移。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Drift {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub altered: Vec<String>,
}

impl Drift {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.altered.is_empty()
    }
}

/// 登记的第一步：看看要不要凭据。
pub fn begin(connector: &dyn Connector, locator: &str) -> Begin {
    let fields = connector.secret_fields(locator);
    if fields.is_empty() {
        Begin::Ready
    } else {
        Begin::NeedSecret(fields)
    }
}

/// 出错时自动删掉刚存进保险箱的凭据（评审：任何错误路径都不留下凭据）。
struct EraseOnError<'v> {
    vault: &'v Vault,
    id: Option<SecretId>,
}

impl EraseOnError<'_> {
    fn keep(mut self) -> Option<SecretId> {
        self.id.take()
    }
}

impl Drop for EraseOnError<'_> {
    fn drop(&mut self) {
        if let Some(id) = &self.id {
            self.vault.erase(id);
        }
    }
}

/// 结构探查用的列白名单：空。能读结构（`sqlite_schema` 与结构类 PRAGMA），读不到任何一行数据。
fn structure_only() -> Allow {
    Some(BTreeMap::new())
}

/// 完成登记。`input` 是人通过可信渠道填写的凭据（不需要凭据时为 None）。
pub fn register(
    connector: Arc<dyn Connector>,
    vault: Arc<Vault>,
    resource: ResourceId,
    locator: &str,
    input: Option<TrustedInput>,
    key: &TraceKey,
) -> Result<Registration, OnboardError> {
    let needed = connector.secret_fields(locator);
    let secret = match (needed.is_empty(), input) {
        (true, _) => None,
        (false, None) => return Err(OnboardError::SecretRequired(needed)),
        (false, Some(i)) => Some(vault.put(i)),
    };
    let guard = EraseOnError {
        vault: &vault,
        id: secret.clone(),
    };
    let opened = match &secret {
        None => connector.open(locator, None),
        Some(id) => vault
            .lend(id, |lent| connector.open(locator, Some(lent)))
            .ok_or(OnboardError::NoSecret)?,
    };
    let (conn, power) = opened?;
    let conn = harden(conn, &structure_only()).map_err(|_| OnboardError::Introspect)?;
    let tables = introspect(&conn).map_err(|_| OnboardError::Introspect)?;
    drop(conn);
    let secret = guard.keep();

    let fingerprints = fingerprints(&tables, key);
    let slot = resource.as_str().to_string();
    let opener = make_opener(
        connector.clone(),
        vault.clone(),
        locator.to_string(),
        secret.clone(),
        power,
    );
    let source = SqliteSource::new(
        opener.clone(),
        &slot,
        connector.kind(),
        key.clone(),
        structure_only(),
    );
    let (enforcement, advice) = enforcement(power);
    let descriptor = ResourceDescriptor {
        kind: connector.kind().to_string(),
        locator: locator_digest(locator, key),
        secret,
        host: None,
        operator: Operator::default(),
    };
    let proposal = propose(&tables);
    Ok(Registration {
        resource,
        descriptor,
        enforcement,
        tables,
        fingerprints,
        proposal,
        patterns: vec![],
        rejected: vec![],
        advice,
        connector,
        vault,
        locator: locator.to_string(),
        power,
        key: key.clone(),
        opener,
        source,
        annotations: vec![],
    })
}

fn enforcement(power: CredentialPower) -> (Enforcement, Vec<String>) {
    if power.can_write {
        (
            Enforcement::SeedEnforced,
            vec![
                "这个账号能写。种子只用只读连接，但账号一旦泄露就能写：建议换一个只读账号。"
                    .to_string(),
            ],
        )
    } else {
        (Enforcement::ResourceEnforced, vec![])
    }
}

/// 每次执行打开一个新连接。凭据每次从保险箱借，用完即还；权限比登记时大就拒绝。
/// 错误只给固定的代码，不带引擎原文（原文可能回显地址）。
fn make_opener(
    connector: Arc<dyn Connector>,
    vault: Arc<Vault>,
    locator: String,
    secret: Option<SecretId>,
    registered: CredentialPower,
) -> Opener {
    Arc::new(move || {
        let opened = match &secret {
            None => connector.open(&locator, None),
            Some(id) => vault
                .lend(id, |l| connector.open(&locator, Some(l)))
                .ok_or_else(|| "凭据已被删除".to_string())?,
        };
        match opened {
            Ok((_, p)) if p.can_write && !registered.can_write => {
                Err("凭据的权限比登记时大：要人重新授权".into())
            }
            Ok((c, _)) => Ok(c),
            Err(OnboardError::CredentialRejected) => Err("凭据被拒绝".into()),
            Err(_) => Err("连不上".into()),
        }
    })
}

/// 列名像敏感信息。只是提示，默认不勾；人说了算。
fn looks_sensitive(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "pass", "pwd", "secret", "token", "salt", "ssn", "id_card", "phone", "mobile", "email",
        "address", "card", "cvv", "iban",
    ]
    .iter()
    .any(|s| n.contains(s))
}

fn propose(tables: &[Table]) -> Proposal {
    let tables = tables
        .iter()
        .map(|t| {
            let mut keys = Vec::new();
            let mut refused = Vec::new();
            let pk = t.primary_key();
            match pk.len() {
                0 => {}
                1 => keys.push(pk[0].to_string()),
                _ => refused.push((
                    format!("{}({})", t.name, pk.join(",")),
                    HarvestError::CompositeKey(t.name.clone()),
                )),
            }
            for fk in &t.foreign_keys {
                if fk.columns.len() == 1 {
                    if !keys.contains(&fk.columns[0]) {
                        keys.push(fk.columns[0].clone());
                    }
                } else {
                    refused.push((
                        format!("{}({})", t.name, fk.columns.join(",")),
                        HarvestError::CompositeKey(t.name.clone()),
                    ));
                }
            }
            ProposedTable {
                name: t.name.clone(),
                columns: t
                    .columns
                    .iter()
                    .map(|c| ProposedColumn {
                        name: c.name.clone(),
                        decl_type: c.decl_type.clone(),
                        sensitive: looks_sensitive(&c.name),
                    })
                    .collect(),
                keys,
                refused,
            }
        })
        .collect();
    Proposal { tables }
}

impl Registration {
    /// 读这个资源的来源。勾选之前，它读不到任何一行。
    pub fn source(&self) -> &SqliteSource {
        &self.source
    }

    /// 人勾选开放的列。勾了哪些，查询连接就只能读哪些（授权器强制）；访问模式只从这些列生成。
    /// 再次调用 = 重新勾选，访问模式整体重新生成。
    pub fn approve(&mut self, cap: &WriteCap, selection: Selection) -> Result<(), OnboardError> {
        if cap.agent().agent_kind() != Some(AgentKind::Human) {
            return Err(OnboardError::NotHuman);
        }
        let mut allow = BTreeMap::new();
        for (table, cols) in &selection {
            let t = self
                .tables
                .iter()
                .find(|t| &t.name == table)
                .ok_or_else(|| OnboardError::UnknownColumn {
                    table: table.clone(),
                    column: String::new(),
                })?;
            for c in cols {
                if !t.columns.iter().any(|x| &x.name == c) {
                    return Err(OnboardError::UnknownColumn {
                        table: table.clone(),
                        column: c.clone(),
                    });
                }
            }
            if !cols.is_empty() {
                allow.insert(table.clone(), cols.clone());
            }
        }
        self.source = SqliteSource::new(
            self.opener.clone(),
            self.resource.as_str(),
            self.connector.kind(),
            self.key.clone(),
            Some(allow.clone()),
        );
        let (patterns, rejected) = generate_patterns(&self.source, &self.tables, &allow);
        self.patterns = patterns;
        self.rejected = rejected;
        Ok(())
    }

    /// 供给方声明（N10 §6）：某一列与另一个方面是同一个值域，例如 `products.image_path` 就是文件路径。
    /// 这是一条连接，不改写方面本身。
    pub fn annotate(&mut self, table: &str, column: &str, other: FacetRef) {
        self.annotations.push((FacetRef::new(table, column), other));
    }

    /// 地图上的连接：单列外键，加上人的标注。
    pub fn joins(&self) -> Vec<(FacetRef, FacetRef)> {
        let mut out = Vec::new();
        for t in &self.tables {
            for fk in &t.foreign_keys {
                if fk.columns.len() == 1 && fk.to.len() == 1 {
                    out.push((
                        FacetRef::new(&t.name, &fk.columns[0]),
                        FacetRef::new(&fk.table, &fk.to[0]),
                    ));
                }
            }
        }
        out.extend(self.annotations.iter().cloned());
        out
    }

    /// 把勾选后的访问模式、连接、实现装进地图和注册表。
    pub fn install(&self, atlas: &mut Atlas, registry: &mut Registry) {
        for h in &self.patterns {
            atlas.declare(&h.contract, h.pattern.clone());
            registry.register(h.contract.clone(), h.handler.clone());
        }
        for (a, b) in self.joins() {
            atlas.join(a, b);
        }
    }

    /// 换密码，引用不变（描述不变、授权不失效）。先用新凭据**重新探明权限**：
    /// 连不上或被拒，保留旧凭据；权限变大，拒绝并保留旧凭据（评审 I7）。
    pub fn rotate(&mut self, input: TrustedInput) -> Result<(), OnboardError> {
        let id = self
            .descriptor
            .secret
            .clone()
            .ok_or(OnboardError::NoSecret)?;
        let old = self
            .vault
            .replace(&id, input)
            .ok_or(OnboardError::NoSecret)?;
        let probed = self
            .vault
            .lend(&id, |l| self.connector.open(&self.locator, Some(l)))
            .ok_or(OnboardError::NoSecret)?;
        let outcome = match probed {
            Ok((_, p)) if p.can_write && !self.power.can_write => Err(OnboardError::PowerIncreased),
            Ok((_, p)) => Ok(p),
            Err(e) => Err(e),
        };
        match outcome {
            Ok(p) => {
                // 权限只会持平或变小。连接器的检查仍以登记时为上限。
                self.power = p;
                (self.enforcement, self.advice) = enforcement(p);
                Ok(())
            }
            Err(e) => {
                self.vault.replace(&id, old);
                Err(e)
            }
        }
    }

    /// 重新探明，与登记时的指纹比较。
    pub fn drift(&self, key: &TraceKey) -> Result<Drift, OnboardError> {
        let conn = self.source.probe().map_err(|_| OnboardError::Introspect)?;
        let now = introspect(&conn).map_err(|_| OnboardError::Introspect)?;
        let new = fingerprints(&now, key);
        let mut d = Drift::default();
        for (t, fp) in &new {
            match self.fingerprints.get(t) {
                None => d.added.push(t.clone()),
                Some(old) if old != fp => d.altered.push(t.clone()),
                _ => {}
            }
        }
        d.removed = self
            .fingerprints
            .keys()
            .filter(|t| !new.contains_key(*t))
            .cloned()
            .collect();
        Ok(d)
    }

    /// 某张表的结构变了：访问模式里凡是读这张表的，都要失效。按依赖集合判断，不按名字前缀（评审 I5）。
    pub fn patterns_touching(&self, table: &str) -> Vec<&str> {
        self.patterns
            .iter()
            .filter(|h| h.tables.contains(table))
            .map(|h| h.name.as_str())
            .collect()
    }
}

fn rows<T>(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
    f: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>, String> {
    let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
    let out = stmt
        .query_map(params, f)
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<T>, _>>()
        .map_err(|e| e.to_string());
    out
}

/// 读出全部用户表的结构（SQLite 的 PRAGMA）。按表名排序，结果确定。
pub fn introspect(conn: &Connection) -> Result<Vec<Table>, String> {
    // `_` 在 LIKE 里是通配符：不转义的话，名叫 `sqliteXfoo` 的用户表也会被当成内部表跳过。
    let names = rows(
        conn,
        r"SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite\_%' ESCAPE '\' ORDER BY name",
        [],
        |r| r.get::<_, String>(0),
    )?;
    let mut out = Vec::new();
    for name in names {
        let q = quote(&name);
        let columns = rows(conn, &format!("PRAGMA table_xinfo({q})"), [], |r| {
            Ok(Column {
                name: r.get(1)?,
                decl_type: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                primary_key: r.get::<_, i64>(5)? > 0,
            })
        })?;
        // (id, seq, 被引用的表, 本表列, 被引用的列)。同一个 id 的几行是同一个复合外键。
        let raw = rows(conn, &format!("PRAGMA foreign_key_list({q})"), [], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
            ))
        })?;
        let mut grouped: BTreeMap<i64, ForeignKey> = BTreeMap::new();
        for (id, table, from, to) in raw {
            let fk = grouped.entry(id).or_insert_with(|| ForeignKey {
                columns: vec![],
                table: table.clone(),
                to: vec![],
            });
            fk.columns.push(from);
            fk.to.extend(to);
        }
        let mut foreign_keys: Vec<ForeignKey> = grouped.into_values().collect();
        // `REFERENCES products` 不写列名 = 引用对方的主键。
        for fk in &mut foreign_keys {
            if fk.to.is_empty() {
                let pk = rows(
                    conn,
                    &format!("PRAGMA table_info({})", quote(&fk.table)),
                    [],
                    |r| Ok((r.get::<_, String>(1)?, r.get::<_, i64>(5)?)),
                )?;
                let mut pk: Vec<(String, i64)> = pk.into_iter().filter(|(_, k)| *k > 0).collect();
                pk.sort_by_key(|(_, k)| *k);
                fk.to = pk.into_iter().map(|(c, _)| c).collect();
            }
        }
        let defs = rows(conn, "SELECT type, name, coalesce(sql, '') FROM sqlite_schema WHERE tbl_name = ?1 ORDER BY type, name", [&name], |r| {
            Ok(format!("{}:{}:{}", r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
        })?;
        out.push(Table {
            name,
            columns,
            foreign_keys,
            definition: defs.join("\n"),
        });
    }
    Ok(out)
}

fn fingerprints(tables: &[Table], key: &TraceKey) -> BTreeMap<String, Digest16> {
    tables
        .iter()
        .map(|t| {
            let cols: Vec<String> = t
                .columns
                .iter()
                .map(|c| format!("{}:{}:{}", c.name, c.decl_type, c.primary_key))
                .collect();
            (
                t.name.clone(),
                locator_digest(
                    &format!("table:{}|{}|{}", t.name, cols.join(","), t.definition),
                    key,
                ),
            )
        })
        .collect()
}

/// 由结构与勾选生成访问模式：每张表里勾选了的"钥匙列"（单列主键、单列外键）各生成一条"按它查"。
/// - 主键：按主键查一行；
/// - 外键：按外键查这些行，这就是"往回找"（这个订单的所有支付记录）。
///
/// 只投影勾选的列。生成的 SQL 和开发者的 SQL 走同一个验证入口（`harvest`）。
fn generate_patterns(
    source: &SqliteSource,
    tables: &[Table],
    allow: &BTreeMap<String, BTreeSet<String>>,
) -> (Vec<Harvested>, Vec<(String, HarvestError)>) {
    let mut patterns = Vec::new();
    let mut rejected = Vec::new();
    let mut used = BTreeMap::new();
    for t in tables {
        let Some(open) = allow.get(&t.name) else {
            continue;
        };
        let cols: Vec<String> = t
            .columns
            .iter()
            .filter(|c| open.contains(&c.name))
            .map(|c| quote(&c.name))
            .collect();
        let proposed = propose(std::slice::from_ref(t)).tables.remove(0);
        rejected.extend(proposed.refused);
        for k in proposed.keys.iter().filter(|k| open.contains(*k)) {
            let name = format!("{}_by_{}", ident(&t.name), ident(k));
            if let Some(prev) = used.insert(name.clone(), (t.name.clone(), k.to_string())) {
                rejected.push((
                    name.clone(),
                    HarvestError::BadName(format!("规范化后与 {}.{} 撞名", prev.0, prev.1)),
                ));
                continue;
            }
            let sql = format!(
                "SELECT {} FROM {} WHERE {} = :{}",
                cols.join(", "),
                quote(&t.name),
                quote(k),
                ident(k)
            );
            match source.harvest(&name, &sql) {
                Ok(h) => patterns.push(h),
                Err(e) => rejected.push((name, e)),
            }
        }
    }
    (patterns, rejected)
}

/// 规范化成合法的标识：小写，非 [a-z0-9_] 换成下划线，不以字母开头就加前缀。
fn ident(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if !out.chars().next().map_or(false, |c| c.is_ascii_lowercase()) {
        out.insert_str(0, "t_");
    }
    out
}

fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

// ---------- 连接器：本机 SQLite 文件 ----------

/// 本机 SQLite 文件：地址就是文件路径，不需要凭据。文件以只读方式打开，所以是资源强制的只读。
pub struct SqliteFile;

impl Connector for SqliteFile {
    fn kind(&self) -> &str {
        crate::sqlite::SQLITE_KIND
    }
    fn secret_fields(&self, _locator: &str) -> Vec<SecretField> {
        vec![]
    }
    fn open(
        &self,
        locator: &str,
        _secret: Option<&Lent<'_>>,
    ) -> Result<(Connection, CredentialPower), OnboardError> {
        let path = std::path::Path::new(locator);
        if !path.is_file() {
            return Err(OnboardError::Unreachable);
        }
        let conn = crate::sqlite::open_file(path).map_err(|_| OnboardError::Unreachable)?;
        Ok((conn, CredentialPower { can_write: false }))
    }
}
