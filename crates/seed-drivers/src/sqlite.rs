//! SQLite 驱动：从参数化 SQL 收进访问模式，并在引擎层强制只读与最小权限（D46 → D48 v2）。
//!
//! ## 已有代码里的 SQL 本身就是访问模式
//!
//! `SELECT status FROM payments WHERE order_id = :order_id` 说的是"给我 `payments.order_id`，我还你 `payments.status`"。
//! **方面保留角色**：这里是 `(payments, order_id)`，而不是被外键改写成 `(orders, id)`（评审 R1）。
//! 外键另外声明成"可连接"（`joins`），交给地图：外键只证明"值能对上"，不证明"角色相同"。
//!
//! ## 认不出就拒收，用真正的解析器，不靠相邻 token 猜（评审 R5）
//!
//! 用 sqlparser（SQLite 方言）解析，**正向白名单**：
//! - 只收一条 `SELECT`；不收 CTE、集合运算、子查询作来源、`LEFT/RIGHT/FULL JOIN`；
//! - `WHERE` 必须是 `AND` 连起来的条件；**带参数的条件只认三种**：`列 = :p`、`:p = 列`、`列 IN (:p)`；
//! - 每个参数恰好出现一次；任何别处的参数（`OR` 里、`NOT` 里、表达式里、`LIMIT` 里、`JOIN ... ON` 里）都拒收；
//! - 注释由解析器处理，不会被误认；列名一律换成 PRAGMA 给出的声明名（评审 M1）；
//! - 输出列重名拒收（评审 M6）。
//!
//! ## 只读与最小权限由引擎强制（评审 R6、设计 5）
//!
//! 每个连接都经过 `harden`：
//! - 必须以只读方式打开（`is_readonly`）；不用 URI 文件名（`?mode=rwc`、`immutable=1` 都绕不过来）；
//! - `ATTACH` 上限设为 0，授权器拒绝 `ATTACH/DETACH`、写类 `PRAGMA`、任何写入与建表、危险函数；
//! - **列级白名单**：人勾选开放的列之外，任何查询一读就报错。报错而不是返回空：静默的空比报错更危险（评审 I3）。
//!
//! ## 同一来源一个快照（评审 R3）
//!
//! 每次执行，这个来源在 `Scope` 里开一个新连接并 `BEGIN` 一个读事务；这次执行里它的各步都在同一个快照上读，
//! 执行结束连接关闭、事务结束。水位在同一个事务里读，所以它就是查询看到的那个版本。
//!
//! ## 值的往返（评审 I3）
//!
//! BLOB 编码成 `{"$blob": "<hex>"}`，作为参数绑定时还原成 BLOB。键是 BLOB 的链条不会"成功但为空"。

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use seed_core::*;
use seed_exec::{AccessPattern, Answer, FacetRef, Failure, Handler, Scope};
use serde_json::{json, Map, Value};
use sqlparser::dialect::SQLiteDialect;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// 资源的精确种类（A11）：描述符的 `kind` 与合同的 `ResourceNeed.kind` 按相等匹配。
pub const SQLITE_KIND: &str = "db.sqlite";

/// 打开一个新连接（每次执行一个）。连接器决定怎样连；`harden` 决定能做什么。
pub type Opener = Arc<dyn Fn() -> Result<Connection, String> + Send + Sync>;

/// 列级白名单：表 → 可读的列（声明名）。`None` = 不限（开发者自己交来的库与查询）。
pub type Allow = Option<BTreeMap<String, BTreeSet<String>>>;

static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

/// 会话的身份：进程内计数 + 启动时间 + 进程号。重启之后也不会与旧会话相撞，
/// 否则持久化的回执可能把两个不同连接上的 data_version 误认为可比（见 `Session`）。
fn session_nonce() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(
        "{nanos:x}-{:x}-{}",
        std::process::id(),
        NEXT_SESSION.fetch_add(1, Ordering::Relaxed)
    )
}

/// 一个 SQLite 来源。
pub struct SqliteSource {
    opener: Opener,
    /// 计划层的资源槽位，回执里用它标明"读的是哪个来源"。
    slot: String,
    /// 资源的精确种类，由连接器决定（A11）。
    kind: String,
    key: TraceKey,
    allow: Allow,
}

/// 收进来的一条查询：合同、访问模式、实现，以及它依赖哪些表（漂移时据此失效，评审 I5）。
pub struct Harvested {
    pub name: String,
    pub contract: Contract,
    pub pattern: AccessPattern,
    pub handler: SqliteQuery,
    pub tables: BTreeSet<String>,
}

pub use crate::sql_shape::HarvestError;

/// 只读的结构探查类 PRAGMA。带参数（`table_info(t)`）的参数也会作为 `pragma_value` 传进授权器，所以按名字放行。
const READ_PRAGMAS: [&str; 7] = [
    "data_version",
    "table_info",
    "table_xinfo",
    "foreign_key_list",
    "index_list",
    "index_info",
    "index_xinfo",
];
/// 拒绝的函数：会碰文件系统、加载代码或改连接状态的。
const DENY_FUNCTIONS: [&str; 5] = [
    "load_extension",
    "readfile",
    "writefile",
    "edit",
    "fts3_tokenizer",
];

/// 给连接套上限制：只读、不许附加别的库、授权器白名单、列级白名单。
pub fn harden(conn: Connection, allow: &Allow) -> Result<Connection, String> {
    harden_shared(conn, Arc::new(Mutex::new(allow.clone())))
}

/// 同上，但列白名单放在一个可换的格子里：同一个会话里，每条查询在准备之前换上自己的白名单。
fn harden_shared(conn: Connection, allow: Arc<Mutex<Allow>>) -> Result<Connection, String> {
    if !conn.is_readonly("main").map_err(|e| e.to_string())? {
        return Err("连接不是以只读方式打开的".into());
    }
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)
        .map_err(|e| e.to_string())?;
    let mut conn = conn;
    conn.authorizer(Some(move |ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Select | AuthAction::Recursive | AuthAction::Transaction { .. } => {
            Authorization::Allow
        }
        AuthAction::Read {
            table_name,
            column_name,
        } => {
            let schema = matches!(
                table_name,
                "sqlite_schema" | "sqlite_master" | "sqlite_temp_master" | "sqlite_temp_schema"
            );
            let allow = allow.lock().unwrap_or_else(|e| e.into_inner());
            let ok = schema
                || allow.as_ref().map_or(true, |a| {
                    a.get(table_name).map_or(false, |cols| {
                        column_name.is_empty() || cols.contains(column_name)
                    })
                });
            if ok {
                Authorization::Allow
            } else {
                Authorization::Deny
            }
        }
        AuthAction::Pragma { pragma_name, .. }
            if READ_PRAGMAS.contains(&pragma_name.to_ascii_lowercase().as_str()) =>
        {
            Authorization::Allow
        }
        AuthAction::Function { function_name }
            if !DENY_FUNCTIONS.contains(&function_name.to_ascii_lowercase().as_str()) =>
        {
            Authorization::Allow
        }
        _ => Authorization::Deny,
    }))
    .map_err(|e| e.to_string())?;
    Ok(conn)
}

/// 以只读方式打开一个本机文件（不用 URI 文件名）。
pub fn open_file(path: &Path) -> Result<Connection, String> {
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| e.to_string())
}

impl SqliteSource {
    /// 开发者交来的本机库：不限列（查询是开发者自己写的）。
    pub fn open_read_only(path: &Path, slot: &str, key: TraceKey) -> Result<Self, String> {
        let p = path.to_path_buf();
        let opener: Opener = Arc::new(move || open_file(&p));
        let s = Self::new(opener, slot, SQLITE_KIND, key, None);
        s.probe().map(|_| s)
    }

    pub fn new(opener: Opener, slot: &str, kind: &str, key: TraceKey, allow: Allow) -> Self {
        SqliteSource {
            opener,
            slot: slot.into(),
            kind: kind.into(),
            key,
            allow,
        }
    }

    /// 一个加固过的新连接。结构探查用空白名单：读得到结构，读不到任何一行；查询用勾选的白名单。
    pub(crate) fn probe(&self) -> Result<Connection, String> {
        harden((self.opener)()?, &Some(BTreeMap::new()))
    }

    fn query_conn(&self) -> Result<Connection, String> {
        harden((self.opener)()?, &self.allow)
    }

    pub fn allow(&self) -> &Allow {
        &self.allow
    }

    /// 外键声明的"可连接"：`(本表, 外键列)` 与 `(被引用表, 被引用列)` 是同一个值域。复合外键不算（评审 R2）。
    pub fn joins(&self) -> Result<Vec<(FacetRef, FacetRef)>, String> {
        let conn = self.probe()?;
        let tables = crate::onboard::introspect(&conn)?;
        let mut out = Vec::new();
        for t in &tables {
            for fk in &t.foreign_keys {
                if fk.columns.len() == 1 && fk.to.len() == 1 {
                    out.push((
                        FacetRef::new(&t.name, &fk.columns[0]),
                        FacetRef::new(&fk.table, &fk.to[0]),
                    ));
                }
            }
        }
        Ok(out)
    }

    /// 把一条参数化 SQL 收成合同 + 访问模式 + 实现。
    pub fn harvest(&self, name: &str, sql: &str) -> Result<Harvested, HarvestError> {
        let protocol = ProtocolId::new(format!("sqlite.{name}"))
            .map_err(|_| HarvestError::BadName(name.into()))?;
        let shape = crate::sql_shape::shape(sql, &SQLiteDialect {})?;
        // 在带白名单的连接上准备：读了没开放的列，这里就失败。
        let conn = self.query_conn().map_err(HarvestError::Prepare)?;
        let tables_meta = crate::onboard::introspect(&self.probe().map_err(HarvestError::Prepare)?)
            .map_err(HarvestError::Prepare)?;
        let stmt = conn
            .prepare(sql)
            .map_err(|e| HarvestError::Prepare(e.to_string()))?;
        if !stmt.readonly() {
            return Err(HarvestError::NotSelect);
        }

        // 要什么：每个命名参数，按解析出的"它和哪一列比较"定方面。
        let declared = |table: &str, col: &str| -> Option<(String, String)> {
            let t = tables_meta
                .iter()
                .find(|t| t.name.eq_ignore_ascii_case(table))?;
            let c = t
                .columns
                .iter()
                .find(|c| c.name.eq_ignore_ascii_case(col))?;
            Some((t.name.clone(), c.name.clone()))
        };
        let mut needs = BTreeMap::new();
        let mut params = Vec::new();
        let mut keyed_by_pk = false;
        for i in 1..=stmt.parameter_count() {
            let raw = stmt
                .parameter_name(i)
                .ok_or(HarvestError::PositionalParam)?;
            let (qualifier, column) = shape
                .params
                .get(raw)
                .ok_or_else(|| HarvestError::UnresolvedParam(raw.into()))?;
            let table = match qualifier {
                Some(q) => shape
                    .tables
                    .iter()
                    .find(|(t, a)| a.eq_ignore_ascii_case(q) || t.eq_ignore_ascii_case(q))
                    .map(|(t, _)| t.clone()),
                None => {
                    let hits: Vec<&String> = shape
                        .tables
                        .iter()
                        .map(|(t, _)| t)
                        .filter(|t| declared(t, column).is_some())
                        .collect();
                    (hits.len() == 1).then(|| hits[0].clone())
                }
            };
            let (t, c) = table
                .and_then(|t| declared(&t, column))
                .ok_or_else(|| HarvestError::UnresolvedParam(raw.into()))?;
            if shape.tables.len() == 1 {
                let meta = tables_meta.iter().find(|m| m.name == t).expect("刚找到");
                let pk: Vec<&str> = meta
                    .columns
                    .iter()
                    .filter(|c| c.primary_key)
                    .map(|c| c.name.as_str())
                    .collect();
                keyed_by_pk |= pk == [c.as_str()];
            }
            let port = raw.trim_start_matches([':', '@', '$']).to_string();
            needs.insert(port.clone(), FacetRef::new(&t, &c));
            params.push((raw.to_string(), port));
        }
        if shape.params.len() != params.len() {
            let extra = shape
                .params
                .keys()
                .find(|p| !params.iter().any(|(r, _)| r == *p))
                .cloned()
                .unwrap_or_default();
            return Err(HarvestError::UnresolvedParam(extra));
        }

        // 还什么：每个输出列。SQLite 知道它来自哪张表的哪一列；计算列记为（查询名，列名）。
        let mut gives = BTreeMap::new();
        let mut columns = Vec::new();
        for meta in stmt.columns_with_metadata() {
            let port = meta.name().to_string();
            if columns.contains(&port) {
                return Err(HarvestError::DuplicateColumn(port));
            }
            let facet = match (meta.table_name(), meta.origin_name()) {
                (Some(t), Some(c)) => FacetRef::new(t, c),
                _ => FacetRef::new(name, &port),
            };
            gives.insert(port.clone(), facet);
            columns.push(port);
        }
        drop(stmt);

        let any_array = || TypeShape::Array(Box::new(TypeShape::Any));
        let contract = Contract {
            protocol,
            interface: Interface {
                inputs: params
                    .iter()
                    .map(|(_, p)| Field::required(p, TypeShape::Any))
                    .collect(),
                outputs: columns
                    .iter()
                    .map(|c| Field::required(c, any_array()))
                    .collect(),
            },
            needs: vec![ResourceNeed {
                slot: self.slot.clone(),
                kind: self.kind.clone(),
                access: seed_core::Access::Observe,
            }],
            idempotency: Idempotency::Idempotent,
            failure_observable: true,
            errors: vec![],
            reversibility: Reversibility::default(),
            visible_to_others: false,
        };
        let pattern = AccessPattern {
            contract: contract.content_hash(),
            needs,
            gives,
            many: !keyed_by_pk,
        };
        let handler = SqliteQuery {
            opener: self.opener.clone(),
            allow: self.allow.clone(),
            sql: sql.into(),
            params,
            columns,
            slot: self.slot.clone(),
            query_digest: locator_digest(sql, &self.key),
            key: self.key.clone(),
        };
        let tables = shape
            .tables
            .iter()
            .filter_map(|(t, _)| {
                tables_meta
                    .iter()
                    .find(|m| m.name.eq_ignore_ascii_case(t))
                    .map(|m| m.name.clone())
            })
            .collect();
        Ok(Harvested {
            name: name.into(),
            contract,
            pattern,
            handler,
            tables,
        })
    }
}

// ---------- 执行 ----------

/// 一条收进来的查询的实现。
#[derive(Clone)]
pub struct SqliteQuery {
    opener: Opener,
    allow: Allow,
    sql: String,
    /// （SQL 里的参数名，端口名）。
    params: Vec<(String, String)>,
    columns: Vec<String>,
    slot: String,
    query_digest: Digest16,
    key: TraceKey,
}

/// 一次执行里，这个来源（槽位）的会话：一个开着读事务的连接。
///
/// 水位是 `PRAGMA data_version`。SQLite 只保证**同一个连接**上两次读到的值可比，所以水位带上会话的身份：
/// 同一次执行里各步可比；跨会话一律不相等，结论是"变了"——宁可多判变化，绝不把两个连接的计数误认为同一个版本。
/// 跨会话可比的全局版本（Postgres 的 LSN 之类）由将来的驱动提供；SQLite 的 WAL 帧号不经由 SQL 暴露。
struct Session {
    conn: Connection,
    allow: Arc<Mutex<Allow>>,
    nonce: String,
}

fn to_json(v: ValueRef<'_>) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
        ValueRef::Blob(b) => json!({ "$blob": hex::encode(b) }),
    }
}

fn to_sql(v: &Value) -> Result<rusqlite::types::Value, String> {
    use rusqlite::types::Value as S;
    Ok(match v {
        Value::Null => S::Null,
        Value::Bool(b) => S::Integer(*b as i64),
        Value::Number(n) => n
            .as_i64()
            .map(S::Integer)
            .unwrap_or_else(|| S::Real(n.as_f64().unwrap_or(0.0))),
        Value::String(s) => S::Text(s.clone()),
        Value::Object(o) if o.len() == 1 && o.contains_key("$blob") => S::Blob(
            hex::decode(o["$blob"].as_str().unwrap_or_default()).map_err(|e| e.to_string())?,
        ),
        other => return Err(format!("不能作为参数绑定的值：{}", kind_of(other))),
    })
}

fn kind_of(v: &Value) -> &'static str {
    match v {
        Value::Array(_) => "数组",
        Value::Object(_) => "对象",
        _ => "标量",
    }
}

impl Handler for SqliteQuery {
    fn call(&self, inputs: &Map<String, Value>, scope: &Scope) -> Result<Answer, Failure> {
        let fail = |code: &str, e: String| Failure {
            phase: Phase::Acquire,
            code: code.into(),
            message: e,
        };
        // 至多一个参数按集合输入：逐值执行、去重。
        let mut set_param: Option<(usize, Vec<Value>)> = None;
        let mut scalars: Vec<Value> = Vec::new();
        for (i, (_, port)) in self.params.iter().enumerate() {
            match inputs.get(port) {
                Some(Value::Array(vs)) if vs.len() == 1 => scalars.push(vs[0].clone()),
                Some(Value::Array(vs)) => {
                    if set_param.is_some() {
                        return Err(fail(
                            "too_many_sets",
                            format!("至多一个参数按集合输入，{port} 是第二个"),
                        ));
                    }
                    let mut uniq: Vec<Value> = Vec::new();
                    for v in vs {
                        if !uniq.contains(v) {
                            uniq.push(v.clone());
                        }
                    }
                    set_param = Some((i, uniq));
                    scalars.push(Value::Null);
                }
                Some(v) => scalars.push(v.clone()),
                None => return Err(fail("missing_input", format!("缺少输入 {port}"))),
            }
        }
        let runs: Vec<Vec<Value>> = match &set_param {
            None => vec![scalars.clone()],
            Some((i, vs)) => vs
                .iter()
                .map(|v| {
                    let mut s = scalars.clone();
                    s[*i] = v.clone();
                    s
                })
                .collect(),
        };

        // 会话按槽位（= 资源）区分：同一个资源上的各步，哪怕来自不同的 `SqliteSource`，也共享一个快照。
        let key = format!("sqlite:{}", self.slot);
        scope.with::<Session, _>(
            &key,
            || {
                // 这次执行里第一次读这个来源：开一个新连接，开一个读事务。之后各步都在这个快照上。
                let allow = Arc::new(Mutex::new(self.allow.clone()));
                let conn = harden_shared(
                    (self.opener)().map_err(|e| fail("connect", e))?,
                    allow.clone(),
                )
                .map_err(|e| fail("connect", e))?;
                conn.execute_batch("BEGIN")
                    .map_err(|e| fail("begin", e.to_string()))?;
                Ok(Session {
                    conn,
                    allow,
                    nonce: session_nonce(),
                })
            },
            |session| {
                // 换上这条查询自己的列白名单，再准备：授权器按它检查。不用语句缓存，免得沿用别的白名单下准备的语句。
                *session.allow.lock().unwrap_or_else(|e| e.into_inner()) = self.allow.clone();
                let conn = &session.conn;
                let mut stmt = conn
                    .prepare(&self.sql)
                    .map_err(|e| fail("prepare", e.to_string()))?;
                // 列名或顺序变了（`SELECT *` 后表被重建）：报漂移，绝不静默错位（评审 I4）。
                let names: Vec<String> =
                    stmt.column_names().into_iter().map(String::from).collect();
                if names != self.columns {
                    return Err(fail("schema_drift", "输出列与收进来时不一致".into()));
                }
                let mut cols: Vec<Vec<Value>> = vec![Vec::new(); self.columns.len()];
                for args in &runs {
                    for (k, ((name, _), v)) in self.params.iter().zip(args).enumerate() {
                        let idx = stmt.parameter_index(name).ok().flatten().unwrap_or(k + 1);
                        stmt.raw_bind_parameter(idx, to_sql(v).map_err(|e| fail("bind", e))?)
                            .map_err(|e| fail("bind", e.to_string()))?;
                    }
                    let mut rows = stmt.raw_query();
                    while let Some(row) = rows.next().map_err(|e| fail("query", e.to_string()))? {
                        for (j, col) in cols.iter_mut().enumerate() {
                            col.push(to_json(
                                row.get_ref(j).map_err(|e| fail("read", e.to_string()))?,
                            ));
                        }
                    }
                }
                drop(stmt);
                // 水位与查询在同一个读事务里：它就是查询看到的那个版本。
                let version: i64 = conn
                    .query_row("PRAGMA data_version", [], |r| r.get(0))
                    .map_err(|e| fail("version", e.to_string()))?;
                let outputs = self
                    .columns
                    .iter()
                    .cloned()
                    .zip(cols.into_iter().map(Value::Array))
                    .collect();
                let obs = Observation {
                    slot: self.slot.clone(),
                    target: Target::Predicate {
                        query: self.query_digest,
                        watermark: Version::Strong(locator_digest(
                            &format!("session:{}:data_version:{version}", session.nonce),
                            &self.key,
                        )),
                    },
                    consistency: Consistency::Strong,
                };
                Ok(Answer {
                    outputs,
                    receipt: Receipt {
                        observed: vec![obs],
                        changed: Default::default(),
                    },
                })
            },
        )
    }
}
