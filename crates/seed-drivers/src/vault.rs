//! 保险箱：凭据只在这里（I15、D33 A4、D47 → D48）。
//!
//! **凭据永远不进模型上下文、不进事实平面、不进日志**：
//! - `Secret` 没有 `Serialize`，`Debug` 只打印 `<redacted>`，也没有 `Display`；
//! - 保险箱从不交出秘密本身，只在一个闭包里把它**借给**连接器用一下（`lend`，只在本 crate 内可见）；
//! - 事实平面里只有 `SecretId`：一个不透明的引用。
//!
//! ## 类型挡的是什么（如实，评审 I6）
//!
//! 类型系统挡住的是**误用**：模型生成的计划、日志、序列化，都拿不到明文。它挡不住**恶意的本进程代码**——
//! 同一个进程里的代码总能读内存。对恶意代码的保证来自进程隔离与加密销毁（T7），不在这一层。
//!
//! ## 秘密只能从人那里来
//!
//! `TrustedInput` 只能凭**人的写权限句柄**构造（`from_human`）；句柄只有 L4 的 `Minter` 能铸造（D43）。
//! 模型或程序的句柄构造不了它：伪造"人的输入"要先伪造人的身份（评审 I6）。
//!
//! 这一版在内存里；落进身体时，它属于值平面，按擦除域加密，擦除时销毁密钥（T7，N10 §9 的前置条件）。

use seed_core::{AgentKind, SecretId};
use seed_store::WriteCap;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// 同一进程里先后创建的保险箱也要区分开（启动时间的精度不够）。
static VAULTS: AtomicU64 = AtomicU64::new(0);

/// 一个秘密值。
pub struct Secret(String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // 尽力抹掉内存里的明文。如实：编译器可能把这次写入当作无用而省掉，也可能早已留下副本；
        // 真正的保证来自加密销毁（T7），这里只是不让明文在堆上多留一刻。
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.iter_mut().for_each(|b| *b = 0);
        std::hint::black_box(&bytes);
    }
}

/// 要人填写的一个字段，例如用户名（可见）、密码（隐藏）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretField {
    pub name: String,
    /// 界面上是否遮挡输入。
    pub hidden: bool,
}

/// 人通过可信渠道填好的字段。
pub struct TrustedInput {
    fields: BTreeMap<String, Secret>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputError {
    /// 句柄的担责者不是人：程序或模型不能替人填写凭据。
    NotHuman,
}

impl TrustedInput {
    /// L4 的人机通道调用：出示人的写权限句柄，参数是人在界面上填写的原文。
    pub fn from_human(
        cap: &WriteCap,
        fields: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, InputError> {
        if cap.agent().agent_kind() != Some(AgentKind::Human) {
            return Err(InputError::NotHuman);
        }
        Ok(TrustedInput {
            fields: fields.into_iter().map(|(k, v)| (k, Secret(v))).collect(),
        })
    }

    pub fn field_names(&self) -> Vec<&str> {
        self.fields.keys().map(String::as_str).collect()
    }
}

impl fmt::Debug for TrustedInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustedInput")
            .field("fields", &self.field_names())
            .finish()
    }
}

/// 借给连接器看的视图：字段名 → 明文。只在 `lend` 的闭包里存在。
pub type Lent<'a> = BTreeMap<&'a str, &'a str>;

pub struct Vault {
    entries: Mutex<BTreeMap<SecretId, BTreeMap<String, Secret>>>,
    /// 引用前缀：创建时取时间与进程号，保证重启之后铸造的引用不与旧引用相撞（评审 M7）。
    epoch: String,
    next: AtomicU64,
}

impl Default for Vault {
    fn default() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Vault {
            entries: Mutex::default(),
            epoch: format!(
                "{nanos:x}-{:x}-{}",
                std::process::id(),
                VAULTS.fetch_add(1, Ordering::Relaxed)
            ),
            next: AtomicU64::new(0),
        }
    }
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.entries.lock().map(|e| e.len()).unwrap_or(0);
        write!(f, "Vault({n} entries, <redacted>)")
    }
}

impl Vault {
    pub fn new() -> Self {
        Self::default()
    }

    /// 存入一组新凭据，铸造一个新引用。换账号 = 新引用 = 新的资源修订 = 重新授权（resource.rs）。
    pub fn put(&self, input: TrustedInput) -> SecretId {
        let n = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let id = SecretId::new(format!("s-{}-{n}", self.epoch)).expect("合法的不透明 id");
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), input.fields);
        id
    }

    /// 换值，引用不变。只在本 crate 内可见：轮换要先重新探明凭据的权限（`Registration::rotate`），
    /// 不能绕过那一步直接换（评审 I7）。
    pub(crate) fn replace(&self, id: &SecretId, input: TrustedInput) -> Option<TrustedInput> {
        let mut e = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let slot = e.get_mut(id)?;
        let old = std::mem::replace(slot, input.fields);
        Some(TrustedInput { fields: old })
    }

    /// 把秘密借给 `f` 用一下。秘密不会离开这个调用。只在本 crate 内可见（评审 I6）。
    pub(crate) fn lend<R>(&self, id: &SecretId, f: impl FnOnce(&Lent<'_>) -> R) -> Option<R> {
        let e = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let fields = e.get(id)?;
        let view: Lent<'_> = fields
            .iter()
            .map(|(k, v)| (k.as_str(), v.0.as_str()))
            .collect();
        Some(f(&view))
    }

    /// 一组凭据有哪些字段（字段名不是秘密）。
    pub fn field_names(&self, id: &SecretId) -> Option<Vec<String>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).get(id).map(|f| f.keys().cloned().collect())
    }

    pub fn contains(&self, id: &SecretId) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(id)
    }

    /// 忘掉一组凭据（N10 §9）。
    pub fn erase(&self, id: &SecretId) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id)
            .is_some()
    }
}
