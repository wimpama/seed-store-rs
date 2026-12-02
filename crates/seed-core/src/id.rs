//! 实体身份（架构 §2）。
//!
//! 三种实体，三种身份来源——这是"什么东西会变、什么东西不会变"的分类，不是实现细节：
//!
//! | 种类 | 例子 | 身份来源 | 会变吗 |
//! |---|---|---|---|
//! | `Content` | 合同、计划模板、实现、Trace、代码修订 | 内容哈希（自证） | 永不 |
//! | `Key` | 代码定义槽位、名字、担责者、端口、属性 | 自然键（受控命名空间） | 槽位不变，关于它的断言累积 |
//! | `Minted` | 执行、活动、故事线 | 节点 + 序号 (+ 派生路径) | 事件型，一次性 |
//!
//! ## 为什么 Key 的命名空间是封闭枚举（D25 / F1）
//!
//! 如果任何代码都能铸造任意 Key，handler 就能写出 `Key("contact:alice@x.com")`，
//! 业务数据借实体 id 进入只追加、不可擦除的事实库。封闭的命名空间 + 每个命名空间的格式校验
//! 是这条泄露路径的防线。新增命名空间是加性的修改，必须经过设计决策。
//!
//! ## 为什么 Minted 带 path（D25 / S4）
//!
//! 子执行的 id 由 (父执行, 步骤) **确定性派生**，而不是重新铸造：恢复时同一个子执行拿到同一个 id，
//! 由 id 派生的幂等键也就不变。根执行才真正铸造 (node, seq)。

use crate::hash::Hash;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// 节点身份。将来跨节点共享时区分来源；现在单节点也必须有，避免日后迁移所有 Minted id。
///
/// **约束（D37/G1）**：NodeId 由存储层在初始化时生成，是这个节点"初始密钥事件"的自证标识
/// （KERI 式：初始事件预先承诺下一把密钥，所以换钥不换身份），并且带算法标签，例如 `e1_<base32>`。
/// 不允许由人或模型随意命名。它全局可链接，所以 Minted id 不离开同一个人的花园；
/// 跨人的消息使用按关系派生的引用（成对身份）。
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NodeId(String);

impl NodeId {
    pub fn new(s: impl Into<String>) -> Result<Self, IdError> {
        let s = s.into();
        if s.is_empty() || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(IdError::BadNode(s));
        }
        Ok(NodeId(s))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for NodeId {
    type Error = IdError;
    fn try_from(s: String) -> Result<Self, IdError> {
        NodeId::new(s)
    }
}

impl From<NodeId> for String {
    fn from(n: NodeId) -> String {
        n.0
    }
}

/// 受控的 Key 命名空间。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum KeyNs {
    /// 代码定义槽位，例如 `code:seed_core::hash::Hash`。路径来自源码扫描。
    Code,
    /// 名字（可变指针），例如 `name:codec.url.encode`。
    Name,
    /// 担责者：`agent:human/<不透明id>` | `agent:model/<provider>/<model>` | `agent:program/<name>`。
    Agent,
    /// 合同成员：`member:<合同哈希>/<in|out|err>/<名>`——输入端口、输出端口、错误码。
    /// 用来挂说明性断言（端口含义、错误提示）：散文不进合同哈希，改措辞不改变合同身份（D25/S2）。
    Member,
    /// 属性（模式即数据）：`attr:<ns>/<name>`。
    Attr,
    /// 资源（链接的一端，D33）：`resource:<不透明id>`。资源是槽位，描述是修订（`ResourceDescriptor`）。
    /// id 必须不透明：仓库名、路径、主机名都可能是个人数据（A4），人能读的标签放在可擦除的资源库。
    Resource,
}

impl KeyNs {
    fn as_str(&self) -> &'static str {
        match self {
            KeyNs::Code => "code",
            KeyNs::Name => "name",
            KeyNs::Agent => "agent",
            KeyNs::Member => "member",
            KeyNs::Attr => "attr",
            KeyNs::Resource => "resource",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "code" => KeyNs::Code,
            "name" => KeyNs::Name,
            "agent" => KeyNs::Agent,
            "member" => KeyNs::Member,
            "attr" => KeyNs::Attr,
            "resource" => KeyNs::Resource,
            _ => return None,
        })
    }
}

/// 担责者种类。信任策略（架构 §6）按种类做第一层判断。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum AgentKind {
    Human,
    Model,
    Program,
}

/// 自然键：命名空间 + 路径。只能经 `Key::new` 构造（带格式校验）。
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Key {
    ns: KeyNs,
    path: String,
}

impl Key {
    pub fn new(ns: KeyNs, path: impl Into<String>) -> Result<Self, IdError> {
        let path = path.into();
        validate_key_path(ns, &path)?;
        Ok(Key { ns, path })
    }

    pub fn ns(&self) -> KeyNs {
        self.ns
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// 担责者 Key 的种类；非担责者命名空间返回 None。
    pub fn agent_kind(&self) -> Option<AgentKind> {
        if self.ns != KeyNs::Agent {
            return None;
        }
        let head = self.path.split('/').next()?;
        match head {
            "human" => Some(AgentKind::Human),
            "model" => Some(AgentKind::Model),
            "program" => Some(AgentKind::Program),
            _ => None,
        }
    }
}

fn validate_key_path(ns: KeyNs, path: &str) -> Result<(), IdError> {
    let bad = |why: &str| IdError::BadKey { ns, path: path.to_string(), why: why.to_string() };
    if path.is_empty() {
        return Err(bad("路径为空"));
    }
    if path.chars().any(|c| c.is_control()) {
        return Err(bad("含控制字符"));
    }
    match ns {
        // 代码路径来自扫描器，可能含空格（"impl Trait for Foo"）和 "::"；只禁止控制字符。
        KeyNs::Code => Ok(()),
        KeyNs::Name => {
            if path.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')) {
                Ok(())
            } else {
                Err(bad("名字只允许小写 ASCII、数字与 . _ -"))
            }
        }
        KeyNs::Agent => {
            let mut parts = path.split('/');
            let kind = parts.next().unwrap_or("");
            let rest: Vec<&str> = parts.collect();
            if rest.is_empty() || rest.iter().any(|p| p.is_empty() || p.chars().any(char::is_whitespace)) {
                return Err(bad("担责者路径形如 <kind>/<段>[/<段>]，段非空且无空白"));
            }
            match kind {
                "human" => {
                    // 人的 id 必须是不透明账号 id：一个段，且不能像邮箱。
                    // 这只是廉价的防线，不能证明"不是个人数据"；真正的约束在发号处。
                    if rest.len() != 1 || rest[0].contains('@') {
                        Err(bad("human/<不透明id>，单段且不含 @"))
                    } else {
                        Ok(())
                    }
                }
                "model" | "program" => Ok(()),
                _ => Err(bad("担责者种类只能是 human/model/program")),
            }
        }
        KeyNs::Member => {
            // member:<合同哈希>/<in|out|err>/<名>
            let mut it = path.splitn(3, '/');
            let (h, dir, name) = (it.next(), it.next(), it.next());
            match (h, dir, name) {
                (Some(h), Some("in" | "out" | "err"), Some(n)) if !n.is_empty() && h.parse::<Hash>().is_ok() => Ok(()),
                _ => Err(bad("成员路径形如 <合同哈希>/<in|out|err>/<名>")),
            }
        }
        KeyNs::Attr => match path.split_once('/') {
            Some((a, b)) if is_ident(a) && is_ident(b) => Ok(()),
            _ => Err(bad("属性形如 <ns>/<name>，两段都是小写标识符")),
        },
        KeyNs::Resource => {
            if is_opaque_id(path) {
                Ok(())
            } else {
                Err(bad("资源 id 必须不透明：1–64 个 [a-z0-9_-]，单段"))
            }
        }
    }
}

/// 不透明 id：1–64 个 `[a-z0-9_-]`，单段。
///
/// 这只是廉价的防线：`divorce-docs` 也能通过。真正的约束在发号处（由存储层铸造随机 id），
/// 与 `agent:human/<id>` 同理。
pub(crate) fn is_opaque_id(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// 小写标识符：`[a-z][a-z0-9_-]*`
pub(crate) fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// 事件型实体身份。
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Minted {
    node: NodeId,
    seq: u64,
    /// 派生路径：空 = 根；非空 = 由根按步骤 id 逐级派生（子执行）。
    path: Vec<String>,
}

impl Minted {
    pub fn root(node: NodeId, seq: u64) -> Self {
        Minted { node, seq, path: Vec::new() }
    }

    /// 由当前实体按一个段（通常是步骤 id）派生子实体。确定性：同输入同输出。
    pub fn child(&self, segment: &str) -> Result<Self, IdError> {
        validate_segment(segment)?;
        let mut path = self.path.clone();
        path.push(segment.to_string());
        Ok(Minted { node: self.node.clone(), seq: self.seq, path })
    }

    pub fn node(&self) -> &NodeId {
        &self.node
    }
    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn path(&self) -> &[String] {
        &self.path
    }
    pub fn is_root(&self) -> bool {
        self.path.is_empty()
    }
}

fn validate_segment(s: &str) -> Result<(), IdError> {
    if s.is_empty() || s.contains('/') || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(IdError::BadSegment(s.to_string()));
    }
    Ok(())
}

/// 实体身份。
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum EntityId {
    Content(Hash),
    Key(Key),
    Minted(Minted),
}

impl EntityId {
    /// 便捷构造：名字实体。
    pub fn name(path: &str) -> Result<Self, IdError> {
        Ok(EntityId::Key(Key::new(KeyNs::Name, path)?))
    }

    /// 便捷构造：担责者实体。
    pub fn agent(path: &str) -> Result<Self, IdError> {
        Ok(EntityId::Key(Key::new(KeyNs::Agent, path)?))
    }

    /// 便捷构造：属性实体。
    pub fn attr(ident: &str) -> Result<Self, IdError> {
        Ok(EntityId::Key(Key::new(KeyNs::Attr, ident)?))
    }

    /// 若是担责者，返回其种类。
    pub fn agent_kind(&self) -> Option<AgentKind> {
        match self {
            EntityId::Key(k) => k.agent_kind(),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdError {
    BadNode(String),
    BadKey { ns: KeyNs, path: String, why: String },
    BadSegment(String),
    BadText(String),
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IdError::BadNode(s) => write!(f, "节点 id 非法: {s}"),
            IdError::BadKey { ns, path, why } => write!(f, "Key {}:{} 非法: {why}", ns.as_str(), path),
            IdError::BadSegment(s) => write!(f, "派生段非法: {s}"),
            IdError::BadText(s) => write!(f, "实体 id 文本非法: {s}"),
        }
    }
}

impl std::error::Error for IdError {}

// ---- 文本形式 ----
//
// c:<hash>            内容
// k:<ns>:<path>       自然键
// m:<node>/<seq>[/<seg>...]   事件型
//
// 文本形式即序列化形式：JSON 里可读，并且与 Display 一致。

impl fmt::Display for EntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EntityId::Content(h) => write!(f, "c:{h}"),
            EntityId::Key(k) => write!(f, "k:{}:{}", k.ns.as_str(), k.path),
            EntityId::Minted(m) => {
                write!(f, "m:{}/{}", m.node.as_str(), m.seq)?;
                for seg in &m.path {
                    write!(f, "/{seg}")?;
                }
                Ok(())
            }
        }
    }
}

impl FromStr for EntityId {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, IdError> {
        let bad = || IdError::BadText(s.to_string());
        let (tag, rest) = s.split_once(':').ok_or_else(bad)?;
        match tag {
            "c" => Ok(EntityId::Content(rest.parse().map_err(|_| bad())?)),
            "k" => {
                let (ns, path) = rest.split_once(':').ok_or_else(bad)?;
                let ns = KeyNs::parse(ns).ok_or_else(bad)?;
                Ok(EntityId::Key(Key::new(ns, path)?))
            }
            "m" => {
                let mut parts = rest.split('/');
                let node = NodeId::new(parts.next().ok_or_else(bad)?)?;
                let seq: u64 = parts.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
                let mut m = Minted::root(node, seq);
                for seg in parts {
                    m = m.child(seg)?;
                }
                Ok(EntityId::Minted(m))
            }
            _ => Err(bad()),
        }
    }
}

impl Serialize for EntityId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for EntityId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}
