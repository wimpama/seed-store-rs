//! 到达层的第一块：从项目配置里**定位**资源（N11 §4.1）。
//!
//! "读项目、连上库"的第一步，是认出项目里有哪些资源、在哪、要什么凭据。
//! 到达是原子能力：同一组密钥既用于存储也用于计算（签发转写链接），嵌入服务、LLM 与对象存储走同一种"公网 + 密钥"。
//!
//! ## 两步，权限不同
//!
//! - **扫描**（`ConfigScan::scan`）不需要授权，产出只给模型看的东西：
//!   - 键名、分类（密钥 / 定位 / 命名空间 / 设置 / 隐藏）；
//!   - 定位的**到达类型**（本机路径、回环、服务名、私网、公网），而不是地址本身；
//!   - 按前缀分组的资源提议。
//!
//!   扫描**不保留任何值**，只保留文件指纹。
//! - **导入**（`import`）要**人的句柄**（放宽只能人来，I17）：程序重新读文件，核对指纹（扫描之后文件变了就拒绝），
//!   密钥直接进保险箱，模型拿到的只有引用。
//!
//! ## 默认拒绝显示
//!
//! - 只有已知安全后缀的设置（端口、开关、模型名……）且值的形状安全，才显示值。未知的键一律隐藏，列给人。
//! - URL 里的用户信息（`postgres://user:pass@host`）是密钥：导入时剥出来进保险箱，定位里不再带它。
//!
//! ## 定位相对于观察点（N11 §4 第二轮）
//!
//! `http://qdrant:6334` 是**服务名**：只在容器网络里够得着，从宿主机够不着。扫描如实标出到达类型，
//! 不把"登记成功"说成"在哪里都连得上"。
//!
//! ## 这一版没有什么（如实）
//!
//! - 只读 `.env` 形式的文件；compose 的环境覆盖与代码里的默认值（`read_env("X", "默认")`）是下一步，
//!   后者与扫 SQL 同源：从源码里收。
//! - 分组靠前缀里的家族关键词，跨组共用的凭据（例如嵌入服务用的密钥在另一个前缀下）要人指定。

use crate::vault::{TrustedInput, Vault};
use seed_core::{AgentKind, SecretId};
use seed_store::WriteCap;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

/// 从哪里够得着它。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// 本机路径（文件、SQLite、目录）。
    LocalPath,
    /// 本机回环地址。
    Loopback { port: Option<u16> },
    /// 没有点号的主机名：容器或编排网络里的服务名，从宿主机多半够不着。
    ServiceName,
    /// 私网地址或内部域名。
    PrivateNetwork,
    /// 公网。
    Internet { tls: bool },
    /// 认不出。
    Unparsed,
}

/// 一个键的分类。值只在"设置"里出现，而且只在形状安全时出现。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Class {
    Secret,
    Locator { reach: Reach, embedded_secret: bool },
    /// 命名空间（桶、集合、库名）：不是秘密，但默认不显示。
    Namespace,
    Setting { value: String },
    /// 不认识，默认隐藏，交给人。
    Hidden,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: String,
    pub class: Class,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    ObjectStore,
    VectorStore,
    Sql,
    KeyValue,
    /// 计算服务（嵌入、LLM、语音识别）：到达方式与存储相同，所以到达是原子能力。
    Compute,
    Unknown,
}

/// 一个资源提议：同一前缀下的定位、密钥、命名空间与设置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub group: String,
    pub family: Family,
    pub locators: Vec<String>,
    pub secrets: Vec<String>,
    pub namespaces: Vec<String>,
    pub settings: Vec<String>,
}

/// 扫描结果。**不含任何值**（安全的设置除外）。
#[derive(Clone)]
pub struct ConfigScan {
    path: PathBuf,
    fingerprint: [u8; 32],
    pub entries: Vec<Entry>,
    pub proposals: Vec<Proposal>,
}

impl fmt::Debug for ConfigScan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 不显示文件指纹：那是对含密钥文件的不带密钥的哈希（I7）。
        f.debug_struct("ConfigScan").field("path", &self.path).field("entries", &self.entries).field("proposals", &self.proposals).finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportError {
    /// 导入是放宽：只有人能做。
    NotHuman,
    /// 扫描之后文件变了：重新扫描，让人重新看过再导入。
    FileChanged,
    /// 只能导入密钥与定位。
    NotImportable(String),
    /// 文件里没有这个键。
    UnknownKey(String),
    Unreadable,
}

/// 一个定位。调试输出只有到达类型；明文只给连接器（程序代码），不进模型上下文。
#[derive(Clone)]
pub struct Locator {
    reach: Reach,
    value: String,
}

impl Locator {
    pub fn reach(&self) -> &Reach {
        &self.reach
    }
    /// 明文，已剥掉用户信息。只给连接器用：它会进 `register(locator)`，描述里只留带密钥的摘要。
    pub fn expose(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for Locator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Locator({:?}, <redacted>)", self.reach)
    }
}

/// 导入结果：密钥进了保险箱（一个引用，字段名就是键名），定位交给程序。
#[derive(Debug)]
pub struct Imported {
    pub secret: Option<SecretId>,
    pub locators: BTreeMap<String, Locator>,
}

// ---------- 解析 .env ----------

fn parse_env(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else { continue };
        let k = k.trim();
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let v = v.trim();
        let v = if let Some(rest) = v.strip_prefix('"') {
            rest.split('"').next().unwrap_or("").to_string()
        } else if let Some(rest) = v.strip_prefix('\'') {
            rest.split('\'').next().unwrap_or("").to_string()
        } else {
            // 不带引号时，` #` 之后是注释。
            v.split(" #").next().unwrap_or("").trim().to_string()
        };
        out.push((k.to_string(), v));
    }
    out
}

// ---------- 分类 ----------

fn is_secret_key(k: &str) -> bool {
    ["SECRET", "PASSWORD", "PASSWD", "TOKEN", "PRIVATE", "CREDENTIAL"].iter().any(|s| k.contains(s))
        || k.ends_with("_KEY")
        || k.ends_with("_KEY_ID")
        || k.ends_with("APIKEY")
        || k == "KEY"
}

const LOCATOR_SUFFIXES: [&str; 10] = ["_URL", "_URI", "_ENDPOINT", "_HOST", "_ADDR", "_ADDRESS", "_DSN", "_DIR", "_PATH", "_BIN"];
const NAMESPACE_SUFFIXES: [&str; 5] = ["_BUCKET", "_COLLECTION", "_DATABASE", "_SCHEMA", "_INDEX"];
const SETTING_SUFFIXES: [&str; 18] = [
    "_PORT", "_ENABLED", "_MODEL", "_PROVIDER", "_PROTOCOL", "_REGION", "_CPUS", "_MEMORY", "_BACKEND", "_THINKING", "_EFFORT", "_VERSION", "_MODE",
    "_LEVEL", "_PAGES", "_SCORE", "_NAME", "_TIMEOUT",
];

/// 值的形状安全：短、字符集窄、不是 URL、不像随机串。
fn safe_shape(v: &str) -> bool {
    if v.len() > 64 || v.contains("://") || !v.chars().all(|c| c.is_ascii_alphanumeric() || "._:/@+-".contains(c)) {
        return false;
    }
    // 像随机串：长、没有分隔符、字母数字混杂。
    let looks_random = v.len() >= 20 && !v.contains(['-', '.', '_', '/']) && v.chars().any(|c| c.is_ascii_digit()) && v.chars().any(|c| c.is_ascii_alphabetic());
    !looks_random
}

struct Parsed {
    reach: Reach,
    userinfo: Option<String>,
    stripped: String,
}

fn host_reach(host: &str, port: Option<u16>, tls: bool) -> Reach {
    let h = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
    let octets: Vec<u8> = h.split('.').filter_map(|p| p.parse().ok()).collect();
    let is_ip = octets.len() == 4 && h.split('.').count() == 4;
    if h == "localhost" || h == "::1" || h == "0.0.0.0" || (is_ip && octets[0] == 127) {
        Reach::Loopback { port }
    } else if is_ip && (octets[0] == 10 || (octets[0] == 192 && octets[1] == 168) || (octets[0] == 172 && (16..=31).contains(&octets[1]))) {
        Reach::PrivateNetwork
    } else if !is_ip && !h.contains('.') && !h.contains(':') {
        Reach::ServiceName
    } else if h.ends_with(".internal") || h.ends_with(".local") || h.ends_with(".lan") {
        Reach::PrivateNetwork
    } else {
        Reach::Internet { tls }
    }
}

fn parse_locator(v: &str) -> Parsed {
    let unparsed = || Parsed { reach: Reach::Unparsed, userinfo: None, stripped: v.to_string() };
    if let Some((scheme, rest)) = v.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        if scheme == "file" || scheme == "sqlite" {
            return Parsed { reach: Reach::LocalPath, userinfo: None, stripped: v.to_string() };
        }
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        let (userinfo, hostport) = match authority.rfind('@') {
            Some(i) => (Some(authority[..i].to_string()), &authority[i + 1..]),
            None => (None, authority),
        };
        if hostport.is_empty() {
            return unparsed();
        }
        let (host, port) = if hostport.starts_with('[') {
            match hostport.find(']') {
                Some(i) => (&hostport[..=i], hostport[i + 1..].strip_prefix(':').and_then(|p| p.parse().ok())),
                None => return unparsed(),
            }
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) => (h, p.parse().ok()),
                None => (hostport, None),
            }
        };
        let tls = matches!(scheme.as_str(), "https" | "wss" | "rediss" | "grpcs" | "ftps" | "amqps" | "mqtts");
        Parsed { reach: host_reach(host, port, tls), userinfo, stripped: format!("{scheme}://{hostport}{tail}") }
    } else if v.starts_with('/') || v.starts_with("./") || v.starts_with("../") || v.starts_with('~') || v.as_bytes().get(1) == Some(&b':') {
        Parsed { reach: Reach::LocalPath, userinfo: None, stripped: v.to_string() }
    } else {
        unparsed()
    }
}

fn classify(k: &str, v: &str) -> Class {
    if is_secret_key(k) {
        return Class::Secret;
    }
    if LOCATOR_SUFFIXES.iter().any(|s| k.ends_with(s)) || v.contains("://") {
        let p = parse_locator(v);
        return Class::Locator { reach: p.reach, embedded_secret: p.userinfo.is_some() };
    }
    if NAMESPACE_SUFFIXES.iter().any(|s| k.ends_with(s)) {
        return Class::Namespace;
    }
    if SETTING_SUFFIXES.iter().any(|s| k.ends_with(s)) && safe_shape(v) {
        return Class::Setting { value: v.to_string() };
    }
    Class::Hidden
}

// ---------- 分组 ----------

const FAMILIES: [(&str, Family); 27] = [
    ("OSS", Family::ObjectStore),
    ("S3", Family::ObjectStore),
    ("COS", Family::ObjectStore),
    ("MINIO", Family::ObjectStore),
    ("R2", Family::ObjectStore),
    ("QDRANT", Family::VectorStore),
    ("MILVUS", Family::VectorStore),
    ("WEAVIATE", Family::VectorStore),
    ("PINECONE", Family::VectorStore),
    ("CHROMA", Family::VectorStore),
    ("DATABASE", Family::Sql),
    ("DB", Family::Sql),
    ("POSTGRES", Family::Sql),
    ("PG", Family::Sql),
    ("MYSQL", Family::Sql),
    ("SQLITE", Family::Sql),
    ("ORACLE", Family::Sql),
    ("REDIS", Family::KeyValue),
    ("EMBEDDING", Family::Compute),
    ("LLM", Family::Compute),
    ("ASR", Family::Compute),
    ("OPENAI", Family::Compute),
    ("DEEPSEEK", Family::Compute),
    ("ARK", Family::Compute),
    ("ANTHROPIC", Family::Compute),
    ("DASHSCOPE", Family::Compute),
    ("OLLAMA", Family::Compute),
];

/// 键所属的组：第一个是家族关键词的片段；都不是就取第一个片段。
fn group_of(k: &str) -> (String, Family) {
    let parts: Vec<&str> = k.split('_').collect();
    for p in &parts {
        if let Some((_, f)) = FAMILIES.iter().find(|(name, _)| name == p) {
            return (p.to_string(), *f);
        }
    }
    (parts[0].to_string(), Family::Unknown)
}

fn scheme_family(v: &str) -> Option<Family> {
    let scheme = v.split_once("://")?.0.to_ascii_lowercase();
    Some(match scheme.as_str() {
        "postgres" | "postgresql" | "mysql" | "sqlite" | "oracle" | "mssql" => Family::Sql,
        "redis" | "rediss" => Family::KeyValue,
        "s3" => Family::ObjectStore,
        _ => return None,
    })
}

impl ConfigScan {
    /// 扫描一个 `.env` 形式的文件。不保留任何值（安全的设置除外）。
    pub fn scan(path: &Path) -> std::io::Result<Self> {
        let bytes = std::fs::read(path)?;
        let text = String::from_utf8_lossy(&bytes);
        let mut entries = Vec::new();
        let mut groups: BTreeMap<String, Proposal> = BTreeMap::new();
        for (k, v) in parse_env(&text) {
            let class = classify(&k, &v);
            let (group, mut family) = group_of(&k);
            if family == Family::Unknown {
                family = scheme_family(&v).unwrap_or(Family::Unknown);
            }
            let p = groups.entry(group.clone()).or_insert_with(|| Proposal {
                group,
                family,
                locators: vec![],
                secrets: vec![],
                namespaces: vec![],
                settings: vec![],
            });
            if p.family == Family::Unknown {
                p.family = family;
            }
            match &class {
                Class::Secret => p.secrets.push(k.clone()),
                Class::Locator { .. } => p.locators.push(k.clone()),
                Class::Namespace => p.namespaces.push(k.clone()),
                Class::Setting { .. } => p.settings.push(k.clone()),
                Class::Hidden => {}
            }
            entries.push(Entry { key: k, class });
        }
        Ok(ConfigScan { path: path.to_path_buf(), fingerprint: Sha256::digest(&bytes).into(), entries, proposals: groups.into_values().collect() })
    }

    pub fn class_of(&self, key: &str) -> Option<&Class> {
        self.entries.iter().find(|e| e.key == key).map(|e| &e.class)
    }

    pub fn proposal(&self, group: &str) -> Option<&Proposal> {
        self.proposals.iter().find(|p| p.group == group)
    }

    /// 导入这些键：密钥（含定位里剥出的用户信息）进保险箱的**一个**条目，字段名就是键名
    /// （用户信息的字段名是 `键名.userinfo`）；定位交给程序。要人的句柄；文件变了就拒绝。
    pub fn import(&self, cap: &WriteCap, vault: &Vault, keys: &[&str]) -> Result<Imported, ImportError> {
        if cap.agent().agent_kind() != Some(AgentKind::Human) {
            return Err(ImportError::NotHuman);
        }
        let bytes = std::fs::read(&self.path).map_err(|_| ImportError::Unreadable)?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != self.fingerprint {
            return Err(ImportError::FileChanged);
        }
        let values: BTreeMap<String, String> = parse_env(&String::from_utf8_lossy(&bytes)).into_iter().collect();
        let mut fields: Vec<(String, String)> = Vec::new();
        let mut locators = BTreeMap::new();
        for k in keys {
            let v = values.get(*k).ok_or_else(|| ImportError::UnknownKey(k.to_string()))?;
            match self.class_of(k) {
                Some(Class::Secret) => fields.push((k.to_string(), v.clone())),
                Some(Class::Locator { reach, .. }) => {
                    let p = parse_locator(v);
                    if let Some(u) = p.userinfo {
                        fields.push((format!("{k}.userinfo"), u));
                    }
                    locators.insert(k.to_string(), Locator { reach: reach.clone(), value: p.stripped });
                }
                _ => return Err(ImportError::NotImportable(k.to_string())),
            }
        }
        let secret = if fields.is_empty() {
            None
        } else {
            let input = TrustedInput::from_human(cap, fields).map_err(|_| ImportError::NotHuman)?;
            Some(vault.put(input))
        };
        Ok(Imported { secret, locators })
    }
}
