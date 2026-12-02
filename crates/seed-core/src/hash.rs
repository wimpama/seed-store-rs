//! 内容哈希与内容寻址（I14）。
//!
//! ## 设计决策
//!
//! - `Hash` 是枚举而不是裸 `[u8; 32]`：带算法标签，将来换算法（例如抗量子需求）只需加变体，
//!   旧哈希仍可解析、仍可区分。文本形式 `sha256:<hex>` 沿用老 seed_basement 的 ContentDigest 约定。
//! - 内容哈希带**域分隔**：`"seed/<kind>/v<schema>" ‖ 0x00 ‖ 规范 JSON`。字节相同但种类不同的
//!   文档（例如恰好序列化相同的计划和合同）身份不同；schema 版本进哈希，旧版本文档永不与新版本混淆（I10）。
//! - 规范化走自己的序列化器（见 `canonical`），不依赖 serde_json 的 Map 顺序。

use crate::canonical::{canonical_bytes, CanonicalError};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;

/// 内容哈希。`Ord` 让它可以做 BTreeMap 的键，排序即字节序，稳定。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Hash {
    Sha256([u8; 32]),
}

impl Hash {
    /// 对任意字节求 SHA-256。
    pub fn sha256(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Hash::Sha256(out)
    }

    /// 算法名，即文本形式的前缀。
    pub fn algorithm(&self) -> &'static str {
        match self {
            Hash::Sha256(_) => "sha256",
        }
    }

    /// 原始摘要字节。
    pub fn bytes(&self) -> &[u8] {
        match self {
            Hash::Sha256(b) => b,
        }
    }

    /// 短形式（前 12 个 hex 字符），只用于给人看的日志/界面，**不可**用作身份。
    pub fn short(&self) -> String {
        let full = hex::encode(self.bytes());
        format!("{}:{}", self.algorithm(), &full[..12])
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.algorithm(), hex::encode(self.bytes()))
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Debug 用短形式，测试失败信息可读；完整值用 Display。
        write!(f, "Hash({})", self.short())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashParseError {
    /// 缺少 `算法:` 前缀
    MissingAlgorithm(String),
    /// 不认识的算法——不猜测，直接拒绝（I8：未知就标未知）
    UnknownAlgorithm(String),
    /// hex 非法或长度不对
    BadDigest(String),
}

impl fmt::Display for HashParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HashParseError::MissingAlgorithm(s) => write!(f, "哈希缺少算法前缀: {s}"),
            HashParseError::UnknownAlgorithm(s) => write!(f, "不支持的哈希算法: {s}"),
            HashParseError::BadDigest(s) => write!(f, "哈希摘要非法: {s}"),
        }
    }
}

impl std::error::Error for HashParseError {}

impl FromStr for Hash {
    type Err = HashParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (alg, hex_part) = s
            .split_once(':')
            .ok_or_else(|| HashParseError::MissingAlgorithm(s.to_string()))?;
        match alg {
            "sha256" => {
                let bytes = hex::decode(hex_part).map_err(|_| HashParseError::BadDigest(s.to_string()))?;
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| HashParseError::BadDigest(s.to_string()))?;
                Ok(Hash::Sha256(arr))
            }
            other => Err(HashParseError::UnknownAlgorithm(other.to_string())),
        }
    }
}

// 序列化为文本形式：在 JSON 里可读，且与 Display 一致，避免两套表示。
impl Serialize for Hash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Hash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// 计算一份内容的哈希：域分隔 + 规范 JSON。
pub fn content_hash<T: Serialize>(kind: &str, schema: u32, value: &T) -> Result<Hash, CanonicalError> {
    let body = canonical_bytes(value)?;
    let mut buf = Vec::with_capacity(body.len() + kind.len() + 16);
    buf.extend_from_slice(b"seed/");
    buf.extend_from_slice(kind.as_bytes());
    buf.extend_from_slice(b"/v");
    buf.extend_from_slice(schema.to_string().as_bytes());
    buf.push(0);
    buf.extend_from_slice(&body);
    Ok(Hash::sha256(&buf))
}

/// 不可变内容（合同、实现、计划模板、Trace、代码修订……）。
///
/// - `KIND` 进入哈希的域分隔前缀，必须全局唯一、永不改名。
/// - `SCHEMA` 是该类型的结构版本；结构变化必须升版本（加性演化，I10），旧版本文档仍按旧版本解释。
/// - `normalized` 返回规范形式：哈希按规范形式计算，存储也必须存规范形式，否则"按哈希取回再校验"会失败。
///   默认是恒等；计划模板覆盖它做 α-规范化。
pub trait Content: Serialize + DeserializeOwned + Clone {
    const KIND: &'static str;
    const SCHEMA: u32;

    fn normalized(&self) -> Self {
        self.clone()
    }

    /// 内容身份。
    ///
    /// 这里使用 `expect`：本 crate 中实现 `Content` 的类型只包含字符串键的映射与有限值，
    /// 序列化不会失败；若将来某个实现违反了这一点，那是编程错误，应当立刻暴露而不是被吞掉。
    /// 可失败的版本：含有规范字节表示不了的数（例如 `Instant(u64::MAX)` 当作"永不过期"）时返回错误。
    /// 身体在入口用它，L4 内核不能因为一份合法类型的内容而崩溃。
    fn try_content_hash(&self) -> Result<Hash, CanonicalError> {
        content_hash(Self::KIND, Self::SCHEMA, &self.normalized())
    }

    fn content_hash(&self) -> Hash {
        content_hash(Self::KIND, Self::SCHEMA, &self.normalized())
            .expect("Content 类型的规范序列化不应失败（只含字符串键映射与有限值）")
    }
}
