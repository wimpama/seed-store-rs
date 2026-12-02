//! 值的 Trace：值平面 → 事实平面的唯一形态（I7，D23-9，D25/F1）。
//!
//! Trace 回答诊断真正需要的问题——"是否为空、类型对不对、长度多少、和上次失败时是不是同一个值"——
//! 而不保留值本身。
//!
//! ## 规则（每条都写明防的是什么）
//!
//! - **带密钥摘要**（HMAC-SHA256，取前 16 字节）。防：低熵值（是/否、手机号、金额）的普通哈希可被暴力反推。
//!   密钥是节点本地秘密；共享平面导出前去掉所有摘要（架构 §1.1）。
//! - **敏感 → Redacted**：只记 JSON 种类，不记长度、不记摘要、不记字段名。
//! - **对象只记已声明字段的名字**；未声明的键只计数。防：映射的键本身常是数据（`{"alice@x.com": 3}`）。
//!   形状为 Any 的对象因此几乎不透明——这是有意的代价。
//! - **深度上限 4、数组抽样前 3 个元素**；超出标 Truncated（I8：截断要显式）。
//! - 句柄形状的值按 Redacted 处理：句柄引用不是数据，不需要也不应该留摘要。

use crate::canonical::canonical_bytes;
use crate::hash::Content;
use crate::shape::{Field, TypeShape};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fmt;

/// 节点本地的 Trace 密钥。Debug 不输出内容。
#[derive(Clone)]
pub struct TraceKey([u8; 32]);

impl TraceKey {
    pub fn new(bytes: [u8; 32]) -> Self {
        TraceKey(bytes)
    }
}

impl fmt::Debug for TraceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TraceKey(<redacted>)")
    }
}

/// 16 字节带密钥摘要。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest16([u8; 16]);

impl fmt::Debug for Digest16 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest16({})", hex::encode(self.0))
    }
}

impl Serialize for Digest16 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(self.0))
    }
}

impl<'de> Deserialize<'de> for Digest16 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let bytes = hex::decode(&s).map_err(serde::de::Error::custom)?;
        let arr: [u8; 16] = bytes.try_into().map_err(|_| serde::de::Error::custom("摘要长度应为 16 字节"))?;
        Ok(Digest16(arr))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JsonKind {
    Null,
    Bool,
    Number,
    String,
    Array,
    Object,
}

impl JsonKind {
    pub fn of(v: &Value) -> Self {
        match v {
            Value::Null => JsonKind::Null,
            Value::Bool(_) => JsonKind::Bool,
            Value::Number(_) => JsonKind::Number,
            Value::String(_) => JsonKind::String,
            Value::Array(_) => JsonKind::Array,
            Value::Object(_) => JsonKind::Object,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValueTrace {
    Null,
    Bool { digest: Digest16 },
    Number { integer: bool, digest: Digest16 },
    String { chars: usize, digest: Digest16 },
    Array { len: usize, sample: Vec<ValueTrace> },
    Object { fields: BTreeMap<String, ValueTrace>, undeclared_keys: usize },
    Redacted { kind: JsonKind },
    Truncated { kind: JsonKind },
}

impl Content for ValueTrace {
    const KIND: &'static str = "trace";
    const SCHEMA: u32 = 1;
}

const MAX_DEPTH: usize = 4;
const SAMPLE: usize = 3;

/// 对一个值按其（期望的）形状取 Trace。
pub fn trace(value: &Value, shape: &TypeShape, sensitive: bool, key: &TraceKey) -> ValueTrace {
    trace_at(value, shape, sensitive, key, 0)
}

/// 对一个"端口集合"（合同的输入或输出对象）取 Trace：字段按端口声明处理敏感性。
pub fn trace_ports(value: &Value, ports: &[Field], key: &TraceKey) -> ValueTrace {
    trace(value, &TypeShape::Object(ports.to_vec()), false, key)
}

fn trace_at(value: &Value, shape: &TypeShape, sensitive: bool, key: &TraceKey, depth: usize) -> ValueTrace {
    let kind = JsonKind::of(value);
    if sensitive || matches!(shape, TypeShape::Handle { .. }) {
        return ValueTrace::Redacted { kind };
    }
    if depth >= MAX_DEPTH {
        return ValueTrace::Truncated { kind };
    }
    match value {
        Value::Null => ValueTrace::Null,
        Value::Bool(_) => ValueTrace::Bool { digest: keyed_digest(value, key) },
        Value::Number(n) => ValueTrace::Number { integer: n.is_i64() || n.is_u64(), digest: keyed_digest(value, key) },
        Value::String(s) => ValueTrace::String { chars: s.chars().count(), digest: keyed_digest(value, key) },
        Value::Array(items) => {
            let elem = match shape {
                TypeShape::Array(e) => e.as_ref().clone(),
                _ => TypeShape::Any,
            };
            ValueTrace::Array {
                len: items.len(),
                sample: items.iter().take(SAMPLE).map(|v| trace_at(v, &elem, false, key, depth + 1)).collect(),
            }
        }
        Value::Object(map) => {
            let declared: &[Field] = match shape {
                TypeShape::Object(fields) => fields,
                _ => &[],
            };
            let mut fields = BTreeMap::new();
            let mut undeclared = 0usize;
            for (k, v) in map {
                match declared.iter().find(|f| &f.name == k) {
                    Some(f) => {
                        fields.insert(k.clone(), trace_at(v, &f.shape, f.sensitive, key, depth + 1));
                    }
                    None => undeclared += 1,
                }
            }
            ValueTrace::Object { fields, undeclared_keys: undeclared }
        }
    }
}

/// 特征摘要：端口声明的每个特征，对其**规范化后的值**取带密钥摘要（C8 v2 §4.4）。
///
/// 键的形式是 `"<端口>/<规范化器>"`。值缺失或不适用于该规范化器的特征**不出现**在结果里——
/// 范围检查把"缺失"按越界处理（保守）。
///
/// 敏感端口也会计算：只要作者为它声明了特征，就说明这个粗粒度特征是被允许留下的信号（例如收件域名）。
pub fn feature_digests(value: &Value, ports: &[Field], key: &TraceKey) -> FeatureDigests {
    let mut out = BTreeMap::new();
    for port in ports {
        let Some(v) = value.get(&port.name) else { continue };
        for n in &port.features {
            if let Some(norm) = n.apply(v) {
                out.insert(format!("{}/{}", port.name, n.keyword()), keyed_digest(&norm, key));
            }
        }
    }
    FeatureDigests(out)
}

/// 一次调用的特征摘要集合。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FeatureDigests(pub BTreeMap<String, Digest16>);

pub(crate) fn keyed_digest(value: &Value, key: &TraceKey) -> Digest16 {
    // serde_json::Value 的规范序列化不会失败。
    let bytes = canonical_bytes(value).expect("JSON 值的规范序列化不会失败");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key.0).expect("HMAC 接受任意长度密钥");
    mac.update(&bytes);
    let out = mac.finalize().into_bytes();
    let mut d = [0u8; 16];
    d.copy_from_slice(&out[..16]);
    Digest16(d)
}

/// 资源定位明文的带密钥摘要（D33/A4）。
///
/// 加了域分隔标签：同一个字符串作为定位和作为特征（例如 `Exact` 规范化后的 `example.com`）
/// 得到不同的摘要，事实平面上无法把两者关联起来。
pub fn locator_digest(locator: &str, key: &TraceKey) -> Digest16 {
    keyed_digest(&Value::Array(vec![Value::from("resource-locator"), Value::from(locator)]), key)
}
