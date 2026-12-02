//! 值的形状：连线检查用的**可判定**类型核心（D23-8）。
//!
//! JSON Schema 是校验语言，不是类型系统——对完整 JSON Schema 判断"A 的输出能否喂给 B 的输入"不可判定
//! （oneOf、递归 $ref、pattern）。所以内部用这个可判定子集；JSON Schema 只在边界上做交换（导入时，
//! 表达不了的构造降为 `Opaque` 并让连线检查得到 `Unchecked`，I8）。
//!
//! ## Field 同时充当端口
//!
//! 合同的输入/输出端口与对象的字段结构完全相同（名字、形状、是否必需、是否敏感），所以只有一个类型。
//! 端口的**说明文字**不在这里：它是断言（挂在 `port:` Key 上），改错别字不改变合同身份（D25/S2）。

use serde::{Deserialize, Serialize};

/// 字段 / 端口。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    pub shape: TypeShape,
    /// 必需。false = 可以缺省（不是"可以为 null"——可空用 shape 表达）。
    pub required: bool,
    /// 敏感：值不得留摘要（Trace 只记种类），并按污点传播（架构 §5.4）。
    pub sensitive: bool,
    /// 声明这个端口的哪些**特征**参与"这次有什么不同"的判断和授权范围检查（C8 v2 §4.4 / §4.5）。
    ///
    /// - 空 = 不参与。高变动的字段（日期、自由文本）就应当为空，否则每次都是"新的"，又会回到审批疲劳。
    /// - 敏感端口也可以声明**粗粒度**特征（例如邮箱只取域名）：泄露得少，同时正是判断需要的信号。
    /// - 这是规范性声明，属于合同身份的一部分：规范化决定了异常检测与范围检查的结果。
    #[serde(default)]
    pub features: Vec<Normalizer>,
    /// 持有即可用（N11 §3.2、§8，用户已采纳）：签名链接、票据、一次性令牌。
    ///
    /// 与 `sensitive` 不同：敏感值（手机号）可以给模型看，只是不留摘要、按污点传播；
    /// **持有即可用的值连模型也不能看**——看见就等于拿到了权限。执行器把它封存，模型与日志只见引用，
    /// 人机通道凭人的句柄取出明文交给人；后续步骤在执行器内部拿到明文（例如用链接下载文件）。
    /// 模型需要的元数据（过期时间、指向哪个域名）由合同另设普通端口输出，不靠看凭据本身。
    ///
    /// 不按污点传播：用链接下载到的文件，内容哈希不是凭据。但计划的输出若**直接**取自这样的端口，
    /// 它也持有即可用（`PlanTemplate::derive_contract`）。缺省 false，且不进序列化：已有合同的身份不变。
    #[serde(default, skip_serializing_if = "is_false")]
    pub bearer: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl Field {
    pub fn required(name: &str, shape: TypeShape) -> Self {
        Field { name: name.into(), shape, required: true, sensitive: false, features: Vec::new(), bearer: false }
    }
    pub fn optional(name: &str, shape: TypeShape) -> Self {
        Field { name: name.into(), shape, required: false, sensitive: false, features: Vec::new(), bearer: false }
    }
    pub fn sensitive(mut self) -> Self {
        self.sensitive = true;
        self
    }
    /// 标为持有即可用。
    pub fn bearer(mut self) -> Self {
        self.bearer = true;
        self
    }
    pub fn with_feature(mut self, n: Normalizer) -> Self {
        self.features.push(n);
        self
    }
}

/// 内建的特征规范化器。**封闭集合**：规范化决定了异常检测与范围检查的结果，属于评判通道（L4 性质），
/// 所以不允许 handler 自带任意规范化逻辑。需要新的规范化器时，属于加性的设计决策。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Normalizer {
    /// 精确值（对规范 JSON 取摘要）。适合低基数的枚举、标识。
    Exact,
    /// 邮箱只取域名，小写。
    EmailDomain,
    /// URL 只取主机，小写，去掉端口。
    UrlHost,
    /// 数值只取符号与十进制量级：0、±1（[1,10)）、±2（[10,100)）……小于 1 的非零数记为 ±0。
    Magnitude,
}

impl Normalizer {
    pub fn keyword(&self) -> &'static str {
        match self {
            Normalizer::Exact => "exact",
            Normalizer::EmailDomain => "email-domain",
            Normalizer::UrlHost => "url-host",
            Normalizer::Magnitude => "magnitude",
        }
    }

    /// 规范化。值的形态不适用时返回 None（例如对数字取邮箱域名）——缺失的特征在范围检查中按"越界"处理（保守）。
    pub fn apply(&self, v: &serde_json::Value) -> Option<serde_json::Value> {
        use serde_json::Value as J;
        match self {
            Normalizer::Exact => Some(v.clone()),
            Normalizer::EmailDomain => {
                let s = v.as_str()?;
                let (_, domain) = s.rsplit_once('@')?;
                let d = domain.trim().to_ascii_lowercase();
                (!d.is_empty()).then(|| J::String(d))
            }
            Normalizer::UrlHost => {
                let s = v.as_str()?;
                let rest = s.split_once("://").map(|(_, r)| r)?;
                let authority = rest.split(['/', '?', '#']).next()?;
                let host_port = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
                let host = if host_port.starts_with('[') {
                    host_port.split(']').next().map(|h| format!("{h}]"))?
                } else {
                    host_port.split(':').next()?.to_string()
                };
                let h = host.to_ascii_lowercase();
                (!h.is_empty()).then(|| J::String(h))
            }
            Normalizer::Magnitude => {
                let x = v.as_f64()?;
                if x == 0.0 {
                    return Some(J::from(0));
                }
                let mag = if x.abs() < 1.0 { 0 } else { x.abs().log10().floor() as i64 + 1 };
                Some(J::from(if x < 0.0 { -mag } else { mag }))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TypeShape {
    /// 任意值：作为目标接受一切；作为来源无法证明任何东西。
    Any,
    Null,
    Bool,
    Integer,
    /// 任意 JSON 数字（含整数）。
    Number,
    String,
    /// 有限字符串集合。工具接口大量使用，且包含关系可判定。
    Enum(Vec<String>),
    Array(Box<TypeShape>),
    Object(Vec<Field>),
    /// 资源句柄（对象能力，I15）：值不是数据，而是对某类资源的不可伪造引用。
    Handle { kind: String },
    /// 无法用本核心表达的形状（例如导入的 oneOf、宿主语言类型）。连线检查对它只能给 Unchecked。
    Opaque { name: String },
}

/// 连线兼容性，三态（I8：无法检查 ≠ 兼容）。精确语义：
///
/// - `Compatible`：来源形状允许的**每一个**值，目标都接受。
/// - `Incompatible`：来源形状允许的值，目标**一个都不**接受（或结构上确定冲突，例如缺必需字段）。
/// - `Unchecked`：介于两者之间或无法判定——有的值可行有的不行（Number→Integer），或信息不足（Any、Opaque）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compat {
    Compatible,
    Incompatible(String),
    Unchecked(String),
}

impl Compat {
    /// 合并两个检查结果：取更坏的（Incompatible > Unchecked > Compatible）。
    pub fn and(self, other: Compat) -> Compat {
        match (self, other) {
            (Compat::Incompatible(a), _) => Compat::Incompatible(a),
            (_, Compat::Incompatible(b)) => Compat::Incompatible(b),
            (Compat::Unchecked(a), _) => Compat::Unchecked(a),
            (_, Compat::Unchecked(b)) => Compat::Unchecked(b),
            _ => Compat::Compatible,
        }
    }

    pub fn is_compatible(&self) -> bool {
        matches!(self, Compat::Compatible)
    }
}

impl TypeShape {
    /// 来源 `self` 的值能否喂给目标 `target`。
    pub fn feeds(&self, target: &TypeShape) -> Compat {
        use TypeShape::*;
        match (self, target) {
            (_, Any) => Compat::Compatible,
            (Any, _) => Compat::Unchecked("来源形状未知 (Any)".into()),
            (Opaque { name: a }, Opaque { name: b }) if a == b => Compat::Compatible,
            (Opaque { name }, _) | (_, Opaque { name }) => {
                Compat::Unchecked(format!("不透明形状 {name} 无法判定"))
            }
            (Handle { kind: a }, Handle { kind: b }) => {
                if a == b {
                    Compat::Compatible
                } else {
                    Compat::Incompatible(format!("句柄种类不同: {a} → {b}"))
                }
            }
            (Null, Null) | (Bool, Bool) | (Integer, Integer) | (Number, Number) | (String, String) => {
                Compat::Compatible
            }
            (Integer, Number) => Compat::Compatible,
            (Number, Integer) => Compat::Unchecked("数字可能不是整数".into()),
            (Enum(_), String) => Compat::Compatible,
            (String, Enum(_)) => Compat::Unchecked("任意字符串不一定在枚举内".into()),
            (Enum(src), Enum(dst)) => {
                let inside = src.iter().filter(|v| dst.contains(v)).count();
                if inside == src.len() {
                    Compat::Compatible
                } else if inside == 0 {
                    Compat::Incompatible(format!("枚举无交集: {src:?} → {dst:?}"))
                } else {
                    Compat::Unchecked(format!("枚举部分重叠: {src:?} → {dst:?}"))
                }
            }
            (Array(s), Array(t)) => s.feeds(t),
            (Object(src), Object(dst)) => object_feeds(src, dst),
            (s, t) => Compat::Incompatible(format!("形状不同: {} → {}", s.label(), t.label())),
        }
    }

    /// 形状的简短标签，用于错误信息。
    pub fn label(&self) -> &'static str {
        match self {
            TypeShape::Any => "any",
            TypeShape::Null => "null",
            TypeShape::Bool => "bool",
            TypeShape::Integer => "integer",
            TypeShape::Number => "number",
            TypeShape::String => "string",
            TypeShape::Enum(_) => "enum",
            TypeShape::Array(_) => "array",
            TypeShape::Object(_) => "object",
            TypeShape::Handle { .. } => "handle",
            TypeShape::Opaque { .. } => "opaque",
        }
    }

    /// 沿字段路径下钻；路径经过非对象形状或未声明字段时返回 Any（未知，不是错误）。
    pub fn at_path(&self, path: &[String]) -> TypeShape {
        let mut cur = self.clone();
        for seg in path {
            cur = match cur {
                TypeShape::Object(fields) => match fields.into_iter().find(|f| &f.name == seg) {
                    Some(f) => f.shape,
                    None => return TypeShape::Any,
                },
                _ => return TypeShape::Any,
            };
        }
        cur
    }

    /// 由一个具体 JSON 值推出最窄的已知形状（用于计划 Const 的形状推导）。
    /// 数组和对象只给 Any：从单个样例推出结构会过度承诺。
    pub fn of_const(v: &serde_json::Value) -> TypeShape {
        match v {
            serde_json::Value::Null => TypeShape::Null,
            serde_json::Value::Bool(_) => TypeShape::Bool,
            serde_json::Value::Number(n) if n.is_i64() || n.is_u64() => TypeShape::Integer,
            serde_json::Value::Number(_) => TypeShape::Number,
            serde_json::Value::String(_) => TypeShape::String,
            _ => TypeShape::Any,
        }
    }
}

fn object_feeds(src: &[Field], dst: &[Field]) -> Compat {
    let mut result = Compat::Compatible;
    for d in dst {
        match src.iter().find(|s| s.name == d.name) {
            None if d.required => {
                return Compat::Incompatible(format!("缺少必需字段 {}", d.name));
            }
            None => {}
            Some(s) => {
                let c = s.shape.feeds(&d.shape);
                if let Compat::Incompatible(why) = c {
                    return Compat::Incompatible(format!("字段 {}: {why}", d.name));
                }
                result = result.and(c);
                if d.required && !s.required {
                    result = result.and(Compat::Unchecked(format!("字段 {} 在来源中可缺省，目标要求必需", d.name)));
                }
            }
        }
    }
    result
}
