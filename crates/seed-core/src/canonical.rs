//! 规范 JSON：内容哈希的字节基础。
//!
//! ## 采用 RFC 8785（JCS），因为它是花园的细腰（D37）
//!
//! 起初这里只要求"本系统内确定"。但内容哈希是种子之间互认身份的唯一依据（C11 §4.2）：
//! 手机、浏览器、嵌入式设备上的其他实现必须算出**逐字节相同**的结果，所以规范必须
//! 脱离 Rust 和 serde_json 的行为，能被独立实现、用测试向量核对。我们采用 RFC 8785：
//!
//! - 对象键按 **UTF-16 码元**排序（不是 UTF-8 字节序；两者在 U+E000–U+FFFF 与增补平面字符之间不同）。
//! - 无空白。
//! - 字符串：只转义 `"`、`\` 和 U+0000–U+001F。其中 \b \t \n \f \r 用短形式，其余用 `\u00xx`（小写十六进制）；
//!   其他字符一律原样输出 UTF-8。
//! - 数字：按 ES6 `Number.prototype.toString` 输出（最短往返数字 + 规定的指数格式，`-0` 输出为 `0`）。
//!   **绝对值超过 2^53 的整数被拒绝**：它们在其他实现里会被当作 IEEE 双精度数，精度丢失、哈希不一致（I-JSON）。
//!
//! 仍然不信任 `serde_json::Map` 的迭代顺序：任何 crate 打开 `preserve_order` 特性都会改变它。

use serde::Serialize;
use serde_json::Value;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalError(pub String);

impl fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "无法规范化序列化: {}", self.0)
    }
}

impl std::error::Error for CanonicalError {}

/// 把任意可序列化值转成规范字节。
pub fn canonical_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, CanonicalError> {
    let v = serde_json::to_value(value).map_err(|e| CanonicalError(e.to_string()))?;
    let mut out = Vec::new();
    write_value(&v, &mut out)?;
    Ok(out)
}

/// 规范字节的字符串形式（规范 JSON 必然是合法 UTF-8）。
pub fn canonical_string<T: Serialize + ?Sized>(value: &T) -> Result<String, CanonicalError> {
    let bytes = canonical_bytes(value)?;
    // 只由合法 UTF-8 片段拼接而成。
    Ok(String::from_utf8(bytes).expect("规范 JSON 必为 UTF-8"))
}

/// 2^53：超过它的整数无法被 IEEE 双精度精确表示。
const MAX_SAFE: u64 = 1 << 53;

fn write_value(v: &Value, out: &mut Vec<u8>) -> Result<(), CanonicalError> {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => write_number(n, out)?,
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            // 显式按 UTF-16 码元排序（RFC 8785 §3.2.3）；不信任 Map 的迭代顺序。
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push(b'{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_string(k, out);
                out.push(b':');
                write_value(&map[*k], out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// RFC 8785 §3.2.2.2 的字符串转义。
fn write_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\u{0C}' => out.extend_from_slice(b"\\f"),
            '\r' => out.extend_from_slice(b"\\r"),
            c if (c as u32) < 0x20 => out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes()),
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// RFC 8785 §3.2.2.3：按 ES6 `Number.prototype.toString` 输出。
fn write_number(n: &serde_json::Number, out: &mut Vec<u8>) -> Result<(), CanonicalError> {
    if let Some(u) = n.as_u64() {
        if u > MAX_SAFE {
            return Err(CanonicalError(format!("整数 {u} 超过 2^53，在其他实现里会丢失精度")));
        }
        out.extend_from_slice(u.to_string().as_bytes());
        return Ok(());
    }
    if let Some(i) = n.as_i64() {
        if i.unsigned_abs() > MAX_SAFE {
            return Err(CanonicalError(format!("整数 {i} 超过 2^53，在其他实现里会丢失精度")));
        }
        out.extend_from_slice(i.to_string().as_bytes());
        return Ok(());
    }
    let f = n.as_f64().ok_or_else(|| CanonicalError(format!("无法解释的数字 {n}")))?;
    out.extend_from_slice(es6_number(f).as_bytes());
    Ok(())
}

/// ES6 Number::toString（ECMA-262 §7.1.12.1）。
///
/// 最短往返数字串取自 serde_json 的输出（ryu：最短、往返、就近），这里只负责把它
/// 解析成"数字串 + 十进制指数"，再按 ES6 的规则重新排版。所以无论上游怎样排版，结果都一样。
fn es6_number(f: f64) -> String {
    if f == 0.0 {
        return "0".into(); // 包括 -0
    }
    let neg = f < 0.0;
    let s = serde_json::Number::from_f64(f.abs()).expect("有限数").to_string();
    // 拆成尾数与指数，例如 "1.5e-7"、"123.0"、"1e21"。
    let (mant, exp) = match s.find(['e', 'E']) {
        Some(p) => (&s[..p], s[p + 1..].parse::<i32>().expect("指数是整数")),
        None => (&s[..], 0),
    };
    let (int_part, frac_part) = mant.split_once('.').unwrap_or((mant, ""));
    let mut digits: String = format!("{int_part}{frac_part}");
    // 数值 = 0.digits × 10^n，n = 整数部分位数 + exp。
    let mut n = int_part.len() as i32 + exp;
    // 去掉前导零（如 "0.001" → digits "0001"）
    let lead = digits.len() - digits.trim_start_matches('0').len();
    digits.drain(..lead);
    n -= lead as i32;
    let trimmed_len = digits.trim_end_matches('0').len();
    digits.truncate(trimmed_len);
    let k = digits.len() as i32;
    let body = if k <= n && n <= 21 {
        format!("{digits}{}", "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", "0".repeat((-n) as usize))
    } else {
        let e = n - 1;
        let sign = if e >= 0 { "+" } else { "-" };
        let m = if k == 1 { digits.clone() } else { format!("{}.{}", &digits[..1], &digits[1..]) };
        format!("{m}e{sign}{}", e.abs())
    };
    if neg {
        format!("-{body}")
    } else {
        body
    }
}
