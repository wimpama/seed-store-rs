//! 规范 JSON = RFC 8785（JCS）。这些向量是其他实现（手机、浏览器、嵌入式）对齐细腰的依据（D37）。

use seed_core::canonical::{canonical_bytes, canonical_string};
use serde_json::{json, Value};

fn num(bits: u64) -> String {
    canonical_string(&Value::from(f64::from_bits(bits))).unwrap()
}

#[test]
fn numbers_follow_es6_serialization_rfc8785_appendix_b() {
    let vectors: &[(u64, &str)] = &[
        (0x0000000000000000, "0"),
        (0x8000000000000000, "0"),
        (0x0000000000000001, "5e-324"),
        (0x8000000000000001, "-5e-324"),
        (0x7fefffffffffffff, "1.7976931348623157e+308"),
        (0xffefffffffffffff, "-1.7976931348623157e+308"),
        (0x4340000000000000, "9007199254740992"),
        (0xc340000000000000, "-9007199254740992"),
        (0x4430000000000000, "295147905179352830000"),
        (0x44b52d02c7e14af5, "9.999999999999997e+22"),
        (0x44b52d02c7e14af6, "1e+23"),
        (0x44b52d02c7e14af7, "1.0000000000000001e+23"),
        (0x444b1ae4d6e2ef4e, "999999999999999700000"),
        (0x444b1ae4d6e2ef4f, "999999999999999900000"),
        (0x444b1ae4d6e2ef50, "1e+21"),
        (0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"),
        (0x3eb0c6f7a0b5ed8d, "0.000001"),
        (0x41b3de4355555553, "333333333.3333332"),
        (0x41b3de4355555554, "333333333.33333325"),
        (0x41b3de4355555555, "333333333.3333333"),
        (0x41b3de4355555556, "333333333.3333334"),
        (0x41b3de4355555557, "333333333.33333343"),
        (0xbecbf647612f3696, "-0.0000033333333333333333"),
        (0x43143ff3c1cb0959, "1424953923781206.2"),
    ];
    for (bits, want) in vectors {
        assert_eq!(num(*bits), *want, "IEEE {bits:016x}");
    }
    assert_eq!(canonical_string(&json!(1.0)).unwrap(), "1", "ES6 不写多余的 .0");
    assert_eq!(canonical_string(&json!(0.5)).unwrap(), "0.5");
}

#[test]
fn integers_beyond_2_pow_53_are_rejected() {
    assert_eq!(canonical_string(&json!(9007199254740992u64)).unwrap(), "9007199254740992");
    assert!(canonical_bytes(&json!(9007199254740993u64)).is_err(), "其他实现会把它当作双精度数，精度丢失");
    assert!(canonical_bytes(&json!(-9007199254740993i64)).is_err());
}

#[test]
fn keys_sort_by_utf16_code_units_not_utf8_bytes() {
    // U+E000 的 UTF-8 是 EE 80 80，U+1F600 是 F0 9F 98 80：按字节序 U+E000 在前。
    // 按 UTF-16，U+1F600 是代理对 D83D DE00 < E000：😀 在前。RFC 8785 要求后者。
    let v = json!({"\u{E000}": 1, "\u{1F600}": 2, "a": 3});
    assert_eq!(canonical_string(&v).unwrap(), "{\"a\":3,\"\u{1F600}\":2,\"\u{E000}\":1}");
}

#[test]
fn strings_escape_only_what_rfc8785_requires() {
    let v = json!("q\"b\\\u{8}\t\n\u{c}\r\u{1}\u{1f}\u{7f}\u{2028}é");
    assert_eq!(
        canonical_string(&v).unwrap(),
        "\"q\\\"b\\\\\\b\\t\\n\\f\\r\\u0001\\u001f\u{7f}\u{2028}é\"",
        "DEL、U+2028 与非 ASCII 原样输出；其余控制字符用小写 \\u00xx"
    );
}
