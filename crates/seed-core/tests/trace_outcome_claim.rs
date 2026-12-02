//! Trace（I7 的形态）、Outcome（两个平面）、断言模型（信任语义）。

use seed_core::*;
use serde_json::json;
use std::collections::BTreeSet;

fn key(b: u8) -> TraceKey {
    TraceKey::new([b; 32])
}

// ---------- Trace ----------

#[test]
fn trace_never_contains_the_raw_value() {
    let ports = vec![
        Field::required("to", TypeShape::String),
        Field::required("amount", TypeShape::Integer),
        Field::optional("meta", TypeShape::Any),
    ];
    let value = json!({
        "to": "alice@x.com",
        "amount": 4200,
        "meta": {"alice@x.com": 3, "bob@y.org": 1},
        "extra_secret_field": "hunter2"
    });
    let t = trace_ports(&value, &ports, &key(1));
    let text = serde_json::to_string(&t).unwrap();
    for leaked in ["alice@x.com", "bob@y.org", "hunter2", "4200", "extra_secret_field"] {
        assert!(!text.contains(leaked), "Trace 泄露了 {leaked}: {text}");
    }
    // 诊断仍然可用：知道 to 是 11 个字符的字符串，有 1 个未声明的键
    match &t {
        ValueTrace::Object { fields, undeclared_keys } => {
            assert_eq!(*undeclared_keys, 1);
            assert!(matches!(fields["to"], ValueTrace::String { chars: 11, .. }));
            assert!(matches!(fields["amount"], ValueTrace::Number { integer: true, .. }));
            // meta 的形状是 Any：它的键（是数据！）只计数
            assert!(matches!(&fields["meta"], ValueTrace::Object { fields, undeclared_keys: 2 } if fields.is_empty()));
        }
        other => panic!("期望对象 Trace，得到 {other:?}"),
    }
}

#[test]
fn keyed_digest_supports_equality_but_depends_on_the_node_key() {
    let shape = TypeShape::String;
    let a = trace(&json!("same"), &shape, false, &key(1));
    let b = trace(&json!("same"), &shape, false, &key(1));
    let c = trace(&json!("other"), &shape, false, &key(1));
    let d = trace(&json!("same"), &shape, false, &key(2));
    assert_eq!(a, b, "同值同钥 → 同摘要：可以诊断「和上次失败时是不是同一个值」");
    assert_ne!(a, c);
    assert_ne!(a, d, "换节点密钥 → 摘要不同：没有密钥无法暴力反推低熵值");
}

#[test]
fn sensitive_values_are_redacted_entirely() {
    let ports = vec![Field::required("password", TypeShape::String).sensitive()];
    let t = trace_ports(&json!({"password": "correct horse"}), &ports, &key(1));
    match t {
        ValueTrace::Object { fields, .. } => {
            assert_eq!(fields["password"], ValueTrace::Redacted { kind: JsonKind::String }, "不记长度、不记摘要");
        }
        other => panic!("{other:?}"),
    }
    let h = trace(&json!("tok-123"), &TypeShape::Handle { kind: "secret".into() }, false, &key(1));
    assert_eq!(h, ValueTrace::Redacted { kind: JsonKind::String }, "句柄引用不是数据，不留摘要");
}

#[test]
fn deep_values_are_truncated_explicitly() {
    let deep = json!([[[[["x"]]]]]);
    let t = trace(&deep, &TypeShape::Any, false, &key(1));
    let text = serde_json::to_string(&t).unwrap();
    assert!(text.contains("Truncated"), "超出深度必须显式标注（I8）: {text}");
}

#[test]
fn array_trace_keeps_length_and_a_small_sample() {
    let t = trace(&json!([1, 2, 3, 4, 5]), &TypeShape::Array(Box::new(TypeShape::Integer)), false, &key(1));
    match t {
        ValueTrace::Array { len, sample } => {
            assert_eq!(len, 5);
            assert_eq!(sample.len(), 3);
        }
        other => panic!("{other:?}"),
    }
}

// ---------- Outcome ----------

fn write_contract(failure_observable: bool) -> Contract {
    Contract {
        protocol: ProtocolId::new("mail.send").unwrap(),
        interface: Interface { inputs: vec![], outputs: vec![] },
        needs: vec![ResourceNeed { slot: "smtp".into(), kind: "net.smtp".into(), access: Access::Mutate }],
        idempotency: Idempotency::NonIdempotent,
        failure_observable,
        errors: vec![ErrorDecl { code: "bad_address".into(), phase: Phase::Judge }],
        reversibility: Reversibility::Irreversible,
        visible_to_others: true,
    }
}

#[test]
fn failures_are_classified_by_phase_and_contract() {
    let c = write_contract(false);
    let judge = Failure { phase: Phase::Judge, code: "bad_address".into(), message: "invalid: alice@".into() };
    assert!(matches!(Outcome::<()>::from_failure(&c, judge, false), Outcome::Failed(_)), "Judge 失败 = 确认没发生");
    let process = Failure { phase: Phase::Process, code: "timeout".into(), message: "smtp timeout".into() };
    match Outcome::<()>::from_failure(&c, process, false) {
        Outcome::Unconfirmed { cause: UnconfirmedCause::UnobservableFailure, detail: Some(d) } => {
            assert_eq!(d.message, "smtp timeout", "值平面保留原始报告，供当前任务修复使用");
        }
        other => panic!("{other:?}"),
    }
    let c_obs = write_contract(true);
    let process2 = Failure { phase: Phase::Process, code: "x".into(), message: "y".into() };
    assert!(matches!(
        Outcome::<()>::from_failure(&c_obs, process2, true),
        Outcome::Unconfirmed { cause: UnconfirmedCause::HandlerUncertain, .. }
    ));
}

#[test]
fn fact_plane_summary_drops_messages_and_undeclared_codes() {
    // F1：handler 的错误原文常回显输入（"invalid email alice@x.com"）；错误码也可能被滥用来携带数据。
    let c = write_contract(true);
    let declared: Outcome<serde_json::Value> =
        Outcome::Failed(Failure { phase: Phase::Judge, code: "bad_address".into(), message: "invalid alice@x.com".into() });
    let s = declared.summarize(&c, |_| Hash::sha256(b"t"));
    assert_eq!(s, Outcome::Failed(FailureSummary { phase: Phase::Judge, code: ErrorCode::Declared("bad_address".into()) }));
    let sneaky: Outcome<serde_json::Value> =
        Outcome::Failed(Failure { phase: Phase::Process, code: "alice@x.com".into(), message: "".into() });
    let s2 = sneaky.summarize(&c, |_| Hash::sha256(b"t"));
    assert_eq!(s2, Outcome::Failed(FailureSummary { phase: Phase::Process, code: ErrorCode::Undeclared }));
    assert!(!serde_json::to_string(&s2).unwrap().contains("alice"));
}

#[test]
fn outcome_kind_keywords_are_stable() {
    // 这些关键字会进入只追加的事实库，改名等于破坏历史。
    assert_eq!(OutcomeKind::Succeeded.keyword(), "succeeded");
    assert_eq!(OutcomeKind::Failed.keyword(), "failed");
    assert_eq!(OutcomeKind::Unconfirmed.keyword(), "unconfirmed");
}

// ---------- 断言模型 ----------

#[test]
fn attribute_write_policy_is_enforceable_by_agent_kind() {
    let verify = AttrDef {
        ident: AttrId::new("verify/verdict").unwrap(),
        value_type: ValueType::Kw,
        cardinality: Cardinality::One,
        writable_by: WritePolicy::Kinds([AgentKind::Human, AgentKind::Program].into_iter().collect::<BTreeSet<_>>()),
        doc: "对某次执行的验收结论".into(),
        transitions: None,
    };
    assert!(verify.permits(&EntityId::agent("human/u1").unwrap()));
    assert!(verify.permits(&EntityId::agent("program/verifier").unwrap()));
    assert!(!verify.permits(&EntityId::agent("model/anthropic/claude-opus-5-5").unwrap()), "模型不能直接写验收结论");
    assert!(!verify.permits(&EntityId::name("x").unwrap()), "非担责者实体不能写");
    assert!(verify.accepts(&Value::Kw(Keyword::new("verified").unwrap())));
    assert!(!verify.accepts(&Value::Str("verified".into())), "值类型必须匹配");
}

#[test]
fn attr_ids_and_keywords_are_validated() {
    assert!(AttrId::new("exec/outcome").is_ok());
    assert_eq!(AttrId::new("exec/outcome").unwrap().namespace(), "exec");
    assert!(AttrId::new("Exec/Outcome").is_err());
    assert!(AttrId::new("outcome").is_err());
    assert!(Keyword::new("succeeded").is_ok());
    assert!(Keyword::new("has space").is_err());
    let e = AttrId::new("exec/outcome").unwrap().entity();
    assert_eq!(e.to_string(), "k:attr:exec/outcome", "属性本身是实体（模式即数据）");
}

#[test]
fn tx_draft_has_no_agent_field() {
    // S1：担责者由存储按权限句柄填写。草稿序列化后不应出现 agent——调用方无从伪造。
    let draft = TxDraft::default();
    let text = serde_json::to_string(&draft).unwrap();
    assert!(!text.contains("agent"), "{text}");
}
