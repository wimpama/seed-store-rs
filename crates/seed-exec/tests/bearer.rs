//! N11 §3.2 / §8（用户已采纳）：持有即可用的值——签名链接、票据——连模型也不能看。
//!
//! 场景取自用户的知识库：存储键 → 签发链接（凭据）→ 用链接下载文件。
//! 模型要的是"文件拿到了、链接几点过期"，不是链接本身。

use seed_core::*;
use seed_exec::demo::{facet, pattern};
use seed_exec::*;
use seed_store::{Body, MemBody, ValueRead, WriteCap};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

const SECRET_SIG: &str = "sig=9f8e7d6c5b4a";

fn contract(protocol: &str, inputs: Vec<Field>, outputs: Vec<Field>) -> Contract {
    Contract {
        protocol: ProtocolId::new(protocol).unwrap(),
        interface: Interface { inputs, outputs },
        needs: vec![ResourceNeed { slot: "oss".into(), kind: "blob.oss".into(), access: seed_core::Access::Observe }],
        idempotency: Idempotency::Idempotent,
        failure_observable: true,
        errors: vec![],
        reversibility: Reversibility::default(),
        visible_to_others: false,
    }
}

/// 签发：存储键 → 链接（持有即可用）+ 过期时间（普通端口，给模型看）。
fn sign_contract() -> Contract {
    contract(
        "oss.sign",
        vec![Field::required("key", TypeShape::Any)],
        vec![Field::required("url", TypeShape::Any).bearer(), Field::required("expires_at", TypeShape::Any)],
    )
}

struct Sign;
impl Handler for Sign {
    fn call(&self, i: &Map<String, Value>, _: &Scope) -> Result<Answer, Failure> {
        let key = i["key"].as_str().unwrap_or("");
        let out = [
            ("url".to_string(), json!(format!("https://oss.example.com/{key}?{SECRET_SIG}"))),
            ("expires_at".to_string(), json!("2026-11-18T12:10:00Z")),
        ];
        Ok(Answer { outputs: out.into_iter().collect(), receipt: Receipt::default() })
    }
}

fn fetch_contract() -> Contract {
    contract(
        "http.fetch",
        vec![Field::required("url", TypeShape::Any)],
        vec![Field::required("content_hash", TypeShape::Any), Field::required("note", TypeShape::Any)],
    )
}

/// 下载：必须拿到**明文**链接才能下载。`fail` 时错误信息回显链接；`echo` 时把链接回显进普通端口。
struct Fetch {
    fail: bool,
    echo: bool,
}
impl Handler for Fetch {
    fn call(&self, i: &Map<String, Value>, _: &Scope) -> Result<Answer, Failure> {
        let fail = |code: &str, message: String| Failure { phase: Phase::Acquire, code: code.into(), message };
        let url = i["url"].as_str().ok_or_else(|| fail("bad_input", format!("拿到的不是明文链接：{}", i["url"])))?;
        if !url.contains(SECRET_SIG) {
            return Err(fail("forbidden", "签名不对".into()));
        }
        if self.fail {
            return Err(fail("timeout", format!("下载 {url} 超时")));
        }
        let note = if self.echo { format!("已下载 {url}") } else { "已下载".to_string() };
        let out = [("content_hash".to_string(), json!("sha256:abc")), ("note".to_string(), json!(note))];
        Ok(Answer { outputs: out.into_iter().collect(), receipt: Receipt::default() })
    }
}

fn atlas() -> Atlas {
    let mut a = Atlas::new();
    let s = sign_contract();
    a.declare(&s, pattern(&s, &[("key", facet("asset", "storage_key"))], &[("url", facet("link", "url")), ("expires_at", facet("link", "expires_at"))], false));
    let f = fetch_contract();
    a.declare(&f, pattern(&f, &[("url", facet("link", "url"))], &[("content_hash", facet("file", "content_hash")), ("note", facet("file", "note"))], false));
    a
}

fn registry(fail: bool, echo: bool) -> Registry {
    let mut r = Registry::new();
    r.register(sign_contract(), Sign);
    r.register(fetch_contract(), Fetch { fail, echo });
    r
}

fn caps() -> (MemBody, WriteCap, WriteCap) {
    let t = AtomicU64::new(1);
    let (b, m) = MemBody::new(NodeId::new("n").unwrap(), move || Instant(t.fetch_add(1, Ordering::SeqCst)));
    let program = m.writer(EntityId::agent("program/seed-exec").unwrap()).unwrap();
    let human = m.writer(EntityId::agent("human/owner").unwrap()).unwrap();
    (b, program, human)
}

fn run(want: FacetRef, fail: bool, echo: bool) -> (MemBody, WriteCap, Result<Run, ExecError>) {
    let have: BTreeMap<_, _> = [("k".to_string(), facet("asset", "storage_key"))].into_iter().collect();
    let plan = atlas().route(&want, &have).unwrap().plan;
    let (b, program, human) = caps();
    let reg = registry(fail, echo);
    let inputs = [("k".to_string(), json!("knowledge/doc/核物理导论.pdf"))].into_iter().collect();
    let r = Executor { body: &b, cap: &program, registry: &reg }.run_reads(&plan, inputs, 1);
    (b, human, r)
}

/// 日志全文：模型、轨迹、审计读到的都是它。
fn journal(b: &MemBody) -> String {
    b.streams()
        .unwrap()
        .iter()
        .map(|(s, _)| match b.read_values(s, 0).unwrap() {
            ValueRead::Present { entries, .. } => serde_json::to_string(&entries).unwrap(),
            _ => String::new(),
        })
        .collect()
}

#[test]
fn a_signed_link_never_reaches_the_outputs_or_the_journal_and_only_a_human_can_reveal_it() {
    let (b, human, r) = run(facet("link", "url"), false, false);
    let r = r.unwrap();
    assert_eq!(r.outputs["result"], json!({ "$sealed": 0 }));
    assert!(!format!("{:?} {:?}", r.outputs, r.sealed).contains(SECRET_SIG));
    assert!(!journal(&b).contains(SECRET_SIG), "日志里不能有链接");
    // 程序（包括模型驱动的程序）取不出来；人可以。
    let (_, program, _) = caps();
    assert_eq!(r.sealed.reveal(&program, &r.outputs["result"]), Err(RevealError::NotHuman));
    let url = r.sealed.reveal(&human, &r.outputs["result"]).unwrap();
    assert!(url.as_str().unwrap().contains(SECRET_SIG));
}

#[test]
fn the_next_step_gets_the_real_link_and_the_model_gets_the_file() {
    // 下载这一步必须拿到明文链接（Fetch 会检查签名）；日志里记的仍是引用。
    let (b, _, r) = run(facet("file", "content_hash"), false, false);
    assert_eq!(r.unwrap().outputs["result"], json!("sha256:abc"));
    let j = journal(&b);
    assert!(!j.contains(SECRET_SIG));
    assert!(j.contains("$sealed"), "日志里能看到这一步用了一个封存的值");
}

#[test]
fn metadata_the_model_needs_comes_through_ordinary_ports() {
    let (_, _, r) = run(facet("link", "expires_at"), false, false);
    assert_eq!(r.unwrap().outputs["result"], json!("2026-11-18T12:10:00Z"));
}

#[test]
fn a_failure_message_that_echoes_the_link_is_scrubbed() {
    // 反例：下载失败，错误原文是"下载 https://…?sig=… 超时"。错误会进日志，也会回到调用方。
    let (b, _, r) = run(facet("file", "content_hash"), true, false);
    let Err(ExecError::StepFailed { failure, .. }) = r else { panic!("应当失败") };
    assert!(!failure.message.contains(SECRET_SIG), "{}", failure.message);
    assert!(failure.message.contains("<sealed:0>"));
    assert!(!journal(&b).contains(SECRET_SIG));
}

#[test]
fn a_link_echoed_into_an_ordinary_port_is_scrubbed() {
    // 反例：实现把链接回显进了没标 bearer 的端口。已知的明文会被换掉（纵深防御，不是保证）。
    let (b, _, r) = run(facet("file", "note"), false, true);
    let out = r.unwrap().outputs["result"].clone();
    assert!(!out.to_string().contains(SECRET_SIG), "{out}");
    assert!(!journal(&b).contains(SECRET_SIG));
}

#[test]
fn bearer_does_not_change_existing_contract_identity_but_does_change_marked_ones() {
    // 缺省 false 不进序列化：所有已有合同的身份不变。
    assert!(!serde_json::to_string(&Field::required("x", TypeShape::Any)).unwrap().contains("bearer"));
    let marked = contract("a.b", vec![], vec![Field::required("x", TypeShape::Any).bearer()]);
    let plain = contract("a.b", vec![], vec![Field::required("x", TypeShape::Any)]);
    assert_ne!(marked.content_hash(), plain.content_hash());
}

#[test]
fn a_plan_whose_output_is_a_link_is_itself_a_bearer() {
    // 计划也是一种实现：它的输出直接取自持有即可用的端口，它的合同也要这样标，否则凭据经由计划的输出漏出去。
    let have: BTreeMap<_, _> = [("k".to_string(), facet("asset", "storage_key"))].into_iter().collect();
    let lookup = |h: &Hash| [sign_contract(), fetch_contract()].into_iter().find(|c| &c.content_hash() == h);
    let derive = |want: FacetRef| {
        let plan = atlas().route(&want, &have).unwrap().plan;
        plan.derive_contract(ProtocolId::new("kb.fetch_doc").unwrap(), &lookup).unwrap()
    };
    assert!(derive(facet("link", "url")).interface.outputs[0].bearer);
    assert!(!derive(facet("file", "content_hash")).interface.outputs[0].bearer, "下载到的文件哈希不是凭据：不按污点传播");
}
