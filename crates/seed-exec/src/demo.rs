//! 演示用的三个玩具驱动：SQL 通讯录、消息关系图、照片向量库。
//!
//! 它们只是为了把"先查一处、拿着结果再查另一处"演示清楚，数据都在内存里。
//! 真实的驱动（SQLite、Postgres、图库、向量库、文件夹）实现的是同样的 `Handler`，
//! 访问模式也一样声明：给我什么，我还你什么。

use crate::atlas::{AccessPattern, Atlas, FacetRef};
use crate::exec::{Answer, Failure, Handler, Registry, Scope};
use seed_core::*;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

fn contract(protocol: &str, inputs: Vec<Field>, outputs: Vec<Field>, resource: &str) -> Contract {
    Contract {
        protocol: ProtocolId::new(protocol).unwrap(),
        interface: Interface { inputs, outputs },
        needs: vec![ResourceNeed { slot: resource.into(), kind: resource.into(), access: seed_core::Access::Observe }],
        idempotency: Idempotency::Idempotent,
        failure_observable: true,
        errors: vec![],
        // 只读合同：可逆性只对 Mutate 有意义，用缺省值。
        reversibility: Reversibility::default(),
        visible_to_others: false,
    }
}

fn strings() -> TypeShape {
    TypeShape::Array(Box::new(TypeShape::String))
}

/// 接受一个字符串或一组字符串：端口按集合进出（DataLoader 的教训）。
fn as_set(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        _ => vec![],
    }
}

fn key() -> TraceKey {
    TraceKey::new([7; 32])
}

fn d(s: &str) -> Digest16 {
    locator_digest(s, &key())
}

fn one(port: &str, v: Value) -> Map<String, Value> {
    [(port.to_string(), v)].into_iter().collect()
}

// ---------- SQL 通讯录：SELECT id FROM contacts WHERE alias IN (?) ----------

pub struct SqlContacts {
    pub rows: Vec<(String, String)>,
}

pub fn contacts_contract() -> Contract {
    contract("contacts.by_alias", vec![Field::required("alias", strings())], vec![Field::required("person_id", strings())], "sql")
}

impl Handler for SqlContacts {
    fn call(&self, inputs: &Map<String, Value>, _scope: &Scope) -> Result<Answer, Failure> {
        let aliases = as_set(inputs.get("alias"));
        let ids: Vec<String> = self.rows.iter().filter(|(a, _)| aliases.contains(a)).map(|(_, id)| id.clone()).collect();
        // 回执：一个谓词，以表的修订为水位（强版本）。查询文本只以带密钥摘要出现。
        let obs = Observation {
            slot: "sql".into(),
            target: Target::Predicate { query: d("SELECT id FROM contacts WHERE alias IN (?)"), watermark: Version::Strong(d("contacts@rev1")) },
            consistency: Consistency::Strong,
        };
        Ok(Answer { outputs: one("person_id", json!(ids)), receipt: Receipt { observed: vec![obs], changed: Default::default() } })
    }
}

// ---------- 消息关系图：(人)-[发送]->(照片) ----------

pub struct GraphMessages {
    pub sent: Vec<(String, String)>,
    pub fail: bool,
}

pub fn photos_sent_by_contract() -> Contract {
    contract("messages.photos_sent_by", vec![Field::required("person_id", strings())], vec![Field::required("photo_id", strings())], "graph")
}

impl Handler for GraphMessages {
    fn call(&self, inputs: &Map<String, Value>, _scope: &Scope) -> Result<Answer, Failure> {
        if self.fail {
            return Err(Failure { phase: Phase::Acquire, code: "unavailable".into(), message: "图库连接失败：查询 person_id=p-mom 时超时".into() });
        }
        let people = as_set(inputs.get("person_id"));
        let photos: Vec<String> = self.sent.iter().filter(|(p, _)| people.contains(p)).map(|(_, ph)| ph.clone()).collect();
        // 回执：一组结果，记下返回了哪些项（N9a F10）。
        let items = photos.iter().map(|p| (d(p), Version::Strong(d(&format!("{p}@v1"))))).collect();
        let obs = Observation { slot: "graph".into(), target: Target::Results(items), consistency: Consistency::Strong };
        Ok(Answer { outputs: one("photo_id", json!(photos)), receipt: Receipt { observed: vec![obs], changed: Default::default() } })
    }
}

// ---------- 照片向量库：按一句话给照片排序 ----------

pub struct VectorPhotos {
    pub embeddings: BTreeMap<String, [f32; 3]>,
}

pub fn rank_contract() -> Contract {
    let ranked = TypeShape::Array(Box::new(TypeShape::Object(vec![
        Field::required("id", TypeShape::String),
        Field::required("score", TypeShape::Number),
    ])));
    contract(
        "photos.rank_by_text",
        vec![Field::required("photo_id", strings()), Field::required("query", TypeShape::String)],
        vec![Field::required("ranked", ranked)],
        "vector",
    )
}

/// 玩具版的文本嵌入：只认得三个词。真实的实现是一个嵌入模型（本机，或者经人放行的远程，N10 §5.1）。
fn embed_text(q: &str) -> [f32; 3] {
    [q.contains("海") as u8 as f32, q.contains("山") as u8 as f32, q.contains("城") as u8 as f32]
}

impl Handler for VectorPhotos {
    fn call(&self, inputs: &Map<String, Value>, _scope: &Scope) -> Result<Answer, Failure> {
        let ids = as_set(inputs.get("photo_id"));
        let q = embed_text(inputs.get("query").and_then(Value::as_str).unwrap_or(""));
        let mut ranked: Vec<(String, f32)> = ids
            .iter()
            .filter_map(|id| self.embeddings.get(id).map(|e| (id.clone(), e.iter().zip(q.iter()).map(|(a, b)| a * b).sum())))
            .collect();
        ranked.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap().then_with(|| a.0.cmp(&b.0)));
        let items = ranked.iter().map(|(id, _)| (d(id), Version::Strong(d(&format!("{id}@emb1"))))).collect();
        let obs = Observation { slot: "vector".into(), target: Target::Results(items), consistency: Consistency::Eventual };
        let out: Vec<Value> = ranked.iter().map(|(id, s)| json!({ "id": id, "score": s })).collect();
        Ok(Answer { outputs: one("ranked", json!(out)), receipt: Receipt { observed: vec![obs], changed: Default::default() } })
    }
}

// ---------- 把它们放进地图和注册表 ----------

pub fn facet(thing: &str, f: &str) -> FacetRef {
    FacetRef::new(thing, f)
}

/// 一个访问模式。`many`：一次输入可能给出多行（"往回找"）。
pub fn pattern(contract: &Contract, needs: &[(&str, FacetRef)], gives: &[(&str, FacetRef)], many: bool) -> AccessPattern {
    AccessPattern {
        contract: contract.content_hash(),
        needs: needs.iter().map(|(p, f)| (p.to_string(), f.clone())).collect(),
        gives: gives.iter().map(|(p, f)| (p.to_string(), f.clone())).collect(),
        many,
    }
}

/// 三个来源各自声明访问模式。注意：没有任何一处写"先查 SQL 再查图"，链条是地图推出来的。
pub fn atlas() -> Atlas {
    let mut a = Atlas::new();
    let c = contacts_contract();
    a.declare(&c, pattern(&c, &[("alias", facet("person", "alias"))], &[("person_id", facet("person", "id"))], false));
    let g = photos_sent_by_contract();
    a.declare(&g, pattern(&g, &[("person_id", facet("person", "id"))], &[("photo_id", facet("photo", "id"))], true));
    let r = rank_contract();
    a.declare(&r, pattern(&r, &[("photo_id", facet("photo", "id")), ("query", facet("text", "query"))], &[("ranked", facet("photo", "ranked"))], false));
    a
}

pub fn registry(graph_fails: bool) -> Registry {
    let mut r = Registry::new();
    r.register(contacts_contract(), SqlContacts { rows: vec![("妈妈".into(), "p-mom".into()), ("爸爸".into(), "p-dad".into())] });
    r.register(
        photos_sent_by_contract(),
        GraphMessages {
            sent: vec![
                ("p-mom".into(), "ph-1".into()),
                ("p-mom".into(), "ph-2".into()),
                ("p-mom".into(), "ph-3".into()),
                ("p-dad".into(), "ph-9".into()),
            ],
            fail: graph_fails,
        },
    );
    r.register(
        rank_contract(),
        VectorPhotos {
            embeddings: [
                ("ph-1".to_string(), [0.1, 0.9, 0.0]), // 山
                ("ph-2".to_string(), [0.95, 0.0, 0.1]), // 海边
                ("ph-3".to_string(), [0.6, 0.1, 0.3]),  // 海边，城市
                ("ph-9".to_string(), [1.0, 0.0, 0.0]),  // 爸爸发的海边：不该出现
            ]
            .into_iter()
            .collect(),
        },
    );
    r
}
