//! 运行：cargo run -p seed-exec --example fetch_chain
//!
//! 使用者说："妈妈发给我的、和海边有关的照片。"
//! 三个来源（SQL 通讯录、消息关系图、照片向量库）各自只声明"给我什么、我还你什么"，
//! 谁先谁后没有人写，是地图推出来的。

use seed_core::*;
use seed_exec::demo::*;
use seed_exec::*;
use seed_store::{Body, MemBody, ValueRead};
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};

fn main() {
    let t = AtomicU64::new(1_763_400_000_000);
    let (body, minter) = MemBody::new(NodeId::new("phone").unwrap(), move || Instant(t.fetch_add(1, Ordering::SeqCst)));
    let cap = minter.writer(EntityId::agent("program/seed-exec").unwrap()).unwrap();

    let names = [
        (contacts_contract().content_hash(), "SQL 通讯录      contacts.by_alias"),
        (photos_sent_by_contract().content_hash(), "消息关系图      messages.photos_sent_by"),
        (rank_contract().content_hash(), "照片向量库      photos.rank_by_text"),
    ];
    let name_of = |h: &Hash| names.iter().find(|(x, _)| x == h).map(|(_, n)| *n).unwrap_or("?");

    println!("使用者：妈妈发给我的、和海边有关的照片\n");
    println!("解析成：已有 称呼=妈妈（person.alias）、描述=海边（text.query）；想要 排好序的照片（photo.ranked）\n");

    let have = [("who".to_string(), facet("person", "alias")), ("about".to_string(), facet("text", "query"))].into_iter().collect();
    let plan = atlas().route(&facet("photo", "ranked"), &have).expect("地图推得出来").plan;
    println!("地图推出的链条（计划 {}）：", plan.content_hash());
    for (i, step) in plan.topo_order().unwrap().iter().enumerate() {
        let args: Vec<String> = step
            .args
            .iter()
            .map(|(port, src)| match src {
                Source::Input { name } => format!("{port} ← 使用者的 {name}"),
                Source::Step { step, path } => format!("{port} ← {}.{}", step.as_str(), path.join(".")),
                Source::Const(v) => format!("{port} ← {v}"),
            })
            .collect();
        println!("  {}. [{}] {}   {}", i + 1, step.id.as_str(), name_of(&step.call), args.join("，"));
    }

    let reg = registry(false);
    let inputs = [("who".to_string(), json!("妈妈")), ("about".to_string(), json!("海边"))].into_iter().collect();
    let run = Executor { body: &body, cap: &cap, registry: &reg }.run(&plan, inputs).expect("执行成功");

    println!("\n结果：{}", serde_json::to_string_pretty(&run.outputs["result"]).unwrap());
    println!("\n回执（交给\"思考\"的那一方：值从哪里来、多可靠）：");
    for (step, r) in &run.receipts {
        for o in &r.observed {
            let what = match &o.target {
                Target::Item { .. } => "一项".to_string(),
                Target::Predicate { watermark, .. } => format!("一个查询，水位 {watermark:?}"),
                Target::Results(items) => format!("{} 项结果，各带版本", items.len()),
            };
            println!("  {} 读了 {}：{}，一致性 {:?}", step.as_str(), o.slot, what, o.consistency);
        }
    }
    if let ValueRead::Present { entries, .. } = body.read_values(&run.journal, 0).unwrap() {
        println!("\n日志在值平面里，共 {} 条，可以整条擦除；事实平面写入了 {} 个事务。", entries.len(), body.head().unwrap().map_or(0, |h| h.tx.0));
    }
}
