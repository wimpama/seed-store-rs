//! N9a v2（D42）：证词与回执。每个测试对应对抗评审的一条反例。

use seed_core::*;
use std::collections::BTreeMap;

fn key() -> TraceKey {
    TraceKey::new([9; 32])
}

fn d(s: &str) -> Digest16 {
    locator_digest(s, &key())
}

fn item(slot: &str, name: &str, v: Version, c: Consistency) -> Observation {
    Observation { slot: slot.into(), target: Target::Item { item: d(name), version: v }, consistency: c }
}

// ---------- 版本强度（F7）：弱版本的"没变"不是"没变" ----------

#[test]
fn equal_mtimes_do_not_prove_a_file_is_unchanged() {
    // 反例（racy-git）：同一秒内写了两次，mtime + size 没变，内容变了。
    assert_eq!(Version::Weak(d("mtime=10,size=3")).check(&Version::Weak(d("mtime=10,size=3"))), Check::Recheck);
    assert_eq!(Version::Weak(d("a")).check(&Version::Weak(d("b"))), Check::Changed, "弱版本变了，一定变了");
    assert_eq!(Version::Strong(d("h1")).check(&Version::Strong(d("h1"))), Check::Holds);
    // 依据的种类变了（清单被丢弃，退回到 mtime）：两次读取不可比。
    assert_eq!(Version::Strong(d("h1")).check(&Version::Weak(d("h1"))), Check::Recheck);
}

#[test]
fn a_manifest_is_only_as_strong_as_its_weakest_entry() {
    // 反例：百万文件的清单里有一项只靠 mtime，清单却自称强版本，OCC 误判"没变"。
    let mut entries: BTreeMap<Digest16, Version> =
        [(d("a.txt"), Version::Strong(d("ha"))), (d("b.txt"), Version::Strong(d("hb")))].into_iter().collect();
    assert!(matches!(Version::compose(&entries, &key()), Version::Strong(_)));
    entries.insert(d("c.mov"), Version::Weak(d("mtime")));
    assert!(matches!(Version::compose(&entries, &key()), Version::Weak(_)));
    entries.insert(d("live"), Version::Unversioned);
    assert_eq!(Version::compose(&entries, &key()), Version::Unversioned);
}

#[test]
fn manifest_roots_are_keyed_so_private_files_cannot_be_confirmed_by_dictionary() {
    let entries: BTreeMap<Digest16, Version> = [(d("diary.txt"), Version::Strong(d("h")))].into_iter().collect();
    assert_ne!(Version::compose(&entries, &key()), Version::compose(&entries, &TraceKey::new([1; 32])));
}

#[test]
fn partial_order_versions_hold_only_on_identical_heads() {
    // CRDT：头集合相同 = 状态相同；多了一个并发头 = 变了（源端合并了它，不会拒绝）。
    let a = Version::Frontier([d("h1"), d("h2")].into_iter().collect());
    let b = Version::Frontier([d("h1"), d("h2"), d("h3")].into_iter().collect());
    assert_eq!(a.check(&a.clone()), Check::Holds);
    assert_eq!(a.check(&b), Check::Changed);
}

#[test]
fn unversionable_reads_can_never_be_confirmed() {
    assert_eq!(Version::Unversioned.check(&Version::Unversioned), Check::Unverifiable);
    assert_eq!(Version::Strong(d("x")).check(&Version::Unversioned), Check::Unverifiable);
}

// ---------- 一致性（F11）：最终一致的副本说"没变"不算数 ----------

#[test]
fn an_eventually_consistent_read_cannot_confirm_nothing_changed() {
    // 反例：Elasticsearch 的 refresh 间隔内，副本还没看到新写入，版本"没变"。
    let then = item("index", "doc1", Version::Strong(d("v1")), Consistency::Strong);
    let stale = item("index", "doc1", Version::Strong(d("v1")), Consistency::Eventual);
    assert_eq!(then.check(&stale), Check::Recheck);
    let fresh = item("index", "doc1", Version::Strong(d("v1")), Consistency::Strong);
    assert_eq!(then.check(&fresh), Check::Holds);
    // 但"变了"无论从哪条路径读到都算数。
    assert_eq!(then.check(&item("index", "doc1", Version::Strong(d("v2")), Consistency::Eventual)), Check::Changed);
}

// ---------- 检索（F10）：排名不可重复，下游依赖的是返回的项 ----------

#[test]
fn a_search_read_set_tracks_the_returned_items_not_the_ranking() {
    let hits = |pairs: &[(&str, &str)]| Observation {
        slot: "vectors".into(),
        target: Target::Results(pairs.iter().map(|(k, v)| (d(k), Version::Strong(d(v)))).collect()),
        consistency: Consistency::Strong,
    };
    let then = hits(&[("doc1", "v1"), ("doc2", "v1")]);
    // 重排、多冒出来一项：下游已经用过的 doc1、doc2 没变。
    assert_eq!(then.check(&hits(&[("doc3", "v1"), ("doc2", "v1"), ("doc1", "v1")])), Check::Holds);
    // 返回过的一项变了或者消失了：下游的依据失效。
    assert_eq!(then.check(&hits(&[("doc1", "v2"), ("doc2", "v1")])), Check::Changed);
    assert_eq!(then.check(&hits(&[("doc1", "v1")])), Check::Changed);
}

#[test]
fn reads_of_a_different_slot_or_shape_are_not_comparable() {
    let then = item("calendar", "e1", Version::Strong(d("v1")), Consistency::Strong);
    assert_eq!(then.check(&item("mail", "e1", Version::Strong(d("v1")), Consistency::Strong)), Check::Recheck);
    let pred = Observation {
        slot: "calendar".into(),
        target: Target::Predicate { query: d("e1"), watermark: Version::Strong(d("v1")) },
        consistency: Consistency::Strong,
    };
    assert_eq!(then.check(&pred), Check::Recheck);
}

// ---------- 提交意图：读集现在是证词（D39 + D42） ----------

fn intent(reads: &[(&str, Observation)]) -> CommitIntent {
    CommitIntent {
        commit: Hash::sha256(b"mail.reply"),
        implementation: Hash::sha256(b"smtp-impl"),
        bindings: Bindings::default(),
        draft: d("draft"),
        reads: reads.iter().map(|(k, o)| (k.to_string(), o.clone())).collect(),
        goal: "m:node1/7".parse().unwrap(),
        not_after: Instant(1_000),
    }
}

#[test]
fn an_approval_resting_on_a_weak_read_needs_a_strong_recheck_before_commit() {
    // 反例：草稿依据的是网盘里的一份文件，只有 mtime。批准之后文件被同秒改写。
    let weak = item("drive", "plan.docx", Version::Weak(d("mtime")), Consistency::Strong);
    let i = intent(&[("doc", weak.clone())]);
    let now: BTreeMap<_, _> = [("doc".to_string(), weak)].into_iter().collect();
    assert_eq!(i.check_reads(&now), Check::Recheck);
    assert!(!i.still_valid(&now, Instant(10)), "需要复核的读集不算成立");
    // 漏读的项同样不能当作没变。
    assert_eq!(i.check_reads(&BTreeMap::new()), Check::Recheck);
}

#[test]
fn a_commit_that_depends_on_an_unversionable_read_is_never_auto_valid() {
    let live = item("sensor", "temp", Version::Unversioned, Consistency::Strong);
    let strong = item("calendar", "e1", Version::Strong(d("v1")), Consistency::Strong);
    let i = intent(&[("t", live.clone()), ("cal", strong.clone())]);
    let now: BTreeMap<_, _> = [("t".to_string(), live), ("cal".to_string(), strong)].into_iter().collect();
    assert_eq!(i.check_reads(&now), Check::Unverifiable);
    assert!(!i.still_valid(&now, Instant(10)));
}

#[test]
fn changed_dominates_every_other_verdict() {
    assert_eq!(Check::Recheck.and(Check::Changed), Check::Changed);
    assert_eq!(Check::Unverifiable.and(Check::Changed), Check::Changed);
    assert_eq!(Check::Recheck.and(Check::Unverifiable), Check::Unverifiable);
    assert_eq!(Check::Holds.and(Check::Recheck), Check::Recheck);
}

// ---------- 回执：缓存、镜像、读集靠它失效 ----------

#[test]
fn receipts_invalidate_exactly_what_they_may_have_touched() {
    let e1 = item("calendar", "e1", Version::Strong(d("v1")), Consistency::Strong);
    let e2 = item("calendar", "e2", Version::Strong(d("v1")), Consistency::Strong);
    let pred = Observation {
        slot: "calendar".into(),
        target: Target::Predicate { query: d("this week"), watermark: Version::Strong(d("w1")) },
        consistency: Consistency::Strong,
    };
    let mut r = Receipt::default();
    r.changed.insert("calendar".into(), Changes::Known([(d("e1"), Version::Strong(d("v2")))].into_iter().collect()));
    assert!(r.may_invalidate(&e1));
    assert!(!r.may_invalidate(&e2), "改了 e1 不影响只读了 e2 的证词");
    assert!(r.may_invalidate(&pred), "谓词覆盖哪些项事先不知道：同槽位有变化就算失效");
    assert!(!r.may_invalidate(&item("mail", "e1", Version::Strong(d("v1")), Consistency::Strong)));
    // 不知道改了什么：按最坏情况，整个槽位都失效。
    r.changed.insert("calendar".into(), Changes::Unknown);
    assert!(r.may_invalidate(&e2));
    r.changed.insert("calendar".into(), Changes::None);
    assert!(!r.may_invalidate(&e1));
}
