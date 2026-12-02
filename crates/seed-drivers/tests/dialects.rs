//! N11 §2：换成 Oracle，已经验证过的识别逻辑还能复用吗？——规则作用于语法树，方言只是解析器的参数。

use seed_drivers::sql_shape::shape;
use seed_drivers::HarvestError;
use sqlparser::dialect::{Dialect, MySqlDialect, OracleDialect, PostgreSqlDialect, SQLiteDialect};

fn params(sql: &str, d: &dyn Dialect) -> Vec<(String, Option<String>, String)> {
    shape(sql, d).unwrap_or_else(|e| panic!("{sql}: {e:?}")).params.into_iter().map(|(p, (q, c))| (p, q, c)).collect()
}

#[test]
fn the_same_rules_recognise_the_same_query_in_every_dialect() {
    let sql = "SELECT p.status FROM payments p JOIN orders o ON o.id = p.order_id WHERE p.order_id = :order_id AND o.shop = :shop";
    let expected = vec![
        (":order_id".to_string(), Some("p".to_string()), "order_id".to_string()),
        (":shop".to_string(), Some("o".to_string()), "shop".to_string()),
    ];
    for d in [&SQLiteDialect {} as &dyn Dialect, &OracleDialect {}, &PostgreSqlDialect {}, &MySqlDialect {}] {
        assert_eq!(params(sql, d), expected, "{d:?}");
    }
}

#[test]
fn oracle_specific_syntax_around_the_whitelist_is_fine() {
    let o = OracleDialect {};
    // Oracle 的分页写法与伪列：不碰参数，形状照常识别。
    assert_eq!(params("SELECT status FROM payments WHERE order_id = :oid FETCH FIRST 1 ROWS ONLY", &o).len(), 1);
    assert_eq!(params("SELECT status FROM payments WHERE order_id = :oid AND ROWNUM <= 1", &o).len(), 1);
}

#[test]
fn the_counterexamples_are_rejected_the_same_way_under_oracle() {
    let o = OracleDialect {};
    let reject = |sql: &str| shape(sql, &o).err().unwrap_or_else(|| panic!("{sql} 应当拒收"));
    assert_eq!(reject("SELECT status FROM payments WHERE order_id = :a OR order_id = :b"), HarvestError::UnresolvedParam(":a".into()));
    assert_eq!(reject("SELECT status FROM payments WHERE NOT (order_id = :a)"), HarvestError::UnresolvedParam(":a".into()));
    assert_eq!(reject("SELECT status FROM payments WHERE order_id = :a AND status = :a"), HarvestError::UnresolvedParam(":a".into()));
    assert_eq!(reject("UPDATE payments SET status = 'x' WHERE order_id = :a"), HarvestError::NotSelect);
    assert!(matches!(reject("SELECT o.id FROM orders o LEFT JOIN refunds r ON r.order_id = o.id WHERE o.id = :id"), HarvestError::Unsupported(_)));
    // 注释里的"参数"：分词器认得注释。
    assert_eq!(params("SELECT status FROM payments WHERE order_id = :id -- AND status = :ghost", &o).len(), 1);
    // 投影或表达式里的参数（白名单之外的位置）。
    assert_eq!(reject("SELECT :x AS k FROM payments WHERE order_id = :id"), HarvestError::UnresolvedParam(":x".into()));
}

#[test]
fn positional_parameters_are_reported_honestly() {
    // Postgres 原生是 `$1`，MySQL 是 `?`：没有名字，成不了端口。要从调用它的代码里把名字收进来，或由人标注。
    assert_eq!(shape("SELECT status FROM payments WHERE order_id = $1", &PostgreSqlDialect {}).err(), Some(HarvestError::PositionalParam));
    assert_eq!(shape("SELECT status FROM payments WHERE order_id = ?", &MySqlDialect {}).err(), Some(HarvestError::PositionalParam));
}

#[test]
fn unmodelled_clauses_are_refused_even_when_the_parser_can_read_them() {
    // 自审反例：sqlparser 读得懂 Oracle 的层级查询，旧的白名单只看自己认识的子句，于是把它放过了。
    // 正向白名单 = 认得才收：层级查询改变了"按键查一行"的含义，没有建模就拒收，
    // 按 N11 §2 降级为 describe + 人标注，或作为不透明合同（原文照样执行）。
    let o = OracleDialect {};
    for sql in [
        "SELECT id FROM nodes WHERE root = :r START WITH parent_id IS NULL CONNECT BY PRIOR id = parent_id",
        "SELECT status FROM payments WHERE order_id = :oid FOR UPDATE",
    ] {
        assert!(matches!(shape(sql, &o), Err(HarvestError::Unsupported(_))), "{sql}");
    }
    assert!(matches!(shape("SELECT * INTO backup FROM payments WHERE order_id = :oid", &PostgreSqlDialect {}), Err(HarvestError::Unsupported(_))));
}
