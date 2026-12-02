//! SQL 的形状识别：与方言无关的白名单规则，方言只是解析器的一个参数（N11 §2）。
//!
//! 规则作用于语法树，不作用于文本，所以换成 Oracle、Postgres、MySQL 只换解析器：
//! - 只收一条 `SELECT`；不收 CTE、集合运算、子查询作来源、外连接；
//! - `WHERE` 必须是 `AND` 连起来的条件；**带参数的条件只认三种**：`列 = :p`、`:p = 列`、`列 IN (:p)`；
//! - 每个参数恰好出现一次；任何别处的参数（`OR`、`NOT`、表达式、`LIMIT`、`ON` 里）都拒收。
//!
//! "别处的参数"靠**遍历整棵语法树**找出来：注释不在树里，`-- :ghost` 不是参数。
//! 识别出的参数必须等于全部参数，否则拒收。驱动拿到真实引擎后还会再核对一次参数个数。
//! 没有建模的子句（层级查询、行锁、SELECT INTO……）一律拒收：正向白名单的意思是"认得才收"。
//!
//! 解析不了的厂商语法（Oracle 的 `CONNECT BY` 等）如实报错；按 N11 §2 降级为"在真实库上 describe + 人标注"，
//! 或作为不透明合同，**开发者的 SQL 原文永远原样执行**。

use sqlparser::ast::{visit_expressions, BinaryOperator, Expr, InTarget, JoinOperator, ObjectNamePart, SelectItem, SetExpr, Statement, TableFactor};
use sqlparser::dialect::Dialect;
use sqlparser::parser::Parser;
use std::collections::BTreeMap;
use std::ops::ControlFlow;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HarvestError {
    BadName(String),
    /// 解析或准备失败（语法、表或列不存在、读了没有开放的列）。
    Prepare(String),
    /// 不是一条纯读取的 SELECT（写入、ATTACH、PRAGMA、多条语句……）。
    NotSelect,
    /// 超出白名单的写法（CTE、子查询作来源、外连接、集合运算）。
    Unsupported(String),
    /// 认不出这个参数和哪一列比较，或者它出现在白名单之外的位置。要人或冷路径来标注，不猜。
    UnresolvedParam(String),
    /// 位置参数（`?`）没有名字，无法成为端口。
    PositionalParam,
    /// 输出列重名。
    DuplicateColumn(String),
    /// 复合键的一部分：单独一列不能代表那个东西（评审 R2）。
    CompositeKey(String),
}

/// 一条查询的形状。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shape {
    /// （表名，别名）。没有别名时别名就是表名。
    pub tables: Vec<(String, String)>,
    /// 参数 → （限定名，列名）。
    pub params: BTreeMap<String, (Option<String>, String)>,
}

fn last_ident(name: &sqlparser::ast::ObjectName) -> Option<String> {
    match name.0.last()? {
        ObjectNamePart::Identifier(id) => Some(id.value.clone()),
        _ => None,
    }
}

fn column_of(e: &Expr) -> Option<(Option<String>, String)> {
    match e {
        Expr::Identifier(id) => Some((None, id.value.clone())),
        Expr::CompoundIdentifier(ids) if ids.len() == 2 => {
            Some((Some(ids[0].value.clone()), ids[1].value.clone()))
        }
        _ => None,
    }
}

fn placeholder(e: &Expr) -> Option<String> {
    match e {
        Expr::Value(v) => match &v.value {
            sqlparser::ast::Value::Placeholder(p) => Some(p.clone()),
            _ => None,
        },
        _ => None,
    }
}

fn flatten_and<'e>(e: &'e Expr, out: &mut Vec<&'e Expr>) {
    match e {
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => {
            flatten_and(left, out);
            flatten_and(right, out);
        }
        other => out.push(other),
    }
}

/// 按 `dialect` 解析，按白名单识别形状。
pub fn shape(sql: &str, dialect: &dyn Dialect) -> Result<Shape, HarvestError> {
    let stmts = Parser::parse_sql(dialect, sql).map_err(|e| HarvestError::Prepare(e.to_string()))?;
    let [Statement::Query(q)] = stmts.as_slice() else {
        return Err(HarvestError::NotSelect);
    };
    if q.with.is_some() {
        return Err(HarvestError::Unsupported("CTE".into()));
    }
    let SetExpr::Select(sel) = &*q.body else {
        return Err(HarvestError::Unsupported("集合运算或非 SELECT".into()));
    };
    // 正向白名单：没有建模的子句一律拒收，不是"不认识就放过"（N11 自审：Oracle 的 CONNECT BY 曾被放过）。
    // 允许：DISTINCT、投影、FROM / 内连接、WHERE、GROUP BY、HAVING、ORDER BY、LIMIT / FETCH。
    let unmodelled = [
        (sel.into.is_some(), "SELECT INTO（会建表写入）"),
        (!sel.connect_by.is_empty(), "层级查询（CONNECT BY）"),
        (!sel.lateral_views.is_empty(), "LATERAL VIEW"),
        (sel.prewhere.is_some(), "PREWHERE"),
        (sel.value_table_mode.is_some(), "值表模式"),
        (!sel.cluster_by.is_empty() || !sel.distribute_by.is_empty() || !sel.sort_by.is_empty(), "分布式排序子句"),
        (!q.locks.is_empty(), "行锁（FOR UPDATE）"),
        (q.for_clause.is_some(), "FOR 子句"),
        (q.settings.is_some() || q.format_clause.is_some(), "引擎设置"),
        (!q.pipe_operators.is_empty(), "管道运算"),
    ];
    if let Some((_, what)) = unmodelled.iter().find(|(hit, _)| *hit) {
        return Err(HarvestError::Unsupported((*what).into()));
    }
    let mut tables = Vec::new();
    let mut push_table = |f: &TableFactor| -> Result<(), HarvestError> {
        match f {
            TableFactor::Table {
                name,
                alias,
                args: None,
                ..
            } => {
                let t = last_ident(name).ok_or_else(|| HarvestError::Unsupported("表名".into()))?;
                let a = alias
                    .as_ref()
                    .map(|a| a.name.value.clone())
                    .unwrap_or_else(|| t.clone());
                tables.push((t, a));
                Ok(())
            }
            _ => Err(HarvestError::Unsupported("子查询或表函数作来源".into())),
        }
    };
    for twj in &sel.from {
        push_table(&twj.relation)?;
        for j in &twj.joins {
            if !matches!(
                j.join_operator,
                JoinOperator::Join(_) | JoinOperator::Inner(_)
            ) {
                return Err(HarvestError::Unsupported("外连接或其它连接".into()));
            }
            push_table(&j.relation)?;
        }
    }
    for item in &sel.projection {
        if !matches!(
            item,
            SelectItem::UnnamedExpr(_)
                | SelectItem::ExprWithAlias { .. }
                | SelectItem::Wildcard(_)
                | SelectItem::QualifiedWildcard(..)
        ) {
            return Err(HarvestError::Unsupported("投影".into()));
        }
    }
    let mut params = BTreeMap::new();
    if let Some(w) = &sel.selection {
        let mut leaves = Vec::new();
        flatten_and(w, &mut leaves);
        for leaf in leaves {
            let found = match leaf {
                Expr::BinaryOp {
                    left,
                    op: BinaryOperator::Eq,
                    right,
                } => match (
                    column_of(left),
                    placeholder(right),
                    placeholder(left),
                    column_of(right),
                ) {
                    (Some(c), Some(p), _, _) => Some((p, c)),
                    (_, _, Some(p), Some(c)) => Some((p, c)),
                    _ => None,
                },
                Expr::In {
                    expr,
                    target: InTarget::List(list),
                    negated: false,
                    ..
                } if list.len() == 1 => column_of(expr)
                    .zip(placeholder(&list[0]))
                    .map(|(c, p)| (p, c)),
                _ => None,
            };
            if let Some((p, c)) = found {
                if params.insert(p.clone(), c).is_some() {
                    // 同一个参数和两处比较：拒收（评审 P06）。
                    return Err(HarvestError::UnresolvedParam(p));
                }
            }
        }
    }
    // 全部参数：遍历整棵语法树找占位符。白名单之外的位置出现的参数，就在这里被发现。
    // 不用分词器数：Oracle 的分词器把 `:a` 切成冒号加一个词，只有解析器才认得它是占位符（N11 自审）。
    // 注释本来就不在树里。
    let mut stray: Option<HarvestError> = None;
    let _ = visit_expressions(&stmts, |e| {
        if let Some(p) = placeholder(e) {
            if p == "?" || p.trim_start_matches(['?', ':', '$', '@']).chars().all(|c| c.is_ascii_digit()) {
                stray = Some(HarvestError::PositionalParam);
                return ControlFlow::Break(());
            }
            if !params.contains_key(&p) {
                stray = Some(HarvestError::UnresolvedParam(p));
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    });
    if let Some(e) = stray {
        return Err(e);
    }
    Ok(Shape { tables, params })
}
