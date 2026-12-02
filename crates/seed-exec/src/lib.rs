//! seed-exec：执行（D45、D48）。
//!
//! - `atlas`：地图的结构层。来源声明访问模式（给我什么，我还你什么），外键与标注声明"可连接"（同一值域），
//!   地图从"想要的方面"往回推出取数链条；方面保留角色，语义上的歧义报出来，不替人选。
//! - `exec`：执行器。按链条逐步调用驱动，同一来源共用一个快照，日志进值平面，结果连同回执交给"思考"的那一方。
//!
//! 一件事 = **获取资源 → 思考 → 处理**。存储层对框架的帮助，就是让"获取资源"这一步只需要说"要什么"。

pub mod atlas;
pub mod demo;
pub mod exec;

pub use atlas::{AccessPattern, Atlas, FacetRef, RouteError, RouteOptions, Routed, Warning};
pub use exec::{consistency, Answer, ExecError, Executor, Failure, Handler, Registry, RevealError, Run, Scope, Sealed};
