//! 执行结果三态（I4，D23-7）。
//!
//! ## 为什么是 `Outcome<T, E>` 而不是 `Result` + 另一个状态字段
//!
//! 旧的 `Invocation { result: Result<Value, String>, outcome }` 能表达非法组合（result=Ok 而 outcome=Failed）。
//! 合一之后非法状态不可表达。类型参数让两个平面各用各的形态：
//!
//! - 值库（日志）：`Outcome<serde_json::Value, Failure>`——含输出原值与 handler 的错误原文；
//! - 事实库：`Outcome<Hash /*Trace*/, FailureSummary>`——只有形状引用、阶段、**已声明**的错误码。
//!   原值与错误原文在类型上就进不来（D25/F1：错误原文常回显输入数据）。
//!
//! ## 为什么 Unconfirmed 的原因是封闭枚举
//!
//! "为什么无法确认"只有框架自己知道（中断了、合同说失败不可观测、组合部分已执行、handler 自称不确定），
//! 不需要也不应该有自由文本。handler 的原始报告放在 `detail` 里，随值平面走。

use crate::contract::{Contract, Phase};
use serde::{Deserialize, Serialize};

/// 值平面的失败报告（handler 给出）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    pub phase: Phase,
    /// handler 给出的错误码；不一定在合同里声明过。
    pub code: String,
    /// 错误原文。**只留在值库**。
    pub message: String,
}

/// 事实平面的错误码：只有合同静态声明过的码被保留，其余一律 `Undeclared`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    Declared(String),
    Undeclared,
}

/// 事实平面的失败摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureSummary {
    pub phase: Phase,
    pub code: ErrorCode,
}

impl Failure {
    pub fn summarize(&self, contract: &Contract) -> FailureSummary {
        FailureSummary {
            phase: self.phase,
            code: match contract.declared_error(&self.code) {
                Some(d) => ErrorCode::Declared(d.code.clone()),
                None => ErrorCode::Undeclared,
            },
        }
    }
}

/// 中断后为什么不能重跑。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RerunBlock {
    /// 合同非幂等。
    NonIdempotent,
    /// 合同是 Keyed，但已超过提供方保留键的时长。
    KeyExpired,
    /// 合同声称可重跑，但声明来源不可信（架构 §6）。
    UntrustedDeclaration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnconfirmedCause {
    /// 执行中断于该步骤进行中，且不能安全重跑。
    Interrupted { blocked_by: RerunBlock },
    /// Process 阶段失败，而合同声明失败不可观测（例如网络写超时）。
    UnobservableFailure,
    /// handler 自报"不确定是否已生效"。
    HandlerUncertain,
    /// 组合（计划）中已有 Mutate 步骤完成，随后失败——不能报"什么都没发生"。
    PartiallyApplied,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Outcome<T, E = Failure> {
    Succeeded(T),
    /// 确认失败：确认没有产生副作用。
    Failed(E),
    /// 无法确认是否产生了副作用。`detail`：值平面里是 handler 的原始报告（若有）。
    Unconfirmed { cause: UnconfirmedCause, detail: Option<E> },
}

/// 结果种类，用作断言中的关键字值。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OutcomeKind {
    Succeeded,
    Failed,
    Unconfirmed,
}

impl OutcomeKind {
    pub fn keyword(&self) -> &'static str {
        match self {
            OutcomeKind::Succeeded => "succeeded",
            OutcomeKind::Failed => "failed",
            OutcomeKind::Unconfirmed => "unconfirmed",
        }
    }
}

impl<T, E> Outcome<T, E> {
    pub fn kind(&self) -> OutcomeKind {
        match self {
            Outcome::Succeeded(_) => OutcomeKind::Succeeded,
            Outcome::Failed(_) => OutcomeKind::Failed,
            Outcome::Unconfirmed { .. } => OutcomeKind::Unconfirmed,
        }
    }

    pub fn is_succeeded(&self) -> bool {
        matches!(self, Outcome::Succeeded(_))
    }

    pub fn succeeded(&self) -> Option<&T> {
        match self {
            Outcome::Succeeded(t) => Some(t),
            _ => None,
        }
    }
}

impl<T> Outcome<T, Failure> {
    /// 按合同把一次 handler 失败分类为 Failed 或 Unconfirmed（取较不确定者）。
    pub fn from_failure(contract: &Contract, failure: Failure, handler_uncertain: bool) -> Self {
        if contract.failure_confirmed(failure.phase, handler_uncertain) {
            Outcome::Failed(failure)
        } else {
            let cause = if handler_uncertain {
                UnconfirmedCause::HandlerUncertain
            } else {
                UnconfirmedCause::UnobservableFailure
            };
            Outcome::Unconfirmed { cause, detail: Some(failure) }
        }
    }

    /// 投影到事实平面：成功值经 `f` 变成引用（通常是 Trace 的哈希），失败只留摘要。
    pub fn summarize<U>(&self, contract: &Contract, f: impl FnOnce(&T) -> U) -> Outcome<U, FailureSummary> {
        match self {
            Outcome::Succeeded(t) => Outcome::Succeeded(f(t)),
            Outcome::Failed(e) => Outcome::Failed(e.summarize(contract)),
            Outcome::Unconfirmed { cause, detail } => Outcome::Unconfirmed {
                cause: *cause,
                detail: detail.as_ref().map(|e| e.summarize(contract)),
            },
        }
    }
}
