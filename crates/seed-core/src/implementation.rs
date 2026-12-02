//! 实现：合同的兑现者（架构 §3）。
//!
//! 步骤调用的是**合同**，执行时选定实现并记入日志（StepStarted 记录所选实现，恢复时不得更换，D25/S3）。
//! 同一合同的多个实现彼此竞争，由证据挑选——合同是生态位，实现是物种。
//!
//! ## 原生实现的身份为什么取整个 crate 的源码哈希（D25/S3）
//!
//! Unison 能按语法树传递哈希，所以改 helper 会改变调用者的哈希。原生 Rust 做不到这一点（没有完整调用图）。
//! 若只取 handler 函数本身的源码哈希，改了 helper 实现身份不变——证据与 Pure 记忆化都会悄悄过期。
//! 取整个 crate 源码树的哈希：保守但正确；代价是证据碎片化，由 `impl/revises` 谱系按折扣继承缓解。

use crate::hash::{Content, Hash};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImplBody {
    /// 进程内 Rust 函数。声明（资源需求、幂等性）**无法被执行器强制**，属于作者声明（架构 §6）。
    Native {
        crate_name: String,
        /// 整个 crate 源码树的内容哈希。
        crate_source: Hash,
        /// 注册表中的符号名。
        symbol: String,
    },
    /// MCP 服务器上的工具。声明一律视为不可信（MCP 规范自己也这么说，S2），闸门按 `Contract::worst_case` 判断。
    ///
    /// - `server`：通道槽位名（D37/R10）。MCP 服务器是一个资源，**执行时**才绑定到具体修订；
    ///   可发布的内容里不能写死本地资源 id，否则别的种子无法复用，还会泄露本地 id。
    /// - `schema`：导入时该工具的 schema + 描述（`Document`）的哈希。**它进入实现身份**：
    ///   服务器升级改了工具（rug pull），身份就变了，旧证据不再延续（I14，A2）。
    ///   诚实的局限：schema 不变而服务端行为变了，这里识别不出来，只能靠证据衰退与抽查回路发现。
    Mcp { server: String, tool: String, schema: Hash },
    /// 沙箱模块。资源访问由沙箱强制，声明可信度最高。
    Wasm { module: Hash },
    /// 计划：由其他合同组成的链条（I11：原子与链条对调用方同构）。
    Plan { plan: Hash },
    /// 由模型执行的规程（C6 洞察 1，ARISE 2026）：`spec` 是规程文档（`Document`）的哈希，
    /// 由**一次隔离的模型调用**按合同签名执行，这次调用看不到调用方的历史。
    ///
    /// **模型不进入身份**：模型是可替换的齿轮，在执行时选定，并和实现一起记入执行记录。
    /// 这样，"同一规程在更小的模型上也能达标"才可以被测量（H6：齿轮变小）。
    ///
    /// `model`：模型提供方的通道槽位名（D37/R4）。提供方是一个资源：云端提供方意味着输入被披露给它，
    /// 本地模型则没有披露。这由绑定的资源决定，不由实现种类决定。
    Prompted { spec: Hash, model: String },
    /// 另一颗种子上、同一个合同的实现（C11 §4.2）。`peer` 是通道槽位名，执行时绑定到对端种子这个资源。
    /// 对端的声明是证词：闸门按 `Contract::worst_case` 判断；输入被披露给对端，输出带数据污点（I19）。
    Remote { peer: String },
    /// 人：审批、录入、判断。人也是一个齿轮（架构 §10，运行时推迟实现）。
    Human { role: String },
    /// 命令行程序（D34/D35）：已安装的开发工具（git、kubectl）、Skill 里的脚本。
    ///
    /// - `program`：通道槽位名。程序本身是一个资源（它在哪台设备上、哪个路径），执行时绑定。
    /// - `binary`：导入时程序文件的内容哈希，**进入实现身份**：程序升级 = 新实现，旧证据不延续
    ///   （与 MCP 固定 schema 同理，A2）。可以经 `impl/revises` 谱系按折扣继承。
    /// - `args`：按 argv 数组传递，**永不经过 shell**，所以不存在 shell 注入。
    ///
    /// 声明不被强制（CLI 从环境与文件读凭据，A3 的"可见"级），闸门按 `Contract::worst_case` 判断。
    Command { program: String, binary: Hash, args: Vec<ArgPart> },
}

/// 实现种类自带的通道（D37）：实现经由它到达外部。种类由实现种类决定，槽位名由实现给出。
impl ImplBody {
    pub fn conduit(&self) -> Option<(&str, &'static str)> {
        match self {
            ImplBody::Mcp { server, .. } => Some((server, "mcp.server")),
            ImplBody::Prompted { model, .. } => Some((model, "model.chat")),
            ImplBody::Remote { peer } => Some((peer, "peer.seed")),
            ImplBody::Command { program, .. } => Some((program, "exec.program")),
            ImplBody::Native { .. } | ImplBody::Wasm { .. } | ImplBody::Plan { .. } | ImplBody::Human { .. } => None,
        }
    }
}

/// 命令行参数的一段。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArgPart {
    /// 字面量，由作者写定。
    Lit(String),
    /// 来自合同的一个输入端口。
    ///
    /// 端口的值默认**不允许以 `-` 开头**：否则一个"文件名"可以变成一个选项
    /// （例如 git 的 `--upload-pack=...`），这就是参数注入。确实需要时由作者显式放开。
    Port {
        name: String,
        #[serde(default)]
        allow_leading_dash: bool,
    },
}

impl ArgPart {
    /// 一个端口值能否放进这一段。字面量不接受外部值。NUL 在 argv 中无法表示，一律拒绝。
    pub fn admits(&self, value: &str) -> bool {
        match self {
            ArgPart::Lit(_) => false,
            ArgPart::Port { allow_leading_dash, .. } => !value.contains(char::from(0)) && (*allow_leading_dash || !value.starts_with('-')),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Impl {
    pub contract: Hash,
    pub body: ImplBody,
}

impl Content for Impl {
    const KIND: &'static str = "impl";
    const SCHEMA: u32 = 4; // v2：Mcp 固定 schema（D33）；v3：新增 Command（D35）；v4：通道槽位、Remote（D37）
}

impl Impl {
    /// 资源声明是否由运行环境强制（而非仅凭作者自觉）。信任策略的输入之一。
    pub fn enforced_by_sandbox(&self) -> bool {
        matches!(self.body, ImplBody::Wasm { .. })
    }
}

impl Impl {
    /// 对照所兑现的合同做结构校验。存储在注册实现时必须调用。
    pub fn validate_against(&self, contract: &crate::contract::Contract) -> Result<(), String> {
        if let ImplBody::Command { args, .. } = &self.body {
            for a in args {
                if let ArgPart::Port { name, .. } = a {
                    if contract.interface.input(name).is_none() {
                        return Err(format!("命令参数引用了合同中不存在的输入端口: {name}"));
                    }
                }
            }
        }
        if let Some((slot, _)) = self.body.conduit() {
            if !crate::id::is_ident(slot) {
                return Err(format!("通道槽位 {slot} 不是小写标识符"));
            }
            if contract.needs.iter().any(|n| n.slot == slot) {
                return Err(format!("通道槽位 {slot} 与合同的资源槽位重名"));
            }
        }
        Ok(())
    }

    /// 这次执行要挂载的全部槽位：合同的资源槽位 + 实现自带的通道。
    pub fn slots<'a>(&'a self, contract: &'a crate::contract::Contract) -> Vec<&'a str> {
        let mut s: Vec<&str> = contract.needs.iter().map(|n| n.slot.as_str()).collect();
        if let Some((slot, _)) = self.body.conduit() {
            s.push(slot);
        }
        s
    }

    /// 这一次运行能否投机执行（C1-C2 §10，D36/D37）。
    ///
    /// 合同层面要 `speculable()`（Pure 或不对他人可见的 Observe）；**此外**，每个槽位都已挂载，
    /// 而且挂载的资源都由自己运营。否则输入在人做决定之前就流向了别的主体：
    /// 一个 Pure 合同由 Remote 或云端 Prompted 实现时，投机就是 Spectre 式的泄露（R4）。
    /// 不可信的声明由调用方先取 `worst_case()`。
    pub fn speculable_run(
        &self,
        contract: &crate::contract::Contract,
        bindings: &crate::resource::Bindings,
        lookup: impl Fn(&Hash) -> Option<crate::resource::ResourceDescriptor>,
    ) -> bool {
        // 计划由多个步骤组成，每个步骤的实现在执行时才选定，可能跑在云端模型或另一颗种子上。
        // 在计划这一层看不到这些通道，所以计划整体一律不投机，由执行层逐步判断（评审发现）。
        if matches!(self.body, ImplBody::Plan { .. }) {
            return false;
        }
        contract.speculable()
            && self.slots(contract).iter().all(|s| bindings.0.contains_key(*s))
            && bindings.foreign_slots(lookup).is_empty()
    }
}
