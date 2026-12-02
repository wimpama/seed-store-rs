//! 资源与链接（C3/C4 v2，D33）。
//!
//! ## 链接 = 资源修订 + 授权，按执行挂载进命名空间
//!
//! 资源是机器与世界之间的连接点：数据库、HTTP 服务、目录、MCP 服务器、仓库、设备。
//! - **资源是槽位**：`resource:<不透明id>`，一个 Key。
//! - **描述是修订**：`ResourceDescriptor` 是内容（按哈希寻址）。换主机、换账号 = 槽位挂上新修订。
//! - **链接**：执行时把"合同的资源槽位 → 资源修订哈希"挂进这次执行的命名空间（`Bindings`），
//!   写入执行记录（N6）。授权与证据绑定的是**修订**，不是槽位，也不只是种类（A1）：
//!   否则对测试库的授权会原样覆盖生产库，换了主机证据也会静默迁移。
//!
//! ## 描述里只放"连到哪里"（A1/A4）
//!
//! 只放与绑定有关的字段，所以修订一变就意味着连接对象真的变了，重新问人是正确的打扰。
//! "提供哪些合同"这类元数据是断言，不进描述哈希。
//!
//! 定位明文（主机、库名、路径）和人能读的标签都可能是个人数据（`divorce-docs`、带用户名的路径），
//! 放在**可擦除的资源库**（值平面），描述里只放带密钥的摘要（I7）。
//!
//! ## 秘密永远不在这里（I15）
//!
//! `SecretId` 只是秘密库里一个条目的不透明引用。秘密由链接层在最外一层边界注入（执行层，未落地）。
//! - 凭据**轮换**：引用不变，只换秘密库里的值，目标没变，描述不变，授权不失效。
//! - **换账号**：必须使用新引用，于是产生新修订、需要重新授权，因为权限主体变了。
//!
//! ## 已知后果
//!
//! - 定位摘要用节点密钥计算：**轮换节点密钥会改变所有修订哈希，所有资源授权随之失效**。
//!   密钥轮换本身是安全事件，要求重新授权是可以接受的代价。
//! - `host` 可能成环（A 托管 B，B 又托管 A）。按闭包记录命名空间时，存储层必须检测环。

use crate::hash::{Content, Hash};
use crate::id::{is_opaque_id, IdError, Key, KeyNs};
use crate::trace::Digest16;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 资源的不透明 id。由存储层铸造，不由人或模型命名。
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ResourceId(String);

impl ResourceId {
    pub fn new(s: impl Into<String>) -> Result<Self, IdError> {
        let s = s.into();
        // 复用 Key 的校验：资源 id 与 `resource:` 命名空间的路径是同一个东西。
        Key::new(KeyNs::Resource, s.clone())?;
        Ok(ResourceId(s))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// 事实库中的槽位。
    pub fn key(&self) -> Key {
        Key::new(KeyNs::Resource, self.0.clone()).expect("构造时已校验")
    }
}

impl TryFrom<String> for ResourceId {
    type Error = IdError;
    fn try_from(s: String) -> Result<Self, IdError> {
        ResourceId::new(s)
    }
}

impl From<ResourceId> for String {
    fn from(r: ResourceId) -> String {
        r.0
    }
}

/// 秘密库条目的不透明引用。引用本身不是秘密，但也不能带可读含义（`alice-lawyer-token`）。
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SecretId(String);

impl SecretId {
    pub fn new(s: impl Into<String>) -> Result<Self, IdError> {
        let s = s.into();
        if is_opaque_id(&s) {
            Ok(SecretId(s))
        } else {
            Err(IdError::BadText(s))
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SecretId {
    type Error = IdError;
    fn try_from(s: String) -> Result<Self, IdError> {
        SecretId::new(s)
    }
}

impl From<SecretId> for String {
    fn from(s: SecretId) -> String {
        s.0
    }
}

/// 资源描述的一个修订：只含与绑定有关、非秘密、非个人的部分。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceDescriptor {
    /// 精确种类，参与计划的类型检查：`db.postgres` ≠ `db.mysql`（A11）。
    /// 与合同的 `ResourceNeed.kind` 按相等匹配；不预设通用抽象。
    pub kind: String,
    /// 定位明文的带密钥摘要（`trace::locator_digest`）。让修订哈希随目标变化，又不泄露原值。
    pub locator: Digest16,
    /// 凭据引用。None = 不需要凭据（公开资源、本机目录）。
    pub secret: Option<SecretId>,
    /// 宿主：资源所在的环境，本身也是一个资源（设备、守护进程）。None = 本机。
    /// 执行记录要固定宿主的修订，而不仅是这里的槽位（命名空间按闭包记录）。
    pub host: Option<ResourceId>,
    /// 谁运营这个资源（D37/R4）。数据流向由**别的主体**运营的资源，就是一次披露：
    /// 云端模型提供方、远程 MCP、对端种子、第三方 API。缺省为 `Other`（最保守）；
    /// 只有人在登记资源时才能声明 `Own`（本机目录、自己的数据库、本地模型）。
    /// 运营者变了就是另一个连接对象，所以它进入修订哈希，授权随之失效（A1）。
    #[serde(default)]
    pub operator: Operator,
}

/// 资源的运营者。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Operator {
    /// 资源的主人本人（同一个人的设备也算：同一主体，C11 §4.5）。
    Own,
    /// 别的主体。未声明时一律按此处理。
    #[default]
    Other,
}

impl Content for ResourceDescriptor {
    const KIND: &'static str = "resource-rev";
    const SCHEMA: u32 = 2; // v2：加入 operator（D37）
}

/// 一次执行的命名空间：合同的资源槽位 → 挂载的资源修订哈希（N6）。
///
/// 执行只能看见挂载进来的东西（Plan 9 的每进程命名空间 + 对象能力）。
/// 没有挂载的槽位（例如 `clock`）不出现在这里。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bindings(pub BTreeMap<String, Hash>);

impl Bindings {
    /// 挂载了别人运营的资源的槽位（D37/R4）：数据流向那里即为披露。
    /// 查不到描述的修订按"别人的"处理（未知 = 最坏情况）。
    pub fn foreign_slots(&self, lookup: impl Fn(&Hash) -> Option<ResourceDescriptor>) -> Vec<String> {
        self.0
            .iter()
            .filter(|(_, rev)| lookup(rev).map_or(true, |d| d.operator == Operator::Other))
            .map(|(slot, _)| slot.clone())
            .collect()
    }

    pub fn bind(mut self, slot: impl Into<String>, revision: Hash) -> Self {
        self.0.insert(slot.into(), revision);
        self
    }
}
