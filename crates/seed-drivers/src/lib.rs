//! seed-drivers：真实驱动与资源登记（D46、D47、D48）。
//!
//! - `onboard`：资源的一生。登记（地址 + 凭据）→ 探明（结构、凭据实际权限）→ 提议 → 人勾选 → 生出访问模式 → 漂移。
//! - `vault`：保险箱。凭据只在这里，靠类型保证它不进模型上下文、事实平面、日志。
//! - `sqlite`：给它已有的参数化 SQL，它收进访问模式（参数 = 要什么，列 = 还什么，外键 = 可连接）；
//!   只读与列级最小权限由 SQLite 授权器强制。
//! - `fs`：本地文件夹，只读，只在根目录之内。
//!
//! 物理层租用成熟的库（rusqlite、sqlparser），放在我们的合同后面（D36）。

pub mod fs;
pub mod onboard;
pub mod reach;
pub mod sql_shape;
pub mod sqlite;
pub mod vault;

pub use fs::{FsRoot, FS_KIND};
pub use reach::{Class, ConfigScan, Entry, Family, ImportError, Imported, Locator, Proposal as ConfigProposal, Reach};
pub use onboard::{
    begin, introspect, register, Begin, Column, Connector, CredentialPower, Drift, Enforcement,
    ForeignKey, OnboardError, Proposal, ProposedColumn, ProposedTable, Registration, Selection,
    SqliteFile, Table,
};
pub use sqlite::{
    harden, open_file, Allow, HarvestError, Harvested, Opener, SqliteQuery, SqliteSource,
    SQLITE_KIND,
};
pub use vault::{InputError, Lent, Secret, SecretField, TrustedInput, Vault};
