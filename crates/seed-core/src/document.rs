//! 文档：按内容寻址的成段文字。
//!
//! 文档有三种用途，它们的共同点是"一段需要整体引用、需要自证完整的文字"：
//! - `Impl::Prompted` 的**规程**：规范性的，它本身就是实现，改动一个字就是另一个实现（C6 洞察 1）；
//! - **知识层**的教训与规律（N13）；
//! - 将来作为界面的内容（C8）。
//!
//! 注意 I7：文档位于事实平面，可能被共享。规程和教训必须由规划校验器把关，确保不含用户数据
//! （架构 §7）。"它是文字"并不意味着"它可以装任何东西"。

use crate::hash::Content;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DocFormat {
    Plain,
    Markdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Document {
    pub format: DocFormat,
    pub text: String,
}

impl Content for Document {
    const KIND: &'static str = "doc";
    const SCHEMA: u32 = 1;
}
