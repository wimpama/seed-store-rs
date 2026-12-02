//! 本地文件夹驱动：只读，并且只在给定的根目录之内（D46 → D48）。
//!
//! 句柄就是根目录（I15）。路径来自数据库里的值，属于不可信内容（I19）：
//! `../../etc/passwd`、绝对路径、指向根目录之外的符号链接，一律拒绝。
//!
//! 大对象按引用（N9a R3、N10 §5.1）：返回内容哈希与大小，不把字节塞进链条。
//! 需要字节的一方拿着哈希去取，取到的字节可以当场校验。哈希按流计算，有大小上限，不把整个文件读进内存。
//!
//! ## 威胁模型（如实）
//!
//! 攻击者控制的是**路径字符串**（来自数据），不是文件系统本身。根目录里的硬链接、检查与读取之间被换掉的
//! 符号链接（TOCTOU），需要攻击者能在根目录里写文件，不在这一层的防线之内；要防它，根目录本身要只读挂载。

use seed_core::*;
use seed_exec::{AccessPattern, Answer, FacetRef, Failure, Handler, Scope};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// 资源种类（A11）。
pub const FS_KIND: &str = "fs.dir";

pub struct FsRoot {
    root: PathBuf,
    slot: String,
    key: TraceKey,
    /// 单个文件的大小上限（字节）。
    max_bytes: u64,
}

enum Refused {
    OutsideRoot,
    NotFound,
    NotAFile,
    TooLarge,
}

impl FsRoot {
    pub fn new(root: &Path, slot: &str, key: TraceKey) -> std::io::Result<Self> {
        Ok(FsRoot {
            root: root.canonicalize()?,
            slot: slot.into(),
            key,
            max_bytes: 1 << 30,
        })
    }

    pub fn with_max_bytes(mut self, max: u64) -> Self {
        self.max_bytes = max;
        self
    }

    pub fn contract(&self) -> Contract {
        let strings = || TypeShape::Array(Box::new(TypeShape::String));
        Contract {
            protocol: ProtocolId::new("fs.read_file").unwrap(),
            interface: Interface {
                inputs: vec![Field::required("path", strings())],
                outputs: vec![
                    Field::required("content_hash", strings()),
                    Field::required("size", TypeShape::Array(Box::new(TypeShape::Integer))),
                ],
            },
            needs: vec![ResourceNeed {
                slot: self.slot.clone(),
                kind: FS_KIND.into(),
                access: seed_core::Access::Observe,
            }],
            idempotency: Idempotency::Idempotent,
            failure_observable: true,
            errors: vec![],
            reversibility: Reversibility::default(),
            visible_to_others: false,
        }
    }

    /// 访问模式：给我文件路径，我还你内容哈希与大小。一个路径一个文件，所以不是"多行"。
    pub fn pattern(&self) -> AccessPattern {
        AccessPattern {
            contract: self.contract().content_hash(),
            needs: [("path".to_string(), FacetRef::new("file", "path"))]
                .into_iter()
                .collect(),
            gives: [
                (
                    "content_hash".to_string(),
                    FacetRef::new("file", "content_hash"),
                ),
                ("size".to_string(), FacetRef::new("file", "size")),
            ]
            .into_iter()
            .collect(),
            many: false,
        }
    }

    /// 把一个相对路径解析到根目录之内。返回（绝对路径，规范化的相对路径）。
    fn confine(&self, rel: &str) -> Result<(PathBuf, String), Refused> {
        let p = Path::new(rel);
        if rel.is_empty()
            || p.is_absolute()
            || p.components()
                .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
        {
            return Err(Refused::OutsideRoot);
        }
        // 符号链接可能指向根目录之外：解析之后再检查一次。
        let full = self
            .root
            .join(p)
            .canonicalize()
            .map_err(|_| Refused::NotFound)?;
        let norm = full
            .strip_prefix(&self.root)
            .map_err(|_| Refused::OutsideRoot)?;
        let norm = norm
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let meta = std::fs::metadata(&full).map_err(|_| Refused::NotFound)?;
        if !meta.is_file() {
            return Err(Refused::NotAFile);
        }
        if meta.len() > self.max_bytes {
            return Err(Refused::TooLarge);
        }
        Ok((full, norm))
    }
}

impl Handler for FsRoot {
    fn call(&self, inputs: &Map<String, Value>, _scope: &Scope) -> Result<Answer, Failure> {
        let fail = |code: &str, msg: String| Failure {
            phase: Phase::Acquire,
            code: code.into(),
            message: msg,
        };
        // 非字符串的输入是错误，不是"没有这个文件"（评审：静默丢掉会让链条成功但为空）。
        let paths: Vec<String> = match inputs.get("path") {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(String::from)
                        .ok_or_else(|| fail("bad_input", "路径必须是字符串".into()))
                })
                .collect::<Result<_, _>>()?,
            Some(Value::Null) | None => return Err(fail("missing_input", "缺少输入 path".into())),
            Some(_) => return Err(fail("bad_input", "路径必须是字符串".into())),
        };
        let mut hashes = Vec::new();
        let mut sizes = Vec::new();
        let mut observed = Vec::new();
        for rel in &paths {
            let (full, norm) = self.confine(rel).map_err(|r| match r {
                Refused::OutsideRoot => fail("outside_root", format!("路径不在根目录之内：{rel}")),
                Refused::NotFound => fail("not_found", format!("没有这个文件：{rel}")),
                Refused::NotAFile => fail("not_a_file", format!("不是普通文件：{rel}")),
                Refused::TooLarge => fail("too_large", format!("超过大小上限：{rel}")),
            })?;
            let mut f =
                std::fs::File::open(&full).map_err(|e| fail("read", format!("{rel}：{e}")))?;
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            let mut size: u64 = 0;
            loop {
                let n = f
                    .read(&mut buf)
                    .map_err(|e| fail("read", format!("{rel}：{e}")))?;
                if n == 0 {
                    break;
                }
                size += n as u64;
                if size > self.max_bytes {
                    return Err(fail("too_large", format!("超过大小上限：{rel}")));
                }
                hasher.update(&buf[..n]);
            }
            let h = Hash::Sha256(hasher.finalize().into());
            // 回执：一项，版本就是当场重算的内容摘要（强版本，N9a §3.2）。
            // 项按规范化的相对路径取摘要：`a/./b` 与 `a/b` 是同一项。路径只以带密钥摘要出现。
            observed.push(Observation {
                slot: self.slot.clone(),
                target: Target::Item {
                    item: locator_digest(&norm, &self.key),
                    version: Version::Strong(locator_digest(&h.to_string(), &self.key)),
                },
                consistency: Consistency::Strong,
            });
            hashes.push(json!(h.to_string()));
            sizes.push(json!(size));
        }
        let outputs = [
            ("content_hash".to_string(), Value::Array(hashes)),
            ("size".to_string(), Value::Array(sizes)),
        ]
        .into_iter()
        .collect();
        Ok(Answer {
            outputs,
            receipt: Receipt {
                observed,
                changed: Default::default(),
            },
        })
    }
}
