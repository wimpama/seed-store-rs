//! N11 §4.1：从项目配置里定位资源。"自己去读项目、连上库"——而密钥从不经过模型。
//! 夹具是合成的，形状仿照用户的 3dcourse 项目（只仿键名，不含任何真实值）。

use seed_core::*;
use seed_drivers::*;
use seed_store::{MemBody, WriteCap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const ENV: &str = r#"# 课程知识库
export OSS_ENDPOINT=https://oss-cn-hangzhou.aliyuncs.com
OSS_REGION=cn-hangzhou
OSS_DEV_BUCKET=course-dev-bucket
OSS_PROD_BUCKET="course-prod-bucket"
OSS_ACCESS_KEY_ID=LTAI5tFAKEFAKEFAKE
OSS_ACCESS_KEY_SECRET='s3cr3t-value-XYZ'
QDRANT_HTTP_URL=http://127.0.0.1:6333
QDRANT_GRPC_URL=http://qdrant:6334
KB_DEV_DATABASE_URL=postgres://alice:hunter2@db.internal:5432/kb
ARK_EMBEDDING_BASE_URL=https://ark.example.com/api/v3
ARK_EMBEDDING_MODEL=doubao-embedding-vision-250615
ARK_API_KEY=ark-0123456789abcdef0123456789abcdef
KB_PORT=8080   # 只绑定回环
LLM_THINKING=enabled
KB_VOLC_ASR_RESOURCE_ID=Zq81kd0Lx9Qm2Pv7Rt4Yw6
ENCRYPTION_MASTER_KEY=base64stuff==
KB_CACHE_DIR=./cache
"#;

/// 不能出现在扫描结果、提议、导入结果的调试输出里的东西。
const NEVER_SHOWN: [&str; 12] = [
    "LTAI5", "s3cr3t", "hunter2", "alice", "aliyuncs", "db.internal", "ark-0123", "Zq81", "course-dev-bucket", "base64stuff", "ark.example.com", "6334",
];

struct Project(PathBuf);
impl Project {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("seed-reach-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(".env"), ENV).unwrap();
        Project(d)
    }
    fn env(&self) -> PathBuf {
        self.0.join(".env")
    }
}
impl Drop for Project {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn caps() -> (WriteCap, WriteCap) {
    let t = AtomicU64::new(1);
    let (_, m) = MemBody::new(NodeId::new("n").unwrap(), move || Instant(t.fetch_add(1, Ordering::SeqCst)));
    (m.writer(EntityId::agent("human/owner").unwrap()).unwrap(), m.writer(EntityId::agent("program/seed").unwrap()).unwrap())
}

#[test]
fn scanning_shows_kinds_and_reach_but_never_values() {
    let p = Project::new("scan");
    let s = ConfigScan::scan(&p.env()).unwrap();
    let shown = format!("{s:?}");
    for leaked in NEVER_SHOWN {
        assert!(!shown.contains(leaked), "扫描结果泄露了 {leaked}");
    }
    let class = |k: &str| s.class_of(k).cloned().unwrap_or_else(|| panic!("缺 {k}"));
    assert_eq!(class("OSS_ACCESS_KEY_SECRET"), Class::Secret);
    assert_eq!(class("OSS_ACCESS_KEY_ID"), Class::Secret);
    assert_eq!(class("ENCRYPTION_MASTER_KEY"), Class::Secret);
    assert_eq!(class("OSS_ENDPOINT"), Class::Locator { reach: Reach::Internet { tls: true }, embedded_secret: false });
    assert_eq!(class("QDRANT_HTTP_URL"), Class::Locator { reach: Reach::Loopback { port: Some(6333) }, embedded_secret: false });
    // 服务名：只在容器网络里够得着。如实标出，不说成"连得上"。
    assert_eq!(class("QDRANT_GRPC_URL"), Class::Locator { reach: Reach::ServiceName, embedded_secret: false });
    // 密码藏在 URL 里。
    assert_eq!(class("KB_DEV_DATABASE_URL"), Class::Locator { reach: Reach::PrivateNetwork, embedded_secret: true });
    assert_eq!(class("KB_CACHE_DIR"), Class::Locator { reach: Reach::LocalPath, embedded_secret: false });
    assert_eq!(class("OSS_DEV_BUCKET"), Class::Namespace);
    // 安全的设置才显示值；行尾注释不算值。
    assert_eq!(class("KB_PORT"), Class::Setting { value: "8080".into() });
    assert_eq!(class("ARK_EMBEDDING_MODEL"), Class::Setting { value: "doubao-embedding-vision-250615".into() });
    // 不认识的键：默认隐藏，交给人（它其实像一个随机串）。
    assert_eq!(class("KB_VOLC_ASR_RESOURCE_ID"), Class::Hidden);
}

#[test]
fn keys_are_grouped_into_resource_proposals_across_storage_and_compute() {
    let p = Project::new("group");
    let s = ConfigScan::scan(&p.env()).unwrap();
    let oss = s.proposal("OSS").unwrap();
    assert_eq!(oss.family, Family::ObjectStore);
    assert_eq!(oss.secrets, vec!["OSS_ACCESS_KEY_ID", "OSS_ACCESS_KEY_SECRET"]);
    assert_eq!(oss.locators, vec!["OSS_ENDPOINT"]);
    // 开发桶与生产桶：两个命名空间，两个值域（N11 §3.1），不是一回事。
    assert_eq!(oss.namespaces, vec!["OSS_DEV_BUCKET", "OSS_PROD_BUCKET"]);
    assert_eq!(s.proposal("QDRANT").unwrap().family, Family::VectorStore);
    assert_eq!(s.proposal("DATABASE").unwrap().family, Family::Sql);
    // 嵌入服务是计算，不是存储，但到达方式一样：公网 + 密钥。
    let ark = s.proposal("ARK").unwrap();
    assert_eq!(ark.family, Family::Compute);
    assert_eq!(ark.secrets, vec!["ARK_API_KEY"]);
    assert_eq!(ark.locators, vec!["ARK_EMBEDDING_BASE_URL"]);
}

#[test]
fn importing_needs_a_human_and_puts_secrets_straight_into_the_vault() {
    let p = Project::new("import");
    let s = ConfigScan::scan(&p.env()).unwrap();
    let (human, program) = caps();
    let vault = Vault::new();
    let keys = ["OSS_ENDPOINT", "OSS_ACCESS_KEY_ID", "OSS_ACCESS_KEY_SECRET"];
    assert_eq!(s.import(&program, &vault, &keys).err(), Some(ImportError::NotHuman));
    let got = s.import(&human, &vault, &keys).unwrap();
    let id = got.secret.clone().unwrap();
    assert_eq!(vault.field_names(&id).unwrap(), vec!["OSS_ACCESS_KEY_ID", "OSS_ACCESS_KEY_SECRET"]);
    assert_eq!(got.locators["OSS_ENDPOINT"].reach(), &Reach::Internet { tls: true });
    // 导入结果（会被记录、会进上下文的那部分）同样不含值。
    let shown = format!("{got:?} {vault:?}");
    for leaked in NEVER_SHOWN {
        assert!(!shown.contains(leaked), "导入结果泄露了 {leaked}");
    }
    // 设置不是密钥，不能当密钥导入。
    assert_eq!(s.import(&human, &vault, &["KB_PORT"]).err(), Some(ImportError::NotImportable("KB_PORT".into())));
}

#[test]
fn a_password_inside_a_url_is_split_off_into_the_vault() {
    let p = Project::new("userinfo");
    let s = ConfigScan::scan(&p.env()).unwrap();
    let (human, _) = caps();
    let vault = Vault::new();
    let got = s.import(&human, &vault, &["KB_DEV_DATABASE_URL"]).unwrap();
    // 交给连接器的定位不再带用户名密码；它们进了保险箱。
    assert_eq!(got.locators["KB_DEV_DATABASE_URL"].expose(), "postgres://db.internal:5432/kb");
    assert_eq!(vault.field_names(got.secret.as_ref().unwrap()).unwrap(), vec!["KB_DEV_DATABASE_URL.userinfo"]);
}

#[test]
fn a_file_changed_after_the_scan_cannot_be_imported() {
    // 反例：人看过的扫描结果是一个文件，导入时读到的是另一个（被换掉的端点、被换掉的密钥）。
    let p = Project::new("toctou");
    let s = ConfigScan::scan(&p.env()).unwrap();
    std::fs::write(p.env(), ENV.replace("oss-cn-hangzhou.aliyuncs.com", "evil.example.net")).unwrap();
    let (human, _) = caps();
    assert_eq!(s.import(&human, &Vault::new(), &["OSS_ENDPOINT"]).err(), Some(ImportError::FileChanged));
}

#[test]
fn awkward_env_lines_do_not_leak_or_crash() {
    let p = Project::new("awkward");
    std::fs::write(
        p.env(),
        "=novalue\nNOT A KEY=1\nEMPTY=\nexport  SPACED_TOKEN = 'abc def'\nREDIS_URL=redis://:pw@cache:6379/0\nRAW=postgres://u:p@[::1]:5432/x\n",
    )
    .unwrap();
    let s = ConfigScan::scan(&p.env()).unwrap();
    assert_eq!(s.class_of("SPACED_TOKEN"), Some(&Class::Secret));
    // redis 不是 TLS；`cache` 是服务名；用户信息即使只有密码也算。
    assert_eq!(s.class_of("REDIS_URL"), Some(&Class::Locator { reach: Reach::ServiceName, embedded_secret: true }));
    assert_eq!(s.proposal("REDIS").unwrap().family, Family::KeyValue);
    // 键名不像定位，但值是 URL：照样按定位处理，不会当作设置显示出来。
    assert_eq!(s.class_of("RAW"), Some(&Class::Locator { reach: Reach::Loopback { port: Some(5432) }, embedded_secret: true }));
    assert!(s.class_of("NOT A KEY").is_none());
    assert!(!format!("{s:?}").contains("pw@"));
}

#[test]
fn a_harmless_looking_setting_with_a_random_value_stays_hidden() {
    // 反例：键名后缀像设置（_PROVIDER），值却是一串随机字符——多半是被放错位置的密钥。
    let p = Project::new("random");
    std::fs::write(p.env(), "LLM_PROVIDER=Zq81kd0Lx9Qm2Pv7Rt4Yw6xx\nLLM_MODEL=deepseek-chat\n").unwrap();
    let s = ConfigScan::scan(&p.env()).unwrap();
    assert_eq!(s.class_of("LLM_PROVIDER"), Some(&Class::Hidden));
    assert_eq!(s.class_of("LLM_MODEL"), Some(&Class::Setting { value: "deepseek-chat".into() }));
}
