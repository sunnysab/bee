//! 生成宿主成员进程读取的 root 所有 TUN 策略。
use crate::device::{publish_cleanup_error, remove_and_sync};
use bee_core::{Error, Result, RpcFailure};
use bee_platform::host::policy::{
    self as policy, Coexist, DEFAULT_PEERING_FALLBACK_PRIORITY, DEFAULT_PEERING_SOURCE_PRIORITY,
    DEFAULT_PREFIXES, DEFAULT_TUN_NAME, MAX_COEXIST, PeeringRouting,
};
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
/// 重复选项的上限，与宿主策略的 `MAX_PREFIXES` 一致。
const MAX_PREFIXES: usize = 16;
fn bad() -> Error {
    Error::Rpc(RpcFailure::BadProvisionConfig)
}

fn bad_arguments() -> Error {
    Error::Rpc(RpcFailure::BadProvisionArguments)
}

fn absolute(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(bad());
    }
    Ok(())
}

/// 纯渲染：只把已经确定的取值写成宿主策略文档，不做查询、不碰文件系统。
///
/// 不写 `tun_gso` 字段，宿主入口默认自动协商读侧分段卸载。
#[cfg(test)]
fn render(tun_name: &str, prefixes: &[String], coexist: &[Coexist]) -> Result<Vec<u8>> {
    render_policy(tun_name, prefixes, coexist, None)
}

fn render_policy(
    tun_name: &str,
    prefixes: &[String],
    coexist: &[Coexist],
    peering_routing: Option<PeeringRouting>,
) -> Result<Vec<u8>> {
    let mut document = toml_edit::DocumentMut::new();
    document["tun_name"] = toml_edit::value(tun_name);
    let mut array = toml_edit::Array::new();
    for prefix in prefixes {
        array.push(prefix.as_str());
    }
    document["allowed_prefixes"] = toml_edit::value(array);
    for (field, comment) in [
        ("tun_name", "宿主 TUN 设备名称；文件仅允许管理员写入。"),
        (
            "allowed_prefixes",
            "允许配置的私有地址与路由前缀。tun_gso 未指定时自动协商。",
        ),
    ] {
        bee_local_config::toml_config::comment_field(document.as_table_mut(), field, comment)
            .map_err(|_| bad())?;
    }
    if let Some(routing) = peering_routing {
        let mut table = toml_edit::Table::new();
        table["table"] = toml_edit::value(i64::from(routing.table));
        table["source_priority"] = toml_edit::value(i64::from(routing.source_priority));
        table["fallback_priority"] = toml_edit::value(i64::from(routing.fallback_priority));
        bee_local_config::toml_config::comment_section(
            &mut table,
            "本实例私有 peering 路由表、源规则带与目的规则带起始优先级。",
        );
        document["peering_routing"] = toml_edit::Item::Table(table);
    }
    if !coexist.is_empty() {
        let mut tables = toml_edit::ArrayOfTables::new();
        for entry in coexist {
            let mut table = toml_edit::Table::new();
            table["fwmark"] = toml_edit::value(format!("{:#x}", entry.fwmark));
            table["mask"] = toml_edit::value(format!("{:#x}", entry.mask));
            table["priority"] = toml_edit::value(i64::from(entry.priority));
            if tables.is_empty() {
                bee_local_config::toml_config::comment_section(
                    &mut table,
                    "禁止匹配此标记的流量访问上述前缀；数值越小越先匹配。",
                );
            }
            tables.push(table);
        }
        document["coexist"] = toml_edit::Item::ArrayOfTables(tables);
    }
    Ok(document.to_string().into_bytes())
}

/// `O_EXCL` + 0644：只建立一次，不跟随符号链接，文件与目录一起落盘。
///
/// 创建成功之后的任何失败都会尽力删掉自己刚建的那个文件并同步目录；否则一份不完整的文档
/// 会留在原地，之后每次重试都被 `HOST_CONFIG_EXISTS` 拦住。清理未确认时保留两个原因并返回
/// 结果未知，避免误报为明确未留下文件；打开时报“已存在”那一路没有创建过文件，不进入清理。
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    policy::Config::verify_output_parent(path)
        .map_err(|_| Error::Rpc(RpcFailure::UnsafeProvisionConfigFile))?;
    let parent = path.parent().ok_or_else(bad)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => Error::Rpc(RpcFailure::HostConfigExists),
            _ => Error::from(error),
        })?;
    let written = (|| {
        file.write_all(bytes)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        file.sync_all()?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if let Err(error) = written {
        drop(file);
        return Err(publish_cleanup_error(
            path,
            error,
            remove_and_sync(&[path], &[]),
        ));
    }
    Ok(())
}

pub struct Options {
    tun_name: String,
    prefixes: Vec<String>,
    coexist: Vec<Coexist>,
    peering_routing: Option<PeeringRouting>,
    output: PathBuf,
}

fn fwmark_option(text: &str) -> Result<Coexist> {
    let (selector, priority) = text.split_once('@').ok_or_else(bad_arguments)?;
    let (mark, mask) = selector.split_once('/').ok_or_else(bad_arguments)?;
    if !priority.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(bad_arguments());
    }
    Ok(Coexist {
        fwmark: policy::parse_mark(mark).ok_or_else(bad_arguments)?,
        mask: policy::parse_mark(mask).ok_or_else(bad_arguments)?,
        priority: priority.parse().map_err(|_| bad_arguments())?,
    })
}

impl Options {
    /// 解析宿主策略字段，在写文件前检查选项上限、路由标记和路径。
    pub fn new(
        output: PathBuf,
        tun_name: Option<String>,
        prefixes: Vec<String>,
        marks: &[String],
    ) -> Result<Self> {
        if prefixes.len() > MAX_PREFIXES || marks.len() > MAX_COEXIST {
            return Err(bad_arguments());
        }
        let coexist = marks
            .iter()
            .map(|mark| fwmark_option(mark))
            .collect::<Result<Vec<_>>>()?;
        policy::check_coexist(&coexist)?;
        absolute(&output)?;
        let prefixes = if prefixes.is_empty() {
            DEFAULT_PREFIXES.map(str::to_owned).to_vec()
        } else {
            prefixes
        };
        Ok(Self {
            tun_name: tun_name.unwrap_or_else(|| DEFAULT_TUN_NAME.to_owned()),
            prefixes,
            coexist,
            peering_routing: None,
            output,
        })
    }

    /// 启用实例私有 peering 路由表；未给表号时不得单独指定优先级。
    pub fn with_peering_routing(
        mut self,
        table: Option<u32>,
        source_priority: Option<u32>,
        fallback_priority: Option<u32>,
    ) -> Result<Self> {
        match table {
            Some(table) => {
                let routing = PeeringRouting {
                    table,
                    source_priority: source_priority.unwrap_or(DEFAULT_PEERING_SOURCE_PRIORITY),
                    fallback_priority: fallback_priority
                        .unwrap_or(DEFAULT_PEERING_FALLBACK_PRIORITY),
                };
                policy::check_peering_routing(routing, &self.coexist)?;
                self.peering_routing = Some(routing);
            }
            None if source_priority.is_some() || fallback_priority.is_some() => {
                return Err(bad_arguments());
            }
            None => {}
        }
        Ok(self)
    }
}

/// 以 root 身份写入经过完整校验的宿主策略。
pub fn create(options: Options) -> Result<Value> {
    let Options {
        tun_name,
        prefixes,
        coexist,
        peering_routing,
        output,
    } = options;
    if rustix::process::geteuid().as_raw() != 0 {
        return Err(Error::Rpc(RpcFailure::HostConfigRequiresRoot));
    }
    let bytes = render_policy(&tun_name, &prefixes, &coexist, peering_routing)?;
    // 先跑既有的宿主策略校验：失败时原样返回它的稳定错误码，也不会留下文件。
    policy::Config::parse(&bytes)?;
    write(&output, &bytes)?;
    Ok(json!({
        "event": "host_config_created",
        "path": output.to_string_lossy(),
        "tun_name": tun_name,
        "allowed_prefixes": prefixes,
        // 这是配置策略，实际设备格式由宿主入口协商决定。
        "tun_gso": "auto",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_prefixes() -> Vec<String> {
        DEFAULT_PREFIXES.map(str::to_owned).to_vec()
    }

    fn rendered() -> Vec<u8> {
        render(DEFAULT_TUN_NAME, &default_prefixes(), &[]).expect("the default document renders")
    }

    /// 测试把错误归一到稳定分类：文档校验拒绝自带静态短码，`Rpc` 拒绝沿用分类自身的机器码。
    fn code(result: Result<()>) -> &'static str {
        match result {
            Ok(()) => "OK",
            Err(Error::Invalid(label)) => label,
            Err(Error::Rpc(reason)) => reason.reason(),
            Err(other) => panic!("expected a document or provisioning refusal, got {other:?}"),
        }
    }

    #[test]
    fn the_default_document_has_no_privilege_separation_fields() {
        let value: bee_local_config::toml_config::ConfigValue =
            bee_local_config::toml_config::deserialize(&rendered()).unwrap();
        for field in ["member_config", "runtime_uid", "runtime_gid"] {
            assert!(value.get(field).is_none(), "{field}");
        }
        assert_eq!(value["tun_name"].as_str(), Some(DEFAULT_TUN_NAME));
        let prefixes: Vec<_> = value["allowed_prefixes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(bee_local_config::toml_config::ConfigValue::as_str)
            .collect();
        assert_eq!(prefixes, DEFAULT_PREFIXES);
    }

    #[test]
    fn the_rendered_document_passes_the_existing_host_policy() {
        // `Config` 只在这里提供校验结果，不把它的字段再暴露出一层。
        assert!(
            policy::Config::parse(&rendered()).is_ok(),
            "the existing host policy accepts the rendered document"
        );
        // 既有的校验器只接受严格形式：同样的字节换掉一个字段就拒绝，说明上面是真实校验。
        let broken = String::from_utf8(rendered())
            .unwrap()
            .replace("tun_name = \"bee\"", "tun_name = \"\"");
        assert_eq!(
            code(policy::Config::parse(broken.as_bytes()).map(|_| ())),
            "HOST_TUN_NAME"
        );
        // 默认不写 `tun_gso`，宿主入口采用自动协商。
        let text = String::from_utf8(rendered()).unwrap();
        for comment in ["# 宿主 TUN 设备名称", "# 允许配置的私有地址与路由前缀"]
        {
            assert!(text.contains(comment), "missing {comment}");
        }
        assert!(!text.contains("\"tun_gso\""));
    }

    #[test]
    fn an_invalid_interface_name_is_refused() {
        for name in ["", "0123456789abcdef", "tun 0", "tun/0", "tun.0", "tunnél"] {
            let bytes =
                render(name, &default_prefixes(), &[]).expect("rendering does not judge the name");
            assert_eq!(
                code(policy::Config::parse(&bytes).map(|_| ())),
                "HOST_TUN_NAME",
                "{name}"
            );
        }
    }

    #[test]
    fn prefixes_outside_the_private_policy_are_refused() {
        for prefix in ["0.0.0.0/0", "8.8.8.0/24", "fe80::/10", "172.32.0.0/16"] {
            let bytes = render(DEFAULT_TUN_NAME, &[prefix.to_owned()], &[]).unwrap();
            assert_ne!(
                code(policy::Config::parse(&bytes).map(|_| ())),
                "OK",
                "{prefix}"
            );
        }
        // 越界的地址（主机位非零）各自命中既有的地址规则；重复前缀命中重叠规则。
        for prefixes in [
            vec!["172.29.1.0/16".to_owned()],
            vec!["fd42:6::1/64".to_owned()],
        ] {
            let bytes = render(DEFAULT_TUN_NAME, &prefixes, &[]).unwrap();
            assert_eq!(
                code(policy::Config::parse(&bytes).map(|_| ())),
                "HOST_PREFIX_HOST_BITS",
                "{prefixes:?}"
            );
        }
        let duplicated = ["172.29.0.0/16".to_owned(), "172.29.0.0/16".to_owned()];
        let bytes = render(DEFAULT_TUN_NAME, &duplicated, &[]).unwrap();
        assert_eq!(
            code(policy::Config::parse(&bytes).map(|_| ())),
            "HOST_PREFIX_OVERLAP"
        );
    }

    #[test]
    fn output_must_be_absolute_and_prefix_count_is_bounded() {
        let prefixes = vec!["172.29.0.0/16".to_owned()];
        let output = PathBuf::from("/etc/bee/host.toml");
        assert!(Options::new(output.clone(), None, prefixes.clone(), &[]).is_ok());
        for name in ["", "host.toml", "./host.toml", "etc/bee/host.toml"] {
            assert_eq!(
                code(Options::new(name.into(), None, prefixes.clone(), &[]).map(|_| ())),
                "BAD_PROVISION_CONFIG"
            );
        }
        let many = (0..=MAX_PREFIXES)
            .map(|index| format!("10.{index}.0.0/16"))
            .collect();
        assert_eq!(
            code(Options::new(output, None, many, &[]).map(|_| ())),
            "BAD_PROVISION_ARGUMENTS"
        );
    }

    #[test]
    fn coexist_flags_render_a_valid_policy_without_needing_nss() {
        let marks = ["0x20/255@5100", "0x40/255@5200"].map(str::to_owned);
        let opts = Options::new("/etc/bee/host.toml".into(), None, vec![], &marks).unwrap();
        let bytes = render(&opts.tun_name, &opts.prefixes, &opts.coexist).unwrap();
        policy::Config::parse(&bytes).unwrap();
        let document = bee_local_config::toml_config::document(&bytes).unwrap();
        let entries = document["coexist"].as_array_of_tables().unwrap();
        assert_eq!(entries.len(), 2);
        let custom = entries.get(0).unwrap();
        assert_eq!(custom["fwmark"].as_str(), Some("0x20"));
        assert_eq!(custom["mask"].as_str(), Some("0xff"));
        assert_eq!(custom["priority"].as_integer(), Some(5100));
        assert_eq!(entries.get(1).unwrap()["priority"].as_integer(), Some(5200));
    }

    #[test]
    fn the_defaults_are_the_derived_member_segments() {
        let opts = Options::new("/etc/bee/host.toml".into(), None, vec![], &[])
            .expect("the defaults parse");
        assert_eq!(opts.tun_name, DEFAULT_TUN_NAME);
        assert_eq!(opts.prefixes, default_prefixes());
        assert!(opts.coexist.is_empty());
        assert_eq!(opts.output, Path::new("/etc/bee/host.toml"));
    }

    #[test]
    fn peering_routing_renders_a_valid_policy_with_defaults_and_overrides() {
        let opts = Options::new("/etc/bee/host.toml".into(), None, vec![], &[])
            .unwrap()
            .with_peering_routing(Some(100), None, None)
            .unwrap();
        let routing = opts.peering_routing.unwrap();
        assert_eq!(routing.table, 100);
        assert_eq!(routing.source_priority, 10000);
        assert_eq!(routing.fallback_priority, 10256);
        let bytes =
            render_policy(&opts.tun_name, &opts.prefixes, &opts.coexist, Some(routing)).unwrap();
        policy::Config::parse(&bytes).unwrap();
        let document = bee_local_config::toml_config::document(&bytes).unwrap();
        assert_eq!(document["peering_routing"]["table"].as_integer(), Some(100));
        assert_eq!(
            document["peering_routing"]["source_priority"].as_integer(),
            Some(10000)
        );
        assert_eq!(
            document["peering_routing"]["fallback_priority"].as_integer(),
            Some(10256)
        );
        let custom = Options::new("/etc/bee/host.toml".into(), None, vec![], &[])
            .unwrap()
            .with_peering_routing(Some(200), Some(11000), Some(22000))
            .unwrap();
        let bytes = render_policy(
            &custom.tun_name,
            &custom.prefixes,
            &custom.coexist,
            custom.peering_routing,
        )
        .unwrap();
        let document = bee_local_config::toml_config::document(&bytes).unwrap();
        assert_eq!(document["peering_routing"]["table"].as_integer(), Some(200));
        assert_eq!(
            document["peering_routing"]["source_priority"].as_integer(),
            Some(11000)
        );
        assert_eq!(
            document["peering_routing"]["fallback_priority"].as_integer(),
            Some(22000)
        );
    }

    #[test]
    fn peering_routing_options_reject_partial_or_conflicting_fields() {
        let opts = Options::new("/etc/bee/host.toml".into(), None, vec![], &[]).unwrap();
        assert_eq!(
            code(
                opts.with_peering_routing(None, Some(10000), None)
                    .map(|_| ())
            ),
            "BAD_PROVISION_ARGUMENTS"
        );
        let opts = Options::new("/etc/bee/host.toml".into(), None, vec![], &[]).unwrap();
        assert_eq!(
            code(opts.with_peering_routing(Some(0), None, None).map(|_| ())),
            "HOST_PEERING_TABLE"
        );
        let opts = Options::new("/etc/bee/host.toml".into(), None, vec![], &[]).unwrap();
        assert_eq!(
            code(
                opts.with_peering_routing(Some(100), Some(32766), None)
                    .map(|_| ())
            ),
            "HOST_PEERING_PRIORITY"
        );
        let marks = ["0x20/255@10100".to_owned()];
        let opts = Options::new("/etc/bee/host.toml".into(), None, vec![], &marks).unwrap();
        assert_eq!(
            code(opts.with_peering_routing(Some(100), None, None).map(|_| ())),
            "HOST_PEERING_PRIORITY"
        );
    }
}
