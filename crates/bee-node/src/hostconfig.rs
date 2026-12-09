//! 生成宿主成员进程读取的 root 所有 TUN 策略。
use crate::service::host::policy::{
    self, Coexist, DEFAULT_PREFIXES, DEFAULT_TUN_NAME, MAX_COEXIST,
};
use bee_core::{Error, Result};
use serde_json::{Value, json};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
/// 重复选项的上限，与宿主策略的 `MAX_PREFIXES` 一致。
const MAX_PREFIXES: usize = 16;
const TAILSCALE: Coexist = Coexist {
    fwmark: 0x80000,
    mask: 0xff0000,
    priority: 5200,
};
fn bad() -> Error {
    Error::Invalid("BAD_PROVISION_CONFIG")
}

fn bad_arguments() -> Error {
    Error::Invalid("BAD_PROVISION_ARGUMENTS")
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
fn render(tun_name: &str, prefixes: &[String], coexist: &[Coexist]) -> Result<Vec<u8>> {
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
        crate::toml_config::comment_field(document.as_table_mut(), field, comment)
            .map_err(|_| bad())?;
    }
    if !coexist.is_empty() {
        let mut tables = toml_edit::ArrayOfTables::new();
        for entry in coexist {
            let mut table = toml_edit::Table::new();
            table["fwmark"] = toml_edit::value(format!("{:#x}", entry.fwmark));
            table["mask"] = toml_edit::value(format!("{:#x}", entry.mask));
            table["priority"] = toml_edit::value(i64::from(entry.priority));
            if tables.is_empty() {
                crate::toml_config::comment_section(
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
/// 创建成功之后的任何失败都会尽力删掉自己刚建的那个文件：否则一份不完整的文档会留在原地，
/// 之后每次重试都被 `HOST_CONFIG_EXISTS` 拦住。删除失败只忽略，不改返回的原始错误；打开时
/// 报“已存在”那一路没有创建过任何文件，因此不进入这段清理。
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    policy::Config::verify_output_parent(path)
        .map_err(|_| Error::Invalid("UNSAFE_PROVISION_CONFIG_FILE"))?;
    let parent = path.parent().ok_or_else(bad)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => Error::Invalid("HOST_CONFIG_EXISTS"),
            _ => Error::from(error),
        })?;
    let written = (|| {
        file.write_all(bytes)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        file.sync_all()?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(path);
    }
    written
}

/// 一个 `--name VALUE` 选项；出现在别的形状里就是参数错误。
fn option<'a>(arguments: &'a [String], name: &str) -> Result<(Option<&'a str>, &'a [String])> {
    match arguments {
        [flag, value, rest @ ..] if flag.as_str() == name => Ok((Some(value.as_str()), rest)),
        _ => Ok((None, arguments)),
    }
}

/// 至多 `max` 次重复选项，保持提交顺序。
fn repeated<'a>(
    arguments: &'a [String],
    name: &str,
    max: usize,
) -> Result<(Vec<&'a str>, &'a [String])> {
    let mut values = Vec::new();
    let mut rest = arguments;
    loop {
        match rest {
            [flag, value, tail @ ..] if flag.as_str() == name => {
                if values.len() == max {
                    return Err(bad_arguments());
                }
                values.push(value.as_str());
                rest = tail;
            }
            _ => break,
        }
    }
    Ok((values, rest))
}

struct Options {
    tun_name: String,
    prefixes: Vec<String>,
    coexist: Vec<Coexist>,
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

fn parse(arguments: &[String]) -> Result<Options> {
    let (tun_name, rest) = option(arguments, "--tun-name")?;
    let (prefixes, mut rest) = repeated(rest, "--prefix", MAX_PREFIXES)?;
    let mut coexist = Vec::new();
    let mut tailscale = false;
    loop {
        let (entry, tail) = match rest {
            [flag, tail @ ..] if flag == "--coexist-tailscale" && !tailscale => {
                tailscale = true;
                (TAILSCALE, tail)
            }
            [flag, value, tail @ ..] if flag == "--coexist-fwmark" => (fwmark_option(value)?, tail),
            _ => break,
        };
        coexist.push(entry);
        if coexist.len() > MAX_COEXIST {
            return Err(bad_arguments());
        }
        rest = tail;
    }
    policy::check_coexist(&coexist)?;
    // 最后一个位置参数必须真的是路径：剩下一个选项名就是缺值，而不是把 `--prefix` 当输出。
    let [output] = rest else {
        return Err(bad_arguments());
    };
    if output.starts_with("--") {
        return Err(bad_arguments());
    }
    let output = PathBuf::from(output);
    absolute(&output)?;
    let prefixes = if prefixes.is_empty() {
        DEFAULT_PREFIXES.map(str::to_owned).to_vec()
    } else {
        prefixes.iter().map(|value| (*value).to_owned()).collect()
    };
    Ok(Options {
        tun_name: tun_name.unwrap_or(DEFAULT_TUN_NAME).to_owned(),
        prefixes,
        coexist,
        output,
    })
}

/// Generates a host policy, optionally with fwmark prohibit selectors.
pub fn run(arguments: &[String]) -> Result<Value> {
    let Options {
        tun_name,
        prefixes,
        coexist,
        output,
    } = parse(arguments)?;
    // SAFETY: geteuid 只读取本进程的有效用户 ID。
    if unsafe { libc::geteuid() } != 0 {
        return Err(Error::Invalid("HOST_CONFIG_REQUIRES_ROOT"));
    }
    let bytes = render(&tun_name, &prefixes, &coexist)?;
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

    fn code(result: Result<()>) -> &'static str {
        match result {
            Ok(()) => "OK",
            Err(Error::Invalid(code)) => code,
            Err(_) => "OTHER",
        }
    }

    #[test]
    fn the_default_document_has_no_privilege_separation_fields() {
        let value = crate::toml_config::value_tree(&rendered()).unwrap();
        for field in ["member_config", "runtime_uid", "runtime_gid"] {
            assert!(value.get(field).is_none(), "{field}");
        }
        assert_eq!(value["tun_name"], json!(DEFAULT_TUN_NAME));
        assert_eq!(value["allowed_prefixes"], json!(DEFAULT_PREFIXES));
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
    fn the_removed_member_config_option_is_rejected() {
        let args = [
            "--member-config",
            "/etc/bee/member.toml",
            "/etc/bee/host.toml",
        ]
        .map(str::to_owned);
        assert!(parse(&args).is_err());
    }

    #[test]
    fn argument_shapes_are_fixed_and_absolute() {
        let base = ["--prefix", "172.29.0.0/16"];
        let joined: Vec<String> = base.iter().map(|value| (*value).to_owned()).collect();
        let mut with_output = joined.clone();
        with_output.push("/etc/bee/host.toml".to_owned());
        assert!(parse(&with_output).is_ok());
        for name in ["", "host.toml", "./host.toml", "etc/bee/host.toml"] {
            let mut arguments = with_output.clone();
            *arguments.last_mut().expect("output") = name.to_owned();
            assert_eq!(code(parse(&arguments).map(|_| ())), "BAD_PROVISION_CONFIG");
        }
        // 旧成员配置参数一律拒绝。
        let mut relative_member = vec!["--member-config".to_owned(), "member.toml".to_owned()];
        relative_member.extend(with_output.clone());
        assert_eq!(
            code(parse(&relative_member).map(|_| ())),
            "BAD_PROVISION_ARGUMENTS"
        );
        // 缺输出、多输出、未知选项与重复的 `--prefix` 上限都只报参数错误。
        for arguments in [
            vec!["--prefix".to_owned()],
            vec![
                "/etc/bee/host.toml".to_owned(),
                "/etc/bee/other.json".to_owned(),
            ],
            vec!["--unknown".to_owned(), "/etc/bee/host.toml".to_owned()],
            vec!["/etc/bee/host.toml".to_owned(), "--prefix".to_owned()],
        ] {
            assert_eq!(
                code(parse(&arguments).map(|_| ())),
                "BAD_PROVISION_ARGUMENTS"
            );
        }
        let mut many = Vec::new();
        for index in 0..=MAX_PREFIXES {
            many.push("--prefix".to_owned());
            many.push(format!("10.{index}.0.0/16"));
        }
        many.push("/etc/bee/host.toml".to_owned());
        assert_eq!(code(parse(&many).map(|_| ())), "BAD_PROVISION_ARGUMENTS");
    }

    #[test]
    fn coexist_flags_render_a_valid_policy_without_needing_nss() {
        let arguments = [
            "--coexist-fwmark",
            "0x20/255@5100",
            "--coexist-tailscale",
            "/etc/bee/host.toml",
        ];
        let opts = parse(&arguments.map(str::to_owned)).unwrap();
        let bytes = render(&opts.tun_name, &opts.prefixes, &opts.coexist).unwrap();
        policy::Config::parse(&bytes).unwrap();
        let document = crate::toml_config::document(&bytes).unwrap();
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
        let opts = parse(&["/etc/bee/host.toml".to_owned()]).expect("the defaults parse");
        assert_eq!(opts.tun_name, DEFAULT_TUN_NAME);
        assert_eq!(opts.prefixes, default_prefixes());
        assert!(opts.coexist.is_empty());
        assert_eq!(opts.output, Path::new("/etc/bee/host.toml"));
    }
}
