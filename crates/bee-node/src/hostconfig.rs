//! 宿主配置生成器：把服务账户与接口参数换成 `bee member run --mode host` 读取的文档。
//!
//! 操作员不再手填 UID/GID、前缀或整份宿主 TOML。渲染是纯函数，普通用户也能单元测试；权限
//! 检查与 NSS 查询只在 CLI 路径上，因为 `bee-host@.service` 就是以 root 跑的。生成的字节必须
//! 先通过 `service::host::policy::Config` 的既有校验，再落盘；已存在的路径一律拒绝。
use crate::service::host::policy::{self, Coexist, MAX_COEXIST};
use bee_core::{Error, Result};
use serde_json::{Value, json};
use std::{
    ffi::{CStr, CString},
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
/// 成员配置的默认位置，与 `bee.service` 的配置路径一致。
const DEFAULT_MEMBER_CONFIG: &str = "/etc/bee/member/member.toml";
/// 接口名缺省值。
const DEFAULT_TUN_NAME: &str = "bee";
/// 成员 NodeIP 的派生段：IPv4 是 `172.29` 加 NodeID 低 2 字节，IPv6 是 `fd42:6::` 加低 8 字节。
const DEFAULT_PREFIXES: [&str; 2] = ["172.29.0.0/16", "fd42:6::/64"];
/// 服务账户名；宿主入口以它的 uid/gid 降权运行成员。
const SERVICE_ACCOUNT: &str = "bee";
/// 重复选项的上限，与宿主策略的 `MAX_PREFIXES` 一致。
const MAX_PREFIXES: usize = 16;
const TAILSCALE: Coexist = Coexist {
    fwmark: 0x80000,
    mask: 0xff0000,
    priority: 5200,
};
/// `getpwnam_r` 的缓冲区起点；不够时按 `ERANGE` 翻倍，直到上限。
const NSS_BUFFER: usize = 4096;
const NSS_BUFFER_MAX: usize = 64 * 1024;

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
fn render(
    runtime_uid: u32,
    runtime_gid: u32,
    member_config: &Path,
    tun_name: &str,
    prefixes: &[String],
    coexist: &[Coexist],
) -> Result<Vec<u8>> {
    absolute(member_config)?;
    let mut document = toml_edit::DocumentMut::new();
    document["member_config"] = toml_edit::value(member_config.to_string_lossy().into_owned());
    document["runtime_uid"] = toml_edit::value(i64::from(runtime_uid));
    document["runtime_gid"] = toml_edit::value(i64::from(runtime_gid));
    document["tun_name"] = toml_edit::value(tun_name);
    let mut array = toml_edit::Array::new();
    for prefix in prefixes {
        array.push(prefix.as_str());
    }
    document["allowed_prefixes"] = toml_edit::value(array);
    for (field, comment) in [
        (
            "member_config",
            "宿主 TUN 策略；文件应由管理员持有，权限为 0600。\n成员配置的绝对路径。",
        ),
        ("runtime_uid", "成员进程降权后的用户 ID，不得为 root。"),
        ("runtime_gid", "成员进程降权后的主组 ID，不得为 root。"),
        ("tun_name", "宿主 TUN 设备名称。"),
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

/// 服务账户的一次 NSS 查询结果：登录 uid 与主组 gid。
struct Account {
    uid: u32,
    gid: u32,
}

/// 用 libc 的 NSS 接口解析账户，不读 `/etc/passwd` 文本，也不解析 shadow。
///
/// 主组只取 `passwd` 条目里的数字 gid，不要求同名组存在或叫 `bee`：容器、目录服务和普通
/// 发行版都可能给 `bee` 账户分配镜像里的其它主组。解析不到（或查询本身失败）都按账户不存在
/// 报告：两种情况都意味着这台机器上没有可用的服务账户，操作员要做的动作相同。
fn account(name: &str) -> Result<Account> {
    let name = CString::new(name).map_err(|_| Error::Invalid("HOST_CONFIG_ACCOUNT_INVALID"))?;
    let entry = passwd(&name).ok_or(Error::Invalid("HOST_CONFIG_ACCOUNT_MISSING"))?;
    ids(entry.0, entry.1)
}

/// 只有数字身份是策略；账户名和组名不参与判断。
fn ids(uid: u32, gid: u32) -> Result<Account> {
    // 谁都不能拿 root 运行成员，`(uid_t) - 1` 也不是可用的身份。
    if uid == 0 || gid == 0 {
        return Err(Error::Invalid("HOST_CONFIG_ACCOUNT_INVALID"));
    }
    Ok(Account { uid, gid })
}

/// `getpwnam_r` 的 `(uid, gid)`；没有这个账户时返回 `None`。
fn passwd(name: &CStr) -> Option<(u32, u32)> {
    let mut buffer = NSS_BUFFER;
    while buffer <= NSS_BUFFER_MAX {
        let mut bytes = vec![0u8; buffer];
        // SAFETY: all pointers reference live locals for the whole call; `getpwnam_r` writes only
        // inside the buffer it was given and the values it returns are copied out immediately.
        let (code, entry) = unsafe {
            let mut entry: libc::passwd = std::mem::zeroed();
            let mut found: *mut libc::passwd = std::ptr::null_mut();
            let code = libc::getpwnam_r(
                name.as_ptr(),
                &mut entry,
                bytes.as_mut_ptr().cast::<libc::c_char>(),
                bytes.len(),
                &mut found,
            );
            (code, (!found.is_null()).then_some(entry))
        };
        match (code, entry) {
            (0, Some(entry)) => return Some((entry.pw_uid, entry.pw_gid)),
            (0, None) => return None,
            // A short buffer is the only reason to retry; anything else cannot resolve the name.
            (libc::ERANGE, _) => buffer *= 2,
            _ => return None,
        }
    }
    None
}

/// 输出只能落在 root 拥有的真实目录里，且组和其他用户不能改写它。
fn checked_parent(path: &Path) -> Result<PathBuf> {
    let parent = path.parent().ok_or_else(bad)?;
    if parent.as_os_str().is_empty() {
        return Err(bad());
    }
    let metadata = std::fs::symlink_metadata(parent)
        .map_err(|_| Error::Invalid("UNSAFE_PROVISION_CONFIG_FILE"))?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(Error::Invalid("UNSAFE_PROVISION_CONFIG_FILE"));
    }
    Ok(parent.to_path_buf())
}

/// `O_EXCL` + 0600：只建立一次，不跟随符号链接，文件与目录一起落盘。
///
/// 创建成功之后的任何失败都会尽力删掉自己刚建的那个文件：否则一份不完整的文档会留在原地，
/// 之后每次重试都被 `HOST_CONFIG_EXISTS` 拦住。删除失败只忽略，不改返回的原始错误；打开时
/// 报“已存在”那一路没有创建过任何文件，因此不进入这段清理。
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = checked_parent(path)?;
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
        file.sync_all()?;
        File::open(&parent)?.sync_all()?;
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
    member_config: PathBuf,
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
    let (member_config, rest) = option(arguments, "--member-config")?;
    let (tun_name, rest) = option(rest, "--tun-name")?;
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
    let member_config = PathBuf::from(member_config.unwrap_or(DEFAULT_MEMBER_CONFIG));
    let output = PathBuf::from(output);
    // 两条路径先做绝对性检查，这样普通用户也能看到参数本身被拒绝，而不是先撞上 root 检查。
    absolute(&member_config)?;
    absolute(&output)?;
    let prefixes = if prefixes.is_empty() {
        DEFAULT_PREFIXES.map(str::to_owned).to_vec()
    } else {
        prefixes.iter().map(|value| (*value).to_owned()).collect()
    };
    Ok(Options {
        member_config,
        tun_name: tun_name.unwrap_or(DEFAULT_TUN_NAME).to_owned(),
        prefixes,
        coexist,
        output,
    })
}

/// Generates a host policy, optionally with fwmark prohibit selectors.
pub fn run(arguments: &[String]) -> Result<Value> {
    let Options {
        member_config,
        tun_name,
        prefixes,
        coexist,
        output,
    } = parse(arguments)?;
    // SAFETY: geteuid 只读取本进程的有效用户 ID。
    if unsafe { libc::geteuid() } != 0 {
        return Err(Error::Invalid("HOST_CONFIG_REQUIRES_ROOT"));
    }
    let account = account(SERVICE_ACCOUNT)?;
    let bytes = render(
        account.uid,
        account.gid,
        &member_config,
        &tun_name,
        &prefixes,
        &coexist,
    )?;
    // 先跑既有的宿主策略校验：失败时原样返回它的稳定错误码，也不会留下文件。
    policy::Config::parse(&bytes)?;
    write(&output, &bytes)?;
    Ok(json!({
        "event": "host_config_created",
        "path": output.to_string_lossy(),
        "member_config": member_config.to_string_lossy(),
        "runtime_uid": account.uid,
        "runtime_gid": account.gid,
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
        render(
            1000,
            1001,
            Path::new(DEFAULT_MEMBER_CONFIG),
            DEFAULT_TUN_NAME,
            &default_prefixes(),
            &[],
        )
        .expect("the default document renders")
    }

    fn code(result: Result<()>) -> &'static str {
        match result {
            Ok(()) => "OK",
            Err(Error::Invalid(code)) => code,
            Err(_) => "OTHER",
        }
    }

    #[test]
    fn the_default_document_carries_the_service_account_and_both_derived_prefixes() {
        let value: Value = crate::toml_config::value_tree(&rendered()).unwrap();
        assert_eq!(value["member_config"], json!(DEFAULT_MEMBER_CONFIG));
        assert_eq!(value["runtime_uid"], json!(1000));
        assert_eq!(value["runtime_gid"], json!(1001));
        assert_eq!(value["tun_name"], json!(DEFAULT_TUN_NAME));
        assert_eq!(value["allowed_prefixes"], json!(DEFAULT_PREFIXES.to_vec()));
        // 字段表恰好这几项：`tun_gso` 不写出来，宿主入口采用自动协商。
        assert_eq!(value.as_object().unwrap().len(), 5);
        assert!(value.get("tun_gso").is_none());
        let mut names: Vec<_> = value.as_object().unwrap().keys().cloned().collect();
        names.sort();
        assert_eq!(
            names,
            [
                "allowed_prefixes",
                "member_config",
                "runtime_gid",
                "runtime_uid",
                "tun_name"
            ]
        );
    }

    #[test]
    fn a_primary_numeric_gid_needs_no_matching_group_name() {
        // The NSS account path only carries the passwd primary gid; rendering and policy must
        // accept a numeric gid that has no group entry called `bee`.
        let bytes = render(
            1000,
            4242,
            Path::new(DEFAULT_MEMBER_CONFIG),
            DEFAULT_TUN_NAME,
            &default_prefixes(),
            &[],
        )
        .expect("an arbitrary primary gid renders");
        assert!(policy::Config::parse(&bytes).is_ok());
        let value: Value = crate::toml_config::value_tree(&bytes).unwrap();
        assert_eq!(value["runtime_uid"], json!(1000));
        assert_eq!(value["runtime_gid"], json!(4242));
    }

    #[test]
    fn the_numeric_service_identity_is_never_root() {
        assert_eq!(ids(1000, 4242).expect("an unprivileged pair").uid, 1000);
        assert_eq!(ids(1000, 4242).expect("an unprivileged pair").gid, 4242);
        for (uid, gid) in [(0, 4242), (1000, 0), (0, 0)] {
            assert_eq!(
                code(ids(uid, gid).map(|_| ())),
                "HOST_CONFIG_ACCOUNT_INVALID",
                "{uid}:{gid}"
            );
        }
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
        for comment in [
            "# 宿主 TUN 策略",
            "# 成员配置的绝对路径",
            "# 成员进程降权后的用户 ID",
            "# 成员进程降权后的主组 ID",
            "# 宿主 TUN 设备名称",
            "# 允许配置的私有地址与路由前缀",
        ] {
            assert!(text.contains(comment), "missing {comment}");
        }
        assert!(!text.contains("\"tun_gso\""));
    }

    #[test]
    fn an_invalid_interface_name_is_refused() {
        for name in ["", "0123456789abcdef", "tun 0", "tun/0", "tun.0", "tunnél"] {
            let bytes = render(
                1000,
                1001,
                Path::new(DEFAULT_MEMBER_CONFIG),
                name,
                &default_prefixes(),
                &[],
            )
            .expect("rendering does not judge the name");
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
            let bytes = render(
                1000,
                1001,
                Path::new(DEFAULT_MEMBER_CONFIG),
                DEFAULT_TUN_NAME,
                &[prefix.to_owned()],
                &[],
            )
            .unwrap();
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
            let bytes = render(
                1000,
                1001,
                Path::new(DEFAULT_MEMBER_CONFIG),
                DEFAULT_TUN_NAME,
                &prefixes,
                &[],
            )
            .unwrap();
            assert_eq!(
                code(policy::Config::parse(&bytes).map(|_| ())),
                "HOST_PREFIX_HOST_BITS",
                "{prefixes:?}"
            );
        }
        let duplicated = ["172.29.0.0/16".to_owned(), "172.29.0.0/16".to_owned()];
        let bytes = render(
            1000,
            1001,
            Path::new(DEFAULT_MEMBER_CONFIG),
            DEFAULT_TUN_NAME,
            &duplicated,
            &[],
        )
        .unwrap();
        assert_eq!(
            code(policy::Config::parse(&bytes).map(|_| ())),
            "HOST_PREFIX_OVERLAP"
        );
    }

    #[test]
    fn a_relative_member_configuration_is_refused_while_rendering() {
        for member in ["member.toml", "./member.toml", "bee/member.toml"] {
            assert_eq!(
                code(
                    render(
                        1000,
                        1001,
                        Path::new(member),
                        DEFAULT_TUN_NAME,
                        &default_prefixes(),
                        &[],
                    )
                    .map(|_| ())
                ),
                "BAD_PROVISION_CONFIG",
                "{member}"
            );
        }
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
        // 相对成员配置路径同样在参数阶段被拒。
        let mut relative_member = vec!["--member-config".to_owned(), "member.toml".to_owned()];
        relative_member.extend(with_output.clone());
        assert_eq!(
            code(parse(&relative_member).map(|_| ())),
            "BAD_PROVISION_CONFIG"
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
        let bytes = render(
            1000,
            1001,
            &opts.member_config,
            &opts.tun_name,
            &opts.prefixes,
            &opts.coexist,
        )
        .unwrap();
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
        assert_eq!(opts.member_config, Path::new(DEFAULT_MEMBER_CONFIG));
        assert_eq!(opts.tun_name, DEFAULT_TUN_NAME);
        assert_eq!(opts.prefixes, default_prefixes());
        assert!(opts.coexist.is_empty());
        assert_eq!(opts.output, Path::new("/etc/bee/host.toml"));
    }
}
