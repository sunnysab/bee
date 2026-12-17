//! Linux 测试 fixture：自有 loopback 隔离命名空间内的私有 Mainline DHT 应答方，
//! 外加一个只发布已获准候选端点的发布器。
//!
//! 只给 `scripts/dht-process-check.py` 在自建的 user+netns 里使用：所有 socket 绑定
//! 127.0.0.1，DHT backend 只接受本私有 testnet 的 loopback 目标，
//! 不读写 loopback 之外的网络地址；secret 内容和派生 key 字节从不打印。
//!
//! 它不是生产 DHT 服务器，也不是公网发布器。这里的一次发布只说明本进程的私有 testnet
//! 里存在一条记录，不证明任何生产可达性，也不对外公告任何东西。
//!
//! 协议：stdout 每行一个 JSON 事件；stdin 每行一条命令，EOF 时退出。
//! 只接受一种命令：
//! `{"op":"publish","secret":"/abs/discovery.secret","network":"<64 位小写 hex>",
//! "ports":[<u16>,...],"foreign":false}`。
//! `foreign` 为真时改用固定 dummy key 发布，用于负控：应答方活着，合规 key 下没有记录。

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("DHT_PRIVATE_LAB_REQUIRES_LINUX");
    std::process::exit(2);
}

#[cfg(all(target_os = "linux", not(feature = "connectivity-dht")))]
fn main() {
    eprintln!("DHT_PRIVATE_LAB_REQUIRES_CONNECTIVITY_DHT");
    std::process::exit(2);
}

#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
mod lab {
    //! 私有 testnet 应答方与发布器的实现，只在启用 DHT backend 时编译。

    use bee_node::connectivity::{DiscoverySecret, dht::DhtBackend};
    use serde_json::{Map, Value, json};
    use std::{
        io::{self, BufRead, Read, Write},
        net::{Ipv4Addr, SocketAddrV4},
        path::{Path, PathBuf},
        process::ExitCode,
        time::Duration,
    };

    type Result<T> = std::result::Result<T, &'static str>;

    /// 负控 key：20 字节 ASCII 字面量，明确不从 secret 派生。
    const FOREIGN_KEY: [u8; 20] = *b"bee-dht-negative-ctl";
    /// 一条命令最多发布 4 个端口。
    const MAX_PORTS: usize = 4;
    /// 一行命令（含换行）的上限；超长行在交给 JSON 解析前就被拒绝。
    const MAX_COMMAND_BYTES: usize = 4096;
    /// mainline 客户端按秒补充请求预算，相邻两次查询之间留出 1 秒。
    const SETTLE: Duration = Duration::from_secs(1);

    /// 一条已校验的发布命令。
    struct Publish {
        secret: PathBuf,
        network: [u8; 6],
        ports: Vec<u16>,
        foreign: bool,
    }

    impl Publish {
        /// 读保护记录，只复制 20 字节 key，随后立刻释放 sidecar 锁。
        fn key(&self) -> Result<[u8; 20]> {
            if self.foreign {
                return Ok(FOREIGN_KEY);
            }
            let secret = DiscoverySecret::load(&self.secret, self.network).map_err(error_code)?;
            let key = secret
                .current()
                .map_err(error_code)
                .map(|key| *key.as_bytes());
            drop(secret); // 释放 <secret>.lock；daemon 可能同时要自己的副本。
            key
        }
    }

    /// 有界读取一行命令的原始字节；超长时丢弃该行剩余部分，由调用方发出 BAD_COMMAND。
    /// 不在这里解码 UTF-8，避免把恰好跨越上限的多字节字符误判为输入错误。
    fn read_command(input: &mut impl BufRead) -> io::Result<Vec<u8>> {
        let mut line = Vec::new();
        input
            .by_ref()
            .take((MAX_COMMAND_BYTES + 1) as u64)
            .read_until(b'\n', &mut line)?;
        if line.len() > MAX_COMMAND_BYTES && line.last() != Some(&b'\n') {
            input.skip_until(b'\n')?;
        }
        Ok(line)
    }

    pub(super) fn run() -> ExitCode {
        let testnet = match mainline::Testnet::builder(3).build() {
            Ok(testnet) => testnet,
            Err(_) => return fatal("DHT_PRIVATE_LAB_TESTNET_FAILED"),
        };
        let mut bootstrap = Vec::with_capacity(testnet.bootstrap.len());
        for address in &testnet.bootstrap {
            match address.parse::<SocketAddrV4>() {
                Ok(address) => bootstrap.push(address),
                Err(_) => return fatal("DHT_PRIVATE_LAB_BOOTSTRAP_INVALID"),
            }
        }
        // testnet 持有私有应答方节点，必须活到进程结束，发布期间不能 drop。
        let ready = json!({
            "event": "router_ready",
            "scope": "loopback-fixture",
            "bootstrap": bootstrap.iter().map(ToString::to_string).collect::<Vec<_>>(),
        });
        if emit(&ready).is_err() {
            return fatal("DHT_PRIVATE_LAB_STDOUT_FAILED");
        }
        let stdin = io::stdin();
        let mut input = stdin.lock();
        let mut failures = 0u64;
        loop {
            let line = match read_command(&mut input) {
                Ok(line) if line.is_empty() => break,
                Ok(line) => line,
                Err(_) => return fatal("DHT_PRIVATE_LAB_STDIN_FAILED"),
            };
            // Check the size first: oversized bytes need not be valid UTF-8. Within the bound,
            // invalid UTF-8 keeps the existing fatal stdin handling.
            let (event, succeeded) = if line.len() > MAX_COMMAND_BYTES {
                (failed(false, "BAD_COMMAND"), false)
            } else {
                match std::str::from_utf8(&line) {
                    Ok(line) => handle(&bootstrap, line),
                    Err(_) => return fatal("DHT_PRIVATE_LAB_STDIN_FAILED"),
                }
            };
            if emit(&event).is_err() {
                return fatal("DHT_PRIVATE_LAB_STDOUT_FAILED");
            }
            if !succeeded {
                failures = failures.saturating_add(1);
            }
        }
        if failures > 0 {
            // 每条失败事件已经单独发出，这里只留计数；EOF 仍然正常退出。
            eprintln!("DHT_PRIVATE_LAB_COMMAND_FAILURES={failures}");
        }
        ExitCode::SUCCESS
    }

    /// 处理一行命令，返回要发出的事件以及这次发布是否成功。
    fn handle(bootstrap: &[SocketAddrV4], line: &str) -> (Value, bool) {
        let command = match parse(line) {
            Ok(command) => command,
            Err(reason) => return (failed(false, reason), false),
        };
        match publish(bootstrap, &command) {
            Ok(event) => (event, true),
            Err(reason) => (failed(!command.foreign, reason), false),
        }
    }

    /// 失败事件只带稳定码：绝不回显 secret 路径或 key 字节。
    fn failed(compliant: bool, reason: &'static str) -> Value {
        json!({"event": "published", "verified": false, "compliant": compliant, "reason": reason})
    }

    fn publish(bootstrap: &[SocketAddrV4], command: &Publish) -> Result<Value> {
        let key = command.key()?;
        let publisher = open(bootstrap)?;
        let announced = announce(&publisher, key, &command.ports);
        let _ = publisher.close();
        announced?;
        let verifier = open(bootstrap)?;
        let visible = verify(&verifier, key, &command.ports);
        let _ = verifier.close();
        let (verified, lookup_peers) = visible?;
        if !verified {
            return Err("DHT_NOT_VISIBLE");
        }
        Ok(json!({
            "event": "published",
            "compliant": !command.foreign,
            "announced": targets(&command.ports),
            "verified": true,
            "lookup_peers": lookup_peers,
        }))
    }

    fn open(bootstrap: &[SocketAddrV4]) -> Result<DhtBackend> {
        DhtBackend::open(Ipv4Addr::LOCALHOST, bootstrap).map_err(error_code)
    }

    /// 先等 1 秒，再做一次 lookup 让 actor 确认自己的地址，随后逐端口公告。
    fn announce(backend: &DhtBackend, key: [u8; 20], ports: &[u16]) -> Result<()> {
        settle();
        backend.lookup(key).map_err(error_code)?;
        for port in ports {
            let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, *port);
            backend.announce(key, target).map_err(error_code)?;
        }
        Ok(())
    }

    /// 独立 backend 复核：每个目标端口都必须出现在同一个 key 的查询结果里。
    fn verify(backend: &DhtBackend, key: [u8; 20], ports: &[u16]) -> Result<(bool, usize)> {
        settle();
        let peers = backend.lookup(key).map_err(error_code)?;
        let visible = ports
            .iter()
            .all(|port| peers.contains(&SocketAddrV4::new(Ipv4Addr::LOCALHOST, *port)));
        Ok((visible, peers.len()))
    }

    fn settle() {
        std::thread::sleep(SETTLE);
    }

    /// 只发布 127.0.0.1 上的目标端口。
    fn targets(ports: &[u16]) -> Vec<String> {
        ports
            .iter()
            .map(|port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, *port).to_string())
            .collect()
    }

    /// 只接受一种命令形状：多余、缺失的字段、坏 JSON、未知 op 都按 BAD_COMMAND 处理。
    fn parse(line: &str) -> Result<Publish> {
        let value: Value = serde_json::from_str(line).map_err(|_| "BAD_COMMAND")?;
        let object = value.as_object().ok_or("BAD_COMMAND")?;
        let mut names = object.keys().map(String::as_str).collect::<Vec<_>>();
        names.sort_unstable();
        if names != ["foreign", "network", "op", "ports", "secret"] {
            return Err("BAD_COMMAND");
        }
        if field(object, "op")?.as_str() != Some("publish") {
            return Err("BAD_COMMAND");
        }
        let text = field(object, "secret")?.as_str().ok_or("BAD_COMMAND")?;
        let secret = Path::new(text);
        if !secret.is_absolute() {
            return Err("BAD_COMMAND");
        }
        let text = field(object, "network")?.as_str().ok_or("BAD_COMMAND")?;
        let network = network_id(text)?;
        let values = field(object, "ports")?.as_array().ok_or("BAD_COMMAND")?;
        Ok(Publish {
            secret: secret.to_path_buf(),
            network,
            ports: unique_ports(values)?,
            foreign: field(object, "foreign")?.as_bool().ok_or("BAD_COMMAND")?,
        })
    }

    fn field<'a>(object: &'a Map<String, Value>, name: &str) -> Result<&'a Value> {
        object.get(name).ok_or("BAD_COMMAND")
    }

    /// 12 位小写 hex 的 network id；只做形状校验，语义由保护记录自己核对。
    fn network_id(text: &str) -> Result<[u8; 6]> {
        let hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
        if text.len() != 12 || !text.bytes().all(hex) {
            return Err("BAD_COMMAND");
        }
        let mut network = [0u8; 6];
        for (index, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let digit = |b| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
            network[index] = digit(pair[0]) * 16 + digit(pair[1]);
        }
        Ok(network)
    }

    /// 命令最多给出 4 个端口；先去重，非零值保证结果仍为 1..=4 个端口。
    fn unique_ports(values: &[Value]) -> Result<Vec<u16>> {
        if values.is_empty() || values.len() > MAX_PORTS {
            return Err("BAD_COMMAND");
        }
        let mut ports: Vec<u16> = Vec::with_capacity(values.len());
        for value in values {
            let port = value.as_u64().ok_or("BAD_COMMAND")?;
            let port = u16::try_from(port).map_err(|_| "BAD_COMMAND")?;
            if port == 0 {
                return Err("BAD_COMMAND");
            }
            if !ports.contains(&port) {
                ports.push(port);
            }
        }
        Ok(ports)
    }

    /// SDK 错误只还原成固定的 ASCII 码，不格式化可能带路径的 I/O 详情。
    fn error_code(error: bee_core::Error) -> &'static str {
        match error {
            bee_core::Error::Invalid(code) => code,
            _ => "DHT_ERROR",
        }
    }

    fn emit(event: &Value) -> Result<()> {
        let text = serde_json::to_string(event).map_err(|_| "ENCODE")?;
        let mut stdout = io::stdout().lock();
        stdout.write_all(text.as_bytes()).map_err(|_| "STDOUT")?;
        stdout.write_all(b"\n").map_err(|_| "STDOUT")?;
        stdout.flush().map_err(|_| "STDOUT")
    }

    fn fatal(code: &'static str) -> ExitCode {
        // 启动失败没有可发出的发布事件，只留稳定码在 stderr。
        eprintln!("{code}");
        ExitCode::FAILURE
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Cursor;

        #[test]
        fn command_lines_are_bounded_before_json() {
            let mut input = Cursor::new(b"one\ntwo\n".to_vec());
            assert_eq!(read_command(&mut input).unwrap(), b"one\n");
            assert_eq!(read_command(&mut input).unwrap(), b"two\n");
            assert!(read_command(&mut input).unwrap().is_empty());

            let mut oversized = vec![b'x'; MAX_COMMAND_BYTES + 2];
            oversized.extend_from_slice(b"\nok\n");
            let mut input = Cursor::new(oversized);
            let line = read_command(&mut input).unwrap();
            assert_eq!(line.len(), MAX_COMMAND_BYTES + 1);
            assert_eq!(read_command(&mut input).unwrap(), b"ok\n");
        }

        #[test]
        fn oversized_line_may_end_in_a_split_multibyte_sequence() {
            let mut oversized = vec![b'x'; MAX_COMMAND_BYTES];
            oversized.extend_from_slice("é".as_bytes());
            oversized.push(b'\n');
            oversized.extend_from_slice(b"ok\n");
            let mut input = Cursor::new(oversized);
            let line = read_command(&mut input).unwrap();
            assert_eq!(line.len(), MAX_COMMAND_BYTES + 1);
            assert_eq!(line.last(), Some(&0xc3));
            assert!(std::str::from_utf8(&line).is_err());
            assert_eq!(read_command(&mut input).unwrap(), b"ok\n");
        }

        #[test]
        fn port_values_are_bounded_before_allocation() {
            assert_eq!(unique_ports(&[]), Err("BAD_COMMAND"));
            assert_eq!(unique_ports(&[json!(1), json!(1)]), Ok(vec![1]));
            let too_many = vec![json!(1); MAX_PORTS + 1];
            assert_eq!(unique_ports(&too_many), Err("BAD_COMMAND"));
            assert_eq!(unique_ports(&[json!(0)]), Err("BAD_COMMAND"));
            assert_eq!(unique_ports(&[json!(65536)]), Err("BAD_COMMAND"));
        }
    }
}

#[cfg(all(target_os = "linux", feature = "connectivity-dht"))]
fn main() -> std::process::ExitCode {
    // 意外 panic 不打印可能带路径的详情，避免把 secret 位置写进日志。
    std::panic::set_hook(Box::new(|_| eprintln!("DHT_PRIVATE_LAB_PANIC")));
    lab::run()
}
