//! Two real daemon-mode member processes that can only meet through a private DHT.
//!
//! 每个用例在独立的 network namespace 内运行，只使用私有 Testnet 路由器或对端成员做 DHT 引导。
//! 业务字节用例在私有网桥上连接两个 host 成员，各自的 TUN、TCP 客户端和后端都在相应成员的
//! network namespace 内。其余两个用例运行 userspace 成员，无需 TUN。NAT-PMP 应答器留在测试进程内。
//! 用例不访问公网或宿主网络；只有 DHT 记录提供成员的初始对端地址。
//!
//! The publisher's first cycle runs at start, and its next cycle can publish once it has approval
//! from its own mapping observation. With external routers the reader starts after publication;
//! without them both peers must run before the first peer can publish. No period is shortened,
//! no internal state is fabricated and no readiness is faked.
//!
//! Nothing is skipped depending on the environment: the opt-in below refuses a parent user
//! namespace or an unshared-but-identical network namespace instead of passing quietly.
//!
//! # 运行方法
//!
//! 先构建测试二进制，再进入隔离环境。host 用例需要可用的 `/dev/net/tun`，并以宿主 root
//! 映射成 user namespace 的 root，使成员能验证 `/usr/bin/ip` 的所有者。工作树路径须能由映射后的
//! root 访问，例如放在可遍历的目录下；临时目录由私有 mount namespace 内的 tmpfs 提供。
//!
//! ```text
//! mkdir -p .tmp
//! export TMPDIR="$PWD/.tmp" TMP="$PWD/.tmp" TEMP="$PWD/.tmp"
//! BIN=$(cargo test -p bee-cli --locked --test dht_process --no-run --message-format=json \
//!   | jq -r 'select(.reason=="compiler-artifact" and .executable
//!            and .target.name=="dht_process") | .executable' | tail -1)
//! timeout -k 10s 400s sudo -n unshare --user --map-root-user --net --mount --propagation private -- \
//!   sh -ec 'mount -t tmpfs -o mode=0700,size=256m tmpfs "$PWD/.tmp"; \
//!     export TMPDIR="$PWD/.tmp" TMP="$PWD/.tmp" TEMP="$PWD/.tmp" MESH_DHT_PROCESS_CELL=1; exec "$@"' \
//!   dht-process "$BIN" --ignored --nocapture --test-threads=1
//! ```
//!
//! 可加 `--exact` 和用例名只运行一项。外层 `timeout` 为整组用例提供总时限。
#![cfg(all(
    target_os = "linux",
    feature = "connectivity-dht",
    feature = "connectivity-mapping"
))]

use bee_core::{NodeId, membership::Ticket};
use mainline::Testnet;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, BufRead, BufReader, Read},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, ExitStatus, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Explicit opt-in; no cell runs without it.
const CELL: &str = "MESH_DHT_PROCESS_CELL";
/// The only NAT-PMP control port the bound client dials.
const PMP_PORT: u16 = 5351;
/// One shipped lookup period plus room for the authentication it enables. This is the budget of
/// every wait that depends on the publisher's own cycle; no period is shortened for the test.
const CYCLE: Duration = Duration::from_secs(90);
/// Bounded quiet window of the negative cell.
const QUIET: Duration = Duration::from_secs(45);
/// One daemon's own readiness, measured from a control reply.
const READY: Duration = Duration::from_secs(30);
/// One local command or one control call.
const COMMAND: Duration = Duration::from_secs(20);
/// A backend or client that prints one line and then serves one connection.
const PEER: Duration = Duration::from_secs(90);

use bee_core::encoding::hex;

/// One owned child that is always reaped, including while a panicking assertion unwinds past it.
/// This is the same small mechanism the daemons use, not a second process framework.
struct Guarded(Option<Child>);
impl Guarded {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn child(&mut self) -> &mut Child {
        self.0.as_mut().expect("owned child")
    }

    fn stdout(&mut self) -> &mut ChildStdout {
        self.child().stdout.as_mut().expect("piped stdout")
    }

    /// Collects the child and returns its status; later drops do nothing.
    fn finish(mut self, budget: Duration, what: &str) -> ExitStatus {
        let mut child = self.0.take().expect("owned child");
        reap(&mut child, budget, what)
    }
}
impl Drop for Guarded {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Waits for one owned child up to `budget`, killing and reaping it when the deadline passes, so a
/// hung command never outlives the test.
fn reap(child: &mut Child, budget: Duration, what: &str) -> ExitStatus {
    let deadline = Instant::now() + budget;
    loop {
        if let Some(status) = child
            .try_wait()
            .unwrap_or_else(|error| panic!("{what}: wait failed: {error}"))
        {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{what}: deadline after {budget:?}");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// Collects both pipes while the child is running. The same deadline covers process exit and pipe
/// EOF, even if a descendant keeps a write end open after the child exits.
fn capture_output(child: Child, budget: Duration) -> io::Result<Output> {
    let mut child = Guarded::new(child);
    use rustix::event::{PollFd, PollFlags, poll};
    use std::os::fd::OwnedFd;
    let stdout = child.child().stdout.take().expect("piped stdout");
    let stderr = child.child().stderr.take().expect("piped stderr");
    let pipes = [OwnedFd::from(stdout), OwnedFd::from(stderr)];
    let mut open = [true; 2];
    let mut output = [Vec::new(), Vec::new()];
    let mut buffer = [0; 8192];
    let deadline = Instant::now() + budget;
    loop {
        if let Some(status) = child.child().try_wait()?
            && !open.contains(&true)
        {
            let [stdout, stderr] = output;
            return Ok(Output {
                status,
                stdout,
                stderr,
            });
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // Wake periodically to check child exit, even when the pipes are already closed.
        let timeout = left.min(Duration::from_millis(10)).try_into().unwrap();
        let mut fds = pipes
            .each_ref()
            .map(|pipe| PollFd::new(pipe, PollFlags::IN));
        let mut active = 0;
        for (i, &enabled) in open.iter().enumerate() {
            if enabled {
                fds.swap(active, i);
                active += 1;
            }
        }
        match poll(&mut fds[..active], Some(&timeout)) {
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        // 每个已就绪的管道只读一块，让另一端和截止时间也能得到处理。
        let mut events = fds[..active].iter();
        for (i, enabled) in open.iter_mut().enumerate() {
            if !*enabled || events.next().unwrap().revents().is_empty() {
                continue;
            }
            match rustix::io::read(&pipes[i], &mut buffer[..]) {
                Ok(0) => *enabled = false,
                Ok(n) => output[i].extend_from_slice(&buffer[..n]),
                Err(rustix::io::Errno::INTR) => (),
                Err(error) => return Err(error.into()),
            }
        }
    }
}

/// One owned command with a bounded deadline, no shell and no inherited stdin.
fn run(mut command: Command, what: &str) -> String {
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("{what}: spawn failed: {error}"));
    let output = capture_output(child, COMMAND).unwrap_or_else(|error| {
        if error.kind() == io::ErrorKind::TimedOut {
            panic!("{what}: deadline after {COMMAND:?}");
        }
        panic!("{what}: output collection failed: {error}");
    });
    let stdout = String::from_utf8(output.stdout)
        .unwrap_or_else(|error| panic!("{what}: unreadable stdout: {error}"));
    assert!(
        output.status.success(),
        "{what}: exit={:?} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr),
    );
    stdout
}

#[test]
fn captures_both_pipes_without_waiting_for_child_exit() {
    const BYTES: usize = 2 * 1024 * 1024;
    // Both streams stay open while the child writes more than a pipe buffer to each, beginning
    // with stderr. Waiting for exit or draining either stream to EOF in isolation would hang.
    let child = Command::new("sh")
        .args([
            "-ec",
            "head -c \"$1\" /dev/zero >&2; exec head -c \"$1\" /dev/zero",
            "pipe-fill",
            &BYTES.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let output = capture_output(child, Duration::from_secs(5)).unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout.len(), BYTES);
    assert_eq!(output.stderr.len(), BYTES);
}

/// Runs `ip` in this namespace, or in one owned business namespace when `ns` is given.
fn ip(ns: Option<&Path>, argv: &[&str]) {
    let command = match ns {
        None => {
            let mut command = Command::new("ip");
            command.args(argv);
            command
        }
        Some(ns) => {
            let mut command = Command::new("nsenter");
            command
                .arg(format!("--net={}", ns.display()))
                .arg("--")
                .arg("ip")
                .args(argv);
            command
        }
    };
    run(command, "owned ip");
}

fn spawn_in(ns: Option<&Path>, program: &str, argv: &[&str]) -> Child {
    let mut command = match ns {
        None => {
            let mut command = Command::new(program);
            command.args(argv);
            command
        }
        Some(ns) => {
            let mut command = Command::new("nsenter");
            command
                .arg(format!("--net={}", ns.display()))
                .arg("--")
                .arg(program)
                .args(argv);
            command
        }
    };
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|error| panic!("{program}: spawn failed: {error}"))
}

/// Owner of one network namespace, as the kernel reports it: the user namespace its file
/// descriptor belongs to. `NS_GET_USERNS` has no side effect, so a refusal here changes nothing.
fn netns_owner(path: &Path) -> std::io::Result<(u64, u64)> {
    let file = fs::File::open(path)?;
    // SAFETY: a live descriptor and the UAPI request code from `libc`; the returned descriptor is
    // owned by this call and closed through `File`.
    let owned = unsafe { libc::ioctl(file.as_raw_fd(), libc::NS_GET_USERNS) };
    if owned < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned this descriptor and nothing else owns it.
    let owned = unsafe { fs::File::from_raw_fd(owned) };
    let metadata = owned.metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

/// The cell refuses any namespace but one freshly created owned user and network pair.
///
/// Ownership is read from the kernel: the network namespace's own user namespace must be the one
/// this process runs in. A different owner, an unreadable descriptor or a failed query is refused
/// before any system operation, and the query itself has no side effect, so a refusal cannot
/// disturb the namespace it inspected.
fn require_owned_cell() {
    assert_eq!(
        std::env::var(CELL).as_deref(),
        Ok("1"),
        "{CELL}=1 is required; no experiment runs without the explicit opt-in"
    );
    let mapping: Vec<String> = fs::read_to_string("/proc/self/uid_map")
        .unwrap()
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    assert_ne!(
        mapping,
        ["0", "0", "4294967295"],
        "an owned user namespace is required, not the host one"
    );
    let user = fs::metadata("/proc/self/ns/user").unwrap();
    let owner = netns_owner(Path::new("/proc/self/ns/net")).unwrap_or_else(|error| {
        panic!("the network namespace has no readable user namespace owner: {error}")
    });
    assert_eq!(
        owner,
        (user.dev(), user.ino()),
        "the network namespace is not owned by this process's user namespace"
    );
    // The owner proves the pair; `lo` alone proves no other interface was configured yet, so the
    // cell starts from a namespace nothing else has touched.
    let links = run(
        {
            let mut command = Command::new("ip");
            command.args(["-j", "link", "show"]);
            command
        },
        "ip link show",
    );
    let links: Value = serde_json::from_str(&links).unwrap();
    let names: Vec<&str> = links
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|link| link["ifname"].as_str())
        .collect();
    assert_eq!(
        names,
        ["lo"],
        "an owned network namespace with only `lo` is required, found {names:?}"
    );
}

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "dht-{:016x}",
            u64::from_be_bytes(bee_core::random().unwrap())
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir.canonicalize().unwrap())
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn directory(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

/// One member's own files. The authority secret stays in this process and is never written.
struct NodeFiles {
    role: &'static str,
    id: NodeId,
    identity: PathBuf,
    ticket: PathBuf,
    grant: Ticket,
    management: Value,
    ipv4: String,
}

struct Fixture {
    network: [u8; 6],
    authority: [u8; 32],
    nodes: Vec<NodeFiles>,
}

fn fixture(dir: &Path) -> Fixture {
    let generated = dir.join("managed-fixture");
    bee_node::service::fixture::create(&generated, 2).unwrap();
    let public: Value =
        serde_json::from_slice(&fs::read(generated.join("public.json")).unwrap()).unwrap();
    let nodes: Vec<_> = ["a", "b"]
        .into_iter()
        .enumerate()
        .map(|(index, role)| {
            directory(&dir.join(role));
            let member = &public["members"][index];
            let identity = PathBuf::from(member["identity_file"].as_str().unwrap());
            let ticket = PathBuf::from(member["ticket_file"].as_str().unwrap());
            NodeFiles {
                role,
                id: bee_local_config::identity::load(&identity).unwrap().id(),
                grant: Ticket::decode(&fs::read(&ticket).unwrap()).unwrap(),
                identity,
                ticket,
                management: member["management"].clone(),
                ipv4: member["ipv4"].as_str().unwrap().to_owned(),
            }
        })
        .collect();
    let root = public["roots"][0].as_str().unwrap();
    let authority = bee_core::encoding::decode_mixed::<32>(root).unwrap();
    Fixture {
        network: nodes[0].grant.claims.network,
        authority,
        nodes,
    }
}

/// One protected discovery record shared by both members, and one seed list per member that
/// binds its own owner and holds only the other member's grant.
fn discovery_material(dir: &Path, fixture: &Fixture) {
    let first = dir.join("a/discovery.secret");
    drop(bee_node::connectivity::DiscoverySecret::create(&first, fixture.network).unwrap());
    let second = dir.join("b/discovery.secret");
    fs::copy(&first, &second).unwrap();
    fs::set_permissions(&second, fs::Permissions::from_mode(0o600)).unwrap();
    for (index, node) in fixture.nodes.iter().enumerate() {
        let peer = &fixture.nodes[1 - index];
        let path = dir.join(node.role).join("discovery.seeds");
        drop(
            bee_node::connectivity::DiscoverySeeds::create(
                &path,
                fixture.network,
                node.id,
                std::slice::from_ref(&peer.grant),
            )
            .unwrap(),
        );
    }
}

/// A business namespace kept alive for the TUN traffic assertions.
struct Keeper {
    child: Child,
    ns: PathBuf,
}

impl Keeper {
    /// Starts one keeper that reports the inode of its own network namespace. The child reports
    /// it itself, so a parent-side `stat` can never observe the namespace before `unshare` ran.
    fn new() -> Self {
        let mut child = Command::new("unshare")
            .args([
                "--net",
                "--",
                "sh",
                "-c",
                "printf '%s\\n' \"$(stat -Lc %i /proc/self/ns/net)\"; exec sleep 900",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("owned business namespace");
        let mut reported = String::new();
        BufReader::new(child.stdout.as_mut().unwrap())
            .read_line(&mut reported)
            .expect("keeper reports its namespace");
        let inode = reported
            .trim()
            .parse::<u64>()
            .unwrap_or_else(|_| panic!("keeper namespace inode: {reported:?}"));
        let path = PathBuf::from(format!("/proc/{}/ns/net", child.id()));
        assert_eq!(
            fs::metadata(&path).unwrap().ino(),
            inode,
            "the reported and observed business namespaces differ"
        );
        ip(Some(&path), &["link", "set", "lo", "up"]);
        Self { child, ns: path }
    }
}
impl Drop for Keeper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A test-only RFC 6886 responder on the one fixed control port. It answers the two requests the
/// bound client sends and grants the requested private port as the external port, so the answer is
/// this member's own mapped tuple and never an invented one.
struct Natpmp {
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<(u64, u64)>>,
}

impl Natpmp {
    fn start(gateway: Ipv4Addr, external: Ipv4Addr) -> Self {
        let socket = UdpSocket::bind((gateway, PMP_PORT)).expect("owned NAT-PMP port");
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            let (mut addresses, mut mappings) = (0, 0);
            let mut buffer = [0u8; 64];
            while !flag.load(Ordering::Acquire) {
                let (length, peer) = match socket.recv_from(&mut buffer) {
                    Ok(request) => request,
                    // The read timeout is the only way this thread notices a pending stop.
                    Err(_) => continue,
                };
                // RFC 6886: [0,0] asks for the external address, [0,1,..] for one UDP mapping.
                let response = match &buffer[..length] {
                    [0, 0] => {
                        addresses += 1;
                        let mut response = vec![0, 0x80, 0, 0];
                        response.extend_from_slice(&0u32.to_be_bytes());
                        response.extend_from_slice(&external.octets());
                        response
                    }
                    [0, 1, 0, 0, private @ ..] if private.len() == 8 => {
                        mappings += 1;
                        let mut response = vec![0, 0x81, 0, 0];
                        response.extend_from_slice(&0u32.to_be_bytes());
                        response.extend_from_slice(&private[..2]);
                        response.extend_from_slice(&private[..2]);
                        response.extend_from_slice(&private[4..]);
                        response
                    }
                    // A PCP probe or a release notification is read and ignored.
                    _ => continue,
                };
                let _ = socket.send_to(&response, peer);
            }
            (addresses, mappings)
        });
        Self {
            stop,
            worker: Some(worker),
        }
    }

    /// Stops and joins the responder; dropping the value does the same, so a panic in the middle of
    /// a cell never leaves the thread writing into a closed fixture.
    fn stop(mut self) -> (u64, u64) {
        self.stop_inner()
    }

    fn stop_inner(&mut self) -> (u64, u64) {
        self.stop.store(true, Ordering::Release);
        match self.worker.take() {
            Some(worker) => worker.join().expect("NAT-PMP responder panicked"),
            None => (0, 0),
        }
    }
}
impl Drop for Natpmp {
    fn drop(&mut self) {
        let _ = self.stop_inner();
    }
}

/// One daemon and the files it reads.
struct Member {
    role: &'static str,
    id: NodeId,
    keeper: Option<Keeper>,
    state: PathBuf,
    socket: PathBuf,
    config: PathBuf,
    stderr: PathBuf,
    daemon: Option<Child>,
}

impl Member {
    fn config(&self) -> Value {
        bee_local_config::toml_config::value_tree(&fs::read(&self.config).unwrap()).unwrap()
    }

    /// Exit code 3 is an explicit refusal carried by the delivered JSON; 0 is acceptance. The
    /// client itself is bounded, so a hung daemon cannot hold the test open.
    fn control_or(&self, method: &str, params: Value) -> Value {
        let command = json!({
            "v": 1,
            "id": method,
            "method": method,
            "params": params,
        });
        let child = match Command::new(env!("CARGO_BIN_EXE_bee"))
            .args(["tools", "control", "--json"])
            .arg(&self.socket)
            .arg(command.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(error) => return json!({"spawn": error.to_string()}),
        };
        match capture_output(child, COMMAND) {
            Ok(output) if matches!(output.status.code(), Some(0 | 3)) => {
                let reply: Value =
                    serde_json::from_slice(&output.stdout).unwrap_or(json!({"unreadable": true}));
                if let Some(error) = reply.get("error") {
                    json!({
                        "event": "command_error",
                        "reason": error.get("reason").cloned().unwrap_or(json!("UNKNOWN")),
                    })
                } else {
                    let mut result = reply.get("result").cloned().unwrap_or(Value::Null);
                    if let Value::Object(fields) = &mut result {
                        let event = match method {
                            "local.status" => "status",
                            "local.statistics" => "statistics",
                            "local.stop" => "stopped",
                            _ => method,
                        };
                        fields.insert("event".to_owned(), json!(event));
                    }
                    result
                }
            }
            Ok(output) => json!({
                "exit": output.status.code(),
                "stderr": String::from_utf8_lossy(&output.stderr),
            }),
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                json!({"timeout": COMMAND.as_secs()})
            }
            Err(error) => json!({"io": error.to_string()}),
        }
    }

    fn control(&self, method: &str, params: Value) -> Value {
        let reply = self.control_or(method, params);
        assert!(
            reply.get("event").is_some(),
            "{}: control failed: {reply}; {}",
            self.role,
            self.stderr_text()
        );
        reply
    }

    fn status(&self) -> Value {
        let reply = self.control("local.status", json!({}));
        assert_eq!(reply["event"], "status", "{}: {reply}", self.role);
        reply
    }

    fn counters(&self) -> BTreeMap<String, u64> {
        let reply = self.control("local.statistics", json!({}));
        assert_eq!(reply["event"], "statistics", "{}: {reply}", self.role);
        let names = reply["counter_names"].as_array().unwrap();
        let values = reply["snapshot"]["counters"].as_array().unwrap();
        names
            .iter()
            .zip(values)
            .map(|(name, value)| {
                (
                    name.as_str().unwrap().to_owned(),
                    value.as_u64().unwrap_or_default(),
                )
            })
            .collect()
    }

    /// The one IPv4 mesh socket this daemon reported in its own diagnostics.
    fn bound_v4(&self) -> SocketAddrV4 {
        let status = self.status();
        let bound = status["diagnostics"]["bind"].as_array().unwrap();
        match bound.as_slice() {
            [Value::String(address)] => match address.parse::<SocketAddr>().unwrap() {
                SocketAddr::V4(address) => address,
                SocketAddr::V6(_) => panic!("{}: expected one IPv4 socket", self.role),
            },
            other => panic!("{}: unexpected bind list {other:?}", self.role),
        }
    }

    fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&fs::read(&self.stderr).unwrap_or_default()).into_owned()
    }

    /// The tail of one daemon's stderr, so a failed phase carries its own diagnosis.
    /// The tail of one daemon's stderr, so a failed phase carries its own diagnosis. The cut is
    /// moved forward to a character boundary, so a multi-byte tail cannot panic the diagnostic path.
    fn stderr_tail(&self, limit: usize) -> String {
        let text = self.stderr_text();
        let mut start = text.len().saturating_sub(limit);
        while start < text.len() && !text.is_char_boundary(start) {
            start += 1;
        }
        text[start..].to_owned()
    }

    /// Stops one daemon without any unbounded wait. This cell never judges a graceful shutdown,
    /// so the process is killed and reaped; a failure to do either is not fatal, and the daemon is
    /// always collected even from a panicking test.
    fn stop(&mut self) {
        let Some(mut daemon) = self.daemon.take() else {
            return;
        };
        let _ = daemon.kill();
        let _ = daemon.wait();
    }
}
impl Drop for Member {
    fn drop(&mut self) {
        self.stop();
    }
}

fn wait_until(what: &str, budget: Duration, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if check() {
            return;
        }
        thread::sleep(Duration::from_millis(200));
    }
    panic!("{what}: deadline after {budget:?}");
}

/// One cell's shared deadline. The outer `timeout` is only the last resort; reaching this one
/// first leaves the phase name and the sampled state in the failure message.
struct Phase {
    name: &'static str,
    deadline: Instant,
}
impl Phase {
    fn at(name: &'static str, budget: Duration) -> Self {
        Self {
            name,
            deadline: Instant::now() + budget,
        }
    }

    fn enter(&mut self, name: &'static str) {
        self.name = name;
    }

    fn left(&self, what: &str) -> Duration {
        let left = self.deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "phase `{}` ran out of the cell budget while waiting for {what}",
            self.name
        );
        left
    }
}

/// Samples that state a failed phase needs, so an inner failure names what actually happened
/// instead of waiting for the outer timeout.
fn phase_diagnostics(cell: &Cell, phase: &Phase) -> String {
    let mut rows = Vec::new();
    for member in &cell.members {
        rows.push(json!({
            "role": member.role,
            "exited": member.daemon.is_none(),
            "status": member.control_or("local.status", json!({})),
            "stderr_tail": member.stderr_tail(600),
        }));
    }
    format!("phase={} members={}", phase.name, Value::Array(rows))
}
/// 每个用例选择成员运行方式和 DHT 引导来源。
enum Topology {
    HostTestnet,
    UserspaceTestnet,
    UserspaceDirect,
}

const UNDERLAY_GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 217, 0, 3);
// 无路由器用例需要预先配置引导地址；用独立 namespace 内的固定端口，不做临时占位。
const MEMBER_DHT_PORT: u16 = 16881;

/// 私有网桥连通两个成员的 UDP underlay；业务地址只由成员配置在各自的 TUN 上。
fn underlay(keepers: &[Keeper; 2], addresses: [Ipv4Addr; 2]) {
    ip(None, &["link", "add", "bee-test", "type", "bridge"]);
    ip(
        None,
        &[
            "address",
            "add",
            &format!("{UNDERLAY_GATEWAY}/24"),
            "dev",
            "bee-test",
        ],
    );
    ip(None, &["link", "set", "bee-test", "up"]);
    for (index, (keeper, address)) in keepers.iter().zip(addresses).enumerate() {
        let link = format!("underlay{index}");
        let pid = keeper.child.id().to_string();
        ip(
            None,
            &[
                "link", "add", &link, "type", "veth", "peer", "name", "eth0", "netns", &pid,
            ],
        );
        ip(None, &["link", "set", &link, "master", "bee-test"]);
        ip(None, &["link", "set", &link, "up"]);
        ip(
            Some(&keeper.ns),
            &["address", "add", &format!("{address}/24"), "dev", "eth0"],
        );
        ip(Some(&keeper.ns), &["link", "set", "eth0", "up"]);
    }
}

/// One complete cell: NAT-PMP fixture, optional testnet, two keepers and two daemons.
///
/// Field order is the drop order: a panicking test stops the daemons, the responder and the
/// testnet before the work directory is removed, so the diagnostics it needs still exist while the
/// resources are being closed.
struct Cell {
    fixture: Fixture,
    bootstrap: Vec<String>,
    members: Vec<Member>,
    responder: Option<Natpmp>,
    testnet: Option<Testnet>,
    /// Owns the work directory only for its `Drop`; it is read by the daemons, not by this code.
    _temp: Temp,
}

impl Cell {
    /// 成员 `b` 负责公告；没有 Testnet 时，`a` 从 `b` 引导 DHT。
    fn prepare(publisher: bool, topology: Topology) -> Self {
        require_owned_cell();
        // SAFETY: 验证外层 namespace 归属后，只为当前测试线程创建一个新的网络 namespace。
        let isolated = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        assert_eq!(isolated, 0, "cell unshare: {}", io::Error::last_os_error());
        ip(None, &["link", "set", "lo", "up"]);
        let temp = Temp::new();
        let dir = temp.0.clone();
        let host = matches!(topology, Topology::HostTestnet);
        let (addresses, gateway, keepers) = if host {
            let addresses = [Ipv4Addr::new(10, 217, 0, 1), Ipv4Addr::new(10, 217, 0, 2)];
            let keepers = [Keeper::new(), Keeper::new()];
            underlay(&keepers, addresses);
            (addresses, UNDERLAY_GATEWAY, Some(keepers))
        } else {
            ([Ipv4Addr::LOCALHOST; 2], Ipv4Addr::LOCALHOST, None)
        };
        let direct = matches!(topology, Topology::UserspaceDirect);
        let testnet = (!direct).then(|| {
            Testnet::builder(3)
                .bind_address(gateway)
                .build()
                .expect("private testnet")
        });
        let bootstrap = testnet
            .as_ref()
            .map_or_else(Vec::new, |net| net.bootstrap.clone());
        let responder = Natpmp::start(gateway, addresses[1]);
        let fixture = fixture(&dir);
        discovery_material(&dir, &fixture);
        let mut keepers = keepers.into_iter().flatten();
        let members = fixture
            .nodes
            .iter()
            .zip(addresses)
            .map(|(node, addr)| {
                let base = dir.join(node.role);
                let state = base.join("state");
                directory(&state);
                let member = Member {
                    role: node.role,
                    id: node.id,
                    keeper: keepers.next(),
                    state,
                    socket: base.join("control.sock"),
                    config: base.join("member.toml"),
                    stderr: base.join("daemon.stderr.log"),
                    daemon: None,
                };
                let mut connectivity = json!({
                    "dht": {
                        "secret_file": base.join("discovery.secret").to_str().unwrap(),
                        "seeds_file": base.join("discovery.seeds").to_str().unwrap(),
                        "bootstrap": bootstrap,
                        "announce": node.role == "b" && publisher,
                    },
                });
                if direct {
                    if node.role == "b" {
                        connectivity["dht"]["listen_port"] = json!(MEMBER_DHT_PORT);
                    } else {
                        connectivity["dht"]["bootstrap"] =
                            json!([
                                SocketAddrV4::new(Ipv4Addr::LOCALHOST, MEMBER_DHT_PORT).to_string()
                            ]);
                    }
                }
                // Only the publisher owns a mapping backend, so the reader has no tuple to publish
                // even if its own announcement opt-in were flipped.
                if node.role == "b" {
                    connectivity["mapping"] = if host {
                        // 网桥上的固定网关可直接到达；用例不需要默认路由。
                        json!({"gateway": gateway, "interface": "eth0"})
                    } else {
                        json!({"local_addr": addr, "gateway_addr": gateway, "interface": "lo"})
                    };
                }
                let value = json!({
                    "identity_file": node.identity.to_str().unwrap(),
                    "ticket_file": node.ticket.to_str().unwrap(),
                    "roots": [hex(&fixture.authority)],
                    "state_dir": member.state.to_str().unwrap(),
                    "management": node.management,
                    "bind": [SocketAddrV4::new(addr, 0).to_string()],
                    // No configured peer endpoint exists at all: only a DHT record can name one.
                    "bootstraps": [],
                    "initialize": true,
                    "control_socket": member.socket.to_str().unwrap(),
                    "connectivity": connectivity,
                });
                private(
                    &member.config,
                    toml_edit::ser::to_string(&value).unwrap().as_bytes(),
                );
                member
            })
            .collect::<Vec<_>>();
        Self {
            fixture,
            bootstrap,
            members,
            responder: Some(responder),
            testnet,
            _temp: temp,
        }
    }

    fn member(&self, role: &str) -> &Member {
        self.members
            .iter()
            .find(|member| member.role == role)
            .expect("known role")
    }

    fn start(&mut self, role: &str) {
        let member = self
            .members
            .iter_mut()
            .find(|candidate| candidate.role == role)
            .expect("known role");
        let stderr = fs::File::create(&member.stderr).unwrap();
        let mut command = if let Some(keeper) = &member.keeper {
            let mut command = Command::new("nsenter");
            command
                .arg(format!("--net={}", keeper.ns.display()))
                // 在成员的私有 mount namespace 使用内置 host 默认值，隔离宿主安装的配置。
                .args(["--", "unshare", "--mount", "--propagation", "private", "--", "sh", "-ec"])
                .arg("if [ -d /etc/bee ]; then mount -t tmpfs -o size=64k tmpfs /etc/bee; fi; exec \"$@\"")
                .arg("dht-process")
                .arg(env!("CARGO_BIN_EXE_bee"))
                .args(["member", "run", "--json", "--mode", "host"]);
            command
        } else {
            let mut command = Command::new(env!("CARGO_BIN_EXE_bee"));
            command.args(["member", "run", "--json", "--mode", "userspace"]);
            command
        };
        let child = command
            .arg(&member.config)
            // A service manager gives the daemon no stdin at all.
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr))
            .spawn()
            .expect("member daemon");
        member.daemon = Some(child);
    }

    /// Readiness is a control reply, never a log line or a sleep.
    fn await_ready(&self, role: &str, budget: Duration) {
        let member = self.member(role);
        let deadline = Instant::now() + budget;
        while Instant::now() < deadline {
            if let Value::Object(reply) = member.control_or("local.status", json!({}))
                && reply.get("event").and_then(Value::as_str) == Some("status")
                && reply.get("members").and_then(Value::as_u64) == Some(2)
            {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
        panic!(
            "{role} never answered in {budget:?}: status={} stderr={}",
            member.control_or("local.status", json!({})),
            member.stderr_text()
        );
    }

    /// The exact tuple this member bound, taken from its own diagnostics.
    fn mesh_tuple(&self, role: &str) -> SocketAddrV4 {
        self.member(role).bound_v4()
    }

    fn active_paths(&self, role: &str, peer: NodeId) -> u64 {
        self.member(role).status()["diagnostics"]["reachable"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["peer"].as_str() == Some(&hex(&peer)))
            .map(|row| row["active_paths"].as_u64().unwrap_or_default())
            .sum()
    }

    fn neighbor(&self, role: &str, peer: NodeId) -> Option<Value> {
        self.member(role).status()["diagnostics"]["neighbors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["peer"].as_str() == Some(&hex(&peer)))
            .cloned()
    }

    /// Real business bytes: this member writes a payload into its own TUN, the peer's backend
    /// echoes it across the authenticated mesh path. Both children are guarded, so every path —
    /// including a backend that never becomes ready, a reply that cannot be read and a reap that
    /// runs out of budget — still kills and reaps them before the failure surfaces.
    fn tcp_round_trip(&self, bytes: usize) -> (usize, bool) {
        let (a, b) = (self.member("a"), self.member("b"));
        let b4 = &self.fixture.nodes[1].ipv4;
        let mut backend = Guarded::new(spawn_in(
            Some(&b.keeper.as_ref().expect("host member b").ns),
            "python3",
            &[
                "-B",
                "-c",
                "import socket,sys\n\
                 s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
                 s.bind((sys.argv[1],int(sys.argv[2]))); s.settimeout(60); s.listen(1)\n\
                 print('ready',flush=True)\n\
                 c,_=s.accept(); c.settimeout(60)\n\
                 while True:\n\
                 \x20   chunk=c.recv(65536)\n\
                 \x20   if not chunk: break\n\
                 \x20   c.sendall(chunk)\n\
                 c.close()\n",
                &b4.to_string(),
                "8080",
            ],
        ));
        // One line is the backend's own readiness; an absent or different line is a failure, not a
        // reason to keep waiting.
        let mut ready = String::new();
        let readiness = BufReader::new(backend.stdout()).read_line(&mut ready);
        assert!(
            readiness.is_ok() && ready.trim() == "ready",
            "tcp backend never became ready: {readiness:?} {ready:?}"
        );
        let mut client = Guarded::new(spawn_in(
            Some(&a.keeper.as_ref().expect("host member a").ns),
            "python3",
            &[
                "-B",
                "-c",
                "import hashlib,socket,sys\n\
                 n=int(sys.argv[3]); payload=bytes((i*7+3)&0xff for i in range(n))\n\
                 s=socket.create_connection((sys.argv[1],int(sys.argv[2])),60); s.settimeout(60)\n\
                 s.sendall(payload); s.shutdown(socket.SHUT_WR)\n\
                 got=b''\n\
                 while len(got)<n:\n\
                 \x20   chunk=s.recv(65536)\n\
                 \x20   if not chunk: break\n\
                 \x20   got+=chunk\n\
                 print(len(got), hashlib.sha256(got).digest()==hashlib.sha256(payload).digest())\n",
                &b4.to_string(),
                "8080",
                &bytes.to_string(),
            ],
        ));
        let mut text = String::new();
        let read = client.stdout().read_to_string(&mut text);
        // The guard reaps the client even when the budget below is exhausted.
        let status = client.finish(PEER, "tcp client");
        drop(backend);
        let read = read.unwrap_or_else(|error| panic!("tcp client reply unreadable: {error}"));
        assert!(
            status.success(),
            "tcp client failed: exit={:?}",
            status.code()
        );
        let _ = read;
        let mut fields = text.split_whitespace();
        let received = fields
            .next()
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        (received, fields.next() == Some("True"))
    }

    /// Stops every owned resource first and removes the work directory last, so a failure keeps
    /// the diagnostics the daemons and the fixture wrote.
    /// Stops every owned resource first and removes the work directory last, so a failure keeps
    /// the diagnostics the daemons and the fixture wrote.
    fn shutdown(mut self) -> (u64, u64) {
        for member in &mut self.members {
            member.stop();
        }
        let counts = self.responder.take().map(Natpmp::stop).unwrap_or((0, 0));
        drop(self.testnet);
        counts
    }
}

#[test]
#[ignore = "requires root mapped in an owned user/network namespace, usable TUN, and MESH_DHT_PROCESS_CELL=1"]
fn private_dht_process_discovery_authenticates_tun_traffic() {
    let mut cell = Cell::prepare(true, Topology::HostTestnet);
    // The whole cell shares one deadline; reaching it first names the phase, so the outer wrapper
    // timeout is only a backstop.
    let mut phase = Phase::at("configuration", Duration::from_secs(150));
    // The configured peer list is empty on both sides; only the private testnet is named.
    for member in &cell.members {
        assert_eq!(
            member.config()["bootstraps"],
            json!([]),
            "{}: a configured peer endpoint would hide the DHT path",
            member.role
        );
        let dht = &member.config()["connectivity"]["dht"];
        assert_eq!(dht["bootstrap"], json!(cell.bootstrap));
        for bind in member.config()["bind"].as_array().unwrap() {
            assert!(
                !cell.bootstrap.contains(&bind.as_str().unwrap().to_owned()),
                "{}: the DHT bootstrap must never be a member endpoint",
                member.role
            );
        }
    }
    // The publisher observes its own mapped tuple and publishes it through the private testnet.
    phase.enter("publisher ready");
    let ready = phase.left("publisher ready");
    cell.start("b");
    cell.await_ready("b", ready.min(READY));
    let b_mesh = cell.mesh_tuple("b");
    phase.enter("mapping observation");
    let left = phase.left("b mapping observation");
    wait_until("b mapping observation", left.min(CYCLE), || {
        cell.member("b").status()["connectivity"]["mapping"]["external"].as_str()
            == Some(&b_mesh.to_string())
    });
    phase.enter("announcement");
    let left = phase.left("b announce success");
    wait_until("b announce success", left.min(CYCLE), || {
        cell.member("b").counters()["dht_announce_success_total"] >= 1
    });
    let b_counters = cell.member("b").counters();
    // The reader's only input is its own protected seed list plus the private routers.
    phase.enter("reader ready");
    let ready = phase.left("reader ready");
    cell.start("a");
    cell.await_ready("a", ready.min(READY));
    for (role, tuple) in [("a", cell.mesh_tuple("a")), ("b", b_mesh)] {
        assert!(
            !cell.bootstrap.contains(&tuple.to_string()),
            "{role}: the DHT bootstrap must never be a bound member endpoint"
        );
    }
    let (a_id, b_id) = (cell.fixture.nodes[0].id, cell.fixture.nodes[1].id);
    phase.enter("lookup authentication");
    let left = phase.left("a authenticated b from the DHT record");
    wait_until(
        "a authenticated b from the DHT record",
        left.min(CYCLE),
        || cell.active_paths("a", b_id) >= 1,
    );
    let neighbor = cell.neighbor("a", b_id).unwrap_or_else(|| {
        panic!(
            "a: no discovered neighbor; {}",
            phase_diagnostics(&cell, &phase)
        )
    });
    assert_eq!(
        neighbor["configured"],
        json!([]),
        "a: the address must come from the lookup, not from configuration"
    );
    assert_eq!(
        neighbor["hop_epoch_installed"], true,
        "a: the discovered tuple never completed the authenticated hop"
    );
    let a_counters = cell.member("a").counters();
    assert!(
        a_counters["dht_lookup_attempts_total"] >= 1,
        "a never ran a lookup: {a_counters:?}"
    );
    assert!(
        a_counters["discovery_candidates_authenticated_total"] >= 1,
        "a: the discovered candidate never authenticated: {a_counters:?}"
    );
    // Real business bytes over the path this cell authenticated; the reverse direction is waited
    // for with its own bounded deadline because it needs the peer's own path install.
    phase.enter("overlay and business bytes");
    let left = phase.left("b path back to a");
    wait_until("b path back to a", left.min(CYCLE), || {
        cell.active_paths("b", a_id) >= 1
    });
    let (received, exact) = cell.tcp_round_trip(65536);
    assert_eq!(
        (received, exact),
        (65536, true),
        "tcp payload not delivered; {}",
        phase_diagnostics(&cell, &phase)
    );
    println!(
        "DHT_PROCESS_EVIDENCE {}",
        json!({
            "status": "PASS",
            "topology": "two host members with separate TUN namespaces on a private underlay",
            "private_dht_bootstrap": cell.bootstrap,
            "configured_bootstraps": [],
            "seeds_per_owner": true,
            "mapping_external": b_mesh.to_string(),
            "announce_attempts": b_counters["dht_announce_attempts_total"],
            "announce_success": b_counters["dht_announce_success_total"],
            "lookup_attempts": a_counters["dht_lookup_attempts_total"],
            "authenticated_candidates":
                a_counters["discovery_candidates_authenticated_total"],
            "configured_neighbor_endpoints": [],
            "tcp_bytes": received,
            "tcp_payload_exact": exact,
        })
    );
    let (addresses, mappings) = cell.shutdown();
    assert!(
        addresses >= 1 && mappings >= 1,
        "the fixture never answered a real mapping request"
    );
}

#[test]
#[ignore = "requires an owned user/network namespace and MESH_DHT_PROCESS_CELL=1"]
fn two_daemons_discover_each_other_without_a_dht_router_fixture() {
    let mut cell = Cell::prepare(true, Topology::UserspaceDirect);
    let first = cell.member("b").config();
    let follower = cell.member("a").config();
    let port = first["connectivity"]["dht"]["listen_port"]
        .as_u64()
        .unwrap();
    let bootstrap = format!("127.0.0.1:{port}");
    assert_eq!(first["connectivity"]["dht"]["bootstrap"], json!([]));
    assert_eq!(
        follower["connectivity"]["dht"]["bootstrap"],
        json!([bootstrap])
    );
    for config in [&first, &follower] {
        assert_eq!(config["bootstraps"], json!([]));
        let dht = &config["connectivity"]["dht"];
        assert!(dht.get("role").is_none());
        assert!(dht.get("read_only").is_none());
    }

    cell.start("b");
    cell.await_ready("b", READY);
    assert_eq!(cell.active_paths("b", cell.member("a").id), 0);
    wait_until(
        "first peer listening on its configured DHT port",
        READY,
        || cell.member("b").status()["connectivity"]["dht"]["local"] == bootstrap,
    );
    cell.start("a");
    cell.await_ready("a", READY);

    let ids = [hex(&cell.member("a").id), hex(&cell.member("b").id)];
    let has_direct_path = |status: &Value, peer: &str| {
        status["scheduler"]["paths"]
            .as_array()
            .is_some_and(|paths| {
                paths
                    .iter()
                    .any(|path| path["peer"] == peer && path["next_hop"] == peer)
            })
    };
    let phase = Phase::at("direct discovery", CYCLE + CYCLE);
    // The first peer must publish through the follower, then a lookup must find the record.
    let statuses = loop {
        let statuses = [cell.member("a").status(), cell.member("b").status()];
        if has_direct_path(&statuses[0], &ids[1]) && has_direct_path(&statuses[1], &ids[0]) {
            break statuses;
        }
        assert!(
            Instant::now() < phase.deadline,
            "{}",
            phase_diagnostics(&cell, &phase)
        );
        thread::sleep(Duration::from_millis(200));
    };
    let [a_counters, b_counters] = [cell.member("a").counters(), cell.member("b").counters()];
    assert!(
        b_counters["dht_announce_success_total"] >= 1,
        "{b_counters:?}"
    );
    assert!(
        a_counters["discovery_candidates_authenticated_total"] >= 1,
        "{a_counters:?}"
    );
    for status in statuses {
        let dht = &status["connectivity"]["dht"];
        assert_eq!(dht["read_only"], false, "{dht}");
        assert!(dht.get("role").is_none(), "{dht}");
    }
    let (addresses, mappings) = cell.shutdown();
    assert!(addresses >= 1 && mappings >= 1);
}

#[test]
#[ignore = "requires an owned user/network namespace and MESH_DHT_PROCESS_CELL=1"]
fn a_cell_without_announcement_reaches_no_authenticated_path() {
    let mut cell = Cell::prepare(false, Topology::UserspaceTestnet);
    let mut phase = Phase::at("ready", Duration::from_secs(150));
    let (a_id, b_id) = (cell.fixture.nodes[0].id, cell.fixture.nodes[1].id);
    let ready = phase.left("publisher ready");
    cell.start("b");
    cell.await_ready("b", ready.min(READY));
    let ready = phase.left("reader ready");
    cell.start("a");
    cell.await_ready("a", ready.min(READY));
    let b_mesh = cell.mesh_tuple("b");
    // The environment is healthy first: the mapping is observed, both DHT sockets exist, both
    // really run lookups. Only the publication is missing.
    phase.enter("mapping observation");
    let left = phase.left("b mapping observation");
    wait_until("b mapping observation", left.min(CYCLE), || {
        cell.member("b").status()["connectivity"]["mapping"]["external"].as_str()
            == Some(&b_mesh.to_string())
    });
    for role in ["a", "b"] {
        assert!(
            cell.member(role).status()["connectivity"]["dht"]["local"].is_string(),
            "{role}: no DHT socket was opened; {}",
            phase_diagnostics(&cell, &phase)
        );
    }
    phase.enter("lookup");
    let left = phase.left("both ran a lookup");
    wait_until("both ran a lookup", left.min(CYCLE), || {
        cell.member("a").counters()["dht_lookup_attempts_total"] >= 1
            && cell.member("b").counters()["dht_lookup_attempts_total"] >= 1
    });
    // Nothing is published, so a bounded window of real polling finds nothing to authenticate.
    phase.enter("quiet");
    let quiet = Instant::now() + QUIET;
    while Instant::now() < quiet {
        for (role, peer) in [("a", b_id), ("b", a_id)] {
            assert!(
                cell.neighbor(role, peer).is_none(),
                "{role}: a Neighbor exists without any published record; {}",
                phase_diagnostics(&cell, &phase)
            );
            assert_eq!(
                cell.active_paths(role, peer),
                0,
                "{role}: authenticated path without any published record; {}",
                phase_diagnostics(&cell, &phase)
            );
        }
        thread::sleep(Duration::from_millis(500));
    }
    for role in ["a", "b"] {
        let counters = cell.member(role).counters();
        assert_eq!(
            counters["dht_announce_attempts_total"], 0,
            "{role}: an unannounced cell announced"
        );
        assert!(
            counters["dht_lookup_attempts_total"] >= 1,
            "{role}: the lookup side must stay alive in the negative cell"
        );
        assert_eq!(
            cell.member(role).status()["diagnostics"]["neighbors"],
            json!([]),
            "{role}: a Neighbor exists in the negative cell"
        );
    }
    println!(
        "DHT_PROCESS_NEGATIVE {}",
        json!({
            "status": "PASS",
            "topology": "two userspace members on a private testnet with announcements disabled",
            "private_dht_bootstrap": cell.bootstrap,
            "announce_attempts": 0,
            "neighbors": [],
            "authenticated_paths": 0,
            "quiet_seconds": QUIET.as_secs(),
        })
    );
    let (_addresses, mappings) = cell.shutdown();
    assert!(
        mappings >= 1,
        "the fixture never answered a real mapping request"
    );
}

/// The nested shape that must be refused: an outer process creates its own `lo`-only network
/// namespace, then a second user namespace is added without a new network namespace, so the
/// network namespace is owned by the outer user namespace instead of the inner one. The check runs
/// before the cell's first system operation, and the whole probe stays inside namespaces this
/// test created.
#[test]
#[ignore = "needs one owned user/network namespace and both opt-in backends"]
fn a_nested_user_namespace_is_refused_before_any_system_operation() {
    assert_eq!(
        std::env::var(CELL).as_deref(),
        Ok("1"),
        "{CELL}=1 is required; no experiment runs without the explicit opt-in"
    );
    // The probe only reports what the ownership query answered; it never configures anything.
    let mut probe = Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--net",
            "--",
            "unshare",
            "--user",
            "--map-root-user",
            "--",
            "python3",
            "-B",
            "-c",
            "import fcntl,os,sys\n\
             net=os.open('/proc/self/ns/net',os.O_RDONLY)\n\
             try:\n\
             \x20   owned=fcntl.ioctl(net,0xb701)\n\
             except OSError as error:\n\
             \x20   print('refused',error.errno); raise SystemExit(0)\n\
             user=os.stat('/proc/self/ns/user')\n\
             same=os.fstat(owned)==user\n\
             print('same_owner',same)\n",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("nested probe");
    let status = reap(&mut probe, COMMAND, "nested ownership probe");
    let mut stdout = String::new();
    probe
        .stdout
        .as_mut()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    assert!(status.success(), "nested probe failed: {stdout}");
    // Either the kernel refuses the query (EPERM) or it answers with a different owner; both are
    // the side-effect-free refusal this cell relies on, and neither is "the environment failed".
    let refused = stdout.starts_with("refused");
    let different = stdout.contains("same_owner False");
    assert!(
        refused || different,
        "a nested user namespace must not own this network namespace: {stdout}"
    );
    println!(
        "DHT_PROCESS_NESTED_REFUSAL {}",
        json!({
            "status": "PASS",
            "topology": "a nested user namespace is refused by the ownership check",
            "refused_by_kernel": refused,
            "different_owner": different,
            "side_effects": false,
        })
    );
}
/// The ownership check is the cell's only admission test, so it is exercised directly: an owned
/// namespace reports its own user namespace, and a namespace this process does not own is refused by
/// one of the three real kernel answers (unreadable descriptor, refused query, different owner).
/// Every branch is side-effect-free; the accepted case is proved by the two cells above.
#[test]
#[ignore = "needs one owned user/network namespace and both opt-in backends"]
fn ownership_check_accepts_only_the_cells_own_network_namespace() {
    assert_eq!(
        std::env::var(CELL).as_deref(),
        Ok("1"),
        "{CELL}=1 is required; no experiment runs without the explicit opt-in"
    );
    let user = fs::metadata("/proc/self/ns/user").unwrap();
    let own = (user.dev(), user.ino());
    assert_eq!(
        netns_owner(Path::new("/proc/self/ns/net")).unwrap(),
        own,
        "the owned cell must own its own network namespace"
    );
    // Every other namespace this process can name is a real foreign one; whatever the kernel
    // answers, it can never be read as this cell's own.
    let mut refused = Vec::new();
    for candidate in ["/proc/1/ns/net", "/proc/self/ns/mnt"] {
        let answer = netns_owner(Path::new(candidate));
        match answer {
            Ok(owner) => {
                assert_ne!(
                    owner, own,
                    "{candidate} cannot be owned by this cell's user namespace"
                );
                refused.push(json!({"path": candidate, "answer": "different_owner"}));
            }
            Err(error) => refused.push(json!({
                "path": candidate,
                "answer": "refused",
                "errno": error.raw_os_error(),
            })),
        }
    }
    assert_eq!(refused.len(), 2, "both foreign namespaces were inspected");
    println!(
        "DHT_PROCESS_OWNERSHIP {}",
        json!({
            "status": "PASS",
            "topology": "the ownership check accepts only the cell's own network namespace",
            "own_owner_matches": true,
            "foreign": refused,
            "side_effects": false,
            "public_dht": false,
        })
    );
}
