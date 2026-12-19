//! Linux-only, no-peer native UDP lifecycle evidence fixture.
//! Execution requires separately reviewed fixed build pins and parent preflight.

#[cfg(target_os = "linux")]
use bee_core::{
    Error,
    identity::Identity,
    membership::{Ticket, TicketClaims},
    native::{Group, Host},
};
#[cfg(target_os = "linux")]
use bee_node::{
    Limits, Node,
    enrollment::Config,
    permit::{self, HostPermit},
};
#[cfg(target_os = "linux")]
use serde_json::{Value, json};
#[cfg(target_os = "linux")]
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    mem::{size_of, zeroed},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    os::{
        fd::{FromRawFd, RawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(target_os = "linux")]
type Result<T> = std::result::Result<T, &'static str>;
#[cfg(target_os = "linux")]
const ADDRESSES: [&str; 2] = ["192.168.1.133:47817", "[240e:390:a84:2d20::3]:47817"];
#[cfg(target_os = "linux")]
const SEALS: i32 = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;

#[cfg(target_os = "linux")]
fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(code) }
}
#[cfg(target_os = "linux")]
fn wall() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "CLOCK")?
        .as_secs())
}
#[cfg(target_os = "linux")]
fn has_tamper_margin(wall: u64, long_end: u64) -> bool {
    wall.checked_add(2)
        .is_some_and(|deadline| deadline < long_end)
}
#[cfg(target_os = "linux")]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
#[cfg(target_os = "linux")]
fn network(text: &str) -> Result<[u8; 6]> {
    require(
        text.len() == 12
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "NETWORK_HEX",
    )?;
    let mut out = [0; 6];
    for (i, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let digit = |b| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
        out[i] = digit(pair[0]) * 16 + digit(pair[1]);
    }
    require(out != [0; 6], "NETWORK_ZERO")?;
    Ok(out)
}
#[cfg(target_os = "linux")]
fn key_fd(text: &str) -> Result<RawFd> {
    require(
        !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()),
        "KEY_FD_ARGUMENT",
    )?;
    let fd = text.parse().map_err(|_| "KEY_FD_ARGUMENT")?;
    require((3..=127).contains(&fd), "KEY_FD_ARGUMENT")?;
    Ok(fd)
}
#[cfg(target_os = "linux")]
fn arguments(args: &[String]) -> Result<RawFd> {
    require(
        matches!(args.first().map(String::as_str), Some("key")) && args.len() == 2
            || matches!(args.first().map(String::as_str), Some("run")) && args.len() == 6,
        "ARGUMENTS",
    )?;
    key_fd(&args[1])
}

// Only the explicitly inherited key descriptor is ever converted to an owning File.
#[cfg(target_os = "linux")]
fn inherited_key(fd: RawFd, sealed: bool) -> Result<File> {
    // SAFETY: this borrowed validity query has no pointer argument and takes no ownership.
    require(
        unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0,
        "KEY_FD_NOT_OPEN",
    )?;
    // SAFETY: the single-threaded caller uniquely transfers this inherited, now validated FD;
    // no close or allocation occurs between the borrowed query and ownership transfer.
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata().map_err(|_| "KEY_METADATA")?;
    // SAFETY: geteuid and F_GET_SEALS have no pointer arguments.
    let uid = unsafe { libc::geteuid() };
    // SAFETY: querying seals does not mutate the live descriptor.
    let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
    let target = fs::read_link(format!("/proc/self/fd/{fd}")).map_err(|_| "KEY_MEMFD")?;
    let name = target.to_str().ok_or("KEY_MEMFD")?;
    require(
        name.starts_with("/memfd:bee-native-udp-probe-key-")
            && name.ends_with(" (deleted)")
            && metadata.is_file()
            && metadata.uid() == uid
            && metadata.mode() & 0o7777 == 0o600
            && seals >= 0,
        "KEY_MEMFD",
    )?;
    require(
        if sealed {
            metadata.len() == 132 && seals & SEALS == SEALS
        } else {
            metadata.len() == 0 && seals == 0
        },
        "KEY_STATE",
    )?;
    Ok(file)
}
#[cfg(target_os = "linux")]
fn create_key(fd: RawFd) -> Result<()> {
    let mut file = inherited_key(fd, false)?;
    file.seek(SeekFrom::Start(0)).map_err(|_| "KEY_SEEK")?;
    let identity = Identity::generate().map_err(|_| "KEY_GENERATE")?;
    identity.write_private(&mut file).map_err(|_| "KEY_WRITE")?;
    require(
        file.metadata().map_err(|_| "KEY_METADATA")?.len() == 132,
        "KEY_LENGTH",
    )?;
    file.seek(SeekFrom::Start(0)).map_err(|_| "KEY_SEEK")?;
    drop(file);
    println!(
        "{}",
        json!({"status":"KEY_CREATED", "public_key":hex(&identity.public()), "node_id":hex(&identity.id())})
    );
    Ok(())
}
#[cfg(target_os = "linux")]
fn read_keys(fd: RawFd) -> Result<(Identity, Identity)> {
    let mut file = inherited_key(fd, true)?;
    file.seek(SeekFrom::Start(0)).map_err(|_| "KEY_SEEK")?;
    let first = Identity::read_private(&mut file).map_err(|_| "KEY_READ")?;
    file.seek(SeekFrom::Start(0)).map_err(|_| "KEY_SEEK")?;
    let second = Identity::read_private(&mut file).map_err(|_| "KEY_READ")?;
    drop(file); // Close our inherited copy immediately after the second read.
    require(first.id() == second.id(), "KEY_IDENTITY")?;
    Ok((first, second))
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct SocketFact {
    fd: RawFd,
    inode: u64,
    address: SocketAddr,
    v6only: Option<i32>,
}
#[cfg(target_os = "linux")]
impl SocketFact {
    fn json(&self) -> Value {
        json!({"fd":self.fd,"inode":self.inode,"tuple":self.address.to_string(),
            "device":"eno1","ifindex":2,"type":"UDP","nonblock":true,"cloexec":true,"v6only":self.v6only})
    }
}
#[cfg(target_os = "linux")]
fn socket_fds() -> Result<Vec<(RawFd, u64)>> {
    let mut out = Vec::new();
    for entry in fs::read_dir("/proc/self/fd").map_err(|_| "SELF_FD_SCAN")? {
        let entry = entry.map_err(|_| "SELF_FD_SCAN")?;
        let fd: RawFd = entry
            .file_name()
            .to_str()
            .ok_or("SELF_FD_NAME")?
            .parse()
            .map_err(|_| "SELF_FD_NAME")?;
        let target = match fs::read_link(entry.path()) {
            Ok(target) => target,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err("SELF_FD_LINK"),
        };
        if let Some(inode) = target
            .to_str()
            .and_then(|s| s.strip_prefix("socket:["))
            .and_then(|s| s.strip_suffix(']'))
        {
            out.push((fd, inode.parse().map_err(|_| "SOCKET_INODE")?));
        }
    }
    Ok(out)
}
#[cfg(target_os = "linux")]
fn int_option(fd: RawFd, level: i32, option: i32) -> Result<i32> {
    let mut value: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: value and len are live writable buffers of the declared size; fd stays borrowed.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            option,
            std::ptr::from_mut(&mut value).cast(),
            &mut len,
        )
    };
    require(
        rc == 0 && len as usize == size_of::<libc::c_int>(),
        "SOCKET_OPTION",
    )?;
    Ok(value)
}
#[cfg(target_os = "linux")]
fn device(fd: RawFd) -> Result<Vec<u8>> {
    let mut value = [0u8; libc::IFNAMSIZ];
    let mut len = value.len() as libc::socklen_t;
    // SAFETY: writable option buffer and length are valid throughout this borrowed-FD query.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            value.as_mut_ptr().cast(),
            &mut len,
        )
    };
    require(rc == 0 && len as usize <= value.len(), "DEVICE_READBACK")?;
    Ok(value[..len as usize].to_vec())
}
#[cfg(target_os = "linux")]
fn decode_address(raw: &libc::sockaddr_storage, len: usize) -> Result<SocketAddr> {
    match i32::from(raw.ss_family) {
        libc::AF_INET if len == size_of::<libc::sockaddr_in>() => {
            // SAFETY: storage is aligned and family and exact initialized length were checked.
            let addr = unsafe { &*std::ptr::from_ref(raw).cast::<libc::sockaddr_in>() };
            Ok(SocketAddr::new(
                Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()).into(),
                u16::from_be(addr.sin_port),
            ))
        }
        libc::AF_INET6 if len == size_of::<libc::sockaddr_in6>() => {
            // SAFETY: storage is aligned and family and exact initialized length were checked.
            let addr = unsafe { &*std::ptr::from_ref(raw).cast::<libc::sockaddr_in6>() };
            Ok(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(addr.sin6_addr.s6_addr),
                u16::from_be(addr.sin6_port),
                u32::from_be(addr.sin6_flowinfo),
                addr.sin6_scope_id,
            )))
        }
        _ => Err("SOCKET_ADDRESS"),
    }
}
#[cfg(target_os = "linux")]
fn local_address(fd: RawFd) -> Result<SocketAddr> {
    // SAFETY: all-zero sockaddr_storage is valid writable storage for getsockname.
    let mut raw: libc::sockaddr_storage = unsafe { zeroed() };
    let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: buffer and length cover the entire storage; no FD ownership is taken.
    let rc = unsafe { libc::getsockname(fd, std::ptr::from_mut(&mut raw).cast(), &mut len) };
    require(
        rc == 0 && len as usize <= size_of::<libc::sockaddr_storage>(),
        "SOCKET_NAME",
    )?;
    decode_address(&raw, len as usize)
}
#[cfg(target_os = "linux")]
fn claim(addresses: &[SocketAddr]) -> Result<Vec<SocketFact>> {
    let sockets = socket_fds()?;
    let mut facts = Vec::new();
    for address in addresses {
        let mut matching = Vec::new();
        for &(fd, inode) in &sockets {
            if local_address(fd).ok() == Some(*address) {
                require(
                    int_option(fd, libc::SOL_SOCKET, libc::SO_TYPE)? == libc::SOCK_DGRAM,
                    "SOCKET_TYPE",
                )?;
                // SAFETY: F_GETFL and F_GETFD query the live borrowed descriptor without pointers.
                let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
                // SAFETY: F_GETFD has no pointer or third argument.
                let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                require(
                    flags >= 0
                        && fd_flags >= 0
                        && flags & libc::O_NONBLOCK != 0
                        && fd_flags & libc::FD_CLOEXEC != 0,
                    "SOCKET_FLAGS",
                )?;
                require(device(fd)? == b"eno1\0", "SOCKET_DEVICE")?;
                // SAFETY: static device name is NUL-terminated and live for the call.
                require(
                    unsafe { libc::if_nametoindex(c"eno1".as_ptr()) } == 2,
                    "DEVICE_INDEX",
                )?;
                let only = if address.is_ipv6() {
                    Some(int_option(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY)?)
                } else {
                    None
                };
                require(only.is_none_or(|v| v == 1), "V6ONLY")?;
                matching.push(SocketFact {
                    fd,
                    inode,
                    address: *address,
                    v6only: only,
                });
            }
        }
        require(matching.len() == 1, "SOCKET_NOT_UNIQUE")?;
        facts.extend(matching);
    }
    require(
        facts.len() == 2 && facts[0].inode != facts[1].inode,
        "SOCKET_IDENTITIES",
    )?;
    Ok(facts)
}
#[cfg(target_os = "linux")]
fn absent(facts: &[SocketFact]) -> Result<()> {
    let current = socket_fds()?;
    require(
        facts
            .iter()
            .all(|old| current.iter().all(|(_, inode)| *inode != old.inode)),
        "SOCKET_STILL_OWNED",
    )
}

#[cfg(target_os = "linux")]
struct Clock {
    start: Instant,
}
#[cfg(target_os = "linux")]
impl Clock {
    fn now(&self) -> Result<(u64, u64)> {
        require(self.start.elapsed() < Duration::from_secs(85), "DEADLINE")?;
        Ok((wall()?, self.start.elapsed().as_millis() as u64))
    }
    fn emit(&self, event: &'static str, facts: Value) -> Result<()> {
        let (wall, mono) = self.now()?;
        println!(
            "{}",
            json!({"status":event,"pid":std::process::id(),"wall":wall,"monotonic_ms":mono,"facts":facts})
        );
        Ok(())
    }
}
#[cfg(target_os = "linux")]
fn zero_send(node: &Node) -> Result<Value> {
    let s = &node.stats;
    require(
        [
            s.sent_data,
            s.wire_sent_data,
            s.udp_sent_frames,
            s.tcp_sent_frames,
            s.unverified_response_bytes,
            s.cookie_retries_sent,
            s.rebind_probes,
            s.rebind_probe_bytes,
            s.stun_requests,
            s.stun_replies,
        ]
        .iter()
        .all(|v| *v == 0),
        "NONZERO_SEND",
    )?;
    // wire_sent_data counts DATA frames, not bytes; no aggregate byte counter is public.
    Ok(
        json!({"udp_sent_frames":s.udp_sent_frames,"tcp_sent_frames":s.tcp_sent_frames,
        "sent_data":s.sent_data,"wire_sent_data":s.wire_sent_data,
        "unverified_response_bytes":s.unverified_response_bytes,"rebind_probe_bytes":s.rebind_probe_bytes,
        "aggregate_byte_counter_available":false,"host_packet_totals_claimed":false}),
    )
}
#[cfg(target_os = "linux")]
fn closed(node: &Node, clone: &HostPermit, facts: &[SocketFact]) -> Result<Value> {
    require(
        matches!(
            clone.check(),
            Err(Error::Transport(bee_core::TransportError::PolicyClosed))
        ),
        "CLONE_NOT_CLOSED",
    )?;
    require(
        node.addresses().map_err(|_| "ADDRESSES")?.is_empty(),
        "ADDRESSES_NOT_RETIRED",
    )?;
    let r = node.resources();
    require(
        node.member_count().is_none()
            && node.mesh_controller_resources().is_none()
            && r.autonomy.is_none(),
        "METADATA_NOT_RETIRED",
    )?;
    require(
        [
            r.neighbors,
            r.handshakes,
            r.sessions,
            r.hop_epochs,
            r.paths,
            r.labels,
            r.pending,
            r.responses,
            r.inbox,
            r.routes,
            r.candidates,
            r.challenges,
            r.tcp_connections,
            r.tcp_queued_frames,
            r.retained_packet_bytes,
        ]
        .iter()
        .all(|v| *v == 0),
        "RESOURCES_NOT_RETIRED",
    )?;
    absent(facts)?; // Node remains alive here; compare inode identity across every self FD.
    Ok(
        json!({"addresses":[],"member_count":null,"controller_resources":null,
        "autonomy":null,"socket_inodes_absent_before_drop":true,"retired_socket_inodes":facts.iter().map(|fact|fact.inode).collect::<Vec<_>>(),"shared_clone":"NATIVE_CLOSED","poll_error":"NATIVE_CLOSED",
        "send":zero_send(node)?}),
    )
}

// This protected snapshot only constrains the fixture and labels observed expiry;
// permit::load remains the sole authorization path (including strict schema validation).
#[cfg(target_os = "linux")]
fn permit_window(path: &Path, addresses: &[SocketAddr], public: [u8; 32]) -> Result<(u64, u64)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "PERMIT_SNAPSHOT_OPEN")?;
    let m = file.metadata().map_err(|_| "PERMIT_SNAPSHOT_METADATA")?;
    // SAFETY: geteuid takes no pointers and has no side effects.
    require(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o7777 == 0o600
            && m.len() <= 65536,
        "PERMIT_SNAPSHOT_PROTECTION",
    )?;
    let mut bytes = Vec::new();
    file.take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| "PERMIT_SNAPSHOT_READ")?;
    require(bytes.len() <= 65536, "PERMIT_SNAPSHOT_SIZE")?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| "PERMIT_SNAPSHOT_JSON")?;
    let ips: Vec<_> = addresses.iter().map(|a| a.ip().to_string()).collect();
    let host = v["hosts"][0]["name"]
        .as_str()
        .and_then(|name| Host::new(name).ok())
        .ok_or("PERMIT_FIXTURE_SCOPE")?;
    let group = v["hosts"][0]["network_group"]
        .as_str()
        .and_then(|name| Group::new(name).ok())
        .ok_or("PERMIT_FIXTURE_SCOPE")?;
    require(
        v["hosts"]
            == json!([{"name":host.as_str(),"public_key":hex(&public),"network_group":group.as_str()}])
            && v["interfaces"] == json!([{"name":"eno1","index":2,"addresses":ips}])
            && v["max_connections"] == 2
            && v["max_bytes_per_second"] == 65536
            && v["control_objects_per_second"] == 8,
        "PERMIT_FIXTURE_SCOPE",
    )?;
    let endpoints: Vec<_> = addresses
        .iter()
        .map(|a| json!({"host":host.as_str(),"protocol":"udp","address":a.to_string()}))
        .collect();
    let listeners: Vec<_> = addresses.iter().map(|a| json!({"protocol":"udp","address":a.to_string(),"sources":[{"network":a.ip().to_string(),"prefix":if a.is_ipv4(){32}else{128}}]})).collect();
    require(
        v["allowed_endpoints"] == json!(endpoints) && v["listeners"] == json!(listeners),
        "PERMIT_FIXTURE_SCOPE",
    )?;
    Ok((
        v["created_at"].as_u64().ok_or("PERMIT_WINDOW")?,
        v["expires_at"].as_u64().ok_or("PERMIT_WINDOW")?,
    ))
}
// Only allowlisted self metadata is serialized; never include the status body or environment.
#[cfg(target_os = "linux")]
fn status_field<'a>(
    text: Option<&'a str>,
    name: &str,
) -> std::result::Result<&'a str, &'static str> {
    let text = text.ok_or("PROC_STATUS_UNAVAILABLE")?;
    let mut fields = text.lines().filter_map(|line| {
        let (key, value) = line.split_once(':')?;
        (key == name).then_some(value.trim())
    });
    let value = fields.next().ok_or("FIELD_MISSING")?;
    if fields.next().is_some() {
        return Err("FIELD_DUPLICATE");
    }
    Ok(value)
}
#[cfg(target_os = "linux")]
fn status_metadata(text: Option<&str>) -> Value {
    let mut out = serde_json::Map::new();
    for name in [
        "Uid",
        "Gid",
        "CapEff",
        "CapPrm",
        "CapInh",
        "CapBnd",
        "CapAmb",
        "NoNewPrivs",
        "Seccomp",
    ] {
        let parsed = status_field(text, name).and_then(|value| {
            if name.starts_with("Cap") {
                if value.len() != 16 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("INVALID_CAP_MASK");
                }
                let mask = u64::from_str_radix(value, 16).map_err(|_| "INVALID_CAP_MASK")?;
                Ok(json!({"state":"known", "raw":value, "cap_net_raw":mask & (1 << 13) != 0}))
            } else {
                let parts: Vec<_> = value.split_whitespace().collect();
                if parts.len() != if matches!(name, "Uid" | "Gid") { 4 } else { 1 }
                    || parts
                        .iter()
                        .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
                {
                    return Err("INVALID_STATUS_NUMBER");
                }
                let numbers = parts
                    .iter()
                    .map(|p| p.parse::<u32>())
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|_| "INVALID_STATUS_NUMBER")?;
                Ok(json!({"state":"known", "values":numbers}))
            }
        });
        out.insert(
            name.into(),
            parsed.unwrap_or_else(|error| json!({"state":"unknown", "error":error})),
        );
    }
    Value::Object(out)
}
#[cfg(target_os = "linux")]
fn kernel_metadata() -> Value {
    // SAFETY: utsname consists of integer arrays and zero is valid initial storage.
    let mut name: libc::utsname = unsafe { zeroed() };
    // SAFETY: name is writable utsname storage for the duration of uname.
    if unsafe { libc::uname(&mut name) } != 0 {
        return json!({"state":"unknown", "error":"UNAME_FAILED"});
    }
    let text = |bytes: &[libc::c_char]| {
        let bytes: Vec<u8> = bytes
            .iter()
            .take_while(|&&b| b != 0)
            .map(|&b| b as u8)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    };
    json!({"state":"known", "release":text(&name.release), "version":text(&name.version), "machine":text(&name.machine)})
}
#[cfg(target_os = "linux")]
fn self_metadata() -> Value {
    let status = fs::read_to_string("/proc/self/status");
    let namespace = |path| match fs::read_link(path) {
        Ok(link) => json!({"state":"known", "link":link.to_string_lossy()}),
        Err(_) => json!({"state":"unknown", "error":"NAMESPACE_LINK_UNAVAILABLE"}),
    };
    json!({"kernel":kernel_metadata(), "process":status_metadata(status.as_deref().ok()),
        "user_namespace":namespace("/proc/self/ns/user"),
        "net_namespace":namespace("/proc/self/ns/net"),
        "context":"Current self metadata only; it cannot establish retired PID 421722 capabilities or recover its unrecorded errno."})
}
#[cfg(target_os = "linux")]
struct DeviceClearFailure {
    return_code: i32,
    errno: i32,
}
#[cfg(target_os = "linux")]
impl DeviceClearFailure {
    fn capture(return_code: i32) -> Self {
        // SAFETY: Linux libc exposes a valid pointer to this thread's errno; copy before diagnostics.
        let errno = unsafe { *libc::__errno_location() };
        Self { return_code, errno }
    }
    fn facts(&self, target: &SocketFact, metadata: Value) -> Value {
        let errno_name = match self.errno {
            libc::EPERM => "EPERM",
            libc::EINVAL => "EINVAL",
            libc::EBADF => "EBADF",
            libc::EACCES => "EACCES",
            libc::ENOTSOCK => "ENOTSOCK",
            libc::ENODEV => "ENODEV",
            libc::ENOPROTOOPT => "ENOPROTOOPT",
            libc::EFAULT => "EFAULT",
            libc::ENOMEM => "ENOMEM",
            libc::ENOBUFS => "ENOBUFS",
            libc::EINTR => "EINTR",
            _ => "UNKNOWN_ERRNO",
        };
        json!({"return_code":self.return_code, "errno":self.errno, "errno_name":errno_name,
            "error_description":std::io::Error::from_raw_os_error(self.errno).to_string(),
            "target":{"owned_fd":target.fd,"inode":target.inode,"tuple":target.address.to_string(),"old_device":"eno1"},
            "metadata":metadata,"injection_applied":false,"sdk_fail_closed_observed":false})
    }
}

#[cfg(target_os = "linux")]
fn run(args: &[String], fd: RawFd, clock: &Clock) -> Result<()> {
    let network = network(&args[2])?;
    let (first, second) = read_keys(fd)?;
    let addresses: Vec<SocketAddr> = ADDRESSES
        .iter()
        .map(|s| s.parse().map_err(|_| "FIXED_ADDRESS"))
        .collect::<Result<_>>()?;
    let short_path = Path::new(&args[3]);
    let long_path = Path::new(&args[4]);
    require(short_path != long_path, "PERMIT_PATHS")?;
    let (short_created, short_end) = permit_window(short_path, &addresses, first.public())?;
    let (long_created, long_end) = permit_window(long_path, &addresses, first.public())?;
    let (begin, _) = clock.now()?;
    require(
        short_created <= begin
            && begin < short_end
            && short_end - begin <= 60
            && long_created <= begin
            && long_end > short_end + 5
            && long_end.checked_sub(long_created).is_some_and(|d| d <= 120),
        "PERMIT_WINDOW",
    )?;
    let short = permit::load(short_path, network, first.id()).map_err(|_| "SHORT_PERMIT_LOAD")?;
    let long = permit::load(long_path, network, second.id()).map_err(|_| "LONG_PERMIT_LOAD")?;
    let short_clone = short.clone();
    let long_clone = long.clone();
    let root = Identity::generate().map_err(|_| "AUTHORITY_GENERATE")?;
    let ticket = Ticket::sign(
        TicketClaims {
            network,
            subject: first.public(),
            revision: 1,
            not_before: begin,
            expires: begin.checked_add(180).ok_or("CLOCK")?,
            relay: false,
            data: true,
            revoked: false,
        },
        &root,
    )
    .map_err(|_| "TICKET_SIGN")?;
    let config = || Config {
        ticket: ticket.clone(),
        authorities: vec![root.public()],
        sequence_file: Path::new(&args[5]).to_path_buf(),
        management: bee_local_config::management_store::Config {
            state_file: Path::new(&args[5]).with_extension("management"),
            governance_public: root.public(),
            epoch: 1,
            realm: [1; 16].try_into().unwrap(),
            initialize: true,
        },
    };
    let (wall, mono) = clock.now()?;
    let mut node = Node::bind_native_member(
        first,
        config(),
        &addresses,
        Limits::default(),
        short,
        wall,
        mono,
    )
    .map_err(|_| "SHORT_BIND")?;
    require(
        node.addresses().map_err(|_| "ADDRESSES")? == addresses,
        "BOUND_ADDRESSES",
    )?;
    let facts = claim(&addresses)?;
    let prior = node.next_record_sequence().map_err(|_| "RECORD_SEQUENCE")?;
    clock.emit("BOUND_SHORT", json!({"sockets":facts.iter().map(SocketFact::json).collect::<Vec<_>>(),"record_sequence":prior,
        "node_id":hex(&node.id()),"network_id":hex(&network),"authority_public":hex(&root.public()),
        "ticket_expires":ticket.claims.expires,"short_permit_expires":short_end,"long_permit_expires":long_end,"send":zero_send(&node)?}))?;
    loop {
        let (wall, mono) = clock.now()?;
        match node.poll(wall, mono) {
            Ok(()) => {
                zero_send(&node)?;
            }
            Err(Error::Transport(bee_core::TransportError::PolicyClosed)) => {
                require(clock.now()?.0 >= short_end, "PREMATURE_CLOSE")?;
                break;
            }
            Err(_) => return Err("UNEXPECTED_SHORT_POLL"),
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    clock.emit("EXPIRED_CLOSED", closed(&node, &short_clone, &facts)?)?;
    drop(node);
    let (wall, mono) = clock.now()?;
    long_clone.check().map_err(|_| "WITNESS_PERMIT_EXPIRED")?;
    let mut witness = Node::bind_native_member(
        second,
        config(),
        &addresses,
        Limits::default(),
        long,
        wall,
        mono,
    )
    .map_err(|_| "WITNESS_BIND")?;
    require(
        witness.addresses().map_err(|_| "ADDRESSES")? == addresses,
        "BOUND_ADDRESSES",
    )?;
    let facts = claim(&addresses)?;
    let next = witness
        .next_record_sequence()
        .map_err(|_| "RECORD_SEQUENCE")?;
    require(next > prior, "RECORD_SEQUENCE_NOT_ADVANCED")?;
    clock.emit("BOUND_WITNESS", json!({"sockets":facts.iter().map(SocketFact::json).collect::<Vec<_>>(),"record_sequence":next,"prior_record_sequence":prior,"node_id":hex(&witness.id()),"network_id":hex(&network),"authority_public":hex(&root.public()),"send":zero_send(&witness)?}))?;
    let v4 = facts
        .iter()
        .find(|f| f.address.is_ipv4())
        .ok_or("WITNESS_V4")?;
    require(
        socket_fds()?.contains(&(v4.fd, v4.inode))
            && local_address(v4.fd)? == v4.address
            && device(v4.fd)? == b"eno1\0",
        "TAMPER_IDENTITY",
    )?;
    let (wall, mono) = clock.now()?;
    require(has_tamper_margin(wall, long_end), "TAMPER_EXPIRY_MARGIN")?;
    // SAFETY: this is the uniquely claimed, still Node-owned IPv4 FD. A zero length
    // clears only its device option; ownership is never taken, duplicated or closed.
    let rc = unsafe {
        libc::setsockopt(
            v4.fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            std::ptr::null(),
            0,
        )
    };
    if rc != 0 {
        let failure = DeviceClearFailure::capture(rc);
        let diagnostic = failure.facts(v4, self_metadata());
        println!(
            "{}",
            json!({"status":"DEVICE_CLEAR_SYSCALL_FAILED", "pid":std::process::id(),
                "wall":crate::wall().ok(), "monotonic_ms":clock.start.elapsed().as_millis(), "facts":diagnostic})
        );
        return Err("DEVICE_CLEAR_DENIED");
    }
    require(device(v4.fd)?.is_empty(), "DEVICE_CLEAR_READBACK")?;
    // No logging, sleeping or packet I/O between tamper/readback and the normal SDK poll.
    let result = witness.poll(wall, mono);
    require(
        matches!(
            result,
            Err(Error::Transport(bee_core::TransportError::PolicyClosed))
        ),
        "UNEXPECTED_TAMPER_POLL",
    )?;
    require(clock.now()?.0 < long_end, "TAMPER_CONFOUNDED_BY_EXPIRY")?;
    clock.emit("DEVICE_CLOSED", closed(&witness, &long_clone, &facts)?)?;
    require(
        matches!(
            short_clone.check(),
            Err(Error::Transport(bee_core::TransportError::PolicyClosed))
        ),
        "SHORT_CLONE_REOPENED",
    )?;
    drop(witness);
    require(
        matches!(
            long_clone.check(),
            Err(Error::Transport(bee_core::TransportError::PolicyClosed))
        ),
        "LONG_CLONE_REOPENED",
    )?;
    let (wall, mono) = clock.now()?;
    println!(
        "{}",
        json!({"status":"PASS_NATIVE_UDP_LOCAL_FD_COMPONENT","pid":std::process::id(),
        "wall":wall,"monotonic_ms":mono,"native_mesh_go":false,
        "sequence_before":prior,"sequence_after":next,"udp_sent_frames":0,"tcp_sent_frames":0,"wire_sent_data":0,
        "expired_socket_identities_absent_before_drop":true,"device_socket_identities_absent_before_drop":true,
        "all_control_sequences_independently_proven":false,"private_node_memory_inspected":false,
        "aggregate_byte_counter_available":false,"host_packet_totals_claimed":false})
    );
    Ok(())
}
#[cfg(target_os = "linux")]
fn main() {
    // Avoid accidental secret-bearing panic diagnostics; never format SDK errors or arguments.
    std::panic::set_hook(Box::new(|_| eprintln!("PROBE_PANIC")));
    let clock = Clock {
        start: Instant::now(),
    };
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: limit is a live rlimit; this only disables this process's core dumps.
    let core_disabled = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } == 0;
    let result = (|| {
        require(core_disabled, "CORE_DUMP_LIMIT")?;
        let args: Vec<String> = std::env::args().skip(1).collect();
        let fd = arguments(&args)?;
        if args[0] == "key" {
            create_key(fd)
        } else {
            run(&args, fd, &clock)
        }
    })();
    if let Err(code) = result {
        println!(
            "{}",
            json!({"event":"FAILED","code":code,"pid":std::process::id(),"wall":wall().ok(),"monotonic_ms":clock.start.elapsed().as_millis()})
        );
        std::process::exit(1);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    #[test]
    fn device_clear_failure_preserves_errno_without_socket_operations() {
        let target = SocketFact {
            fd: 5,
            inode: 123,
            address: ADDRESSES[0].parse().unwrap(),
            v6only: None,
        };
        // SAFETY: this test reads and writes only its own thread-local errno slot.
        let original = unsafe { *libc::__errno_location() };
        for (errno, name) in [
            (libc::EPERM, "EPERM"),
            (libc::EINVAL, "EINVAL"),
            (libc::EBADF, "EBADF"),
        ] {
            // SAFETY: the libc errno slot belongs to this thread and is writable.
            unsafe { *libc::__errno_location() = errno };
            let failure = DeviceClearFailure::capture(-1);
            // SAFETY: simulate a later diagnostic syscall overwriting thread-local errno.
            unsafe { *libc::__errno_location() = libc::ENOENT };
            let facts = failure.facts(&target, json!({"process":status_metadata(None)}));
            assert_eq!(facts["return_code"], -1);
            assert_eq!(facts["errno"], errno);
            assert_eq!(facts["errno_name"], name);
            assert_eq!(
                facts["error_description"],
                std::io::Error::from_raw_os_error(errno).to_string()
            );
            assert_eq!(facts["injection_applied"], false);
            assert_eq!(facts["sdk_fail_closed_observed"], false);
            assert_eq!(facts["target"]["owned_fd"], 5);
            assert_eq!(facts["target"]["inode"], 123);
            assert_eq!(facts["target"]["old_device"], "eno1");
        }
        // SAFETY: restore this thread's errno without affecting other tests.
        unsafe { *libc::__errno_location() = original };
    }

    #[test]
    fn capability_metadata_is_strict_and_does_not_confuse_bounding_with_effective() {
        let parsed = status_metadata(Some(
            "Uid:\t1000 1000 1000 1000\nGid:\t1001 1001 1001 1001\nCapEff:\t0000000000000000\nCapPrm:\t0000000000002000\nCapBnd:\t0000000000002000\nNoNewPrivs:\t1\nSeccomp:\t2\n",
        ));
        assert_eq!(parsed["CapEff"]["cap_net_raw"], false);
        assert_eq!(parsed["CapPrm"]["cap_net_raw"], true);
        assert_eq!(parsed["CapBnd"]["cap_net_raw"], true);
        assert_eq!(parsed["Uid"]["values"], json!([1000, 1000, 1000, 1000]));
        assert_eq!(parsed["NoNewPrivs"]["values"], json!([1]));
        assert_eq!(parsed["Seccomp"]["values"], json!([2]));
        assert_eq!(parsed["CapAmb"]["state"], "unknown");
        for invalid in [
            "",
            "2000",
            "0x00000000002000",
            "000000000000200g",
            "00000000000002000",
            "-000000000002000",
        ] {
            let status = format!("CapEff:\t{invalid}\n");
            let value = status_metadata(Some(&status));
            assert_eq!(value["CapEff"]["state"], "unknown");
            assert!(value["CapEff"]["cap_net_raw"].is_null());
        }
        let duplicate =
            status_metadata(Some("CapEff: 0000000000000000\nCapEff: 0000000000002000\n"));
        assert_eq!(duplicate["CapEff"]["error"], "FIELD_DUPLICATE");
        let unavailable = status_metadata(None);
        assert_eq!(unavailable["CapEff"]["state"], "unknown");
        assert_ne!(unavailable["CapEff"]["cap_net_raw"], false);
    }

    #[test]
    fn diagnostic_metadata_does_not_serialize_unallowlisted_content() {
        let metadata = status_metadata(Some(
            "PRIVATE_KEY: private-sentinel\nENVIRONMENT: env-sentinel\nName: secret-name\nCapEff: 0000000000000000\n",
        ));
        let output = metadata.to_string();
        for secret in [
            "PRIVATE_KEY",
            "private-sentinel",
            "ENVIRONMENT",
            "env-sentinel",
            "secret-name",
        ] {
            assert!(!output.contains(secret));
        }
        assert_eq!(metadata.as_object().unwrap().len(), 9);
    }

    #[test]
    fn closed_inherited_fd_is_rejected_before_ownership_transfer() {
        use std::os::fd::IntoRawFd;
        let fd = File::open("/dev/null").unwrap().into_raw_fd();
        assert!((3..=127).contains(&fd));
        // SAFETY: this test exclusively owns the non-socket FD relinquished by into_raw_fd.
        assert_eq!(unsafe { libc::close(fd) }, 0);
        assert_eq!(inherited_key(fd, false).err(), Some("KEY_FD_NOT_OPEN"));
    }

    #[test]
    fn tamper_margin_is_overflow_safe() {
        assert!(has_tamper_margin(10, 13));
        assert!(!has_tamper_margin(10, 12));
        assert!(!has_tamper_margin(u64::MAX, u64::MAX));
        assert!(!has_tamper_margin(u64::MAX - 1, u64::MAX));
    }

    #[test]
    fn strict_arguments_and_network() {
        for fd in ["0", "2", "128", "-3", "+3", "3x", ""] {
            assert!(key_fd(fd).is_err());
        }
        assert_eq!(key_fd("3"), Ok(3));
        assert_eq!(key_fd("127"), Ok(127));
        for text in [
            "0".repeat(12),
            "A".repeat(12),
            "1".repeat(11),
            "g".repeat(12),
        ] {
            assert!(network(&text).is_err());
        }
        assert_eq!(network(&"01".repeat(6)), Ok([1; 6]));
        assert!(arguments(&[]).is_err());
        assert!(arguments(&["key".into(), "3".into(), "extra".into()]).is_err());
        assert!(arguments(&["run".into(), "3".into()]).is_err());
    }
    #[test]
    fn sockaddr_decoding_checks_family_length_and_byte_order() {
        // SAFETY: zeroed integer-only sockaddr structures are valid, aligned storage.
        let mut raw: libc::sockaddr_storage = unsafe { zeroed() };
        let addr = libc::sockaddr_in {
            sin_family: libc::AF_INET as _,
            sin_port: 47817u16.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes([192, 168, 1, 133]),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: storage is sufficiently large/aligned for the copied concrete sockaddr.
        unsafe {
            std::ptr::from_mut(&mut raw)
                .cast::<libc::sockaddr_in>()
                .write(addr);
        }
        assert_eq!(
            decode_address(&raw, size_of::<libc::sockaddr_in>()),
            Ok(ADDRESSES[0].parse().unwrap())
        );
        assert!(decode_address(&raw, 1).is_err());
        raw.ss_family = libc::AF_UNIX as _;
        assert!(decode_address(&raw, size_of::<libc::sockaddr_in>()).is_err());
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Native UDP probe requires Linux");
    std::process::exit(2);
}
