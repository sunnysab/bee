use bee_core::{
    RpcFailure,
    identity::Trust,
    session::{
        Handshake,
        dco::{DirectEndpoint, KernelKey},
    },
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_GENERIC};
use std::{collections::BTreeMap, io, net::UdpSocket, os::fd::AsRawFd};

const CTRL: u16 = 16;
const GET_FAMILY: u8 = 3;
const CAPS_GET: u8 = 1;
const STATE_GET: u8 = 8;
const SOCKET_CLEAR: u8 = 11;
const LEASE_SET: u8 = 12;
const RELAY_SET: u8 = 15;
const ENDPOINT_SET: u8 = 16;
const RELAY_REPLACE: u8 = 17;
const RELAY_TAKE: u8 = 18;
const RELAY_RELEASE: u8 = 19;
const ENDPOINT_ADD: u8 = 20;
const ENDPOINT_REPLACE: u8 = 21;
const ENDPOINT_PATHS: u32 = 1 << 10;
const WINDOWS: u16 = 42;
const WINDOW_HANDOFF: u32 = 64;
const OUTER_IPV6: u32 = 128;
const ENDPOINT_IP: u32 = 256;
const MULTI_ENDPOINT: u32 = 512;
const NEXT_SERIAL: u16 = 33;
const SOCKET_FD: u16 = 21;
const LEASE_SECONDS: u16 = 22;
const KEY_SERIAL: u16 = 30;
const BOUND_CONTROL: u32 = 8;
const BIND_LEASE: u32 = 16;
const TABLE_UPDATE: u32 = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Relay,
    Endpoint,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RelayBackend {
    Userspace,
    Kernel,
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Preference {
    Userspace,
    Kernel,
    Auto,
}

#[derive(Clone, Copy)]
pub(crate) struct Selection {
    pub mode: Mode,
    pub requested: Preference,
    pub fallback_reason: Option<&'static str>,
}

impl Preference {
    pub(crate) fn parse(value: &serde_json::Value) -> Option<Self> {
        match value {
            serde_json::Value::Bool(true) => Some(Self::Kernel),
            serde_json::Value::Bool(false) => Some(Self::Userspace),
            serde_json::Value::String(s) if s == "auto" => Some(Self::Auto),
            _ => None,
        }
    }

    pub(crate) fn select(self, mode: Mode, ipv6: bool) -> bee_core::Result<Selection> {
        let mut selection = Selection {
            mode,
            requested: self,
            fallback_reason: None,
        };
        if self == Self::Userspace {
            return Ok(selection);
        }
        let check = match mode {
            Mode::Relay => Binding::check_relay(ipv6),
            Mode::Endpoint => Binding::check_endpoint(ipv6),
        };
        // 仅在授权和绑定前降级，异常响应不能当作缺少能力。
        if let Err(error) = check {
            let failure = match error.kind() {
                io::ErrorKind::NotFound => RpcFailure::DcoFamilyNotFound,
                io::ErrorKind::Unsupported => RpcFailure::DcoFeaturesUnsupported,
                io::ErrorKind::PermissionDenied => RpcFailure::DcoPermissionDenied,
                io::ErrorKind::TimedOut => RpcFailure::DcoCheckTimeout,
                _ => return Err(error.into()),
            };
            if self != Self::Auto {
                return Err(failure.into());
            }
            selection.fallback_reason = Some(failure.reason());
        }
        Ok(selection)
    }
}

impl Selection {
    pub(crate) fn kernel(self) -> bool {
        self.requested != Preference::Userspace && self.fallback_reason.is_none()
    }

    pub(crate) fn relay_backend(self) -> RelayBackend {
        if self.kernel() {
            RelayBackend::Kernel
        } else {
            RelayBackend::Userspace
        }
    }
}

pub struct Binding {
    socket: UdpSocket,
    family: u16,
    serial: u32,
    pub(crate) key: Option<KernelKey>,
    // 首次更新后仍持有原始会话授权。换路不能刷新端到端密钥的有效期。
    session_key: Option<KernelKey>,
}

pub(crate) fn compatible_neighbor(
    local: std::net::SocketAddr,
    addresses: &[std::net::SocketAddr],
) -> bool {
    matches!(addresses, [peer] if local.is_ipv6() == peer.is_ipv6()
        && bee_core::session::dco::valid_outer(*peer))
}

impl Binding {
    pub fn direct(
        socket: UdpSocket,
        trust: &Trust,
        endpoint: DirectEndpoint,
        data: Handshake,
        neighbor: Handshake,
        seconds: u32,
    ) -> bee_core::Result<Self> {
        let key = endpoint.authorize(trust, data, neighbor)?;
        Self::install(socket, Mode::Endpoint, key, seconds)
    }

    pub(crate) fn install(
        socket: UdpSocket,
        mode: Mode,
        key: KernelKey,
        seconds: u32,
    ) -> bee_core::Result<Self> {
        let mut binding = Self::attach(socket, mode, key.serial(), seconds)?;
        binding.key = Some(key);
        Ok(binding)
    }

    pub fn attach(socket: UdpSocket, mode: Mode, serial: u32, seconds: u32) -> io::Result<Self> {
        if serial == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (family, command) = Self::resolve(mode, 0, socket.local_addr()?.is_ipv6())?;
        let binding = Self {
            socket,
            family,
            serial,
            key: None,
            session_key: None,
        };
        binding.control(command, Some(lease(seconds)?), None)?;
        Ok(binding)
    }

    pub(crate) fn check_relay(ipv6: bool) -> io::Result<()> {
        Self::resolve(Mode::Relay, TABLE_UPDATE | WINDOW_HANDOFF, ipv6).map(|_| ())
    }

    pub(crate) fn check_endpoint(ipv6: bool) -> io::Result<()> {
        Self::resolve(Mode::Endpoint, ENDPOINT_PATHS, ipv6).map(|_| ())
    }

    pub(crate) fn take_relay(
        socket: UdpSocket,
        key: KernelKey,
        seconds: u32,
        windows: &[u8],
    ) -> io::Result<Self> {
        let (family, _) = Self::resolve(
            Mode::Relay,
            WINDOW_HANDOFF | TABLE_UPDATE,
            socket.local_addr()?.is_ipv6(),
        )?;
        let binding = Self {
            socket,
            family,
            serial: key.serial(),
            key: Some(key),
            session_key: None,
        };
        let result = request(
            family,
            RELAY_TAKE,
            &[
                (SOCKET_FD, &binding.socket.as_raw_fd().to_ne_bytes()),
                (KEY_SERIAL, &binding.serial.to_ne_bytes()),
                (LEASE_SECONDS, &lease(seconds)?),
                (WINDOWS, windows),
            ],
            true,
        );
        if let Err(error) = result {
            let _ = binding.clear();
            return Err(error);
        }
        Ok(binding)
    }

    pub(crate) fn release_relay(&self) -> io::Result<Vec<u8>> {
        let reply = request(
            self.family,
            RELAY_RELEASE,
            &[
                (SOCKET_FD, &self.socket.as_raw_fd().to_ne_bytes()),
                (KEY_SERIAL, &self.serial.to_ne_bytes()),
            ],
            false,
        )?;
        Ok(raw_attribute(&reply, WINDOWS)?.to_vec())
    }

    fn resolve(mode: Mode, extra: u32, ipv6: bool) -> io::Result<(u16, u8)> {
        let (command, required) = match mode {
            Mode::Relay => (RELAY_SET, BOUND_CONTROL | BIND_LEASE | 2),
            Mode::Endpoint => (
                ENDPOINT_SET,
                BOUND_CONTROL | BIND_LEASE | ENDPOINT_IP | MULTI_ENDPOINT | 4,
            ),
        };
        let family = u16::from_ne_bytes(attribute(
            &request(CTRL, GET_FAMILY, &[(2, b"bee_dco\0")], false)?,
            1,
        )?);
        let features = u32::from_ne_bytes(attribute(&request(family, CAPS_GET, &[], false)?, 1)?);
        let required = required | extra | if ipv6 { OUTER_IPV6 } else { 0 };
        if features & required != required {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok((family, command))
    }

    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// 模块加载以来的累计值，解绑与重新授权不会清零。
    pub fn statistics(&self) -> io::Result<crate::status::KernelDataplaneStatus> {
        let reply = request(self.family, STATE_GET, &[], false)?;
        let mode = match attribute(&reply, 34)? {
            [0] => crate::status::KernelDataplaneMode::Unbound,
            [1] => crate::status::KernelDataplaneMode::Relay,
            [2] => crate::status::KernelDataplaneMode::Endpoint,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        let active = match attribute(&reply, 35)? {
            [0] => false,
            [1] => true,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        let mut counters = BTreeMap::new();
        for (key, id) in [
            ("tx_packets", 10),
            ("tx_encapsulated", 11),
            ("tx_no_route", 12),
            ("tx_errors", 13),
            ("tx_bytes", 14),
            ("rx_packets", 17),
            ("rx_bytes", 18),
            ("rx_errors", 20),
            ("tx_lease_expired", 26),
            ("tx_udp_sent", 27),
            ("tx_udp_errors", 28),
            ("rx_bad_source", 29),
            ("relay_packets", 36),
            ("relay_bytes", 37),
            ("rx_unknown_label", 38),
            ("rx_inactive", 39),
            ("rx_auth_errors", 40),
            ("rx_replay", 41),
        ] {
            counters.insert(
                key.to_owned(),
                u64::from_ne_bytes(attribute(&reply, id)?),
            );
        }
        let active_endpoints = u64::from(u32::from_ne_bytes(attribute(&reply, 43)?));
        Ok(crate::status::KernelDataplaneStatus::Available {
            mode,
            active,
            active_endpoints,
            counters,
        })
    }

    pub fn renew(&self, seconds: u32) -> io::Result<()> {
        self.control(LEASE_SET, Some(lease(seconds)?), None)
    }

    pub fn detach(self) -> io::Result<()> {
        self.clear()
    }

    pub(crate) fn clear(&self) -> io::Result<()> {
        self.control(SOCKET_CLEAR, None, None)
    }

    pub(crate) fn add_endpoint(
        &self,
        socket: UdpSocket,
        key: KernelKey,
        seconds: u32,
    ) -> io::Result<Self> {
        let binding = Self {
            socket,
            family: self.family,
            serial: key.serial(),
            key: Some(key),
            session_key: None,
        };
        if let Err(error) = self.control(
            ENDPOINT_ADD,
            Some(lease(seconds)?),
            Some(binding.serial.to_ne_bytes()),
        ) {
            let _ = binding.clear();
            return Err(error);
        }
        Ok(binding)
    }

    pub(crate) fn replace_endpoint(&mut self, key: KernelKey, seconds: u32) -> io::Result<()> {
        self.control(
            ENDPOINT_REPLACE,
            Some(lease(seconds)?),
            Some(key.serial().to_ne_bytes()),
        )?;
        self.serial = key.serial();
        let previous = self.key.replace(key);
        if self.session_key.is_none() {
            self.session_key = previous;
        }
        Ok(())
    }

    pub(crate) fn replace(&mut self, key: KernelKey, seconds: u32) -> io::Result<()> {
        self.control(
            RELAY_REPLACE,
            Some(lease(seconds)?),
            Some(key.serial().to_ne_bytes()),
        )?;
        self.serial = key.serial();
        self.key = Some(key);
        Ok(())
    }

    fn control(
        &self,
        command: u8,
        seconds: Option<[u8; 4]>,
        next: Option<[u8; 4]>,
    ) -> io::Result<()> {
        let fd = self.socket.as_raw_fd().to_ne_bytes();
        let serial = self.serial.to_ne_bytes();
        let mut attrs = vec![(SOCKET_FD, fd.as_slice()), (KEY_SERIAL, serial.as_slice())];
        if let Some(seconds) = &seconds {
            attrs.push((LEASE_SECONDS, seconds));
        }
        if let Some(next) = &next {
            attrs.push((NEXT_SERIAL, next.as_slice()));
        }
        request(self.family, command, &attrs, true)?;
        Ok(())
    }
}

fn lease(seconds: u32) -> io::Result<[u8; 4]> {
    if !(1..=60).contains(&seconds) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(seconds.to_ne_bytes())
}

fn attribute<const SIZE: usize>(bytes: &[u8], kind: u16) -> io::Result<[u8; SIZE]> {
    raw_attribute(bytes, kind)?
        .try_into()
        .map_err(|_| io::ErrorKind::InvalidData.into())
}

fn raw_attribute(mut bytes: &[u8], kind: u16) -> io::Result<&[u8]> {
    while bytes.len() >= 4 {
        let len = u16::from_ne_bytes([bytes[0], bytes[1]]) as usize;
        if len < 4 || len.next_multiple_of(4) > bytes.len() {
            break;
        }
        if u16::from_ne_bytes([bytes[2], bytes[3]]) == kind {
            return Ok(&bytes[4..len]);
        }
        bytes = &bytes[len.next_multiple_of(4)..];
    }
    Err(io::ErrorKind::InvalidData.into())
}

fn request(family: u16, command: u8, attrs: &[(u16, &[u8])], ack: bool) -> io::Result<Vec<u8>> {
    let socket = Socket::new(NETLINK_GENERIC)?;
    socket.set_non_blocking(true)?;
    let mut message = vec![0; 20];
    message[4..6].copy_from_slice(&family.to_ne_bytes());
    message[6..8].copy_from_slice(&(if ack { 5u16 } else { 1 }).to_ne_bytes());
    message[8..12].copy_from_slice(&1u32.to_ne_bytes());
    message[16] = command;
    message[17] = 1;
    for (kind, value) in attrs {
        let len = u16::try_from(4 + value.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        message.extend(len.to_ne_bytes());
        message.extend(kind.to_ne_bytes());
        message.extend_from_slice(value);
        message.resize(message.len().next_multiple_of(4), 0);
    }
    let len = message.len() as u32;
    message[..4].copy_from_slice(&len.to_ne_bytes());
    let kernel = SocketAddr::new(0, 0);
    if socket.send_to(&message, &kernel, 0)? != message.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    let mut poll = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    match unsafe { libc::poll(&mut poll, 1, 1000) } {
        -1 => return Err(io::Error::last_os_error()),
        0 => return Err(io::ErrorKind::TimedOut.into()),
        _ => {}
    }
    let mut reply = vec![
        0u8;
        if command == RELAY_RELEASE {
            65536
        } else {
            8192
        }
    ];
    let (size, sender) = socket.recv_from(&mut reply.as_mut_slice(), 0)?;
    if sender != kernel || size < 20 || reply[8..12] != 1u32.to_ne_bytes() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let len = u32::from_ne_bytes(reply[..4].try_into().unwrap()) as usize;
    if len < 20 || len != size {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let kind = u16::from_ne_bytes([reply[4], reply[5]]);
    if kind == libc::NLMSG_ERROR as u16 {
        let status = i32::from_ne_bytes(reply[16..20].try_into().unwrap());
        if (-4095..0).contains(&status) {
            return Err(io::Error::from_raw_os_error(-status));
        }
        if ack && status == 0 {
            return Ok(Vec::new());
        }
    } else if !ack && kind == family && reply[16] == if family == CTRL { 1 } else { command } {
        reply.truncate(len);
        return Ok(reply.split_off(20));
    }
    Err(io::ErrorKind::InvalidData.into())
}
