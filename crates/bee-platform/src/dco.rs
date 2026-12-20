//! Linux bee_dco Generic Netlink 绑定与状态查询。

use bee_core::{
    identity::Trust,
    session::{
        Handshake,
        dco::{DirectEndpoint, KernelKey},
    },
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_GENERIC};
use std::{collections::BTreeMap, io, net::UdpSocket, os::fd::AsRawFd};

pub mod abi;

use abi::{
    ATTR_ACTIVE_ENDPOINTS, ATTR_BINDING_ACTIVE, ATTR_BINDING_MODE, ATTR_KEY_SERIAL,
    ATTR_LEASE_SECONDS, ATTR_NEXT_SERIAL, ATTR_RELAY_BYTES, ATTR_RELAY_PACKETS,
    ATTR_RX_AUTH_ERRORS, ATTR_RX_BAD_SOURCE, ATTR_RX_BYTES, ATTR_RX_ERRORS, ATTR_RX_INACTIVE,
    ATTR_RX_PACKETS, ATTR_RX_REPLAY, ATTR_RX_UNKNOWN_LABEL, ATTR_SOCKET_FD, ATTR_TX_BYTES,
    ATTR_TX_ENCAPSULATED, ATTR_TX_ERRORS, ATTR_TX_LEASE_EXPIRED, ATTR_TX_NO_ROUTE, ATTR_TX_PACKETS,
    ATTR_TX_UDP_ERRORS, ATTR_TX_UDP_SENT, ATTR_WINDOWS, CMD_CAPS_GET, CMD_ENDPOINT_ADD,
    CMD_ENDPOINT_REPLACE, CMD_ENDPOINT_SET, CMD_LEASE_SET, CMD_RELAY_RELEASE, CMD_RELAY_REPLACE,
    CMD_RELAY_SET, CMD_RELAY_TAKE, CMD_SOCKET_CLEAR, CMD_STATE_GET, FEATURE_BIND_LEASE,
    FEATURE_BOUND_CONTROL, FEATURE_ENDPOINT, FEATURE_ENDPOINT_IP, FEATURE_ENDPOINT_REPLACE,
    FEATURE_IPV6, FEATURE_MULTI_ENDPOINT, FEATURE_RELAY, FEATURE_RELAY_HANDOFF,
    FEATURE_RELAY_REPLACE,
};

const CTRL: u16 = 16;
const GET_FAMILY: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Relay,
    Endpoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayBackend {
    Userspace,
    Kernel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataplaneMode {
    Unbound,
    Relay,
    Endpoint,
}

/// 内核模块当前报告的模式、授权状态与累计计数器。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataplaneStatistics {
    pub mode: DataplaneMode,
    pub active: bool,
    pub active_endpoints: u64,
    pub counters: BTreeMap<String, u64>,
}

pub struct Binding {
    socket: UdpSocket,
    family: u16,
    serial: u32,
    key: Option<KernelKey>,
    // 首次更新后仍持有原始会话授权。换路不能刷新端到端密钥的有效期。
    session_key: Option<KernelKey>,
}

pub fn compatible_neighbor(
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

    pub fn install(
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

    pub fn check_relay(ipv6: bool) -> io::Result<()> {
        Self::resolve(
            Mode::Relay,
            FEATURE_RELAY_REPLACE | FEATURE_RELAY_HANDOFF,
            ipv6,
        )
        .map(|_| ())
    }

    pub fn check_endpoint(ipv6: bool) -> io::Result<()> {
        Self::resolve(Mode::Endpoint, FEATURE_ENDPOINT_REPLACE, ipv6).map(|_| ())
    }

    pub fn take_relay(
        socket: UdpSocket,
        key: KernelKey,
        seconds: u32,
        windows: &[u8],
    ) -> io::Result<Self> {
        let (family, _) = Self::resolve(
            Mode::Relay,
            FEATURE_RELAY_HANDOFF | FEATURE_RELAY_REPLACE,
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
            CMD_RELAY_TAKE,
            &[
                (ATTR_SOCKET_FD, &binding.socket.as_raw_fd().to_ne_bytes()),
                (ATTR_KEY_SERIAL, &binding.serial.to_ne_bytes()),
                (ATTR_LEASE_SECONDS, &lease(seconds)?),
                (ATTR_WINDOWS, windows),
            ],
            true,
        );
        if let Err(error) = result {
            let _ = binding.clear();
            return Err(error);
        }
        Ok(binding)
    }

    pub fn release_relay(&self) -> io::Result<Vec<u8>> {
        let reply = request(
            self.family,
            CMD_RELAY_RELEASE,
            &[
                (ATTR_SOCKET_FD, &self.socket.as_raw_fd().to_ne_bytes()),
                (ATTR_KEY_SERIAL, &self.serial.to_ne_bytes()),
            ],
            false,
        )?;
        Ok(raw_attribute(&reply, ATTR_WINDOWS)?.to_vec())
    }

    fn resolve(mode: Mode, extra: u32, ipv6: bool) -> io::Result<(u16, u8)> {
        let (command, required) = match mode {
            Mode::Relay => (
                CMD_RELAY_SET,
                FEATURE_BOUND_CONTROL | FEATURE_BIND_LEASE | FEATURE_RELAY,
            ),
            Mode::Endpoint => (
                CMD_ENDPOINT_SET,
                FEATURE_BOUND_CONTROL
                    | FEATURE_BIND_LEASE
                    | FEATURE_ENDPOINT
                    | FEATURE_ENDPOINT_IP
                    | FEATURE_MULTI_ENDPOINT,
            ),
        };
        let family = u16::from_ne_bytes(attribute(
            &request(CTRL, GET_FAMILY, &[(2, b"bee_dco\0")], false)?,
            1,
        )?);
        let features =
            u32::from_ne_bytes(attribute(&request(family, CMD_CAPS_GET, &[], false)?, 1)?);
        let required = required | extra | if ipv6 { FEATURE_IPV6 } else { 0 };
        if features & required != required {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok((family, command))
    }

    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    pub fn key(&self) -> Option<&KernelKey> {
        self.key.as_ref()
    }

    pub fn revoke(&mut self) {
        self.key = None;
    }

    /// 模块加载以来的累计值，解绑与重新授权不会清零。
    pub fn statistics(&self) -> io::Result<DataplaneStatistics> {
        let reply = request(self.family, CMD_STATE_GET, &[], false)?;
        let mode = match attribute(&reply, ATTR_BINDING_MODE)? {
            [0] => DataplaneMode::Unbound,
            [1] => DataplaneMode::Relay,
            [2] => DataplaneMode::Endpoint,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        let active = match attribute(&reply, ATTR_BINDING_ACTIVE)? {
            [0] => false,
            [1] => true,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        let mut counters = BTreeMap::new();
        for (key, id) in [
            ("tx_packets", ATTR_TX_PACKETS),
            ("tx_encapsulated", ATTR_TX_ENCAPSULATED),
            ("tx_no_route", ATTR_TX_NO_ROUTE),
            ("tx_errors", ATTR_TX_ERRORS),
            ("tx_bytes", ATTR_TX_BYTES),
            ("rx_packets", ATTR_RX_PACKETS),
            ("rx_bytes", ATTR_RX_BYTES),
            ("rx_errors", ATTR_RX_ERRORS),
            ("tx_lease_expired", ATTR_TX_LEASE_EXPIRED),
            ("tx_udp_sent", ATTR_TX_UDP_SENT),
            ("tx_udp_errors", ATTR_TX_UDP_ERRORS),
            ("rx_bad_source", ATTR_RX_BAD_SOURCE),
            ("relay_packets", ATTR_RELAY_PACKETS),
            ("relay_bytes", ATTR_RELAY_BYTES),
            ("rx_unknown_label", ATTR_RX_UNKNOWN_LABEL),
            ("rx_inactive", ATTR_RX_INACTIVE),
            ("rx_auth_errors", ATTR_RX_AUTH_ERRORS),
            ("rx_replay", ATTR_RX_REPLAY),
        ] {
            counters.insert(key.to_owned(), u64::from_ne_bytes(attribute(&reply, id)?));
        }
        let active_endpoints = u64::from(u32::from_ne_bytes(attribute(
            &reply,
            ATTR_ACTIVE_ENDPOINTS,
        )?));
        Ok(DataplaneStatistics {
            mode,
            active,
            active_endpoints,
            counters,
        })
    }

    pub fn renew(&self, seconds: u32) -> io::Result<()> {
        self.control(CMD_LEASE_SET, Some(lease(seconds)?), None)
    }

    pub fn detach(self) -> io::Result<()> {
        self.clear()
    }

    pub fn clear(&self) -> io::Result<()> {
        self.control(CMD_SOCKET_CLEAR, None, None)
    }

    pub fn add_endpoint(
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
            CMD_ENDPOINT_ADD,
            Some(lease(seconds)?),
            Some(binding.serial.to_ne_bytes()),
        ) {
            let _ = binding.clear();
            return Err(error);
        }
        Ok(binding)
    }

    pub fn replace_endpoint(&mut self, key: KernelKey, seconds: u32) -> io::Result<()> {
        self.control(
            CMD_ENDPOINT_REPLACE,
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

    pub fn replace(&mut self, key: KernelKey, seconds: u32) -> io::Result<()> {
        self.control(
            CMD_RELAY_REPLACE,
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
        let mut attrs = vec![
            (ATTR_SOCKET_FD, fd.as_slice()),
            (ATTR_KEY_SERIAL, serial.as_slice()),
        ];
        if let Some(seconds) = &seconds {
            attrs.push((ATTR_LEASE_SECONDS, seconds));
        }
        if let Some(next) = &next {
            attrs.push((ATTR_NEXT_SERIAL, next.as_slice()));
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
    let mut events = [rustix::event::PollFd::new(
        &socket,
        rustix::event::PollFlags::IN,
    )];
    let timeout = std::time::Duration::from_secs(1)
        .try_into()
        .expect("bounded timeout");
    if rustix::event::poll(&mut events, Some(&timeout))? == 0 {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let mut reply = vec![
        0u8;
        if command == CMD_RELAY_RELEASE {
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
