//! Bind discovery in the calling thread's network namespace.
use bee_core::{Error, Result};
use std::{
    collections::BTreeMap,
    ffi::CStr,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

/// Maximum number of automatically selected devices or explicit bind declarations.
pub const MAX_BIND_INTERFACES: usize = 4;
/// UDP listen port used by automatic discovery and portless interface declarations.
pub const DEFAULT_LISTEN_PORT: u16 = 51830;

/// A device-level preference, not a peer-level address-family constraint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FamilyPreference {
    #[default]
    Auto,
    PreferIpv4,
    PreferIpv6,
}
impl FamilyPreference {
    /// Parse the three device-level configuration spellings.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "prefer_ipv4" => Some(Self::PreferIpv4),
            "prefer_ipv6" => Some(Self::PreferIpv6),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Address {
    pub ip: IpAddr,
    /// Linux IFA_F_* flags (not interface IFF_* flags).
    pub flags: u32,
}
#[derive(Clone, Debug, Default)]
pub(crate) struct Interface {
    pub flags: u32,
    pub hardware_type: u16,
    /// Kernel IFLA_INFO_KIND, never inferred from a device's name.
    pub kind: Option<String>,
    pub addresses: Vec<Address>,
}
pub(crate) type Interfaces = BTreeMap<String, Interface>;

fn failed() -> Error {
    Error::Invalid("BIND_DISCOVERY_FAILED")
}

fn usable(address: &Address) -> bool {
    let ip = address.ip;
    let bad_flags = libc::IFA_F_TENTATIVE | libc::IFA_F_DADFAILED | libc::IFA_F_DEPRECATED;
    address.flags & bad_flags == 0
        && !(ip.is_ipv6() && address.flags & libc::IFA_F_TEMPORARY != 0)
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_loopback()
        && match ip {
            IpAddr::V4(ip) => {
                !ip.is_link_local()
                    && !ip.is_broadcast()
                    && ip.octets()[0] != 0
                    && ip.octets()[0] < 224
            }
            IpAddr::V6(ip) => !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none(),
        }
}

fn eligible(name: &str, interface: &Interface, tun_name: Option<&str>) -> bool {
    interface.flags & libc::IFF_UP as u32 != 0
        && interface.flags & libc::IFF_LOOPBACK as u32 == 0
        && interface.flags & libc::IFF_POINTOPOINT as u32 == 0
        && interface.hardware_type != libc::ARPHRD_NONE
        && interface.hardware_type != libc::ARPHRD_LOOPBACK
        && !matches!(
            interface.kind.as_deref(),
            Some("veth" | "tun" | "tap" | "wireguard" | "dummy" | "ifb")
        )
        && tun_name != Some(name)
        && !["docker", "br-", "cni", "flannel", "virbr", "tailscale"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// Pure selection: map order, then IPv4/IPv6 and address bytes; never truncates.
/// An explicit interface bypasses automatic device exclusions, not address qualification.
pub(crate) fn select(
    interfaces: &Interfaces,
    explicit: Option<&str>,
    port: u16,
    tun_name: Option<&str>,
) -> Result<Vec<(String, SocketAddr)>> {
    if let Some(name) = explicit
        && !interfaces.contains_key(name)
    {
        return Err(Error::Invalid("BIND_INTERFACE_NOT_FOUND"));
    }
    let mut result = Vec::new();
    let mut count = 0;
    for (name, interface) in interfaces {
        if explicit.is_some_and(|wanted| wanted != name)
            || (explicit.is_none() && !eligible(name, interface, tun_name))
        {
            continue;
        }
        let mut addresses: Vec<_> = interface
            .addresses
            .iter()
            .filter(|a| usable(a))
            .map(|a| a.ip)
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        if addresses.is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_BIND_INTERFACES {
            return Err(Error::Invalid("TOO_MANY_BIND_INTERFACES"));
        }
        if result.len() + addresses.len() > crate::MAX_BIND_ADDRESSES {
            return Err(Error::Invalid("TOO_MANY_BIND_ADDRESSES"));
        }
        result.extend(
            addresses
                .into_iter()
                .map(|ip| (name.clone(), SocketAddr::new(ip, port))),
        );
    }
    if result.is_empty() {
        return Err(Error::Invalid(if explicit.is_some() {
            "BIND_INTERFACE_EMPTY"
        } else {
            "BIND_AUTO_EMPTY"
        }));
    }
    Ok(result)
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_ne_bytes(
        bytes
            .get(offset..offset + 2)
            .ok_or_else(failed)?
            .try_into()
            .map_err(|_| failed())?,
    ))
}
fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_ne_bytes(
        bytes
            .get(offset..offset + 4)
            .ok_or_else(failed)?
            .try_into()
            .map_err(|_| failed())?,
    ))
}
fn aligned(len: usize) -> usize {
    (len + 3) & !3
}

fn attributes(mut bytes: &[u8], mut visit: impl FnMut(u16, &[u8]) -> Result<()>) -> Result<()> {
    while !bytes.is_empty() {
        let len = u16_at(bytes, 0)? as usize;
        if len < 4 || len > bytes.len() {
            return Err(failed());
        }
        visit(u16_at(bytes, 2)? & 0x3fff, &bytes[4..len])?;
        if len == bytes.len() {
            break;
        }
        bytes = bytes.get(aligned(len)..).ok_or_else(failed)?;
    }
    Ok(())
}

/// Rtnetlink supplies device kinds and per-address flags that getifaddrs omits.
/// The socket and getifaddrs both observe this thread's namespace, unlike a host sysfs mount.
fn dump(kind: u16, sequence: u32, mut visit: impl FnMut(u16, &[u8]) -> Result<()>) -> Result<()> {
    // SAFETY: socket has no pointer arguments and its successful fd is owned below.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(failed());
    }
    // SAFETY: raw is a newly created descriptor with no other owner.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let timeout = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    // SAFETY: timeout is a valid timeval for the duration of setsockopt.
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            std::mem::size_of_val(&timeout) as libc::socklen_t,
        )
    } != 0
    {
        return Err(failed());
    }
    let mut request = [0u8; 32];
    request[..4].copy_from_slice(&32u32.to_ne_bytes());
    request[4..6].copy_from_slice(&kind.to_ne_bytes());
    request[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    request[8..12].copy_from_slice(&sequence.to_ne_bytes());
    // SAFETY: all-zero sockaddr_nl is valid before assigning AF_NETLINK; pid 0 is the kernel.
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as u16;
    // SAFETY: request and kernel point to initialized objects with the stated lengths.
    if unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            request.as_ptr().cast(),
            request.len(),
            0,
            (&kernel as *const libc::sockaddr_nl).cast(),
            std::mem::size_of_val(&kernel) as libc::socklen_t,
        )
    } != request.len() as isize
    {
        return Err(failed());
    }
    let mut buffer = [0u8; 32768];
    loop {
        // SAFETY: buffer is writable for its entire size. MSG_TRUNC reports oversized datagrams.
        let len = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_TRUNC,
            )
        };
        if len <= 0 || len as usize > buffer.len() {
            return Err(failed());
        }
        let mut bytes = &buffer[..len as usize];
        while !bytes.is_empty() {
            let len = u32_at(bytes, 0)? as usize;
            if len < 16 || len > bytes.len() || u32_at(bytes, 8)? != sequence {
                return Err(failed());
            }
            if u16_at(bytes, 6)? & libc::NLM_F_DUMP_INTR as u16 != 0 {
                return Err(failed());
            }
            let kind = u16_at(bytes, 4)?;
            if kind == libc::NLMSG_DONE as u16 {
                if len >= 20 && u32_at(bytes, 16)? != 0 {
                    return Err(failed());
                }
                return Ok(());
            }
            if kind == libc::NLMSG_ERROR as u16 || kind == libc::NLMSG_OVERRUN as u16 {
                return Err(failed());
            }
            visit(kind, &bytes[16..len])?;
            bytes = bytes.get(aligned(len)..).ok_or_else(failed)?;
        }
    }
}

pub(crate) fn discover() -> Result<Interfaces> {
    let mut head = std::ptr::null_mut();
    // SAFETY: head is writable; the successful list is freed exactly once by List.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(failed());
    }
    struct List(*mut libc::ifaddrs);
    impl Drop for List {
        fn drop(&mut self) {
            // SAFETY: this is the original getifaddrs list and has not been freed.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _list = List(head);
    let mut interfaces = Interfaces::new();
    let mut indices = BTreeMap::new();
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: cursor follows the still-owned getifaddrs linked list.
        let entry = unsafe { &*cursor };
        if entry.ifa_name.is_null() {
            return Err(failed());
        }
        // SAFETY: ifa_name is a NUL-terminated name owned by the list.
        let name = unsafe { CStr::from_ptr(entry.ifa_name) }
            .to_str()
            .map_err(|_| failed())?;
        let interface = interfaces
            .entry(name.to_owned())
            .or_insert_with(Interface::default);
        interface.flags = entry.ifa_flags;
        // SAFETY: ifa_name remains NUL-terminated and owned by the live list.
        let index = unsafe { libc::if_nametoindex(entry.ifa_name) };
        if index != 0 {
            indices.insert(index, name.to_owned());
        }
        if !entry.ifa_addr.is_null() {
            // SAFETY: sockaddr's family determines its concrete layout, supplied by getifaddrs.
            let address = unsafe {
                match (*entry.ifa_addr).sa_family as i32 {
                    libc::AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                        (*entry.ifa_addr.cast::<libc::sockaddr_in>())
                            .sin_addr
                            .s_addr
                            .to_ne_bytes(),
                    ))),
                    libc::AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(
                        (*entry.ifa_addr.cast::<libc::sockaddr_in6>())
                            .sin6_addr
                            .s6_addr,
                    ))),
                    _ => None,
                }
            };
            if let Some(ip) = address {
                // IPv6 stays excluded until DAD/privacy metadata proves it stable.
                interface.addresses.push(Address {
                    ip,
                    flags: if ip.is_ipv6() {
                        libc::IFA_F_TENTATIVE
                    } else {
                        0
                    },
                });
            }
        }
        cursor = entry.ifa_next;
    }
    let links = dump(libc::RTM_GETLINK, 1, |kind, bytes| {
        if kind != libc::RTM_NEWLINK {
            return Err(failed());
        }
        let index = u32_at(bytes, 4)?;
        let hardware_type = u16_at(bytes, 2)?;
        let flags = u32_at(bytes, 8)?;
        let mut name = None;
        let mut device_kind = None;
        attributes(bytes.get(16..).ok_or_else(failed)?, |kind, data| {
            match kind {
                libc::IFLA_IFNAME => {
                    name = Some(
                        CStr::from_bytes_until_nul(data)
                            .map_err(|_| failed())?
                            .to_str()
                            .map_err(|_| failed())?
                            .to_owned(),
                    )
                }
                libc::IFLA_LINKINFO => attributes(data, |kind, data| {
                    if kind == libc::IFLA_INFO_KIND {
                        device_kind = Some(
                            CStr::from_bytes_until_nul(data)
                                .map_err(|_| failed())?
                                .to_str()
                                .map_err(|_| failed())?
                                .to_owned(),
                        );
                    }
                    Ok(())
                })?,
                _ => {}
            }
            Ok(())
        })?;
        let name = name.ok_or_else(failed)?;
        if let Some(interface) = interfaces.get_mut(&name) {
            interface.flags = flags;
            interface.hardware_type = hardware_type;
            interface.kind = device_kind;
            indices.insert(index, name);
        }
        Ok(())
    });
    if links.is_err() {
        eprintln!(
            "BIND_DISCOVERY_DEGRADED: link metadata unavailable; using interface flags and name exclusions"
        );
        for interface in interfaces.values_mut() {
            interface.kind = None;
            interface.hardware_type = 0;
        }
    }
    let addresses = dump(libc::RTM_GETADDR, 2, |kind, bytes| {
        if kind != libc::RTM_NEWADDR || bytes.len() < 8 {
            return Err(failed());
        }
        let Some(name) = indices.get(&u32_at(bytes, 4)?) else {
            return Ok(());
        };
        let mut flags = bytes[2] as u32;
        let mut address = None;
        let mut local = None;
        attributes(&bytes[8..], |kind, data| {
            if kind == libc::IFA_FLAGS {
                flags = u32_at(data, 0)?;
            }
            if kind == libc::IFA_ADDRESS || kind == libc::IFA_LOCAL {
                let ip = match bytes[0] as i32 {
                    libc::AF_INET => IpAddr::V4(Ipv4Addr::from(
                        <[u8; 4]>::try_from(data).map_err(|_| failed())?,
                    )),
                    libc::AF_INET6 => IpAddr::V6(Ipv6Addr::from(
                        <[u8; 16]>::try_from(data).map_err(|_| failed())?,
                    )),
                    _ => return Ok(()),
                };
                if kind == libc::IFA_LOCAL {
                    local = Some(ip);
                } else {
                    address = Some(ip);
                }
            }
            Ok(())
        })?;
        if let Some(ip) = local.or(address)
            && let Some(interface) = interfaces.get_mut(name)
        {
            for address in &mut interface.addresses {
                if address.ip == ip {
                    address.flags = flags;
                }
            }
        }
        Ok(())
    });
    if addresses.is_err() {
        eprintln!(
            "BIND_DISCOVERY_DEGRADED: address metadata unavailable; using namespace IPv6 status table"
        );
        // This proc table follows the calling thread, even after entering another network namespace.
        if let Ok(text) = std::fs::read_to_string("/proc/thread-self/net/if_inet6") {
            for line in text.lines() {
                let parts: Vec<_> = line.split_ascii_whitespace().collect();
                if let [hex, _, _, _, flags, name] = parts.as_slice()
                    && let Ok(bits) = u128::from_str_radix(hex, 16)
                    && let Ok(flags) = u32::from_str_radix(flags, 16)
                    && let Some(interface) = interfaces.get_mut(*name)
                {
                    for address in &mut interface.addresses {
                        if address.ip == IpAddr::V6(Ipv6Addr::from(bits)) {
                            address.flags = flags;
                        }
                    }
                }
            }
        }
    }
    Ok(interfaces)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn device(ips: &[&str]) -> Interface {
        Interface {
            flags: libc::IFF_UP as u32,
            hardware_type: libc::ARPHRD_ETHER,
            kind: None,
            addresses: ips
                .iter()
                .map(|ip| Address {
                    ip: ip.parse().unwrap(),
                    flags: 0,
                })
                .collect(),
        }
    }

    #[test]
    fn selection_is_dual_stack_sorted_and_deduplicated() {
        for ips in [
            &["10.0.0.1"][..],
            &["fd00::1"][..],
            &["fd00::1", "10.0.0.2", "10.0.0.1", "10.0.0.1"][..],
        ] {
            let table = BTreeMap::from([("eth0".into(), device(ips))]);
            let actual = select(&table, None, 42, None).unwrap();
            let mut expected: Vec<IpAddr> = ips.iter().map(|ip| ip.parse().unwrap()).collect();
            expected.sort_unstable();
            expected.dedup();
            assert_eq!(
                actual,
                expected
                    .into_iter()
                    .map(|ip| ("eth0".into(), SocketAddr::new(ip, 42)))
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn excludes_virtual_down_loopback_and_owned_interfaces() {
        for name in [
            "docker0",
            "br-123",
            "cni0",
            "flannel0",
            "virbr0",
            "tailscale0",
            "bee0",
        ] {
            let table = BTreeMap::from([(name.into(), device(&["10.0.0.1"]))]);
            assert!(matches!(
                select(&table, None, 42, Some("bee0")),
                Err(Error::Invalid("BIND_AUTO_EMPTY"))
            ));
        }
        for kind in ["veth", "tun", "tap", "wireguard", "dummy", "ifb"] {
            let mut interface = device(&["10.0.0.1"]);
            interface.kind = Some(kind.into());
            assert!(
                select(
                    &BTreeMap::from([("renamed".into(), interface)]),
                    None,
                    42,
                    None
                )
                .is_err()
            );
        }
        for flags in [
            0,
            (libc::IFF_UP | libc::IFF_LOOPBACK) as u32,
            (libc::IFF_UP | libc::IFF_POINTOPOINT) as u32,
        ] {
            let mut interface = device(&["10.0.0.1"]);
            interface.flags = flags;
            assert!(select(&BTreeMap::from([("lo".into(), interface)]), None, 42, None).is_err());
        }
    }

    #[test]
    fn rejects_unstable_and_nonglobal_addresses() {
        let mut interface = device(&[
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
        ]);
        for flag in [
            libc::IFA_F_TENTATIVE,
            libc::IFA_F_DADFAILED,
            libc::IFA_F_DEPRECATED,
            libc::IFA_F_TEMPORARY,
        ] {
            interface.addresses.push(Address {
                ip: "fd00::1".parse().unwrap(),
                flags: flag,
            });
        }
        let table = BTreeMap::from([("eth0".into(), interface)]);
        assert!(matches!(
            select(&table, None, 42, None),
            Err(Error::Invalid("BIND_AUTO_EMPTY"))
        ));
        assert!(matches!(
            select(&table, Some("eth0"), 42, None),
            Err(Error::Invalid("BIND_INTERFACE_EMPTY"))
        ));
        assert!(matches!(
            select(&table, Some("missing"), 42, None),
            Err(Error::Invalid("BIND_INTERFACE_NOT_FOUND"))
        ));
    }

    #[test]
    fn explicit_tun_is_allowed_but_unstable_addresses_are_not() {
        let mut interface = device(&["10.10.0.1", "fd00::1", "fe80::1"]);
        interface.kind = Some("tun".into());
        interface.flags |= libc::IFF_POINTOPOINT as u32;
        interface.addresses[1].flags = libc::IFA_F_TENTATIVE;
        let table = BTreeMap::from([("vpn".into(), interface)]);
        assert!(matches!(
            select(&table, None, 42, None),
            Err(Error::Invalid("BIND_AUTO_EMPTY"))
        ));
        assert_eq!(
            select(&table, Some("vpn"), 42, None).unwrap(),
            vec![("vpn".into(), "10.10.0.1:42".parse().unwrap())]
        );
    }

    #[test]
    fn netlink_attributes_handle_nested_flags_padding_and_truncation() {
        let bytes = [7, 0, 1, 128, b't', b'u', b'n', 0, 4, 0, 2, 0];
        let mut parsed = Vec::new();
        attributes(&bytes, |kind, data| {
            parsed.push((kind, data.to_vec()));
            Ok(())
        })
        .unwrap();
        assert_eq!(parsed, vec![(1, b"tun".to_vec()), (2, vec![])]);
        for malformed in [&[3, 0, 1, 0][..], &[8, 0, 1, 0][..], &[4, 0, 1][..]] {
            assert!(attributes(malformed, |_, _| Ok(())).is_err());
        }
    }

    #[test]
    fn limits_are_errors_not_truncation() {
        let mut table = Interfaces::new();
        for n in 0..5 {
            table.insert(format!("eth{n}"), device(&["10.0.0.1"]));
        }
        assert!(matches!(
            select(&table, None, 42, None),
            Err(Error::Invalid("TOO_MANY_BIND_INTERFACES"))
        ));
        let mut interface = device(&[]);
        interface.addresses = (1..=9)
            .map(|n| Address {
                ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)),
                flags: 0,
            })
            .collect();
        assert!(matches!(
            select(
                &BTreeMap::from([("eth0".into(), interface)]),
                None,
                42,
                None
            ),
            Err(Error::Invalid("TOO_MANY_BIND_ADDRESSES"))
        ));
    }
}
