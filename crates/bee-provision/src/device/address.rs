use std::net::SocketAddr;

/// 只接受字面地址：单播、非 unspecified、端口非零。
pub fn unicast(address: SocketAddr, loopback_only: bool) -> std::result::Result<SocketAddr, ()> {
    if !bee_core::transport::is_unicast_target(address) || (loopback_only && !address.ip().is_loopback()) {
        return Err(());
    }
    Ok(address)
}

#[derive(PartialEq, Eq, Hash)]
pub enum BindEntry<'a> {
    Address(SocketAddr),
    Interface(&'a str, u16),
}

pub fn bind_entry(text: &str, loopback_only: bool) -> std::result::Result<BindEntry<'_>, ()> {
    if let Ok(socket) = text.parse::<SocketAddr>() {
        return unicast(socket, loopback_only).map(BindEntry::Address);
    }
    let (name, port) = text.rsplit_once(':').ok_or(())?;
    if loopback_only
        || !(1..=15).contains(&name.len())
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(());
    }
    let port = port.parse::<u16>().ok().filter(|port| *port != 0).ok_or(())?;
    Ok(BindEntry::Interface(name, port))
}

pub const MAX_ENDPOINTS: usize = 4;

pub fn bind_addresses<'a>(
    values: impl ExactSizeIterator<Item = &'a str>,
    loopback_only: bool,
) -> std::result::Result<Vec<String>, usize> {
    if values.len() == 0 {
        return Err(0);
    }
    let mut seen = std::collections::HashSet::with_capacity(values.len());
    let mut entries = Vec::with_capacity(values.len());
    for (index, text) in values.enumerate() {
        let entry = bind_entry(text, loopback_only).map_err(|()| index)?;
        let value = match &entry {
            BindEntry::Address(address) => address.to_string(),
            BindEntry::Interface(..) => text.to_owned(),
        };
        if !seen.insert(entry) {
            return Err(index);
        }
        entries.push(value);
    }
    Ok(entries)
}
