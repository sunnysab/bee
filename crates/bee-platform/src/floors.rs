//! Persisted route advertisement version floors.
//!
//! The file keeps the highest accepted sequence per `(prefix, group, advertiser)` so a
//! restart cannot resurrect an older advertisement. It is specific to Bee's routing state and
//! uses the same protected file rules as other local state.

use bee_core::{
    Error, NodeId, Result,
    routing::{AdvertiseGroup, CidrPrefix, FloorRow, MAX_FLOORS},
};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    net::IpAddr,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
};

const FLOOR_MAGIC: &[u8; 4] = b"RTFL";
const FLOOR_VERSION: u8 = 1;
const FLOOR_ROW: usize = 1 + 1 + 16 + 1 + 32 + 32 + 8 + 1;
const FLOOR_MAX_BYTES: usize = 9 + MAX_FLOORS * FLOOR_ROW;

/// Persisted version floors, so a restart cannot resurrect an older advertisement.
pub struct FloorStore {
    path: PathBuf,
}

impl FloorStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err(Error::Invalid("ROUTE_BAD_STORE_PATH"));
        }
        Ok(Self { path })
    }

    /// A missing file is an empty history, never an error.
    pub fn load(&self) -> Result<Vec<FloorRow>> {
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        Read::by_ref(&mut file)
            .take(FLOOR_MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > FLOOR_MAX_BYTES || bytes.len() < 9 {
            return Err(Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT"));
        }
        if &bytes[..4] != FLOOR_MAGIC || bytes[4] != FLOOR_VERSION {
            return Err(Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT"));
        }
        let count = u32::from_be_bytes(bytes[5..9].try_into().expect("fixed count"));
        if count as usize > MAX_FLOORS || bytes.len() != 9 + count as usize * FLOOR_ROW {
            return Err(Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT"));
        }
        let mut rows = Vec::with_capacity(count as usize);
        for index in 0..count as usize {
            let row = &bytes[9 + index * FLOOR_ROW..9 + (index + 1) * FLOOR_ROW];
            let address = match row[0] {
                4 => IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(&row[2..6]).expect("fixed address"),
                )),
                6 => IpAddr::V6(std::net::Ipv6Addr::from(
                    <[u8; 16]>::try_from(&row[2..18]).expect("fixed address"),
                )),
                _ => return Err(Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT")),
            };
            let len = row[1];
            let group_len = usize::from(row[18]);
            if !(1..=32).contains(&group_len) {
                return Err(Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT"));
            }
            let group = std::str::from_utf8(&row[19..19 + group_len])
                .map_err(|_| Error::Invalid("ROUTE_FLOOR_STORE_CORRUPT"))?;
            // One row keeps fixed columns, so the padding after the group is never a name.
            let advertiser: NodeId = row[51..83].try_into().expect("fixed advertiser");
            let sequence = u64::from_be_bytes(row[83..91].try_into().expect("fixed sequence"));
            let withdrawn = row[91] & 1 != 0;
            rows.push((
                (
                    CidrPrefix::new(address, len)?,
                    AdvertiseGroup::new(group)?,
                    advertiser,
                ),
                sequence,
                withdrawn,
            ));
        }
        Ok(rows)
    }

    /// Whole-image rewrite; the length check in `load` refuses a partial image.
    pub fn save(&self, rows: impl IntoIterator<Item = FloorRow>) -> Result<()> {
        let mut body = Vec::new();
        let mut count = 0u32;
        for (key, sequence, withdrawn) in rows {
            if count as usize >= MAX_FLOORS {
                break;
            }
            let mut row = Vec::with_capacity(FLOOR_ROW);
            row.push(match key.0.addr() {
                IpAddr::V4(_) => 4,
                IpAddr::V6(_) => 6,
            });
            row.push(key.0.prefix_len());
            match key.0.addr() {
                IpAddr::V4(ip) => row.extend(ip.octets()),
                IpAddr::V6(ip) => row.extend(ip.octets()),
            }
            // The fixed IPv6 address column keeps every row one width.
            row.resize(2 + 16, 0);
            let group = key.1.as_str().as_bytes();
            row.push(group.len() as u8);
            row.extend(group);
            // The group column is fixed width so one row keeps one length.
            row.resize(19 + 32, 0);
            row.extend(key.2);
            row.extend(sequence.to_be_bytes());
            row.push(u8::from(withdrawn));
            debug_assert_eq!(row.len(), FLOOR_ROW);
            body.extend(row);
            count += 1;
        }
        let mut bytes = Vec::with_capacity(9 + body.len());
        bytes.extend(FLOOR_MAGIC);
        bytes.push(FLOOR_VERSION);
        bytes.extend(count.to_be_bytes());
        bytes.extend(body);

        let mut temp = self.path.clone().into_os_string();
        temp.push(".tmp");
        let temp = PathBuf::from(temp);
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, &self.path)?;
        Ok(())
    }
}
