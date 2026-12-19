//! 单个 UDP CONTROL 载荷。身份和消息序号取自已验签信封。
//! 解码不替代治理、邻接、租约和计划资源检查。
use super::{ControlError, Cursor, UDP_PAYLOAD_MAX, invalid};
use crate::{DATA_FRAME_MAX, DATA_FRAME_MIN};
use std::net::IpAddr;

pub const MESSAGE_TYPE: u8 = 0x1b;
pub(super) const VERSION: u8 = 2;
/// Reject reason: generic request refusal.
pub const REJECT_GENERIC: u16 = 1;
/// Reject reason: local egress or relay reservation lacks capacity.
pub const REJECT_CAPACITY: u16 = 2;
const MAX_CHILDREN: usize = 16;
const MAX_SOURCES: usize = 64;
const LINK_LEN: usize = 32 + 16 + 2;
const SUBSCRIPTION_LEN: usize = 16 + 4 + 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Control {
    pub domain: u32,
    pub publisher: [u8; 32],
    pub publisher_boot: [u8; 16],
    pub source: IpAddr,
    /// IPv4 broadcast candidates require validation against the configured network prefix.
    pub group: IpAddr,
    pub protocol: u8,
    pub flow_tag: u32,
    pub message: Message,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subscription {
    pub subscriber_boot: [u8; 16],
    pub interface: u32,
    pub version: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub peer: [u8; 32],
    pub adjacency_epoch: [u8; 16],
    /// 该有向边下游分配的接收标签。
    pub label: u16,
}

/// 单个远端节点在一棵树上的记录。根由发布者本机生成，不经 Install。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalPlan {
    pub version: u64,
    pub tree: u8,
    /// 本节点参与的全部树，用于判断同代安装是否完整。
    pub tree_mask: u16,
    pub content_epoch: u32,
    pub lease_ms: u32,
    pub wire_bps_per_child: u64,
    pub frame_budget: u16,
    pub local_delivery: bool,
    pub parent: Link,
    pub children: Vec<Link>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Publish {
        content_epoch: u32,
        lease_ms: u32,
    },
    Subscribe {
        subscription: Subscription,
        lease_ms: u32,
        exclude: bool,
        sources: Vec<IpAddr>,
    },
    Refresh {
        subscription: Subscription,
        lease_ms: u32,
    },
    Withdraw(Subscription),
    Capacity {
        subscriber_boot: [u8; 16],
        relay: bool,
        egress_bps: u64,
        relay_bps: u64,
        lease_ms: u32,
    },
    Install(LocalPlan),
    Ready {
        version: u64,
        tree: u8,
        label: u16,
        lease_ms: u32,
    },
    Reject {
        request_id: [u8; 16],
        reason: u16,
    },
    Activate {
        version: u64,
        content_epoch: u32,
    },
    Retire {
        version: u64,
        reason: u16,
    },
    Feedback {
        version: u64,
        tree: u8,
        delivered_bytes: u64,
        lost_packets: u32,
        queue_drops: u32,
        rate_drops: u32,
        queue_ms: u32,
    },
    Key {
        version: u64,
        content_epoch: u32,
        session: [u8; 16],
        sealed: Vec<u8>,
    },
    Activated {
        version: u64,
    },
    Link {
        peer: [u8; 32],
        adjacency_epoch: [u8; 16],
        frame_budget: u16,
        ipv6: bool,
        lease_ms: u32,
    },
}

fn valid_source(ip: IpAddr) -> bool {
    !ip.is_multicast() && !ip.is_unspecified() && !matches!(ip, IpAddr::V4(v) if v.is_broadcast())
}

fn put_ip(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(a) => out.extend(a.octets()),
        IpAddr::V6(a) => out.extend(a.octets()),
    }
}

fn ip(c: &mut Cursor<'_>, family: u8) -> Result<IpAddr, ControlError> {
    match family {
        4 => Ok(c.array::<4>()?.into()),
        6 => Ok(c.array::<16>()?.into()),
        _ => Err(invalid("address family")),
    }
}

fn flag(c: &mut Cursor<'_>) -> Result<bool, ControlError> {
    match c.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid("multicast flag")),
    }
}

impl Link {
    fn valid(&self) -> bool {
        self.peer != [0; 32] && self.adjacency_epoch != [0; 16] && self.label != 0
    }
    fn put(&self, out: &mut Vec<u8>) {
        out.extend(self.peer);
        out.extend(self.adjacency_epoch);
        out.extend(self.label.to_be_bytes());
    }
    fn read(c: &mut Cursor<'_>) -> Result<Self, ControlError> {
        Ok(Self {
            peer: c.array()?,
            adjacency_epoch: c.array()?,
            label: c.u16()?,
        })
    }
}

impl Subscription {
    fn valid(&self) -> bool {
        self.subscriber_boot != [0; 16] && self.version != 0
    }
    fn put(&self, out: &mut Vec<u8>) {
        out.extend(self.subscriber_boot);
        out.extend(self.interface.to_be_bytes());
        out.extend(self.version.to_be_bytes());
    }
    fn read(c: &mut Cursor<'_>) -> Result<Self, ControlError> {
        Ok(Self {
            subscriber_boot: c.array()?,
            interface: c.u32()?,
            version: c.u64()?,
        })
    }
}

impl LocalPlan {
    fn valid(&self) -> bool {
        self.version != 0
            && self.tree < 16
            && self.tree_mask & (1 << self.tree) != 0
            && self.content_epoch != 0
            && self.lease_ms != 0
            && self.wire_bps_per_child != 0
            && (DATA_FRAME_MIN..=DATA_FRAME_MAX).contains(&usize::from(self.frame_budget))
            && (self.local_delivery || !self.children.is_empty())
            && self.parent.peer != [0; 32]
            && self.parent.adjacency_epoch != [0; 16]
            && self.children.len() <= MAX_CHILDREN
            && self.children.iter().enumerate().all(|(i, link)| {
                link.valid()
                    && link.peer != self.parent.peer
                    && !self.children[..i]
                        .iter()
                        .any(|other| other.peer == link.peer)
            })
    }
}

impl Control {
    /// 编解码共享同一组字段约束；先限制列表，再计算精确的 UDP 载荷长度。
    pub(super) fn layout(&self) -> Result<(u8, usize), ControlError> {
        use Message::*;
        if self.publisher == [0; 32]
            || self.publisher_boot == [0; 16]
            || !valid_source(self.source)
            || !(self.group.is_multicast()
                || matches!(self.group, IpAddr::V4(v) if !v.is_unspecified()))
            || self.protocol != 17
            || self.source.is_ipv4() != self.group.is_ipv4()
        {
            return Err(invalid("multicast flow"));
        }
        let width = if self.group.is_ipv4() { 4 } else { 16 };
        let (code, body) = match &self.message {
            Publish {
                content_epoch,
                lease_ms,
            } if *content_epoch != 0 && *lease_ms != 0 => (1, 8),
            Subscribe {
                subscription,
                lease_ms,
                exclude,
                sources,
            } => {
                if sources.len() > MAX_SOURCES
                    || !subscription.valid()
                    || *lease_ms == 0
                    || (!exclude && sources.is_empty())
                    || !sources
                        .iter()
                        .all(|&a| valid_source(a) && a.is_ipv4() == self.group.is_ipv4())
                    || !sources.windows(2).all(|pair| pair[0] < pair[1])
                {
                    return Err(invalid("multicast subscription"));
                }
                (2, SUBSCRIPTION_LEN + 6 + sources.len() * width)
            }
            Refresh {
                subscription,
                lease_ms,
            } if subscription.valid() && *lease_ms != 0 => (3, SUBSCRIPTION_LEN + 4),
            Withdraw(s) if s.valid() => (4, SUBSCRIPTION_LEN),
            Capacity {
                subscriber_boot,
                lease_ms,
                ..
            } if *subscriber_boot != [0; 16] && *lease_ms != 0 => (5, 37),
            Install(p) if p.valid() => (6, 31 + (1 + p.children.len()) * LINK_LEN),
            Ready {
                version,
                tree,
                label,
                lease_ms,
            } if *version != 0 && *tree < 16 && *label != 0 && *lease_ms != 0 => (7, 15),
            Reject { request_id, reason } if *request_id != [0; 16] && *reason != 0 => (8, 18),
            Activate {
                version,
                content_epoch,
            } if *version != 0 && *content_epoch != 0 => (9, 12),
            Retire { version, reason } if *version != 0 && *reason != 0 => (10, 10),
            Feedback { version, tree, .. } if *version != 0 && *tree < 16 => (11, 33),
            Key {
                version,
                content_epoch,
                session,
                sealed,
            } if *version != 0
                && *content_epoch != 0
                && *session != [0; 16]
                && !sealed.is_empty()
                && sealed.len() <= 256 =>
            {
                (12, 30 + sealed.len())
            }
            Activated { version } if *version != 0 => (13, 8),
            Link {
                peer,
                adjacency_epoch,
                frame_budget,
                lease_ms,
                ..
            } if *peer != [0; 32]
                && *adjacency_epoch != [0; 16]
                && (DATA_FRAME_MIN..=DATA_FRAME_MAX).contains(&usize::from(*frame_budget))
                && *lease_ms != 0 =>
            {
                (14, 55)
            }
            _ => return Err(invalid("multicast message")),
        };
        // 版本、子类型、流身份、空扩展长度。
        let len = 62 + 2 * width + body;
        if len > UDP_PAYLOAD_MAX {
            return Err(invalid("multicast UDP payload budget"));
        }
        Ok((code, len))
    }

    pub fn encode(&self) -> Result<Vec<u8>, ControlError> {
        use Message::*;
        let (code, len) = self.layout()?;
        let mut out = Vec::with_capacity(len);
        out.extend([VERSION, code]);
        out.extend(self.domain.to_be_bytes());
        out.extend(self.publisher);
        out.extend(self.publisher_boot);
        out.push(if self.source.is_ipv4() { 4 } else { 6 });
        put_ip(&mut out, self.source);
        put_ip(&mut out, self.group);
        out.push(self.protocol);
        out.extend(self.flow_tag.to_be_bytes());
        match &self.message {
            Publish {
                content_epoch,
                lease_ms,
            } => {
                out.extend(content_epoch.to_be_bytes());
                out.extend(lease_ms.to_be_bytes());
            }
            Subscribe {
                subscription,
                lease_ms,
                exclude,
                sources,
            } => {
                subscription.put(&mut out);
                out.extend(lease_ms.to_be_bytes());
                out.extend([u8::from(*exclude), sources.len() as u8]);
                for &source in sources {
                    put_ip(&mut out, source);
                }
            }
            Refresh {
                subscription,
                lease_ms,
            } => {
                subscription.put(&mut out);
                out.extend(lease_ms.to_be_bytes());
            }
            Withdraw(s) => s.put(&mut out),
            Capacity {
                subscriber_boot,
                relay,
                egress_bps,
                relay_bps,
                lease_ms,
            } => {
                out.extend(subscriber_boot);
                out.push(u8::from(*relay));
                out.extend(egress_bps.to_be_bytes());
                out.extend(relay_bps.to_be_bytes());
                out.extend(lease_ms.to_be_bytes());
            }
            Install(p) => {
                out.extend(p.version.to_be_bytes());
                out.push(p.tree);
                out.extend(p.tree_mask.to_be_bytes());
                out.extend(p.content_epoch.to_be_bytes());
                out.extend(p.lease_ms.to_be_bytes());
                out.extend(p.wire_bps_per_child.to_be_bytes());
                out.extend(p.frame_budget.to_be_bytes());
                out.push(u8::from(p.local_delivery));
                p.parent.put(&mut out);
                out.push(p.children.len() as u8);
                for link in &p.children {
                    link.put(&mut out);
                }
            }
            Ready {
                version,
                tree,
                label,
                lease_ms,
            } => {
                out.extend(version.to_be_bytes());
                out.push(*tree);
                out.extend(label.to_be_bytes());
                out.extend(lease_ms.to_be_bytes());
            }
            Reject { request_id, reason } => {
                out.extend(request_id);
                out.extend(reason.to_be_bytes());
            }
            Activate {
                version,
                content_epoch,
            } => {
                out.extend(version.to_be_bytes());
                out.extend(content_epoch.to_be_bytes());
            }
            Retire { version, reason } => {
                out.extend(version.to_be_bytes());
                out.extend(reason.to_be_bytes());
            }
            Feedback {
                version,
                tree,
                delivered_bytes,
                lost_packets,
                queue_drops,
                rate_drops,
                queue_ms,
            } => {
                out.extend(version.to_be_bytes());
                out.push(*tree);
                out.extend(delivered_bytes.to_be_bytes());
                out.extend(lost_packets.to_be_bytes());
                out.extend(queue_drops.to_be_bytes());
                out.extend(rate_drops.to_be_bytes());
                out.extend(queue_ms.to_be_bytes());
            }
            Key {
                version,
                content_epoch,
                session,
                sealed,
            } => {
                out.extend(version.to_be_bytes());
                out.extend(content_epoch.to_be_bytes());
                out.extend(session);
                out.extend((sealed.len() as u16).to_be_bytes());
                out.extend(sealed);
            }
            Activated { version } => out.extend(version.to_be_bytes()),
            Link {
                peer,
                adjacency_epoch,
                frame_budget,
                ipv6,
                lease_ms,
            } => {
                out.extend(peer);
                out.extend(adjacency_epoch);
                out.extend(frame_budget.to_be_bytes());
                out.push(u8::from(*ipv6));
                out.extend(lease_ms.to_be_bytes());
            }
        }
        out.extend(0u16.to_be_bytes());
        debug_assert_eq!(out.len(), len);
        Ok(out)
    }

    pub fn decode(payload: &[u8]) -> Result<Self, ControlError> {
        use Message::*;
        if payload.len() > UDP_PAYLOAD_MAX {
            return Err(invalid("multicast UDP payload budget"));
        }
        let mut c = Cursor(payload);
        if c.u8()? != VERSION {
            return Err(invalid("multicast version"));
        }
        let code = c.u8()?;
        let domain = c.u32()?;
        let publisher = c.array()?;
        let publisher_boot = c.array()?;
        let family = c.u8()?;
        let source = ip(&mut c, family)?;
        let group = ip(&mut c, family)?;
        let protocol = c.u8()?;
        let flow_tag = c.u32()?;
        let message = match code {
            1 => Publish {
                content_epoch: c.u32()?,
                lease_ms: c.u32()?,
            },
            2 => {
                let subscription = Subscription::read(&mut c)?;
                let lease_ms = c.u32()?;
                let exclude = flag(&mut c)?;
                let n = usize::from(c.u8()?);
                if n > MAX_SOURCES {
                    return Err(invalid("multicast source count"));
                }
                let sources = (0..n)
                    .map(|_| ip(&mut c, family))
                    .collect::<Result<_, _>>()?;
                Subscribe {
                    subscription,
                    lease_ms,
                    exclude,
                    sources,
                }
            }
            3 => Refresh {
                subscription: Subscription::read(&mut c)?,
                lease_ms: c.u32()?,
            },
            4 => Withdraw(Subscription::read(&mut c)?),
            5 => Capacity {
                subscriber_boot: c.array()?,
                relay: flag(&mut c)?,
                egress_bps: c.u64()?,
                relay_bps: c.u64()?,
                lease_ms: c.u32()?,
            },
            6 => {
                let version = c.u64()?;
                let tree = c.u8()?;
                let tree_mask = c.u16()?;
                let content_epoch = c.u32()?;
                let lease_ms = c.u32()?;
                let wire_bps_per_child = c.u64()?;
                let frame_budget = c.u16()?;
                let local_delivery = flag(&mut c)?;
                let parent = self::Link::read(&mut c)?;
                let n = usize::from(c.u8()?);
                if n > MAX_CHILDREN {
                    return Err(invalid("multicast fanout"));
                }
                let children = (0..n)
                    .map(|_| self::Link::read(&mut c))
                    .collect::<Result<_, _>>()?;
                Install(LocalPlan {
                    version,
                    tree,
                    tree_mask,
                    content_epoch,
                    lease_ms,
                    wire_bps_per_child,
                    frame_budget,
                    local_delivery,
                    parent,
                    children,
                })
            }
            7 => Ready {
                version: c.u64()?,
                tree: c.u8()?,
                label: c.u16()?,
                lease_ms: c.u32()?,
            },
            8 => Reject {
                request_id: c.array()?,
                reason: c.u16()?,
            },
            9 => Activate {
                version: c.u64()?,
                content_epoch: c.u32()?,
            },
            10 => Retire {
                version: c.u64()?,
                reason: c.u16()?,
            },
            11 => Feedback {
                version: c.u64()?,
                tree: c.u8()?,
                delivered_bytes: c.u64()?,
                lost_packets: c.u32()?,
                queue_drops: c.u32()?,
                rate_drops: c.u32()?,
                queue_ms: c.u32()?,
            },
            12 => {
                let version = c.u64()?;
                let content_epoch = c.u32()?;
                let session = c.array()?;
                let len = usize::from(c.u16()?);
                if len == 0 || len > 256 {
                    return Err(invalid("multicast sealed key length"));
                }
                Key {
                    version,
                    content_epoch,
                    session,
                    sealed: c.take(len)?.to_vec(),
                }
            }
            13 => Activated { version: c.u64()? },
            14 => Link {
                peer: c.array()?,
                adjacency_epoch: c.array()?,
                frame_budget: c.u16()?,
                ipv6: flag(&mut c)?,
                lease_ms: c.u32()?,
            },
            _ => return Err(ControlError::UnknownCode(code)),
        };
        if c.u16()? != 0 {
            return Err(ControlError::Extensions(
                "multicast extensions not supported",
            ));
        }
        if !c.0.is_empty() {
            return Err(ControlError::TrailingBytes);
        }
        let control = Self {
            domain,
            publisher,
            publisher_boot,
            source,
            group,
            protocol,
            flow_tag,
            message,
        };
        control.layout()?;
        Ok(control)
    }
}
