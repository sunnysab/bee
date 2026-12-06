//! Exact local TUN resource protection for the privileged host-mode parent.
//!
//! The parent keeps one device and no second descriptor: [`Resource::create`] subscribes to
//! rtnetlink link notifications *before* the interface exists, creates one exclusive
//! non-persistent TUN through [`crate::tun::create_exclusive`], then records the namespace
//! identity, the real ifindex and the read-side frame format the administrator approved. The only
//! `File` goes back to the caller, which passes it to the unprivileged child over `SCM_RIGHTS` and
//! drops its own copy; this module never holds a TUN descriptor, so it cannot read or write the
//! data path and cannot keep the device alive.
//!
//! Address/route bookkeeping (version, desired set, delta, confirmation) stays in
//! [`crate::management::routes`]; this module only answers "may this exact argv be executed
//! against this exact link right now" and "does the current host state conflict with the desired
//! view". Every mutating call takes the request's absolute deadline, so a request never gains a
//! fresh time budget per kernel operation.
//!
//! Nothing here guesses: a missing link, a replaced link, an unreadable snapshot, an unexpected
//! netlink frame or an argv shape outside the fixed list is refused. Renaming the interface, or
//! creating a new one under the same name, is never accepted as a substitute for the recorded
//! object.
//!
//! Conflict inspection reads *every* routing table (`ip route show table all`), so a LAN, VPN or
//! policy-table prefix that would capture a requested address also refuses it. A `throw` rule is
//! not such a prefix: it only ends that table's lookup and policy-rule iteration continues, so an
//! identical host route elsewhere stays usable. Only the exact host routes on the recorded device
//! are ever written, and only in the main table. Optional fwmark prohibit rules are scoped to
//! the administrator's allowed prefixes and are independent of the child's address/route view.

use super::nat::{self, Ownership};
use super::policy::{Coexist, Config, Prefix, parse_mark};
use bee_core::{Error, Result, routing::CidrPrefix};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs::File,
    io::{ErrorKind, Read},
    net::IpAddr,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

/// `IFNAMSIZ` including the NUL. A local value instead of a `libc` constant: this is a number,
/// not a layout, and the repo already keeps ABI values like this local.
const IF_NAME_MAX: usize = 16;
/// `sizeof(struct virtio_net_hdr)`. Only declared to the child when the administrator approved
/// `tun_gso`; without it the device carries plain IP packets, which is reported as zero.
const VNET_HDR: u32 = 10;
/// `RTMGRP_LINK` from `uapi/linux/rtnetlink.h`: only link add/remove notifications.
const RTMGRP_LINK: u32 = 0x1;
/// Netlink message types this module must recognise. Anything else is an anomaly.
const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_OVERRUN: u16 = 4;
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
/// `struct nlmsghdr` is 16 bytes and `struct ifinfomsg` is 16 bytes in the Linux UAPI.
const NLMSG_HEADER: usize = 16;
const IFINFOMSG: usize = 16;
/// A datagram larger than this is refused instead of being parsed as if complete.
const WATCH_BUFFER: usize = 32 * 1024;
/// Upper bound for one `ip -j` stdout snapshot. Larger output is killed, reaped and refused.
const SNAPSHOT_LIMIT: usize = 1 << 20;
const POLL: Duration = Duration::from_millis(5);
/// The fixed, verified program, pinned once through [`super::policy::executable`] and then executed
/// through that descriptor, so neither `PATH` nor a replaced file can change what runs.
const IP: &str = "/usr/bin/ip";
/// The fixed, verified `nft` program, pinned the same way as [`IP`].
const NFT: &str = "/usr/bin/nft";
/// One procfs switch each. Written as text (`1\n`) and never read back for a decision, only to
/// skip a redundant write.
const FORWARD_V4: &str = "/proc/sys/net/ipv4/ip_forward";
const FORWARD_V6: &str = "/proc/sys/net/ipv6/conf/all/forwarding";

/// One exact local link and the policy that bounds what may be installed on it.
pub(crate) struct Resource {
    name: String,
    index: u32,
    /// Read-side frame format of the created device, declared verbatim in the handover.
    vnet_hdr: u32,
    /// `(st_dev, st_ino)` of `/proc/self/ns/net` at creation time.
    netns: (u64, u64),
    /// `RTMGRP_LINK` subscription opened before the interface, never re-created.
    watcher: OwnedFd,
    /// The verified `ip` object pinned by the host policy. The path is only a way to reach this
    /// exact inode.
    pin: File,
    /// The verified `nft` object, pinned once so no replaced file or `PATH` entry can run.
    nft: File,
    /// The host policy handed over by the parent; the parent no longer needs it.
    config: Config,
    // 旧入口会主动停止自己的子进程；激活入口还须在有界收尾期间服务另一单元。
    stop_on_signal: bool,
    /// Only rules for which this instance saw `ip rule add` succeed.
    owned_rules: Vec<Rule>,
    state: Mutex<State>,
}

impl std::fmt::Debug for Resource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Resource")
            .field("name", &self.name)
            .field("index", &self.index)
            .field("netns", &self.netns)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct State {
    /// Set once and never cleared: the recorded object can no longer be trusted.
    dead: bool,
    /// The forwarding switches this instance wrote from `0` to `1`, by procfs path.
    ///
    /// Recorded per switch, not once: `enable_forwarding` writes v4 and then v6, and a v6 failure
    /// used to leave v4 already on with no way to learn that. Only a switch this instance actually
    /// enabled is restored on teardown; one the administrator had already enabled is left alone.
    forwarding_written: BTreeSet<&'static str>,
    /// The bounded sets of the last successful [`Resource::validate`], used to re-check an add
    /// against the same endpoint snapshot the conflict check ran with.
    accepted: Option<Accepted>,
}

#[derive(Debug, Clone)]
struct Accepted {
    addresses: BTreeSet<IpAddr>,
    routes: BTreeSet<CidrPrefix>,
    masquerade: BTreeSet<CidrPrefix>,
    forward: bool,
    endpoints: BTreeSet<IpAddr>,
}

/// Current foreign host state, reduced to what can conflict with a host route or address.
/// Objects owned by the recorded interface are filtered out while parsing, never here.
#[derive(Debug, Default)]
struct Observation {
    /// Local addresses of every other interface.
    local: BTreeSet<IpAddr>,
    /// Every non-default prefix in any table that captures traffic and does not belong to the
    /// recorded interface.
    routes: Vec<(IpAddr, u8)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rule {
    selector: Coexist,
    destination: Prefix,
}

impl Rule {
    fn mark(self) -> String {
        format!("{:#x}/{:#x}", self.selector.fwmark, self.selector.mask)
    }

    fn args(self, action: &str) -> Vec<String> {
        [
            family_of(self.destination),
            "rule",
            action,
            "pref",
            &self.selector.priority.to_string(),
            "fwmark",
            &self.mark(),
            "to",
            &self.destination.to_string(),
            "prohibit",
        ]
        .map(str::to_owned)
        .to_vec()
    }
}

fn family_of(prefix: Prefix) -> &'static str {
    if prefix.address.is_ipv4() { "-4" } else { "-6" }
}

fn rules(config: &Config, family: &str) -> impl Iterator<Item = Rule> {
    config.coexist.iter().flat_map(move |&selector| {
        config
            .allowed_prefixes
            .iter()
            .copied()
            .filter(move |&destination| family_of(destination) == family)
            .map(move |destination| Rule {
                selector,
                destination,
            })
    })
}

/// What one `nft` invocation is for, which decides whether it needs a runnable member.
///
/// Only [`NatCall::Install`] writes a new table and must therefore be refused once the member is
/// stopping. Both reads and the deletion belong to teardown and have to keep working while the
/// stop signal is already set, or the table outlives the process that owns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NatCall {
    Install,
    Inspect,
    TearDown,
}

impl NatCall {
    /// Whether this call is allowed while the member is stopping. Only teardown's two calls are:
    /// inspecting the table we own and deleting it. An install still needs a runnable member.
    fn allows_stop(self) -> bool {
        self != Self::Install
    }
}

/// The one place the "may still start" gate is applied to an `nft` call, with the stop state as a
/// parameter rather than a read of the process flag. `nft_call` passes [`super::stopping`]; tests
/// drive both sides of this decision without mutating a process-wide atomic.
fn nft_gate(call: NatCall, stopping: bool) -> Result<()> {
    if stopping && !call.allows_stop() {
        return Err(Error::Invalid("HOST_STOPPING"));
    }
    Ok(())
}

impl Resource {
    /// Subscribes to link notifications, creates the exclusive device and records its identity.
    /// Returns the one and only TUN `File` after any coexistence rules are in place.
    pub(super) fn create(
        config: Config,
        stop_on_signal: bool,
        deadline: Instant,
    ) -> Result<(Self, File)> {
        // Ordering matters: the subscription must exist before the device, otherwise the device
        // could already be replaced by the time the first notification is queued.
        let watcher = watch()?;
        let pin = pin_ip()?;
        let nft = pin_nft()?;
        // A same-named table this helper did not create is never adopted or overwritten: that
        // would hand an attacker's rules this helper's authority.
        check_nat_ownership(&nft, deadline)?;
        let name = config.tun_name.clone();
        // The namespace recorded below must be the one the device was created in, so a change
        // around the creation is refused rather than attributed to the wrong namespace.
        let before = netns()?;
        // 交接只声明实际创建的格式；自动协商仅在能力不支持时回退。
        let (file, vnet) = match config.tun_gso {
            Some(false) => (crate::tun::create_exclusive(&name, false)?, false),
            Some(true) => (crate::tun::create_exclusive(&name, true)?, true),
            None => match crate::tun::create_exclusive(&name, true) {
                Ok(file) => (file, true),
                Err(error) if crate::tun::unsupported_offload(&error) => {
                    (crate::tun::create_exclusive(&name, false)?, false)
                }
                Err(error) => return Err(error.into()),
            },
        };
        let vnet_hdr = created_vnet_hdr(vnet);
        let namespace = netns()?;
        if before != namespace {
            return Err(Error::Invalid("HOST_NETNS_CHANGED"));
        }
        let index = index_of(&name)?;
        if name_of(index)? != name {
            return Err(Error::Invalid("HOST_TUN_NAME"));
        }
        let mut resource = Self {
            name,
            index,
            vnet_hdr,
            netns: namespace,
            watcher,
            pin,
            nft,
            config,
            stop_on_signal,
            owned_rules: Vec::new(),
            state: Mutex::new(State::default()),
        };
        // A device that vanished during creation fails creation here. Dropping `file` destroys the
        // device, so a failed handover never leaves one behind.
        resource.check()?;
        resource.ensure_coexist(deadline)?;
        Ok((resource, file))
    }

    fn ensure_coexist(&mut self, deadline: Instant) -> Result<()> {
        if self.config.coexist.is_empty() {
            return Ok(());
        }
        let mut missing = Vec::new();
        // Check both families before any write so a conflicting priority cannot cause a partial
        // install. Skip a family without configured prefixes.
        for family in ["-4", "-6"] {
            let desired: Vec<_> = rules(&self.config, family).collect();
            if desired.is_empty() {
                continue;
            }
            startup_running()?;
            let snapshot = self.rule_snapshot(family, deadline)?;
            let existing = existing_rules(&desired, &snapshot)?;
            missing.extend(desired.into_iter().filter(|rule| !existing.contains(rule)));
        }
        for rule in missing {
            startup_running()?;
            self.check()?;
            // `add` is exclusive. A failed command, including a concurrent duplicate, never
            // confers ownership, even if the same rule is observable afterwards.
            self.change_rule(rule, "add", "HOST_IP_RULE_ADD", deadline)?;
            self.owned_rules.push(rule);
        }
        self.check()
    }

    fn rule_snapshot(&self, family: &str, deadline: Instant) -> Result<Value> {
        let args = ["-j", family, "rule", "show"].map(str::to_owned);
        check_args(&self.config, &args, None)?;
        self.read_json("HOST_IP_RULE_SHOW", &args, deadline)
    }

    fn change_rule(
        &self,
        rule: Rule,
        operation: &str,
        error: &'static str,
        deadline: Instant,
    ) -> Result<()> {
        let args = rule.args(operation);
        check_args(&self.config, &args, None)?;
        self.execute(error, &args, false, deadline).map(|_| ())
    }

    fn cleanup_rules(&self, family: &str, deadline: Instant) -> Result<()> {
        if netns()? != self.netns {
            return Err(Error::Invalid("HOST_NETNS_CHANGED"));
        }
        let snapshot = self.rule_snapshot(family, deadline)?;
        let mut first_error = None;
        for selector in &self.config.coexist {
            let owned =
                self.owned_rules.iter().copied().filter(|rule| {
                    rule.selector == *selector && family_of(rule.destination) == family
                });
            if owned.clone().next().is_none() {
                continue;
            }
            let desired: Vec<_> = rules(&self.config, family)
                .filter(|rule| rule.selector == *selector)
                .collect();
            // The kernel's delete selector is not exact (e.g. a zero mark can act as a
            // wildcard). Refuse a priority with any unexpected rule, rather than risk deleting
            // a foreign rule there. A missing owned rule needs no deletion.
            match existing_rules(&desired, &snapshot) {
                Ok(existing) => {
                    for rule in owned.filter(|rule| existing.contains(rule)) {
                        if let Err(error) =
                            self.change_rule(rule, "del", "HOST_IP_RULE_DEL", deadline)
                        {
                            first_error.get_or_insert(error);
                        }
                    }
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// The recorded interface name, which is also the only `dev` argument ever accepted.
    pub(crate) fn interface(&self) -> &str {
        &self.name
    }

    /// The real ifindex of the recorded device, valid even when no descriptor is held.
    pub(crate) fn index(&self) -> u32 {
        self.index
    }

    /// The read-side frame format of the recorded device: 0 for a plain IP device, 10 when the
    /// device was created with `virtio_net_hdr`. A constant of the created device, so it is
    /// reported without any further kernel call.
    pub(crate) fn vnet_hdr(&self) -> u32 {
        self.vnet_hdr
    }

    /// Namespace, name and ifindex are still the recorded ones and the watcher saw no anomaly.
    /// Consumes queued link notifications only; it never forks a snapshot. Root uses it for idle
    /// supervision between requests.
    pub(crate) fn check(&self) -> Result<()> {
        self.consume()?;
        self.identity()?;
        // A removal that raced with the identity check must be seen before the next kernel
        // operation, so the queue is drained a second time.
        self.consume()
    }

    /// Confirms the whole requested view against the independent host policy and the current host
    /// state. Only here are the accepted sets replaced.
    pub(crate) fn validate(
        &self,
        addresses: &BTreeSet<IpAddr>,
        routes: &BTreeSet<CidrPrefix>,
        masquerade: &BTreeSet<CidrPrefix>,
        forward: bool,
        endpoints: &BTreeSet<IpAddr>,
        deadline: Instant,
    ) -> Result<()> {
        // The independent host grant is checked first, including its 512-entry limits; no snapshot
        // is taken for a view outside it.
        self.config.check_addresses(addresses, routes, endpoints)?;
        self.config
            .check_gateway(routes, masquerade, forward, endpoints)?;
        self.check()?;
        let observation = self.observe(deadline)?;
        conflicts(&observation, addresses, routes, masquerade, endpoints)?;
        let mut state = self.lock();
        if state.dead {
            return Err(Error::Invalid("HOST_TUN_LOST"));
        }
        state.accepted = Some(Accepted {
            addresses: addresses.clone(),
            routes: routes.clone(),
            masquerade: masquerade.clone(),
            forward,
            endpoints: endpoints.clone(),
        });
        Ok(())
    }

    /// Runs one fixed `ip` invocation against the recorded link within the request deadline.
    /// The argv shape, the device and the accepted view are re-checked first; an install also
    /// re-reads the host state and re-checks the whole accepted view against it. Nothing is looked
    /// up through `PATH`, no shell is involved, and the re-check shares the request's deadline.
    pub(crate) fn run(&self, kind: &'static str, args: &[String], deadline: Instant) -> Result<()> {
        let install = {
            let state = self.lock();
            if state.dead {
                return Err(Error::Invalid("HOST_TUN_LOST"));
            }
            // `check_args` is an exact whitelist of `ip` argv shapes and every shape is spelled
            // out there, so an argument can never name a program. The old `program != IP` test
            // compared `args[0]` (a *subcommand* such as "link" or "-4") with the absolute program
            // path and therefore refused every request; there is no program to distinguish here,
            // so it is gone rather than rewritten. The write always execs the pinned `ip`.
            check_args(&self.config, args, state.accepted.as_ref())?;
            // Rule writes are only issued by the helper's own bring-up and cleanup paths.
            if args.get(1).is_some_and(|kind| kind == "rule") {
                return Err(refused());
            }
            // A withdrawal only removes this instance's own object; an install must still not
            // collide with an address or prefix that appeared after `validate`.
            if installs(args) {
                state.accepted.clone()
            } else {
                None
            }
        };
        self.check()?;
        if let Some(accepted) = &install {
            let observation = self.observe(deadline)?;
            conflicts(
                &observation,
                &accepted.addresses,
                &accepted.routes,
                &accepted.masquerade,
                &accepted.endpoints,
            )?;
            // 伪装只能属于一个打开了转发的版本；两者是同一个网关状态的两面。
            // NAT 表的归属由 `sync_gateway` 自己核验，那里才是唯一会写这张表的地方；
            // 这里不能要求它「已经存在」，因为地址与路由的安装先于该调用。
            if !accepted.masquerade.is_empty() && !accepted.forward {
                return Err(Error::Invalid("HOST_FORWARD_LIMIT"));
            }
        }
        let result = self
            .check_signal()
            .and_then(|()| self.execute(kind, args, false, deadline))
            .map(|_| ());
        // The link can be replaced while the child runs; a second check makes the instance fail
        // closed instead of reporting success for an operation it can no longer attribute.
        let verified = self.check();
        match (result, verified) {
            // A confirmed loss of the recorded object outranks whatever the child reported.
            (_, Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) => Err(error),
        }
    }

    /// Converges kernel forwarding and the one NAT table to the gateway half of one version.
    ///
    /// Forwarding is a one-way switch: it is turned on when a gateway version asks for it and is
    /// never turned back off, because other services on this host may rely on it and the member
    /// never owned that setting. The NAT table is exactly this helper's, so it is replaced
    /// atomically while it is needed and deleted when it is not.
    pub(crate) fn sync_gateway(
        &self,
        forward: bool,
        masquerade: &BTreeSet<CidrPrefix>,
        deadline: Instant,
    ) -> Result<()> {
        if forward {
            self.enable_forwarding()?;
        }
        if masquerade.is_empty() {
            self.remove_nat(deadline)
        } else {
            self.install_nat(masquerade, deadline)
        }
    }

    /// Enables both procfs switches when they are not already on, recording which ones this
    /// instance turned on so teardown can put exactly those back.
    ///
    /// A read failure is not treated as "off": the write is attempted anyway and its own error is
    /// what surfaces. A failure part-way through keeps the switches already written recorded, so
    /// the `Drop` that follows a failed start still restores them.
    fn enable_forwarding(&self) -> Result<()> {
        for path in [FORWARD_V4, FORWARD_V6] {
            if std::fs::read_to_string(path).is_ok_and(|value| !needs_enable(&value)) {
                continue;
            }
            // Recorded before the write is attempted: if it succeeds we must restore it, and if it
            // fails the value did not change, so restoring is a no-op that cannot make it worse.
            self.lock().forwarding_written.insert(path);
            std::fs::write(path, b"1\n").map_err(|_| Error::Invalid("HOST_FORWARD_WRITE"))?;
        }
        Ok(())
    }

    /// Puts back only the forwarding switches this instance turned on. A switch the administrator
    /// already had on was never recorded, so it keeps its value; this never disables forwarding
    /// this instance is not responsible for.
    fn restore_forwarding(&self) {
        for path in [FORWARD_V4, FORWARD_V6] {
            let written = {
                let mut state = self.lock();
                state.forwarding_written.remove(path)
            };
            // Only a value this instance set to 1 is restored to 0. If something else changed it
            // in the meantime, leave it alone rather than clobber an external decision.
            let value = std::fs::read_to_string(path).unwrap_or_default();
            if !should_restore(written, &value) {
                continue;
            }
            if std::fs::write(path, b"0\n").is_err() {
                eprintln!("HOST_FORWARD_RESTORE_FAILED: {path}");
            }
        }
    }

    fn install_nat(&self, masquerade: &BTreeSet<CidrPrefix>, deadline: Instant) -> Result<()> {
        // Ownership is re-read on every install: a foreign table that appeared after startup is
        // refused here instead of being overwritten.
        let ownership = self.nat_ownership(deadline)?;
        if ownership == Ownership::Foreign {
            return Err(Error::Invalid("HOST_NAT_FOREIGN"));
        }
        let ruleset = nat::ruleset(&self.name, masquerade)?;
        // `destroy` + create in one transaction is the atomic replacement: the table never
        // exists in a half-written state, and `nft -f -` applies the whole document or nothing.
        let document = if ownership == Ownership::Ours {
            format!("destroy table {} {}\n{ruleset}", nat::FAMILY, nat::TABLE)
        } else {
            ruleset
        };
        self.nft_run("HOST_NAT_WRITE", &document, deadline)
    }

    fn remove_nat(&self, deadline: Instant) -> Result<()> {
        let Some(statement) = nat::deletion(self.nat_ownership(deadline)?)? else {
            return Ok(());
        };
        self.nft_delete("HOST_NAT_DELETE", &statement, deadline)
    }

    fn nat_ownership(&self, deadline: Instant) -> Result<Ownership> {
        let document = self.nft_capture("HOST_NAT_LIST", &["-j", "list", "tables"], deadline)?;
        let value: Value = serde_json::from_slice(&document)
            .map_err(|_| Error::Invalid("HOST_NAT_SNAPSHOT_MALFORMED"))?;
        nat::ownership(&value)
    }

    /// Runs one `nft` invocation with a ruleset on stdin. The program is the pinned descriptor,
    /// the stdin write is bounded by the same deadline as the wait, and a non-zero exit is an
    /// error rather than a warning.
    fn nft_run(&self, kind: &'static str, document: &str, deadline: Instant) -> Result<()> {
        self.nft_call(
            kind,
            &["-f", "-"],
            Some(document),
            Some(deadline),
            NatCall::Install,
        )
        .map(|_| ())
    }

    fn nft_capture(&self, kind: &'static str, args: &[&str], deadline: Instant) -> Result<Vec<u8>> {
        self.nft_call(kind, args, None, Some(deadline), NatCall::Inspect)
    }

    /// The delete half of the ruleset. It is deliberately *not* gated on "may still start".
    fn nft_delete(&self, kind: &'static str, document: &str, deadline: Instant) -> Result<()> {
        self.nft_call(
            kind,
            &["-f", "-"],
            Some(document),
            Some(deadline),
            NatCall::TearDown,
        )
        .map(|_| ())
    }

    /// One `nft` invocation through the pinned descriptor.
    ///
    /// `call` decides whether this invocation still needs the member to be allowed to start.
    /// Inspection and deletion never do: they must remain possible while stopping, otherwise
    /// teardown is blocked by the very check that guards startup. That was the defect — `Drop`
    /// called `remove_nat`, which reached `check_signal`, which returned `HOST_STOPPING` forever
    /// once the stop signal arrived, so `inet bee_nat` outlived the member.
    fn nft_call(
        &self,
        kind: &'static str,
        args: &[&str],
        stdin: Option<&str>,
        deadline: Option<Instant>,
        call: NatCall,
    ) -> Result<Vec<u8>> {
        let deadline = deadline.unwrap_or_else(|| Instant::now() + super::TIMEOUT);
        if Instant::now() >= deadline {
            return Err(Error::Invalid("HOST_NAT_DEADLINE"));
        }
        // Teardown must run after the stop signal; only an install needs a runnable member.
        nft_gate(call, super::stopping())?;
        if !call.allows_stop() {
            self.check_signal()?;
        }
        let mut command = Command::new(format!("/proc/self/fd/{}", self.nft.as_raw_fd()));
        command
            .args(args)
            .env_clear()
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stderr(Stdio::null())
            .stdout(if stdin.is_none() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        let mut child = command
            .spawn()
            .map_err(|_| Error::Invalid("HOST_NAT_SPAWN"))?;
        if let Some(document) = stdin {
            let Some(pipe) = child.stdin.take() else {
                abandon(&mut child, "HOST_NAT_STDIN");
                return Err(Error::Invalid("HOST_NAT_STDIN"));
            };
            if let Err(error) = write_document(pipe, document, deadline) {
                abandon(&mut child, "HOST_NAT_STDIN");
                return Err(error);
            }
        }
        let output = if stdin.is_none() {
            collect(&mut child, deadline)?
        } else {
            (supervise(&mut child, deadline)?, Vec::new())
        };
        if output.0.success() {
            Ok(output.1)
        } else {
            Err(Error::Invalid(kind))
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(state) => state,
            // A panic while holding this state leaves the watcher position unknown; refuse
            // future work instead of pretending the queue was read.
            Err(poisoned) => {
                let mut state = poisoned.into_inner();
                state.dead = true;
                state
            }
        }
    }

    /// Reads every queued link notification and refuses on the first anomaly. The kernel datagram
    /// is parsed as a whole; its real length is read before the data, so truncation cannot happen.
    fn consume(&self) -> Result<()> {
        let mut state = self.lock();
        if state.dead {
            return Err(Error::Invalid("HOST_TUN_LOST"));
        }
        let mut buffer = [0u8; WATCH_BUFFER];
        loop {
            let size = match pending(&self.watcher, &mut buffer) {
                // Nothing queued: every notification so far has been checked.
                Ok(None) => return Ok(()),
                Ok(Some(size)) if size > 0 && size <= buffer.len() => size,
                Ok(_) => return Err(lost(&mut state, "HOST_LINK_TRUNCATED")),
                Err(_) => return Err(lost(&mut state, "HOST_LINK_WATCH")),
            };
            match take(&self.watcher, &mut buffer[..size]) {
                Ok(read) if read == size => {}
                _ => return Err(lost(&mut state, "HOST_LINK_TRUNCATED")),
            }
            if let Err(error) = scan_links(self.index, &buffer[..size]) {
                state.dead = true;
                return Err(error);
            }
        }
    }

    /// Re-reads the namespace and both directions of the name/index mapping. Any failure is
    /// permanent: the recorded object cannot be proven to still be the same device.
    fn identity(&self) -> Result<()> {
        let mut state = self.lock();
        if state.dead {
            return Err(Error::Invalid("HOST_TUN_LOST"));
        }
        let current = netns().ok();
        let mapped = match index_of(&self.name) {
            Ok(index) => name_of(index).ok().map(|name| (index, name)),
            Err(_) => None,
        };
        let verdict = match (current, mapped) {
            (Some(current), Some((index, name))) => {
                if current != self.netns {
                    Err("HOST_NETNS_CHANGED")
                } else if index != self.index {
                    Err("HOST_TUN_IFINDEX")
                } else if name != self.name {
                    Err("HOST_TUN_NAME")
                } else {
                    Ok(())
                }
            }
            _ => Err("HOST_TUN_LOST"),
        };
        match verdict {
            Ok(()) => Ok(()),
            Err(code) => Err(lost(&mut state, code)),
        }
    }

    /// Reads the current host addresses and every-table routes as JSON, all within one deadline.
    /// The write side stays on exact host routes in the main table; this is read-only inspection.
    fn observe(&self, deadline: Instant) -> Result<Observation> {
        let links = self.json("HOST_IP_ADDRESS_SHOW", &["-j", "address", "show"], deadline)?;
        let v4 = self.json(
            "HOST_IP_ROUTE_SHOW",
            &["-j", "-4", "route", "show", "table", "all"],
            deadline,
        )?;
        let v6 = self.json(
            "HOST_IP_ROUTE_SHOW",
            &["-j", "-6", "route", "show", "table", "all"],
            deadline,
        )?;
        let mut observation = Observation {
            local: addresses_of(self.index, &links)?,
            routes: Vec::new(),
        };
        for (value, ipv6) in [(&v4, false), (&v6, true)] {
            observation
                .routes
                .extend(routes_of(&self.name, value, ipv6)?);
        }
        Ok(observation)
    }

    fn json(
        &self,
        kind: &'static str,
        args: &[&str],
        deadline: Instant,
    ) -> Result<serde_json::Value> {
        self.check_signal()?;
        let words = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        self.read_json(kind, &words, deadline)
    }

    fn read_json(&self, kind: &'static str, args: &[String], deadline: Instant) -> Result<Value> {
        let output = self.execute(kind, args, true, deadline)?;
        serde_json::from_slice(&output).map_err(|_| Error::Invalid("HOST_SNAPSHOT_MALFORMED"))
    }

    fn check_signal(&self) -> Result<()> {
        if self.stop_on_signal {
            startup_running()?;
        }
        Ok(())
    }

    /// Spawns the pinned `ip`, then supervises it until it exits or the request deadline passes.
    /// Cleanup uses the same runner but is permitted after a stop signal.
    fn execute(
        &self,
        kind: &'static str,
        args: &[String],
        capture: bool,
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        if Instant::now() >= deadline {
            return Err(Error::Invalid("HOST_IP_DEADLINE"));
        }
        // The executable is pinned by policy before the device exists; the descriptor, not the
        // path, is what gets executed below.
        let mut command = Command::new(format!("/proc/self/fd/{}", self.pin.as_raw_fd()));
        command
            .args(args)
            // No inherited environment can influence the helper, not even a loader variable.
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(if capture {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        let mut child = command
            .spawn()
            .map_err(|_| Error::Invalid("HOST_IP_SPAWN"))?;
        let (status, output) = if capture {
            collect(&mut child, deadline)?
        } else {
            (supervise(&mut child, deadline)?, Vec::new())
        };
        if status.success() {
            Ok(output)
        } else {
            Err(Error::Invalid(kind))
        }
    }
}

impl Drop for Resource {
    fn drop(&mut self) {
        // One bounded window for teardown (also on partial startup failure), even if the TUN
        // already disappeared. Policy rules belong to the namespace, not to the interface.
        let deadline = Instant::now() + super::TIMEOUT;
        // NAT 是全局表而不是链路对象：接口消失不会带走它，必须在同一个拆除窗口里删掉。
        // 删除只删注释标记属于本进程的表；外来的同名表保持不动并报错。
        if let Err(error) = self.remove_nat(deadline) {
            eprintln!("HOST_NAT_CLEANUP_FAILED: {error}");
        }
        // The forwarding switches are process-global, not link-scoped: a value this instance set
        // outlives its device unless it is put back here.
        self.restore_forwarding();
        for family in ["-4", "-6"] {
            if self
                .owned_rules
                .iter()
                .any(|rule| family_of(rule.destination) == family)
                && let Err(error) = self.cleanup_rules(family, deadline)
            {
                eprintln!("HOST_COEXIST_CLEANUP_FAILED {family}: {error}");
            }
        }
    }
}

/// Writes one complete ruleset to `nft -f -`, bounded by the request deadline. The pipe is
/// dropped at the end, which is what tells `nft` the document is complete.
fn write_document(mut pipe: ChildStdin, document: &str, deadline: Instant) -> Result<()> {
    use std::io::Write;
    let mut written = 0;
    while written < document.len() {
        if Instant::now() >= deadline {
            return Err(Error::Invalid("HOST_NAT_DEADLINE"));
        }
        match pipe.write(&document.as_bytes()[written..]) {
            Ok(0) => return Err(Error::Invalid("HOST_NAT_STDIN")),
            Ok(count) => written += count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(POLL);
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn pin_nft() -> Result<File> {
    super::policy::executable(std::path::Path::new(NFT))
}

/// Refuses startup when a table of this name already exists without this helper's marker.
fn check_nat_ownership(nft: &File, deadline: Instant) -> Result<()> {
    let document = run_capture(nft, "HOST_NAT_LIST", &["-j", "list", "tables"], deadline)?;
    let value: Value = serde_json::from_slice(&document)
        .map_err(|_| Error::Invalid("HOST_NAT_SNAPSHOT_MALFORMED"))?;
    match nat::ownership(&value)? {
        Ownership::Foreign => Err(Error::Invalid("HOST_NAT_FOREIGN")),
        Ownership::Absent | Ownership::Ours => Ok(()),
    }
}

/// One `nft` read through a descriptor that is not part of a `Resource` yet.
fn run_capture(
    nft: &File,
    kind: &'static str,
    args: &[&str],
    deadline: Instant,
) -> Result<Vec<u8>> {
    let mut child = Command::new(format!("/proc/self/fd/{}", nft.as_raw_fd()))
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| Error::Invalid("HOST_NAT_SPAWN"))?;
    let (status, output) = collect(&mut child, deadline)?;
    if status.success() {
        Ok(output)
    } else {
        Err(Error::Invalid(kind))
    }
}

fn startup_running() -> Result<()> {
    if super::stopping() {
        return Err(Error::Invalid("HOST_STOPPING"));
    }
    Ok(())
}

/// Reads only the priorities the administrator reserved for this family. Other rules need not
/// have the same shape; at our priorities unfamiliar selectors are collisions, not matches.
fn existing_rules(desired: &[Rule], snapshot: &Value) -> Result<Vec<Rule>> {
    let malformed = || Error::Invalid("HOST_SNAPSHOT_MALFORMED");
    let mut found = Vec::new();
    for entry in snapshot.as_array().ok_or_else(malformed)? {
        let entry = entry.as_object().ok_or_else(malformed)?;
        let priority = entry
            .get("priority")
            .and_then(Value::as_u64)
            .and_then(|priority| u32::try_from(priority).ok())
            .ok_or_else(malformed)?;
        let mut same_priority = desired
            .iter()
            .filter(|rule| rule.selector.priority == priority);
        let Some(first) = same_priority.next() else {
            continue;
        };
        let rule = std::iter::once(first)
            .chain(same_priority)
            .find(|rule| rule_matches(**rule, entry));
        match rule {
            Some(rule) if !found.contains(rule) => found.push(*rule),
            _ => return Err(Error::Invalid("HOST_COEXIST_RULE_CONFLICT")),
        }
    }
    Ok(found)
}

fn rule_matches(rule: Rule, entry: &serde_json::Map<String, Value>) -> bool {
    if !entry.keys().all(|key| {
        matches!(
            key.as_str(),
            "priority" | "src" | "dst" | "dstlen" | "fwmark" | "fwmask" | "action" | "protocol"
        )
    }) || entry.get("src").and_then(Value::as_str) != Some("all")
        || entry.get("action").and_then(Value::as_str) != Some("prohibit")
    {
        return false;
    }
    let number = |value: &Value| {
        value
            .as_str()
            .and_then(parse_mark)
            .or_else(|| value.as_u64().and_then(|number| u32::try_from(number).ok()))
    };
    // iproute2 omits the mask when all bits are selected.
    let mask = entry.get("fwmask").map_or(Some(u32::MAX), number);
    entry.get("fwmark").and_then(number) == Some(rule.selector.fwmark)
        && mask == Some(rule.selector.mask)
        && rule_destination(entry) == Some((rule.destination.address, rule.destination.length))
}

fn rule_destination(entry: &serde_json::Map<String, Value>) -> Option<(IpAddr, u8)> {
    let text = entry.get("dst")?.as_str()?;
    // Older iproute2 appends the length to `dst` instead of printing a separate `dstlen`.
    if let Some((address, length)) = text.split_once('/') {
        return if entry.contains_key("dstlen") {
            None
        } else {
            Some((address.parse().ok()?, length.parse().ok()?))
        };
    }
    let address: IpAddr = text.parse().ok()?;
    let length = match entry.get("dstlen") {
        Some(length) => u8::try_from(length.as_u64()?).ok()?,
        None if address.is_ipv4() => 32,
        None => 128,
    };
    Some((address, length))
}

/// Reports the queued datagram's real size without consuming it. `Ok(None)` means the queue is
/// empty.
fn pending(fd: &OwnedFd, buffer: &mut [u8]) -> std::io::Result<Option<usize>> {
    loop {
        // SAFETY: `buffer` is live and writable for its whole length, `fd` owns a netlink socket,
        // and MSG_PEEK|MSG_TRUNC only writes header metadata and reports the datagram length.
        let size = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_PEEK | libc::MSG_TRUNC,
            )
        };
        if size < 0 {
            let error = std::io::Error::last_os_error();
            match error.kind() {
                ErrorKind::Interrupted => continue,
                ErrorKind::WouldBlock => return Ok(None),
                _ => return Err(error),
            }
        }
        return Ok(Some(size as usize));
    }
}

/// Consumes one datagram into a buffer sized exactly to its reported length.
fn take(fd: &OwnedFd, buffer: &mut [u8]) -> std::io::Result<usize> {
    loop {
        // SAFETY: `buffer` is live and writable for its whole length and `fd` owns the netlink
        // socket that `pending` just measured.
        let size =
            unsafe { libc::recv(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len(), 0) };
        if size < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        return Ok(size as usize);
    }
}

/// Marks the resource permanently unusable and returns the stable reason.
fn lost(state: &mut State, code: &'static str) -> Error {
    state.dead = true;
    Error::Invalid(code)
}

/// Opens a netlink socket subscribed to link notifications. Non-blocking, close-on-exec, and bound
/// before the device exists so no removal can be missed.
fn watch() -> Result<OwnedFd> {
    // SAFETY: plain socket(2); the returned descriptor is owned immediately below.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(Error::Invalid("HOST_LINK_WATCH"));
    }
    // SAFETY: `raw` was just created here and is not aliased anywhere else.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: sockaddr_nl is C plain old data where all zero is a valid value.
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // Port id 0 lets the kernel assign a unique local port id.
    address.nl_pid = 0;
    address.nl_groups = RTMGRP_LINK;
    // SAFETY: bind reads exactly the live sockaddr_nl whose length is passed.
    let bound = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &address as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bound != 0 {
        return Err(Error::Invalid("HOST_LINK_WATCH"));
    }
    Ok(fd)
}

/// Parses one netlink datagram. A removal of the recorded index, an overflow, a malformed frame or
/// any unexpected message type is refused; notifications about other links are ignored.
fn scan_links(index: u32, data: &[u8]) -> Result<()> {
    let mut rest = data;
    while !rest.is_empty() {
        if rest.len() < NLMSG_HEADER {
            return Err(Error::Invalid("HOST_LINK_TRUNCATED"));
        }
        let length = native_u32(&rest[0..4]) as usize;
        let kind = native_u16(&rest[4..6]);
        if length < NLMSG_HEADER {
            return Err(Error::Invalid("HOST_LINK_MALFORMED"));
        }
        if length > rest.len() {
            return Err(Error::Invalid("HOST_LINK_TRUNCATED"));
        }
        // Every message is padded to a four-byte boundary, padding included in the datagram.
        let aligned = (length + 3) & !3;
        if aligned > rest.len() {
            return Err(Error::Invalid("HOST_LINK_TRUNCATED"));
        }
        match kind {
            NLMSG_NOOP | NLMSG_DONE => {}
            NLMSG_ERROR => return Err(Error::Invalid("HOST_LINK_ERROR")),
            NLMSG_OVERRUN => return Err(Error::Invalid("HOST_LINK_OVERRUN")),
            RTM_NEWLINK => {
                link_index(&rest[..length])?;
            }
            RTM_DELLINK => {
                if link_index(&rest[..length])? == index {
                    return Err(Error::Invalid("HOST_LINK_REMOVED"));
                }
            }
            _ => return Err(Error::Invalid("HOST_LINK_MALFORMED")),
        }
        rest = &rest[aligned..];
    }
    Ok(())
}

fn link_index(message: &[u8]) -> Result<u32> {
    if message.len() < NLMSG_HEADER + IFINFOMSG {
        return Err(Error::Invalid("HOST_LINK_TRUNCATED"));
    }
    let raw = native_u32(&message[NLMSG_HEADER + 4..NLMSG_HEADER + 8]) as i32;
    u32::try_from(raw).map_err(|_| Error::Invalid("HOST_LINK_MALFORMED"))
}

/// Netlink writes host integers; the slices above are exactly two or four bytes long.
fn native_u16(bytes: &[u8]) -> u16 {
    u16::from_ne_bytes([bytes[0], bytes[1]])
}

fn native_u32(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// The read-side header length that goes with the creation flag. One function, so the value
/// declared to the child and the device the kernel created can never disagree.
fn created_vnet_hdr(gso: bool) -> u32 {
    if gso { VNET_HDR } else { 0 }
}

/// Whether a forwarding switch read as `value` still has to be written to 1.
///
/// A switch read as exactly `1` is already forwarding and belongs to whoever set it; anything
/// else (including a value that could not be read) is written, and its own error surfaces.
fn needs_enable(value: &str) -> bool {
    value.trim() != "1"
}

/// Whether a switch this instance wrote must be put back to 0: only if it recorded the write and
/// the switch is still 1. A value that changed underneath is an external decision.
fn should_restore(written: bool, value: &str) -> bool {
    written && value.trim() == "1"
}

fn netns() -> Result<(u64, u64)> {
    let metadata = std::fs::metadata("/proc/self/ns/net")
        .map_err(|_| Error::Invalid("HOST_NETNS_UNAVAILABLE"))?;
    Ok((metadata.dev(), metadata.ino()))
}

fn index_of(name: &str) -> Result<u32> {
    let name = c_name(name)?;
    // SAFETY: NUL-terminated C string that outlives the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(Error::Invalid("HOST_TUN_IFINDEX"));
    }
    Ok(index)
}

fn name_of(index: u32) -> Result<String> {
    let mut buffer: [libc::c_char; IF_NAME_MAX] = [0; IF_NAME_MAX];
    // SAFETY: the kernel writes at most IFNAMSIZ bytes including the NUL into this live buffer.
    let written = unsafe { libc::if_indextoname(index, buffer.as_mut_ptr()) };
    if written.is_null() {
        return Err(Error::Invalid("HOST_TUN_IFINDEX"));
    }
    // SAFETY: the kernel NUL-terminated the name inside the buffer.
    let name = unsafe { std::ffi::CStr::from_ptr(buffer.as_ptr()) };
    name.to_str()
        .map(str::to_owned)
        .map_err(|_| Error::Invalid("HOST_TUN_NAME"))
}

fn c_name(name: &str) -> Result<std::ffi::CString> {
    if name.is_empty() || name.len() >= IF_NAME_MAX {
        return Err(Error::Invalid("HOST_TUN_NAME"));
    }
    std::ffi::CString::new(name).map_err(|_| Error::Invalid("HOST_TUN_NAME"))
}

fn pin_ip() -> Result<File> {
    // Linux opens the pinned ELF before applying CLOEXEC; the helper need not inherit its FD.
    super::policy::executable(std::path::Path::new(IP))
}

/// Accepts only the fixed argv list. Link writes require the recorded device and any added
/// address or route must be in the last validated view. Rule writes require an exact policy rule.
fn check_args(config: &Config, args: &[String], accepted: Option<&Accepted>) -> Result<()> {
    let name = config.tun_name.as_str();
    let text = args.iter().map(String::as_str).collect::<Vec<_>>();
    // Matching a `&[&str]` slice binds `&&str` for each element; deref coercion covers the rest.
    match text.as_slice() {
        ["-j", "-4" | "-6", "rule", "show"] => Ok(()),
        [
            family @ ("-4" | "-6"),
            "rule",
            "add" | "del",
            "pref",
            priority,
            "fwmark",
            mark,
            "to",
            destination,
            "prohibit",
        ] => {
            // Compare canonical argv, not a second parser with possibly different numeric bases
            // from iproute2. In particular, no extra selectors or shorter destination prefixes.
            if rules(config, family).any(|rule| {
                rule.selector.priority.to_string() == *priority
                    && rule.destination.to_string() == *destination
                    && rule.mark() == *mark
            }) {
                Ok(())
            } else {
                Err(refused())
            }
        }
        ["link", "set", "dev", device, "up"] => {
            if *device == name {
                Ok(())
            } else {
                Err(refused())
            }
        }
        ["-6", "address", "add", prefix, "dev", device, "nodad"] => {
            if *device != name {
                return Err(refused());
            }
            address_add(host_prefix("-6", prefix)?, accepted)
        }
        [family, "address", operation, prefix, "dev", device] => {
            let target = host_prefix(family, prefix)?;
            if *device != name {
                return Err(refused());
            }
            match (*family, *operation) {
                ("-4", "add") => address_add(target, accepted),
                // An IPv6 install is only ever issued with `nodad`, which the arm above covers.
                ("-6", "add") => Err(refused()),
                (_, "del") => Ok(()),
                _ => Err(refused()),
            }
        }
        // A route is a whole prefix, from `/0` through a host route. No `via`, `metric`, `table`,
        // `proto`, `src` or any other argument is ever accepted: the shape is exactly this.
        [family, "route", operation, prefix, "dev", device] => {
            let target = route_prefix(family, prefix)?;
            if *device != name {
                return Err(refused());
            }
            match *operation {
                "add" => route_add(target, accepted),
                // A withdrawal only removes an object of this device; it needs no view.
                "del" => Ok(()),
                _ => Err(refused()),
            }
        }
        // Read-only observation, used by the helper's own checks and by tests. No operands.
        ["-4" | "-6", "route", "show"] => Ok(()),
        _ => Err(refused()),
    }
}

fn refused() -> Error {
    Error::Invalid("HOST_COMMAND_REFUSED")
}

/// Whether this argv installs an address or a route, which requires the extra conflict re-check
/// against the current host state. `link set ... up` and every deletion do not.
fn installs(args: &[String]) -> bool {
    let text = args.iter().map(String::as_str).collect::<Vec<_>>();
    matches!(
        text.as_slice(),
        [_, "address", "add", ..] | [_, "route", "add", ..]
    )
}

/// One route prefix whose family flag agrees with its address, in canonical form. `ip` accepts
/// the bare `default` spelling for `/0`; that alias is refused here so a caller can never express
/// a prefix the validated view did not contain verbatim.
fn route_prefix(family: &str, text: &str) -> Result<CidrPrefix> {
    let (address, bits) = text.split_once('/').ok_or_else(refused)?;
    let address = address.parse::<IpAddr>().map_err(|_| refused())?;
    if (family == "-4") != address.is_ipv4() {
        return Err(refused());
    }
    let prefix = CidrPrefix::new(address, bits.parse::<u8>().map_err(|_| refused())?)?;
    // Only the canonical spelling is accepted, so the view lookup cannot succeed for a second
    // textual form of the same prefix.
    if prefix.to_string() != text {
        return Err(refused());
    }
    Ok(prefix)
}

/// A single-host prefix whose family flag agrees with the address. Anything else, including
/// `default`, a subnet prefix and a missing prefix length, is refused.
fn host_prefix(family: &str, text: &str) -> Result<IpAddr> {
    let (address, bits) = text.split_once('/').ok_or_else(refused)?;
    let address = address.parse::<IpAddr>().map_err(|_| refused())?;
    let host = match (family, &address) {
        ("-4", IpAddr::V4(_)) => 32,
        ("-6", IpAddr::V6(_)) => 128,
        _ => return Err(refused()),
    };
    if bits.parse::<u8>().map_err(|_| refused())? != host {
        return Err(refused());
    }
    Ok(address)
}

fn address_add(address: IpAddr, accepted: Option<&Accepted>) -> Result<()> {
    let accepted = accepted.ok_or(Error::Invalid("HOST_VIEW_NOT_VALIDATED"))?;
    if !accepted.addresses.contains(&address) {
        return Err(Error::Invalid("HOST_ADDRESS_UNPLANNED"));
    }
    if accepted.endpoints.contains(&address) {
        return Err(Error::Invalid("HOST_ENDPOINT_CONFLICT"));
    }
    Ok(())
}

/// A route install or withdrawal must name a prefix from the last validated view, and no
/// endpoint may be captured by it.
fn route_add(prefix: CidrPrefix, accepted: Option<&Accepted>) -> Result<()> {
    let accepted = accepted.ok_or(Error::Invalid("HOST_VIEW_NOT_VALIDATED"))?;
    if !accepted.routes.contains(&prefix) {
        return Err(Error::Invalid("HOST_ROUTE_UNPLANNED"));
    }
    if accepted
        .endpoints
        .iter()
        .any(|endpoint| prefix.contains(*endpoint))
    {
        return Err(Error::Invalid("HOST_ENDPOINT_CONFLICT"));
    }
    Ok(())
}

/// Local addresses of every interface except the recorded one, which owns its own objects.
fn addresses_of(ours: u32, value: &serde_json::Value) -> Result<BTreeSet<IpAddr>> {
    let malformed = || Error::Invalid("HOST_SNAPSHOT_MALFORMED");
    let links = value.as_array().ok_or_else(malformed)?;
    let mut foreign = BTreeSet::new();
    for link in links {
        let link = link.as_object().ok_or_else(malformed)?;
        let index = link
            .get("ifindex")
            .and_then(|value| value.as_u64())
            .and_then(|index| u32::try_from(index).ok())
            .ok_or_else(malformed)?;
        if link
            .get("ifname")
            .and_then(|value| value.as_str())
            .is_none()
        {
            return Err(malformed());
        }
        let Some(entries) = link.get("addr_info") else {
            continue;
        };
        let entries = entries.as_array().ok_or_else(malformed)?;
        for entry in entries {
            let entry = entry.as_object().ok_or_else(malformed)?;
            let family = entry
                .get("family")
                .and_then(|value| value.as_str())
                .ok_or_else(malformed)?;
            let text = entry
                .get("local")
                .and_then(|value| value.as_str())
                .ok_or_else(malformed)?;
            let known_family = matches!(family, "inet" | "inet6");
            let Ok(address) = text.parse::<IpAddr>() else {
                // A non-IP family (`link`, the hardware address) carries no overlapping address;
                // an unparsable `inet`/`inet6` entry is malformed.
                if known_family {
                    return Err(malformed());
                }
                continue;
            };
            let consistent = match family {
                "inet" => address.is_ipv4(),
                "inet6" => address.is_ipv6(),
                // A family this module does not model may still own an IP address, so it is
                // refused instead of being treated as unrelated.
                _ => return Err(malformed()),
            };
            if !consistent {
                return Err(malformed());
            }
            if index == ours {
                continue;
            }
            foreign.insert(address);
        }
    }
    Ok(foreign)
}

/// Every non-default prefix in the snapshot that captures traffic and does not belong to the
/// recorded device. The snapshot covers every table, so policy-table routes of other interfaces
/// are included. The `local` table holds addresses rather than forwarding prefixes. A `throw` rule
/// is dropped after its shape was validated, because it cannot capture the prefix. Malformed
/// entries fail closed.
fn routes_of(ours: &str, value: &serde_json::Value, ipv6: bool) -> Result<Vec<(IpAddr, u8)>> {
    let malformed = || Error::Invalid("HOST_SNAPSHOT_MALFORMED");
    let entries = value.as_array().ok_or_else(malformed)?;
    let mut prefixes = Vec::new();
    for entry in entries {
        let entry = entry.as_object().ok_or_else(malformed)?;
        // The table is a name or a numeric id depending on the iproute2 release; only the `local`
        // table is excluded, because it holds the addresses themselves.
        if let Some(table) = entry.get("table") {
            if table.as_str() == Some("local") {
                continue;
            }
            if table.as_str().is_none() && table.as_u64().is_none() {
                return Err(malformed());
            }
        }
        // The type is a key of its own and, in some iproute2 releases, also the first word of the
        // destination. Both have to describe the same rule: an entry that names two types is
        // refused instead of being attributed to either one.
        let declared = entry
            .get("type")
            .map(|kind| kind.as_str().ok_or_else(malformed))
            .transpose()?;
        let destination = entry
            .get("dst")
            .and_then(|value| value.as_str())
            .ok_or_else(malformed)?;
        let (kind, destination) = match destination.split_once(' ') {
            Some((kind, rest)) if declared.is_none_or(|named| named == kind) => (kind, rest),
            Some(_) => return Err(malformed()),
            None => (declared.unwrap_or("unicast"), destination),
        };
        if address_derived(kind) {
            // Reported by the address snapshot, not as a forwarding prefix.
            continue;
        }
        if !forwarding(kind) {
            return Err(malformed());
        }
        let device = match entry.get("dev") {
            None => None,
            Some(device) => Some(device.as_str().ok_or_else(malformed)?),
        };
        // The default route is never itself an overlap; a prefix of length zero is the same route
        // written differently.
        if destination == "default" {
            continue;
        }
        let prefix = prefix_of(destination, ipv6)?;
        if prefix.1 == 0 {
            continue;
        }
        if device == Some(ours) {
            continue;
        }
        // A `throw` rule does not capture the prefix: it only records that this table has no
        // matching route, and policy-rule iteration continues, so an identical host route in
        // another table stays usable. Every other forwarding type, including the ones that drop
        // traffic, keeps its coverage.
        if kind == "throw" {
            continue;
        }
        prefixes.push(prefix);
    }
    Ok(prefixes)
}

/// Route types that describe an address or a mapping, so they never describe a prefix.
fn address_derived(kind: &str) -> bool {
    matches!(kind, "local" | "broadcast" | "anycast" | "nat")
}

/// Route types that carry a destination prefix.
fn forwarding(kind: &str) -> bool {
    matches!(
        kind,
        "unicast" | "multicast" | "unreachable" | "blackhole" | "prohibit" | "throw"
    )
}

/// `ip` omits the prefix length of a full-length host route, so a bare address is `/32` or `/128`.
fn prefix_of(text: &str, ipv6: bool) -> Result<(IpAddr, u8)> {
    let malformed = || Error::Invalid("HOST_SNAPSHOT_MALFORMED");
    let (address, bits) = match text.split_once('/') {
        Some((address, bits)) => (address, bits.parse::<u8>().map_err(|_| malformed())?),
        None => (text, if ipv6 { 128 } else { 32 }),
    };
    let address = address.parse::<IpAddr>().map_err(|_| malformed())?;
    let widest = if ipv6 { 128 } else { 32 };
    if address.is_ipv6() != ipv6 || bits > widest {
        return Err(malformed());
    }
    Ok((address, bits))
}

fn covers(prefix: (IpAddr, u8), address: IpAddr) -> bool {
    let (network, bits) = prefix;
    match (network, address) {
        (IpAddr::V4(network), IpAddr::V4(address)) if bits <= 32 => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(bits))
            };
            u32::from(network) & mask == u32::from(address) & mask
        }
        (IpAddr::V6(network), IpAddr::V6(address)) if bits <= 128 => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(bits))
            };
            u128::from(network) & mask == u128::from(address) & mask
        }
        _ => false,
    }
}

/// A requested address or route may not be an address of another interface, may not fall inside
/// any other interface's capturing non-default prefix (LAN, VPN, another TUN, any routing table)
/// and may not be an endpoint. A `throw` rule is not such a prefix.
fn conflicts(
    observation: &Observation,
    addresses: &BTreeSet<IpAddr>,
    routes: &BTreeSet<CidrPrefix>,
    masquerade: &BTreeSet<CidrPrefix>,
    endpoints: &BTreeSet<IpAddr>,
) -> Result<()> {
    // A default route covers every endpoint by construction, so it is exempt from the endpoint
    // check just as it is exempt from the grant check: it is the exit role, not a network this
    // host is addressed in. Everything it carries is already bounded by `exit_blocked`.
    if addresses.iter().any(|address| endpoints.contains(address))
        || routes
            .iter()
            .chain(masquerade.iter().filter(|prefix| !prefix.is_default()))
            .any(|prefix| endpoints.iter().any(|endpoint| prefix.contains(*endpoint)))
    {
        return Err(Error::Invalid("HOST_ENDPOINT_CONFLICT"));
    }
    // `masquerade` gets the endpoint check only, never the local-address or foreign-route ones.
    // A gateway is *addressed inside the LAN it masquerades*: its own `10.20.0.1` and that LAN's
    // connected `10.20.0.0/24` route both have to overlap the published prefix, by definition.
    // Applying those two checks here would reject every working gateway. 网关必须站在自己所
    // 发布的网段里才能转发它,所以这里只查端点。
    for address in addresses {
        if observation.local.contains(address) {
            return Err(Error::Invalid("HOST_LOCAL_CONFLICT"));
        }
        if observation
            .routes
            .iter()
            .any(|&prefix| covers(prefix, *address))
        {
            return Err(Error::Invalid("HOST_ROUTE_CONFLICT"));
        }
    }
    // 一条前缀不能吞掉别的接口的本地地址或路由，否则它会把本机真实流量拉进 TUN。
    for route in routes {
        for local in &observation.local {
            if route.contains(*local) {
                return Err(Error::Invalid("HOST_LOCAL_CONFLICT"));
            }
        }
        if observation
            .routes
            .iter()
            .any(|&prefix| overlaps(prefix, *route))
        {
            return Err(Error::Invalid("HOST_ROUTE_CONFLICT"));
        }
    }
    Ok(())
}

/// Whether a `(address, length)` snapshot prefix and a validated prefix share any address.
fn overlaps(prefix: (IpAddr, u8), other: CidrPrefix) -> bool {
    let (network, bits) = prefix;
    let same_family = network.is_ipv4() == other.addr().is_ipv4();
    if !same_family {
        return false;
    }
    let snapshot = CidrPrefix::new(network, bits.min(if network.is_ipv4() { 32 } else { 128 }))
        .expect("snapshot lengths are bounded by the family");
    snapshot.overlaps(&other)
}

/// Waits for exit without reading any output, killing and reaping at the request deadline.
fn supervise(child: &mut Child, deadline: Instant) -> Result<ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            // A child whose state cannot be observed is reclaimed instead of being left running.
            Err(_) => return Err(abandon(child, "HOST_IP_WAIT")),
        }
        if Instant::now() >= deadline {
            return Err(abandon(child, "HOST_IP_DEADLINE"));
        }
        std::thread::sleep(POLL);
    }
}

/// Reads a snapshot with a bounded, non-blocking pipe so a full pipe cannot stall the deadline.
fn collect(child: &mut Child, deadline: Instant) -> Result<(ExitStatus, Vec<u8>)> {
    let Some(mut pipe) = child.stdout.take() else {
        return Err(abandon(child, "HOST_IP_SPAWN"));
    };
    // A pipe that cannot be made non-blocking would stall the deadline, so it is refused here.
    if set_nonblocking(&pipe).is_err() {
        return Err(abandon(child, "HOST_IP_OUTPUT"));
    }
    let mut output = Vec::new();
    loop {
        // Every read failure is an unusable snapshot; the child is killed and reaped with it.
        if read_bounded(&mut pipe, &mut output).is_err() {
            return Err(abandon(child, "HOST_IP_OUTPUT"));
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                // Exit closed the write end, so one more pass reaches the end of the snapshot.
                return match read_bounded(&mut pipe, &mut output) {
                    Ok(()) => Ok((status, output)),
                    // Already exited, but it still has to be reaped here.
                    Err(_) => Err(abandon(child, "HOST_IP_OUTPUT")),
                };
            }
            Ok(None) => {}
            Err(_) => return Err(abandon(child, "HOST_IP_WAIT")),
        }
        if Instant::now() >= deadline {
            return Err(abandon(child, "HOST_IP_DEADLINE"));
        }
        std::thread::sleep(POLL);
    }
}

fn set_nonblocking(pipe: &ChildStdout) -> Result<()> {
    // SAFETY: fcntl on the live descriptor owned by `pipe`; both commands take no pointer.
    let flags = unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(Error::Invalid("HOST_IP_OUTPUT"));
    }
    // SAFETY: as above, with the non-blocking bit added to the current flags.
    if unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(Error::Invalid("HOST_IP_OUTPUT"));
    }
    Ok(())
}

/// Reads everything currently available. Output beyond the limit is refused by the caller, which
/// also kills and reaps the child.
fn read_bounded(pipe: &mut ChildStdout, output: &mut Vec<u8>) -> Result<()> {
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(length) => {
                if output.len().saturating_add(length) > SNAPSHOT_LIMIT {
                    return Err(Error::Invalid("HOST_IP_OUTPUT"));
                }
                output.extend_from_slice(&chunk[..length]);
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(()),
            Err(_) => return Err(Error::Invalid("HOST_IP_OUTPUT")),
        }
    }
}

/// Kills and reaps without leaving an unreaped child; the caller's reason is kept unless even the
/// reap fails.
fn abandon(child: &mut Child, primary: &'static str) -> Error {
    let _ = child.kill();
    match child.wait() {
        Ok(_) => Error::Invalid(primary),
        Err(_) => Error::Invalid("HOST_IP_REAP"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pinned_elf_executes_without_inheriting_its_descriptor() {
        let file = File::open(std::env::current_exe().unwrap()).unwrap();
        // SAFETY: this scope owns the live file; F_GETFD takes no pointer argument.
        assert_ne!(
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        let mut child = Command::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .arg("--list")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        assert!(
            supervise(&mut child, Instant::now() + Duration::from_secs(5))
                .unwrap()
                .success()
        );
    }

    fn set(names: &[&str]) -> BTreeSet<IpAddr> {
        names
            .iter()
            .map(|name| name.parse::<IpAddr>().expect("test address"))
            .collect()
    }

    fn words(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| (*part).to_owned()).collect()
    }

    /// Host prefixes for the test's route strings, so the same text can stay in the fixtures.
    fn prefixes(names: &[&str]) -> BTreeSet<CidrPrefix> {
        names
            .iter()
            .map(|name| {
                let (address, len) = name.split_once('/').unwrap_or((name, ""));
                let len = if len.is_empty() {
                    if address.contains(':') { 128 } else { 32 }
                } else {
                    len.parse().unwrap()
                };
                CidrPrefix::new(address.parse().unwrap(), len).unwrap()
            })
            .collect()
    }

    fn accepted(addresses: &[&str], routes: &[&str], endpoints: &[&str]) -> Accepted {
        Accepted {
            addresses: set(addresses),
            routes: prefixes(routes),
            masquerade: BTreeSet::new(),
            forward: false,
            endpoints: set(endpoints),
        }
    }

    fn failure<T>(result: Result<T>) -> &'static str {
        match result {
            Err(Error::Invalid(code)) => code,
            Err(other) => panic!("expected a stable invalid error, got {other:?}"),
            Ok(_) => panic!("expected a refusal"),
        }
    }

    fn frame(kind: u16, length: usize, index: Option<i32>) -> Vec<u8> {
        let mut message = vec![0u8; length];
        message[0..4].copy_from_slice(&(length as u32).to_ne_bytes());
        message[4..6].copy_from_slice(&kind.to_ne_bytes());
        if let Some(index) = index
            && length >= NLMSG_HEADER + IFINFOMSG
        {
            message[NLMSG_HEADER + 4..NLMSG_HEADER + 8].copy_from_slice(&index.to_ne_bytes());
        }
        message
    }

    fn link_frame(kind: u16, index: i32) -> Vec<u8> {
        frame(kind, NLMSG_HEADER + IFINFOMSG, Some(index))
    }

    fn control_frame(kind: u16) -> Vec<u8> {
        frame(kind, NLMSG_HEADER, None)
    }

    #[test]
    fn only_installs_need_the_extra_conflict_check() {
        for install in [
            vec!["-4", "address", "add", "10.7.0.1/32", "dev", "bee0"],
            vec![
                "-6",
                "address",
                "add",
                "fd00::1/128",
                "dev",
                "bee0",
                "nodad",
            ],
            vec!["-4", "route", "add", "10.7.0.2/32", "dev", "bee0"],
            vec!["-6", "route", "add", "fd00::2/128", "dev", "bee0"],
        ] {
            assert!(installs(&words(&install)), "{install:?}");
        }
        for plain in [
            vec!["link", "set", "dev", "bee0", "up"],
            vec!["-4", "address", "del", "10.7.0.1/32", "dev", "bee0"],
            vec!["-6", "route", "del", "fd00::2/128", "dev", "bee0"],
        ] {
            assert!(!installs(&words(&plain)), "{plain:?}");
        }
    }

    #[test]
    fn only_the_fixed_single_host_argv_is_accepted() {
        let config = config("");
        let view = accepted(
            &["10.7.0.1", "fd00::1"],
            &["10.7.0.2", "fd00::2"],
            &["10.7.0.3"],
        );
        for allowed in [
            vec!["link", "set", "dev", "bee0", "up"],
            vec!["-4", "address", "add", "10.7.0.1/32", "dev", "bee0"],
            vec![
                "-6",
                "address",
                "add",
                "fd00::1/128",
                "dev",
                "bee0",
                "nodad",
            ],
            vec!["-4", "address", "del", "10.7.0.1/32", "dev", "bee0"],
            vec!["-4", "route", "add", "10.7.0.2/32", "dev", "bee0"],
            vec!["-4", "route", "del", "10.7.0.2/32", "dev", "bee0"],
            vec!["-6", "route", "add", "fd00::2/128", "dev", "bee0"],
            vec!["-6", "route", "del", "fd00::2/128", "dev", "bee0"],
        ] {
            assert!(
                check_args(&config, &words(&allowed), Some(&view)).is_ok(),
                "{allowed:?}"
            );
        }
        for refused in [
            vec![],
            vec!["link", "set", "dev", "bee0", "down"],
            vec!["link", "set", "dev", "other0", "up"],
            vec!["link", "set", "dev", "bee0", "up", "mtu", "1400"],
            vec!["-4", "address", "replace", "10.7.0.1/32", "dev", "bee0"],
            vec!["-4", "route", "replace", "10.7.0.2/32", "dev", "bee0"],
            vec!["-4", "address", "change", "10.7.0.1/32", "dev", "bee0"],
            vec!["-4", "address", "flush", "10.7.0.1/32", "dev", "bee0"],
            vec!["-4", "route", "append", "10.7.0.2/32", "dev", "bee0"],
            vec!["-4", "address", "add", "10.7.0.0/24", "dev", "bee0"],
            // A prefix is a route only, never an address. `default` is refused so only the
            // canonical spelling can match the validated view; `0.0.0.0/0` is a well-formed
            // route and is refused below for being outside this view.
            vec!["-4", "route", "add", "default", "dev", "bee0"],
            vec!["-6", "route", "add", "default", "dev", "bee0"],
            vec!["-4", "address", "add", "10.7.0.1", "dev", "bee0"],
            vec!["-6", "address", "add", "fd00::1", "dev", "bee0"],
            vec![
                "-4",
                "route",
                "add",
                "10.7.0.2/32",
                "dev",
                "bee0",
                "table",
                "100",
            ],
            vec![
                "-4",
                "route",
                "add",
                "10.7.0.2/32",
                "dev",
                "bee0",
                "metric",
                "10",
            ],
            vec![
                "-4",
                "route",
                "add",
                "10.7.0.2/32",
                "dev",
                "bee0",
                "via",
                "10.7.0.9",
            ],
            vec!["-4", "rule", "add", "from", "all", "lookup", "100"],
            vec!["rule", "add", "not", "lookup", "main"],
            vec!["-4", "address", "add", "fd00::1/128", "dev", "bee0"],
            vec!["-6", "address", "add", "10.7.0.1/32", "dev", "bee0"],
            vec!["-6", "route", "add", "10.7.0.2/32", "dev", "bee0"],
            vec!["-4", "address", "add", "fd00::1/64", "dev", "bee0"],
            vec![
                "-6",
                "address",
                "add",
                "fd00::1/128",
                "dev",
                "bee0",
                "nodad",
                "preferred_lft",
                "0",
            ],
            vec![
                "-4",
                "address",
                "add",
                "10.7.0.1/32",
                "dev",
                "bee0",
                "nodad",
            ],
            vec!["-6", "route", "add", "fd00::2/128", "dev", "bee0", "nodad"],
            vec![
                "-6",
                "address",
                "del",
                "fd00::1/128",
                "dev",
                "bee0",
                "nodad",
            ],
            vec!["-4", "address", "add", "10.7.0.1/32"],
            vec!["-4", "address", "add", "10.7.0.1/32", "dev", "other0"],
            vec!["-4", "route", "add", "10.7.0.2/32", "dev", "other0"],
            vec!["-4", "address", "add", "10.7.0.1/32/8", "dev", "bee0"],
        ] {
            assert_eq!(
                failure(check_args(&config, &words(&refused), Some(&view))),
                "HOST_COMMAND_REFUSED",
                "{refused:?}"
            );
        }
        // A prefix outside the accepted view is refused as unplanned, not as malformed: the
        // shape is valid, the authority is missing.
        for unplanned in [
            vec!["-4", "route", "add", "10.7.0.0/24", "dev", "bee0"],
            vec!["-6", "route", "add", "fd00::/64", "dev", "bee0"],
            vec!["-4", "route", "add", "0.0.0.0/0", "dev", "bee0"],
        ] {
            assert_eq!(
                failure(check_args(&config, &words(&unplanned), Some(&view))),
                "HOST_ROUTE_UNPLANNED",
                "{unplanned:?}"
            );
        }
        // The same shapes are accepted once the accepted view carries them, including a default.
        let gateway = accepted(&[], &["10.7.0.0/24", "fd00::/64", "0.0.0.0/0"], &[]);
        for planned in [
            vec!["-4", "route", "add", "10.7.0.0/24", "dev", "bee0"],
            vec!["-6", "route", "add", "fd00::/64", "dev", "bee0"],
            vec!["-4", "route", "add", "0.0.0.0/0", "dev", "bee0"],
            vec!["-4", "route", "del", "10.7.0.0/24", "dev", "bee0"],
            vec!["-4", "route", "show"],
            vec!["-6", "route", "show"],
        ] {
            assert!(
                check_args(&config, &words(&planned), Some(&gateway)).is_ok(),
                "{planned:?}"
            );
        }
    }

    #[test]
    fn adds_require_the_validated_view_and_never_an_endpoint() {
        let config = config("");
        // 10.7.0.3 is an endpoint that the view also claims as a local address.
        let view = accepted(
            &["10.7.0.1", "10.7.0.3"],
            &["10.7.0.2", "10.7.0.4"],
            &["10.7.0.3"],
        );
        assert_eq!(
            failure(check_args(
                &config,
                &words(&["-4", "address", "add", "10.7.0.9/32", "dev", "bee0"]),
                Some(&view)
            )),
            "HOST_ADDRESS_UNPLANNED"
        );
        assert_eq!(
            failure(check_args(
                &config,
                &words(&["-4", "route", "add", "10.7.0.9/32", "dev", "bee0"]),
                Some(&view)
            )),
            "HOST_ROUTE_UNPLANNED"
        );
        assert_eq!(
            failure(check_args(
                &config,
                &words(&["-4", "address", "add", "10.7.0.3/32", "dev", "bee0"]),
                Some(&view)
            )),
            "HOST_ENDPOINT_CONFLICT"
        );
        assert_eq!(
            failure(check_args(
                &config,
                &words(&["-6", "route", "add", "fd00::3/128", "dev", "bee0"]),
                Some(&accepted(&[], &["fd00::3"], &["fd00::3"]))
            )),
            "HOST_ENDPOINT_CONFLICT"
        );
        // A withdrawal may address anything from the previous view, but an install may not run
        // before a view was validated at all.
        assert!(
            check_args(
                &config,
                &words(&["-4", "route", "del", "10.7.0.1/32", "dev", "bee0"]),
                None
            )
            .is_ok()
        );
        for install in [
            vec!["-4", "address", "add", "10.7.0.1/32", "dev", "bee0"],
            vec!["-4", "route", "add", "10.7.0.2/32", "dev", "bee0"],
        ] {
            assert_eq!(
                failure(check_args(&config, &words(&install), None)),
                "HOST_VIEW_NOT_VALIDATED",
                "{install:?}"
            );
        }
    }

    fn config(extra: &str) -> Config {
        Config::parse(
            format!(
                "\
member_config = '/etc/bee/member.toml'
runtime_uid = 1000
runtime_gid = 1000
tun_name = 'bee0'
tun_gso = false
allowed_prefixes = ['10.7.0.0/16', '10.8.0.0/16', 'fd42:6::/64']
{extra}"
            )
            .as_bytes(),
        )
        .unwrap()
    }

    const COEXIST: &str = "\
[[coexist]]
fwmark = 0x80000
mask = 0xff0000
priority = 5200";

    #[test]
    fn rule_argv_is_limited_to_the_configured_mark_and_exact_family_prefix() {
        let config = config(COEXIST);
        for family in ["-4", "-6"] {
            assert!(check_args(&config, &words(&["-j", family, "rule", "show"]), None).is_ok());
            for rule in rules(&config, family) {
                for operation in ["add", "del"] {
                    assert!(check_args(&config, &rule.args(operation), None).is_ok());
                }
            }
        }
        let valid = rules(&config, "-4").next().unwrap().args("add");
        for (index, value) in [
            (0, "-6"),
            (0, "-0"),
            (2, "replace"),
            (2, "flush"),
            (3, "priority"),
            (4, "05200"),
            (4, "32766"),
            (5, "table"),
            (6, "0x80000/0"),
            (6, "0x80000/0xff0001"),
            (6, "0x90000/0xff0000"),
            (7, "from"),
            (8, "0.0.0.0/0"),
            (8, "10.0.0.0/8"),
            (8, "10.7.1.0/24"),
            (8, "10.9.0.0/16"),
            (8, "fd42:6::/64"),
            (9, "unreachable"),
        ] {
            let mut wrong = valid.clone();
            wrong[index] = value.to_owned();
            assert_eq!(
                failure(check_args(&config, &wrong, None)),
                "HOST_COMMAND_REFUSED",
                "{wrong:?}"
            );
        }
        for wrong in [
            words(&["-j", "-4", "rule", "flush"]),
            words(&["-4", "rule", "show"]),
            words(&["-j", "-4", "rule", "show", "pref", "5200"]),
            valid.iter().cloned().chain(words(&["iif", "lo"])).collect(),
        ] {
            assert_eq!(
                failure(check_args(&config, &wrong, None)),
                "HOST_COMMAND_REFUSED"
            );
        }
    }

    #[test]
    fn rule_snapshot_accepts_both_iproute_formats_and_refuses_ambiguous_priorities() {
        use serde_json::json;
        let config = config(COEXIST);
        let desired: Vec<_> = rules(&config, "-4").collect();
        let first = json!({"priority":5200,"src":"all","dst":"10.7.0.0","dstlen":16,
            "fwmark":"0x80000","fwmask":"0xff0000","action":"prohibit"});
        let second = json!({"priority":5200,"src":"all","dst":"10.8.0.0/16",
            "fwmark":"0x80000","fwmask":"0xff0000","action":"prohibit"});
        let foreign = json!({"priority":5210,"src":"all","table":"main"});
        assert_eq!(
            existing_rules(&desired, &json!([first, foreign, second])).unwrap(),
            desired
        );
        for (field, value) in [
            ("iif", json!("eth0")),
            ("src", json!("10.1.0.0/16")),
            ("dstlen", json!(24)),
            ("action", json!("unreachable")),
            ("fwmark", json!("0x90000")),
            ("fwmask", json!(null)),
        ] {
            let mut wrong = first.clone();
            wrong[field] = value;
            assert_eq!(
                failure(existing_rules(&desired, &json!([wrong]))),
                "HOST_COEXIST_RULE_CONFLICT"
            );
        }
        assert_eq!(
            failure(existing_rules(&desired, &json!([first, first]))),
            "HOST_COEXIST_RULE_CONFLICT"
        );
        assert_eq!(
            failure(existing_rules(&desired, &json!({}))),
            "HOST_SNAPSHOT_MALFORMED"
        );
    }

    #[test]
    #[ignore = "requires root and a fresh unshare --net namespace with /dev/net/tun"]
    fn coexist_kernel_rules_block_only_marked_destinations_and_preserve_manual_rules() {
        let parent = std::env::var("BEE_TEST_PARENT_NETNS").unwrap();
        assert_ne!(
            parent,
            std::fs::read_link("/proc/self/ns/net")
                .unwrap()
                .to_str()
                .unwrap()
        );
        let ip = |args: &[&str]| {
            let output = Command::new(IP).env_clear().args(args).output().unwrap();
            assert!(
                output.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            output.stdout
        };
        ip(&[
            "-4",
            "rule",
            "add",
            "pref",
            "5200",
            "fwmark",
            "0x80000/0xff0000",
            "to",
            "10.7.0.0/16",
            "prohibit",
        ]);
        let before_v4 = ip(&["-j", "-4", "rule", "show"]);
        let before_v6 = ip(&["-j", "-6", "rule", "show"]);
        let deadline = || Instant::now() + super::super::TIMEOUT;

        // A foreign rule at a requested priority in the other family prevents all writes.
        ip(&["-6", "rule", "add", "pref", "5200", "table", "main"]);
        assert_eq!(
            failure(Resource::create(config(COEXIST), true, deadline())),
            "HOST_COEXIST_RULE_CONFLICT"
        );
        assert_eq!(ip(&["-j", "-4", "rule", "show"]), before_v4);
        ip(&["-6", "rule", "del", "pref", "5200", "table", "main"]);

        let (mut resource, file) = Resource::create(config(COEXIST), true, deadline()).unwrap();
        assert_eq!(resource.owned_rules.len(), 2);
        let current_v4 = ip(&["-j", "-4", "rule", "show"]);
        let current_v6 = ip(&["-j", "-6", "rule", "show"]);
        resource.ensure_coexist(deadline()).unwrap();
        assert_eq!(resource.owned_rules.len(), 2);
        assert_eq!(ip(&["-j", "-4", "rule", "show"]), current_v4);
        assert_eq!(ip(&["-j", "-6", "rule", "show"]), current_v6);

        ip(&["link", "set", "dev", "bee0", "up"]);
        for (family, prefix, inside, outside) in [
            ("-4", "10.8.0.0/16", "10.8.0.1", "10.9.0.1"),
            ("-6", "fd42:6::/64", "fd42:6::1", "fd42:7::1"),
        ] {
            ip(&[
                family,
                "address",
                "add",
                if family == "-4" {
                    "10.99.0.1/32"
                } else {
                    "fd42:99::1/128"
                },
                "dev",
                "bee0",
            ]);
            ip(&[family, "route", "add", prefix, "dev", "bee0"]);
            ip(&[family, "route", "add", "default", "dev", "bee0"]);
            ip(&[family, "route", "get", inside]);
            ip(&[family, "route", "get", outside, "mark", "0x80000"]);
            let output = Command::new(IP)
                .env_clear()
                .args([family, "route", "get", inside, "mark", "0x80001"])
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("Permission denied"));
        }

        drop(file); // Cleanup must still work after the interface has disappeared.
        drop(resource);
        assert_eq!(ip(&["-j", "-4", "rule", "show"]), before_v4);
        assert_eq!(ip(&["-j", "-6", "rule", "show"]), before_v6);
    }

    #[test]
    fn prefix_coverage_masks_host_and_bare_forms() {
        let v4 = |text: &str| prefix_of(text, false).expect("ipv4 prefix");
        let v6 = |text: &str| prefix_of(text, true).expect("ipv6 prefix");
        assert_eq!(v4("10.9.9.9"), ("10.9.9.9".parse().unwrap(), 32));
        assert_eq!(v6("fd00::1"), ("fd00::1".parse().unwrap(), 128));
        assert_eq!(v4("10.0.0.0/8"), ("10.0.0.0".parse().unwrap(), 8));
        assert!(covers(v4("10.0.0.0/8"), "10.1.2.3".parse().unwrap()));
        assert!(!covers(v4("10.0.0.0/8"), "11.1.2.3".parse().unwrap()));
        assert!(covers(v4("10.9.9.9"), "10.9.9.9".parse().unwrap()));
        assert!(!covers(v4("10.9.9.9"), "10.9.9.8".parse().unwrap()));
        assert!(covers(v6("fd00::/8"), "fd12::1".parse().unwrap()));
        assert!(!covers(v6("fd00::/8"), "fe80::1".parse().unwrap()));
        assert!(covers(v6("fd00::1"), "fd00::1".parse().unwrap()));
        assert!(!covers(v6("fd00::1"), "fd00::2".parse().unwrap()));
        // A zero-length prefix covers its family without shifting by the full width.
        assert!(covers(v4("0.0.0.0/0"), "10.0.0.1".parse().unwrap()));
        assert!(covers(v6("::/0"), "fd00::1".parse().unwrap()));
        assert!(!covers(v4("10.0.0.0/8"), "fd00::1".parse().unwrap()));
        for malformed in ["", "10.0.0.0/33", "10.0.0.0/x", "fd00::/8", "10.0.0.0/"] {
            assert_eq!(
                failure(prefix_of(malformed, false)),
                "HOST_SNAPSHOT_MALFORMED",
                "{malformed}"
            );
        }
        for malformed in ["fd00::/129", "10.0.0.0/8"] {
            assert_eq!(
                failure(prefix_of(malformed, true)),
                "HOST_SNAPSHOT_MALFORMED",
                "{malformed}"
            );
        }
    }

    type Prefixes = Vec<(IpAddr, u8)>;

    fn snapshot() -> (BTreeSet<IpAddr>, Prefixes, Prefixes) {
        let links = serde_json::json!([
            {
                "ifindex": 1,
                "ifname": "lo",
                "addr_info": [
                    {"family": "inet", "local": "127.0.0.1", "prefixlen": 8},
                    {"family": "inet6", "local": "::1", "prefixlen": 128}
                ]
            },
            {
                "ifindex": 4,
                "ifname": "bee0",
                "addr_info": [{"family": "inet", "local": "10.7.0.1", "prefixlen": 32}]
            },
            {
                "ifindex": 5,
                "ifname": "lan0",
                "addr_info": [{"family": "inet", "local": "192.168.1.5", "prefixlen": 24}]
            }
        ]);
        let v4 = serde_json::json!([
            {"dst": "default", "dev": "lan0", "gateway": "192.168.1.1"},
            {"dst": "0.0.0.0/0", "dev": "vpn0"},
            {"dst": "192.168.1.0/24", "dev": "lan0", "prefsrc": "192.168.1.5"},
            {"dst": "10.7.0.0/32", "dev": "bee0"},
            {"dst": "10.99.0.9", "dev": "wan0"},
            // Other tables are listed by `table all` and are still coverage.
            {"dst": "198.18.0.0/15", "dev": "vip0", "table": "100"},
            // Address-derived entries describe no forwarding prefix.
            {"type": "local", "dst": "192.168.1.5", "dev": "lan0"},
            {"type": "broadcast", "dst": "192.168.1.255", "dev": "lan0"}
        ]);
        let v6 = serde_json::json!([
            {"dst": "default", "dev": "lan0"},
            {"dst": "fd00:99::/64", "dev": "vpn0"},
            {"dst": "fdff::1/128", "dev": "bee0"}
        ]);
        let addresses = addresses_of(4, &links).expect("address snapshot");
        (
            addresses,
            routes_of("bee0", &v4, false).expect("ipv4 route snapshot"),
            routes_of("bee0", &v6, true).expect("ipv6 route snapshot"),
        )
    }

    #[test]
    fn snapshots_expose_foreign_objects_only() {
        let (foreign, v4, v6) = snapshot();
        assert_eq!(foreign, set(&["127.0.0.1", "::1", "192.168.1.5"]));
        assert_eq!(
            v4,
            vec![
                ("192.168.1.0".parse().unwrap(), 24u8),
                ("10.99.0.9".parse().unwrap(), 32u8),
                ("198.18.0.0".parse().unwrap(), 15u8),
            ]
        );
        assert_eq!(v6, vec![("fd00:99::".parse().unwrap(), 64u8)]);
        // The default route never counts as coverage, and the recorded device's own prefixes are
        // never foreign.
        assert!(!v4.iter().chain(v6.iter()).any(|prefix| prefix.1 == 0));
        assert!(
            !v4.iter()
                .chain(v6.iter())
                .any(|&prefix| covers(prefix, "10.7.0.1".parse().unwrap()))
        );
    }

    #[test]
    fn conflicts_ignore_only_own_objects_and_refuse_everything_else() {
        let (foreign, v4, v6) = snapshot();
        let observation = Observation {
            local: foreign,
            routes: v4.into_iter().chain(v6).collect(),
        };
        let empty = BTreeSet::new();
        let no_routes: BTreeSet<CidrPrefix> = BTreeSet::new();
        let no_masquerade: BTreeSet<CidrPrefix> = BTreeSet::new();
        assert!(
            conflicts(
                &observation,
                &set(&["10.7.0.1", "fd00::1"]),
                // fdff::1/128 is this instance's own host route on the recorded device.
                &prefixes(&["10.7.0.2", "fd00::2", "fdff::1"]),
                &no_masquerade,
                &empty
            )
            .is_ok()
        );
        // An address of another interface, here the LAN address the default route uses.
        assert_eq!(
            failure(conflicts(
                &observation,
                &set(&["192.168.1.5"]),
                &no_routes,
                &no_masquerade,
                &empty
            )),
            "HOST_LOCAL_CONFLICT"
        );
        // A LAN prefix of another interface, another VPN's prefix and a policy-table prefix are
        // all coverage.
        for covered in ["192.168.1.60", "fd00:99::2", "198.18.1.1"] {
            assert_eq!(
                failure(conflicts(
                    &observation,
                    &empty,
                    &prefixes(&[covered]),
                    &no_masquerade,
                    &empty
                )),
                "HOST_ROUTE_CONFLICT",
                "{covered}"
            );
        }
        // A foreign host route without an explicit prefix length still covers its own address.
        assert_eq!(
            failure(conflicts(
                &observation,
                &empty,
                &prefixes(&["10.99.0.9"]),
                &no_masquerade,
                &empty
            )),
            "HOST_ROUTE_CONFLICT"
        );
        // A prefix in another routing table is still a coverage conflict.
        let policy_table = Observation {
            local: BTreeSet::new(),
            routes: vec![("198.18.0.0".parse().unwrap(), 15u8)],
        };
        assert_eq!(
            failure(conflicts(
                &policy_table,
                &set(&["198.18.1.1"]),
                &no_routes,
                &no_masquerade,
                &empty
            )),
            "HOST_ROUTE_CONFLICT"
        );
        // The endpoint snapshot is part of the same check.
        assert_eq!(
            failure(conflicts(
                &observation,
                &empty,
                &prefixes(&["10.7.0.2"]),
                &no_masquerade,
                &set(&["10.7.0.2"])
            )),
            "HOST_ENDPOINT_CONFLICT"
        );
    }

    /// A masqueraded prefix is the gateway's *own* LAN: it must overlap this host's address and
    /// that LAN's connected route, so the local-address and foreign-route checks cannot apply to
    /// it. What does apply is the endpoint check, because an endpoint is a real socket this host
    /// serves, never a network the gateway forwards.
    #[test]
    fn a_masqueraded_prefix_is_a_lan_not_a_foreign_route() {
        let (foreign, v4, v6) = snapshot();
        let observation = Observation {
            local: foreign,
            routes: v4.into_iter().chain(v6).collect(),
        };
        let empty = BTreeSet::new();
        let no_routes: BTreeSet<CidrPrefix> = BTreeSet::new();
        // The normal gateway shape: the prefix contains another interface's address and overlaps
        // a connected route, and that is exactly what makes it a LAN rather than a conflict.
        assert!(
            conflicts(
                &observation,
                &empty,
                &no_routes,
                &prefixes(&["192.168.1.0/24"]),
                &empty
            )
            .is_ok(),
            "a gateway's own LAN must not be refused as a local conflict"
        );
        // An endpoint inside it is still a conflict: that socket is this host's own listener.
        assert_eq!(
            failure(conflicts(
                &observation,
                &empty,
                &no_routes,
                &prefixes(&["192.168.1.0/24"]),
                &set(&["192.168.1.5"])
            )),
            "HOST_ENDPOINT_CONFLICT"
        );
    }

    #[test]
    fn only_forwarding_routes_from_other_tables_are_coverage() {
        // Address-derived types describe an address, not a prefix.
        for kind in ["local", "broadcast", "anycast", "nat"] {
            let value = serde_json::json!([{"type": kind, "dst": "10.7.0.9", "dev": "lan0"}]);
            assert!(
                routes_of("bee0", &value, false).expect(kind).is_empty(),
                "{kind}"
            );
        }
        // The local table is likewise an address view, never a forwarding prefix.
        let local_table = serde_json::json!([{"dst": "10.7.0.9", "dev": "lan0", "table": "local"}]);
        assert!(routes_of("bee0", &local_table, false).unwrap().is_empty());
        // Every forwarding type that captures its prefix is coverage, including the ones that drop
        // traffic. `throw` does not capture it and is asserted separately.
        for kind in [
            "unicast",
            "multicast",
            "unreachable",
            "blackhole",
            "prohibit",
        ] {
            let value = serde_json::json!([{"type": kind, "dst": "10.7.0.0/24", "dev": "lan0"}]);
            assert_eq!(
                routes_of("bee0", &value, false).expect(kind),
                vec![("10.7.0.0".parse().unwrap(), 24u8)],
                "{kind}"
            );
        }
    }

    #[test]
    fn a_throw_rule_never_captures_the_mirrored_prefix() {
        // The shape a policy table reports for a mirror of this instance's own /128: host routes
        // are printed without a prefix length, the type is explicit and it names the loopback.
        let mirrored = serde_json::json!([
            {"type": "throw", "dst": "fd00::2", "dev": "lo", "table": 220},
            {"dst": "fd00:99::/64", "dev": "vpn0"}
        ]);
        let captured = routes_of("bee0", &mirrored, true).expect("route snapshot");
        assert_eq!(captured, vec![("fd00:99::".parse().unwrap(), 64u8)]);
        let observation = Observation {
            local: BTreeSet::new(),
            routes: captured,
        };
        let empty = BTreeSet::new();
        let no_routes: BTreeSet<CidrPrefix> = BTreeSet::new();
        let no_masquerade: BTreeSet<CidrPrefix> = BTreeSet::new();
        // The mirrored host route is installable as an address and as a route of its own table.
        assert!(
            conflicts(
                &observation,
                &set(&["fd00::2"]),
                &no_routes,
                &no_masquerade,
                &empty
            )
            .is_ok()
        );
        assert!(
            conflicts(
                &observation,
                &empty,
                &prefixes(&["fd00::2"]),
                &no_masquerade,
                &empty
            )
            .is_ok()
        );
        // The capturing prefix of the same snapshot still refuses, so only `throw` was dropped.
        assert_eq!(
            failure(conflicts(
                &observation,
                &set(&["fd00:99::5"]),
                &no_routes,
                &no_masquerade,
                &empty
            )),
            "HOST_ROUTE_CONFLICT"
        );
        // The same /128 written as a forwarding or a terminating rule keeps its coverage: next to
        // the `throw`, only the `throw` is ignored and that other rule still refuses.
        for kind in [
            "unicast",
            "multicast",
            "unreachable",
            "blackhole",
            "prohibit",
        ] {
            let beside = serde_json::json!([
                {"type": "throw", "dst": "fd00::2", "dev": "lo", "table": 220},
                {"type": kind, "dst": "fd00::2", "dev": "wan0", "table": 210}
            ]);
            let observation = Observation {
                local: BTreeSet::new(),
                routes: routes_of("bee0", &beside, true).expect("mixed snapshot"),
            };
            assert_eq!(
                failure(conflicts(
                    &observation,
                    &set(&["fd00::2"]),
                    &no_routes,
                    &no_masquerade,
                    &empty
                )),
                "HOST_ROUTE_CONFLICT",
                "{kind}"
            );
            assert_eq!(
                failure(conflicts(
                    &observation,
                    &empty,
                    &prefixes(&["fd00::2"]),
                    &no_masquerade,
                    &empty
                )),
                "HOST_ROUTE_CONFLICT",
                "{kind}"
            );
        }
        // The word in front of the destination, alone and beside the type, is the same rule. A
        // host route may also carry its full prefix length explicitly.
        for value in [
            serde_json::json!([{"dst": "throw fd00::2", "dev": "lo"}]),
            serde_json::json!([{"type": "throw", "dst": "throw fd00::2", "dev": "lo"}]),
            serde_json::json!([{"type": "throw", "dst": "fd00::2/128", "dev": "lo"}]),
        ] {
            let prefixes = routes_of("bee0", &value, true).expect("throw rendering");
            assert!(prefixes.is_empty(), "{value}");
        }
        // Dropping `throw` never admits a malformed, contradictory or wrong-family entry.
        for value in [
            serde_json::json!([{"type": "throw", "dev": "lo"}]),
            serde_json::json!([{"type": "throw", "dst": "throw", "dev": "lo"}]),
            serde_json::json!([{"type": "throw", "dst": "fd00::/129", "dev": "lo"}]),
            serde_json::json!([{"type": "throw", "dst": "10.7.0.0/24", "dev": "lo"}]),
            serde_json::json!([{"type": "throw", "dst": "weird fd00::1", "dev": "lo"}]),
            serde_json::json!([{"type": "throw", "dst": "unicast fd00::1", "dev": "lo"}]),
            serde_json::json!([{"type": "unicast", "dst": "throw fd00::1", "dev": "lo"}]),
            serde_json::json!([{"type": "unicast", "dst": "local fd00::1", "dev": "lo"}]),
            serde_json::json!([{"type": "nat", "dst": "unicast fd00::1", "dev": "lo"}]),
            serde_json::json!([{"type": "local", "dst": "throw fd00::1", "dev": "lo"}]),
        ] {
            assert_eq!(
                failure(routes_of("bee0", &value, true)),
                "HOST_SNAPSHOT_MALFORMED",
                "{value}"
            );
        }
    }

    #[test]
    fn malformed_snapshots_are_refused() {
        let malformed = [
            serde_json::json!({}),
            serde_json::json!([1]),
            serde_json::json!([{"ifname": "lan0", "addr_info": []}]),
            serde_json::json!([{"ifindex": 5, "addr_info": []}]),
            serde_json::json!([{"ifindex": 5, "ifname": "lan0", "addr_info": {}}]),
            serde_json::json!([{
                "ifindex": 5,
                "ifname": "lan0",
                "addr_info": [{"family": "inet", "local": "not-an-address"}]
            }]),
            serde_json::json!([{
                "ifindex": 5,
                "ifname": "lan0",
                "addr_info": [{"family": "inet6", "local": "192.168.1.5"}]
            }]),
            serde_json::json!([{
                "ifindex": 5,
                "ifname": "lan0",
                "addr_info": [{"family": "inet"}]
            }]),
        ];
        for value in malformed {
            assert_eq!(
                failure(addresses_of(4, &value)),
                "HOST_SNAPSHOT_MALFORMED",
                "{value}"
            );
        }
        // A hardware address of a non-IP family cannot overlap any IP prefix, so it is ignored
        // instead of making the whole snapshot unusable.
        let link_only = serde_json::json!([{
            "ifindex": 5,
            "ifname": "lan0",
            "addr_info": [{"family": "link", "local": "aa:bb:cc:dd:ee:ff"}]
        }]);
        let addresses = addresses_of(4, &link_only).expect("link family is ignored");
        assert!(addresses.is_empty());
        let malformed_routes = [
            serde_json::json!({"dst": "10.0.0.0/8"}),
            serde_json::json!([{"dev": "lan0"}]),
            serde_json::json!([{"dst": "10.0.0.0/8", "dev": 7}]),
            serde_json::json!([{"dst": "fd00::/8", "dev": "lan0"}]),
            serde_json::json!([{"dst": "10.0.0.0/33", "dev": "lan0"}]),
            serde_json::json!([{"dst": "10.0.0.0/x", "dev": "lan0"}]),
            serde_json::json!([{"dst": "10.0.0.0/8", "dev": "lan0", "type": 7}]),
            serde_json::json!([{"dst": "10.0.0.0/8", "dev": "lan0", "type": "weird"}]),
            serde_json::json!([{"dst": "unicast 10.0.0.1", "dev": "lan0", "type": "throw"}]),
            serde_json::json!([{"dst": "weird 10.0.0.1", "dev": "lan0"}]),
            serde_json::json!([{"dst": "10.0.0.0/8", "dev": "lan0", "table": {"id": 100}}]),
        ];
        for value in malformed_routes {
            assert_eq!(
                failure(routes_of("bee0", &value, false)),
                "HOST_SNAPSHOT_MALFORMED",
                "{value}"
            );
        }
    }

    #[test]
    fn the_declared_frame_format_follows_the_policy() {
        // Off stays a plain IP device, which is what the child has always received.
        assert_eq!(created_vnet_hdr(false), 0);
        // On declares exactly sizeof(struct virtio_net_hdr), the only value the child decodes.
        assert_eq!(created_vnet_hdr(true), VNET_HDR);
        assert_eq!(VNET_HDR, 10);
    }

    #[test]
    fn link_frames_refuse_removal_overflow_and_malformed_datagrams() {
        let ours = 7u32;
        assert!(scan_links(ours, &[]).is_ok());
        assert!(scan_links(ours, &link_frame(RTM_NEWLINK, 7)).is_ok());
        assert!(scan_links(ours, &link_frame(RTM_NEWLINK, 8)).is_ok());
        assert!(scan_links(ours, &link_frame(RTM_DELLINK, 8)).is_ok());
        assert!(scan_links(ours, &control_frame(NLMSG_NOOP)).is_ok());
        assert!(scan_links(ours, &control_frame(NLMSG_DONE)).is_ok());
        // Several messages in one datagram, with the padding a short frame needs.
        let mut batch = frame(NLMSG_NOOP, 17, None);
        batch.resize(20, 0);
        batch.extend_from_slice(&link_frame(RTM_NEWLINK, 7));
        batch.extend_from_slice(&control_frame(NLMSG_DONE));
        assert!(scan_links(ours, &batch).is_ok());
        // The recorded device is gone: never re-attach to a same-name replacement.
        assert_eq!(
            failure(scan_links(ours, &link_frame(RTM_DELLINK, 7))),
            "HOST_LINK_REMOVED"
        );
        assert_eq!(
            failure(scan_links(ours, &control_frame(NLMSG_OVERRUN))),
            "HOST_LINK_OVERRUN"
        );
        assert_eq!(
            failure(scan_links(ours, &control_frame(NLMSG_ERROR))),
            "HOST_LINK_ERROR"
        );
        assert_eq!(
            failure(scan_links(ours, &control_frame(99))),
            "HOST_LINK_MALFORMED"
        );
        assert_eq!(
            failure(scan_links(ours, &link_frame(RTM_DELLINK, -1))),
            "HOST_LINK_MALFORMED"
        );
        // A message that claims more bytes than the datagram carries is never parsed as complete.
        let mut overrun = link_frame(RTM_NEWLINK, 7);
        overrun[0..4].copy_from_slice(&9_999u32.to_ne_bytes());
        assert_eq!(failure(scan_links(ours, &overrun)), "HOST_LINK_TRUNCATED");
        assert_eq!(failure(scan_links(ours, &[0u8; 8])), "HOST_LINK_TRUNCATED");
        // A frame shorter than the header it names, and one too short to carry an ifinfomsg.
        let mut short = link_frame(RTM_NEWLINK, 7);
        short[0..4].copy_from_slice(&15u32.to_ne_bytes());
        assert_eq!(failure(scan_links(ours, &short)), "HOST_LINK_MALFORMED");
        let mut header_only = link_frame(RTM_NEWLINK, 7);
        header_only.truncate(NLMSG_HEADER + IFINFOMSG - 4);
        header_only[0..4].copy_from_slice(&((NLMSG_HEADER + IFINFOMSG - 4) as u32).to_ne_bytes());
        assert_eq!(
            failure(scan_links(ours, &header_only)),
            "HOST_LINK_TRUNCATED"
        );
    }

    /// The argv shapes the helper actually emits are subcommands — `["link","set",…]`,
    /// `["-4","address","add",…]` — never a program path. A check comparing `args[0]` with the
    /// pinned `ip` path therefore refused every request, and testing `check_args` alone could not
    /// catch it: `check_args` was always the correct half.
    ///
    /// This drives `run()` itself, the function that had the defect, with the real pinned `ip`
    /// and the real `lo` interface. Nothing needs root: the point is which error comes back. A
    /// gate that refuses returns HOST_COMMAND_REFUSED before any child exists; an accepted shape
    /// reaches `execve`, so it can only come back Ok or with the child's own exit code
    /// (`HOST_IP_TEST`, here EPERM for a link write). Those are the only two outcomes a spawned
    /// child can produce, which is what makes "the gate passed" observable.
    #[test]
    fn run_drives_the_three_subcommand_shapes_without_refusing() {
        let name = String::from("lo");
        let index = index_of(&name).unwrap();
        let mut config = config("");
        config.tun_name = name.clone();
        let resource = Resource {
            name,
            index,
            vnet_hdr: 0,
            netns: netns().unwrap(),
            watcher: watch().unwrap(),
            pin: File::open(IP).unwrap(),
            nft: File::open(NFT).unwrap(),
            config,
            stop_on_signal: false,
            owned_rules: Vec::new(),
            state: Mutex::new(State {
                dead: false,
                forwarding_written: BTreeSet::new(),
                accepted: Some(Accepted {
                    addresses: set(&["10.7.0.1"]),
                    routes: prefixes(&["10.7.0.2/32"]),
                    masquerade: BTreeSet::new(),
                    forward: false,
                    endpoints: set(&[]),
                }),
            }),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        for argv in [
            vec!["link", "set", "dev", "lo", "up"],
            vec!["-4", "address", "add", "10.7.0.1/32", "dev", "lo"],
            vec!["-4", "route", "add", "10.7.0.2/32", "dev", "lo"],
        ] {
            let result = resource.run("HOST_IP_TEST", &words(&argv), deadline);
            // The regression refused all three before anything was spawned.
            assert!(
                !matches!(&result, Err(Error::Invalid("HOST_COMMAND_REFUSED"))),
                "{argv:?} must reach the pinned executable, got {result:?}"
            );
            // Reaching exec is the claim: either it ran and succeeded, or it ran and the child
            // reported its own failure. A spawn failure would be HOST_IP_SPAWN, and a missing or
            // replaced object HOST_TUN_*, neither of which may appear here.
            assert!(
                matches!(&result, Ok(()) | Err(Error::Invalid("HOST_IP_TEST"))),
                "{argv:?} must reach a child, got {result:?}"
            );
        }
        // The gates still reject a shape the helper never emits, so the loop above is not
        // passing merely because everything is accepted.
        assert!(matches!(
            resource.run(
                "HOST_IP_TEST",
                &words(&["link", "set", "dev", "other0", "up"]),
                deadline
            ),
            Err(Error::Invalid("HOST_COMMAND_REFUSED"))
        ));
    }

    /// The forwarding switches are process-global: a value this instance wrote outlives its
    /// device, and only a switch this instance turned on may be put back. A switch that was
    /// already 1 belongs to the administrator, so restoring it would silently disable forwarding
    /// nothing here is responsible for.
    ///
    /// The decision is a pure function over the observed value so it can be pinned without a
    /// writable procfs; `enable_forwarding` uses the same predicate to decide what to write.
    #[test]
    fn only_a_switch_this_instance_enabled_is_restored() {
        // A switch already on is neither written nor recorded.
        assert!(!needs_enable("1"));
        // Anything else (0, or a value we could not read as 1) is written and recorded.
        assert!(needs_enable("0"));
        assert!(needs_enable(""));
        assert!(needs_enable(" 0 "));
        // Trailing whitespace on an already-on switch still counts as on.
        assert!(!needs_enable("1\n"));

        // Restoring puts back only recorded switches, and only while they are still 1.
        assert!(should_restore(true, "1"));
        assert!(should_restore(true, "1\n"));
        // Not recorded: never touched, whatever the value.
        assert!(!should_restore(false, "1"));
        // Recorded, but something else changed it: leave that decision alone.
        assert!(!should_restore(true, "0"));
        assert!(!should_restore(true, ""));
    }

    /// Only an install needs a runnable member. Inspection and teardown run while stopping, which
    /// is what lets `Drop` delete `inet bee_nat` after the stop signal.
    ///
    /// This drives the exact gate `nft_call` applies with `stopping = true` — the call that used
    /// to return `HOST_STOPPING` and leave the table behind — without touching the process flag.
    #[test]
    fn teardown_calls_are_not_gated_on_starting() {
        // While running, every call is allowed.
        for call in [NatCall::Install, NatCall::Inspect, NatCall::TearDown] {
            assert!(nft_gate(call, false).is_ok(), "{call:?} while running");
        }
        // While stopping, an install is refused but the delete that `Drop` issues is allowed.
        assert!(matches!(
            nft_gate(NatCall::Install, true),
            Err(Error::Invalid("HOST_STOPPING"))
        ));
        assert!(nft_gate(NatCall::Inspect, true).is_ok());
        assert!(nft_gate(NatCall::TearDown, true).is_ok());
        // The exact document `remove_nat` passes to `TearDown`.
        assert_eq!(
            nat::deletion(Ownership::Ours).unwrap().as_deref(),
            Some("delete table inet bee_nat\n")
        );
    }

    /// 网关：真实装上 NAT、验证它确实存在，然后撤掉并验证表已消失。
    ///
    /// 这一条补的是 `sync_gateway` 的端到端路径——单元测试只比字符串，`nft` 是否接受
    /// 生成的规则集、表是否真被创建与删除，只有真的跑一次才知道。需要 root。
    #[test]
    #[ignore = "requires root and a fresh unshare --net namespace with /dev/net/tun"]
    fn gateway_installs_and_removes_the_nat_table() {
        let parent = std::env::var("BEE_TEST_PARENT_NETNS").unwrap();
        assert_ne!(
            parent,
            std::fs::read_link("/proc/self/ns/net")
                .unwrap()
                .to_string_lossy()
        );
        let deadline = || Instant::now() + super::super::TIMEOUT;
        let (resource, _file) = Resource::create(config(COEXIST), true, deadline()).unwrap();
        let table_exists = || {
            std::process::Command::new("nft")
                .args(["list", "table", nat::FAMILY, nat::TABLE])
                .output()
                .unwrap()
                .status
                .success()
        };
        assert!(
            !table_exists(),
            "the namespace starts without a bee_nat table"
        );

        let mut masquerade = BTreeSet::new();
        masquerade.insert(CidrPrefix::new("10.8.0.0".parse().unwrap(), 16).unwrap());
        resource
            .sync_gateway(true, &masquerade, deadline())
            .unwrap();
        assert!(
            table_exists(),
            "a gateway version must install the nat table"
        );
        let listing = String::from_utf8(
            std::process::Command::new("nft")
                .args(["list", "table", nat::FAMILY, nat::TABLE])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        assert!(
            listing.contains("masquerade"),
            "the installed table must carry the masquerade rule:\n{listing}"
        );
        assert!(
            listing.contains("type nat hook postrouting"),
            "masquerade is only valid in a nat chain:\n{listing}"
        );

        // 撤掉网关：表必须真的消失，否则停止后规则还在改写宿主流量。
        resource
            .sync_gateway(false, &BTreeSet::new(), deadline())
            .unwrap();
        assert!(
            !table_exists(),
            "withdrawing the gateway must delete the table"
        );
    }
}
