//! Explicitly owned Linux lab only. MappingInfo is a supplied fixture fact; SDK kernel monitoring,
//! unchanged DHT replies and wire PUTs are real. This pauses the production lookup before PUT
//! registration, not an SDK queued-token barrier; SDK per-dispatch tests cover that other layer.
use super::super::BindingFence;
use super::*;
use std::{
    fs::{self, File},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    process::Command,
};

fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(code))
    }
}

fn ip(args: &[&str]) -> Result<String> {
    let output = Command::new("timeout")
        .args(["--signal=TERM", "--kill-after=1s", "5s", "ip"])
        .args(args)
        .output()?;
    require(output.status.success(), "BINDING_FIXTURE_IP_FAILED")?;
    String::from_utf8(output.stdout).map_err(|_| Error::Invalid("BINDING_FIXTURE_IP_UTF8"))
}

fn owned_namespace() -> Result<(File, File, File)> {
    // SAFETY: geteuid has no arguments or side effects.
    require(unsafe { libc::geteuid() } == 0, "BINDING_FIXTURE_EUID")?;
    let rows = fs::read_to_string("/proc/self/uid_map")?
        .lines()
        .map(|row| {
            row.split_whitespace()
                .map(str::parse::<u64>)
                .collect::<std::result::Result<Vec<_>, _>>()
        })
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| Error::Invalid("BINDING_FIXTURE_UID_MAP"))?;
    require(rows == vec![vec![0, 1000, 1]], "BINDING_FIXTURE_UID_MAP")?;
    let net = File::open("/proc/self/ns/net")?;
    let user = File::open("/proc/self/ns/user")?;
    // SAFETY: NS_GET_USERNS takes a live netns FD and returns one newly owned descriptor.
    let descriptor = unsafe { libc::ioctl(net.as_raw_fd(), 0xb701 as libc::c_ulong) };
    require(descriptor >= 0, "BINDING_FIXTURE_NETNS_OWNER")?;
    // SAFETY: the successful ioctl transfers exactly one descriptor to this owner.
    let owner = File::from(unsafe { OwnedFd::from_raw_fd(descriptor) });
    require(
        owner.metadata()?.ino() == user.metadata()?.ino(),
        "BINDING_FIXTURE_NETNS_OWNER",
    )?;
    let devices = fs::read_to_string("/proc/net/dev")?;
    let interfaces: Vec<_> = devices
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
        .collect();
    require(interfaces == ["lo"], "BINDING_FIXTURE_NOT_LOOPBACK_ONLY")?;
    let flags = fs::read_to_string("/sys/class/net/lo/flags")?;
    let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)
        .map_err(|_| Error::Invalid("BINDING_FIXTURE_LO_FLAGS"))?;
    require(flags & 1 != 0, "BINDING_FIXTURE_LO_DOWN")?;
    let rules = ip(&["-4", "rule", "show"])?;
    let rows: Vec<_> = rules
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .collect();
    require(
        rows == vec![
            vec!["0:", "from", "all", "lookup", "local"],
            vec!["32766:", "from", "all", "lookup", "main"],
            vec!["32767:", "from", "all", "lookup", "default"],
        ],
        "BINDING_FIXTURE_NONCANONICAL_START",
    )?;
    Ok((net, user, owner))
}

/// Only this fixed rule is ever changed; the priority-zero loopback route remains untouched.
struct OwnedRule {
    installed: bool,
}
impl OwnedRule {
    fn add(&mut self) -> Result<()> {
        // Even a killed command may already have installed our uniquely reserved rule.
        self.installed = true;
        ip(&[
            "-4", "rule", "add", "priority", "32001", "from", "all", "lookup", "main",
        ])?;
        Ok(())
    }
    fn remove(&mut self) -> Result<()> {
        if self.installed {
            ip(&[
                "-4", "rule", "del", "priority", "32001", "from", "all", "lookup", "main",
            ])?;
            self.installed = false;
        }
        Ok(())
    }
}
impl Drop for OwnedRule {
    fn drop(&mut self) {
        if self.remove().is_err() {
            eprintln!("BINDING_FIXTURE_RULE_CLEANUP_FAILED");
        }
    }
}

fn pump_live(
    runtime: &tokio::runtime::Runtime,
    router: &mut ObservedRouter,
    duration: Duration,
) -> Result<()> {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        runtime.block_on(async { tokio::time::sleep(Duration::from_millis(2)).await });
        router.pump_for(Duration::from_millis(2))?;
    }
    Ok(())
}

fn cycle_live(
    runtime: &tokio::runtime::Runtime,
    router: &mut ObservedRouter,
    node: &Node,
) -> Result<()> {
    let discovery = node.discovery.as_ref().ok_or(Error::Connectivity(
        bee_core::ConnectivityError::DiscoveryDisabled,
    ))?;
    let before = discovery.test_batches().unwrap_or(0);
    discovery.test_cycle();
    let deadline = Instant::now() + Duration::from_secs(15);
    while discovery.test_batches().unwrap_or(0) <= before {
        require(Instant::now() < deadline, "BINDING_FIXTURE_CYCLE_TIMEOUT")?;
        pump_live(runtime, router, Duration::from_millis(5))?;
    }
    pump_live(runtime, router, Duration::from_millis(1_200))
}

fn wait_binding(
    runtime: &tokio::runtime::Runtime,
    router: &mut ObservedRouter,
    fence: &BindingFence,
    accept: impl Fn(portmapper::BindingState) -> bool,
) -> Result<portmapper::BindingState> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        pump_live(runtime, router, Duration::from_millis(5))?;
        let state = *fence.reader.borrow();
        require(
            fence.reader.has_changed().is_ok(),
            "BINDING_FIXTURE_MONITOR_CLOSED",
        )?;
        if accept(state) {
            return Ok(state);
        }
        require(Instant::now() < deadline, "BINDING_FIXTURE_EVENT_TIMEOUT")?;
    }
}

#[test]
#[ignore = "requires an outer owned user/net namespace: uid_map 0->1000/1, euid0, lo up, canonical IPv4 rules"]
fn owned_kernel_rule_invalidation_fences_frozen_node_announcements() -> Result<()> {
    let _owned = owned_namespace()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scratch = Scratch::new()?;
    let testnet = mainline::Testnet::builder(1).build()?;
    let server = testnet.bootstrap[0]
        .parse()
        .expect("literal loopback router");
    let mut router = ObservedRouter::new(server)?;
    let (a, b) = (Identity::generate()?, Identity::generate()?);
    let key = protected_key(&scratch, network_id(&a.public()))?;
    let seed = b.id();
    let mut nodes = pair(a, b)?;
    let node = &mut nodes[0];
    let own = mesh_addr(node)?;
    let mut rule = OwnedRule { installed: false };
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
        let answer = crate::connectivity::mapping::injected_discovery_watch(node, &runtime)?;
        crate::connectivity::mapping::tests::announced(
            &answer,
            own,
            own,
            Some(Duration::from_secs(120)),
        );
        node.poll(crate::experiment::WALL, 0)?;
        node.enable_discovery(
            announcing_config(&scratch, seed, vec![router.address()?]),
            runtime.handle(),
        )?;
        cycle_live(&runtime, &mut router, node)?;
        node.poll(crate::experiment::WALL, 0)?;
        for _ in 0..2 {
            cycle_live(&runtime, &mut router, node)?;
            if router.puts > 0 {
                break;
            }
        }
        require(router.puts > 0, "BINDING_FIXTURE_POSITIVE_PUT_MISSING")?;
        let original = node
            .port_mapping_observation()
            .ok_or(Error::Invalid("BINDING_FIXTURE_NO_MAPPING"))?;
        assert_eq!(
            original.reachable,
            crate::connectivity::mapping::Reachability::Unknown
        );
        let (entered, release) = pause_next_lookup(node);
        // Re-offer a genuine new fixture notification after pause_next_lookup's control wake.
        crate::connectivity::mapping::tests::announced(
            &answer,
            own,
            own,
            Some(Duration::from_secs(120)),
        );
        node.poll(crate::experiment::WALL, 0)?;
        let (reader, expected_revision) = node
            .port_mapping
            .as_ref()
            .expect("real owner")
            .announcement_binding()
            .ok_or(Error::Invalid("BINDING_FIXTURE_NO_READER"))?;
        let old = BindingFence {
            reader,
            expected_revision,
            native: None,
            _source: None,
            socket: None,
            policy: None,
        };
        assert!(old.current());
        let permit_epoch = node
            .discovery
            .as_ref()
            .expect("worker")
            .permit_epoch
            .load(std::sync::atomic::Ordering::Acquire);
        node.discovery.as_ref().expect("worker").test_cycle();
        entered
            .recv_timeout(Duration::from_secs(15))
            .expect("production lookup registered");
        let puts = router.puts;
        rule.add()?;
        wait_binding(&runtime, &mut router, &old, |state| {
            state.revision != expected_revision && !state.valid
        })?;
        assert!(!old.current());
        assert!(
            node.port_mapping_observation().is_none(),
            "live getter rejects without a Node tick"
        );
        assert_eq!(
            node.discovery
                .as_ref()
                .expect("worker")
                .permit_epoch
                .load(std::sync::atomic::Ordering::Acquire),
            permit_epoch,
            "the Node has not polled or revoked the independent permit epoch"
        );
        let responses = router.responses;
        release.send(()).expect("lookup still parked");
        cycle_live(&runtime, &mut router, node)?;
        cycle_live(&runtime, &mut router, node)?;
        assert!(
            router.responses > responses,
            "real DHT responses must continue after the event"
        );
        assert_eq!(
            router.puts, puts,
            "frozen Node emitted a new PUT after live invalidation"
        );
        // An independent real read proves loopback DHT still works; no fixture code sends a PUT.
        let found = runtime.block_on(async {
            tokio::task::spawn_blocking(move || -> Result<Vec<SocketAddrV4>> {
                let healthy = dht_client(&[server])?;
                let found = healthy.lookup(key);
                let closed = healthy.close();
                let found = found?;
                closed?;
                Ok(found)
            })
            .await
            .map_err(|_| Error::Invalid("BINDING_FIXTURE_HEALTH_JOIN"))?
        })?;
        assert!(
            found.contains(&own),
            "the pre-event DHT record remains reachable"
        );
        rule.remove()?;
        // The unsupported rule dump may have latched MAX. Neither deletion nor fresh validation
        // may revive this reader/approval; recovery explicitly replaces the stopped SDK owner.
        cycle_live(&runtime, &mut router, node)?;
        assert!(
            !old.current(),
            "kernel recovery cannot revive the old approval"
        );
        assert_eq!(router.puts, puts, "recovery alone revived the old approval");
        runtime.block_on(node.disable_port_mapping())?;
        let fresh_answer = crate::connectivity::mapping::injected_discovery_watch(node, &runtime)?;
        assert!(
            old.reader.has_changed().is_err(),
            "non-owner readers must not retain the old service"
        );
        crate::connectivity::mapping::tests::announced(
            &fresh_answer,
            own,
            own,
            Some(Duration::from_secs(120)),
        );
        node.poll(crate::experiment::WALL, 0)?;
        let fresh = node
            .port_mapping_observation()
            .ok_or(Error::Invalid("BINDING_FIXTURE_FRESH_MAPPING_MISSING"))?;
        assert!(fresh.generation > original.generation);
        let (reader, expected_revision) = node
            .port_mapping
            .as_ref()
            .expect("real owner")
            .announcement_binding()
            .ok_or(Error::Invalid("BINDING_FIXTURE_FRESH_READER_MISSING"))?;
        let fresh = BindingFence {
            reader,
            expected_revision,
            native: None,
            _source: None,
            socket: None,
            policy: None,
        };
        assert!(fresh.current());
        assert!(!old.current());
        for _ in 0..2 {
            cycle_live(&runtime, &mut router, node)?;
            if router.puts > puts {
                break;
            }
        }
        assert!(
            router.puts > puts,
            "fresh mapping generation never produced a real PUT"
        );
        Ok(())
    }));
    // All paths, including assertion unwinding, try our one rule removal and both production stops.
    // SIGKILL is outside Rust cleanup; the outer runner owns and destroys the entire namespace.
    let removed = rule.remove();
    let discovery_stopped = runtime.block_on(node.disable_discovery());
    let mapping_stopped = runtime.block_on(node.disable_port_mapping());
    match outcome {
        Ok(result) => result?,
        Err(panic) => std::panic::resume_unwind(panic),
    }
    removed?;
    discovery_stopped?;
    mapping_stopped?;
    Ok(())
}
