use std::fmt::Write as _;

pub(super) struct Command {
    pub(super) name: &'static str,
    pub(super) children: &'static [Command],
    summary: &'static str,
    arguments: &'static str,
}

const fn group(name: &'static str, summary: &'static str, children: &'static [Command]) -> Command {
    Command {
        name,
        children,
        summary,
        arguments: "<command>",
    }
}

const fn leaf(name: &'static str, arguments: &'static str, summary: &'static str) -> Command {
    Command {
        name,
        children: &[],
        summary,
        arguments,
    }
}

#[cfg(target_os = "linux")]
const READ_ONLY: &str = "[--socket PATH] [--admin-key FILE] [--json]";

static ROOT: Command = group(
    "",
    "Bee Mesh",
    &[
        #[cfg(target_os = "linux")]
        group(
            "member",
            "Run, inspect and enroll a member",
            &[
                leaf(
                    "run",
                    "[--mode host|userspace] [--policy FILE] <config-file|state-dir>",
                    "Run a foreground member (defaults to host; userspace does not open a TUN)",
                ),
                leaf("status", READ_ONLY, "Read node status"),
                leaf(
                    "stop",
                    "[--socket PATH]",
                    "Stop a member through its local control socket",
                ),
                leaf(
                    "show",
                    "[--socket PATH]",
                    "Show peers, routes and path traffic",
                ),
                leaf(
                    "stats",
                    "[--socket PATH] [--json]",
                    "Print process-lifetime counters (bee.stats.v1 with --json)",
                ),
                leaf(
                    "bench",
                    "[--socket PATH] [--json] [--channel udp4|udp6|tcp4|tcp6] <NodeID|IPv4|IPv6>",
                    "Measure throughput to one permitted member",
                ),
                leaf("connectivity", READ_ONLY, "Read local connectivity status"),
                leaf(
                    "init",
                    "<profile> <state-dir>",
                    "Create a device identity from a trusted network profile",
                ),
                leaf(
                    "discovery",
                    "[--announce] [--secret FILE] <profile> <state-dir>",
                    "Create discovery material for the pinned bootstrap",
                ),
                leaf(
                    "join",
                    "--package DIR [--bind IP:PORT|IFACE:PORT]... [--bootstrap TICKET IP:PORT]... [--local-socket] [--config-output PATH] <state-dir> | --ticket FILE --network PROFILE [--bootstrap HOST:PORT] [--bind IP:PORT|IFACE:PORT]... [--announce] [--replace-config] [--node-config | --config-output PATH] <state-dir>",
                    "Join with a package or a ticket and trusted profile; an old package still exposes its permanent certificate",
                ),
                leaf(
                    "host-config",
                    "[--tun-name NAME] [--prefix CIDR]... [--coexist-fwmark MARK/MASK@PRIO]... <output>",
                    "Write the root-owned host TUN configuration",
                ),
                group(
                    "rejoin",
                    "Renew the identity of a managed member offline",
                    &[
                        leaf(
                            "begin",
                            "<config>",
                            "Request a fresh identity for a managed member",
                        ),
                        leaf(
                            "issue",
                            "<config>",
                            "Authorize a managed member's rejoin request",
                        ),
                    ],
                ),
            ],
        ),
        #[cfg(windows)]
        group(
            "member",
            "Join and run a member",
            &[
                leaf(
                    "join",
                    "--package DIR [--config-output PATH] <state-dir>",
                    "Join with an offline member package",
                ),
                leaf(
                    "run",
                    "[--mode host|userspace] <config>",
                    "Run a foreground member (default: userspace; host requires elevation)",
                ),
                leaf(
                    "status",
                    "--socket PIPE [--admin-key FILE] [--json]",
                    "Read node status",
                ),
                leaf(
                    "stop",
                    "--socket PIPE",
                    "Stop a member through its local control pipe",
                ),
                leaf(
                    "bench",
                    "--socket PIPE [--channel udp4|udp6|tcp4|tcp6] [--json] <NODE_ID|IP>",
                    "Measure a ready member path",
                ),
            ],
        ),
        #[cfg(target_os = "linux")]
        group(
            "guest",
            "Run a guest and create guest keys",
            &[
                leaf(
                    "run",
                    "[--policy FILE] <config>",
                    "Run a guest from its configuration",
                ),
                leaf(
                    "key-create",
                    "<network-id> <path>",
                    "Create a guest identity for a network",
                ),
            ],
        ),
        #[cfg(target_os = "linux")]
        group(
            "network",
            "Create a network or provision a network profile",
            &[
                leaf(
                    "create",
                    "--name NAME [--cidr CIDR]... <absolute-output-directory>",
                    "Create a network with up to four pools (defaults to a random IPv6 ULA /48)",
                ),
                leaf(
                    "profile",
                    "--authority FILE --bootstrap-public HEX --bootstrap-ticket FILE --bind IP:PORT|IFACE:PORT... --endpoint HOST:PORT... [--dht-bootstrap ROUTER]... [--alias NAME] <output>",
                    "Write a trusted network profile (1–4 binds, IP:PORT or IFACE:PORT; up to 4 endpoints and 8 DHT routers)",
                ),
                group(
                    "member",
                    "Create and refresh offline member packages",
                    &[
                        leaf(
                            "add",
                            "--network DIR --public HEX [--address IP] [--relay] [--no-data] [--valid-seconds SECONDS] [--out DIR]",
                            "Issue a member package and mutual allow ACLs; an old package still grants its permanent certificate",
                        ),
                        leaf(
                            "refresh",
                            "--network DIR --public HEX --out DIR",
                            "Refresh an earlier member's package after adding members; --out must be a new directory",
                        ),
                    ],
                ),
            ],
        ),
        #[cfg(any(target_os = "linux", windows))]
        group(
            "identity",
            "Create and inspect identities",
            &[
                leaf(
                    "create",
                    "<path>",
                    "Create a local identity without exporting its private key",
                ),
                leaf(
                    "show",
                    "<path>",
                    "Show an identity's public key and identifiers",
                ),
            ],
        ),
        #[cfg(target_os = "linux")]
        group(
            "ticket",
            "Issue membership tickets",
            &[leaf(
                "issue",
                "<config.toml> | bee ticket issue --authority FILE --network HEX --public HEX --out FILE [--revision N] [--valid-seconds 1..3600] [--relay] [--no-data] [--revoked]",
                "Issue a membership ticket for a device's public key",
            )],
        ),
        #[cfg(target_os = "linux")]
        group(
            "peering",
            "Prepare cross-network peering material",
            &[
                leaf(
                    "declaration",
                    "--signer FILE --local-network HEX --remote-network HEX --remote-root HEX --generation N --version N --purpose publisher-to-recipient|recipient-to-publisher --valid-seconds N --credential-issuer HEX... --source CIDR... --destination CIDR... --out FILE",
                    "签发本网跨网声明，输出声明摘要",
                ),
                leaf(
                    "observation",
                    "--local-network HEX --remote-network HEX (--remote-root HEX | --local-root HEX) --audience HEX --purpose publisher-to-recipient|recipient-to-publisher --declaration-file FILE --state-file FILE --out FILE [--initialize | --clear-denial] [--socket FILE] [--json]",
                    "验证本网导出或对端导入声明并持久化观察记录",
                ),
                leaf(
                    "approve",
                    "--local-network HEX --remote-network HEX (--remote-root HEX | --local-root HEX) --audience HEX --purpose publisher-to-recipient|recipient-to-publisher --declaration-file FILE --declaration HEX --observations-file FILE --signer FILE --admin-key FILE [--expected-op HEX] [--proof HEX] [--socket FILE] [--wait] [--timeout MS] [--json]",
                    "通过本地治理批准已观察的导出或导入声明",
                ),
                leaf(
                    "transit-approve",
                    "--local-network HEX --remote-network HEX --local-root HEX --audience HEX --purpose publisher-to-recipient|recipient-to-publisher --declaration-file FILE --declaration HEX --observations-file FILE --source CIDR --destination CIDR --revision N --signer FILE --admin-key FILE [--expected-op HEX] [--proof HEX] [--socket FILE] [--wait] [--timeout MS] [--json]",
                    "批准本网声明范围内的一对过境地址段",
                ),
                leaf(
                    "transit-issue",
                    "--local-network HEX --remote-network HEX --local-root HEX --audience HEX --purpose publisher-to-recipient|recipient-to-publisher --declaration-file FILE --declaration HEX --source CIDR --destination CIDR --revision N --holder NODE_ID --out FILE --admin-key FILE [--socket FILE] [--key KEY] [--json]",
                    "向本网治理节点申请已批准的过境许可并保存到新文件",
                ),
                leaf(
                    "transit-revoke",
                    "--local-network HEX --remote-network HEX --local-root HEX --audience HEX --purpose publisher-to-recipient|recipient-to-publisher --declaration-file FILE --declaration HEX --source CIDR --destination CIDR --revision N --expected-op HEX --signer FILE --admin-key FILE [--proof HEX] [--socket FILE] [--wait] [--timeout MS] [--json]",
                    "撤销指定修订号的过境批准",
                ),
                leaf(
                    "expectation",
                    "--remote-network HEX --local-network HEX --audience HEX --declaration HEX --subject HEX --issuer HEX --generation N --version N --purpose publisher-to-recipient|recipient-to-publisher --out FILE",
                    "Write a grant expectation file from an approved declaration",
                ),
                leaf(
                    "grant",
                    "--issuer FILE --local-network HEX --remote-network HEX --audience HEX --declaration HEX --subject HEX --generation N --version N --ticket-revision N --sequence N --valid-seconds 1..300 --purpose publisher-to-recipient|recipient-to-publisher --address IP:GEN:EXPIRES [--address IP:GEN:EXPIRES] --out FILE",
                    "Sign this node's member grant (verify issuer authorization and address leases first)",
                ),
            ],
        ),
        #[cfg(target_os = "linux")]
        group(
            "admin",
            "Manage a running member and network governance",
            &[
                group(
                    "node",
                    "Inspect and control the local node",
                    &[
                        leaf("peers", "", "List local peers"),
                        leaf("paths", "", "List active paths"),
                        leaf("disconnect", "<NODE>", "Disconnect a peer"),
                        leaf("stop", "", "Stop the node through typed management RPC"),
                    ],
                ),
                group(
                    "config",
                    "Inspect and reload node configuration",
                    &[
                        leaf("get", "", "Read the current configuration"),
                        leaf(
                            "validate",
                            "[--base-generation N] <PATCH>",
                            "Validate a TOML configuration patch",
                        ),
                        leaf(
                            "reload",
                            "[--base-generation N] [--durable] <PATCH>",
                            "Apply a TOML configuration patch",
                        ),
                        leaf(
                            "reload-status",
                            "<ID>",
                            "Read the state of a configuration reload",
                        ),
                    ],
                ),
                group(
                    "governance",
                    "Inspect governance state and operations",
                    &[
                        leaf("head", "", "Read the current governance head"),
                        leaf("commits", "", "List governance commits"),
                        leaf(
                            "grant-capability",
                            "--signer FILE --principal HEX --mask N (--scope-network | --scope-resource HEX) [--not-before SECS] [--expires SECS|never] [--proof OP_ID] [--wait [--timeout MS]]",
                            "Grant a principal a capability",
                        ),
                        leaf(
                            "revoke-capability",
                            "--signer FILE --capability HEX [--proof OP_ID] [--wait [--timeout MS]]",
                            "Revoke a capability by grant OpId",
                        ),
                        leaf(
                            "op-status",
                            "<OP_ID>",
                            "Read the status of a governance operation",
                        ),
                        leaf(
                            "wait",
                            "[--timeout MS] [--require-materialized] <OP_ID>",
                            "Wait for a governance operation to commit",
                        ),
                        leaf(
                            "epoch-inspect",
                            "<STATE_FILE> [--backup-dir DIR] [--json]",
                            "Offline: report an epoch-bound governance store",
                        ),
                        leaf(
                            "epoch-export",
                            "<STATE_FILE> [--realm HEX] [--output FILE] [--json]",
                            "Offline: export declarations from a latched store",
                        ),
                        leaf(
                            "epoch-plan",
                            "<STATE_FILE> --backup-dir DIR --epoch N [--json]",
                            "Offline: list the files a rotation would drop",
                        ),
                        leaf(
                            "epoch-backup",
                            "<STATE_FILE> --backup-dir DIR [--json]",
                            "Offline: copy the rotation's files and verify each by SHA-256",
                        ),
                        leaf(
                            "epoch-apply",
                            "<STATE_FILE> --backup-dir DIR --epoch N --confirm rotate-epoch [--force-reason REASON] [--json]",
                            "Offline: drop verified epoch-bound files for a new epoch",
                        ),
                    ],
                ),
                group(
                    "member",
                    "List and manage member grants",
                    &[
                        leaf("list", "", "List members"),
                        leaf(
                            "add",
                            "--node-id HEX [--relay] [--data] [--expires UNIX_SECONDS|permanent]",
                            "Grant membership",
                        ),
                        leaf("remove", "--node-id HEX", "Revoke membership"),
                    ],
                ),
                group(
                    "guest",
                    "Manage guest authorization and export proofs",
                    &[
                        leaf(
                            "grants",
                            "--resource HEX [--limit N] [--cursor TOKEN]",
                            "Read one page of guest grant declarations; requires resource-level MANAGE_ACL",
                        ),
                        leaf(
                            "bindings",
                            "--resource HEX",
                            "Read installed local guest bindings; requires resource-level MANAGE_ACL",
                        ),
                        leaf(
                            "resource",
                            "--guest HEX --service HEX",
                            "Derive a Guest local resource ID",
                        ),
                        leaf(
                            "policy-put",
                            "[--key KEY] <service|epoch|local> <FILE>",
                            "Publish a service or guest policy from a JSON object",
                        ),
                        leaf(
                            "grant",
                            "[--key KEY] <FILE>",
                            "Publish a guest grant from a JSON object",
                        ),
                        leaf(
                            "revoke",
                            "[--key KEY] <grant|guest> <TARGET>",
                            "Revoke a guest grant or identity",
                        ),
                        leaf(
                            "prepare-addresses",
                            "--grant HEX --index N",
                            "Prepare addresses for a guest capability",
                        ),
                        leaf(
                            "bundle",
                            "--grant HEX --index N [--output FILE]",
                            "Read an existing capability proof without allocating addresses",
                        ),
                    ],
                ),
                group(
                    "firewall",
                    "管理跨网防火墙规则",
                    &[
                        leaf("list", "", "列出已提交的防火墙规则"),
                        leaf(
                            "set",
                            "--context HEX (--new-rule | --rule ID --expected-op OP_ID) --direction local-to-remote|remote-to-local --source CIDR --destination CIDR --protocol tcp|udp|icmp --effect allow|deny --priority N (--permanent | --ttl SECONDS) [--source-ports RANGE] [--destination-ports RANGE] --signer FILE",
                            "提交防火墙规则",
                        ),
                        leaf(
                            "remove",
                            "--context HEX --rule ID --expected-op OP_ID --signer FILE",
                            "删除防火墙规则",
                        ),
                    ],
                ),
                group(
                    "acl",
                    "Inspect and manage access control rules",
                    &[
                        leaf("list", "", "List access control rules"),
                        leaf(
                            "evaluate",
                            "<SUBJECT> <RESOURCE>",
                            "Evaluate node access to a resource",
                        ),
                        leaf(
                            "put",
                            "--rule ID --subject HEX --resource ID --effect allow|deny",
                            "Set a node access rule",
                        ),
                        leaf(
                            "put-packet",
                            "--rule ID --priority N --src SELECTOR --dst SELECTOR --proto PROTO --effect allow|deny [--src-ports RANGE] [--dst-ports RANGE]",
                            "Set a packet access rule (selectors: any, a CIDR, or node:HEX)",
                        ),
                        leaf(
                            "remove",
                            "--rule ID [--expected OP_ID]",
                            "Remove a node access rule",
                        ),
                        leaf(
                            "remove-packet",
                            "--rule ID [--expected OP_ID]",
                            "Remove a packet access rule",
                        ),
                    ],
                ),
                group(
                    "ipam",
                    "Inspect and manage pools and address claims",
                    &[
                        leaf("pools", "", "List address pools"),
                        leaf("addresses", "", "List addresses"),
                        leaf("claims", "", "List address claims"),
                        leaf(
                            "set-pool",
                            "--pool ID --cidr CIDR [--kind member|guest] --lease-secs N",
                            "Set an address pool",
                        ),
                        leaf(
                            "reserve",
                            "--claim ID --pool ID --node-id HEX --address IP [--generation N]",
                            "Reserve an address",
                        ),
                        leaf("release", "--claim ID", "Release an address claim"),
                    ],
                ),
                group(
                    "connectivity",
                    "Manage governance policies and local connectivity settings",
                    &[
                        leaf("list", "", "List declared connectivity policies"),
                        leaf(
                            "set",
                            "--node-id HEX --mapping true|false --dht off|lookup|announce",
                            "Set a member's connectivity policy",
                        ),
                        leaf(
                            "mapping-set",
                            "--enabled true|false [--local-addr IP --gateway-addr IP --interface NAME] [--base-generation N] [--key KEY]",
                            "Change this node's runtime port mapping",
                        ),
                        leaf(
                            "dht-set",
                            "--mode off|lookup|announce [--base-generation N] [--key KEY] [BOOTSTRAP ...]",
                            "Replace this node's runtime DHT mode and host:port bootstrap list",
                        ),
                        leaf(
                            "seeds-replace",
                            "--base-generation N [--key KEY] NODE_ID ...",
                            "Replace this node's runtime subset of pinned seeds",
                        ),
                    ],
                ),
                group(
                    "network",
                    "Export, plan and apply network declarations",
                    &[
                        leaf(
                            "export",
                            "[--output FILE]",
                            "Export the current network declarations",
                        ),
                        leaf(
                            "plan",
                            "<FILE>",
                            "Plan changes from desired network declarations",
                        ),
                        leaf(
                            "apply",
                            "<FILE>",
                            "Apply changes from desired network declarations",
                        ),
                    ],
                ),
                group(
                    "audit",
                    "Inspect the management audit log",
                    &[leaf(
                        "list",
                        "[--after-seq N] [--limit N] [--cursor TOKEN]",
                        "Read one page of audit events; requires network-wide DELEGATE_ADMIN",
                    )],
                ),
                group(
                    "tickets",
                    "Inspect, admit, sign and revoke membership tickets",
                    &[
                        leaf(
                            "inspect",
                            "<FILE>",
                            "Inspect and verify a binary TCKT ticket",
                        ),
                        leaf(
                            "admit",
                            "<FILE> --subject-proof FILE [--key KEY]",
                            "Admit a binary TCKT ticket with its subject's 64-byte signature",
                        ),
                        leaf(
                            "issue",
                            "--authority-ref HEX --network HEX --subject HEX --revision N --valid-from SECONDS --expires SECONDS [--relay] [--data] [--key KEY]",
                            "Sign a ticket using the node's configured Authority",
                        ),
                        leaf(
                            "revoke",
                            "--authority-ref HEX --network HEX --subject HEX --revision N --valid-from SECONDS --expires SECONDS [--key KEY]",
                            "Sign a revocation ticket using the node's configured Authority",
                        ),
                    ],
                ),
                group(
                    "rejoin",
                    "Start and complete a fresh-identity rejoin on the running member",
                    &[
                        leaf(
                            "prepare",
                            "[--checkpoint-id HEX] [--key KEY]",
                            "Create a live rejoin session and return its signed request",
                        ),
                        leaf(
                            "import",
                            "<FILE> --rejoin-id HEX [--key KEY]",
                            "Import an RJNB hex line into the original live rejoin session",
                        ),
                    ],
                ),
                group(
                    "requests",
                    "Look up durable management write outcomes",
                    &[leaf(
                        "get",
                        "--method METHOD --key KEY --params FILE",
                        "Read a request outcome given its original JSON parameters",
                    )],
                ),
                group(
                    "bench",
                    "Start and inspect a node-managed benchmark",
                    &[
                        leaf(
                            "start",
                            "<TARGET> [--channel udp4|udp6|tcp4|tcp6] [--key KEY]",
                            "Request a benchmark for a NodeID or literal IP address",
                        ),
                        leaf("status", "<RUN_ID>", "Read one benchmark snapshot"),
                    ],
                ),
                group(
                    "observability",
                    "Read local observations",
                    &[leaf(
                        "nodes",
                        "[--limit N] [--cursor TOKEN]",
                        "Read one page of locally known nodes",
                    )],
                ),
            ],
        ),
        #[cfg(any(target_os = "linux", feature = "test-harness"))]
        group(
            "tools",
            "Low-level commands and optional local test tools",
            &[
                #[cfg(target_os = "linux")]
                leaf(
                    "control",
                    "<socket> <command-json>",
                    "Submit a local control command (exit 3 rejected, 4 result unknown)",
                ),
                #[cfg(all(target_os = "linux", feature = "test-harness"))]
                leaf(
                    "fixture",
                    "<dir> <count>",
                    "Create local test identities (2 to 4 nodes)",
                ),
                #[cfg(feature = "test-harness")]
                leaf(
                    "scenario",
                    "[--json] <scenario|all>",
                    "Run a local loopback scenario or all scenarios",
                ),
            ],
        ),
        leaf("version", "[--verbose] [--json]", "查看版本及构建信息"),
    ],
);

pub(super) struct Resolved<'a> {
    pub(super) entry: &'static Command,
    pub(super) domain: &'static str,
    pub(super) tail: &'a [String],
    parent: &'static str,
}

impl Resolved<'_> {
    pub(super) fn path(&self) -> String {
        let mut path = String::from("bee");
        for part in [self.domain, self.parent, self.entry.name] {
            if !part.is_empty() && (part != self.domain || path == "bee") {
                let _ = write!(path, " {part}");
            }
        }
        path
    }
}

pub(super) fn resolve(mut args: &[String], wants_help: bool) -> Option<Resolved<'_>> {
    let mut current = Resolved {
        entry: &ROOT,
        domain: "",
        parent: "",
        tail: args,
    };
    while !current.entry.children.is_empty() {
        let Some((word, rest)) = args.split_first() else {
            break;
        };
        if wants_help && matches!(word.as_str(), "-h" | "--help") {
            args = rest;
            continue;
        }
        // Only these connection options may precede the admin domain or action. Actual
        // option validation is still performed by the typed management client.
        if current.domain == "admin" {
            match word.as_str() {
                "--json" => {
                    args = rest;
                    continue;
                }
                "--socket" | "--admin-key" => {
                    args = rest.get(1..)?;
                    continue;
                }
                _ => {}
            }
        }
        let child = current
            .entry
            .children
            .iter()
            .find(|entry| entry.name == word)?;
        if current.domain.is_empty() {
            current.domain = child.name;
        } else if current.entry.name != current.domain {
            current.parent = current.entry.name;
        }
        current.entry = child;
        args = rest;
    }
    current.tail = args;
    Some(current)
}

pub(super) fn print(command: &Resolved<'_>) {
    let Command {
        name,
        children,
        summary,
        arguments,
    } = command.entry;
    let path = command.path();
    println!("Bee Mesh\n\nUsage:");
    if arguments.is_empty() {
        println!("  {path}");
    } else {
        println!("  {path} {arguments}");
    }
    if !name.is_empty() {
        println!("\n{summary}.");
    }
    if !children.is_empty() {
        println!("\nCommands:");
        for child in *children {
            println!("  {:<16} {}", child.name, child.summary);
        }
    }
    println!("\nOptions:\n  -h, --help       Show help for this command");
    if name.is_empty() {
        println!("  -V, --version    显示版本号");
    }
    #[cfg(target_os = "linux")]
    if command.domain == "admin"
        || command.domain == "member" && matches!(*name, "status" | "connectivity")
    {
        println!(
            "  --socket PATH    Socket override (defaults to /run/bee/home/admin.sock with\n                   --admin-key, /run/bee/home/member.sock otherwise)\n  --admin-key FILE Authenticate with this admin identity\n  --json           Emit machine-readable JSON"
        );
    }
    if path == "bee ticket issue" {
        println!("\n--valid-seconds is a duration of 1–3600 seconds; omitted means no expiry.");
    } else if path == "bee network member refresh" {
        println!(
            "\nUse this after other members were added, so an earlier member learns about them.\n--out must be a new directory; an existing directory fails with File exists."
        );
    } else if path == "bee admin member add" {
        println!(
            "\n--expires is a Unix timestamp in seconds or permanent; omitted means permanent."
        );
    }
    if command.domain == "admin" {
        println!(
            "\nThree key files appear in admin commands:\n  --authority FILE  Signs membership tickets (network creation and admission)\n  --signer FILE     Signs governance operations (membership, ACL, IPAM changes)\n  --admin-key FILE  Authenticates to a running member's admin socket\nGovernance writes require --signer FILE, matching --admin-key if supplied.\nDelegated signers require --proof OP_ID. Use --wait [--timeout MS] to wait for a commit."
        );
    }
    #[cfg(target_os = "linux")]
    if command.domain == "admin" && *name == "grant-capability" {
        use bee_core::management::{
            ALLOCATE_ADDRESSES, DELEGATE_ADMIN, MANAGE_ACL, MANAGE_IP_POOLS, MANAGE_MEMBERS,
            MANAGE_PEERING, PUBLISH_SERVICES,
        };
        println!(
            "\nPrincipal is a principal ID, not a NodeID. Times are Unix seconds; not-before defaults to now, expires to never.\nMask bits (combine by addition or bitwise OR):\n  MANAGE_MEMBERS {MANAGE_MEMBERS}\n  MANAGE_ACL {MANAGE_ACL}\n  ALLOCATE_ADDRESSES {ALLOCATE_ADDRESSES}\n  MANAGE_IP_POOLS {MANAGE_IP_POOLS}\n  PUBLISH_SERVICES {PUBLISH_SERVICES}\n  MANAGE_PEERING {MANAGE_PEERING}\n  DELEGATE_ADMIN {DELEGATE_ADMIN}"
        );
    }
    #[cfg(target_os = "linux")]
    if command.domain == "member" {
        match *name {
            "run" => println!(
                "\nAn absolute, owner-only (0700) state directory selects member.toml inside it. Pass custom configuration files directly.\n\nModes:\n  host       Open a TUN in the current network namespace. Requires CAP_NET_ADMIN and access to /dev/net/tun.\n  userspace  Run without a TUN or kernel routes.\n\nBoth modes stop through the local control socket or on SIGINT/SIGTERM."
            ),
            "join" => println!(
                "  --package DIR          Use absolute package and state paths. Options between DIR and <state-dir> may appear in any order. Creates member.toml in the private (0700) state directory by default.\n  --bind IP:PORT|IFACE:PORT  Repeat up to four times for local listeners.\n  --bootstrap TICKET IP:PORT  With a package, repeat for up to four absolute ticket paths and four distinct literal endpoints per ticket.\n  --local-socket         With a package, use member.sock inside the state directory.\n  --replace-config       Ticket mode only. Save the old configuration as <name>.previous\n  --node-config          Write node.toml instead of member.toml\n  --config-output PATH   Write to this absolute, canonical file path instead; its parent\n                         must be a real directory owned by you with no group or other access.\n                         Mutually exclusive with --node-config; does not change service configuration."
            ),
            "bench" => print!("{}", crate::bench_cli::help_details()),
            _ => {}
        }
    }
    #[cfg(feature = "test-harness")]
    if command.domain == "tools" && *name == "scenario" {
        println!(
            "\nScenarios: {}",
            bee_node::experiment::SCENARIOS.join(", ")
        );
    }
}
