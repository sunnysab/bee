#!/usr/bin/env python3
"""在隔离的 Linux 网络中验证动态跨网代发、故障切换和撤销。"""

import argparse
import errno
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import statistics
import subprocess as sp
import tempfile
import time

SOURCE, RELAY, DEST = range(3)
MEMBERS = (SOURCE, RELAY, DEST)
AUTHORITIES = (SOURCE, DEST)
AUDIENCE = "03" * 32


def report(event, **values):
    print(json.dumps(dict(event=event, **values)), flush=True)


def run(*args):
    return sp.run(args, check=True, stdout=sp.PIPE, timeout=7).stdout


def authority(i):
    return DEST if i == DEST else SOURCE


def prefix(i):
    return "10.96.0.0/24" if i == DEST else "10.95.0.0/24"


def addr(i):
    return ("10.95.0.1", "10.95.0.2", "10.96.0.1")[i]


def outer(i):
    return f"192.0.2.{11+i}"


def endpoint(i):
    return outer(i) + ":51820"


def stop(process):
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(3)
    except sp.TimeoutExpired:
        process.kill()
        process.wait()


@contextmanager
def network(owners, i):
    # 只切换本工具线程。创建的 TCP 套接字始终属于对应成员的网络。
    with open("/proc/self/ns/net", "rb") as original, open(
        f"/proc/{owners[i].pid}/ns/net", "rb"
    ) as target:
        os.setns(target.fileno(), os.CLONE_NEWNET)
        try:
            yield
        finally:
            os.setns(original.fileno(), os.CLONE_NEWNET)


def topology(processes):
    run("ip", "link", "set", "lo", "up")
    run("ip", "link", "add", "sw", "type", "bridge")
    run("ip", "link", "set", "sw", "up")
    owners = []
    for i in MEMBERS:
        owner = sp.Popen(["unshare", "--net", "--", "sleep", "90"])
        processes.append(owner)
        owners.append(owner)
        deadline = time.monotonic() + 2
        while os.path.samefile(f"/proc/{owner.pid}/ns/net", "/proc/self/ns/net"):
            if owner.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("MEMBER_NAMESPACE_UNAVAILABLE")
            time.sleep(0.01)
        port = f"port{i}"
        run(
            "ip",
            "link",
            "add",
            port,
            "type",
            "veth",
            "peer",
            "name",
            "eth0",
            "netns",
            str(owner.pid),
        )
        run("ip", "link", "set", port, "master", "sw", "up")
        with network(owners, i):
            run("ip", "link", "set", "lo", "up")
            run("ip", "link", "set", "eth0", "up")
            run("ip", "addr", "add", outer(i) + "/24", "dev", "eth0")
    return owners


class Lab:
    def __init__(self, bee, work, processes):
        self.bee = bee
        self.work = work
        self.processes = processes
        self.owners = topology(processes)
        self.nodes = {}
        self.members = [work / f"member{i}" for i in MEMBERS]
        self.controls = [member / "member.sock" for member in self.members]
        self.networks = [work / f"net{authority(i)}" for i in MEMBERS]
        self.signers = [directory / "authority.identity" for directory in self.networks]
        self.roots = {}
        self.ids = {}
        self.configs = {}

    def info(self, *args):
        return json.loads(run(self.bee, *args))

    def status(self, i):
        return self.info("member", "status", "--socket", self.controls[i], "--json")

    def links(self, i):
        return self.status(i)["peering"]["mappings"]

    def admin(self, i):
        return [
            "--admin-key", self.signers[i],
            "--socket", self.members[i] / "admin.sock",
            "--json",
        ]

    def wait(self, label, check, timeout=12):
        start = time.monotonic()
        while time.monotonic() - start < timeout:
            for i, p in self.nodes.items():
                if p.poll() is not None:
                    raise RuntimeError(f"MEMBER_EXITED:{i}:{p.returncode}")
            if check():
                report(label, elapsed_ms=round(1000 * (time.monotonic() - start)))
                return
            time.sleep(0.12)
        for i in self.nodes:
            if self.controls[i].is_socket():
                report("timeout", stage=label, member=i, peering=self.status(i)["peering"])
        raise RuntimeError(f"TIMEOUT:{label}")

    def launch(self, group, mode):
        for i in group:
            config = self.members[i] / "member.toml"
            config.write_text(self.configs[i])
            with network(self.owners, i), (self.members[i] / "service.log").open("ab") as log:
                p = sp.Popen(
                    [self.bee, "member", "run", "--json", "--mode", mode, config], stdout=log, stderr=log
                )
            self.nodes[i] = p
            self.processes.append(p)
        self.wait(
            mode,
            lambda: all(
                self.controls[i].is_socket()
                and (i == RELAY or (self.members[i] / "admin.sock").is_socket())
                and (mode != "userspace" or self.status(i)["address_forwarding_ready"])
                for i in group
            ),
        )

    def halt(self, i):
        p = self.nodes.pop(i)
        stop(p)
        if p.returncode:
            raise RuntimeError(f"MEMBER_STOP_FAILED:{i}:{p.returncode}")

    def sync(self, op):
        def committed():
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as ctl:
                ctl.settimeout(2)
                ctl.connect(str(self.controls[RELAY]))
                ctl.sendall(
                    json.dumps(
                        {
                            "v": 1,
                            "id": "check",
                            "method": "management.op_status",
                            "params": {"op_id": op},
                        }
                    ).encode()
                    + b"\n"
                )
                with ctl.makefile("rb") as reader:
                    return json.loads(reader.readline()).get("result", {}).get("committed")

        self.wait("relay_commit", committed)

    def enroll(self):
        for i in AUTHORITIES:
            run(
                self.bee,
                "network",
                "create",
                "--name", f"lab{i}",
                "--cidr", prefix(i),
                self.networks[i],
            )
            self.roots[i] = self.info("identity", "show", "--json", self.signers[i])
        for i in MEMBERS:
            home = self.members[i]
            home.mkdir(mode=0o700)
            run(self.bee, "identity", "create", home / "identity")
            self.ids[i] = self.info("identity", "show", "--json", home / "identity")
            run(
                self.bee,
                "network",
                "member",
                "add",
                "--network", self.networks[i],
                "--public", self.ids[i]["public"],
                "--address", addr(i),
                "--out", self.work / f"issue{i}",
                *(["--relay"] if i == RELAY else []),
            )
        # 同网所有成员都取得包含对方的治理快照。
        packages = [self.work / f"package{i}" for i in MEMBERS]
        for i in MEMBERS:
            run(
                self.bee,
                "network",
                "member",
                "refresh",
                "--network", self.networks[i],
                "--public", self.ids[i]["public"],
                "--out", packages[i],
            )
        for i in MEMBERS:
            home = self.members[i]
            bootstrap = []
            if i != DEST:
                other = RELAY if i == SOURCE else SOURCE
                bootstrap = ["--bootstrap", packages[other] / "member.tckt", endpoint(other)]
            run(
                self.bee,
                "member",
                "join",
                "--package", packages[i],
                "--bind", "eth0:51820" if self.dns_rebind and i != RELAY else endpoint(i),
                *bootstrap,
                "--local-socket",
                home,
            )
            host = home / "host.toml"
            run(
                self.bee,
                "member",
                "host-config",
                "--tun-name", "bee",
                "--prefix", prefix(SOURCE),
                "--prefix", prefix(DEST),
                host,
            )
            config = f'host_config = "{host}"\n' + (home / "member.toml").read_text()
            if i in AUTHORITIES:
                config = f"""admin_socket = "{home/'admin.sock'}"
admin_local_operator = true
admin_public_key = "{self.roots[i]['public']}"
""" + config.replace("[management]", f'[management]\nsigner_file = "{self.signers[i]}"')
            self.configs[i] = config
        self.launch(MEMBERS, "userspace")

    def configure(self):
        work = self.work
        purpose = {SOURCE: "publisher-to-recipient", DEST: "recipient-to-publisher"}
        pairs, digests, approvals = {}, {}, {}
        for i, remote in ((SOURCE, DEST), (DEST, SOURCE)):
            pairs[i] = [
                "--local-network", self.roots[i]["network"],
                "--remote-network", self.roots[remote]["network"],
            ]
            digests[i] = (
                run(
                    self.bee,
                    "peering",
                    "declaration",
                    *pairs[i],
                    "--purpose", purpose[i],
                    "--remote-root", self.roots[remote]["public"],
                    "--signer", self.signers[i],
                    "--generation", "1",
                    "--version", "1",
                    "--valid-seconds", "900",
                    "--credential-issuer", self.roots[i]["public"],
                    "--source", prefix(SOURCE),
                    "--destination", prefix(DEST),
                    "--out", work / f"decl{i}",
                )
                .decode()
                .strip()
            )

        for i, j in ((SOURCE, SOURCE), (SOURCE, DEST), (DEST, SOURCE)):
            args = [
                *pairs[i],
                "--local-root" if i == j else "--remote-root",
                self.roots[j]["public"],
                "--audience", AUDIENCE,
                "--purpose", purpose[j],
                "--declaration-file", work / f"decl{j}",
            ]
            observations = work / f"observed{i}-{j}"
            observe = [
                "peering",
                "observation",
                *args,
                "--socket", self.controls[i],
                "--state-file", self.members[i] / "state/management.state",
                "--out", observations,
                "--json",
            ]
            self.info(*observe, "--initialize")
            approvals[i, j] = [*args, "--declaration", digests[j]]
            result = self.info(
                "peering",
                "approve",
                *approvals[i, j],
                "--observations-file", observations,
                *self.admin(i),
                "--signer", self.signers[i],
                "--wait",
            )
            if not result["committed"] or not self.info(*observe)["permitted"]:
                raise RuntimeError("DECLARATION_NOT_APPROVED")

        self.issue_transit(approvals[SOURCE, SOURCE])
        self.install_links(pairs, digests, purpose)

    def issue_transit(self, approved):
        work = self.work
        self.scope = [
            *approved,
            "--source", addr(SOURCE) + "/32",
            "--destination", addr(DEST) + "/32",
            "--revision", "1",
            *self.admin(SOURCE),
        ]
        approval = self.info(
            "peering",
            "transit-approve",
            *self.scope,
            "--observations-file", work / "observed0-0",
            "--signer", self.signers[SOURCE],
            "--wait",
        )
        if not approval["committed"]:
            raise RuntimeError("TRANSIT_NOT_APPROVED")
        self.approval = approval["op_id"]
        self.sync(self.approval)
        self.halt(SOURCE)
        self.configs[SOURCE] += f"""
[peering_grants]
signer_file = "{self.signers[SOURCE]}"
initialize = true
[[peering_grants.delegations]]
declaration_file = "{work/'decl0'}"
observations_file = "{work/'observed0-0'}"
audience = "{AUDIENCE}"
"""
        self.launch([SOURCE], "userspace")
        self.permit = work / "permit"
        signed = self.info(
            "peering",
            "transit-issue",
            *self.scope,
            "--holder", self.ids[RELAY]["node"],
            "--out", self.permit,
        )
        for i in MEMBERS:
            self.halt(i)
        self.configs[SOURCE] = self.configs[SOURCE].replace(
            "initialize = true\n[[peering_grants", "initialize = false\n[[peering_grants"
        )
        self.ticket_revision = str(signed["ticket_revision"])

    def install_links(self, pairs, digests, purpose):
        work = self.work
        # 三个成员均只签发并刷新一次，使用与签发端核对过的票据修订号。
        for i in MEMBERS:
            own = authority(i)
            remote = DEST if own == SOURCE else SOURCE
            common = [
                "--subject", self.ids[i]["public"],
                "--generation", "1",
                "--version", "1",
                "--declaration", digests[own],
                "--audience", AUDIENCE,
                "--purpose", purpose[own],
            ]
            run(
                self.bee,
                "peering",
                "grant",
                *pairs[own],
                *common,
                "--issuer", self.signers[i],
                "--ticket-revision", self.ticket_revision,
                "--sequence", "1",
                "--valid-seconds", "270",
                "--address", addr(i) + ":1:18446744073709551615",
                "--out", work / f"grant{i}",
            )
            run(
                self.bee,
                "peering",
                "expectation",
                *pairs[remote],
                *common,
                "--issuer", self.roots[own]["public"],
                "--out", work / f"expected{i}",
            )

        def prefixes(i):
            return [addr(k) + "/32" for k in ([RELAY, SOURCE] if i == RELAY else [i])]

        for i, j in ((SOURCE, DEST), (RELAY, DEST), (DEST, SOURCE), (DEST, RELAY)):
            own, remote = authority(i), authority(j)
            if self.dns_rebind and RELAY not in (i, j):
                destination = f'dns_endpoint="member{j}.bee.test:51820"'
            else:
                destination = f"endpoints={json.dumps([endpoint(j)] if i != DEST else [])}"
            self.configs[i] += f"""
[[peering_dynamic]]
remote_network="{self.roots[remote]['network']}"
remote_root="{self.roots[remote]['public']}"
declaration_file="{work/f'decl{remote}'}"
observations_file="{work/f'observed{own}-{remote}'}"
expectation_file="{work/f'expected{j}'}"
grant_file="{work/f'grant{i}'}"
transit_grants={json.dumps([str(self.permit)] if RELAY in (i,j) else [])}
export_prefixes={json.dumps(prefixes(i))}
import_prefixes={json.dumps(prefixes(j))}
{destination}
"""
        self.configs[RELAY] += f"""
[peering_dynamic.renewal]
authority="{self.ids[SOURCE]['node']}"
declaration_file="{work/'decl0'}"
observations_file="{work/'observed0-0'}"
"""

    def firewall(self, load):
        contexts = {link["context"] for link in self.links(DEST)}
        if len(contexts) != 2:
            raise RuntimeError("MISSING_MAPPING")
        for i in AUTHORITIES:
            for context in sorted(contexts):
                result = self.info(
                    "admin",
                    "firewall",
                    "set",
                    "--context", context,
                    "--new-rule",
                    "--direction", "local-to-remote" if i == SOURCE else "remote-to-local",
                    "--source", addr(SOURCE) + "/32",
                    "--destination", addr(DEST) + "/32",
                    "--protocol", "tcp",
                    "--destination-ports", "22222-22223" if load else "22222",
                    "--priority", "100",
                    "--effect", "allow",
                    "--permanent",
                    "--signer", self.signers[i],
                    "--wait",
                    "--timeout", "4000",
                    *self.admin(i),
                )
                if not result["committed"]:
                    raise RuntimeError("RULE_NOT_COMMITTED")
                if i == SOURCE:
                    self.sync(result["op_id"])

    def route(self, direct):
        with network(self.owners, SOURCE):
            run("ip", "route", "del" if direct else "add", "blackhole", outer(DEST) + "/32")

    def ready(self, direct):
        states = [self.status(i) for i in MEMBERS]
        # 转发表版本一致时，静态地址仍可能处于观察期，应用尚不能绑定。
        if not all(
            s["address_forwarding_ready"] and s["node_ipv4"] == addr(i)
            for i, s in enumerate(states)
        ):
            return False
        links = [s["peering"]["mappings"] for s in states]
        active = [
            {m["context"] for m in mappings if m["handshake"] == "established"}
            for mappings in links
        ]
        return (
            len(active[RELAY]) == 1
            and len(active[SOURCE]) == int(direct)
            and active[DEST] == active[SOURCE] | active[RELAY]
            and any(m["local_gateway"] == self.ids[RELAY]["node"] for m in links[SOURCE])
        )

    def active_link(self, i):
        return next(m for m in self.links(i) if m["handshake"] == "established")

    def traffic(self, i):
        return self.active_link(i)["traffic"]["tx_packets"]

    def connect(self):
        with network(self.owners, SOURCE):
            return socket.create_connection(
                (addr(DEST), 22222), 3, source_address=(addr(SOURCE), 0)
            )

    def echo(self, listener, path, gateway):
        before = self.traffic(gateway)
        for index in range(3):
            with self.connect() as client, listener.accept()[0] as server:
                server.settimeout(3)
                exchange(client, server, f"{path}-{index}".encode())
        packets = self.traffic(gateway) - before
        if packets <= 0:
            raise RuntimeError("NO_GATEWAY_TRAFFIC")
        report("echo", path=path, connections=3, tx_packets=packets)

    def sample(self, started=None):
        samples = []
        for i in MEMBERS:
            status = self.info("member", "stats", "--socket", self.controls[i], "--json")
            observed = None if started is None else round((time.monotonic() - started) * 1000)
            samples.append((observed, status["mesh"]["udp_sockets"][0]))
        return samples

    def measure(self, listener, path):
        args = ["iperf3", "-p", "22223"]
        with network(self.owners, DEST):
            sink = sp.Popen([*args, "-s", "-1", "-B", addr(DEST)], stdout=sp.DEVNULL)
        self.processes.append(sink)
        time.sleep(0.25)
        gateway = RELAY if path == "alternate" else SOURCE
        before = self.active_link(gateway)
        # iperf3 的 JSON 可能超过管道容量，先写入本轮的临时文件。
        samples = [self.sample()]
        output = self.work / f"{path}.json"
        with network(self.owners, SOURCE), output.open("wb") as stream:
            started = time.monotonic()
            sender = sp.Popen(
                [*args, "-c", addr(DEST), "-B", addr(SOURCE), "-t", "8", "-J"], stdout=stream
            )
        self.processes.append(sender)
        echoes = []
        with self.connect() as client, listener.accept()[0] as server:
            server.settimeout(3)
            while sender.poll() is None:
                start = time.monotonic()
                exchange(client, server, b"ping")
                echoes.append(((time.monotonic() - start) * 1000, round((start - started) * 1000)))
                if len(echoes) % 3 == 0:
                    samples.append(self.sample(started))
                time.sleep(max(0, 0.1 - (time.monotonic() - start)))
        if sender.returncode or sink.wait(3) or not echoes:
            raise RuntimeError("LOAD_FAILED")
        result = json.loads(output.read_bytes())["end"]
        mbps = result["sum_received"]["bits_per_second"] / 1e6
        if mbps <= 0:
            raise RuntimeError("NO_RECEIVED_DATA")
        samples.append(self.sample(started))
        after = self.active_link(gateway)
        if before["context"] != after["context"]:
            raise RuntimeError("LOAD_MAPPING_CHANGED")
        traffic = {
            key: after["traffic"][key] - before["traffic"][key]
            for key in ("tx_packets", "tx_fragmented_packets")
        }
        packets = traffic["tx_packets"]
        if packets <= 0 or not 0 <= traffic["tx_fragmented_packets"] <= packets:
            raise RuntimeError("INVALID_LOAD_TRAFFIC")
        queues = []
        for i in MEMBERS:
            times, sockets = zip(*(sample[i] for sample in samples))
            cookies = {s["cookie"] for s in sockets}
            values = [s["receive"] for s in sockets]
            if len(cookies) != 1 or None in cookies or None in values:
                raise RuntimeError("SOCKET_SAMPLES_UNAVAILABLE")
            peak = max(range(len(values)), key=lambda j: values[j]["memory_bytes"])
            changes = [
                times[j] for j in range(1, len(values))
                if values[j]["drops"] != values[j - 1]["drops"]
            ]
            queues.append(
                dict(
                    member=i,
                    buffer_bytes=values[0]["buffer_bytes"],
                    peak_bytes=values[peak]["memory_bytes"],
                    peak_at_ms=times[peak],
                    first_drop_observed_ms=changes[0] if changes else None,
                    last_drop_observed_ms=changes[-1] if changes else None,
                    drops=(values[-1]["drops"] - values[0]["drops"]) % (1 << 32),
                )
            )
        latencies = [latency for latency, _ in echoes]
        peak_ms, peak_at = max(echoes, key=lambda echo: echo[0])
        report(
            "load",
            path=path,
            gateway=gateway,
            frame_budget_before=before["pmtu"]["frame_budget"],
            frame_budget_after=after["pmtu"]["frame_budget"],
            traffic=traffic,
            received_mbps=round(mbps, 2),
            retransmits=result["sum_sent"]["retransmits"],
            echo_count=len(latencies),
            echo_peak_ms=round(peak_ms, 2),
            echo_peak_at_ms=peak_at,
            echo_median_ms=round(statistics.median(latencies), 2),
            echo_p95_ms=round(sorted(latencies)[(95 * len(latencies) - 1) // 100], 2),
            queues=queues,
        )

    def verify_fast_failover(self, listener):
        context = next(m["context"] for m in self.links(SOURCE) if m["handshake"] == "established")

        def switched(deprioritized):
            for i in AUTHORITIES:
                link = next(m for m in self.links(i) if m["context"] == context)
                if link["handshake"] != "established":
                    raise RuntimeError("DIRECT_SESSION_LOST")
                if link["keepalive"]["deprioritized"] != deprioritized:
                    return False
            return True

        self.route(False)
        self.wait("early_failover", lambda: switched(True), 8)
        self.echo(listener, "early_failover", RELAY)
        self.route(True)
        self.wait("direct_recovered", lambda: switched(False), 5)
        self.echo(listener, "direct_recovered", SOURCE)

    def withdrawal_confirmed(self):
        for i in (RELAY, DEST):
            if not any(
                link["handshake"] == "established"
                and link.get("transit", {}).get("withdrawn") == 1
                and link["transit"]["pending_ack"] == 0
                and link["transit"]["expired"] == 0
                for link in self.links(i)
            ):
                return False
        return True

    def revoke(self):
        result = self.info(
            "peering",
            "transit-revoke",
            *self.scope,
            "--expected-op", self.approval,
            "--signer", self.signers[SOURCE],
            "--wait",
        )
        if not result["committed"]:
            raise RuntimeError("REVOCATION_NOT_COMMITTED")
        return result["op_id"]

    def revoke_online(self, listener):
        def tun_route():
            with network(self.owners, SOURCE):
                return run("ip", "-o", "route", "show", "exact", addr(DEST) + "/32", "dev", "bee")

        if not tun_route():
            raise RuntimeError("MISSING_TUN_ROUTE")
        self.sync(self.revoke())
        self.wait("withdrawal_ack", self.withdrawal_confirmed)
        before = self.traffic(RELAY)
        try:
            client = self.connect()
        except TimeoutError:
            rejection = "timeout"
        except OSError as error:
            # 网关确认停用和源成员撤路独立完成。已撤路时 connect 会立即失败。
            if error.errno != errno.ENETUNREACH or tun_route():
                raise
            rejection = "network_unreachable"
        else:
            client.close()
            raise RuntimeError("REVOKED_CONNECTION_ACCEPTED")
        listener.setblocking(False)
        try:
            accepted, _ = listener.accept()
        except BlockingIOError:
            pass
        else:
            accepted.close()
            raise RuntimeError("REVOKED_CONNECTION_DELIVERED")
        states = [self.status(i) for i in MEMBERS]
        if not all(s["address_forwarding_ready"] and s["node_ipv4"] == addr(i)
                   for i, s in enumerate(states)):
            raise RuntimeError("FORWARDING_UNAVAILABLE")
        if any(m["handshake"] == "established" for m in self.links(SOURCE)):
            raise RuntimeError("DIRECT_PATH_RESTORED")
        if self.traffic(RELAY) != before:
            raise RuntimeError("REVOKED_TRAFFIC_FORWARDED")
        self.wait(
            "route_withdrawn",
            lambda: not any(
                m["local_gateway"] == self.ids[RELAY]["node"] for m in self.links(SOURCE)
            ) and not tun_route(),
        )
        if self.traffic(RELAY) != before:
            raise RuntimeError("REVOKED_TRAFFIC_FORWARDED")
        report("revoked", rejection=rejection, relay_tx_delta=0)
        self.halt(RELAY)
        self.check_restored("withdrawn")

    def remote_transit(self):
        return next(link["transit"] for link in self.links(DEST) if "transit" in link)

    def revoke_offline(self, listener):
        # 先停止持有人，确保它不可能收到撤销操作或签署停用通知。
        self.halt(RELAY)
        prior = self.remote_transit()
        if prior["withdrawn"] or prior["expired"]:
            raise RuntimeError("TRANSIT_ALREADY_INACTIVE")
        self.revoke()
        self.wait("root_revocation", lambda: self.remote_transit()["root_revoked"] == 1, 22)
        if self.remote_transit()["expired"]:
            raise RuntimeError("TRANSIT_EXPIRED_BEFORE_REVOCATION")
        self.echo(listener, "direct_after_revocation", SOURCE)
        self.halt(SOURCE)
        self.check_restored("root_revoked")

    def check_restored(self, field):
        self.halt(DEST)
        self.launch([DEST], "host")
        if self.remote_transit()[field] != 1:
            raise RuntimeError("WITHDRAWAL_LOST_ON_RESTART")
        report("withdrawal_restored", field=field)

    def publish_addresses(self, addresses):
        records = "".join(
            f"{ip} member{i}.bee.test member{i}.bee.test.\n" for i, ip in addresses.items()
        )
        (self.work / "hosts").write_text("127.0.0.1 localhost\n" + records)

    def private_resolver(self):
        # 即使调用者误用共享挂载，也只在本工具新建的挂载命名空间中替换解析文件。
        os.unshare(os.CLONE_NEWNS)
        run("mount", "--make-rprivate", "/")
        self.publish_addresses({i: outer(i) for i in AUTHORITIES})
        (self.work / "nsswitch.conf").write_text("hosts: files\n")
        for name in ("hosts", "nsswitch.conf"):
            run("mount", "--bind", self.work / name, f"/etc/{name}")

    def rebind(self, listener):
        self.halt(RELAY)
        moved = {i: f"192.0.2.{21+i}" for i in AUTHORITIES}
        context = next(m["context"] for m in self.links(SOURCE) if m["handshake"] == "established")
        logs = [self.members[i] / "service.log" for i in AUTHORITIES]
        starts = [log.stat().st_size for log in logs]
        self.publish_addresses(moved)
        for i, ip in moved.items():
            with network(self.owners, i):
                run("ip", "addr", "add", ip + "/24", "dev", "eth0")
                run("ip", "addr", "del", outer(i) + "/24", "dev", "eth0")

        def reconnected():
            for log, offset in zip(logs, starts):
                with log.open("rb") as reader:
                    reader.seek(offset)
                    if not any(b"peering_handshake_established" in line and context.encode() in line
                               for line in reader):
                        return False
            return True

        self.wait("dns_reconnected", reconnected, 42)
        for i, ip in moved.items():
            stats = self.info("member", "stats", "--socket", self.controls[i], "--json")
            if stats["mesh"]["udp_sockets"][0]["local"] != ip + ":51820":
                raise RuntimeError("LOCAL_ADDRESS_NOT_REBOUND")
        self.echo(listener, "direct_after_rebind", SOURCE)

    def run(self, load, offline_relay, dns_rebind):
        self.dns_rebind = dns_rebind
        if dns_rebind:
            self.private_resolver()
        self.enroll()
        self.configure()
        self.route(False)
        self.launch(MEMBERS, "host")
        self.wait("alternate", lambda: self.ready(False), 16)
        self.firewall(load)
        with network(self.owners, DEST):
            listener = socket.create_server((addr(DEST), 22222))
        with listener:
            listener.settimeout(3)
            self.echo(listener, "alternate", RELAY)
            if load:
                self.measure(listener, "alternate")
            self.route(True)
            self.wait("direct", lambda: self.ready(True), 15)
            self.echo(listener, "direct", SOURCE)
            if load:
                self.measure(listener, "direct")
            if dns_rebind:
                self.rebind(listener)
                return
            if offline_relay:
                self.revoke_offline(listener)
                return
            self.verify_fast_failover(listener)
            self.route(False)
            self.wait("failover", lambda: self.ready(False), 37)
            self.echo(listener, "failover", RELAY)
            self.revoke_online(listener)


def receive(stream, size):
    data = bytearray()
    while len(data) < size:
        part = stream.recv(size - len(data))
        if not part:
            raise RuntimeError("INCOMPLETE_ECHO")
        data.extend(part)
    return data


def exchange(client, server, data):
    client.sendall(data)
    if receive(server, len(data)) != data:
        raise RuntimeError("REQUEST_MISMATCH")
    server.sendall(data[::-1])
    if receive(client, len(data)) != data[::-1]:
        raise RuntimeError("REPLY_MISMATCH")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bee", required=True, type=Path)
    parser.add_argument("--load", action="store_true", help="直连和代发分别运行 8 秒 iperf3")
    scenario = parser.add_mutually_exclusive_group()
    scenario.add_argument("--dns-rebind", action="store_true", help="通过隔离的系统解析器验证两端同时换址")
    scenario.add_argument("--offline-relay", action="store_true", help="撤销前停止代发网关，检查独立治理根证明")
    args = parser.parse_args()
    if (
        os.getpid() != 1
        or set(os.listdir("/sys/class/net")) != {"lo"}
        or {name for _, name in socket.if_nameindex()} != {"lo"}
    ):
        raise RuntimeError("PRIVATE_PID_AND_NETWORK_NAMESPACES_REQUIRED")
    if not any(
        line.split()[4] == "/run" and " - tmpfs " in line
        for line in Path("/proc/self/mountinfo").read_text().splitlines()
    ):
        raise RuntimeError("PRIVATE_RUN_TMPFS_REQUIRED")
    os.umask(0o077)
    bee = args.bee.resolve(strict=True)
    with tempfile.TemporaryDirectory(dir="/run", prefix="bee-lab-") as work:
        os.chdir(work)
        processes = []
        try:
            Lab(bee, Path(work), processes).run(args.load, args.offline_relay, args.dns_rebind)
        finally:
            for process in reversed(processes):
                stop(process)


if __name__ == "__main__":
    main()
