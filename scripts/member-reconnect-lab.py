#!/usr/bin/env python3
"""在独立 Linux 网络内同时重启五个成员，输出恢复顺序和资源用量。"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

MEMBERS = range(6)
CLIENTS = MEMBERS[1:]
PREFIX = "10.95.0.0/24"


def run(*args, timeout=7):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, timeout=timeout).stdout


def outer(index):
    return f"192.0.2.{index + 1}"


def inner(index):
    return f"10.95.0.{index + 1}"


def report(event, **values):
    print(json.dumps(dict(event=event, **values)), flush=True)


def stop(processes):
    for process in processes:
        if process.poll() is None:
            process.terminate()
    for process in processes:
        process.wait(timeout=4)


def experiment(bee, work, workers):
    os.umask(0o077)
    os.chdir(work)
    run("ip", "link", "set", "lo", "up")
    run("ip", "link", "add", "sw", "type", "bridge")
    run("ip", "link", "set", "sw", "up")
    owners = []
    devices = [work / f"member{i}" for i in MEMBERS]
    nodes = {}
    network = work / "network"
    run(bee, "network", "create", "--name", "reconnect", "--cidr", PREFIX, network)

    def namespace(i):
        return ["nsenter", f"--net=/proc/{owners[i].pid}/ns/net", "--"]

    public = []
    node_ids = []
    for i in MEMBERS:
        owner = subprocess.Popen(["unshare", "--net", "--", "sleep", "90"])
        owners.append(owner)
        limit = time.monotonic() + 2
        while os.path.samefile(f"/proc/{owner.pid}/ns/net", "/proc/self/ns/net"):
            if owner.poll() is not None or time.monotonic() >= limit:
                raise RuntimeError("MEMBER_NAMESPACE_UNAVAILABLE")
            time.sleep(0.01)
        port = f"port{i}"
        run("ip", "link", "add", port, "type", "veth", "peer", "name", "eth0",
            "netns", str(owner.pid))
        run("ip", "link", "set", port, "master", "sw", "up")
        for name in ("lo", "eth0"):
            run(*namespace(i), "ip", "link", "set", name, "up")
        run(*namespace(i), "ip", "addr", "add", outer(i) + "/24", "dev", "eth0")
        devices[i].mkdir(mode=0o700)
        identity = json.loads(run(bee, "identity", "create", "--json", devices[i] / "identity"))
        key = identity["public"]
        node_ids.append(identity["node"])
        public.append(key)
        run(bee, "network", "member", "add", "--network", network, "--public", key,
            "--address", inner(i), "--out", work / f"issue{i}")

    for i in MEMBERS:
        package = work / f"package{i}"
        run(bee, "network", "member", "refresh", "--network", network,
            "--public", public[i], "--out", package)
        bootstrap = ["--bootstrap", devices[0] / "member.tckt", outer(0) + ":51820"] if i else []
        run(bee, "member", "join", "--package", package, "--bind", outer(i) + ":51820",
            *bootstrap, "--local-socket", devices[i])
        host = devices[i] / "host.toml"
        run(bee, "member", "host-config", "--tun-name", "bee", "--prefix", PREFIX, host)
        config = devices[i] / "member.toml"
        config.write_text(f'host_config = "{host}"\n' + config.read_text())

    def observe(i):
        pid = nodes[i].pid
        proc = Path(f"/proc/{pid}")
        rss = next(line for line in (proc / "status").read_text().splitlines()
                   if line.startswith("VmRSS:"))
        sample = {"rss_kib": int(rss.split()[1]), "fds": len(list((proc / "fd").iterdir()))}
        control = devices[i] / "member.sock"
        if not control.is_socket():
            return sample, None
        state = json.loads(run(bee, "member", "status", "--socket", control, "--json"))
        resources = state["resources"]
        sample.update({k: resources[k] for k in ("handshakes", "sessions", "paths", "pending")})
        return sample, state

    def statistics(i):
        return json.loads(run(bee, "member", "stats", "--socket", devices[i] / "member.sock",
                              "--json"))

    clients_by_node = {node_ids[i]: i for i in CLIENTS}

    def launch(group, event):
        # 引导成员未重启，旧路径可能还在表中。
        previous = {path["path"] for path in statistics(0)["paths"]} if 0 in nodes else set()
        return_paths = {}
        start = time.monotonic()
        for i in group:
            with (devices[i] / "service.log").open("ab") as log:
                nodes[i] = subprocess.Popen([*namespace(i), bee, "member", "run", "--json",
                                             "--mode", "host", devices[i]], stdout=log, stderr=log)

        def echo(i):
            sent = time.monotonic()
            run(*namespace(i), "ping", "-n", "-I", inner(i), "-c", "1", "-W", "8",
                inner(0), timeout=10)
            received = time.monotonic()
            return round((received - start) * 1000), round((received - sent) * 1000)

        ready, paths, replies, latency, pings = {}, {}, {}, {}, {}
        stages = {"management_ms": {}, "session_ms": {}, "send_ms": {},
                  "bootstrap_transport_ms": {}, "bootstrap_hop_ms": {}, "bootstrap_path_ms": {},
                  "return_path_ms": return_paths,
                  "ready_ms": ready, "path_ms": paths, "reply_ms": replies}

        def counters(i):
            stats = statistics(i)
            bridge = stats["bridge"]
            return {key: bridge[key] for key in ("reads", "writes", "sent", "dropped",
                                                  "path_wait", "path_wait_expired")} | {
                "drops": stats["mesh"]["drop_reasons"],
                "sent_data": stats["mesh"]["sent_data"],
                "delivered": stats["mesh"]["delivered"]}

        peaks = {i: {} for i in MEMBERS}
        samples = {}
        while time.monotonic() - start < 25:
            for i in MEMBERS:
                if nodes[i].poll() is not None:
                    report("member_exited", member=i, code=nodes[i].returncode)
                    raise RuntimeError(f"MEMBER_EXITED:{i}")
                sample, state = observe(i)
                samples[i] = sample
                for key, value in sample.items():
                    peaks[i][key] = max(peaks[i].get(key, 0), value)
                if state is None:
                    continue
                elapsed = round((time.monotonic() - start) * 1000)
                if state["management_ready"]:
                    stages["management_ms"].setdefault(i, elapsed)
                if sample["sessions"]:
                    stages["session_ms"].setdefault(i, elapsed)
                if state["address_forwarding_ready"] and state["node_ipv4"] == inner(i):
                    ready.setdefault(i, elapsed)
                if sample["paths"]:
                    paths.setdefault(i, elapsed)
                if i in CLIENTS and i in ready and 0 in ready and i not in pings:
                    stages["send_ms"][i] = elapsed
                    pings[i] = workers.submit(echo, i)
                if i == 0 and len(return_paths) < len(CLIENTS):
                    stats = statistics(0)
                    observed = round((time.monotonic() - start) * 1000)
                    for path in stats["paths"]:
                        if path["path"] not in previous and path["peer"] in clients_by_node:
                            return_paths.setdefault(clients_by_node[path["peer"]], observed)
                if i in CLIENTS and i not in stages["bootstrap_path_ms"]:
                    stats = statistics(i)
                    observed = round((time.monotonic() - start) * 1000)
                    for peer in stats["members_detail"]:
                        if peer["node"] != node_ids[0]:
                            continue
                        if peer.get("validated_tuples"):
                            stages["bootstrap_transport_ms"].setdefault(i, observed)
                        if peer.get("hop_epoch_installed"):
                            stages["bootstrap_hop_ms"].setdefault(i, observed)
                        break
                    if any(path["peer"] == node_ids[0] for path in stats["paths"]):
                        stages["bootstrap_path_ms"][i] = observed
                if i in pings and pings[i].done() and i not in replies:
                    try:
                        replies[i], latency[i] = pings[i].result()
                    except subprocess.SubprocessError:
                        report("echo_failed", member=i, resources=state["resources"],
                               **stages,
                               counters={j: counters(j) for j in MEMBERS})
                        raise
            if len(replies) == len(CLIENTS) and len(paths) == len(MEMBERS):
                report(event, **stages,
                       echo_ms=latency, peaks=peaks, final=samples,
                       counters={j: counters(j) for j in MEMBERS})
                return
            time.sleep(0.1)
        report("timeout", **stages, peaks=peaks, final=samples)
        raise RuntimeError("RECONNECT_TIMEOUT")

    try:
        launch(MEMBERS, "startup")
        stop([nodes[i] for i in CLIENTS])
        launch(CLIENTS, "reconnect")
    finally:
        stop(nodes.values())
        stop(owners)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bee", type=Path, required=True)
    args = parser.parse_args()
    if os.getpid() != 1 or set(os.listdir("/sys/class/net")) != {"lo"}:
        raise RuntimeError("PRIVATE_PID_AND_NETWORK_NAMESPACES_REQUIRED")
    with tempfile.TemporaryDirectory(dir="/run", prefix="bee-lab-") as work:
        with ThreadPoolExecutor(max_workers=len(CLIENTS)) as workers:
            experiment(args.bee.resolve(strict=True), Path(work), workers)


if __name__ == "__main__":
    main()
