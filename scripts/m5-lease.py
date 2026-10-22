#!/usr/bin/env python3
"""Bounded nftables lease for the M5 two-host network tests.

The parent owns SSH, netns/TUN setup and orchestration.  This program creates
exactly one table (bee_m5_<16 lowercase hex>), never touches another table, and
deletes that table on stop, EOF, signal, nft error or a missed heartbeat.
Commands arrive on stdin, so a dead parent stops heartbeating and the lease
rolls back by itself instead of trusting the parent's finally block.
"""

import argparse
import ipaddress
import json
import os
import re
import select
import signal
import subprocess
import sys
import tempfile
import time
from collections import namedtuple

TABLE_RE = re.compile(r"bee_m5_[0-9a-f]{16}")
ULA_NET = ipaddress.IPv6Network("fc00::/7")
PORT_LITERALS = {"47817": 47817, "47819": 47819}
PORTS = frozenset(PORT_LITERALS.values())
FORBIDDEN_PORT = 47818  # Hysteria, never part of this lease
MAX_LINE, MAX_EVENT = 256, 4096
MAX_NFT_OUTPUT = 16 * 1024
NFT_TIMEOUT = 3.0
HEARTBEAT_TIMEOUT = 45.0
TOTAL_DEADLINE = 1200.0
SELECT_TICK = 0.5

NftResult = namedtuple("NftResult", "returncode stdout stderr")


class LeaseError(Exception):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def format_event(event, fields):
    line = json.dumps({"event": event, **fields}, ensure_ascii=True,
                      separators=(",", ":"), sort_keys=True)
    if len(line) <= MAX_EVENT:
        return line
    fallback = {"event": event, "reason": "event_too_large"}
    if "cleanup" in fields:
        fallback["cleanup"] = fields["cleanup"]
    return json.dumps(fallback, separators=(",", ":"))


def emit_event(event, **fields):
    try:
        sys.stdout.write(format_event(event, fields) + "\n")
        sys.stdout.flush()
    except OSError:
        pass  # a dead parent must not prevent the finally cleanup


def run_nft(args, stdin_data=None):
    """Run one nft command: argv only, LC_ALL=C, bounded time and output."""
    if not all(isinstance(arg, str) for arg in args):
        raise LeaseError("invalid_nft_argv")
    options = {"env": dict(os.environ, LC_ALL="C"), "timeout": NFT_TIMEOUT}
    if stdin_data is None:
        options["stdin"] = subprocess.DEVNULL
    else:
        options["input"] = stdin_data
    try:
        # TemporaryFile instead of a pipe: nft cannot block on a full buffer,
        # and the reads are capped at MAX_NFT_OUTPUT + 1.
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            proc = subprocess.run(["nft", *args], stdout=out, stderr=err, check=False, **options)
            out.seek(0)
            stdout_data = out.read(MAX_NFT_OUTPUT + 1)
            err.seek(0)
            stderr_data = err.read(MAX_NFT_OUTPUT + 1)
    except subprocess.TimeoutExpired as exc:
        raise LeaseError("nft_timeout") from exc
    except FileNotFoundError as exc:
        raise LeaseError("nft_missing") from exc
    except OSError as exc:
        raise LeaseError("nft_spawn_failed") from exc
    if len(stdout_data) > MAX_NFT_OUTPUT or len(stderr_data) > MAX_NFT_OUTPUT:
        raise LeaseError("nft_output_too_large")
    return NftResult(proc.returncode, stdout_data, stderr_data)


def validate_table(value):
    if not isinstance(value, str) or TABLE_RE.fullmatch(value) is None:
        raise LeaseError("invalid_table")
    return value


def validate_ip(value):
    if not isinstance(value, str) or value != value.strip() or "/" in value or "%" in value:
        raise LeaseError("invalid_ip")
    try:
        address = ipaddress.IPv6Address(value)
    except ValueError as exc:
        raise LeaseError("invalid_ip") from exc
    if address not in ULA_NET:
        raise LeaseError("ip_not_ula")
    return str(address)


def validate_port(value):
    if isinstance(value, bool):
        raise LeaseError("invalid_port")
    port = value if isinstance(value, int) else PORT_LITERALS.get(value) if isinstance(value, str) else None
    if port == FORBIDDEN_PORT or value == str(FORBIDDEN_PORT):
        raise LeaseError("port_47818_forbidden")
    if port not in PORTS:
        raise LeaseError("invalid_port")
    return port


def validate_request(args):
    table = validate_table(args.table)
    a, b = validate_ip(args.a), validate_ip(args.b)
    a_port, b_port = validate_port(args.a_port), validate_port(args.b_port)
    if a == b:
        raise LeaseError("endpoints_equal")
    if (a, a_port) == (b, b_port):
        raise LeaseError("tuples_equal")
    return table, a, a_port, b, b_port


def _counter_refs(node):
    if isinstance(node, dict):
        if "counter" in node:
            yield node["counter"]
        for value in node.values():
            yield from _counter_refs(value)
    elif isinstance(node, list):
        for value in node:
            yield from _counter_refs(value)


def parse_counter_json(raw, table):
    """Return (packets, bytes) of the named counter; reject anything else.

    nft -j puts the table name only on the counter definition; a rule that
    references the named counter carries just its name.
    """
    if len(raw) > MAX_NFT_OUTPUT:
        raise LeaseError("status_output_too_large")
    try:
        document = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise LeaseError("status_invalid_json") from exc
    if not isinstance(document, dict) or not isinstance(document.get("nftables"), list):
        raise LeaseError("status_invalid_json")
    found = []
    for counter in _counter_refs(document):
        if counter == "blocked":  # rules reference the counter by bare name
            continue
        if not isinstance(counter, dict) or counter.get("name") != "blocked":
            raise LeaseError("status_unknown_counter")
        if "table" not in counter:
            continue
        if counter["table"] != table:
            raise LeaseError("status_counter_table_mismatch")
        stats = [counter.get("packets"), counter.get("bytes")]
        if any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in stats):
            raise LeaseError("status_counter_invalid")
        found.append(tuple(stats))
    if not found:
        raise LeaseError("status_counter_missing")
    if len(found) > 1:
        raise LeaseError("status_counter_duplicate")
    return found[0]


def _read_small(path):
    try:
        with open(path, "r", encoding="ascii") as handle:
            raw = handle.read(4097)
    except OSError as exc:
        raise LeaseError("runtime_check_failed") from exc
    if len(raw) > 4096:
        raise LeaseError("runtime_check_failed")
    return raw


def _ns_id(path):
    try:
        info = os.stat(path)
    except OSError as exc:
        raise LeaseError("netns_check_failed") from exc
    return info.st_dev, info.st_ino


def require_runtime():
    """Accept only real root in the initial userns and the host netns."""
    if os.geteuid() != 0:
        raise LeaseError("not_root")
    try:
        uid_map = [tuple(int(field) for field in row.split())
                   for row in _read_small("/proc/self/uid_map").splitlines() if row.strip()]
    except ValueError as exc:
        raise LeaseError("runtime_check_failed") from exc
    if uid_map != [(0, 0, 4294967295)]:
        raise LeaseError("not_initial_userns")
    if _ns_id("/proc/self/ns/net") != _ns_id("/proc/1/ns/net"):
        raise LeaseError("not_host_netns")


def ensure_session():
    """Require our own session; the parent should start us under setsid(1).

    We never fork, so no uncontrolled background process can be produced.  An
    existing session whose id equals our pid is accepted as-is.
    """
    try:
        session = os.getsid(0)
        if session != os.getpid():
            os.setsid()
            session = os.getsid(0)
    except OSError as exc:
        raise LeaseError("session_guard_failed") from exc
    if session != os.getpid():
        raise LeaseError("session_guard_failed")
    return session


class Lease:
    def __init__(self, table, a, a_port, b, b_port, runner=run_nft, now=time.monotonic, emit=emit_event):
        self.table, self.a, self.a_port, self.b, self.b_port = table, a, a_port, b, b_port
        self.runner, self.now, self.emit = runner, now, emit
        self.started = self.last_heartbeat = now()
        self.session = None
        self.owned = self.attempted = self.active = self.cleaned = self.closed = False
        self.signal_reason = None

    def install_signals(self):
        for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"):
            signal.signal(getattr(signal, name), self._on_signal)
        if hasattr(signal, "SIGPIPE"):
            signal.signal(signal.SIGPIPE, signal.SIG_IGN)

    def _on_signal(self, signum, _frame):
        if self.signal_reason is None:
            self.signal_reason = "signal:" + getattr(signal.Signals(signum), "name", str(signum))

    def _run(self, args, reason, stdin_data=None):
        result = self.runner(args, stdin_data=stdin_data)
        if result.returncode != 0:
            raise LeaseError(reason)
        return result

    def create(self):
        self.attempted = True
        # One transaction.  The first line must be `create table`: `add table`
        # acks 0 for an existing empty table, which would let a later counter or
        # chain failure look like a successful create of somebody else's table.
        # `create` has EXCL semantics, so any collision fails the whole batch.
        self._run(
            ["-f", "-"], "create_failed",
            stdin_data=(
                f"create table inet {self.table}\n"
                f"add counter inet {self.table} blocked\n"
                f"add chain inet {self.table} inbound {{ type filter hook input priority 10; policy accept; }}\n"
            ).encode("ascii"),
        )
        self.owned = True  # ownership starts only after the create was acked

    def emit_ready(self):
        self.emit("lease_ready", pid=os.getpid(), table=self.table, session=self.session,
                  owned=True, packets=0, active=False)

    def _drop_script(self):
        body = f"flush chain inet {self.table} inbound\n"
        for src, dst, sport, dport in ((self.a, self.b, self.a_port, self.b_port),
                                       (self.b, self.a, self.b_port, self.a_port)):
            body += (
                f"add rule inet {self.table} inbound ip6 saddr {src} ip6 daddr {dst} "
                f"udp sport {sport} udp dport {dport} counter name blocked drop\n"
            )
        # Flushing only our own chain makes repeated drop idempotent; the named
        # counter is table-scoped and keeps accumulating.
        return body.encode("ascii")

    def drop(self):
        if not self.owned:
            raise LeaseError("not_owned")
        self._run(["-f", "-"], "drop_failed", stdin_data=self._drop_script())
        self.active = True

    def clear(self):
        if not self.owned:
            raise LeaseError("not_owned")
        self._run(["flush", "chain", "inet", self.table, "inbound"], "clear_failed")
        self.active = False

    def status(self):
        if not self.owned:
            raise LeaseError("not_owned")
        result = self._run(["-j", "list", "table", "inet", self.table], "status_failed")
        packets, nbytes = parse_counter_json(result.stdout, self.table)
        self.emit("lease_status", pid=os.getpid(), table=self.table,
                  packets=packets, bytes=nbytes, active=self.active)
        return packets, nbytes

    def deadline_reason(self):
        if self.signal_reason is not None:
            return self.signal_reason
        now = self.now()
        if now - self.started >= TOTAL_DEADLINE:
            return "total_deadline"
        if now - self.last_heartbeat >= HEARTBEAT_TIMEOUT:
            return "heartbeat_timeout"
        return None

    def handle_line(self, raw, now):
        if len(raw) > MAX_LINE:
            raise LeaseError("line_too_long")
        try:
            command = raw.decode("ascii")
        except UnicodeDecodeError as exc:
            raise LeaseError("non_ascii_input") from exc
        if command == "heartbeat":
            self.last_heartbeat = now  # silent on purpose, the parent polls
        elif command == "drop":
            self.drop()
        elif command == "clear":
            self.clear()
        elif command == "status":
            self.status()
        elif command == "stop":
            return "stop"
        else:
            raise LeaseError("unknown_command")
        return None

    def serve(self, fd):
        os.set_blocking(fd, False)
        buffer = b""
        while True:
            reason = self.deadline_reason()
            if reason is not None:
                return reason
            try:
                ready, _, _ = select.select([fd], [], [], SELECT_TICK)
            except InterruptedError:
                continue
            if not ready:
                continue
            try:
                chunk = os.read(fd, 4096)
            except BlockingIOError:
                continue
            if not chunk:
                return "eof"
            buffer += chunk
            while b"\n" in buffer:
                raw, buffer = buffer.split(b"\n", 1)
                reason = self.deadline_reason() or self.handle_line(raw, self.now())
                if reason is not None:
                    return reason
            if len(buffer) > MAX_LINE:
                raise LeaseError("line_too_long")

    def close(self, reason):
        """Delete only our own acknowledged table; report the truth."""
        if not self.attempted:
            return True
        if not self.closed:
            self.closed = True
            if self.owned:
                try:
                    self.cleaned = self.runner(
                        ["delete", "table", "inet", self.table]).returncode == 0
                except Exception:  # noqa: BLE001 - rollback failures must be reported, not escape cleanup.
                    self.cleaned = False
                self.owned = not self.cleaned
            self.emit("lease_stopped", table=self.table, cleanup=self.cleaned,
                      reason=str(reason)[:120])
        return self.cleaned


class _FakeNft:
    """Mock runner: consumed results, then success; never spawns anything."""

    def __init__(self, results=()):
        self.results = list(results)
        self.calls = []

    def __call__(self, args, stdin_data=None):
        self.calls.append((tuple(args), stdin_data))
        result = self.results.pop(0) if self.results else NftResult(0, b"", b"")
        if isinstance(result, BaseException):
            raise result
        return result


def _eq(got, want, what):
    if got != want:
        raise AssertionError(f"{what}: {got!r} != {want!r}")


def _raises(fn, reason):
    try:
        fn()
    except LeaseError as exc:
        _eq(exc.reason, reason, "error reason")
        return
    raise AssertionError("expected " + reason)


def _serve(lease, payload):
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, payload)
        os.close(write_fd)
        write_fd = None
        return lease.serve(read_fd)
    finally:
        os.close(read_fd)
        if write_fd is not None:
            os.close(write_fd)


def self_test():
    table, a, b = "bee_m5_0123456789abcdef", "fc00::1", "fc00::2"
    ok = NftResult(0, b"", b"")
    status_json = json.dumps({"nftables": [
        {"counter": {"family": "inet", "name": "blocked", "table": table, "packets": 7, "bytes": 900}},
        {"rule": {"expr": [{"counter": {"name": "blocked"}}, {"drop": None}]}},
    ]}).encode("ascii")

    def make(runner=None, now=time.monotonic, events=None):
        events = [] if events is None else events
        return Lease(table, a, 47817, b, 47819, runner=runner or _FakeNft(), now=now,
                     emit=lambda event, **fields: events.append((event, fields)))

    # Validation is pure string handling; nothing is spawned here.
    for bad in ("", "bee_m5_0123456789abcde", "bee_m5_0123456789abcdef0", "bee_m5_0123456789abcdeG",
                "beem5_0123456789abcdef", " bee_m5_0123456789abcdef", "bee_m5_0123456789abcdef\n"):
        _raises(lambda bad=bad: validate_table(bad), "invalid_table")
    _eq((validate_table(table), validate_ip("fdff::1"), validate_ip("FC00::1")),
        (table, "fdff::1", "fc00::1"), "validated values")
    for bad in ("", "fc00::1 ", "fc00::/7", "fc00::1%eth0", "1.2.3.4", "x"):
        _raises(lambda bad=bad: validate_ip(bad), "invalid_ip")
    for bad in ("fe80::1", "::1", "2001:db8::1"):
        _raises(lambda bad=bad: validate_ip(bad), "ip_not_ula")
    _eq((validate_port("47817"), validate_port(47819)), (47817, 47819), "valid ports")
    for bad in ("47818", 47818):
        _raises(lambda bad=bad: validate_port(bad), "port_47818_forbidden")
    for bad in ("47816", "0", "x", "047817", " 47817", None, True, 47817.0):
        _raises(lambda bad=bad: validate_port(bad), "invalid_port")
    _eq(validate_request(argparse.Namespace(table=table, a=a, a_port="47817", b=b, b_port="47819")),
        (table, a, 47817, b, 47819), "valid request")
    _raises(lambda: validate_request(argparse.Namespace(
        table=table, a=a, a_port="47817", b=a, b_port="47819")), "endpoints_equal")
    _raises(lambda: validate_request(argparse.Namespace(
        table=table, a=a, a_port="47818", b=b, b_port="47819")), "port_47818_forbidden")

    # Ownership: nothing touched before a create ack, nothing deleted blindly.
    fake = _FakeNft()
    lease = make(fake)
    for command in (lease.drop, lease.clear, lease.status):
        _raises(command, "not_owned")
    _eq((fake.calls, lease.close("not_owned")), ([], True), "unowned lease is inert")
    events = []
    fake = _FakeNft([NftResult(1, b"", b"File exists")])
    lease = make(fake, events=events)
    _raises(lease.create, "create_failed")
    _eq((lease.owned, lease.active, lease.close("create_failed")), (False, False, False),
        "failed create owns and deletes nothing")
    _eq(fake.calls[0][1].split(b"\n")[0], b"create table inet " + table.encode(),
        "create batch must start with `create table`")
    _eq(b"add table" in fake.calls[0][1], False, "`add table` never appears in the create batch")
    _eq(any(call[0][:1] == ("delete",) for call in fake.calls), False, "no delete of unknown table")
    _eq(events, [("lease_stopped", {"table": table, "cleanup": False, "reason": "create_failed"})],
        "cleanup=false is reported")
    oversized = format_event("lease_stopped", {"table": table, "cleanup": False, "reason": "x" * 5000})
    _eq((len(oversized) <= MAX_EVENT, '"cleanup":false' in oversized), (True, True), "event size cap")

    # Counter parsing is strict: unknown, missing, duplicate, non-int are errors.
    _eq(parse_counter_json(status_json, table), (7, 900), "counter stats")
    for payload, reason in (
        ([], "status_counter_missing"),
        ([{"counter": {"name": "blocked", "table": table, "packets": 1, "bytes": 1}},
          {"counter": {"name": "blocked", "table": table, "packets": 2, "bytes": 2}}],
         "status_counter_duplicate"),
        ([{"counter": {"name": "other", "table": table, "packets": 1, "bytes": 1}}],
         "status_unknown_counter"),
        ([{"counter": {"name": "blocked", "table": "bee_m5_ffffffffffffffff", "packets": 1, "bytes": 1}}],
         "status_counter_table_mismatch"),
        ([{"counter": {"name": "blocked", "table": table, "packets": True, "bytes": 1}}],
         "status_counter_invalid"),
        ([{"counter": {"name": "blocked", "table": table, "packets": 1, "bytes": None}}],
         "status_counter_invalid"),
        ([{"counter": {"name": "blocked", "table": table, "packets": 1.0, "bytes": 1}}],
         "status_counter_invalid"),
        ([{"counter": {"name": "blocked", "table": table, "packets": 1}}], "status_counter_invalid"),
        ([{"counter": {"packets": 1, "bytes": 1}}], "status_unknown_counter"),
        ([{"counter": {"name": "blocked", "packets": 1}}], "status_counter_missing"),
    ):
        raw = json.dumps({"nftables": payload}).encode("ascii")
        _raises(lambda raw=raw: parse_counter_json(raw, table), reason)
    for bad in (b"", b"[]", b"not json", b"{}", b'{"nftables":{}}'):
        _raises(lambda bad=bad: parse_counter_json(bad, table), "status_invalid_json")
    _raises(lambda: parse_counter_json(b"x" * (MAX_NFT_OUTPUT + 1), table), "status_output_too_large")

    # Normal lifecycle, including idempotent drop and status through nft.
    fake, events = _FakeNft([ok, ok, ok, ok, NftResult(0, status_json, b""), ok]), []
    lease = make(fake, events=events)
    lease.create()
    _eq(fake.calls[0][1].split(b"\n")[0], b"create table inet " + table.encode(),
        "create batch starts with create table")
    lease.emit_ready()
    _eq((lease.owned, events[0][1]["owned"], events[0][1]["active"]), (True, True, False), "ready")
    lease.drop()
    first_drop = fake.calls[1][1]
    _eq(first_drop.split(b"\n")[0], b"flush chain inet " + table.encode() + b" inbound", "drop uses the created input chain")
    _eq((b"47817" in first_drop, b"47819" in first_drop, b"47818" in first_drop),
        (True, True, False), "drop matches exactly the two tuples")
    lease.drop()
    _eq(first_drop, fake.calls[2][1], "repeated drop is idempotent")
    lease.clear()
    _eq(lease.active, False, "clear marks inactive")
    _eq(lease.status(), (7, 900), "status through nft")
    _eq((events[-1][0], events[-1][1]["bytes"]), ("lease_status", 900), "status event")
    _eq(lease.close("stop"), True, "owned cleanup")
    _eq(len([c for c in fake.calls if c[0][:1] == ("delete",)]), 1, "exactly one delete")

    # Deadlines use the injected monotonic clock only.
    clock = [0.0]
    lease = make(now=lambda: clock[0])
    clock[0] = 44.9
    _eq(lease.deadline_reason(), None, "fresh heartbeat")
    clock[0] = 45.0
    _eq(lease.deadline_reason(), "heartbeat_timeout", "heartbeat deadline")
    lease.last_heartbeat = 45.0
    clock[0] = 1200.0
    _eq(lease.deadline_reason(), "total_deadline", "total deadline")
    lease.signal_reason = "signal:SIGTERM"
    _eq(lease.deadline_reason(), "signal:SIGTERM", "signal reason")

    # stdin loop through pipes: no process, nft or ssh is launched.
    fake, events = _FakeNft([ok, ok, ok]), []
    lease = make(fake, events=events)
    lease.create()
    _eq(_serve(lease, b"heartbeat\ndrop\n"), "eof", "EOF is reported")
    _eq((events, len(fake.calls)), ([], 2), "heartbeat and drop stay silent")
    _eq(lease.close("eof"), True, "EOF cleanup")
    for payload, reason in ((b"bogus\n", "unknown_command"), (b"\xff\n", "non_ascii_input"),
                            (b" drop\n", "unknown_command"), (b"status \n", "unknown_command"),
                            (b"x" * (MAX_LINE + 1) + b"\n", "line_too_long")):
        lease = make()
        _raises(lambda lease=lease, payload=payload: _serve(lease, payload), reason)

    # Every failure path still reaches the single cleanup delete.
    for command, reason in ((lambda l: l.clear(), "clear_failed"),
                            (lambda l: l.status(), "status_failed"),
                            (lambda l: l.drop(), "drop_failed")):
        fake = _FakeNft([ok, NftResult(1, b"", b"denied"), ok])
        lease = make(fake)
        lease.create()
        _raises(lambda lease=lease, command=command: command(lease), reason)
        _eq(lease.close("heartbeat_timeout"), True, "cleanup after " + reason)
        _eq(fake.calls[-1][0], ("delete", "table", "inet", table), "delete owned table")
    events = []
    lease = make(_FakeNft([ok, NftResult(1, b"", b"busy")]), events=events)
    lease.create()
    _eq((lease.close("total_deadline"), events[-1][1]["cleanup"]), (False, False),
        "failed delete is not cleanup")
    fake = _FakeNft([ok, LeaseError("nft_timeout"), ok])
    lease = make(fake)
    lease.create()
    _raises(lease.drop, "nft_timeout")
    _eq((lease.close("nft_timeout"), fake.calls[-1][0]),
        (True, ("delete", "table", "inet", table)), "exception cleanup")
    lease = make(_FakeNft([ok]))
    lease.create()
    _eq((lease.close("signal:SIGTERM"), lease.close("stop"), len(lease.runner.calls)),
        (True, True, 2), "signal cleanup, close is idempotent")

    print("SELFTEST OK")
    return 0


def _build_parser():
    parser = argparse.ArgumentParser(description="Bounded nftables lease for M5 network tests",
                                     allow_abbrev=False)
    parser.add_argument("--execute", action="store_true", help="apply the lease; otherwise print BLOCKED")
    parser.add_argument("--self-test", action="store_true", dest="self_test", help="run pure-mock checks")
    parser.add_argument("--table")
    parser.add_argument("--a")
    parser.add_argument("--a-port", dest="a_port")
    parser.add_argument("--b")
    parser.add_argument("--b-port", dest="b_port")
    return parser


def main(argv=None):
    args = _build_parser().parse_args(argv)
    if args.self_test:
        try:
            return self_test()
        except AssertionError as exc:
            sys.stderr.write(f"selftest failed: {exc}\n")
            return 1
    if not args.execute:
        print("BLOCKED")
        return 0

    lease, reason, exit_code = None, "error", 1
    try:
        if None in (args.table, args.a, args.a_port, args.b, args.b_port):
            raise LeaseError("missing_argument")
        table, a, a_port, b, b_port = validate_request(args)
        require_runtime()
        lease = Lease(table, a, a_port, b, b_port)
        # Signal and session guards exist before any table can appear.
        lease.install_signals()
        lease.session = ensure_session()
        lease.create()
        if lease.signal_reason is None:
            lease.emit_ready()
            reason = lease.serve(sys.stdin.fileno())
            exit_code = 0 if reason in ("stop", "eof") else 1
        else:
            reason = lease.signal_reason
    except LeaseError as exc:
        reason, exit_code = exc.reason, 1
        sys.stderr.write(f"lease error: {reason}\n")
    except Exception:  # noqa: BLE001 - every unexpected command failure still reaches the rollback finally.
        reason, exit_code = "internal_error", 1
        sys.stderr.write("lease error: internal_error\n")
    finally:
        if lease is not None and not lease.close(reason):
            exit_code = 1
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
