#!/usr/bin/env python3
"""Bounded loopback Exposure harness; no experiment without --execute."""

import argparse
import hashlib
import importlib.util
import json
import os
import select
import signal
import socket
import ssl
import struct
import sys
import threading
import time
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    'netns_tcp_lab', Path(__file__).with_name('netns-tcp-lab.py')
)
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
require = base.require
ADDRESS = '127.0.0.1'
PORT = 47822
SAMPLE = b'\x16\x03\x03opaque-TLS-tagged-bytes\x00SSH-2.0-opaque-sample\r\n'


def fixed_hex(value, size):
    raw = bytes.fromhex(value)
    require(len(raw) == size, 'BAD_WIRE_FIELD_WIDTH')
    return raw


def lease_body(exposure, service, head, address=ADDRESS, public=False):
    return (
        fixed_hex(exposure, 16)
        + fixed_hex(service, 16)
        + b'\x04'
        + bytes(12)
        + socket.inet_aton(address)
        + struct.pack('>HB', PORT, 1)
        + b'\x04'
        + bytes(12)
        + socket.inet_aton(ADDRESS)
        + b'\x20'
        + struct.pack('>HI', 2, 65536)
        + fixed_hex(head, 32)
        + bytes([3 if public else 2])
    )


def policy_body(service, effect, parents=()):
    require(effect in (1, 2) and len(parents) <= 1, 'BAD_POLICY_TEST_INPUT')
    return (
        b'\x01'
        + fixed_hex(service, 16)
        + b'\x05'
        + bytes(32)
        + b'\x01\x04'
        + bytes([effect, len(parents)])
        + b''.join(fixed_hex(parent, 32) for parent in parents)
    )


def expect_error(actor, control, code):
    method, params = control
    try:
        actor.command(method, 'exposed', params)
    except RuntimeError as error:
        require(
            str(error).startswith('MEMBER_COMMAND:') and code in str(error),
            'WRONG_COMMAND_ERROR:' + str(error),
        )
        return {'expected': code, 'receipt': str(error)}
    raise RuntimeError('EXPECTED_COMMAND_REJECTION:' + code)


def closed(stream):
    try:
        require(stream.recv(1) == b'', 'REJECTED_CONNECTION_FORWARDED')
        return 'eof'
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        return 'reset'


def client_guard(address, port):
    require(
        Path('/proc/self/uid_map').read_text().split() != ['0', '0', '4294967295'],
        'OWNED_USER_NAMESPACE_REQUIRED',
    )
    require(
        os.readlink('/proc/self/ns/net') == os.readlink(f'/proc/{os.getppid()}/ns/net'),
        'HOST_CLIENT_NAMESPACE_REQUIRED',
    )
    require(address == ADDRESS and port == PORT, 'FIXED_LOOPBACK_TARGET_REQUIRED')


def emit(row):
    print(json.dumps(row), flush=True)


def client(mode, address, port):
    client_guard(address, port)

    def expired(number, frame):
        raise RuntimeError('CLIENT_TOTAL_DEADLINE')

    signal.signal(signal.SIGALRM, expired)
    signal.alarm(8)

    def connect(source=ADDRESS):
        stream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            stream.settimeout(7)
            stream.bind((source, 0))
            stream.connect((address, port))
            return stream
        except BaseException:
            stream.close()
            raise

    def transfer(stream, data, label=None):
        require(len(data) <= 1024 * 1024, 'CLIENT_PAYLOAD_BUDGET')
        stream.sendall(data)
        stream.shutdown(socket.SHUT_WR)
        reply = (label or b'') + base.receive(stream, 40 if label else 56)
        result = base.verify(reply, data)
        require(result['backend'] in ('backend-1', 'backend-2'), 'UNEXPECTED_BACKEND')
        require(stream.recv(1) == b'', 'BACKEND_FIN_NOT_PROPAGATED')
        return result

    if mode == 'refused':
        try:
            with connect():
                raise RuntimeError('RETIRED_LISTENER_STILL_OPEN')
        except ConnectionRefusedError:
            emit({'event': 'refused'})
    elif mode in ('wrong-source', 'reject'):
        with connect('127.0.0.2' if mode == 'wrong-source' else ADDRESS) as stream:
            emit({'event': 'rejected', 'closure': closed(stream)})
    elif mode in ('sample', 'rate'):
        data = SAMPLE if mode == 'sample' else b'r' * (256 * 1024)
        started = time.monotonic()
        with connect() as stream:
            result = transfer(stream, data)
        elapsed = time.monotonic() - started
        if mode == 'rate':
            require(elapsed >= 3.4, 'SIGNED_RATE_NOT_ENFORCED')
        emit({'event': 'transferred', 'elapsed_seconds': elapsed, **result})
    elif mode == 'hold':
        with connect() as stream:
            label = base.receive(stream, 16)
            require(len(label) == 16, 'HOLD_BACKEND_UNREACHED')
            emit({'event': 'held', 'backend': label.decode().strip()})
            closure = closed(stream)
        emit({'event': 'closed', 'closure': closure, 'wall': time.time()})
    elif mode == 'limit':
        streams = []
        try:
            labels = []
            for _ in range(2):
                stream = connect()
                streams.append(stream)
                labels.append(base.receive(stream, 16))
                require(len(labels[-1]) == 16, 'LIMIT_REJECTED_BELOW_BUDGET')
            with connect() as extra:
                closure = closed(extra)
            emit({'event': 'limited', 'held': 2, 'closure': closure})
            ready, _, _ = select.select([sys.stdin], [], [], 5)
            require(ready and bool(sys.stdin.readline()), 'LIMIT_CONTROL_DEADLINE')
            results = [
                transfer(stream, b'', label) for stream, label in zip(streams, labels)
            ]
            emit({'event': 'drained', 'results': results})
        finally:
            for stream in streams:
                stream.close()
    else:
        raise RuntimeError('UNKNOWN_CLIENT_MODE')


def tls_payload_size(header):
    require(len(header) == 4, 'TLS_PAYLOAD_HEADER_MISSING')
    length = int.from_bytes(header, 'big')
    require(0 < length <= 4096, 'TLS_PAYLOAD_BUDGET')
    return length


def fd_path(value):
    fd = int(value)
    require(fd >= 3 and os.fstat(fd).st_size > 0, 'TLS_MEMFD_REQUIRED')
    require(
        os.readlink(f'/proc/self/fd/{fd}').startswith('/memfd:exposure-tls-'),
        'TLS_MEMFD_REQUIRED',
    )
    return f'/proc/self/fd/{fd}'


def tls_deadline(seconds):
    def expired(number, frame):
        raise RuntimeError('TLS_HELPER_TOTAL_DEADLINE')

    signal.signal(signal.SIGALRM, expired)
    signal.alarm(seconds)


def tls_backend(address, port, cert, key, peer):
    base.owned_child(address, port)
    require(port == 8080, 'TLS_BACKEND_PORT_REQUIRED')
    tls_deadline(30)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(fd_path(cert), fd_path(key))
    context.load_verify_locations(cafile=fd_path(peer))
    context.verify_mode = ssl.CERT_REQUIRED

    def serve(raw):
        try:
            with raw:
                raw.settimeout(5)
                with context.wrap_socket(raw, server_side=True) as stream:
                    require(
                        bool(stream.getpeercert()), 'TLS_CLIENT_CERTIFICATE_MISSING'
                    )
                    stream.sendall(b'backend-2'.ljust(16, b' '))
                    length = tls_payload_size(base.receive(stream, 4))
                    data = base.receive(stream, length)
                    require(len(data) == length, 'TLS_PAYLOAD_TRUNCATED')
                    peer_subject = stream.getpeercert()['subject']
                    version = stream.version()
                    stream.sendall(
                        hashlib.sha256(data).digest() + length.to_bytes(8, 'big')
                    )
                    with stream.unwrap():
                        pass
                    emit(
                        {
                            'event': 'mtls_backend_verified',
                            'client_subject': peer_subject,
                            'tls_version': version,
                            'verify_mode': 'CERT_REQUIRED',
                            'close_notify': True,
                        }
                    )
        except (OSError, RuntimeError):
            # Plain TCP health probes and unauthenticated TLS carry no application data.
            return

    workers = []
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((address, port))
        listener.listen(4)
        emit({'event': 'tls_backend_ready', 'verify_mode': 'CERT_REQUIRED'})
        until = time.monotonic() + 29
        while time.monotonic() < until:
            ready, _, _ = select.select([listener, sys.stdin], [], [], 0.2)
            if sys.stdin in ready and not sys.stdin.readline():
                break
            if listener not in ready:
                continue
            raw, _ = listener.accept()
            workers = [worker for worker in workers if worker.is_alive()]
            if len(workers) >= 4:
                raw.close()
                continue
            worker = threading.Thread(target=serve, args=(raw,), daemon=True)
            workers.append(worker)
            worker.start()


def tls_client(mode, server, cert, key):
    client_guard(ADDRESS, PORT)
    require(mode in ('anonymous', 'authenticated'), 'BAD_TLS_CLIENT_MODE')
    tls_deadline(8)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=fd_path(server))
    if mode == 'authenticated':
        context.load_cert_chain(fd_path(cert), fd_path(key))
    require(
        context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED,
        'TLS_SERVER_VERIFICATION_REQUIRED',
    )
    try:
        with (
            socket.create_connection((ADDRESS, PORT), timeout=5) as raw,
            context.wrap_socket(raw, server_hostname='mesh-exposure.test') as stream,
        ):
            label = base.receive(stream, 16)
            require(mode == 'authenticated', 'ANONYMOUS_TLS_RECEIVED_APPLICATION_DATA')
            require(label == b'backend-2'.ljust(16, b' '), 'TLS_BACKEND_LABEL_MISMATCH')
            payload = b'authenticated end-to-end TLS payload\x00' + SAMPLE
            stream.sendall(struct.pack('>I', len(payload)) + payload)
            result = base.verify(label + base.receive(stream, 40), payload)
            version, subject = stream.version(), stream.getpeercert()['subject']
            with stream.unwrap():
                pass
            emit(
                {
                    'event': 'mtls_verified',
                    'tls_version': version,
                    'server_subject': subject,
                    'verify_mode': 'CERT_REQUIRED',
                    'close_notify': True,
                    **result,
                }
            )
    except ssl.SSLCertVerificationError:
        raise
    except ssl.SSLError as error:
        require(
            mode == 'anonymous'
            and error.reason
            in ('TLSV13_ALERT_CERTIFICATE_REQUIRED', 'SSLV3_ALERT_HANDSHAKE_FAILURE'),
            'UNEXPECTED_TLS_FAILURE:' + str(error.reason),
        )
        emit(
            {
                'event': 'mtls_rejected',
                'reason': error.reason,
                'application_label_received': False,
            }
        )


def run(ctx):
    running, actors = ctx['running'], ctx['actors']
    output, report = ctx['output'], ctx['report']
    cases = report['cases']
    service = ctx['public']['service']['id']
    require(
        all(
            os.stat('/proc/self/ns/net').st_ino != keeper['inode']
            for keeper in ctx['keepers']
        ),
        'CLIENT_INSIDE_BUSINESS_NAMESPACE',
    )
    serial = 0

    def spawn(mode):
        nonlocal serial
        serial += 1
        actor = base.Actor(
            [
                sys.executable,
                '-B',
                str(Path(__file__).resolve()),
                '--client',
                mode,
                ADDRESS,
                str(PORT),
            ],
            output,
            f'external-{serial}-{mode}',
        )
        actors.append(actor)
        return actor

    def result(mode, event):
        return spawn(mode).wait(event, timeout=8)

    def expose(exposure):
        return ('local.expose', {'exposure': exposure})

    def activate(exposure):
        method, params = expose(exposure)
        row = running[0].command(method, 'exposed', params)
        require(row['listen'] == f'{ADDRESS}:{PORT}', 'UNEXPECTED_EXPOSURE_LISTENER')
        return row

    def status(exposure):
        return running[0].command(
            'local.exposure_status', 'exposure_status', {'exposure': exposure}
        )

    def drained(exposure):
        return base.wait_until(
            lambda: status(exposure)['active'] == 0,
            'external connections drained',
            timeout=2,
        )

    def publish_policy(actor, effect, parents=()):
        body = policy_body(service, effect, parents)
        row = actor.command(
            'local.policy',
            'policy',
            {'body': body.hex(), 'expires': int(time.time()) + 120},
        )
        return row['id'], body

    def gossip(body, index):
        state = ctx['work'] / f'state-{index}' / 'service' / 'service.state'
        base.wait_until(
            lambda: body in state.read_bytes(), 'signed policy gossip', timeout=5
        )

    def publish(number, head, expires=None, sid=service, address=ADDRESS, public=False):
        exposure = bytes([number]).hex() * 16
        body = lease_body(exposure, sid, head, address, public)
        receipt = running[0].command(
            'local.exposure_lease',
            'exposure_lease',
            {
                'body': body.hex(),
                'expires': expires if expires is not None else int(time.time()) + 60,
            },
        )
        cases[f'lease_{number}'] = {'exposure': exposure, 'receipt': receipt}
        return exposure

    def stopped(exposure):
        row = status(exposure)
        return row if not row['listening'] and row['active'] == 0 else None

    def shutdown_observed(exposure, held, started, name, deadline=1):
        row = base.wait_until(
            lambda: stopped(exposure), name + ' listener closed', timeout=deadline
        )
        closure = held.wait('closed', timeout=deadline)
        refused = result('refused', 'refused')
        elapsed = time.monotonic() - started
        require(row['active'] == 0, 'CLOSED_EXPOSURE_STILL_ACTIVE')
        require(elapsed <= deadline, name.upper() + '_CLOSURE_OVER_ONE_SECOND')
        cases[name] = {
            'status': row,
            'held': closure,
            'listener': refused,
            'elapsed_seconds': elapsed,
        }

    head, allow_body = publish_policy(running[0], 1)
    cases['external_allow'] = {'id': head}
    exposure = publish(1, head)
    cases['default_disabled'] = expect_error(
        running[1], expose(exposure), 'EXPOSURE_DISABLED'
    )
    cases['metadata_no_listener'] = result('refused', 'refused')
    bad_sid = (
        bytes([bytes.fromhex(service)[0] ^ 1]) + bytes.fromhex(service)[1:]
    ).hex()
    bad = publish(2, head, sid=bad_sid)
    cases['wrong_service'] = expect_error(
        running[0], expose(bad), 'EXPOSURE_POLICY_NOT_CURRENT'
    )
    public = publish(3, head, address='192.0.2.1', public=True)
    cases['no_real_network_permit'] = expect_error(
        running[0], expose(public), 'SERVICE_EXPOSURE_REAL_NETWORK_PERMIT_REQUIRED'
    )

    cases['explicit_activation'] = activate(exposure)
    require(status(exposure)['listening'], 'EXPLICIT_LISTENER_MISSING')
    cases['opaque_tls_ssh_sample'] = result('sample', 'transferred')
    drained(exposure)
    before = status(exposure)
    cases['wrong_source'] = result('wrong-source', 'rejected')
    after = status(exposure)
    require(
        after['selections'] == before['selections'], 'WRONG_SOURCE_SELECTED_BACKEND'
    )
    require(after['rejected'] > before['rejected'], 'WRONG_SOURCE_NOT_ACCOUNTED')
    cases['signed_rate_256k'] = result('rate', 'transferred')
    drained(exposure)
    limited = spawn('limit')
    cases['connection_limit'] = limited.wait('limited', timeout=8)
    at_limit = status(exposure)
    require(at_limit['active'] == 2, 'SIGNED_CONNECTION_LIMIT_MISMATCH')
    cases['connection_limit']['status'] = at_limit
    cases['limit_drain'] = limited.command({'drain': True}, 'drained')
    drained(exposure)

    held = spawn('hold')
    held.wait('held', timeout=8)
    started = time.monotonic()
    cases['independent_revoke'] = running[1].command(
        'local.revoke',
        'revoked',
        {'kind': 3, 'target': exposure + '00' * 16},
    )
    shutdown_observed(exposure, held, started, 'revocation')
    cases['retired_id'] = expect_error(running[0], expose(exposure), 'EXPOSURE_RETIRED')

    gossip(allow_body, 1)
    exposure = publish(4, head)
    activate(exposure)
    held = spawn('hold')
    held.wait('held', timeout=8)
    started = time.monotonic()
    deny, deny_body = publish_policy(running[1], 2, [head])
    cases['external_deny'] = {'id': deny}
    shutdown_observed(exposure, held, started, 'acl_deny')
    gossip(deny_body, 0)
    head, _ = publish_policy(running[0], 1, [deny])
    cases['merged_allow'] = {'id': head}
    cases['stale_policy_head'] = expect_error(
        running[0], expose(exposure), 'EXPOSURE_POLICY_NOT_CURRENT'
    )

    expires = int(time.time()) + 3
    exposure = publish(5, head, expires=expires)
    activate(exposure)
    require(status(exposure)['listening'], 'EXPIRING_LISTENER_MISSING')
    held = spawn('hold')
    held.wait('held', timeout=8)
    row = base.wait_until(
        lambda: stopped(exposure), 'lease expiry listener closed', timeout=4
    )
    closure = held.wait('closed', timeout=1)
    require(expires <= closure['wall'] <= expires + 1, 'EXPIRY_CLOSURE_MARGIN')
    require(row['active'] == 0, 'EXPIRED_CONNECTION_STILL_ACTIVE')
    cases['expiry'] = {
        'expires': expires,
        'held': closure,
        'status': row,
        'listener': result('refused', 'refused'),
    }

    latest = running[0].command('local.candidates', 'candidates', {'service': service})
    require(len(latest['items']) == 2, 'EXPECTED_TWO_CURRENT_INSTANCES')
    definitions = {item['definition'] for item in latest['items']}
    require(len(definitions) == 1, 'REGISTRY_DEFINITION_MISMATCH')
    # Withdraw the shared definition to avoid racing the instance renewal ObjectIDs.
    cases['withdraw_definition'] = running[0].command(
        'local.withdraw',
        'withdrawn',
        {'kind': 6, 'target': next(iter(definitions))},
    )
    base.wait_until(
        lambda: (
            not running[0].command(
                'local.candidates', 'candidates', {'service': service}
            )['items']
        ),
        'all signed backends withdrawn',
        timeout=2,
    )
    exposure = publish(6, head)
    cases['no_backend'] = expect_error(
        running[0], expose(exposure), 'SERVICE_DEFINITION_UNAVAILABLE'
    )
    cases['no_open_proxy'] = result('refused', 'refused')

    fds = []
    try:
        credentials = {}
        for role, name, usage in (
            ('server', 'mesh-exposure.test', 'serverAuth'),
            ('client', 'mesh-client.test', 'clientAuth'),
        ):
            key = os.memfd_create(f'exposure-tls-{role}-key', os.MFD_CLOEXEC)
            fds.append(key)
            cert = os.memfd_create(f'exposure-tls-{role}-cert', os.MFD_CLOEXEC)
            fds.append(cert)
            base.checked(
                [
                    'openssl',
                    'req',
                    '-x509',
                    '-newkey',
                    'ed25519',
                    '-noenc',
                    '-days',
                    '1',
                    '-subj',
                    f'/CN={name}',
                    '-addext',
                    f'subjectAltName=DNS:{name}',
                    '-addext',
                    'basicConstraints=critical,CA:TRUE',
                    '-addext',
                    'keyUsage=critical,digitalSignature,keyCertSign',
                    '-addext',
                    f'extendedKeyUsage={usage}',
                    '-keyout',
                    f'/proc/self/fd/{key}',
                    '-out',
                    f'/proc/self/fd/{cert}',
                ],
                pass_fds=(key, cert),
            )
            credentials[role] = (cert, key)
        server_cert, server_key = credentials['server']
        client_cert, client_key = credentials['client']
        original = next(actor for actor in actors if actor.name == 'backend-2')
        require(original.process.poll() is None, 'ORIGINAL_BACKEND_ALREADY_EXITED')
        original.process.terminate()
        original.process.wait(timeout=3)
        members = ctx['public']['members']
        backend = base.Actor(
            base.ns_command(
                ctx['keepers'][2],
                sys.executable,
                '-B',
                str(Path(__file__).resolve()),
                '--tls-backend',
                members[2]['ipv4'],
                '8080',
                str(server_cert),
                str(server_key),
                str(client_cert),
            ),
            output,
            'tls-backend-2',
            pass_fds=(server_cert, server_key, client_cert),
        )
        actors.append(backend)
        cases['mtls_backend'] = backend.wait('tls_backend_ready', timeout=5)
        new_body = base.definition_body(
            ctx['public']['service'], [members[0], members[2]]
        )
        definition = running[0].command(
            'local.definition',
            'definition',
            {
                'body': new_body.hex(),
                'expires': int(time.time()) + 60,
            },
        )['id']
        gossip(new_body, 2)
        instance = running[2].command(
            'local.instance',
            'instance',
            {
                'body': base.instance_body(
                    ctx['public']['service'], members[2], 7, definition
                ).hex(),
            },
        )['id']

        def tls_candidate():
            row = running[0].command(
                'local.candidates', 'candidates', {'service': service}
            )
            items = row['items']
            return (
                row
                if len(items) == 1
                and items[0]['definition'] == definition
                and items[0]['node'] == members[2]['node']
                else None
            )

        cases['mtls_registry'] = base.wait_until(
            tls_candidate, 'signed TLS backend', timeout=5
        )
        cases['mtls_registry']['published_instance'] = instance
        exposure = publish(7, head)
        cases['mtls_activation'] = activate(exposure)
        for mode, event, inherited in (
            ('anonymous', 'mtls_rejected', (server_cert,)),
            ('authenticated', 'mtls_verified', (server_cert, client_cert, client_key)),
        ):
            actor = base.Actor(
                [
                    sys.executable,
                    '-B',
                    str(Path(__file__).resolve()),
                    '--tls-client',
                    mode,
                    str(server_cert),
                    str(client_cert),
                    str(client_key),
                ],
                output,
                'tls-client-' + mode,
                pass_fds=inherited,
            )
            actors.append(actor)
            cases[event] = actor.wait(event, timeout=8)
        cases['mtls_backend_verified'] = backend.wait(
            'mtls_backend_verified', timeout=5
        )
        drained(exposure)
        cases['mtls_stop'] = running[0].command(
            'local.stop_exposure', 'exposure_stopped', {'exposure': exposure}
        )
        cases['mtls_stopped_listener'] = result('refused', 'refused')
    finally:
        for fd in reversed(fds):
            os.close(fd)
    report['external_client_scope'] = (
        'host-netns ordinary TCP; opaque samples and backend-authenticated mTLS'
    )


def self_test():
    exposure, service, head = '01' * 16, '02' * 16, '03' * 32
    body = lease_body(exposure, service, head)
    require(len(body) == 109 and body[:16] == bytes([1]) * 16, 'LEASE_SIZE_OR_ID')
    require(
        body[32:52]
        == b'\x04' + bytes(12) + b'\x7f\x00\x00\x01' + struct.pack('>HB', PORT, 1),
        'LEASE_LISTEN_LAYOUT',
    )
    require(
        body[52:70] == b'\x04' + bytes(12) + b'\x7f\x00\x00\x01\x20',
        'LEASE_SOURCE_LAYOUT',
    )
    require(
        body[70:76] == struct.pack('>HI', 2, 65536)
        and body[76:108] == bytes([3]) * 32
        and body[108] == 2,
        'LEASE_SUFFIX',
    )
    require(
        lease_body(exposure, service, head, '192.0.2.1', True)[-1] == 3,
        'PUBLIC_METADATA_FLAG',
    )
    allow = policy_body(service, 1)
    require(
        len(allow) == 54
        and allow
        == b'\x01' + bytes([2]) * 16 + b'\x05' + bytes(32) + b'\x01\x04\x01\x00',
        'POLICY_KEY_LAYOUT',
    )
    require(
        policy_body(service, 2, [head]) == allow[:52] + b'\x02\x01' + bytes([3]) * 32,
        'POLICY_PARENT_LAYOUT',
    )

    class FakeActor:
        def command(self, method, event, params):
            raise RuntimeError('MEMBER_COMMAND:EXPOSURE_DISABLED')

    class FakeStream:
        def __init__(self, value):
            self.value = value

        def recv(self, count):
            if isinstance(self.value, Exception):
                raise self.value
            return self.value

    require(closed(FakeStream(b'')) == 'eof', 'EOF_CHECK')
    require(closed(FakeStream(ConnectionResetError())) == 'reset', 'RESET_CHECK')
    try:
        closed(FakeStream(TimeoutError()))
    except TimeoutError:
        pass
    else:
        raise RuntimeError('TIMEOUT_COUNTED_AS_CLOSURE')
    try:
        closed(FakeStream(b'x'))
    except RuntimeError:
        pass
    else:
        raise RuntimeError('FORWARDED_DATA_COUNTED_AS_REJECTION')
    expect_error(FakeActor(), ('local.expose', {}), 'EXPOSURE_DISABLED')
    try:
        expect_error(FakeActor(), ('local.expose', {}), 'EXPOSURE_RETIRED')
    except RuntimeError as error:
        require(
            str(error).startswith('WRONG_COMMAND_ERROR:'), 'ERROR_CHECK_FALSE_POSITIVE'
        )
    else:
        raise RuntimeError('ERROR_CHECK_ACCEPTED_WRONG_REASON')
    reply = (
        b'backend-1'.ljust(16, b' ')
        + hashlib.sha256(SAMPLE).digest()
        + len(SAMPLE).to_bytes(8, 'big')
    )
    require(base.verify(reply, SAMPLE)['bytes'] == len(SAMPLE), 'DIGEST_SELF_CHECK')
    for invalid in ('', '01' * 15, '01' * 17):
        try:
            fixed_hex(invalid, 16)
        except RuntimeError:
            pass
        else:
            raise RuntimeError('WIRE_WIDTH_CHECK_MISSING')
    for length in (1, 4096):
        require(
            tls_payload_size(struct.pack('>I', length)) == length, 'TLS_LENGTH_CHECK'
        )
    for header in (b'', b'\x00' * 3, bytes(4), struct.pack('>I', 4097)):
        try:
            tls_payload_size(header)
        except RuntimeError:
            pass
        else:
            raise RuntimeError('TLS_PAYLOAD_LIMIT_MISSING')
    print('SELF_TEST PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--client', nargs=3, help=argparse.SUPPRESS)
    parser.add_argument('--tls-backend', nargs=5, help=argparse.SUPPRESS)
    parser.add_argument('--tls-client', nargs=4, help=argparse.SUPPRESS)
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    if args.tls_backend:
        address, port, cert, key, peer = args.tls_backend
        tls_backend(address, int(port), cert, key, peer)
        return 0
    if args.tls_client:
        tls_client(*args.tls_client)
        return 0
    if args.client:
        client(args.client[0], args.client[1], int(args.client[2]))
        return 0
    if not args.execute or not args.binary or not args.output:
        parser.error('explicit --execute, --binary and new --output required')
    if not args.binary.is_absolute() or not args.output.is_absolute():
        parser.error('binary and output must be absolute')
    return base.execute(args.binary, args.output, scenario=run)


if __name__ == '__main__':
    raise SystemExit(main())
