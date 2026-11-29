#!/usr/bin/env python3
"""Focused, non-privileged checks for the punch/rendezvous harness helpers.

Everything here uses loopback and in-process/ephemeral servers only. No netns,
routing, firewall, or external network access is required.
"""
import http.client
import importlib.util
import io
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def load(name):
    path = os.path.join(HERE, name + '.py')
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rendezvous = load('rendezvous')
punch_nonce = load('punch-nonce')
punch_runner = load('punch-runner')
reference_punch = load('reference-punch')


class _LoopbackServerMixin:
    @classmethod
    def setUpClass(cls):
        cls.server = rendezvous.Server(('127.0.0.1', 0), rendezvous.H)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def setUp(self):
        with rendezvous.LOCK:
            rendezvous.STORE.clear()
        with rendezvous._LOG_LOCK:
            rendezvous._LOG_TIMES.clear()

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=2)
        try:
            conn.request(method, path, body=body,
                         headers={'Content-Type': 'application/json'} if body is not None else {})
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def raw_request(self, method, path, headers):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=2)
        try:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            conn.putheader('Host', '127.0.0.1')
            for key, value in headers:
                conn.putheader(key, value)
            conn.endheaders()
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def publish(self, run='r1', side='A', ip='10.0.0.1', port=1234, nonce='abcd'):
        body = json.dumps({'run': run, 'side': side, 'ip': ip,
                           'port': port, 'nonce': nonce}).encode()
        return self.request('POST', '/publish', body)


class RendezvousTests(_LoopbackServerMixin, unittest.TestCase):

    def test_publish_and_peer_roundtrip(self):
        status, _ = self.publish()
        self.assertEqual(status, 200)
        status, raw = self.request('GET', '/peer/r1/B')
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw), {'run': 'r1', 'side': 'A', 'ip': '10.0.0.1',
                                           'port': 1234, 'nonce': 'abcd'})
        status, raw = self.request('GET', '/peer/r1/A')
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw), {})

    def test_legacy_peer_path_and_readiness_probe(self):
        self.publish(run='', side='A')
        status, raw = self.request('GET', '/peer/B')
        self.assertEqual((status, json.loads(raw)['port']), (200, 1234))
        # preflight.sh probes this path and must keep seeing a 200 response.
        status, raw = self.request('GET', '/peer/preflight')
        self.assertEqual((status, json.loads(raw)), (200, {}))

    def test_bad_publish_is_rejected(self):
        cases = [
            {'run': 'r1', 'ip': '10.0.0.1', 'port': 1234},                       # no side
            {'run': 'r1', 'side': 'C', 'ip': '10.0.0.1', 'port': 1234},          # bad side
            {'run': 'r/1', 'side': 'A', 'ip': '10.0.0.1', 'port': 1234},         # bad run
            {'run': 'r1', 'side': 'A', 'ip': '10.0.0.1', 'port': 0},             # bad port
            {'run': 'r1', 'side': 'A', 'ip': '10.0.0.1', 'port': 1234,
             'nonce': 'bad nonce'},                                              # bad nonce
        ]
        for body in cases:
            status, _ = self.request('POST', '/publish', json.dumps(body).encode())
            self.assertEqual(status, 400, body)

    def test_content_length_bounds(self):
        status, _ = self.raw_request('POST', '/publish', [])
        self.assertEqual(status, 411)
        status, _ = self.raw_request('POST', '/publish',
                                     [('Content-Length', 'nope')])
        self.assertEqual(status, 400)
        status, _ = self.raw_request('POST', '/publish',
                                     [('Content-Length', '9' * 100)])
        self.assertEqual(status, 400)
        status, _ = self.raw_request('POST', '/publish',
                                     [('Content-Length', str(rendezvous.MAX_BODY + 1))])
        self.assertEqual(status, 413)
        for headers in ([('Content-Length', '4'), ('Content-Length', '5')],
                        [('Content-Length', '4'), ('Transfer-Encoding', 'chunked')]):
            status, _ = self.raw_request('POST', '/publish', headers)
            self.assertEqual(status, 400)

    def test_connection_deadline_bounds_partial_body(self):
        with mock.patch.object(rendezvous, 'REQUEST_TIMEOUT', 0.2), \
                socket.create_connection(('127.0.0.1', self.port), timeout=2) as peer:
            peer.sendall(b'POST /publish HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\n{')
            # The peer never finishes its request; the server closes it within the deadline.
            self.assertEqual(peer.recv(1), b'')

    def test_peer_path_validation(self):
        for path in ('/peer/a/b/c', '/peer/%2e%2e/A', '/peer/../A', '/peer//A',
                     '/peer/', '/peer', '/peer/C', '/peer/r1/C', '/peer/r1/preflight',
                     '/peer/r1/A?query=1', '//peer/A', 'http://localhost/peer/A'):
            status, _ = self.request('GET', path)
            self.assertIn(status, (400, 404), path)
        status, _ = self.request('GET', '/nope')
        self.assertEqual(status, 404)

    def test_store_ttl_and_size_are_bounded(self):
        self.addCleanup(setattr, rendezvous, 'TTL_SECONDS', rendezvous.TTL_SECONDS)
        self.addCleanup(setattr, rendezvous, 'MAX_STORE', rendezvous.MAX_STORE)
        rendezvous.TTL_SECONDS = 0.02
        self.publish(run='ttl', side='A')
        status, raw = self.request('GET', '/peer/ttl/B')
        self.assertEqual(json.loads(raw)['port'], 1234)
        time.sleep(0.05)
        status, raw = self.request('GET', '/peer/ttl/B')
        self.assertEqual(json.loads(raw), {})

        rendezvous.TTL_SECONDS = 300.0
        rendezvous.MAX_STORE = 2
        for run in ('one', 'two', 'three'):
            self.publish(run=run, side='A')
        _, raw = self.request('GET', '/peer/one/B')
        self.assertEqual(json.loads(raw), {})
        _, raw = self.request('GET', '/peer/three/B')
        self.assertEqual(json.loads(raw)['port'], 1234)

    def test_4xx_logging_is_bounded(self):
        self.addCleanup(setattr, rendezvous, 'MAX_LOG_PER_WINDOW',
                        rendezvous.MAX_LOG_PER_WINDOW)
        self.addCleanup(setattr, rendezvous, 'LOG_WINDOW_SECONDS',
                        rendezvous.LOG_WINDOW_SECONDS)
        rendezvous.MAX_LOG_PER_WINDOW = 3
        rendezvous.LOG_WINDOW_SECONDS = 60.0
        with rendezvous._LOG_LOCK:
            rendezvous._LOG_TIMES.clear()
        capture = io.StringIO()
        with redirect_stderr(capture):
            for i in range(10):
                rendezvous._bounded_log(f'4xx test {i} ' + 'x' * 500)
        lines = [line for line in capture.getvalue().splitlines()
                 if line.startswith('rendezvous:')]
        self.assertEqual(len(lines), 3)
        self.assertTrue(all(len(line) <= rendezvous.MAX_LOG_CHARS + 20 for line in lines))


class PunchVerificationTests(unittest.TestCase):
    def test_peer_packets_require_side_nonce_and_source_ip(self):
        peer = {'ip': '10.0.0.2', 'port': 4321, 'nonce': 'feed'}
        for mod in (punch_nonce, punch_runner):
            with self.subTest(module=mod.__name__):
                # Source port is deliberately not a criterion (ADM/EDM).
                self.assertTrue(mod.verified_peer_packet(
                    b'B:feed', ('10.0.0.2', 9999), 'A', peer))
                self.assertFalse(mod.verified_peer_packet(
                    b'A:feed', ('10.0.0.2', 4321), 'A', peer))       # own side
                self.assertFalse(mod.verified_peer_packet(
                    b'B:beef', ('10.0.0.2', 4321), 'A', peer))       # wrong nonce
                self.assertFalse(mod.verified_peer_packet(
                    b'B:feed', ('10.0.0.3', 4321), 'A', peer))       # wrong IP
                self.assertFalse(mod.verified_peer_packet(
                    b'B:feed', ('10.0.0.2', 4321), 'A', {'ip': '10.0.0.2', 'port': 4321}))

    def test_unknown_or_incomplete_peer_mapping_is_rejected(self):
        for mod in (punch_nonce, punch_runner):
            for peer in ({}, {'ip': '10.0.0.2', 'port': 4321},
                         {'ip': '10.0.0.2', 'port': 0, 'nonce': 'n'},
                         {'ip': '10.0.0.2', 'port': 4321, 'nonce': ''}):
                with self.subTest(module=mod.__name__, peer=peer):
                    self.assertFalse(mod.valid_mapping(peer))


class ReferencePunchTests(unittest.TestCase):
    def write(self, text):
        handle = tempfile.NamedTemporaryFile('w', delete=False)
        try:
            handle.write(text)
            handle.close()
            self.addCleanup(os.unlink, handle.name)
            return handle.name
        except Exception:
            handle.close()
            raise

    def test_peer_mapping_is_read_once_and_validated(self):
        opened = mock.mock_open(read_data='{"ip": "10.0.0.2", "port": 1234}')
        with mock.patch('builtins.open', opened):
            peer = reference_punch.load_peer_mapping('/ignored')
        self.assertEqual(peer['port'], 1234)
        opened().read.assert_called_once()

    def test_bad_peer_mappings_are_rejected(self):
        for text in ('{"port": "1234"}', '{"port": 0}', '{"port": 70000}',
                     '{"port": true}', '{}', '[]', 'not json'):
            with self.subTest(text=text):
                path = self.write(text)
                with self.assertRaises(ValueError):
                    reference_punch.load_peer_mapping(path)

    def test_oversized_peer_mapping_is_rejected(self):
        path = self.write('{"port": 1234}' + ' ' * reference_punch.MAX_PEER_FILE)
        with self.assertRaises(ValueError):
            reference_punch.load_peer_mapping(path)


class _FakeStun(threading.Thread):
    """Loopback STUN server that reports each sender's source tuple."""
    MAGIC = 0x2112A442

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop = False

    def run(self):
        while not self.stop:
            try:
                data, addr = self.sock.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 20:
                continue
            mtype, _length, cookie = struct.unpack('>HHI', data[:8])
            if mtype != 0x0001 or cookie != self.MAGIC:
                continue
            xport = addr[1] ^ (self.MAGIC >> 16)
            xip = bytes(b ^ m for b, m in
                        zip(socket.inet_aton(addr[0]), struct.pack('>I', self.MAGIC)))
            body = (struct.pack('>HH', 0x0020, 8) + b'\x00\x01'
                    + struct.pack('>H', xport) + xip)
            response = struct.pack('>HHI', 0x0101, len(body), self.MAGIC) + data[8:20] + body
            try:
                self.sock.sendto(response, addr)
            except OSError:
                break

    def close(self):
        self.stop = True
        self.join(timeout=2)
        self.sock.close()


class LoopbackPunchTests(_LoopbackServerMixin, unittest.TestCase):
    """Run the real CLIs against loopback-only STUN/rendezvous servers."""

    def setUp(self):
        super().setUp()
        self.stun = _FakeStun()
        self.stun.start()
        self.addCleanup(self.stun.close)

    def run_pair(self, script, extra):
        base = [sys.executable, '-B', os.path.join(HERE, script),
                '--rendezvous', f'127.0.0.1:{self.port}',
                '--stun', f'127.0.0.1:{self.stun.port}',
                '--timeout', '3']
        procs = [subprocess.Popen(base + ['--side', side] + extra,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True)
                 for side in ('A', 'B')]
        try:
            results = [proc.communicate(timeout=10) for proc in procs]
        finally:
            for proc in procs:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate()
        return procs, results

    def test_punch_nonce_clis_verify_each_other(self):
        run = f'test{time.time_ns()}'
        procs, results = self.run_pair('punch-nonce.py', ['--run', run])
        for proc, (out, err) in zip(procs, results):
            self.assertEqual(proc.returncode, 0, out + err)
            self.assertIn('verified_received=', out)

    def test_punch_runner_clis_verify_each_other(self):
        procs, results = self.run_pair('punch-runner.py', [])
        for proc, (out, err) in zip(procs, results):
            self.assertEqual(proc.returncode, 0, out + err)
            self.assertIn('SUCCESS', out)


if __name__ == '__main__':
    unittest.main()
