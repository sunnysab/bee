#!/usr/bin/env python3
"""Tiny HTTP rendezvous for the netns lab: each side publishes its STUN mapping,
then reads the peer's. Replaces the fragile cross-ssh exchange.

The service is deliberately small but still treats its input as untrusted:
request bodies and the in-memory store are bounded, stale entries expire, peer
paths are validated, and 4xx responses are logged at a bounded rate.
"""
import ipaddress
import json
import re
import socket
import sys
import threading
import time
from collections import deque, OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 4096
MAX_STORE = 1024
TTL_SECONDS = 300.0
REQUEST_TIMEOUT = 5.0
MAX_CONNECTIONS = 16
MAX_LOG_PER_WINDOW = 10
LOG_WINDOW_SECONDS = 10.0
MAX_LOG_CHARS = 200

SIDES = ('A', 'B')
_TOKEN_RE = re.compile(r'[A-Za-z0-9._-]{0,128}')
_PEER_PATH_RE = re.compile(r'/peer/(?:(?P<run>[A-Za-z0-9._-]{1,128})/)?(?P<side>[AB])')
_VALUE_RE = re.compile(r'[A-Za-z0-9._:-]{1,128}')

# keyed by (run_id, side) so stale entries from earlier runs can never be read
STORE = OrderedDict()       # (run, side) -> (expiry_monotonic, entry)
LOCK = threading.Lock()

_LOG_TIMES = deque()
_LOG_LOCK = threading.Lock()


def _prune_locked(now):
    """Drop expired entries and enforce the hard store bound. Caller holds LOCK."""
    expired = [key for key, (expiry, _entry) in STORE.items() if expiry <= now]
    for key in expired:
        del STORE[key]
    while len(STORE) > MAX_STORE:
        STORE.popitem(last=False)


def _bounded_log(message):
    """Emit at most MAX_LOG_PER_WINDOW lines per window, with bounded size."""
    now = time.monotonic()
    text = message.replace('\n', ' ').replace('\r', ' ')[:MAX_LOG_CHARS]
    with _LOG_LOCK:
        cutoff = now - LOG_WINDOW_SECONDS
        while _LOG_TIMES and _LOG_TIMES[0] < cutoff:
            _LOG_TIMES.popleft()
        if len(_LOG_TIMES) >= MAX_LOG_PER_WINDOW:
            return
        _LOG_TIMES.append(now)
    print(f'rendezvous: {text}', file=sys.stderr, flush=True)



class H(BaseHTTPRequestHandler):
    timeout = REQUEST_TIMEOUT

    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        self.close_connection = True
        b = json.dumps(obj, separators=(',', ':')).encode()
        try:
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(b)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(b)
        except OSError:
            pass  # client disconnected or the connection deadline expired

    def send_error(self, code, message=None, explain=None):
        # BaseHTTPRequestHandler passes client-controlled text here on parse errors.
        self._reject(405 if code == 501 else code, 'invalid request')

    def _reject(self, code, reason):
        path = getattr(self, 'path', '')[:MAX_LOG_CHARS // 2]
        _bounded_log(f'4xx {code} {reason} path={path!r} client={self.client_address[0]}')
        self._send(code, {'ok': False, 'error': reason})

    def _content_length(self):
        values = self.headers.get_all('Content-Length', [])
        if self.headers.get_all('Transfer-Encoding') or len(values) > 1:
            self._reject(400, 'ambiguous body framing')
            return None
        if not values:
            self._reject(411, 'length required')
            return None
        value = values[0].strip()
        if not value.isascii() or not value.isdecimal() or len(value) > 10:
            self._reject(400, 'bad content length')
            return None
        length = int(value, 10)
        if length > MAX_BODY:
            # Do not read an attacker-declared body just to reject it.
            self.close_connection = True
            self._reject(413, 'body too large')
            return None
        return length

    def _read_json(self):
        length = self._content_length()
        if length is None:
            return None, False
        try:
            body = self.rfile.read(length)
        except TimeoutError:
            self._reject(408, 'request timeout')
            return None, False
        if len(body) != length:
            self._reject(400, 'short body')
            return None, False
        try:
            obj = json.loads(body)
        except (ValueError, RecursionError):
            self._reject(400, 'bad json')
            return None, False
        if not isinstance(obj, dict):
            self._reject(400, 'body must be an object')
            return None, False
        return obj, True

    def _target(self):
        # Check the raw request target; the HTTP parser normalizes leading //.
        return self.requestline.split()[1]

    def do_POST(self):
        if self._target() != '/publish':
            self._reject(404, 'not found')
            return
        j, ok = self._read_json()
        if not ok:
            return

        run = j.get('run', '')
        side = j.get('side')
        ip = j.get('ip')
        port = j.get('port')
        nonce = j.get('nonce')

        if not isinstance(run, str) or run in ('.', '..') or not _TOKEN_RE.fullmatch(run):
            self._reject(400, 'bad run')
            return
        if side not in SIDES:
            self._reject(400, 'bad side')
            return
        try:
            if not isinstance(ip, str) or len(ip) > 15:
                raise ValueError
            ipaddress.IPv4Address(ip)
        except ValueError:
            self._reject(400, 'bad ip')
            return
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            self._reject(400, 'bad port')
            return
        if nonce is not None and (not isinstance(nonce, str) or not _VALUE_RE.fullmatch(nonce)):
            self._reject(400, 'bad nonce')
            return

        with LOCK:
            now = time.monotonic()
            key = (run, side)
            STORE[key] = (now + TTL_SECONDS, j)
            STORE.move_to_end(key)
            _prune_locked(now)
        self._send(200, {'ok': True})

    def do_GET(self):
        path = self._target()
        if path == '/peer/preflight':  # legacy readiness probe, not a peer side
            self._send(200, {})
            return
        if not path.startswith('/peer/'):
            self._reject(404, 'not found')
            return
        match = _PEER_PATH_RE.fullmatch(path)
        if match is None or match['run'] in ('.', '..'):
            self._reject(400, 'bad peer path or side')
            return

        run, side = match['run'] or '', match['side']
        other = 'B' if side == 'A' else 'A'
        with LOCK:
            _prune_locked(time.monotonic())
            item = STORE.get((run, other))
            entry = item[1] if item else {}
        self._send(200, entry)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(*args, **kwargs)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        # A socket inactivity timeout alone can be extended indefinitely by
        # drip-feeding headers or the body. Cap the lifetime of the connection too.
        def expire():
            try:
                request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        timer = threading.Timer(REQUEST_TIMEOUT, expire)
        timer.daemon = True
        try:
            timer.start()
            super().process_request_thread(request, address)
        finally:
            timer.cancel()
            self.slots.release()

    def handle_error(self, request, client_address):
        _bounded_log('connection handler failed')


def main():
    bind = sys.argv[1] if len(sys.argv) > 1 else '0.0.0.0:8080'
    host, _, port = bind.rpartition(':')
    server = Server((host or '0.0.0.0', int(port)), H)
    print(f'rendezvous on {host}:{port}', flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == '__main__':
    main()
