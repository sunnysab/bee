#!/usr/bin/env python3
"""Tiny HTTP rendezvous for the netns lab: each side publishes its STUN mapping,
then reads the peer's. Replaces the fragile cross-ssh exchange."""
import json, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STORE = {}
# keyed by (run_id, side) so stale entries from earlier runs can never be read
LOCK = threading.Lock()

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        j = json.loads(self.rfile.read(n))
        with LOCK:
            STORE[(j.get('run', ''), j['side'])] = j
        self._send(200, {'ok': True})
    def do_GET(self):
        if self.path.startswith('/peer/'):
            # /peer/<run>/<side>
            parts = self.path.strip('/').split('/')
            run = parts[1] if len(parts) > 2 else ''
            side = parts[-1]
            other = 'B' if side == 'A' else 'A'
            with LOCK:
                self._send(200, STORE.get((run, other), {}))
        else:
            self._send(404, {})

if __name__ == '__main__':
    host, _, port = (sys.argv[1] if len(sys.argv) > 1 else '0.0.0.0:8080').rpartition(':')
    print(f'rendezvous on {host}:{port}', flush=True)
    ThreadingHTTPServer((host or '0.0.0.0', int(port)), H).serve_forever()
