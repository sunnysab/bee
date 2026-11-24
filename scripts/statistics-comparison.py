#!/usr/bin/env python3
"""Run one fresh-process loopback comparison per statistics mode."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    requests = []

    class Collector(BaseHTTPRequestHandler):
        def do_POST(self):
            self.connection.settimeout(1)
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= 64 * 1024:
                self.send_error(413)
                return
            body = self.rfile.read(length)
            if len(body) != length:
                self.send_error(400)
                return
            index = len(requests)
            (args.output / f'collector-{index:02}.bin').write_bytes(body)
            requests.append({'bytes': length, 'content_type': self.headers.get('Content-Type'), 'path': self.path})
            self.send_response(200)
            self.send_header('Content-Length', '0')
            self.send_header('Connection', 'close')
            self.end_headers()

        def log_message(self, *_):
            pass

    server = HTTPServer(('127.0.0.1', 0), Collector)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    results = []
    try:
        for mode in ['off', 'builtin', 'otel']:
            env = os.environ.copy()
            env['MESH_TEST_STATISTICS_MODE'] = mode
            env['MESH_TEST_OTEL_ENDPOINT'] = f'http://127.0.0.1:{server.server_port}'
            command = [str(args.binary.resolve()), '--ignored', '--exact', 'telemetry::benchmark::three_mode_measurement', '--nocapture']
            completed = subprocess.run(command, env=env, capture_output=True, text=True, timeout=20, check=False)
            (args.output / f'{mode}.stdout.log').write_text(completed.stdout)
            (args.output / f'{mode}.stderr.log').write_text(completed.stderr)
            if completed.returncode:
                raise RuntimeError(f'{mode}: exit {completed.returncode}; see raw logs')
            lines = [line for line in completed.stdout.splitlines() if line.startswith('MANAGEMENT_STATISTICS_RESULT ')]
            if len(lines) != 1:
                raise RuntimeError(f'{mode}: missing unique result')
            result = json.loads(lines[0].split(' ', 1)[1])
            result['command'] = command
            results.append(result)
            print(json.dumps(result), flush=True)
        assert requests and all(item['content_type'] == 'application/x-protobuf' for item in requests)
        report = {'scope': 'single_host_loopback_not_physical_network', 'rounds_per_mode': 1, 'same_feature_enabled_binary': True, 'collector_is_outside_measured_rust_process': True, 'results': results, 'collector_requests': requests, 'public_deployment_allowed': False}
        (args.output / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        assert not thread.is_alive()


if __name__ == '__main__':
    main()
