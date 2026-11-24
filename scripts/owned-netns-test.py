#!/usr/bin/env -S uv run --script
"""Run one Rust test beside a keeper inside a new, owned user/network namespace."""
import argparse
import os
import pathlib
import select
import subprocess
import sys


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=pathlib.Path)
    parser.add_argument('test')
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    if os.environ.get('MESH_TEST_OWNED_DRIVER') != '1':
        env = dict(os.environ, MESH_TEST_OWNED_DRIVER='1')
        return subprocess.run(
            ['unshare', '--user', '--map-root-user', '--net', sys.executable,
             str(pathlib.Path(__file__).resolve()), str(binary), args.test],
            env=env, timeout=100, check=False,
        ).returncode
    mapping = pathlib.Path('/proc/self/uid_map').read_text().split()
    if mapping == ['0', '0', '4294967295']:
        raise RuntimeError('OWNED_USER_NAMESPACE_REQUIRED')
    keeper = subprocess.Popen(
        ['unshare', '--net', 'sh', '-c', 'printf "ready\\n"; exec sleep 90'],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
    )
    try:
        if not select.select([keeper.stdout], [], [], 5)[0]:
            raise RuntimeError('OWNED_KEEPER_TIMEOUT')
        if keeper.stdout.readline() != b'ready\n':
            raise RuntimeError('OWNED_KEEPER_FAILED')
        inode = os.stat(f'/proc/{keeper.pid}/ns/net').st_ino
        env = dict(os.environ, MESH_TEST_OWNED_KERNEL='1', MESH_OWNED_ROUTES_PID=str(keeper.pid),
                   MESH_OWNED_ROUTES_INODE=str(inode))
        return subprocess.run(
            [str(binary), args.test, '--exact', '--ignored', '--nocapture', '--test-threads=1'],
            env=env, timeout=85, check=False,
        ).returncode
    finally:
        keeper.terminate()
        try:
            keeper.wait(timeout=3)
        except subprocess.TimeoutExpired:
            keeper.kill()
            keeper.wait(timeout=3)


if __name__ == '__main__':
    raise SystemExit(main())
