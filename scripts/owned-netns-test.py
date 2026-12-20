#!/usr/bin/env -S uv run --script
"""Run one Rust test beside a keeper inside a new, owned user/network namespace."""
import argparse
import os
import pathlib
import select
import subprocess
import sys
import time


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=pathlib.Path)
    parser.add_argument('test')
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    return subprocess.run(
        ['unshare', '--user', '--map-root-user', '--net', sys.executable, '-c',
         'import runpy, sys; raise SystemExit(runpy.run_path(sys.argv[1])["run_owned"](*sys.argv[2:]))',
         str(pathlib.Path(__file__).resolve()), str(binary), args.test],
        timeout=100, check=False,
    ).returncode


def run_owned(binary: str, test: str) -> int:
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
        env = dict(os.environ, BEE_TEST_OWNED_KERNEL='1', BEE_TEST_OWNED_ROUTES_PID=str(keeper.pid),
                   BEE_TEST_OWNED_ROUTES_INODE=str(inode))
        deadline = time.monotonic() + 85
        selection = subprocess.run(
            [binary, test, '--exact', '--ignored', '--list'],
            env=env, timeout=max(0.001, deadline - time.monotonic()),
            capture_output=True, text=True, check=False,
        )
        if selection.returncode != 0 or [line for line in selection.stdout.splitlines()
                                        if line.endswith((': test', ': benchmark'))] != [test + ': test']:
            raise RuntimeError('OWNED_TEST_NOT_FOUND_OR_NOT_IGNORED: ' + test)
        return subprocess.run(
            [binary, test, '--exact', '--ignored', '--nocapture', '--test-threads=1'],
            env=env, timeout=max(0.001, deadline - time.monotonic()), check=False,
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
