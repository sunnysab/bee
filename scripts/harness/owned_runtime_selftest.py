"""Unprivileged regression checks for harness route probes and pipe I/O."""
import os
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from owned_runtime import JsonLineReader, OwnedProcess


def self_checks(preflight, inspect, ns, Blocked, Fixture, cleanup):
    check = unittest.TestCase()
    failures = []

    def valid(argv):
        output = '1: lo: <LOOPBACK>\n' if 'link' in argv else ''
        return subprocess.CompletedProcess(argv, 0, output, '')

    for family in ('-4', '-6'):
        for fault in (None, 1, FileNotFoundError('ip'), subprocess.TimeoutExpired('ip', 10)):
            def command(argv, **kwargs):
                if family in argv and 'route' in argv:
                    if isinstance(fault, Exception):
                        raise fault
                    return None if fault is None else subprocess.CompletedProcess(argv, fault, '', '')
                return valid(argv)

            try:
                with patch('subprocess.run', side_effect=command):
                    checks, problems = preflight()
                    check.assertIsNone(checks['default_routes'])
                    check.assertTrue(any(f'cannot verify {family} default routes' in p for p in problems))

                    # Exercise the same production command wrapper for the child probes.
                    with patch.dict(inspect.__globals__, {'ns': lambda _, argv: preflight.__globals__['run'](argv)}):
                        with check.assertRaisesRegex(Blocked, f'cannot verify {family} default routes'):
                            inspect(123)
            except AssertionError as exc:
                failures.append(f'route probe {family}, {fault!r}: {exc}')

    # No subprocess may ever be launched for an arbitrary PID passed to legacy ns().
    try:
        with patch('subprocess.run') as run:
            check.assertIsNone(ns(os.getpid(), ['ip', 'link', 'show']))
            run.assert_not_called()
    except AssertionError as exc:
        failures.append(f'unregistered namespace command: {exc}')

    def partial_and_eof():
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, 'rb') as stream, os.fdopen(write_fd, 'wb', buffering=0) as writer:
            pipe = JsonLineReader(stream)
            writer.write(b'{"chunk":')
            with check.assertRaises(TimeoutError):
                pipe.read(time.monotonic() + 0.05)
            # Both lines are present in one write, and get consumed under the same deadline.
            writer.write(b'1}\n{"chunk":2}\nlast')
            deadline = time.monotonic() + 2
            check.assertEqual(pipe.read(deadline), {'chunk': 1})
            check.assertEqual(pipe.read(deadline), {'chunk': 2})
            writer.close()
            with check.assertRaisesRegex(EOFError, 'incomplete'):
                pipe.read(deadline)

    def empty_eof_and_bound():
        read_fd, write_fd = os.pipe()
        os.close(write_fd)
        with os.fdopen(read_fd, 'rb') as stream:
            with check.assertRaisesRegex(EOFError, 'reached EOF'):
                JsonLineReader(stream).read(time.monotonic() + 2)
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, 'rb') as stream, os.fdopen(write_fd, 'wb', buffering=0) as writer:
            writer.write(b' ' * 17)
            with check.assertRaisesRegex(ValueError, 'exceeds limit'):
                JsonLineReader(stream, limit=16).read(time.monotonic() + 2)

    def filled_stderr_and_cleanup():
        fixture = Fixture()
        process = fixture.spawn([sys.executable, '-c',
                                 'import sys; sys.stderr.write("x" * (2**20) + "\\ntail\\n"); '
                                 'sys.stderr.flush(); print("{}", flush=True); sys.stdin.read()'],
                                stdin=subprocess.PIPE)
        try:
            pipe = OwnedProcess.for_process(process)
            check.assertEqual(pipe.reader().read(time.monotonic() + 5), {})
            check.assertEqual(pipe.stderr_tail(), 'tail')
        finally:
            cleaned = cleanup(fixture, None)
        check.assertTrue(cleaned['reaped'])
        check.assertEqual(process.returncode, 0)
        check.assertTrue(all(stream.closed for stream in (process.stdin, process.stdout, process.stderr)))

    for test in (partial_and_eof, empty_eof_and_bound, filled_stderr_and_cleanup):
        try:
            test()
        except (AssertionError, EOFError, TimeoutError, ValueError, OSError) as exc:
            failures.append(f'{test.__name__}: {exc}')
    return failures
