#!/usr/bin/env python3
"""Open the original physical NetNS reference before entering the member UserNS."""

import fcntl
import hashlib
import json
import os
import sys
import time
from pathlib import Path

stage = Path(sys.argv[1])
role = sys.argv[2]
expected_hash = sys.argv[3]
if not stage.is_absolute() or role not in ('member', 'external-client', 'guest'):
    raise RuntimeError('BAD_ANCHOR_LAUNCH_ARGUMENT')
if Path('/proc/thread-self/uid_map').read_text().split() != ['0', '0', '4294967295']:
    raise RuntimeError('INITIAL_USER_NAMESPACE_REQUIRED')
script = stage / (
    'scripts/m6-native-guest.py' if role == 'guest' else 'scripts/m6-native-campus.py'
)
if hashlib.sha256(script.read_bytes()).hexdigest() != expected_hash:
    raise RuntimeError('HARNESS_HASH_MISMATCH')
fd = os.open('/proc/thread-self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
try:
    info = os.fstat(fd)
    if fd < 3 or info.st_ino == 0 or fcntl.ioctl(fd, 0xB703) != 0x40000000:
        raise RuntimeError('ORIGINAL_NETNS_FD_REQUIRED')
    config = stage / {
        'member': 'member-config.json',
        'guest': 'guest-config.json',
        'external-client': 'external-config.json',
    }[role]
    command = [
        '/usr/bin/python3',
        '-B',
        str(script),
        '--' + role,
        str(config),
        '--physical-netns-fd',
        str(fd),
    ]
    if role in ('member', 'guest'):
        command = ['/usr/bin/unshare', '--user', '--map-root-user', '--', *command]
    os.set_inheritable(fd, True)
    print(
        json.dumps(
            {
                'event': 'physical_anchor_opened',
                'opened_at_unix': time.time(),
                'role': role,
                'uid': os.getuid(),
                'netns_fd': fd,
                'netns_dev': info.st_dev,
                'netns_inode': info.st_ino,
                'userns_inode': os.stat('/proc/thread-self/ns/user').st_ino,
                'fd_inheritable': os.get_inheritable(fd),
                'exec_argv': command,
                'harness_sha256': expected_hash,
            }
        ),
        flush=True,
    )
    os.execv(command[0], command)
finally:
    os.close(fd)
