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
# `mesh-member` is the generic native Member startup mode: its stage config differs and its
# launcher is the reusable script, while the new UserNS and the `--member` flag stay the
# same. It is a harness run mode, never a new SDK Node category.
LAUNCH = {
    'member': ('scripts/m6-native-campus.py', 'member-config.json', '--member', True),
    'mesh-member': (
        'scripts/m6-native-member.py',
        'mesh-member-config.json',
        '--member',
        True,
    ),
    'guest': ('scripts/m6-native-guest.py', 'guest-config.json', '--guest', True),
    'external-client': (
        'scripts/m6-native-campus.py',
        'external-config.json',
        '--external-client',
        False,
    ),
    'external-client-0': ('scripts/m6-native-campus.py', 'client0-config.json', '--external-client', False),
    'external-client-1': ('scripts/m6-native-campus.py', 'client1-config.json', '--external-client', False),
    'external-client-2': ('scripts/m6-native-campus.py', 'client2-config.json', '--external-client', False),
    'external-client-3': ('scripts/m6-native-campus.py', 'client3-config.json', '--external-client', False),
    'exposure-limits': ('limits-client.py', 'limits-config.json', '--run', False),
}
if not stage.is_absolute() or role not in LAUNCH:
    raise RuntimeError('BAD_ANCHOR_LAUNCH_ARGUMENT')
if Path('/proc/thread-self/uid_map').read_text().split() != ['0', '0', '4294967295']:
    raise RuntimeError('INITIAL_USER_NAMESPACE_REQUIRED')
script, config_name, flag, owned_user_namespace = LAUNCH[role]
script = stage / script
if hashlib.sha256(script.read_bytes()).hexdigest() != expected_hash:
    raise RuntimeError('HARNESS_HASH_MISMATCH')
fd = os.open('/proc/thread-self/ns/net', os.O_RDONLY | os.O_CLOEXEC)
try:
    info = os.fstat(fd)
    if fd < 3 or info.st_ino == 0 or fcntl.ioctl(fd, 0xB703) != 0x40000000:
        raise RuntimeError('ORIGINAL_NETNS_FD_REQUIRED')
    command = [
        '/usr/bin/python3',
        '-B',
        str(script),
        flag,
        str(stage / config_name),
        '--physical-netns-fd',
        str(fd),
    ]
    command.extend({'external-client-2': ['--await-revocation']}.get(role, []))
    assert ('--await-revocation' in command) == (role == 'external-client-2')
    if owned_user_namespace:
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
