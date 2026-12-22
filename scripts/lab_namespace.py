"""在独立挂载命名空间中屏蔽宿主 Bee 配置。"""
import os


def isolated_command(maps, name):
    # 比较发起者的命名空间，不能假定它与 PID 1 相同。读取失败时不得继续挂载。
    parent = os.readlink('/proc/self/ns/mnt')
    if not parent:
        raise RuntimeError('MOUNT_NAMESPACE_ANCHOR_REQUIRED')
    return ['unshare', '--user', *maps, '--mount', '--propagation', 'private', '--net', '--',
            'sh', '-ec',
            'current=$(readlink /proc/self/ns/mnt) && test -n "$current" && '
            'test -n "${1:-}" && test "$current" != "$1" || '
            '{ echo OWNED_MOUNT_NAMESPACE_REQUIRED >&2; exit 3; }; shift; '
            'if [ -d /etc/bee ]; then mount -t tmpfs -o size=64k tmpfs /etc/bee; fi; '
            'exec "$@"', name, parent]
