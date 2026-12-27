#!/usr/bin/env python3
"""按节点的 Mesh 监听顺序把 Peering v2 控制文件转换为独立的 v3 文件。"""

import argparse
import json
import os
import stat
from pathlib import Path

LIMIT = 1024 * 1024


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('JSON 字段重复')
    return obj


def migrate(source, families):
    with source.open('rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError('输入必须是权限为 0600 的普通文件')
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError('输入超过 1 MiB')
    store = json.loads(data, object_pairs_hook=unique_object)
    if not isinstance(store, dict) or store.get('version') != 2 or not isinstance(store.get('dht', []), list):
        raise ValueError('需要 v2 控制文件')
    seen = set()
    for entry in store.get('dht', []):
        if not isinstance(entry, dict) or set(entry) != {'relation', 'socket', 'mode', 'key_file', 'key_generation', 'bootstrap'}:
            raise ValueError('无效的 v2 DHT 记录')
        relation = entry['relation']
        if not isinstance(relation, str) or not relation or relation in seen:
            raise ValueError('关系标识无效或重复')
        seen.add(relation)
        index = entry.pop('socket')
        if type(index) is not int or not 0 <= index < len(families):
            raise ValueError('请按原监听顺序提供覆盖所有 DHT 出口的 --family 参数')
        entry['ipv4_socket'] = index if families[index] == 'ipv4' else None
        entry['ipv6_socket'] = index if families[index] == 'ipv6' else None
    store['version'] = 3
    result = json.dumps(store, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode()
    if len(result) > LIMIT:
        raise ValueError('输出超过 1 MiB')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--family', action='append', choices=['ipv4', 'ipv6'], default=[], help='从 socket 0 开始按监听顺序重复指定')
    args = parser.parse_args()
    if len(args.family) > 8:
        parser.error('最多支持 8 个监听')
    try:
        result = migrate(args.source, args.family)
        fd = os.open(args.destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as output:
            output.write(result)
    except (ValueError, OSError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
