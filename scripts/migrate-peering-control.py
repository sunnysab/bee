#!/usr/bin/env python3
"""离线迁移 Peering v2/v3 控制文件到 v4，或转换独立的 PID1 文件。

控制文件中的短时派生 credentials 缓存不会迁移：旧嵌套签名不能改签，
需要节点运行时重新获取。迁移不修改输入文件，也不会覆盖输出文件。
v2 控制文件须按原 Mesh 监听顺序提供 --family；v3 不需要。
"""

import argparse
import base64
import binascii
import json
import os
import stat
import sys
from pathlib import Path

LIMIT = 1024 * 1024
PID1_V1_LEN = 156
PID1_V2_LEN = 199


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('JSON 字段重复')
    return obj


def read_source(source):
    with source.open('rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError('输入必须是权限为 0600 的普通文件')
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError('输入超过 1 MiB')
    return data


def migrate_pid1(data):
    if len(data) < 5 or data[:4] != b'PID1':
        raise ValueError('无效的 PID1 标识或长度')
    if data[4] == 1 and len(data) == PID1_V1_LEN:
        # 签名覆盖的是 87 字节正文，不包括标识、版本和新增的作用域。
        return data[:4] + b'\x02' + data[5:92] + bytes(43) + data[92:]
    if data[4] == 2 and len(data) == PID1_V2_LEN:
        return data
    raise ValueError('PID1 版本或长度无效')


def reject_constant(value):
    raise ValueError(f'无效的 JSON 常量: {value}')


def migrate(data, families):
    store = json.loads(data, object_pairs_hook=unique_object, parse_constant=reject_constant)
    if not isinstance(store, dict) or type(store.get('version')) is not int or store['version'] not in (2, 3):
        raise ValueError('需要 v2 或 v3 控制文件')
    version = store['version']
    for field in ('delegations', 'bootstrap', 'dht', 'rendezvous', 'credentials'):
        if field in store and not isinstance(store[field], list):
            raise ValueError(f'{field} 必须是数组')
    delegations = []
    for encoded in store.get('delegations', []):
        if not isinstance(encoded, str):
            raise ValueError('delegations 条目必须是 base64 字符串')
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as error:
            raise ValueError('无效的 delegation base64') from error
        if base64.b64encode(raw).decode('ascii') != encoded:
            raise ValueError('无效的 delegation base64')
        delegations.append(base64.b64encode(migrate_pid1(raw)).decode('ascii'))
    if 'delegations' in store:
        store['delegations'] = delegations
    if any(not isinstance(value, str) for value in store.get('credentials', [])):
        raise ValueError('credentials 条目必须是字符串')
    for field in ('bootstrap', 'rendezvous'):
        for entry in store.get(field, []):
            if (not isinstance(entry, dict) or not isinstance(entry.get('relation'), str)
                    or type(entry.get('socket')) is not int or not 0 <= entry['socket'] < 2**64
                    or not isinstance(entry.get('endpoint'), str)
                    or (field == 'rendezvous' and not isinstance(entry.get('key'), str))):
                raise ValueError(f'无效的 {field} 记录')
    seen = set()
    for entry in store.get('dht', []):
        socket_fields = {'socket'} if version == 2 else {'ipv4_socket', 'ipv6_socket'}
        if not isinstance(entry, dict) or set(entry) != {'relation', 'mode', 'key_file', 'key_generation', 'bootstrap'} | socket_fields:
            raise ValueError(f'无效的 v{version} DHT 记录')
        relation = entry['relation']
        if not isinstance(relation, str) or not relation or relation in seen:
            raise ValueError('关系标识无效或重复')
        seen.add(relation)
        if (not isinstance(entry['mode'], str) or not isinstance(entry['key_file'], str)
                or type(entry['key_generation']) is not int or not 0 <= entry['key_generation'] < 2**64
                or not isinstance(entry['bootstrap'], list)
                or any(not isinstance(value, str) for value in entry['bootstrap'])):
            raise ValueError('无效的 DHT 字段类型')
        if version == 2:
            index = entry.pop('socket')
            if type(index) is not int or not 0 <= index < len(families):
                raise ValueError('请按原监听顺序提供覆盖所有 DHT 出口的 --family 参数')
            entry['ipv4_socket'] = index if families[index] == 'ipv4' else None
            entry['ipv6_socket'] = index if families[index] == 'ipv6' else None
        elif any(value is not None and (type(value) is not int or not 0 <= value < 2**64)
                 for value in (entry['ipv4_socket'], entry['ipv6_socket'])):
            raise ValueError('无效的 DHT socket 类型')
    store.pop('credentials', None)
    store['version'] = 4
    result = json.dumps(store, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode()
    if len(result) > LIMIT:
        raise ValueError('输出超过 1 MiB')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--family', action='append', choices=['ipv4', 'ipv6'], default=[], help='从 socket 0 开始按监听顺序重复指定')
    parser.add_argument('--pid1', action='store_true', help='转换独立的二进制 PID1 文件，而不是控制文件')
    args = parser.parse_args()
    if len(args.family) > 8:
        parser.error('最多支持 8 个监听')
    if args.pid1 and args.family:
        parser.error('--pid1 不接受 --family')
    try:
        data = read_source(args.source)
        result = migrate_pid1(data) if args.pid1 else migrate(data, args.family)
        fd = os.open(args.destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(result)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    if not args.pid1:
        print('注意：未迁移短时派生 credentials 缓存；旧嵌套签名不能改签，节点运行时须重新获取。', file=sys.stderr)


if __name__ == '__main__':
    main()
