#!/usr/bin/env python3
"""离线迁移 Peering v2/v3 控制文件到 v4，或转换独立的 PID1 文件。

旧 PAC1 可能由管理员安装。嵌套旧 PID1 的凭据须重新签发，默认停止转换。
迁移不修改输入文件，也不会覆盖输出文件。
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
PEERING_ACCESS_CREDENTIAL_MAX_BYTES = 640


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('JSON 字段重复')
    return obj


def read_source(source):
    if not stat.S_ISREG(source.lstat().st_mode):
        raise ValueError('输入必须是普通文件')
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


def decode_record(encoded, field):
    if not isinstance(encoded, str):
        raise ValueError(f'{field} 条目必须是 base64 字符串')
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error) as error:
        raise ValueError(f'无效的 {field} base64') from error
    if base64.b64encode(raw).decode('ascii') != encoded:
        raise ValueError(f'无效的 {field} base64')
    return raw


def needs_reissue(encoded):
    # 仅检查 PAC1 封装；签名与授权由节点验证。外层签名覆盖完整的嵌套 PID1。
    raw = decode_record(encoded, 'credentials')
    if not 280 <= len(raw) <= PEERING_ACCESS_CREDENTIAL_MAX_BYTES or raw[:4] != b'PAC1' or raw[4] not in (1, 2):
        raise ValueError('PAC1 标识、版本或长度无效')
    pos = 5 + 32 + 6  # 头、关系、签发网络
    if raw[4] == 1:
        pos += 2 * 32
    else:
        guest = False
        for _ in range(2):
            tag = raw[pos]
            if tag not in (1, 4):
                raise ValueError('无效的 PAC1 主体类型')
            guest |= tag == 4
            pos += 33 if tag == 1 else 71
        if not guest:
            raise ValueError('PAC1 v2 缺少 Guest 主体')
    pos += 2 * 17 + 1 + 2 * 4  # 两个地址、协议、两个端口范围
    if raw[pos] not in (0, 1):
        raise ValueError('无效的 PAC1 组标志')
    pos += 1 + 4 * raw[pos] + 4 * 8 + 32  # 可选组、代次、版本、起止时间、签发者
    if pos >= len(raw) - 64:
        raise ValueError('PAC1 长度不足')
    nested = raw[pos + 1:-64]
    if raw[pos] == 0 and not nested:
        return False
    if raw[pos] == 1 and nested.startswith(b'PID1\x01') and len(nested) == PID1_V1_LEN:
        return True
    if raw[pos] == 1 and nested.startswith(b'PID1\x02') and len(nested) == PID1_V2_LEN:
        return False
    raise ValueError('无效的 PAC1 嵌套委托')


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
        raw = decode_record(encoded, 'delegations')
        delegations.append(base64.b64encode(migrate_pid1(raw)).decode('ascii'))
    if 'delegations' in store:
        store['delegations'] = delegations
    credentials = store.get('credentials', [])
    retained = [value for value in credentials if not needs_reissue(value)]
    if 'credentials' in store:
        store['credentials'] = retained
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
        sockets = [entry[key] for key in ('ipv4_socket', 'ipv6_socket') if entry[key] is not None]
        if (not sockets or any(type(value) is not int or not 0 <= value < 8 for value in sockets)
                or len(set(sockets)) != len(sockets)):
            raise ValueError('DHT 至少需要一个有效出口，两族不能使用同一索引')
    store['version'] = 4
    result = json.dumps(store, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode()
    if len(result) > LIMIT:
        raise ValueError('输出超过 1 MiB')
    return result, len(retained), len(credentials) - len(retained)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--family', action='append', choices=['ipv4', 'ipv6'], default=[], help='从 socket 0 开始按监听顺序重复指定')
    parser.add_argument('--pid1', action='store_true', help='转换独立的二进制 PID1 文件，而不是控制文件')
    parser.add_argument('--skip-legacy-credentials', action='store_true',
                        help='确认仅从输出中排除嵌套旧 PID1 的 PAC1，须另行重新签发安装')
    args = parser.parse_args()
    if len(args.family) > 8:
        parser.error('最多支持 8 个监听')
    if args.pid1 and (args.family or args.skip_legacy_credentials):
        parser.error('--pid1 不接受控制文件选项')
    try:
        data = read_source(args.source)
        if args.pid1:
            result = migrate_pid1(data)
        else:
            result, retained, affected = migrate(data, args.family)
            print(f'PAC1 retained={retained} needs_reissue={affected}', file=sys.stderr)
            if affected:
                print('旧嵌套签名不能改签，可能涉及管理员安装的凭据。请保留原文件，联系签发方重新签发并用 '
                      'bee peering install-access-credential 安装；自动协商的凭据须恢复签发后重新申请。',
                      file=sys.stderr)
                if not args.skip_legacy_credentials:
                    parser.exit(3, '未创建输出。确认排除上述凭据后再指定 --skip-legacy-credentials。\n')
        fd = os.open(args.destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(result)
    except FileExistsError:
        parser.error('输出已存在，拒绝覆盖')
    except OSError as error:
        parser.error(f'文件读写失败（errno={error.errno}）')
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        parser.error('无效的 JSON 编码、内容或嵌套深度')
    except ValueError as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
