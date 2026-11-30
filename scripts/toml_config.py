"""Minimal TOML serializer for owned test/lab configuration files, not JSON evidence.

Supports only the data model consumed by Bee configuration: strings, signed 64-bit integers,
booleans, arrays and dictionaries. Fail closed on null, floats and unsupported objects.
"""
import json


def _value(value):
    if type(value) is bool:
        return 'true' if value else 'false'
    if type(value) is int:
        if not -(2**63) <= value < 2**63:
            raise ValueError('integer outside TOML signed 64-bit range')
        return str(value)
    if type(value) is str:
        return json.dumps(value, ensure_ascii=False)
    if type(value) in (list, tuple):
        return '[' + ', '.join(_value(item) for item in value) + ']'
    if type(value) is dict:
        return '{ ' + ', '.join(_key(key) + ' = ' + _value(item)
                                for key, item in value.items()) + ' }'
    raise TypeError('unsupported TOML configuration value')


def _key(key):
    if type(key) is not str:
        raise TypeError('TOML keys must be strings')
    return json.dumps(key, ensure_ascii=False)


def dumps(document):
    if type(document) is not dict:
        raise TypeError('TOML document must be a dictionary')
    return '# Bee 配置文件；仅限授权用户访问（0600）。\n' + ''.join(
        _key(key) + ' = ' + _value(value) + '\n' for key, value in document.items())
