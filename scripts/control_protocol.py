"""版本化本地控制请求的脚本辅助。

脚本只通过 ``tools control`` 发送带版本的信封，并把结果还原为带 ``event``
字段的记录供既有断言读取。错误信封统一还原为 ``command_error`` 记录。
"""

EVENTS = {
    'local.status': 'status',
    'local.statistics': 'statistics',
    'local.stop': 'stopped',
    'local.bench_start': 'bench_started',
    'local.bench_status': 'bench_status',
    'local.config_submit': 'config_queued',
    'local.config_status': 'config_status',
    'local.stun': 'stun_started',
    'local.stun_status': 'stun_status',
    'local.dht_seeds_refresh': 'dht_seeds_refreshed',
    'local.dht_secret_rotate': 'dht_secret_rotation_queued',
    'local.disconnect': 'disconnected',
    'local.definition': 'definition',
    'local.instance': 'instance',
    'local.policy': 'policy',
    'local.candidates': 'candidates',
    'local.proxy': 'proxy',
    'local.stop_proxy': 'proxy_stopped',
    'local.proxy_status': 'proxy_status',
    'local.guest_resource': 'guest_resource',
    'local.guest_grant': 'guest_grant',
    'local.guest_bundle': 'guest_bundle',
    'local.guest_status': 'guest_host_status',
    'local.exposure_lease': 'exposure_lease',
    'local.expose': 'exposed',
    'local.stop_exposure': 'exposure_stopped',
    'local.exposure_status': 'exposure_status',
    'local.withdraw': 'withdrawn',
    'local.revoke': 'revoked',
}


def request(method, params=None):
    return {
        'v': 1,
        'id': method,
        'method': method,
        'params': params if params is not None else {},
    }


def decode(reply, method):
    if 'error' in reply:
        error = reply['error']
        return {
            'event': 'command_error',
            'reason': error.get('reason', error.get('code', 'UNKNOWN')),
        }
    result = reply['result']
    event = EVENTS.get(method, method)
    if isinstance(result, dict):
        return {**result, 'event': event}
    return {'event': event, 'result': result}
