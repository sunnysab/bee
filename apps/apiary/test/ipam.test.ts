/**
 * IPAM 表单校验的纯函数测试：`node --test` 直接跑 TS，不需要 DOM。
 *
 * 守的是「前端提前拦掉服务端必然拒绝的声明」：前缀规范化、VIP 重叠、同 realm 重叠。
 * 宽松解析会把失败推到提交时，而 `set_ip_pool` 的拒绝只回 `INVALID_ARGUMENT`，
 * 看不出是地址写错还是权限不足。
 */

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseCidr, poolProblem, setIpPoolAction } from '../src/governance/ipam.ts'
import type { Cidr } from '../src/governance/ipam.ts'

const REALM = '12'.repeat(16)
const POOL = 'ef'.repeat(16)

function cidr(text: string): Cidr {
  const parsed = parseCidr(text)
  if (!parsed.ok) throw new Error(`${text} 应解析成功，实际：${parsed.reason}`)
  return parsed.cidr
}

test('规范化 IPv4 前缀与 IPv6 压缩写法', () => {
  assert.equal(cidr('10.88.0.0/24')?.address, '10.88.0.0')
  assert.equal(cidr('fd00:42:0:0:0:0:0:0/64')?.address, 'fd00:42::')
  assert.equal(cidr('fd00:0:0:1:0:0:0:0/64')?.address, 'fd00:0:0:1::')
  // 主机位非零：服务端 `Cidr::new` 会回 MANAGEMENT_BAD_PREFIX。
  assert.equal(parseCidr('10.88.0.7/24').ok, false)
  assert.equal(parseCidr('fd00:42::1/64').ok, false)
})

test('宽松写法一律拒绝，不替服务端补全', () => {
  for (const bad of ['10.1/16', '10.88.0.0', '10.88.0.0/33', 'nope/8', '10.88.0.0/024']) {
    assert.equal(parseCidr(bad).ok, false, `${bad} 应拒绝`)
  }
})

test('IPv4 与 VIP 网段重叠时拒绝', () => {
  assert.match(poolProblem(cidr('198.18.0.0/16'), REALM, [], POOL) ?? '', /198\.18\.0\.0\/16/)
  assert.match(poolProblem(cidr('198.18.4.0/24'), REALM, [], POOL) ?? '', /198\.18\.0\.0\/16/)
  assert.equal(poolProblem(cidr('10.88.0.0/24'), REALM, [], POOL), null)
})

test('IPv6 必须是 ULA 且至少 /48，并与 VIP 网段隔离', () => {
  assert.match(poolProblem(cidr('2001:db8::/48'), REALM, [], POOL) ?? '', /ULA/)
  assert.equal(parseCidr('2001:db8::/48').ok, true)
  // /32 与 /47 都能解析（前缀合法），但池级规则要求 v6 至少 /48。
  assert.equal(parseCidr('fd00::/47').ok, true)
  assert.match(poolProblem(cidr('fd00::/32'), REALM, [], POOL) ?? '', /48/)
  assert.match(poolProblem(cidr('fd00::/47'), REALM, [], POOL) ?? '', /48/)
  assert.match(poolProblem(cidr('fd6e:6d36::/96'), REALM, [], POOL) ?? '', /fd6e:6d36/)
  assert.equal(poolProblem(cidr('fd00:42::/64'), REALM, [], POOL), null)
})

test('同 realm 池重叠被拦下，跨 realm 不拦', () => {
  const existing = [{ pool: '77'.repeat(16), realm: REALM, address: '10.88.0.0', prefix_len: 16 }]
  assert.match(poolProblem(cidr('10.88.4.0/24'), REALM, existing, POOL) ?? '', /重叠/)
  assert.equal(poolProblem(cidr('10.88.4.0/24'), '34'.repeat(16), existing, POOL), null)
  // 覆盖自身（同一 pool ID 的再次声明）不算冲突。
  assert.equal(
    poolProblem(cidr('10.88.0.0/16'), REALM, [{ ...existing[0]!, pool: POOL }], POOL),
    null,
  )
})

test('realm 与池 ID 都必须是非零 Hex16', () => {
  assert.notEqual(poolProblem(cidr('10.88.0.0/24'), '0'.repeat(32), [], POOL), null)
  assert.notEqual(poolProblem(cidr('10.88.0.0/24'), REALM, [], '0'.repeat(32)), null)
  assert.notEqual(poolProblem(cidr('10.88.0.0/24'), REALM, [], 'zz'.repeat(16)), null)
})

test('SetIpPool 动作体字段与服务端 DTO 同名', () => {
  assert.deepEqual(setIpPoolAction(POOL, REALM, cidr('10.88.0.0/24'), 'guest', 1800), {
    type: 'set_ip_pool',
    pool: POOL,
    realm: REALM,
    address: '10.88.0.0',
    prefix_len: 24,
    kind: 'guest',
    lease_secs: 1800,
  })
})
