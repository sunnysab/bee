/**
 * 两条分支共存后的判定：门禁与「读不到 ≠ 没有」必须同时成立。
 *
 * 组合点全在纯函数上——`managementStopOf`（门禁）、`failureOf`（指标能否给数）、
 * `visibleAttentionItems` / `attentionEmptyText`（关注列表）。`node --test` 直接跑，
 * 不渲染 React。
 *
 * 只调 `visibleAttentionItems`：它是唯一出口，已排序、已裁剪、已截断。断言因此覆盖
 * 的正是页面与顶栏铃真正拿到的列表，而不是内部候选集。
 */

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { managementStopOf, REASON_TEXT } from '../src/lib/capacity.ts'
import { failureOf } from '../src/lib/query.ts'
import { attentionEmptyText, visibleAttentionItems } from '../src/lib/attention.ts'
import type { AttentionFacts } from '../src/lib/attention.ts'
import type { NodeStatus } from '../src/api/types.ts'

const UNREADABLE = { code: 'MANAGEMENT_UNAVAILABLE', message: 'No usable management view' }
const DENIED = { code: 'PERMISSION_DENIED', message: 'missing MANAGE_MEMBERS' }

/** 一份「一切正常」的 node.status；各用例只覆盖需要变化的字段。 */
function node(patch: Partial<NodeStatus> = {}): NodeStatus {
  return {
    node_id: 'a1'.repeat(32),
    network_id: 'b2'.repeat(32),
    alias: 'hive-edge-07',
    ready: true,
    management_ready: true,
    business_materialized: true,
    management: {
      enabled: true,
      ready: true,
      unavailable_reason: 'ok',
      capacity: null,
    },
    head: { seq: '12', commit_id: 'd4'.repeat(32) },
    node_ipv4: '10.42.0.7',
    node_ipv6: 'fd00:42::7',
    bind: ['10.42.0.7:7501'],
    connectivity_summary: {},
    ...patch,
  }
}

/** 已读到、确实为空的四份本机事实；telemetry 开着。 */
function facts(patch: Partial<AttentionFacts> = {}): AttentionFacts {
  return {
    node: node(),
    members: { data: { items: [], next_cursor: null, view: null }, error: null },
    paths: { data: { items: [], next_cursor: null, view: null }, error: null },
    config: { data: undefined },
    telemetry: { data: undefined },
    ...patch,
  }
}

const busyNode = node({
  management_ready: false,
  management: { enabled: true, ready: false, unavailable_reason: 'busy', capacity: null },
})
const capacityNode = node({
  management_ready: false,
  management: { enabled: true, ready: false, unavailable_reason: 'capacity', capacity: null },
})

test('第 1 行：治理终态停止 → 整屏门禁，重复条目被裁掉', () => {
  const stop = managementStopOf(UNREADABLE, capacityNode)
  assert.ok(stop)
  // AppShell 只在 terminal 时换成 ManagedGate；此时页面根本不渲染。
  assert.equal(stop.terminal, true)
  assert.equal(stop.cause, 'capacity')
  assert.match(stop.reason, new RegExp(REASON_TEXT.capacity))

  // 事实本身成立：不裁剪时「治理视图未就绪」会出现。
  const unshown = facts({ node: capacityNode })
  assert.ok(visibleAttentionItems(unshown, false).some((item) => item.id === 'management-unready'))

  // 停止后即便是漏了门禁的渲染路径，也不会重复报同一条。
  assert.deepEqual(visibleAttentionItems(unshown, true), [])

  assert.equal(
    attentionEmptyText({ loading: false, governanceStopped: true, unreadable: false }),
    '治理面暂不可用，见上方横幅。',
  )
})

test('第 2 行：治理 busy → 页面渲染，横幅说原因，attention 只报读不到的数据', () => {
  const stop = managementStopOf(UNREADABLE, busyNode)
  assert.ok(stop)
  // 瞬时：不拦页面，只留横幅。
  assert.equal(stop.terminal, false)
  assert.equal(stop.cause, 'busy')

  // 成员读取确实被拒：指标走「—」分支。
  const members = { isPending: false, error: DENIED, data: undefined }
  assert.equal(failureOf(members), 'denied')

  const stoppedFacts = facts({
    node: busyNode,
    members: { data: undefined, error: DENIED },
    paths: { data: undefined, error: DENIED },
  })

  // 停止时：读不到就是读不到，两条都要在；治理面那条由横幅代言。
  assert.deepEqual(visibleAttentionItems(stoppedFacts, true).map((item) => item.id), [
    'members-unreadable',
    'paths-unreadable',
  ])
  // 未停止时同样的数据会多出「治理视图未就绪」——说明裁剪才是移除它的原因。
  assert.ok(visibleAttentionItems(stoppedFacts, false).some((item) => item.id === 'management-unready'))

  assert.equal(
    attentionEmptyText({ loading: false, governanceStopped: true, unreadable: true }),
    '治理面暂不可用，见上方横幅。',
  )
})

test('第 3 行：治理正常 + 成员权限拒绝 → 指标无值，attention 有「读不到成员」', () => {
  // 治理面没有停止：管理读取的错误是 PERMISSION_DENIED，不是 MANAGEMENT_UNAVAILABLE。
  assert.equal(managementStopOf(DENIED, node()), null)

  const members = { isPending: false, error: DENIED, data: undefined }
  assert.equal(failureOf(members), 'denied')
  assert.notEqual(failureOf(members), 'ready')

  const items = visibleAttentionItems(
    facts({ members: { data: undefined, error: DENIED } }),
    false,
  )
  assert.deepEqual(items.map((item) => item.id), ['members-unreadable'])
  assert.equal(items[0]?.tone, 'destructive')
  assert.equal(
    attentionEmptyText({ loading: false, governanceStopped: false, unreadable: true }),
    '部分本机事实读不到，无法判断是否有需要处理的事项。',
  )
})

test('第 4 行：完全正常 → 无条目，文案是「没有需要处理的事项」', () => {
  assert.equal(managementStopOf(null, node()), null)
  assert.equal(failureOf({ isPending: false, error: null, data: { items: [] } }), 'ready')
  assert.deepEqual(visibleAttentionItems(facts(), false), [])
  assert.equal(
    attentionEmptyText({ loading: false, governanceStopped: false, unreadable: false }),
    '没有需要处理的事项。',
  )
})

test('四种停止原因都不吞掉「读不到成员」', () => {
  const reasons = ['capacity', 'fork', 'corrupt', 'disabled', 'busy'] as const
  for (const reason of reasons) {
    const stopped = node({
      management_ready: false,
      management: { enabled: true, ready: false, unavailable_reason: reason, capacity: null },
    })
    assert.ok(managementStopOf(UNREADABLE, stopped), reason)
    const items = visibleAttentionItems(
      facts({ node: stopped, members: { error: DENIED } }),
      true,
    )
    assert.ok(
      items.some((item) => item.id === 'members-unreadable'),
      `${reason} 下「读不到成员」必须保留`,
    )
    assert.equal(
      items.some((item) => item.id === 'management-unready' || item.id === 'management-disabled'),
      false,
      `${reason} 下治理面条目应被裁掉`,
    )
  }
})

test('未配置治理面：门禁是终态，条目被裁掉但读不到成员仍在', () => {
  const unconfigured = node({
    management_ready: false,
    management: { enabled: false, ready: false, unavailable_reason: 'disabled', capacity: null },
  })
  const stop = managementStopOf(UNREADABLE, unconfigured)
  assert.ok(stop)
  assert.equal(stop.cause, 'unconfigured')
  assert.equal(stop.terminal, true)

  assert.deepEqual(
    visibleAttentionItems(
      facts({ node: unconfigured, members: { error: DENIED } }),
      true,
    ).map((item) => item.id),
    ['members-unreadable'],
  )
})

test('截断在裁剪之后：治理面条目不能白占名额，且对外列表永不超过三条', () => {
  const members = {
    data: {
      items: [
        {
          node: 'e5'.repeat(32),
          resource: 'ab'.repeat(16),
          principal: null,
          expires: String(Math.floor(Date.now() / 1000) + 3600),
          relay: true,
          data: true,
          op: 'd4'.repeat(32),
        },
      ],
      next_cursor: null,
      view: null,
    },
    error: DENIED,
  }
  const stopped = node({
    management_ready: false,
    management: { enabled: true, ready: false, unavailable_reason: 'busy', capacity: null },
  })
  assert.ok(managementStopOf(UNREADABLE, stopped))

  const withTicket = facts({
    node: stopped,
    members,
    paths: { data: undefined, error: DENIED },
  })

  // 旧顺序（先截断到三条再裁掉治理面条目）在这里只剩两条，票据到期被挤掉。
  const unfiltered = visibleAttentionItems(withTicket, false).map((item) => item.id)
  assert.deepEqual(unfiltered, [
    'members-unreadable',
    'paths-unreadable',
    'management-unready',
  ])
  assert.equal(unfiltered.includes('tickets-expiring'), false)

  // 先裁再截断：三条都保留，且没有治理面那一条。
  assert.deepEqual(visibleAttentionItems(withTicket, true).map((item) => item.id), [
    'members-unreadable',
    'paths-unreadable',
    'tickets-expiring',
  ])

  // 候选再多，对外列表也只有三条。
  const expiring = {
    node: 'e5'.repeat(32),
    resource: 'ab'.repeat(16),
    principal: null,
    expires: String(Math.floor(Date.now() / 1000) + 3600),
    relay: true,
    data: true,
    op: 'd4'.repeat(32),
  }
  const many = facts({
    node: busyNode,
    members: {
      data: { items: [expiring, expiring], next_cursor: null, view: null },
      error: DENIED,
    },
    paths: { data: undefined, error: DENIED },
    config: {
      data: {
        generation: '1',
        source_format: 'toml',
        config: {},
        effective: { durable: true, source_changed: false, state: 'degraded' },
        head: null,
      },
    },
    telemetry: {
      data: {
        mode: 'counters',
        snapshot: {
          enabled: false,
          event_time: 0,
          monotonic_ms: 0,
          counters: [],
          gauges: [],
          drops: [],
          mapping_failures: [],
          lookup_results: [],
          claims: [],
          histograms: [],
          transports: [],
        },
        counter_names: [],
        gauge_names: [],
        histogram_bounds_us: [],
        transport_order: [],
      },
    },
  })
  assert.equal(visibleAttentionItems(many, true).length, 3)
  assert.equal(visibleAttentionItems(many, false).length, 3)
})

