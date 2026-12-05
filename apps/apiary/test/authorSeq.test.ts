/**
 * 作者序号的纯函数测试：`node --test` 直接跑 TS，不需要 DOM 或打包器。
 *
 * 这里守的是一条不可逆的规则：序号可以留空，绝不能复用。复用会触发
 * `MANAGEMENT_AUTHOR_EQUIVOCATION`，作者被永久隔离。
 */

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { gateHung, nextAuthorSeq, seqRange } from '../src/governance/authorSeq.ts'

test('本地水位领先链上时不复用', () => {
  // 链上还停在 1（上一批在内存队列里没落盘），本地已用到 5。
  assert.equal(nextAuthorSeq('1', 5, 0), '6')
})

test('本地无记录时跟随链上', () => {
  // localStorage 被清空：只能信链上的值。
  assert.equal(nextAuthorSeq('5', 0, 0), '5')
})

test('两者都有时取较大者', () => {
  assert.equal(nextAuthorSeq('4', 3, 0), '4')
})

test('悬挂序号也参与取大，堵住「水位被清 + 上一批仍在队列」', () => {
  // 水位丢了、链上还没动，但悬挂账本记得上一批用了 7。
  assert.equal(nextAuthorSeq('1', 0, 7), '8')
})

test('三处都没有基线时拒绝提交，而不是猜 1', () => {
  assert.equal(nextAuthorSeq(null, 0, 0), null)
})

test('链上值非法时拒绝，不降级成 1', () => {
  assert.equal(nextAuthorSeq('0', 4, 0), null)
  assert.equal(nextAuthorSeq('-3', 4, 0), null)
  assert.equal(nextAuthorSeq('abc', 4, 0), null)
})

test('整批序号区间连续且不越界', () => {
  assert.deepEqual(seqRange('6', 3), { start: 6, high: 8 })
  assert.equal(seqRange('6', 0), null)
  assert.equal(seqRange('0', 1), null)
})

test('悬挂项仍 queued 时阻断新批次', () => {
  const gate = gateHung(
    [{ id: 'a', item_id: 'd', op_id: 'aa', author_seq: '7', batch: 1, at: 0 }],
    { aa: 'queued' },
  )
  assert.equal(gate.blocked, true)
  assert.equal(gate.high, 7)
  assert.match(gate.reason ?? '', /队列/)
})

test('悬挂项 unknown 与 queued 分开表述', () => {
  const gate = gateHung(
    [{ id: 'a', item_id: 'd', op_id: 'aa', author_seq: '7', batch: 1, at: 0 }],
    { aa: 'unknown' },
  )
  assert.equal(gate.blocked, true)
  assert.match(gate.reason ?? '', /未见过/)
})

test('治理面冻结与 unknown 分开表述', () => {
  const gate = gateHung(
    [{ id: 'a', item_id: 'd', op_id: 'aa', author_seq: '7', batch: 1, at: 0 }],
    { aa: 'frozen' },
  )
  assert.equal(gate.blocked, true)
  assert.match(gate.reason ?? '', /冻结/)
  assert.match(gate.reason ?? '', /可能已落盘，也可能未落盘/)
  assert.doesNotMatch(gate.reason ?? '', /未见过/)
})

test('已落盘的悬挂项被摘掉且不阻断', () => {
  const gate = gateHung(
    [{ id: 'a', item_id: 'd', op_id: 'aa', author_seq: '7', batch: 1, at: 0 }],
    { aa: 'committed' },
  )
  assert.deepEqual(gate.settled, ['a'])
  assert.equal(gate.blocked, false)
})

test('读不到裁决时按 unknown 处理，不当作已落盘', () => {
  const gate = gateHung(
    [{ id: 'a', item_id: 'd', op_id: 'aa', author_seq: '7', batch: 1, at: 0 }],
    {},
  )
  assert.equal(gate.blocked, true)
})
