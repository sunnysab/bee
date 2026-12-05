/**
 * 分页聚合的纯函数测试：`node --test` 直接跑 TS，不需要 DOM。
 *
 * 守三条：跨页拼接正确；游标失效整轮重来；重来仍失败时抛错而不是返回部分数据。
 */

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { CursorExpired, MAX_ROUNDS, loadAllPages } from '../src/api/paging.ts'
import type { Page, PageView } from '../src/api/types.ts'

const A = 'a'.repeat(64)
const B = 'b'.repeat(64)
const C = 'c'.repeat(64)

function view(headSeq: string, retainedFrom = '1'): PageView {
  return {
    network: A,
    epoch: '7',
    head_seq: headSeq,
    head_id: B,
    digest: C,
    observed_at: '1700000000',
    retained_from: retainedFrom,
  }
}

function expired(): Error & { code: string } {
  return Object.assign(new Error('cursor expired'), { code: 'CURSOR_EXPIRED' })
}

test('两页拼接正确，保留首页视图', async () => {
  const pages: Record<string, Page<number>> = {
    first: { items: [1, 2], next_cursor: 'next', view: view('9') },
    next: { items: [3], next_cursor: null, view: view('9') },
  }
  const seen: Array<string | null> = []
  const result = await loadAllPages<number>(async (cursor) => {
    seen.push(cursor ?? null)
    return pages[cursor ?? 'first']!
  })
  assert.deepEqual(result.items, [1, 2, 3])
  assert.equal(result.next_cursor, null)
  assert.equal(result.view?.head_seq, '9')
  assert.deepEqual(seen, [null, 'next'])
})

test('游标失效后整轮重试一次成功，结果只来自第二轮', async () => {
  let round = 0
  const calls: string[] = []
  const result = await loadAllPages<number>(async (cursor) => {
    if (cursor === null) {
      round += 1
      calls.push(`round${round}:first`)
      return { items: [round === 1 ? 100 : 1, 2], next_cursor: `n${round}`, view: view(String(round)) }
    }
    calls.push(`round${round}:${cursor}`)
    // 第一轮的第二页报游标失效：head 前进了。
    if (round === 1) throw expired()
    return { items: [3, 4], next_cursor: null, view: view('2') }
  })
  assert.deepEqual(result.items, [1, 2, 3, 4])
  assert.equal(result.view?.head_seq, '2')
  assert.deepEqual(calls, ['round1:first', 'round1:n1', 'round2:first', 'round2:n2'])
})

test('视图在页间变化按游标失效处理，不拼接两个视图', async () => {
  let round = 0
  const result = await loadAllPages<number>(async (cursor) => {
    if (cursor === null) {
      round += 1
      return { items: [round * 10], next_cursor: 'p2', view: view(String(round)) }
    }
    if (round === 1) return { items: [999], next_cursor: null, view: view('2') }
    return { items: [round * 10 + 1], next_cursor: null, view: view(String(round)) }
  })
  assert.deepEqual(result.items, [20, 21])
})

test('连续两次游标失效返回错误，不返回部分数据', async () => {
  let calls = 0
  await assert.rejects(
    loadAllPages<number>(async () => {
      calls += 1
      throw expired()
    }),
    (error: unknown) => error instanceof Error && 'code' in error && error.code === 'CURSOR_EXPIRED',
  )
  assert.equal(calls, MAX_ROUNDS)
})

test('非游标错误不重试', async () => {
  let calls = 0
  await assert.rejects(
    loadAllPages<number>(async () => {
      calls += 1
      throw Object.assign(new Error('denied'), { code: 'PERMISSION_DENIED' })
    }),
    /denied/,
  )
  assert.equal(calls, 1)
})

test('游标原地不动视为协议错误，不无限翻页', async () => {
  await assert.rejects(
    loadAllPages<number>(async (cursor) => ({
      items: [],
      next_cursor: cursor ?? 'x',
      view: view('1'),
    })),
    /没有前进/,
  )
})

test('压缩后的视图参与比较：retained_from 变化同样重来', async () => {
  let round = 0
  const result = await loadAllPages<number>(async (cursor) => {
    if (cursor === null) {
      round += 1
      return { items: [round], next_cursor: 'p2', view: view('5', String(round)) }
    }
    if (round === 1) return { items: [], next_cursor: null, view: view('5', '9') }
    return { items: [round + 1], next_cursor: null, view: view('5', String(round)) }
  })
  assert.deepEqual(result.items, [2, 3])
})

test('CursorExpired 自带 code，调用方可据此显示重读提示', () => {
  assert.equal(new CursorExpired().code, 'CURSOR_EXPIRED')
})
