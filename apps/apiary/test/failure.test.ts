/**
 * `failureOf` 的四分支与边界：页面靠它区分「读取中 / 权限拒绝 / 读失败 / 读到」。
 * 纯函数，不依赖 React 与 DOM，`node --test` 直接跑。
 */

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { failureOf, rpcCode } from '../src/lib/query.ts'

test('isPending 且没有 data 是 loading', () => {
  assert.equal(failureOf({ isPending: true, error: null }), 'loading')
})

test('PERMISSION_DENIED 是 denied', () => {
  assert.equal(
    failureOf({
      isPending: false,
      error: { code: 'PERMISSION_DENIED', message: 'missing MANAGE_IP_POOLS' },
      data: undefined,
    }),
    'denied',
  )
})

test('其他错误是 error', () => {
  assert.equal(
    failureOf({ isPending: false, error: new Error('socket closed'), data: undefined }),
    'error',
  )
})

test('没有错误且有 data 是 ready', () => {
  assert.equal(failureOf({ isPending: false, error: null, data: { items: [] } }), 'ready')
})

test('有旧数据时后台刷新（isPending）不算 loading', () => {
  assert.equal(
    failureOf({ isPending: true, error: null, data: { items: ['old'] } }),
    'ready',
  )
})

test('有旧数据但刷新被拒时仍然是 denied', () => {
  assert.equal(
    failureOf({
      isPending: true,
      error: { code: 'PERMISSION_DENIED', message: 'denied' },
      data: { items: ['old'] },
    }),
    'denied',
  )
})

test('rpcCode 只认字符串错误码', () => {
  assert.equal(rpcCode({ code: 'PERMISSION_DENIED' }), 'PERMISSION_DENIED')
  assert.equal(rpcCode({ code: 42 }), undefined)
  assert.equal(rpcCode(new Error('plain')), undefined)
})
