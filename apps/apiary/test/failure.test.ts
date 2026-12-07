/**
 * `failureOf` 的四分支与边界：页面靠它区分「读取中 / 权限拒绝 / 读失败 / 读到」。
 * 纯函数，不依赖 React 与 DOM，`node --test` 直接跑。
 */

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { errorMessage, failureOf, rpcCode } from '../src/lib/query.ts'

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

test('UPSTREAM_PROTOCOL_MISMATCH 先给可执行的中文，再附上游原话', () => {
  const error = Object.assign(
    new Error('bee replied with a frame that is not management RPC v1: 66 bytes'),
    { code: 'UPSTREAM_PROTOCOL_MISMATCH' },
  )
  const text = errorMessage(error)
  assert.match(text, /版本不匹配/)
  assert.match(text, /升级或重启节点/)
  // 原始诊断必须留着，否则运维失去「上游到底发了什么」这条证据。
  assert.match(text, /not management RPC v1: 66 bytes/)
})

test('没有上游原话时只给中文，不留空的「原话」尾巴', () => {
  const text = errorMessage(Object.assign(new Error(''), { code: 'UPSTREAM_PROTOCOL_MISMATCH' }))
  assert.match(text, /版本不匹配/)
  assert.doesNotMatch(text, /上游原话/)
})

test('其他错误码不套中文提示，原样给出消息或兜底', () => {
  assert.equal(errorMessage(new Error('socket closed')), 'socket closed')
  assert.equal(errorMessage(new Error('')), '读取失败')
  assert.equal(errorMessage(null), '读取失败')
})
