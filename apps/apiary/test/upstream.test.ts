import assert from 'node:assert/strict'
import { test } from 'node:test'
import { QueryClient } from '@tanstack/react-query'
import { invoke, RpcError } from '../src/api/bridge.ts'
import { activateUpstream, canSwitchUpstream, currentUpstream, selectUpstream } from '../src/state/upstream.ts'

const home = { id: 'home', enabled: true }
const work = { id: 'work', enabled: true }
const disabled = { id: 'disabled', enabled: false }

test('only multiple enabled networks offer a switch; disabled networks cannot be selected', () => {
  const cache = new QueryClient()
  activateUpstream(null, cache)
  assert.equal(canSwitchUpstream([home, disabled]), false)
  assert.equal(canSwitchUpstream([home, work, disabled]), true)
  assert.equal(selectUpstream([home, work, disabled], 'home', cache), true)
  assert.equal(selectUpstream([home, work, disabled], 'disabled', cache), false)
  assert.equal(currentUpstream().id, 'home')
  assert.equal(selectUpstream([home, work, disabled], 'work', cache), true)
  assert.equal(currentUpstream().id, 'work')
  activateUpstream(null, cache)
})

test('switching clears the query cache and prevents an old response from repopulating it', async () => {
  const cache = new QueryClient()
  activateUpstream('home', cache)
  cache.setQueryData(['members'], 'home data')
  const { promise: response, resolve: finish } = Promise.withResolvers<string>()
  const pending = cache.fetchQuery({ queryKey: ['pending'], queryFn: () => response }).catch(() => undefined)
  assert.equal(selectUpstream([home, work], 'work', cache), true)
  assert.equal(cache.getQueryData(['members']), undefined)
  finish('late home data')
  await pending
  assert.equal(cache.getQueryData(['pending']), undefined)
  activateUpstream(null, cache)
})

test('RPC targets the selected network and rejects a stale response after switching', async () => {
  const cache = new QueryClient()
  activateUpstream('home', cache)
  const targets: Array<string | undefined> = []
  const { promise: response, resolve: finish } = Promise.withResolvers<string>()
  Object.defineProperty(globalThis, 'window', { configurable: true, value: {
    __apiary: { invoke: (_method: string, _params: object, _key: string | undefined, id: string | undefined) => { targets.push(id); return response } },
  } })
  try {
    const stale = invoke<string>('node.status')
    selectUpstream([home, work], 'work', cache)
    finish('home data')
    await assert.rejects(stale, /网络已切换/)
    assert.equal(await invoke<string>('node.status'), 'home data')
    assert.equal(await invoke<string>('node.status', {}, undefined, 'home'), 'home data')
    assert.deepEqual(targets, ['home', 'work', 'home'])
  } finally {
    Reflect.deleteProperty(globalThis, 'window')
    activateUpstream(null, cache)
  }
})

test('RPC errors retain the retryable flag and operation status from the bridge', async () => {
  const details = { state: 'queued' }
  Object.defineProperty(globalThis, 'window', { configurable: true, value: {
    __apiary: { invoke: async () => {
      throw { code: 'WAIT_TIMEOUT', message: 'Commit not observed before the deadline', retryable: true, details }
    } },
  } })
  try {
    await assert.rejects(invoke('management.wait_commit'), (error) => {
      assert.ok(error instanceof RpcError)
      assert.equal(error.code, 'WAIT_TIMEOUT')
      assert.equal(error.retryable, true)
      assert.deepEqual(error.details, details)
      return true
    })
  } finally {
    Reflect.deleteProperty(globalThis, 'window')
  }
})
