import assert from 'node:assert/strict'
import { test } from 'node:test'
import { useDraftQueue } from '../src/governance/draft.ts'
import type { DraftItem } from '../src/governance/model.ts'

function storage() {
  const data = new Map<string, string>()
  return {
    getItem: (key: string) => data.get(key) ?? null,
    setItem: (key: string, value: string) => { data.set(key, value) },
    removeItem: (key: string) => { data.delete(key) },
  }
}

function draft(id: string): DraftItem {
  return { id, kind: 'member.remove', action: { type: 'remove_member' }, expectedOp: null, summary: id, before: '', resource: null, createdAt: 1 }
}

test('drafts, author sequence and pending operations stay with their network', () => {
  const localStorage = storage()
  Object.defineProperty(globalThis, 'window', { configurable: true, value: { localStorage } })
  const queue = useDraftQueue.getState
  try {
    queue().resetBinding()
    queue().bind('home', '1')
    queue().add(draft('home-draft'))
    assert.equal(queue().claimAuthorSeq('1', 1), '1')
    queue().recordHung({ item_id: 'home-draft', op_id: 'home-op', author_seq: '1', batch: 1, at: 1 })
    queue().bind('work', '2')
    assert.deepEqual(queue().items, [])
    assert.deepEqual(queue().hung, [])
    assert.equal(queue().claimAuthorSeq('1', 1), '1')
    queue().add(draft('work-draft'))
    queue().resetBinding()
    assert.deepEqual(queue().items, [])
    queue().bind('home', '1')
    assert.deepEqual(queue().items.map((item) => item.id), ['home-draft'])
    assert.deepEqual(queue().hung.map((item) => item.op_id), ['home-op'])
    assert.equal(queue().authorSeqHigh, 1)
    queue().settleHung({ 'home-op': 'committed' })
    queue().resetBinding()
    queue().bind('home', '1')
    assert.deepEqual(queue().hung, [])
    assert.deepEqual(queue().items, [])
    queue().bind('work', '2')
    assert.deepEqual(queue().items.map((item) => item.id), ['work-draft'])
    assert.deepEqual(queue().hung, [])
  } finally {
    queue().resetBinding()
    Reflect.deleteProperty(globalThis, 'window')
  }
})

test('legacy unscoped ledger remains a conservative fallback per network', () => {
  const localStorage = storage()
  localStorage.setItem('apiary.governance.draft.author_seq', '42')
  localStorage.setItem('apiary.governance.draft.hung', JSON.stringify([{ id: 'old', item_id: 'old', op_id: 'old', author_seq: '42', batch: 1, at: 1 }]))
  Object.defineProperty(globalThis, 'window', { configurable: true, value: { localStorage } })
  const queue = useDraftQueue.getState
  try {
    queue().resetBinding()
    queue().bind('home', '1')
    assert.equal(queue().authorSeqHigh, 42)
    assert.equal(queue().hung[0]?.op_id, 'old')
    queue().clearHung()
    queue().bind('work', '1')
    assert.equal(queue().hung[0]?.op_id, 'old')
    queue().bind('home', '1')
    assert.deepEqual(queue().hung, [])
  } finally {
    queue().resetBinding()
    Reflect.deleteProperty(globalThis, 'window')
  }
})
