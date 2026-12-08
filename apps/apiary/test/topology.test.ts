import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { PathRecord, TopologyItem } from '../src/api/types.ts'
import { buildTopologyGraph } from '../src/pages/topology/layout.ts'

const local = '0'.repeat(64)
const a = 'a'.repeat(64)
const b = 'b'.repeat(64)
const c = 'c'.repeat(64)
const base = { localId: local, localLabel: '本机', localSublabel: '—', width: 1000, height: 600, nodeWidth: 150, nodeHeight: 50 }
const modes = [{}, { mode: 'radial' as const }, { narrowColumns: 2 }]
const path: PathRecord = {
  path: '1'.repeat(64), peer: a, next_hop: a, kind: 'direct', transport: 'udp4',
  scheduler_mode: null, local: '', remote: '', rule_origin: null, route_constraint: null,
  family_constraint: '', outer_family: '', fallback_reason: null, generation: 1,
  expires_at_ms: 1000, rtt_us: null,
}

for (const mode of modes) {
  const graph = (items: TopologyItem[], paths: PathRecord[] = []) =>
    buildTopologyGraph({ ...base, ...mode, items, paths })
  const name = 'mode' in mode ? mode.mode : 'narrowColumns' in mode ? 'grid' : 'layered'

  test(`${name}: node-only members stay isolated and direct status is unknown`, () => {
    const result = graph([{ kind: 'node', node: a, relay: false }, { kind: 'node', node: b, relay: true }])
    assert.deepEqual(result.edges, [])
    assert.equal(result.nodes.find((node) => node.id === a)?.kind, 'remote')
    assert.match(result.nodes.find((node) => node.id === a)!.sublabel, /直连未知/)
    assert.equal(result.nodes.find((node) => node.id === b)?.kind, 'relay')
    assert.match(result.nodes.find((node) => node.id === b)!.sublabel, /直连未知.*中继/)
  })

  test(`${name}: observed link connects its actual endpoints`, () => {
    const result = graph([{ kind: 'link', a, b, transport: 'udp4' }])
    assert.deepEqual(result.edges.map(({ source, target, kind }) => ({ source, target, kind })), [{ source: a, target: b, kind: 'direct' }])
    assert.equal(result.nodes.find((node) => node.id === a)?.kind, 'remote')
  })

  test(`${name}: route connects peer to next without inventing a local edge`, () => {
    const result = graph([{ kind: 'route', peer: a, next: b }])
    assert.deepEqual(result.edges.map(({ source, target, kind }) => ({ source, target, kind })), [{ source: a, target: b, kind: 'route' }])
    assert.match(result.nodes.find((node) => node.id === a)!.sublabel, /经中继/)
  })

  test(`${name}: established paths distinguish direct and relayed reachability`, () => {
    const result = graph([], [path, { ...path, path: '2'.repeat(64), peer: b, next_hop: a, kind: 'relay' }])
    assert.deepEqual(result.edges.map(({ source, target, kind }) => ({ source, target, kind })), [
      { source: local, target: a, kind: 'direct' }, { source: local, target: b, kind: 'relay' },
    ])
    assert.equal(result.nodes.find((node) => node.id === a)?.kind, 'direct')
    assert.equal(result.nodes.find((node) => node.id === b)?.kind, 'remote')
    assert.match(result.nodes.find((node) => node.id === b)!.sublabel, /经中继/)
  })

  test(`${name}: isolated member remains visible beside a real link`, () => {
    const result = graph([{ kind: 'node', node: c, relay: false }, { kind: 'link', a, b, transport: 'udp4' }])
    assert.ok(result.nodes.some((node) => node.id === c))
    assert.ok(result.edges.every((edge) => edge.source !== c && edge.target !== c))
  })

  test(`${name}: local link is direct evidence, but a self-next route is not`, () => {
    const result = graph([{ kind: 'link', a: local, b: a, transport: 'udp4' }, { kind: 'route', peer: b, next: b }])
    assert.equal(result.nodes.find((node) => node.id === a)?.kind, 'direct')
    assert.equal(result.nodes.find((node) => node.id === b)?.kind, 'remote')
    assert.deepEqual(result.edges.map(({ source, target }) => ({ source, target })), [{ source: local, target: a }])
  })
}

test('limited grid does not reference hidden endpoints', () => {
  const result = buildTopologyGraph({ ...base, narrowColumns: 2, narrowLimit: 1, paths: [], items: [{ kind: 'link', a, b, transport: 'udp4' }] })
  assert.deepEqual(result.edges, [])
  assert.ok(result.nodes.some((node) => node.id === a))
  assert.ok(!result.nodes.some((node) => node.id === b))
})

test('separate network canvases cannot create cross-network links', () => {
  const home = buildTopologyGraph({ ...base, paths: [], items: [{ kind: 'link', a: local, b: a, transport: 'udp4' }] })
  const work = buildTopologyGraph({ ...base, paths: [], items: [{ kind: 'link', a: local, b, transport: 'udp4' }] })
  assert.deepEqual(home.edges.map(({ source, target }) => [source, target]), [[local, a]])
  assert.deepEqual(work.edges.map(({ source, target }) => [source, target]), [[local, b]])
  assert.ok(home.nodes.every((node) => node.id !== b))
  assert.ok(work.nodes.every((node) => node.id !== a))
})
