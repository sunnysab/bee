import assert from 'node:assert/strict'
import { test } from 'node:test'
import { definitionInput, instanceInput } from '../src/pages/security/serviceInput.ts'

const node = '11'.repeat(32)
const other = '22'.repeat(32)
const namespace = '00'.repeat(16)
const definition = { object_id: '33'.repeat(32), service: '44'.repeat(16), namespace, virtual_port: 80, delegates: [{ node, port: 8080 }] }

test('服务定义省略派生 ID，并按节点和端口排序委派', () => {
  assert.deepEqual(definitionInput(namespace, '443', [{ node: other, port: '80' }, { node, port: '9000' }, { node, port: '8080' }], '1200', 1000), {
    namespace, virtual_port: 443, delegates: [{ node, port: 8080 }, { node, port: 9000 }, { node: other, port: 80 }], expires: '1200',
  })
})

test('拒绝无效端口、重复委派和超过一小时的定义', () => {
  assert.equal(definitionInput(namespace, '0', [{ node, port: '8080' }], '1200', 1000), null)
  assert.equal(definitionInput(namespace, '443', [{ node, port: '65536' }], '1200', 1000), null)
  assert.equal(definitionInput(namespace, '443', [{ node, port: '80' }, { node, port: '80' }], '1200', 1000), null)
  assert.equal(definitionInput(namespace, '443', [{ node, port: '80' }], '4601', 1000), null)
})

test('实例使用定义对象 ID、本机节点和获委派端口', () => {
  const id = '55'.repeat(16)
  assert.deepEqual(instanceInput(definition, id, node, '8080'), { service: definition.service, id, definition: definition.object_id, target: node, target_port: 8080, weight: 1 })
  assert.equal(instanceInput(definition, id, other, '8080'), null)
  assert.equal(instanceInput(definition, id, node, '8081'), null)
  assert.equal(instanceInput(definition, '00'.repeat(16), node, '8080'), null)
})
