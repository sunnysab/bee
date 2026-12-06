/**
 * 「加入 apiary 组」面板的纯函数测试：`node --test` 直接跑 TS，不依赖 DOM。
 *
 * 守两件事：只有 `PERMISSION_DENIED` 才显示面板（其余探测失败仍是通用提示）；
 * 回退命令只用受校验的用户名，读不到时用占位符，不把任意文本拼进 shell。
 */

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isGroupPermissionFailure, joinGroupCommand } from '../src/shell/groupJoin.ts'

test('只有权限拒绝才引导到加入组面板', () => {
  assert.equal(isGroupPermissionFailure({ code: 'PERMISSION_DENIED' }), true)
  assert.equal(isGroupPermissionFailure({ code: 'MANAGEMENT_UNAVAILABLE' }), false)
  assert.equal(isGroupPermissionFailure({ code: 'NO_BRIDGE' }), false)
  assert.equal(isGroupPermissionFailure({ code: 'NOT_CONNECTED' }), false)
  assert.equal(isGroupPermissionFailure(null), false)
  assert.equal(isGroupPermissionFailure(undefined), false)
})

test('回退命令用真实用户名', () => {
  assert.equal(joinGroupCommand('alice'), 'sudo usermod -aG apiary alice')
  assert.equal(joinGroupCommand('deploy@example'), 'sudo usermod -aG apiary deploy@example')
})

test('读不到用户名时用占位符', () => {
  assert.equal(joinGroupCommand(null), 'sudo usermod -aG apiary <你的用户名>')
  assert.equal(joinGroupCommand(undefined), 'sudo usermod -aG apiary <你的用户名>')
  assert.equal(joinGroupCommand(''), 'sudo usermod -aG apiary <你的用户名>')
})

test('可疑用户名不进入命令', () => {
  for (const bad of ['alice; rm -rf /', 'a b', '$(id)', 'alice\nroot', 'ali/ce']) {
    assert.equal(joinGroupCommand(bad), 'sudo usermod -aG apiary <你的用户名>', bad)
  }
})
