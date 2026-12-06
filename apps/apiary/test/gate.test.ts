/**
 * 门禁判定的纯函数测试：`node --test` 直接跑 TS，不依赖 DOM。
 *
 * 守三件事：门禁只在 `connected` 时放行（`probing` 也拦，避免首屏闪一下空骨架）；
 * 三种失败来源各自的文案与可做动作；加入组被拒时说的是「wheel 账户」而不是笼统的
 * 「管理员密码」。
 */

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { managementStopOf, REASON_TEXT } from '../src/lib/capacity.ts'
import {
  AUTHORIZER,
  gateState,
  joinFailureCopy,
  joinGroupCommand,
  RETRY_STILL_BLOCKED,
  RELOGIN_HINT,
} from '../src/shell/gate.ts'

const denied = { code: 'PERMISSION_DENIED', message: '当前用户不在 apiary 组' }

test('探测中与已连接：门禁不放行页面的判定', () => {
  assert.equal(gateState('probing', null, 'alice').kind, 'probing')
  assert.equal(gateState('connected', null, 'alice').kind, 'ready')
  // 已连接时即使残留旧失败也不拦。
  assert.equal(gateState('connected', denied, 'alice').kind, 'ready')
})

test('权限拒绝：拦在门外，给出事实行与可做的动作', () => {
  const gate = gateState('unavailable', denied, 'alice')
  assert.equal(gate.kind, 'blocked')
  if (gate.kind !== 'blocked') return
  assert.equal(gate.blocked, 'group')
  assert.equal(gate.copy.title, '无法连接本机管理桥')
  assert.equal(gate.copy.reason, '当前用户不在 apiary 组')
  assert.equal(gate.copy.authorizer, 'wheel 组成员')
  assert.equal(gate.copy.command, 'sudo usermod -aG apiary alice')
  // 不承诺这条命令对谁都成立：sudo 只接受 wheel 组账户的密码。
  assert.match(gate.copy.commandNote ?? '', /wheel/)
  assert.match(gate.copy.commandNote ?? '', /管理员代跑/)
  assert.equal(gate.copy.canJoin, true)
  assert.equal(gate.copy.canRetry, true)
})

test('桥未运行：不提供加入组，只给启动命令', () => {
  const gate = gateState(
    'unavailable',
    { code: 'BRIDGE_DOWN', message: 'socket 不存在' },
    'alice',
  )
  assert.equal(gate.kind, 'blocked')
  if (gate.kind !== 'blocked') return
  assert.equal(gate.blocked, 'bridge-down')
  assert.equal(gate.copy.title, '本机管理桥未运行')
  assert.equal(gate.copy.command, 'systemctl start bee-apiary.socket')
  assert.equal(gate.copy.commandNote, null)
  assert.equal(gate.copy.canJoin, false)
})

test('其他失败：保留桥给的可读原因，不编造命令', () => {
  const gate = gateState('unavailable', { code: 'INTERNAL', message: '桥崩了' }, null)
  assert.equal(gate.kind, 'blocked')
  if (gate.kind !== 'blocked') return
  assert.equal(gate.blocked, 'other')
  assert.equal(gate.copy.reason, '桥崩了')
  assert.equal(gate.copy.command, null)
  assert.equal(gate.copy.commandNote, null)
  assert.equal(gate.copy.canJoin, false)
})

test('没有失败对象也拦在门外，而不是放行', () => {
  const gate = gateState('unavailable', null, null)
  assert.equal(gate.kind, 'blocked')
})

test('回退命令用真实用户名，读不到时用占位符', () => {
  assert.equal(joinGroupCommand('alice'), 'sudo usermod -aG apiary alice')
  assert.equal(joinGroupCommand(null), 'sudo usermod -aG apiary <你的用户名>')
  assert.equal(joinGroupCommand(''), 'sudo usermod -aG apiary <你的用户名>')
  for (const bad of ['alice; rm -rf /', 'a b', '$(id)', 'alice\nroot']) {
    assert.equal(joinGroupCommand(bad), 'sudo usermod -aG apiary <你的用户名>', bad)
  }
})

test('授权被拒时指向 wheel 账户的密码', () => {
  const failure = joinFailureCopy('JOIN_GROUP_CANCELLED', 'pkexec 未获授权')
  assert.match(failure.message, /wheel/)
  assert.match(failure.message, /未获得授权/)
  assert.equal(failure.promoteCopy, true)
})

test('没有图形授权代理时把用户推向命令', () => {
  const failure = joinFailureCopy('PKEXEC_UNAVAILABLE', '没有 pkexec')
  assert.match(failure.message, /图形授权代理/)
  assert.equal(failure.promoteCopy, true)
})

test('未知失败保留可读消息，不吞掉原因', () => {
  const failure = joinFailureCopy('JOIN_GROUP_FAILED', '助手退出码 3')
  assert.equal(failure.message, '助手退出码 3')
  const blank = joinFailureCopy('JOIN_GROUP_FAILED', '')
  assert.match(blank.message, /失败/)
})

test('重新检测的文案点明「重新登录」，成功文案说清 newgrp 的终端前提', () => {
  assert.match(RETRY_STILL_BLOCKED, /重新登录/)
  assert.doesNotMatch(RETRY_STILL_BLOCKED, /newgrp/)
  assert.match(RELOGIN_HINT, /注销并重新登录后生效/)
  assert.match(RELOGIN_HINT, /newgrp apiary/)
  // newgrp 只影响它开出的子 shell，所以必须写明「从该终端启动」。
  assert.match(RELOGIN_HINT, /从该终端启动/)
  assert.equal(AUTHORIZER, 'wheel 组成员')
})

// —— 第二道门禁：治理面停止 ——

const headDown = { code: 'MANAGEMENT_UNAVAILABLE', message: '治理面不可用' }

function stopped(reason: string, enabled = true) {
  return managementStopOf(headDown, {
    management: {
      enabled,
      ready: false,
      unavailable_reason: reason as never,
      capacity: null,
    },
    management_ready: false,
  })
}

test('busy 是瞬时：不门禁，只留横幅', () => {
  const stop = stopped('busy')
  assert.equal(stop?.terminal, false)
  assert.equal(stop?.cause, 'busy')
})

test('四种终态都门禁', () => {
  for (const reason of ['capacity', 'fork', 'corrupt', 'disabled']) {
    const stop = stopped(reason)
    assert.equal(stop?.terminal, true, reason)
    assert.equal(stop?.cause, reason, reason)
  }
})

test('未配置治理面也是终态', () => {
  const stop = stopped('ok', false)
  assert.equal(stop?.terminal, true)
  assert.equal(stop?.cause, 'unconfigured')
  assert.equal(stop?.kind, 'unconfigured')
})

test('读不到 node.status 不是终态，交给连接门禁', () => {
  const stop = managementStopOf(headDown, undefined)
  assert.equal(stop?.terminal, false)
  assert.equal(stop?.kind, 'node-unreadable')
})

test('治理面正常或别的错误不构成停止', () => {
  assert.equal(managementStopOf(null, undefined), null)
  assert.equal(
    managementStopOf({ code: 'PERMISSION_DENIED', message: '无权限' }, { management: null }),
    null,
  )
})

test('终态的文案取 REASON_TEXT，不另造口径', () => {
  const stop = stopped('capacity')
  assert.match(stop?.reason ?? '', new RegExp(REASON_TEXT.capacity.slice(0, 6)))
})
