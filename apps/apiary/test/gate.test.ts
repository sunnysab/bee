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
  needsSessionUser,
  RETRY_STILL_BLOCKED,
  RELOGIN_HINT,
} from '../src/shell/gate.ts'

const denied = { code: 'PERMISSION_DENIED', message: '当前用户不在 apiary 组' }

const notMember = { name: 'alice', apiaryConfigured: false, apiaryActive: false }
const staleSession = { name: 'alice', apiaryConfigured: true, apiaryActive: false }
const activeSession = { name: 'alice', apiaryConfigured: true, apiaryActive: true }

test('探测中与已连接：门禁不放行页面的判定', () => {
  assert.equal(gateState('probing', null, notMember).kind, 'probing')
  assert.equal(gateState('connected', null, notMember).kind, 'ready')
  // 已连接时即使残留旧失败也不拦。
  assert.equal(gateState('connected', denied, notMember).kind, 'ready')
})

test('只有桥明确报告没有网络时才显示空态', () => {
  assert.equal(gateState('connected', null, notMember, true).kind, 'no-networks')
  assert.equal(gateState('connected', null, notMember, false).kind, 'ready')
  assert.equal(gateState('probing', null, notMember, true).kind, 'probing')
})

test('权限拒绝：拦在门外，给出事实行与可做的动作', () => {
  const gate = gateState('unavailable', denied, notMember)
  assert.equal(gate.kind, 'blocked')
  if (gate.kind !== 'blocked') return
  assert.equal(gate.blocked, 'group')
  assert.equal(gate.copy.title, '无法连接本机管理面')
  assert.equal(gate.copy.reason, '当前用户不在 apiary 组')
  assert.equal(gate.copy.authorizer, 'wheel 组成员')
  assert.equal(gate.copy.command, 'sudo usermod -aG apiary alice')
  // 不承诺这条命令对谁都成立：sudo 只接受 wheel 组账户的密码。
  assert.match(gate.copy.commandNote ?? '', /wheel/)
  assert.match(gate.copy.commandNote ?? '', /管理员代跑/)
  assert.equal(gate.copy.canJoin, true)
  assert.equal(gate.copy.canRetry, true)
  assert.equal(gate.copy.canExit, false)
  // 这个分支没有恢复/影响说明，只有授权与命令。
  assert.equal(gate.copy.recovery, null)
  assert.equal(gate.copy.impact, null)
})

test('组已写入但会话未刷新：不给加入与重试，只给退出与复制命令', () => {
  const gate = gateState('unavailable', denied, staleSession)
  assert.equal(gate.kind, 'blocked')
  if (gate.kind !== 'blocked') return
  assert.equal(gate.blocked, 'stale-group')
  assert.equal(gate.copy.title, '已加入 apiary 组，当前会话未生效')
  assert.equal(gate.copy.reason, '进程的补充组在登录时固定；磁盘上已有 apiary 组')
  assert.equal(
    gate.copy.recovery,
    '注销并重新登录。或在终端执行 newgrp apiary，然后从该终端启动 Apiary',
  )
  assert.equal(gate.copy.impact, '本进程无法获得新组；重新打开 Apiary 也会复用旧实例')
  assert.equal(gate.copy.command, 'newgrp apiary')
  assert.equal(gate.copy.commandNote, null)
  // 已在组里，再点「加入」只会得到 already；同一进程内重试也不可能成功。
  assert.equal(gate.copy.canJoin, false)
  assert.equal(gate.copy.canRetry, false)
  assert.equal(gate.copy.canExit, true)
})

test('会话已含 apiary 组却仍被拒绝：不归因成「不在组里」', () => {
  const gate = gateState('unavailable', denied, activeSession)
  assert.equal(gate.kind, 'blocked')
  if (gate.kind !== 'blocked') return
  assert.equal(gate.blocked, 'other')
  assert.equal(gate.copy.title, '无法连接本机管理面')
  assert.equal(
    gate.copy.reason,
    '当前会话已含 apiary 组，但仍被拒绝；检查网络注册表与 admin 密钥权限',
  )
  assert.equal(gate.copy.canJoin, false)
  assert.equal(gate.copy.canRetry, true)
  assert.equal(gate.copy.canExit, false)
})

test('会话有、配置无：按「不在组里」处理，不 panic', () => {
  const gate = gateState('unavailable', denied, {
    name: 'alice',
    apiaryConfigured: false,
    apiaryActive: true,
  })
  assert.equal(gate.kind, 'blocked')
  if (gate.kind !== 'blocked') return
  assert.equal(gate.blocked, 'group')
  assert.equal(gate.copy.canJoin, true)
})

test('读不到登录用户时仍走「不在组里」的保守分支', () => {
  const gate = gateState('unavailable', denied, null)
  assert.equal(gate.kind, 'blocked')
  if (gate.kind !== 'blocked') return
  assert.equal(gate.blocked, 'group')
  assert.equal(gate.copy.command, 'sudo usermod -aG apiary <你的用户名>')
})

test('只有权限拒绝分支需要等登录用户落定', () => {
  // 三种 PermissionDenied 组合都依赖组成员关系，落定前不能渲染任何一张卡片。
  assert.equal(needsSessionUser({ code: 'PERMISSION_DENIED', message: '无权限' }), true)
  assert.equal(needsSessionUser({ code: 'MANAGEMENT_UNAVAILABLE', message: '管理面不可用' }), false)
  assert.equal(needsSessionUser({ code: 'INTERNAL', message: '管理面崩了' }), false)
  assert.equal(needsSessionUser(null), false)
})

test('管理面不可用：保留可读原因，不提供加入组或启动命令', () => {
  const gate = gateState(
    'unavailable',
    { code: 'MANAGEMENT_UNAVAILABLE', message: '成员实例未启动' },
    notMember,
  )
  assert.equal(gate.kind, 'blocked')
  if (gate.kind !== 'blocked') return
  assert.equal(gate.blocked, 'other')
  assert.equal(gate.copy.title, '无法连接本机管理面')
  assert.equal(gate.copy.reason, '成员实例未启动')
  assert.equal(gate.copy.command, null)
  assert.equal(gate.copy.commandNote, null)
  assert.equal(gate.copy.canJoin, false)
})

test('其他失败：保留管理面给的可读原因，不编造命令', () => {
  const gate = gateState('unavailable', { code: 'INTERNAL', message: '管理面崩了' }, null)
  assert.equal(gate.kind, 'blocked')
  if (gate.kind !== 'blocked') return
  assert.equal(gate.blocked, 'other')
  assert.equal(gate.copy.reason, '管理面崩了')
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
  // 成功加入组不等于本进程立刻可用：必须说清「重新登录继承」或「从终端启动」。
  assert.match(RELOGIN_HINT, /需要重新登录才会被本进程继承/)
  assert.match(RELOGIN_HINT, /从执行 newgrp apiary 的终端启动/)
  assert.equal(AUTHORIZER, 'wheel 组成员')
})

// —— 第二道门禁：管理面停止 ——

const headDown = { code: 'MANAGEMENT_UNAVAILABLE', message: '管理面不可用' }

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

test('未配置管理面也是终态', () => {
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

test('管理面正常或别的错误不构成停止', () => {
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
