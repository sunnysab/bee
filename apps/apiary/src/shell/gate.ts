/**
 * 门禁页的纯逻辑：该拦在门外时用哪套文案、失败怎么翻成下一步动作。
 *
 * 这里不碰 DOM 与 React，`node --test` 可以直接覆盖。判定只认错误码，不猜消息文本。
 */
import type { SessionUser } from '../api/bridge'
import type { ConnectionFailure, ConnectionStatus } from '../state/connection'

/** 管理桥的控制 socket；与 Rust 侧 `link::BRIDGE_SOCKET` 同一路径。 */
export const APIARY_SOCKET = '/run/apiary/apiary.sock'

/** 登录用户名允许的字符；其余一律当作未知，避免把任意文本拼进 shell 命令。 */
const SAFE_USER = /^[A-Za-z0-9._@-]+$/

/**
 * 手动加入组的命令。
 *
 * 用户名来自 `getpwuid_r`；读不到或含可疑字符时用占位符，绝不拼接未校验的输入。
 */
export function joinGroupCommand(user: string | null | undefined): string {
  const name = user && SAFE_USER.test(user) ? user : '<你的用户名>'
  return `sudo usermod -aG apiary ${name}`
}

/**
 * `auth_admin` 的凭据由 polkit 展开成管理员组成员；本机默认规则指向 wheel。
 * 这是用户必须知道的事实——它决定该找谁的密码，不是「管理员密码」这种笼统说法。
 */
export const AUTHORIZER = 'wheel 组成员'

/** 门禁的失败来源，决定卡片文案与可做的动作。 */
export type BlockedKind = 'group' | 'stale-group' | 'bridge-down' | 'other'

/** 卡片要展示的事实与动作；文案集中在这里，组件只排版。 */
export interface GateCopy {
  /** 标题，20px。 */
  title: string
  /** 「原因」事实行的值。 */
  reason: string
  /** 「谁能授权」事实行的值；不需要授权时为 `null`。 */
  authorizer: string | null
  /** 「恢复」事实行的值；没有可执行的恢复步骤时为 `null`。 */
  recovery: string | null
  /** 「影响」事实行的值；不需要额外说明时为 `null`。 */
  impact: string | null
  /** 「手动命令」事实行的值；没有可执行命令时为 `null`。 */
  command: string | null
  /** 命令下方的一行事实（谁能跑它）；无需限定时为 `null`。 */
  commandNote: string | null
  /** 是否提供「加入 apiary 组」主按钮。 */
  canJoin: boolean
  /** 是否提供「重新检测」。 */
  canRetry: boolean
  /** 是否提供「退出 Apiary」。 */
  canExit: boolean
}

export type GateState =
  | { kind: 'probing' }
  | { kind: 'ready' }
  | { kind: 'no-networks' }
  | { kind: 'blocked'; blocked: BlockedKind; copy: GateCopy }

/**
 * 是否该拦在门外。
 *
 * `probing` 也拦：首次启动时不该先闪一下空骨架再跳转。
 * 只有 `connected` 且未明确报告零网络时才放行；门禁页本身不发任何 RPC。
 */
export function gateState(
  status: ConnectionStatus,
  failure: ConnectionFailure | null,
  user: SessionUser | null,
  noNetworks = false,
): GateState {
  if (status === 'probing') return { kind: 'probing' }
  if (status === 'connected') return { kind: noNetworks ? 'no-networks' : 'ready' }

  const code = failure?.code ?? ''

  if (code === 'PERMISSION_DENIED') {
    const configured = user?.apiaryConfigured === true
    const active = user?.apiaryActive === true

    // 组已在会话里却仍被拒绝：不能再归因成「不在组里」，否则用户会反复加入一个
    // 本来就存在的组。把排查方向指向 socket 的属组与权限。
    if (configured && active) {
      return {
        kind: 'blocked',
        blocked: 'other',
        copy: {
          title: '无法连接本机管理桥',
          reason: ACTIVE_STILL_DENIED_REASON,
          authorizer: null,
          recovery: null,
          impact: null,
          command: null,
          commandNote: null,
          canJoin: false,
          canRetry: true,
          canExit: false,
        },
      }
    }

    // 组成员数据库里已有，但本进程的补充组还是登录时的快照。任何重试都不会
    // 改变：补充组在 exec 时就固定了。
    if (configured) {
      return {
        kind: 'blocked',
        blocked: 'stale-group',
        copy: {
          title: STALE_TITLE,
          reason: STALE_REASON,
          authorizer: null,
          recovery: STALE_RECOVERY,
          impact: STALE_IMPACT,
          command: STALE_COMMAND,
          commandNote: null,
          canJoin: false,
          canRetry: false,
          canExit: true,
        },
      }
    }

    return {
      kind: 'blocked',
      blocked: 'group',
      copy: {
        title: '无法连接本机管理桥',
        reason: '当前用户不在 apiary 组',
        authorizer: AUTHORIZER,
        recovery: null,
        impact: null,
        command: joinGroupCommand(user?.name ?? null),
        // 不承诺这条命令对谁都成立：sudo 只接受 wheel 组账户的密码。
        commandNote: '这条命令需要 wheel 组的账户执行；不在 wheel 组的用户请让管理员代跑',
        canJoin: true,
        canRetry: true,
        canExit: false,
      },
    }
  }

  if (code === 'BRIDGE_DOWN') {
    return {
      kind: 'blocked',
      blocked: 'bridge-down',
      copy: {
        title: '本机管理桥未运行',
        reason: `控制 socket ${APIARY_SOCKET} 未在监听`,
        authorizer: null,
        recovery: null,
        impact: null,
        command: 'systemctl start bee-apiary.socket',
        commandNote: null,
        canJoin: false,
        canRetry: true,
        canExit: false,
      },
    }
  }

  return {
    kind: 'blocked',
    blocked: 'other',
    copy: {
      title: '无法连接本机管理桥',
      reason: failure?.message?.trim() || `控制 socket ${APIARY_SOCKET} 没有应答`,
      authorizer: null,
      recovery: null,
      impact: null,
      command: null,
      commandNote: null,
      canJoin: false,
      canRetry: true,
      canExit: false,
    },
  }
}

/**
 * 该失败原因的分支依赖登录用户的组成员关系；`user` 未落定时不能下结论。
 *
 * `PERMISSION_DENIED` 要区分「不在组里」「组已写入但会话未刷新」「会话已有却仍被拒」
 * 三种情况，三种文案互不相同。在 `sessionUser()` 返回前按 `user === null` 判定，
 * 会先把用户错误地归到「不在 apiary 组」——那正是本轮要消除的假事实。
 */
export function needsSessionUser(failure: ConnectionFailure | null): boolean {
  return failure?.code === 'PERMISSION_DENIED'
}

/** 加入组失败后的展示：一句可执行的说明，以及是否把「复制命令」提为主按钮。 */
export interface JoinFailure {
  message: string
  /** 授权入口不可用时，命令是唯一可靠的路径。 */
  promoteCopy: boolean
}

/**
 * 把 `apiary_join_group` 的错误翻成用户该做什么。
 *
 * 取消/未获授权（pkexec 126/127）最常见的原因不是「点错了」，而是发起者不在
 * wheel 组——此时弹窗要的是 wheel 账户的密码，用户自己的密码不会通过。
 */
export function joinFailureCopy(code: string, message: string): JoinFailure {
  const readable = message.trim()
  switch (code) {
    case 'JOIN_GROUP_CANCELLED':
      return {
        message: `未获得授权。这台机器的管理员账户是 ${AUTHORIZER}；需要 wheel 账户的密码才能完成。`,
        promoteCopy: true,
      }
    case 'PKEXEC_UNAVAILABLE':
      return {
        message: '当前会话没有图形授权代理，请用下面的命令执行。',
        promoteCopy: true,
      }
    case 'MISSING_DEPENDENCY':
      return {
        message: readable || '本机没有安装加入组助手，请用下面的命令执行。',
        promoteCopy: true,
      }
    default:
      return {
        message: readable || '加入 apiary 组失败，请用下面的命令执行。',
        promoteCopy: true,
      }
  }
}

/**
 * 组权限场景下「重新检测」必然失败：进程的补充组在登录时就固定了。
 * 第一次点过之后用这句替换按钮旁的提示，避免用户反复点一个不可能成功的按钮。
 */
export const RETRY_STILL_BLOCKED = '仍无法连接。补充组在登录时固定，请注销后重新登录。'

/** 组加入成功后的生效方式：本进程不会继承新组，必须换一个登录会话。 */
export const RELOGIN_HINT =
  '需要重新登录才会被本进程继承；或从执行 newgrp apiary 的终端启动 Apiary'

/**
 * `stale-group` 的文案：磁盘上已有组，但本进程的补充组在登录时固定。
 *
 * 这类失败不能给「加入 apiary 组」（只会得到 already），也不能给「重新检测」
 * （同一进程内必然失败）。能做的只有退出，让用户在新会话里重开。
 */
export const STALE_TITLE = '已加入 apiary 组，当前会话未生效'
export const STALE_REASON = '进程的补充组在登录时固定；磁盘上已有 apiary 组'
export const STALE_RECOVERY =
  '注销并重新登录。或在终端执行 newgrp apiary，然后从该终端启动 Apiary'
export const STALE_IMPACT = '本进程无法获得新组；重新打开 Apiary 也会复用旧实例'
export const STALE_COMMAND = 'newgrp apiary'

/** 会话已含 apiary 组却仍被拒绝时的排查方向；不要归因成「不在组里」。 */
export const ACTIVE_STILL_DENIED_REASON =
  '当前会话已含 apiary 组，但仍被拒绝；检查 /run/apiary 的属组与 socket 权限'
