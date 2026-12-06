/**
 * 「加入 apiary 组」面板的纯逻辑：是否该显示、回退命令怎么写、如何把用户
 * 引到面板。这里不碰 DOM 与 React，`node --test` 可以直接覆盖。
 */

/** 面板的 DOM id；顶栏状态点据此滚动并高亮。 */
export const GROUP_JOIN_PANEL_ID = 'group-join-panel'

/** 请求把注意引到面板的窗口事件名。 */
export const GROUP_JOIN_FOCUS_EVENT = 'apiary:focus-group-join'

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

/** 探测失败原因是否就是「不在 apiary 组」。只认错误码，不猜消息文本。 */
export function isGroupPermissionFailure(
  failure: { code: string } | null | undefined,
): boolean {
  return failure?.code === 'PERMISSION_DENIED'
}

/**
 * 把用户的注意力引到加入组面板：滚动到它并触发一次高亮。
 *
 * 顶栏状态点在权限失败时改走这里，而不是继续重复一次必然失败的探测。
 */
export function requestGroupJoinFocus(): void {
  const panel = document.getElementById(GROUP_JOIN_PANEL_ID)
  panel?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
  window.dispatchEvent(new Event(GROUP_JOIN_FOCUS_EVENT))
}
