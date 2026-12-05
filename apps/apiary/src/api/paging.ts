/**
 * 分页聚合：把一个列表方法的全部页拼成一份快照。
 *
 * bee 的游标绑定「视图」（`network`/`epoch`/`head_seq`/`head_id`/`digest`，提交日志还有
 * `retained_from`），head 一变旧游标就 `CURSOR_EXPIRED`。所以聚合不是「一直翻到 null」：
 *
 * - 每一页的视图必须与首页一致，不一致就是视图换了，**整轮重来**；
 * - 任何一页报 `CURSOR_EXPIRED`，同样整轮重来；
 * - 最多重来 [`MAX_ROUNDS`] 轮，仍失败就抛错——绝不把两轮的结果拼在一起，也不返回
 *   部分数据。
 *
 * 这里是纯函数，不依赖 React 与 DOM，`node --test` 直接跑。
 */

import type { Page, PageView } from './types'

/** 一轮完整翻页；整轮重来的上限。 */
export const MAX_ROUNDS = 2
/** 单轮最多翻多少页：服务端单页上限 100，26 051 条提交够用。 */
const MAX_PAGES = 512

export type PageLoader<T> = (cursor?: string | null) => Promise<Page<T>>

/** 游标失效：留着给调用方区分「重来」与真实错误。 */
export class CursorExpired extends Error {
  readonly code = 'CURSOR_EXPIRED'

  constructor() {
    super('分页游标已过期')
    this.name = 'CursorExpired'
  }
}

function codeOf(error: unknown): string | null {
  if (typeof error !== 'object' || error === null) return null
  const code = Reflect.get(error, 'code')
  return typeof code === 'string' ? code : null
}

/**
 * 视图的身份：只比较会变的事实，不含 `observed_at`（每页都不同）。
 *
 * `retained_from` 只出现在 `management.commits`；它变了说明发生了压缩，旧游标同样失效。
 */
function viewKey(view: PageView | null): string {
  if (!view) return ''
  return [
    view.network,
    view.epoch,
    view.head_seq,
    view.head_id,
    view.digest,
    view.retained_from ?? '',
  ].join('\u0000')
}

async function once<T>(load: PageLoader<T>): Promise<Page<T>> {
  const items: T[] = []
  let cursor: string | null = null
  let view: PageView | null = null
  let key = ''
  for (let page = 0; page < MAX_PAGES; page += 1) {
    const result = await load(cursor)
    if (page === 0) {
      view = result.view
      key = viewKey(view)
    } else if (viewKey(result.view) !== key) {
      // 视图在两页之间前进：这份列表已经不是同一份快照。
      throw new CursorExpired()
    }
    items.push(...result.items)
    const next = result.next_cursor
    if (next === null) return { items, next_cursor: null, view }
    if (next === cursor) throw new Error('分页游标没有前进')
    cursor = next
  }
  throw new Error('分页超过上限')
}

/**
 * 聚合全部页。返回的 `items` 始终来自同一轮视图；失败时抛错而不是返回部分结果。
 */
export async function loadAllPages<T>(load: PageLoader<T>): Promise<Page<T>> {
  let failure: unknown = null
  for (let round = 0; round < MAX_ROUNDS; round += 1) {
    try {
      return await once(load)
    } catch (error) {
      // 只重试游标失效；其他错误（权限、容量）立即交给调用方。
      if (codeOf(error) !== 'CURSOR_EXPIRED') throw error
      failure = error
    }
  }
  throw failure instanceof Error ? failure : new CursorExpired()
}
