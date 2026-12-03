/** 纯字符串拼接，避免为 clsx 增加依赖。 */
export function cn(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(' ')
}
