/**
 * 最小 TOML 子集读写，只服务于本机配置页的编辑与验证。
 * 覆盖 bee-node 配置用到的结构：字符串、数字、布尔、字符串数组、
 * 普通表、表数组与点分键；不处理日期、内联复杂转义与多行字符串。
 */

export type TomlValue = string | number | boolean | TomlValue[] | TomlObject
export type TomlObject = { [key: string]: TomlValue }

function stripComment(line: string): string {
  let quoted = false
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index]
    if (char === '"' && line[index - 1] !== '\\') quoted = !quoted
    if (char === '#' && !quoted) return line.slice(0, index)
  }
  return line
}

function splitTopLevel(source: string, separator: string): string[] {
  const parts: string[] = []
  let depth = 0
  let quoted = false
  let current = ''
  for (let index = 0; index < source.length; index += 1) {
    const char = source[index] ?? ''
    if (char === '"' && source[index - 1] !== '\\') quoted = !quoted
    if (!quoted) {
      if (char === '[' || char === '{') depth += 1
      if (char === ']' || char === '}') depth -= 1
      if (char === separator && depth === 0) {
        parts.push(current)
        current = ''
        continue
      }
    }
    current += char
  }
  parts.push(current)
  return parts
}

function parseValue(raw: string): TomlValue {
  const value = raw.trim()
  if (value.startsWith('"') && value.endsWith('"')) {
    return JSON.parse(value) as string
  }
  if (value.startsWith("'") && value.endsWith("'")) {
    return value.slice(1, -1)
  }
  if (value === 'true') return true
  if (value === 'false') return false
  if (/^[+-]?\d+$/.test(value)) return Number(value)
  if (/^[+-]?\d+\.\d+$/.test(value)) return Number(value)
  if (value.startsWith('[') && value.endsWith(']')) {
    const inner = value.slice(1, -1).trim()
    if (inner === '') return []
    return splitTopLevel(inner, ',').map((part) => parseValue(part))
  }
  if (value.startsWith('{') && value.endsWith('}')) {
    const table: TomlObject = {}
    const inner = value.slice(1, -1).trim()
    if (inner === '') return table
    for (const pair of splitTopLevel(inner, ',')) {
      const separator = pair.indexOf('=')
      if (separator < 0) throw new Error(`无法解析内联表：${pair}`)
      assign(table, pair.slice(0, separator).trim(), parseValue(pair.slice(separator + 1)))
    }
    return table
  }
  throw new Error(`无法解析值：${value}`)
}

function assign(target: TomlObject, dotted: string, value: TomlValue): void {
  const keys = splitTopLevel(dotted, '.').map((key) => key.trim().replace(/^"(.*)"$/, '$1'))
  let cursor: TomlObject = target
  for (const key of keys.slice(0, -1)) {
    const existing = cursor[key]
    if (existing === undefined) {
      const table: TomlObject = {}
      cursor[key] = table
      cursor = table
      continue
    }
    if (typeof existing !== 'object' || Array.isArray(existing)) {
      throw new Error(`键 ${key} 已被非表值占用`)
    }
    cursor = existing
  }
  const last = keys[keys.length - 1]
  if (!last) throw new Error('空键')
  cursor[last] = value
}

function resolveTable(root: TomlObject, path: string[]): TomlObject {
  let cursor = root
  for (const key of path) {
    const existing = cursor[key]
    if (existing === undefined) {
      const table: TomlObject = {}
      cursor[key] = table
      cursor = table
      continue
    }
    if (Array.isArray(existing)) {
      const last = existing[existing.length - 1]
      if (typeof last !== 'object' || last === null || Array.isArray(last)) {
        throw new Error(`表 ${key} 不是对象数组`)
      }
      cursor = last
      continue
    }
    if (typeof existing === 'object') {
      cursor = existing
      continue
    }
    throw new Error(`键 ${key} 不是表`)
  }
  return cursor
}

export function parseToml(text: string): TomlObject {
  const root: TomlObject = {}
  let table: TomlObject = root
  const lines = text.split(/\r?\n/)

  for (let index = 0; index < lines.length; index += 1) {
    let line = stripComment(lines[index] ?? '').trim()
    if (line === '') continue

    if (line.startsWith('[[policies.')) {
      throw new Error('暂不支持该表数组写法')
    }
    if (line.startsWith('[[') && line.endsWith(']]')) {
      const path = line
        .slice(2, -2)
        .split('.')
        .map((segment) => segment.trim())
        .filter(Boolean)
      const parentPath = path.slice(0, -1)
      const listName = path[path.length - 1]
      if (!listName) throw new Error('空表数组名')
      const parent = resolveTable(root, parentPath)
      const existing = parent[listName]
      const list = Array.isArray(existing) ? existing : []
      if (!Array.isArray(existing)) parent[listName] = list
      const created: TomlObject = {}
      list.push(created)
      table = created
      continue
    }
    if (line.startsWith('[') && line.endsWith(']')) {
      const path = line
        .slice(1, -1)
        .split('.')
        .map((segment) => segment.trim())
        .filter(Boolean)
      table = resolveTable(root, path)
      continue
    }

    // 多行数组：继续拼接，直到括号配平。
    let depth = bracketDepth(line)
    while (depth > 0 && index + 1 < lines.length) {
      index += 1
      const next = stripComment(lines[index] ?? '').trim()
      line += ` ${next}`
      depth += bracketDepth(next)
    }

    const separator = findAssignment(line)
    if (separator < 0) throw new Error(`无法解析行：${line}`)
    const key = line.slice(0, separator).trim()
    const value = line.slice(separator + 1).trim()
    assign(table, key, parseValue(value))
  }

  return root
}

function bracketDepth(line: string): number {
  let depth = 0
  let quoted = false
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index]
    if (char === '"' && line[index - 1] !== '\\') quoted = !quoted
    if (quoted) continue
    if (char === '[') depth += 1
    if (char === ']') depth -= 1
  }
  return depth
}

function findAssignment(line: string): number {
  let quoted = false
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index]
    if (char === '"' && line[index - 1] !== '\\') quoted = !quoted
    if (char === '=' && !quoted) return index
  }
  return -1
}

function isTable(value: TomlValue): value is TomlObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isTableArray(value: TomlValue): value is TomlObject[] {
  return Array.isArray(value) && value.length > 0 && value.every((entry) => isTable(entry))
}

function scalar(value: TomlValue): string {
  if (typeof value === 'string') return JSON.stringify(value)
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  if (Array.isArray(value)) return `[${value.map((entry) => scalar(entry)).join(', ')}]`
  throw new Error('表不能作为标量输出')
}

/** 把 JSON 形状的配置写成 TOML；表数组排在标量之后。 */
export function stringifyToml(value: TomlObject): string {
  const out: string[] = []
  writeTable(value, [], out)
  return `${out.join('\n').trimEnd()}\n`
}

function writeTable(table: TomlObject, path: string[], out: string[]): void {
  if (path.length > 0) {
    if (out.length > 0) out.push('')
    out.push(`[${path.join('.')}]`)
  }
  for (const [key, entry] of Object.entries(table)) {
    if (isTable(entry) || isTableArray(entry)) continue
    out.push(`${key} = ${scalar(entry)}`)
  }
  for (const [key, entry] of Object.entries(table)) {
    if (isTable(entry)) {
      writeTable(entry, [...path, key], out)
      continue
    }
    if (isTableArray(entry)) {
      for (const item of entry) {
        if (out.length > 0) out.push('')
        out.push(`[[${[...path, key].join('.')}]]`)
        for (const [itemKey, itemValue] of Object.entries(item)) {
          if (isTable(itemValue) || isTableArray(itemValue)) continue
          out.push(`${itemKey} = ${scalar(itemValue)}`)
        }
      }
    }
  }
}

/** 顶层字段差异，只把改动过的键放进 patch。 */
export function topLevelPatch(
  current: Record<string, unknown>,
  edited: Record<string, unknown>,
): { patch: Record<string, unknown>; changed: string[] } {
  const patch: Record<string, unknown> = {}
  const changed: string[] = []
  const keys = new Set([...Object.keys(current), ...Object.keys(edited)])
  for (const key of keys) {
    const before = current[key]
    const after = edited[key]
    if (!deepEqual(before, after)) {
      patch[key] = after
      changed.push(key)
    }
  }
  return { patch, changed }
}

function deepEqual(left: unknown, right: unknown): boolean {
  if (left === right) return true
  if (typeof left !== typeof right) return false
  if (Array.isArray(left) && Array.isArray(right)) {
    if (left.length !== right.length) return false
    return left.every((value, index) => deepEqual(value, right[index]))
  }
  if (typeof left === 'object' && left !== null && typeof right === 'object' && right !== null) {
    const leftKeys = Object.keys(left)
    const rightKeys = Object.keys(right)
    if (leftKeys.length !== rightKeys.length) return false
    return leftKeys.every((key) =>
      deepEqual(
        (left as Record<string, unknown>)[key],
        (right as Record<string, unknown>)[key],
      ),
    )
  }
  return false
}
