/**
 * IPAM 地址池的本地校验：CIDR 解析、规范化与重叠预检。
 *
 * 服务端的真实规则（`bee_core::ipam::validate_pool`）：
 *
 * - 前缀必须无主机位（`Cidr::new`），v4 ≤ 32，v6 ≥ 48；
 * - v4 不能是 0/广播/组播/回环/链路本地，不能与 `198.18.0.0/16`（VIP4）重叠；
 * - v6 必须是 ULA `fd00::/8`，不能与 `fd6e:6d36::/96`（VIP6）重叠；
 * - 同 realm 的池互不重叠（`MANAGEMENT_POOL_OVERLAP`）。
 *
 * 这里只做「提交前能确定不合法」的判断：地址字符串的规范化、VIP 与同 realm 重叠。
 * 权限与容量仍由 `prepare_op` 给出，前端不推断。
 */

/** 一个规范化的网络前缀：网络地址文本 + 前缀长度 + 位宽。 */
export interface Cidr {
  /** 规范化的网络地址文本（v6 压缩零段、小写）。 */
  address: string
  prefixLen: number
  /** 4 或 6；决定比较的位宽。 */
  family: 4 | 6
  /** 地址的整数表示，用于掩码比较。 */
  bits: bigint
}

const VIP4_BITS = 0xc6120000n // 198.18.0.0
const VIP6_BITS = 0xfd6e6d36000000000000000000000000n

function parseIPv4(text: string): bigint | null {
  const parts = text.split('.')
  if (parts.length !== 4) return null
  let bits = 0n
  for (const part of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) return null
    const value = Number(part)
    if (value > 255) return null
    bits = (bits << 8n) | BigInt(value)
  }
  return bits
}

function formatIPv4(bits: bigint): string {
  return [24n, 16n, 8n, 0n].map((shift) => String((bits >> shift) & 0xffn)).join('.')
}

/** 解析 IPv6 成 8 个 16 位组；失败返回 null。支持 `::` 与末尾内嵌 IPv4。 */
function parseIPv6Groups(text: string): number[] | null {
  if (text.includes(':::')) return null
  const halves = text.split('::')
  if (halves.length > 2) return null
  const parseSide = (side: string): number[] | null => {
    if (side === '') return []
    const groups: number[] = []
    const parts = side.split(':')
    for (const [index, part] of parts.entries()) {
      if (part === '') return null
      if (part.includes('.')) {
        // 末尾内嵌 IPv4 占两个 16 位组。
        if (index !== parts.length - 1) return null
        const bits = parseIPv4(part)
        if (bits === null) return null
        groups.push(Number(bits >> 16n), Number(bits & 0xffffn))
        continue
      }
      if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null
      groups.push(parseInt(part, 16))
    }
    return groups
  }
  const left = parseSide(halves[0] ?? '')
  if (left === null) return null
  if (halves.length === 1) return left.length === 8 ? left : null
  const right = parseSide(halves[1] ?? '')
  if (right === null) return null
  const fill = 8 - left.length - right.length
  if (fill < 1) return null
  return [...left, ...new Array<number>(fill).fill(0), ...right]
}

function formatIPv6(groups: readonly number[]): string {
  const hex = groups.map((group) => group.toString(16))
  // 压缩最长的连续零段（至少两段）；同样长时取最前。
  let bestStart = -1
  let bestLen = 1
  for (let index = 0; index < 8; ) {
    if (groups[index] !== 0) {
      index += 1
      continue
    }
    let end = index
    while (end < 8 && groups[end] === 0) end += 1
    if (end - index > bestLen) {
      bestStart = index
      bestLen = end - index
    }
    index = end
  }
  const tail = hex.slice(bestStart + bestLen).join(':')
  if (bestStart < 0) return hex.join(':')
  return `${hex.slice(0, bestStart).join(':')}::${tail}`
}

function groupsToBits(groups: readonly number[]): bigint {
  let bits = 0n
  for (const group of groups) bits = (bits << 16n) | BigInt(group)
  return bits
}

function hostBitsClear(bits: bigint, width: number, prefixLen: number): boolean {
  if (prefixLen >= width) return true
  return (bits & ((1n << BigInt(width - prefixLen)) - 1n)) === 0n
}

/**
 * 解析 `地址/前缀`，返回规范化结果。
 *
 * 较宽松的写法（`10.1/16` 之类）一律拒绝：服务端按 `IpAddr` 严格解析，前端放宽只会
 * 把失败推到提交时。
 */
export function parseCidr(text: string): { ok: true; cidr: Cidr } | { ok: false; reason: string } {
  const trimmed = text.trim()
  const slash = trimmed.lastIndexOf('/')
  if (slash <= 0) return { ok: false, reason: '需要「地址/前缀」形式，例如 10.88.0.0/24' }
  const addressText = trimmed.slice(0, slash)
  const prefixText = trimmed.slice(slash + 1)
  if (!/^(0|[1-9][0-9]{0,2})$/.test(prefixText)) {
    return { ok: false, reason: '前缀长度必须是 0–128 的十进制数' }
  }
  const prefixLen = Number(prefixText)

  const v4 = parseIPv4(addressText)
  if (v4 !== null) {
    if (prefixLen > 32) return { ok: false, reason: 'IPv4 前缀不能大于 32' }
    if (!hostBitsClear(v4, 32, prefixLen)) {
      return { ok: false, reason: '地址带主机位；地址池必须是网络前缀，例如 10.88.0.0/24' }
    }
    return { ok: true, cidr: { address: formatIPv4(v4), prefixLen, family: 4, bits: v4 } }
  }

  const groups = parseIPv6Groups(addressText)
  if (groups === null) return { ok: false, reason: '既不是 IPv4 也不是 IPv6 地址' }
  if (prefixLen > 128) return { ok: false, reason: 'IPv6 前缀不能大于 128' }
  const bits = groupsToBits(groups)
  if (!hostBitsClear(bits, 128, prefixLen)) {
    return { ok: false, reason: '地址带主机位；地址池必须是网络前缀，例如 fd00:42::/64' }
  }
  return { ok: true, cidr: { address: formatIPv6(groups), prefixLen, family: 6, bits } }
}

function overlaps(left: Cidr, right: Cidr): boolean {
  if (left.family !== right.family) return false
  const prefix = Math.min(left.prefixLen, right.prefixLen)
  const shift = BigInt((left.family === 4 ? 32 : 128) - prefix)
  return left.bits >> shift === right.bits >> shift
}

/**
 * 校验一个池声明；`null` 表示可以加入草稿。
 *
 * `existing` 是已读到的 `ipam.pools`，只用同 realm 的池做重叠预检。
 */
export function poolProblem(
  cidr: Cidr,
  realm: string,
  existing: ReadonlyArray<{ realm: string; address: string; prefix_len: number; pool: string }>,
  pool: string,
): string | null {
  if (!/^[0-9a-f]{32}$/.test(realm) || realm === '0'.repeat(32)) {
    return '本机读不到 realm，或 realm 为零；无法声明地址池'
  }
  if (!/^[0-9a-f]{32}$/.test(pool) || pool === '0'.repeat(32)) {
    return '地址池 ID 必须是 32 个小写十六进制字符且不全为零'
  }
  if (cidr.family === 4) {
    const first = Number(cidr.bits >> 24n) & 0xff
    const second = Number(cidr.bits >> 16n) & 0xff
    if (
      cidr.bits === 0n ||
      cidr.bits === 0xffffffffn ||
      (first >= 224 && first <= 239) ||
      first === 127 ||
      (first === 169 && second === 254)
    ) {
      return 'IPv4 地址不能是未指定、广播、组播、回环或链路本地'
    }
    if (overlaps(cidr, { address: '198.18.0.0', prefixLen: 16, family: 4, bits: VIP4_BITS })) {
      return '不能与 198.18.0.0/16 服务 VIP 段重叠'
    }
  } else {
    if ((cidr.bits >> 120n) !== 0xfdn) return 'IPv6 地址池必须是 ULA，即 fd00::/8'
    if (cidr.prefixLen < 48) return 'IPv6 前缀不能小于 48'
    if (overlaps(cidr, { address: 'fd6e:6d36::', prefixLen: 96, family: 6, bits: VIP6_BITS })) {
      return '不能与 fd6e:6d36::/96 服务 VIP 段重叠'
    }
  }
  for (const other of existing) {
    if (other.pool === pool || other.realm !== realm) continue
    const parsed = parseCidr(`${other.address}/${other.prefix_len}`)
    if (parsed.ok && overlaps(cidr, parsed.cidr)) {
      return `与同 realm 的地址池 ${other.address}/${other.prefix_len} 重叠`
    }
  }
  return null
}

/** `SetIpPool` 的动作体；字段与 `management_rpc::ActionDto::SetIpPool` 一一对应。 */
export function setIpPoolAction(
  pool: string,
  realm: string,
  cidr: Cidr,
  kind: 'member' | 'guest',
  leaseSecs: number,
): { type: 'set_ip_pool'; pool: string; realm: string; address: string; prefix_len: number; kind: string; lease_secs: number } {
  return {
    type: 'set_ip_pool',
    pool,
    realm,
    address: cidr.address,
    prefix_len: cidr.prefixLen,
    kind,
    lease_secs: leaseSecs,
  }
}

/** `ReleaseAddress`：只带 claim 本体，作用域由服务端按已提交的池判定。 */
export function releaseAddressAction(claim: string): { type: 'release_address'; claim: string } {
  return { type: 'release_address', claim }
}

/** `SetGuestAddress`：固定地址与动态声明共用池冲突检查；`guest_address` 为 null 时由受权成员选址。 */
export function setGuestAddressAction(
  claim: string,
  realm: string,
  pool: string,
  guestPublic: string,
  guestAddress: string | null,
  generation: string,
  validUntil: string,
): {
  type: 'set_guest_address'
  claim: string
  realm: string
  pool: string
  guest_public: string
  guest_address: string | null
  generation: string
  valid_until: string
} {
  return {
    type: 'set_guest_address',
    claim,
    realm,
    pool,
    guest_public: guestPublic,
    guest_address: guestAddress,
    generation,
    valid_until: validUntil,
  }
}
