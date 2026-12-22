// 二进制读写使用 protoc 生成的消息。这里只在界面模型边界处理标识符、枚举和可选字段。
import { create, fromBinary, ScalarType, toBinary, type DescEnum, type DescField, type DescMessage } from '@bufbuild/protobuf'
import { reflect, reflectList, type ReflectMessage } from '@bufbuild/protobuf/reflect'
import { base64Decode, base64Encode } from '@bufbuild/protobuf/wire'
import { RequestSchema, ResponseSchema } from './generated/bee/control/envelope_pb.js'
import { DesktopRequestSchema, DesktopResponseSchema, DesktopHealthSchema, type DesktopRequest } from './generated/bee/control/desktop_pb.js'
import { RpcErrorSchema } from './generated/bee/control/error_pb.js'
import { EmptySchema } from './generated/bee/control/common_pb.js'
import generated from './generated/hints.ts'

type Fields = Record<string, unknown>
type Hint = { method?: string; json?: string; len?: string; optional?: boolean; wrapper?: boolean; oneof?: string }
const hints: Record<string, Hint> = generated
const hint = (f: DescField) => hints[`${f.parent.name}.${f.name}`]
const methods = new Map(RequestSchema.fields.filter(f => f.oneof).map(f => [hint(f)?.method, f]))
const hex = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')

function object(value: unknown): Fields {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error('Expected an object')
  return value as Fields
}
function bytes(value: unknown, format?: string): Uint8Array {
  if (format === 'array' && Array.isArray(value) && value.every(v => Number.isInteger(v) && v >= 0 && v <= 255)) return Uint8Array.from(value)
  if (typeof value !== 'string') throw new Error('Expected bytes')
  if (format === 'base64') {
    const decoded = base64Decode(value)
    if (base64Encode(decoded) !== value) throw new Error('Invalid base64')
    return decoded
  }
  if (!/^(?:[0-9a-f]{2})*$/.test(value)) throw new Error('Invalid hexadecimal value')
  return Uint8Array.from(value.match(/../g) ?? [], byte => parseInt(byte, 16))
}
function enumName(e: DescEnum, n: number) {
  const name = e.values.find(v => v.number === n)?.localName
  if (!name || !n) throw new Error(`Invalid ${e.name}`)
  switch (hints[e.name]?.json) {
    case 'upper': return name
    case 'lower': return name.toLowerCase().replaceAll('_', '')
    default: return name.toLowerCase()
  }
}

function inputField(field: DescField, value: unknown): unknown {
  const format = hint(field)?.json
  if (field.message) {
    if (format === 'list') return input(field.message, { [field.message.fields[0]!.name]: value })
    return input(field.message, value)
  }
  if (field.enum) {
    const e = field.enum
    const selected = e.values.find(v => v.number !== 0 && enumName(e, v.number) === value)
    if (!selected) throw new Error(`Invalid ${e.name}`)
    return selected.number
  }
  if (field.scalar === ScalarType.BYTES) return bytes(value, format)
  if (field.scalar === ScalarType.UINT64 || field.scalar === ScalarType.SINT64) {
    if (typeof value === 'string' ? !/^(0|[1-9]\d*)$/.test(value) : !Number.isSafeInteger(value)) throw new Error(`Invalid ${field.name}`)
    return BigInt(value as string | number)
  }
  return value
}

function input(desc: DescMessage, value: unknown): ReflectMessage {
  const msg = reflect(desc)
  // 配置表的值本身是联合类型，不能按对象字段名猜测分支。
  if (desc.name === 'ConfigValue') {
    const select = (name: string, v: unknown) => {
      const field = desc.field[name]!
      msg.set(field, inputField(field, v))
    }
    if (value === null) select('nullValue', {})
    else if (Array.isArray(value)) select('arrayValue', { items: value })
    else if (typeof value === 'object') select('tableValue', value)
    // JS 安全整数均可用 i64 表示，与 CLI 对同一配置生成相同的幂等摘要。
    else if (typeof value === 'number') select('integerValue', value)
    else select(typeof value === 'boolean' ? 'boolValue' : 'stringValue', value)
    return msg
  }
  if (desc.name === 'PacketProtocol') {
    const field = desc.field[typeof value === 'string' ? 'named' : 'other']!
    msg.set(field, inputField(field, value))
    return msg
  }
  let fields = object(value)
  if (desc.name === 'ConfigPatch' || desc.name === 'ConfigValueTable') {
    fields = { entries: Object.entries(fields).map(([key, value]) => ({ key, value })) }
  }
  if (desc.name === 'RequestsGetRequest') {
    const original = methods.get(String(fields.method))
    if (!original || !desc.field[original.localName]) throw new Error('Invalid original operation')
    fields = { idempotency_key: fields.idempotency_key, [original.name]: fields.params }
  }
  for (const group of desc.oneofs) {
    const tag = hints[`${desc.name}.${group.name}`]?.oneof?.match(/^tagged (\w+)$/)?.[1]
    if (!tag) continue
    const branch = group.fields.find(f => f.name === fields[tag])
    if (!branch) throw new Error(`Invalid ${desc.name}.${tag}`)
    const payload = { ...fields }
    delete payload[tag]
    fields = { [branch.name]: payload }
  }
  for (const [name, v] of Object.entries(fields)) {
    const field = desc.fields.find(f => f.name === name)
    if (!field) throw new Error(`Unknown field in ${desc.name}`)
    if (v === undefined || v === null && !hint(field)?.wrapper && field.message?.name !== 'ConfigValue') continue
    if (field.oneof && msg.oneofCase(field.oneof)) throw new Error(`Conflicting ${desc.name} variants`)
    if (field.fieldKind === 'list') {
      if (!Array.isArray(v)) throw new Error(`Invalid ${desc.name}.${name}`)
      const list = reflectList(field)
      for (const item of v) list.add(inputField(field, item))
      msg.set(field, list)
    } else {
      const item = hint(field)?.wrapper ? (v === null ? {} : { value: v }) : v
      msg.set(field, inputField(field, item))
    }
  }
  return msg
}

function outputField(field: DescField, value: unknown): unknown {
  const format = hint(field)?.json
  if (field.message) {
    const nested = value as ReflectMessage
    if (hint(field)?.wrapper) return object(view(nested)).value ?? null
    if (format === 'list') return object(view(nested))[nested.fields[0]!.name]
    return view(nested)
  }
  if (field.enum) return enumName(field.enum, value as number)
  if (value instanceof Uint8Array) return format === 'base64' ? base64Encode(value) : format === 'array' ? Array.from(value) : hex(value)
  if (typeof value === 'bigint') return format === 'decimal' ? String(value) : Number(value)
  return value
}
function view(message: ReflectMessage): unknown {
  const name = message.desc.name
  const result: Fields = {}
  for (const field of message.fields) {
    const format = hint(field)?.json
    if (field.fieldKind === 'list') {
      const items = Array.from(message.get(field), item => outputField(field, item))
      if (format === 'map' || name === 'ConfigValueTable' || name === 'ConfigPatch') {
        const table = Object.fromEntries(items.map(item => [object(item).key, object(item).value]))
        if (format !== 'map') return table
        result[field.name] = table
      } else if (name === 'ConfigValueList') return items
      else result[field.name] = items
    } else if (message.isSet(field)) {
      const value = outputField(field, message.get(field))
      if (!field.oneof) result[field.name] = value
      else if (name === 'ConfigValue' || name === 'RpcErrorDetails' || name === 'PacketProtocol') return field.name === 'null_value' ? null : value
      else {
        const style = hints[`${name}.${field.oneof.name}`]?.oneof
        if (style === 'keyed') result[field.name] = value
        else {
          if (style?.startsWith('tagged ')) result[style.slice(7)] = field.name
          Object.assign(result, object(value))
        }
      }
    } else if (format === 'null') result[field.name] = null
  }
  return result
}

export function encodeRequest(method: string, params: object, id: string, key?: string) {
  const field = methods.get(method)
  if (!field?.message) throw new Error(`Unknown method: ${method}`)
  const request = create(RequestSchema, { id, ...(key === undefined ? {} : { idempotencyKey: key }) })
  reflect(RequestSchema, request).set(field, input(field.message, params))
  return toBinary(RequestSchema, request)
}
export function decodeResponse(bytes: Uint8Array, method: string, id: string): unknown {
  const reply = fromBinary(ResponseSchema, bytes)
  if (reply.id !== id && !(reply.id === undefined && reply.outcome.case === 'error')) throw new Error('Mismatched response ID')
  if (reply.outcome.case === 'error') throw view(reflect(RpcErrorSchema, reply.outcome.value))
  const field = reply.outcome.case && ResponseSchema.field[reply.outcome.case]
  if (!field?.message || hint(field)?.method !== method) throw new Error('Mismatched response branch')
  return view(reflect(field.message, reply.outcome.value))
}
export function encodeDesktop(method: string, params: object, id: string, key?: string, upstreamId?: string) {
  let call: DesktopRequest['call']
  switch (method) {
    case 'apiary.health': call = { case: 'health', value: create(EmptySchema) }; break
    case 'apiary.upstreams': call = { case: 'upstreams', value: create(EmptySchema) }; break
    case 'apiary.sign_op': call = { case: 'signOp', value: bytes(object(params).signing_input_base64, 'base64') }; break
    default: call = { case: 'request', value: encodeRequest(method, params, id, key) }
  }
  return toBinary(DesktopRequestSchema, create(DesktopRequestSchema, { call, ...(upstreamId === undefined ? {} : { upstreamId }) }))
}
export function decodeDesktop(raw: ArrayBuffer, method: string, id: string): unknown {
  const { result } = fromBinary(DesktopResponseSchema, new Uint8Array(raw))
  if (result.case === 'error') throw view(reflect(RpcErrorSchema, result.value))
  if (method === 'apiary.sign_op' && result.case === 'signature') {
    const signature = result.value
    if (!signature.signature || !signature.public) throw new Error('Missing signature')
    return { signature: hex(signature.signature), public: hex(signature.public) }
  }
  if (method === 'apiary.health' && result.case === 'health') return view(reflect(DesktopHealthSchema, result.value))
  if (method === 'apiary.upstreams' && result.case === 'upstreams') {
    const info = result.value
    return {
      version: info.version, registry: info.registry,
      upstreams: info.upstreams.map(u => ({ id: u.id, label: u.label, networkId: u.networkId, enabled: u.enabled, status: u.status, memberError: u.memberError ?? null, signerError: u.signerError ?? null })),
      errors: info.errors.map(e => ({ instance: e.instance ?? null, path: e.path, message: e.message })),
    }
  }
  if (!method.startsWith('apiary.') && result.case === 'response') return decodeResponse(result.value, method, id)
  throw new Error('Mismatched desktop response')
}
