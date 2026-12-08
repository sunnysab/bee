import type { ServiceDefinitionInput, ServiceDefinitionRecord, ServiceInstanceInput } from '../../api/types'

export interface DelegateInput { node: string; port: string }

function hex(value: string, bytes: number, nonzero = false): boolean {
  return new RegExp(`^[0-9a-f]{${bytes * 2}}$`).test(value) && (!nonzero || /[1-9a-f]/.test(value))
}

function port(value: string): number | null {
  if (!/^[1-9][0-9]*$/.test(value)) return null
  const parsed = Number(value)
  return parsed <= 65535 ? parsed : null
}

export function definitionInput(namespace: string, virtualPort: string, delegates: DelegateInput[], expires: string, now: number): ServiceDefinitionInput | null {
  const virtual_port = port(virtualPort)
  if (!hex(namespace, 16) || virtual_port === null || !/^[1-9][0-9]*$/.test(expires)) return null
  const end = Number(expires)
  if (!Number.isSafeInteger(end) || end <= now || end > now + 3600 || delegates.length < 1 || delegates.length > 8) return null
  const entries: ServiceDefinitionInput['delegates'] = []
  for (const delegate of delegates) {
    const parsed = port(delegate.port)
    if (!hex(delegate.node, 32, true) || parsed === null) return null
    entries.push({ node: delegate.node, port: parsed })
  }
  entries.sort((a, b) => a.node < b.node ? -1 : a.node > b.node ? 1 : a.port - b.port)
  if (entries.some((entry, index) => index > 0 && entry.node === entries[index - 1]!.node && entry.port === entries[index - 1]!.port)) return null
  return { namespace, virtual_port, delegates: entries, expires }
}

export function instanceInput(definition: ServiceDefinitionRecord | undefined, id: string, target: string, targetPort: string): ServiceInstanceInput | null {
  const target_port = port(targetPort)
  if (!definition || !hex(id, 16, true) || !hex(target, 32, true) || target_port === null) return null
  if (!definition.delegates.some((delegate) => delegate.node === target && delegate.port === target_port)) return null
  return { service: definition.service, id, definition: definition.object_id, target, target_port, weight: 1 }
}
