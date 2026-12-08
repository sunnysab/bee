import { useRef, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Plus, Send, Trash2 } from 'lucide-react'
import { api, newIdempotencyKey } from '../../api/client'
import type { ServiceDefinitionInput, ServiceDefinitionRecord, ServiceInstanceInput } from '../../api/types'
import { Field, FormStack, HexInput } from '../../governance/Fields'
import { randomRuleId } from '../../governance/model'
import { ActionError } from '../../shell/ActionError'
import { Button, Input, Select } from '../../shell/controls'
import { definitionInput, instanceInput } from './serviceInput'
import type { DelegateInput } from './serviceInput'

function useRequestKeys() {
  const keys = useRef(new Map<string, string>())
  return {
    keyFor: (value: object) => {
      const request = JSON.stringify(value)
      let key = keys.current.get(request)
      if (!key) {
        key = newIdempotencyKey()
        keys.current.set(request, key)
      }
      return key
    },
    complete: (value: object) => { keys.current.delete(JSON.stringify(value)) },
  }
}

export function DefinitionCreate({ localNode, onCreated }: { localNode: string; onCreated: () => void }) {
  const [namespace, setNamespace] = useState('')
  const [virtualPort, setVirtualPort] = useState('')
  const [delegates, setDelegates] = useState<DelegateInput[]>([{ node: localNode, port: '' }])
  const [expires, setExpires] = useState(() => String(Math.floor(Date.now() / 1000) + 1800))
  const keys = useRequestKeys()
  const create = useMutation({
    mutationFn: (definition: ServiceDefinitionInput) => api.servicesDefinitionPut(definition, keys.keyFor(definition)),
    onSuccess: (_receipt, definition) => { keys.complete(definition); onCreated() },
  })
  const current = () => definitionInput(namespace, virtualPort, delegates, expires, Math.floor(Date.now() / 1000))
  const updateDelegate = (index: number, value: Partial<DelegateInput>) => {
    setDelegates((previous) => previous.map((entry, i) => i === index ? { ...entry, ...value } : entry))
  }
  return (
    <section className="flex flex-col gap-4">
      <h3 className="text-[17px] font-semibold">创建服务定义</h3>
      <FormStack>
        <Field label="命名空间">
          <HexInput value={namespace} bytes={16} disabled={create.isPending} onChange={setNamespace} />
        </Field>
        <Field label="虚拟端口">
          <Input type="number" min={1} max={65535} value={virtualPort} disabled={create.isPending} onChange={(event) => setVirtualPort(event.target.value)} />
        </Field>
        {delegates.map((delegate, index) => (
          <div key={index} className="flex flex-col gap-3 rounded-[var(--radius-control)] bg-[var(--panel)] p-4">
            <Field label="发布节点">
              <HexInput value={delegate.node} bytes={32} disabled={create.isPending} onChange={(value) => updateDelegate(index, { node: value })} />
            </Field>
            <Field label="发布端口">
              <Input type="number" min={1} max={65535} value={delegate.port} disabled={create.isPending} onChange={(event) => updateDelegate(index, { port: event.target.value })} />
            </Field>
            {delegates.length > 1 ? <Button className="self-start" icon={<Trash2 size={16} />} disabled={create.isPending} onClick={() => setDelegates((previous) => previous.filter((_, i) => i !== index))}>删除发布节点</Button> : null}
          </div>
        ))}
        <Button className="self-start" icon={<Plus size={16} />} disabled={create.isPending || delegates.length >= 8} onClick={() => setDelegates((previous) => [...previous, { node: '', port: '' }])}>添加发布节点</Button>
        <Field label="有效期至 Unix 秒">
          <Input inputMode="numeric" value={expires} disabled={create.isPending} onChange={(event) => setExpires(event.target.value)} />
        </Field>
        <div>服务 ID 提交后由节点派生</div>
        <Button variant="primary" className="self-start" icon={<Send size={16} />} disabled={create.isPending || current() === null} onClick={() => {
          const definition = current()
          if (definition) create.mutate(definition)
        }}>{create.isPending ? '正在创建' : '创建定义'}</Button>
        {create.isError ? <ActionError error={create.error} /> : null}
        {create.isSuccess ? <div role="status" className="break-all">已在本机提交 · 对象 ID {create.data.object_id}</div> : null}
      </FormStack>
    </section>
  )
}

export function InstanceCreate({ definitions, localNode, onCreated }: { definitions: readonly ServiceDefinitionRecord[]; localNode: string; onCreated: () => void }) {
  const [selected, setSelected] = useState('')
  const [id, setId] = useState(randomRuleId)
  const [targetPort, setTargetPort] = useState('')
  const definition = definitions.find((entry) => entry.object_id === selected)
  const ports = definition?.delegates.filter((delegate) => delegate.node === localNode).map((delegate) => delegate.port) ?? []
  const instance = instanceInput(definition, id, localNode, targetPort)
  const keys = useRequestKeys()
  const create = useMutation({
    mutationFn: (value: ServiceInstanceInput) => api.servicesInstancePut(value, keys.keyFor(value)),
    onSuccess: (_receipt, value) => { keys.complete(value); onCreated() },
  })
  return (
    <section className="flex flex-col gap-4">
      <h3 className="text-[17px] font-semibold">创建服务实例</h3>
      <FormStack>
        <Field label="服务定义">
          <Select value={selected} disabled={create.isPending} onChange={(event) => { setSelected(event.target.value); setTargetPort('') }}>
            <option value="">选择服务定义</option>
            {definitions.map((entry) => <option key={entry.object_id} value={entry.object_id}>{entry.service} · {entry.virtual_port}</option>)}
          </Select>
        </Field>
        <Field label="实例 ID">
          <HexInput value={id} bytes={16} disabled={create.isPending} onChange={setId} />
        </Field>
        <Button className="self-start" disabled={create.isPending} onClick={() => setId(randomRuleId())}>生成实例 ID</Button>
        <Field label="本机节点">
          <span className="break-all text-[15px]">{localNode || '本机节点不可用'}</span>
        </Field>
        <Field label="本机端口">
          <Select value={targetPort} disabled={create.isPending || ports.length === 0} onChange={(event) => setTargetPort(event.target.value)}>
            <option value="">选择已委派端口</option>
            {ports.map((value) => <option key={value} value={value}>{value}</option>)}
          </Select>
        </Field>
        <Button variant="primary" className="self-start" icon={<Send size={16} />} disabled={create.isPending || instance === null} onClick={() => { if (instance) create.mutate(instance) }}>{create.isPending ? '正在创建' : '创建实例'}</Button>
        {create.isError ? <ActionError error={create.error} /> : null}
        {create.isSuccess ? <div role="status" className="break-all">已在本机提交 · 对象 ID {create.data.object_id}</div> : null}
      </FormStack>
    </section>
  )
}
