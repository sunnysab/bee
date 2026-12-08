import { useRef, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { RefreshCw, Search, Trash2 } from 'lucide-react'
import { api, newIdempotencyKey } from '../../api/client'
import { loadAllPages } from '../../api/paging'
import { Field, FormStack } from '../../governance/Fields'
import { isNonZeroHex } from '../../governance/model'
import { errorMessage, failureOf, rpcCode } from '../../lib/query'
import { Button, Input, Select } from '../../shell/controls'
import { Empty, ErrorNote, NotConnected, PageHeader, Section } from '../../shell/primitives'
import { QueryFallback } from '../../shell/queryState'
import { DefinitionCreate, InstanceCreate } from './ServiceCreate'
import { useConnection, useNodeStatus } from '../../state/connection'

type WithdrawKind = 'definition' | 'instance'

export function ServicesTab() {
  const attached = useConnection((state) => state.attached)
  const node = useNodeStatus()
  const [serviceInput, setServiceInput] = useState('')
  const [service, setService] = useState('')
  const [kind, setKind] = useState<WithdrawKind>('definition')
  const [target, setTarget] = useState('')
  const [confirming, setConfirming] = useState(false)
  const keys = useRef(new Map<string, string>())
  const definitions = useQuery({
    queryKey: ['rpc', 'services.list'],
    queryFn: () => loadAllPages(api.services),
    enabled: attached,
    retry: false,
  })
  const candidates = useQuery({
    queryKey: ['rpc', 'services.candidates', service],
    queryFn: () => loadAllPages((cursor) => api.serviceCandidates(service, cursor)),
    enabled: attached && isNonZeroHex(service, 16),
    retry: false,
  })
  const withdraw = useMutation({
    mutationFn: ({ kind: selectedKind, target: selectedTarget }: { kind: WithdrawKind; target: string }) => {
      const request = `${selectedKind}:${selectedTarget}`
      let key = keys.current.get(request)
      if (!key) {
        key = newIdempotencyKey()
        keys.current.set(request, key)
      }
      return api.servicesWithdraw(selectedKind, selectedTarget, key)
    },
    onSuccess: () => {
      setConfirming(false)
      void definitions.refetch()
      if (service) void candidates.refetch()
    },
  })

  const selectWithdrawal = (selectedKind: WithdrawKind, selectedTarget: string) => {
    setKind(selectedKind)
    setTarget(selectedTarget)
    setConfirming(false)
    withdraw.reset()
  }
  const selectService = (value: string) => {
    setServiceInput(value)
    setService(value)
  }
  const definitionFailure = failureOf(definitions)
  const candidateFailure = failureOf(candidates)

  if (!attached) return <NotConnected method="services.list" />
  return (
    <div className="flex flex-col gap-8">
      <PageHeader title="服务" actions={<Button icon={<RefreshCw size={16} />} onClick={() => {
        void definitions.refetch()
        if (service) void candidates.refetch()
      }}>刷新</Button>} />
      <Section title="服务定义">
        {definitionFailure !== 'ready' ? (
          <QueryFallback failure={definitionFailure} error={definitions.error} capability="PUBLISH_SERVICES" />
        ) : definitions.data?.items.length ? (
          <ul className="flex flex-col gap-3">
            {definitions.data.items.map((definition) => (
              <li key={definition.object_id} className="flex flex-col gap-2 rounded-[var(--radius-control)] bg-[var(--panel)] p-4 text-[15px]">
                <div className="break-all"><strong>服务 ID</strong> {definition.service}</div>
                <div className="break-all"><strong>命名空间</strong> {definition.namespace}</div>
                <div><strong>虚拟端口</strong> {definition.virtual_port}</div>
                <div className="break-all"><strong>定义对象 ID</strong> {definition.object_id}</div>
                {definition.delegates.map((delegate) => (
                  <div key={`${delegate.node}:${delegate.port}`} className="break-all"><strong>发布节点</strong> {delegate.node} · {delegate.port}</div>
                ))}
                <div className="flex flex-wrap gap-2">
                  <Button icon={<Search size={16} />} onClick={() => selectService(definition.service)}>查看实例</Button>
                  <Button icon={<Trash2 size={16} />} onClick={() => selectWithdrawal('definition', definition.object_id)}>撤回定义</Button>
                </div>
              </li>
            ))}
          </ul>
        ) : <Empty>暂无服务定义</Empty>}
        <DefinitionCreate key={node.data?.node_id ?? ''} localNode={node.data?.node_id ?? ''} onCreated={() => { void definitions.refetch() }} />
      </Section>
      <Section title="服务实例">
        <FormStack>
          <Field label="服务 ID">
            <Input value={serviceInput} onChange={(event) => setServiceInput(event.target.value.trim().toLowerCase())} />
          </Field>
          <Button className="self-start" icon={<Search size={16} />} disabled={!isNonZeroHex(serviceInput, 16)} onClick={() => selectService(serviceInput)}>查看实例</Button>
        </FormStack>
        <InstanceCreate definitions={definitionFailure === 'ready' ? definitions.data?.items ?? [] : []} localNode={node.data?.node_id ?? ''} onCreated={() => { if (service) void candidates.refetch() }} />
        {service ? candidateFailure !== 'ready' ? (
          <QueryFallback failure={candidateFailure} error={candidates.error} capability="PUBLISH_SERVICES" />
        ) : candidates.data?.items.length ? (
          <ul className="flex flex-col gap-3">
            {candidates.data.items.map((candidate) => (
              <li key={candidate.instance} className="flex flex-col gap-2 rounded-[var(--radius-control)] bg-[var(--panel)] p-4 text-[15px]">
                <div className="break-all"><strong>节点</strong> {candidate.node}</div>
                <div><strong>端口</strong> {candidate.port}</div>
                <div className="break-all"><strong>定义对象 ID</strong> {candidate.definition}</div>
                <div className="break-all"><strong>实例对象 ID</strong> {candidate.instance}</div>
                <Button className="self-start" icon={<Trash2 size={16} />} onClick={() => selectWithdrawal('instance', candidate.instance)}>撤回实例</Button>
              </li>
            ))}
          </ul>
        ) : <Empty>暂无服务实例</Empty> : null}
      </Section>
      <Section title="撤回">
        <FormStack>
          <Field label="对象类型">
            <Select value={kind} disabled={withdraw.isPending} onChange={(event) => {
              setKind(event.target.value === 'instance' ? 'instance' : 'definition')
              setConfirming(false)
              withdraw.reset()
            }}>
              <option value="definition">服务定义</option>
              <option value="instance">服务实例</option>
            </Select>
          </Field>
          <Field label="对象 ID">
            <Input value={target} disabled={withdraw.isPending} onChange={(event) => {
              setTarget(event.target.value.trim().toLowerCase())
              setConfirming(false)
              withdraw.reset()
            }} />
          </Field>
          {confirming ? (
            <div className="flex flex-wrap gap-2">
              <Button variant="primary" disabled={withdraw.isPending} onClick={() => withdraw.mutate({ kind, target })}>确认撤回</Button>
              <Button disabled={withdraw.isPending} onClick={() => setConfirming(false)}>取消</Button>
            </div>
          ) : <Button className="self-start" icon={<Trash2 size={16} />} disabled={!isNonZeroHex(target, 32) || withdraw.isPending} onClick={() => setConfirming(true)}>撤回</Button>}
          {withdraw.isPending ? <div role="status">正在撤回</div> : null}
          {withdraw.isSuccess ? <div role="status" className="break-all">已在本机提交 · 对象 ID {withdraw.data.object_id}</div> : null}
          {withdraw.isError ? <ErrorNote message={rpcCode(withdraw.error) === 'RESULT_UNKNOWN' ? '撤回结果未确认，请使用相同对象重试' : errorMessage(withdraw.error, '撤回失败')} code={rpcCode(withdraw.error)} /> : null}
        </FormStack>
      </Section>
    </div>
  )
}
